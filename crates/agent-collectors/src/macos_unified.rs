//! macOS unified log, read through `log stream --style ndjson`.
//!
//! `log stream` cannot start in the past, so the checkpoint is the newest event time sent plus
//! hashes of the events in a short window before it. On restart the collector starts the
//! stream first, then catches up with `log show --start <checkpoint - overlap>`, and drops
//! events whose hash it has already seen. The catch-up is capped at [`MAX_CATCH_UP_US`]. While
//! nothing matches, the checkpoint still moves forward every [`IDLE_CHECKPOINT`], so after a
//! restart a rule that seldom matches reads the outage and not the days before it.
//!
//! Parsing and de-duplication are portable and tested everywhere; the collector is macOS only.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{Map, Value};

use agent_config::LogLevel;

use crate::{Checkpoint, MAX_LINE_BYTES, time};

/// Window before the newest event in which hashes are kept for de-duplication.
pub const OVERLAP_US: u64 = 2_000_000;
/// Longest outage the catch-up read covers; of a longer one, the end.
pub const MAX_CATCH_UP_US: u64 = 24 * 3600 * 1_000_000;
/// How often the checkpoint moves forward while no event matches.
pub const IDLE_CHECKPOINT: Duration = Duration::from_secs(300);
/// How far behind the present an idle checkpoint stays, for events still on their way.
const IDLE_LAG_US: u64 = 30_000_000;
/// Cap on remembered hashes, so a burst during catch-up cannot grow memory without bound.
const MAX_SEEN: usize = 50_000;
/// Cap on hashes saved in a checkpoint.
const MAX_CHECKPOINT_SEEN: usize = 2_000;
/// Grace period after `log show` exits before pruning catch-up hashes, so buffered overlap
/// events flushed slightly later by `log stream` are still deduplicated.
pub const CATCH_UP_STREAM_GRACE: Duration = Duration::from_secs(2);
/// Upper bound on keeping catch-up dedupe mode active under continuous stream load.
pub const CATCH_UP_STREAM_MAX_GRACE: Duration = Duration::from_secs(30);

/// Whether the post-catch-up overlap window with `log stream` is done and old hashes may be
/// pruned.
pub fn should_finish_catch_up(stream_drained: bool, elapsed: Duration) -> bool {
    (stream_drained && elapsed >= CATCH_UP_STREAM_GRACE) || elapsed >= CATCH_UP_STREAM_MAX_GRACE
}

/// One parsed unified log entry.
#[derive(Debug, PartialEq)]
pub struct UnifiedEntry {
    pub ts_us: u64,
    /// Stable identity for de-duplication between `log show` and `log stream`.
    pub hash: u64,
    pub fields: Map<String, Value>,
}

/// Parse one ndjson line. Header text and the trailing `{"count":..,"finished":1}` summary
/// return `None`.
pub fn parse_line(line: &[u8]) -> Option<UnifiedEntry> {
    if line.first() != Some(&b'{') {
        return None;
    }
    let Value::Object(obj) = serde_json::from_slice(line).ok()? else {
        return None;
    };
    let timestamp = obj.get("timestamp")?.as_str()?;
    let ts_us = time::parse_timestamp_us(timestamp)?;
    obj.get("eventType")?.as_str()?;

    let mut hasher = Fnv::default();
    // Not `timestamp`: `log show` and `log stream` report the same event a few milliseconds
    // apart. `machTimestamp` is identical in both.
    for key in [
        "machTimestamp",
        "threadID",
        "traceID",
        "processID",
        "eventMessage",
    ] {
        hasher.write(key.as_bytes());
        hasher.write(
            obj.get(key)
                .map(Value::to_string)
                .unwrap_or_default()
                .as_bytes(),
        );
    }

    let text = |key: &str| {
        obj.get(key)
            .and_then(Value::as_str)
            .map(|s| Value::String(cut(s)))
    };
    let basename = |key: &str| {
        obj.get(key)
            .and_then(Value::as_str)
            .map(|p| Value::String(cut(p.rsplit('/').next().unwrap_or(p))))
    };
    let mut fields = Map::new();
    let mut put = |key: &str, value: Option<Value>| {
        if let Some(v) = value {
            fields.insert(key.to_owned(), v);
        }
    };
    put("subsystem", text("subsystem"));
    put("category", text("category"));
    put("process", basename("processImagePath"));
    put("processImagePath", text("processImagePath"));
    put("sender", basename("senderImagePath"));
    put("eventMessage", text("eventMessage"));
    put("messageType", text("messageType"));
    put("eventType", text("eventType"));
    put("userID", obj.get("userID").filter(|v| v.is_u64()).cloned());
    put("timestamp", text("timestamp"));
    Some(UnifiedEntry {
        ts_us,
        hash: hasher.0,
        fields,
    })
}

fn cut(s: &str) -> String {
    let mut end = s.len().min(MAX_LINE_BYTES);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// FNV-1a: stable across processes, unlike the standard library's randomised hasher.
struct Fnv(u64);

impl Default for Fnv {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Fnv {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
        // Field separator so ("ab","c") and ("a","bc") differ.
        self.0 ^= 0xff;
        self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
    }
}

/// Tracks what has been sent so overlapping reads do not send an event twice.
#[derive(Debug, Default)]
pub struct Dedupe {
    /// Newest event time accepted.
    pub watermark_us: u64,
    /// Events older than this are dropped while catching up (they were sent before).
    resume_from_us: u64,
    seen: HashMap<u64, u64>,
    /// While a catch-up read is in progress, nothing is pruned.
    pub catching_up: bool,
}

impl Dedupe {
    pub fn from_checkpoint(checkpoint: Option<&Checkpoint>) -> Self {
        let mut d = Self::default();
        if let Some(Checkpoint::MacosUnified { ts, seen }) = checkpoint
            && let Some(ts_us) = time::parse_timestamp_us(ts)
        {
            d.watermark_us = ts_us;
            d.resume_from_us = ts_us.saturating_sub(OVERLAP_US);
            for h in seen.iter().take(MAX_CHECKPOINT_SEEN) {
                if let Ok(h) = u64::from_str_radix(h, 16) {
                    d.seen.insert(h, ts_us);
                }
            }
        }
        d
    }

    /// Where a catch-up read should start, at most [`MAX_CATCH_UP_US`] ago, or `None` without
    /// a checkpoint.
    pub fn catch_up_from(&self, now_us: u64) -> Option<u64> {
        (self.watermark_us > 0).then(|| {
            self.resume_from_us
                .max(now_us.saturating_sub(MAX_CATCH_UP_US))
        })
    }

    /// Nothing is waiting to be read: everything up to shortly before `now_us` has been seen.
    /// `started_us` is when the stream started; what came before is not this rule's.
    pub fn advance_while_idle(&mut self, now_us: u64, started_us: u64) {
        let seen_to = now_us.saturating_sub(IDLE_LAG_US).max(started_us);
        self.watermark_us = self.watermark_us.max(seen_to);
        self.prune();
    }

    /// Whether to send this entry.
    pub fn accept(&mut self, entry: &UnifiedEntry, from_catch_up: bool) -> bool {
        if self.seen.contains_key(&entry.hash) {
            return false;
        }
        if from_catch_up && entry.ts_us < self.resume_from_us {
            return false;
        }
        self.watermark_us = self.watermark_us.max(entry.ts_us);
        if self.seen.len() >= MAX_SEEN {
            // Even during a long catch-up, evict hashes older than the overlap window once full
            // so the newest entries (where `log show` overlaps `log stream`) are still tracked.
            self.prune();
        }
        if self.seen.len() < MAX_SEEN {
            self.seen.insert(entry.hash, entry.ts_us);
        }
        if !self.catching_up {
            self.prune();
        }
        true
    }

    fn prune(&mut self) {
        let floor = self.watermark_us.saturating_sub(OVERLAP_US);
        if self.seen.values().any(|&ts| ts < floor) {
            self.seen.retain(|_, ts| *ts >= floor);
        }
    }

    pub fn finish_catch_up(&mut self) {
        self.catching_up = false;
        self.prune();
    }

    pub fn checkpoint(&self) -> Checkpoint {
        let floor = self.watermark_us.saturating_sub(OVERLAP_US);
        let mut recent: Vec<(u64, u64)> = self
            .seen
            .iter()
            .filter(|(_, ts)| **ts >= floor)
            .map(|(&h, &ts)| (ts, h))
            .collect();
        recent.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let seen = recent
            .into_iter()
            .take(MAX_CHECKPOINT_SEEN)
            .map(|(_, h)| format!("{h:x}"))
            .collect();
        Checkpoint::MacosUnified {
            ts: time::format_rfc3339_us(self.watermark_us),
            seen,
        }
    }
}

/// `log show --start` takes local-style `YYYY-MM-DD HH:MM:SS+0000`.
/// `log show` flags that include messages down to `level` (`log stream` takes `--level`).
pub fn show_level_flags(level: LogLevel) -> &'static [&'static str] {
    match level {
        LogLevel::Default => &[],
        LogLevel::Info => &["--info"],
        LogLevel::Debug => &["--info", "--debug"],
    }
}

pub fn log_show_start(us: u64) -> String {
    let s = time::format_rfc3339_us(us);
    match s.split_once('T') {
        Some((date, time)) => {
            let hms = time.split_once('.').map_or(time, |(hms, _)| hms);
            format!("{date} {hms}+0000")
        }
        None => s,
    }
}

#[cfg(target_os = "macos")]
pub use collector::UnifiedLog;

#[cfg(target_os = "macos")]
mod collector {
    use std::process::Command;
    use std::time::{Duration, Instant};

    use agent_config::LogLevel;

    use super::{
        Dedupe, IDLE_CHECKPOINT, log_show_start, parse_line, should_finish_catch_up,
        show_level_flags,
    };
    use crate::subprocess::{LineProcess, MAX_JSON_LINE_BYTES};
    use crate::{
        Batch, Checkpoint, Collector, CollectorError, EventTemplate, MAX_POLL_BYTES, time,
    };

    const LOG: &str = "/usr/bin/log";
    /// Short coalesce window during `log show` catch-up so brief archive gaps do not flush
    /// tiny batches and amplify checkpoint scans or buffer syncs.
    const CATCH_UP_COALESCE: Duration = Duration::from_millis(25);

    #[derive(Debug)]
    pub struct UnifiedLog {
        template: EventTemplate,
        predicate: Option<String>,
        level: LogLevel,
        pub(crate) dedupe: Dedupe,
        stream: Option<LineProcess>,
        catch_up: Option<LineProcess>,
        catch_up_ended: Option<Instant>,
        started_us: u64,
        next_idle_checkpoint: Instant,
    }

    impl UnifiedLog {
        pub fn new(template: EventTemplate, predicate: Option<String>, level: LogLevel) -> Self {
            Self {
                template,
                predicate,
                level,
                dedupe: Dedupe::default(),
                stream: None,
                catch_up: None,
                catch_up_ended: None,
                started_us: 0,
                next_idle_checkpoint: Instant::now(),
            }
        }

        fn command(&self, args: &[&str]) -> Command {
            let mut command = Command::new(LOG);
            command.args(args).args(["--style", "ndjson"]);
            if let Some(p) = &self.predicate {
                command.arg("--predicate").arg(p);
            }
            command
        }
    }

    impl Collector for UnifiedLog {
        fn rule_id(&self) -> &str {
            &self.template.rule_id
        }

        fn start(&mut self, checkpoint: Option<Checkpoint>) -> Result<(), CollectorError> {
            self.stream = None;
            self.catch_up = None;
            self.catch_up_ended = None;
            self.dedupe = Dedupe::from_checkpoint(checkpoint.as_ref());
            self.started_us = time::now_us();
            // Without a checkpoint, save one as soon as the stream runs.
            self.next_idle_checkpoint = Instant::now();
            if checkpoint.is_some() {
                self.next_idle_checkpoint += IDLE_CHECKPOINT;
            }
            // Stream first so nothing falls between the end of the catch-up and the stream.
            // Keep it local until catch-up also spawns so a failure kills `stream` immediately.
            let stream =
                LineProcess::spawn(self.command(&["stream", "--level", self.level.name()]))?;
            if let Some(from) = self.dedupe.catch_up_from(time::now_us()) {
                let start = log_show_start(from);
                let mut args = vec!["show"];
                args.extend(show_level_flags(self.level));
                args.extend(["--start", &start]);
                self.catch_up = Some(LineProcess::spawn(self.command(&args))?);
                self.dedupe.catching_up = true;
            }
            self.stream = Some(stream);
            Ok(())
        }

        fn poll(&mut self, max_events: usize, wait: Duration) -> Result<Batch, CollectorError> {
            let deadline = Instant::now() + wait;
            let mut events = Vec::new();
            let mut bytes = 0;
            let mut drained = false;
            while events.len() < max_events && bytes < MAX_POLL_BYTES {
                let (line, from_catch_up) = if let Some(show) = &mut self.catch_up {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let timeout = if events.is_empty() {
                        remaining
                    } else {
                        remaining.min(CATCH_UP_COALESCE)
                    };
                    match show.recv(timeout) {
                        Ok(Some(line)) => (line, true),
                        Ok(None) => break,
                        // `log show` has finished: carry on with the stream.
                        Err(e) => {
                            if !e.0.contains("exit status: 0") {
                                log::warn!("{}: catch-up {e}", self.template.rule_id);
                            }
                            self.catch_up = None;
                            self.catch_up_ended = Some(Instant::now());
                            continue;
                        }
                    }
                } else {
                    let stream = self
                        .stream
                        .as_mut()
                        .ok_or_else(|| CollectorError("log stream is not running".into()))?;
                    let line = if events.is_empty() {
                        stream.recv(deadline.saturating_duration_since(Instant::now()))?
                    } else {
                        match stream.try_recv() {
                            Ok(line) => line,
                            // Return events already collected first; the next poll surfaces the exit.
                            Err(_) => break,
                        }
                    };
                    match line {
                        Some(line) => (line, false),
                        None => {
                            if self.dedupe.catching_up
                                && self
                                    .catch_up_ended
                                    .is_some_and(|t| should_finish_catch_up(true, t.elapsed()))
                            {
                                // Stream backlog from the catch-up period is drained.
                                self.dedupe.finish_catch_up();
                                self.catch_up_ended = None;
                            }
                            drained = true;
                            break;
                        }
                    }
                };
                if line.cut {
                    log::warn!(
                        "{}: skipped a log entry over {MAX_JSON_LINE_BYTES} bytes",
                        self.template.rule_id
                    );
                    continue;
                }
                let Some(entry) = parse_line(&line.bytes) else {
                    continue;
                };
                bytes += line.bytes.len();
                if self.dedupe.accept(&entry, from_catch_up) {
                    events.push(self.template.event(entry.ts_us, None, entry.fields));
                }
            }
            if self.dedupe.catching_up
                && self.catch_up.is_none()
                && self
                    .catch_up_ended
                    .is_some_and(|t| should_finish_catch_up(false, t.elapsed()))
            {
                self.dedupe.finish_catch_up();
                self.catch_up_ended = None;
            }
            let idle = drained
                && events.is_empty()
                && !self.dedupe.catching_up
                && Instant::now() >= self.next_idle_checkpoint;
            if idle {
                self.dedupe
                    .advance_while_idle(time::now_us(), self.started_us);
                self.next_idle_checkpoint = Instant::now() + IDLE_CHECKPOINT;
            }
            let checkpoint = (idle || !events.is_empty()).then(|| self.dedupe.checkpoint());
            Ok(Batch { events, checkpoint })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY_US: u64 = 24 * 3600 * 1_000_000;

    /// The checkpoint of a rule that seldom matches is old however short the outage was.
    #[test]
    fn catch_up_is_capped_not_skipped_after_a_day_without_events() {
        let now = 1_792_569_600_000_000;
        let from = |ts_us: u64| {
            let cp = Checkpoint::MacosUnified {
                ts: time::format_rfc3339_us(ts_us),
                seen: vec![],
            };
            Dedupe::from_checkpoint(Some(&cp)).catch_up_from(now)
        };
        assert_eq!(from(now - 60_000_000), Some(now - 60_000_000 - OVERLAP_US));
        assert_eq!(from(now - 3 * DAY_US), Some(now - DAY_US));
        assert_eq!(Dedupe::default().catch_up_from(now), None);
    }

    #[test]
    fn idle_checkpoints_move_forward_but_not_past_events_still_arriving() {
        let start = 1_792_569_600_000_000;
        // A new rule: what was logged before it started is not its to send.
        let mut d = Dedupe::default();
        d.advance_while_idle(start + 1_000_000, start);
        assert_eq!(d.watermark_us, start);
        d.advance_while_idle(start + DAY_US, start);
        assert_eq!(d.watermark_us, start + DAY_US - IDLE_LAG_US);
        // Never backwards, as when the clock is set back or an event has just been sent.
        d.advance_while_idle(start, start);
        assert_eq!(d.watermark_us, start + DAY_US - IDLE_LAG_US);
        let restarted = Dedupe::from_checkpoint(Some(&d.checkpoint()));
        assert_eq!(
            restarted.catch_up_from(start + DAY_US + 60_000_000),
            Some(start + DAY_US - IDLE_LAG_US - OVERLAP_US)
        );
    }

    #[test]
    fn level_flags() {
        assert!(show_level_flags(LogLevel::Default).is_empty());
        assert_eq!(show_level_flags(LogLevel::Info), ["--info"]);
        assert_eq!(show_level_flags(LogLevel::Debug), ["--info", "--debug"]);
    }

    const LINE: &str = r#"{"timezoneName":"","messageType":"Default","eventType":"logEvent","source":null,"formatString":"%s","userID":0,"activityIdentifier":0,"subsystem":"com.apple.Authorization","category":"authd","threadID":5434,"bootUUID":"","processImagePath":"\/System\/Library\/Frameworks\/Security.framework\/Versions\/A\/MachServices\/authd.xpc\/Contents\/MacOS\/authd","senderImagePath":"\/System\/Library\/Frameworks\/Security.framework\/Versions\/A\/Security","timestamp":"2026-10-21 19:00:00.123456+1100","machTimestamp":113743864720729,"eventMessage":"Succeeded authorizing right 'system.login.console'","traceID":1092473043961512196,"processID":623,"parentActivityIdentifier":0}"#;

    #[test]
    fn parses_contract_fields() {
        let entry = parse_line(LINE.as_bytes()).expect("entry");
        assert_eq!(entry.ts_us, 1_792_569_600_123_456);
        assert_eq!(entry.fields["process"], "authd");
        assert_eq!(entry.fields["sender"], "Security");
        assert_eq!(entry.fields["subsystem"], "com.apple.Authorization");
        assert_eq!(
            entry.fields["eventMessage"],
            "Succeeded authorizing right 'system.login.console'"
        );
        assert_eq!(entry.fields["userID"], 0);
        assert!(!entry.fields.contains_key("formatString"));
        // The same event from `log show` (bootUUID filled in, timestamp a few ms later, as
        // observed on macOS 26) hashes the same.
        let shown = LINE
            .replace(r#""bootUUID":"""#, r#""bootUUID":"2EA8D92E""#)
            .replace("00.123456+1100", "00.132618+1100");
        assert_ne!(shown, LINE);
        assert_eq!(
            parse_line(shown.as_bytes()).expect("entry").hash,
            entry.hash
        );
    }

    #[test]
    fn skips_headers_summaries_and_garbage() {
        for line in [
            &br#"Filtering the log data using "process == "x"""#[..],
            br#"{"count":24137,"finished":1}"#,
            b"{",
            br#"{"timestamp":"yesterday","eventType":"logEvent"}"#,
            br#"{"timestamp":"2026-10-21 19:00:00+1100"}"#,
            br#"{"timestamp":7,"eventType":"logEvent"}"#,
            b"",
        ] {
            assert_eq!(parse_line(line), None, "{}", String::from_utf8_lossy(line));
        }
        let huge = format!(
            r#"{{"timestamp":"2026-10-21 19:00:00+1100","eventType":"logEvent","eventMessage":"{}","userID":-1}}"#,
            "x".repeat(MAX_LINE_BYTES * 2)
        );
        let entry = parse_line(huge.as_bytes()).expect("entry");
        assert_eq!(
            entry.fields["eventMessage"].as_str().map(str::len),
            Some(MAX_LINE_BYTES)
        );
        assert!(!entry.fields.contains_key("userID"));
    }

    fn entry(ts_us: u64, hash: u64) -> UnifiedEntry {
        UnifiedEntry {
            ts_us,
            hash,
            fields: Map::new(),
        }
    }

    #[test]
    fn catch_up_overlap_is_deduplicated_across_restart() {
        let base = 1_792_569_600_000_000;
        // First run sends three events, then the agent stops.
        let mut d = Dedupe::default();
        assert!(d.accept(&entry(base, 1), false));
        assert!(d.accept(&entry(base + 1_000_000, 2), false));
        assert!(d.accept(&entry(base + 1_500_000, 3), false));
        assert!(!d.accept(&entry(base + 1_500_000, 3), false));
        let cp = d.checkpoint();

        // Restart: catch up from (newest - overlap).
        let mut d = Dedupe::from_checkpoint(Some(&cp));
        assert_eq!(
            d.catch_up_from(base + 60_000_000),
            Some(base + 1_500_000 - OVERLAP_US)
        );
        d.catching_up = true;
        // `log show` repeats the overlap window, then has new events.
        assert!(!d.accept(&entry(base, 1), true));
        assert!(!d.accept(&entry(base + 1_000_000, 2), true));
        assert!(!d.accept(&entry(base + 1_500_000, 3), true));
        assert!(d.accept(&entry(base + 9_000_000, 4), true));
        assert!(d.accept(&entry(base + 20_000_000, 5), true));
        // The stream, started before the catch-up, repeats event 4 and 5 long after the
        // overlap window: still caught because nothing is pruned while catching up.
        assert!(!d.accept(&entry(base + 9_000_000, 4), false));
        assert!(!d.accept(&entry(base + 20_000_000, 5), false));
        d.finish_catch_up();
        assert!(d.accept(&entry(base + 21_000_000, 6), false));
        assert!(
            d.seen.len() <= 2,
            "pruned to the overlap window: {:?}",
            d.seen
        );
    }

    #[test]
    fn checkpoint_with_bad_hashes_is_tolerated() {
        let cp = Checkpoint::MacosUnified {
            ts: "2026-10-21T08:00:00.000000Z".into(),
            seen: vec!["zz".into(), "ff".into()],
        };
        let d = Dedupe::from_checkpoint(Some(&cp));
        assert_eq!(d.seen.len(), 1);
        let cp = Checkpoint::MacosUnified {
            ts: "garbage".into(),
            seen: vec![],
        };
        assert_eq!(Dedupe::from_checkpoint(Some(&cp)).catch_up_from(1), None);
    }

    #[test]
    fn show_start_format() {
        assert_eq!(
            log_show_start(1_792_569_600_123_456),
            "2026-10-21 08:00:00+0000"
        );
        // Large timestamps with 5+ digit years format cleanly without slicing panics.
        let max = log_show_start(u64::MAX);
        assert!(max.ends_with("+0000") && max.contains(' '), "{max}");
    }

    #[test]
    fn dedupe_caps_seen_and_checkpoint_entries() {
        let base = 1_792_569_600_000_000;
        let mut d = Dedupe {
            catching_up: true,
            ..Dedupe::default()
        };
        for i in 0..(MAX_SEEN as u64 + 100) {
            assert!(d.accept(&entry(base + (i % 1000), i + 1), true));
        }
        assert_eq!(d.seen.len(), MAX_SEEN);
        match d.checkpoint() {
            Checkpoint::MacosUnified { seen, .. } => {
                assert_eq!(seen.len(), MAX_CHECKPOINT_SEEN);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn long_catch_up_prunes_stale_hashes_to_keep_recent_overlap() {
        let base = 1_792_569_600_000_000;
        let mut d = Dedupe {
            catching_up: true,
            ..Dedupe::default()
        };
        // Fill the table with older catch-up events at `base`.
        for i in 0..(MAX_SEEN as u64) {
            assert!(d.accept(&entry(base, i + 1), true));
        }
        assert_eq!(d.seen.len(), MAX_SEEN);

        // Later catch-up events past the overlap window evict stale hashes so overlap with
        // `log stream` and the next checkpoint both keep the newest hashes.
        let recent_ts = base + 60_000_000;
        let tail_hash = 0xdead_beef_u64;
        assert!(d.accept(&entry(recent_ts, tail_hash), true));
        assert!(
            !d.accept(&entry(recent_ts, tail_hash), false),
            "stream repeat of recent catch-up event must be deduplicated"
        );
        match d.checkpoint() {
            Checkpoint::MacosUnified { seen, .. } => {
                assert_eq!(seen, vec![format!("{tail_hash:x}")]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn checkpoint_is_deterministic_and_keeps_newest_hashes_within_overlap() {
        let base = 1_792_569_600_000_000;
        let mut d = Dedupe::default();
        let total = (MAX_CHECKPOINT_SEEN + 50) as u64;
        for i in 0..total {
            assert!(d.accept(&entry(base + i, i + 1), false));
        }
        let cp1 = d.checkpoint();
        let cp2 = d.checkpoint();
        assert_eq!(cp1, cp2);
        match cp1 {
            Checkpoint::MacosUnified { seen, .. } => {
                assert_eq!(seen.len(), MAX_CHECKPOINT_SEEN);
                // Newest hash is first; oldest entries beyond the cap were dropped.
                assert_eq!(
                    seen.first().map(String::as_str),
                    Some(format!("{total:x}").as_str())
                );
                assert!(!seen.iter().any(|h| h == "1"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn catch_up_grace_waits_for_stream_flush_and_caps_under_load() {
        // Right after `log show` exits, an empty `try_recv` must not prune catch-up hashes
        // before `log stream` has had a chance to flush buffered overlap entries.
        assert!(!should_finish_catch_up(true, Duration::ZERO));
        assert!(!should_finish_catch_up(true, Duration::from_millis(1999)));
        assert!(should_finish_catch_up(true, CATCH_UP_STREAM_GRACE));
        // Under continuous stream load (never drained), catch-up still finishes after max grace.
        assert!(!should_finish_catch_up(false, CATCH_UP_STREAM_GRACE));
        assert!(should_finish_catch_up(false, CATCH_UP_STREAM_MAX_GRACE));
    }
}

/// Runs the real `log stream`. Needs an admin user (as on GitHub's macOS runners).
#[cfg(all(test, target_os = "macos"))]
mod os_tests {
    use std::collections::BTreeMap;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use agent_config::LogLevel;

    use super::UnifiedLog;
    use crate::{Collector, EventTemplate};

    fn collect_until(c: &mut UnifiedLog, token: &str, want: usize, secs: u64) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut got = Vec::new();
        while Instant::now() < deadline && got.len() < want {
            let batch = c.poll(100, Duration::from_millis(500)).expect("poll");
            got.extend(
                batch
                    .events
                    .iter()
                    .filter_map(|e| e.fields.get("eventMessage")?.as_str().map(str::to_owned))
                    // `log` itself logs its command line, which contains the token too.
                    .filter(|m| m.starts_with(token)),
            );
        }
        got
    }

    /// The first event of a rule that seldom matches may come while the agent is stopped.
    #[test]
    fn a_rule_without_events_yet_catches_up_after_restart() {
        let token = format!("wt-quiet-{}-{}", std::process::id(), crate::time::now_us());
        let template = EventTemplate::new("t", "macos.unified", None, &BTreeMap::new());
        let predicate = format!("eventMessage CONTAINS \"{token}\"");
        let new = || UnifiedLog::new(template.clone(), Some(predicate.clone()), LogLevel::Info);
        let mut c = new();
        c.start(None).expect("start");
        let deadline = Instant::now() + Duration::from_secs(20);
        let checkpoint = loop {
            let batch = c.poll(100, Duration::from_millis(500)).expect("poll");
            if batch.checkpoint.is_some() {
                break batch.checkpoint;
            }
            assert!(Instant::now() < deadline, "no checkpoint while idle");
        };
        drop(c);
        std::thread::sleep(Duration::from_secs(3));
        Command::new("/usr/bin/logger")
            .arg(format!("{token} while stopped"))
            .status()
            .expect("logger");
        std::thread::sleep(Duration::from_secs(1));
        let mut c = new();
        c.start(checkpoint).expect("restart");
        let got = collect_until(&mut c, &token, 1, 20);
        assert_eq!(got, [format!("{token} while stopped")]);
    }

    #[test]
    fn streams_and_catches_up_after_restart() {
        let token = format!("wt-test-{}-{}", std::process::id(), crate::time::now_us());
        let template = EventTemplate::new("t", "macos.unified", None, &BTreeMap::new());
        let predicate = format!("eventMessage CONTAINS \"{token}\"");
        let mut c = UnifiedLog::new(template.clone(), Some(predicate.clone()), LogLevel::Info);
        c.start(None).expect("start");
        std::thread::sleep(Duration::from_secs(2));
        let logger = |m: &str| {
            Command::new("/usr/bin/logger")
                .arg(m)
                .status()
                .expect("logger")
        };
        logger(&format!("{token} one"));
        let got = collect_until(&mut c, &token, 1, 20);
        assert_eq!(got, [format!("{token} one")]);
        let checkpoint = c.dedupe.checkpoint();
        drop(c);

        // Logged while stopped: found by the catch-up read, and "one" is not repeated.
        logger(&format!("{token} two"));
        std::thread::sleep(Duration::from_secs(1));
        let mut c = UnifiedLog::new(template, Some(predicate), LogLevel::Info);
        c.start(Some(checkpoint)).expect("restart");
        let got = collect_until(&mut c, &token, 1, 20);
        let more = collect_until(&mut c, &token, 1, 3);
        assert_eq!(got, [format!("{token} two")], "then {more:?}");
        assert!(more.is_empty(), "duplicates: {more:?}");
    }
}
