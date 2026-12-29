//! macOS unified log, read through `log stream --style ndjson`.
//!
//! `log stream` cannot start in the past, so the checkpoint is the newest event time sent plus
//! hashes of the events in a short window before it. On restart the collector starts the
//! stream first, then catches up with `log show --start <checkpoint - overlap>` once the stream
//! has had time to begin delivering, and drops events whose hash it has already seen. Without a
//! checkpoint it catches up on the time since it started. The catch-up is capped at
//! [`MAX_CATCH_UP_US`]. While nothing matches, the checkpoint still moves forward every
//! [`IDLE_CHECKPOINT`], so after a restart a rule that seldom matches reads the outage and not
//! the days before it.
//!
//! `log stream` does not wait for a reader that falls behind, it drops events without a word. So
//! it is read into memory during a catch-up, and when it may have gone unread for too long all
//! the same, the collector starts again from its checkpoint, as after a restart.
//!
//! Parsing and de-duplication are portable and tested everywhere; the collector is macOS only.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{Map, Value};

use agent_config::LogLevel;

use crate::hash::Fnv;
use crate::{Checkpoint, MAX_LINE_BYTES, time};

/// Window before the newest event in which hashes are kept for de-duplication.
pub const OVERLAP_US: u64 = 2_000_000;
/// Longest outage the catch-up read covers; of a longer one, the end.
pub const MAX_CATCH_UP_US: u64 = 24 * 3600 * 1_000_000;
/// How often the checkpoint moves forward while no event matches.
pub const IDLE_CHECKPOINT: Duration = Duration::from_secs(300);
/// How far behind the present an idle checkpoint stays, for events still on their way.
const IDLE_LAG_US: u64 = 30_000_000;
/// How far ahead of the clock events may be. Any further, and the clock was set back.
const CLOCK_SLACK_US: u64 = 60_000_000;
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

/// Tracks what has been sent so overlapping reads do not send an event twice.
#[derive(Debug, Default)]
pub struct Dedupe {
    /// Newest event time accepted.
    pub watermark_us: u64,
    /// Events older than this are dropped while catching up (they were sent before).
    resume_from_us: u64,
    seen: HashMap<u64, u64>,
    /// What a catch-up finds with a later time was logged, and sent, before the clock was set back.
    set_back_to_us: Option<u64>,
    /// While a catch-up read is in progress, nothing is pruned.
    pub catching_up: bool,
}

impl Dedupe {
    /// Without a checkpoint: from `now_us` on, and the overlap before it as after a restart,
    /// because the times `log show` gives are a little off the wall clock.
    pub fn starting_at(now_us: u64) -> Self {
        Self {
            watermark_us: now_us,
            resume_from_us: now_us.saturating_sub(OVERLAP_US),
            ..Self::default()
        }
    }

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

    /// If the clock was set back, go on from `now_us`: a catch-up from the time it had before would find
    /// nothing until that comes. Returns whether it was.
    pub fn follow_clock(&mut self, now_us: u64) -> bool {
        let latest = now_us.saturating_add(CLOCK_SLACK_US);
        if self.watermark_us <= latest {
            return false;
        }
        self.watermark_us = now_us;
        self.resume_from_us = now_us.saturating_sub(OVERLAP_US);
        self.seen.retain(|_, ts| *ts <= latest);
        self.set_back_to_us = Some(now_us);
        true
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
        let before_set_back = |now_us: u64| entry.ts_us > now_us.saturating_add(CLOCK_SLACK_US);
        if from_catch_up
            && (entry.ts_us < self.resume_from_us
                || self.set_back_to_us.is_some_and(before_set_back))
        {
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
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, Instant};

    use agent_config::LogLevel;

    use super::{
        Dedupe, IDLE_CHECKPOINT, log_show_start, parse_line, should_finish_catch_up,
        show_level_flags,
    };
    use crate::subprocess::{Line, LineProcess, MAX_JSON_LINE_BYTES};
    use crate::{
        Batch, Checkpoint, Collector, CollectorError, EventTemplate, MAX_POLL_BYTES, time,
    };

    const LOG: &str = "/usr/bin/log";
    /// Short coalesce window during `log show` catch-up so brief archive gaps do not flush
    /// tiny batches and amplify checkpoint scans or buffer syncs.
    const CATCH_UP_COALESCE: Duration = Duration::from_millis(25);
    /// How often the live stream is emptied while waiting for `log show`.
    const HOLD_INTERVAL: Duration = Duration::from_millis(50);
    /// Most live events kept in memory during a catch-up, in bytes.
    const MAX_HELD_BYTES: usize = 8 * 1024 * 1024;
    /// How long the live stream runs before the catch-up is read. It takes a second to deliver
    /// what processes already running log (macOS 26), and what they log until then must be in
    /// the catch-up.
    const STREAM_SETTLE: Duration = Duration::from_secs(5);
    /// Longest pause between two polls, as when the disk buffer cannot be written, or in one, as when
    /// the agent itself is suspended, after which the stream may have dropped events.
    const MAX_UNREAD: Duration = Duration::from_secs(3);

    /// How often the catch-up is read before it is given up.
    const CATCH_UP_TRIES: u32 = 3;

    #[derive(Debug)]
    pub struct UnifiedLog {
        template: EventTemplate,
        predicate: Option<String>,
        level: LogLevel,
        pub(crate) dedupe: Dedupe,
        stream: Option<LineProcess>,
        /// When to start the catch-up, and where from.
        catch_up_due: Option<(Instant, u64)>,
        catch_up: Option<LineProcess>,
        catch_up_tries: u32,
        catch_up_ended: Option<Instant>,
        started_us: u64,
        next_idle_checkpoint: Instant,
        /// There is no checkpoint yet: save where this start began.
        first_checkpoint: bool,
        /// Live events read during a catch-up, for when it is done.
        held: VecDeque<Line>,
        held_bytes: usize,
        /// `held` was full: the stream has gone unread since.
        fell_behind: bool,
        last_poll: Instant,
        log: PathBuf,
        settle: Duration,
        #[cfg(test)]
        nap: Duration,
    }

    impl UnifiedLog {
        pub fn new(template: EventTemplate, predicate: Option<String>, level: LogLevel) -> Self {
            Self {
                template,
                predicate,
                level,
                dedupe: Dedupe::default(),
                stream: None,
                catch_up_due: None,
                catch_up: None,
                catch_up_tries: 0,
                catch_up_ended: None,
                started_us: 0,
                next_idle_checkpoint: Instant::now(),
                first_checkpoint: false,
                held: VecDeque::new(),
                held_bytes: 0,
                fell_behind: false,
                last_poll: Instant::now(),
                log: PathBuf::from(LOG),
                settle: STREAM_SETTLE,
                #[cfg(test)]
                nap: Duration::ZERO,
            }
        }

        #[cfg(test)]
        pub(crate) fn with_log(mut self, log: PathBuf, settle: Duration) -> Self {
            self.log = log;
            self.settle = settle;
            self
        }

        /// As if the last poll had been this long ago.
        #[cfg(test)]
        pub(crate) fn unread_for(&mut self, pause: Duration) {
            self.last_poll -= pause;
        }

        /// The agent is suspended for this long during the next poll.
        #[cfg(test)]
        pub(crate) fn nap(&mut self, pause: Duration) {
            self.nap = pause;
        }

        /// Take what the live stream has, without waiting. An error if it has exited.
        fn hold_stream(&mut self) -> Result<(), CollectorError> {
            let Some(stream) = &mut self.stream else {
                return Ok(());
            };
            while !self.fell_behind {
                let Some(line) = stream.try_recv()? else {
                    break;
                };
                self.held_bytes += line.bytes.len();
                self.held.push_back(line);
                self.fell_behind = self.held_bytes >= MAX_HELD_BYTES;
            }
            Ok(())
        }

        fn start_catch_up(&mut self, from_us: u64) -> Result<(), CollectorError> {
            let start = log_show_start(from_us);
            let mut args = vec!["show"];
            args.extend(show_level_flags(self.level));
            args.extend(["--start", &start]);
            self.catch_up = Some(LineProcess::spawn(self.command(&args))?);
            self.catch_up_tries += 1;
            Ok(())
        }

        fn command(&self, args: &[&str]) -> Command {
            let mut command = Command::new(&self.log);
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
            self.catch_up_tries = 0;
            self.catch_up_ended = None;
            self.held.clear();
            self.held_bytes = 0;
            self.fell_behind = false;
            self.dedupe = Dedupe::from_checkpoint(checkpoint.as_ref());
            self.started_us = time::now_us();
            if self.dedupe.follow_clock(self.started_us) {
                log::warn!(
                    "{}: the clock was set back; events from while the agent was stopped may be missing",
                    self.template.rule_id
                );
            }
            self.next_idle_checkpoint = Instant::now() + IDLE_CHECKPOINT;
            // Stream first so nothing falls between the end of the catch-up and the stream.
            self.stream = Some(LineProcess::spawn(self.command(&[
                "stream",
                "--level",
                self.level.name(),
            ]))?);
            self.first_checkpoint = self.dedupe.catch_up_from(self.started_us).is_none();
            if self.first_checkpoint {
                self.dedupe = Dedupe::starting_at(self.started_us);
            }
            self.dedupe.catching_up = true;
            let due = Instant::now() + self.settle;
            let from = self.dedupe.catch_up_from(self.started_us);
            self.catch_up_due = from.map(|from| (due, from));
            self.last_poll = Instant::now();
            Ok(())
        }

        fn poll(&mut self, max_events: usize, wait: Duration) -> Result<Batch, CollectorError> {
            let not_read = |pause: Duration| {
                CollectorError(format!(
                    "log stream was not read for {} s; reading that time again",
                    pause.as_secs()
                ))
            };
            let unread = self.last_poll.elapsed();
            if unread > MAX_UNREAD {
                return Err(not_read(unread));
            }
            let started = Instant::now();
            let result = self.read(max_events, wait);
            self.last_poll = Instant::now();
            // What was read now is read again too: it may be from after what is missing.
            let took = started.elapsed().saturating_sub(wait);
            if took > MAX_UNREAD {
                return Err(not_read(took));
            }
            result
        }
    }

    impl UnifiedLog {
        fn read(&mut self, max_events: usize, wait: Duration) -> Result<Batch, CollectorError> {
            let deadline = Instant::now() + wait;
            #[cfg(test)]
            thread::sleep(std::mem::take(&mut self.nap));
            let mut events = Vec::new();
            let mut bytes = 0;
            let mut drained = false;
            while events.len() < max_events && bytes < MAX_POLL_BYTES {
                if let Some((at, from_us)) = self.catch_up_due {
                    self.hold_stream()?;
                    let now = Instant::now();
                    if now >= at {
                        self.start_catch_up(from_us)?;
                        self.catch_up_due = None;
                    } else if now >= deadline {
                        break;
                    } else {
                        thread::sleep(HOLD_INTERVAL.min(at - now).min(deadline - now));
                    }
                    continue;
                }
                if self.catch_up.is_some() {
                    // If the stream has exited, that is reported once the catch-up is done.
                    let _ = self.hold_stream();
                }
                let (line, from_catch_up) = if let Some(show) = &mut self.catch_up {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let timeout = remaining.min(if events.is_empty() {
                        HOLD_INTERVAL
                    } else {
                        CATCH_UP_COALESCE
                    });
                    match show.recv(timeout) {
                        Ok(Some(line)) => (line, true),
                        Ok(None) if events.is_empty() && Instant::now() < deadline => continue,
                        Ok(None) => break,
                        // `log show` has finished: carry on with the stream.
                        Err(e) => {
                            self.catch_up = None;
                            let from = self.dedupe.catch_up_from(self.started_us);
                            if e.0.contains("exit status: 0") {
                                // All of it was read.
                            } else if let Some(from) = from
                                && self.catch_up_tries < CATCH_UP_TRIES
                            {
                                // The log store may not be ready yet, as when the host starts.
                                log::warn!("{}: catch-up {e}; trying again", self.template.rule_id);
                                self.catch_up_due = Some((Instant::now() + self.settle, from));
                                continue;
                            } else {
                                log::error!(
                                    "{}: catch-up {e}; events from while the agent was stopped may be missing",
                                    self.template.rule_id
                                );
                            }
                            self.catch_up_ended = Some(Instant::now());
                            continue;
                        }
                    }
                } else if let Some(line) = self.held.pop_front() {
                    self.held_bytes -= line.bytes.len();
                    (line, false)
                } else if self.fell_behind {
                    if !events.is_empty() {
                        break;
                    }
                    return Err(CollectorError(
                        "too many events while catching up; reading the rest again".into(),
                    ));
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
            if !self.dedupe.catching_up {
                self.dedupe.follow_clock(time::now_us());
            }
            let first = std::mem::take(&mut self.first_checkpoint);
            let checkpoint =
                (first || idle || !events.is_empty()).then(|| self.dedupe.checkpoint());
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

    /// Until the time the clock had before, a restart would not look for what it missed.
    #[test]
    fn a_clock_that_was_set_back_does_not_stop_catching_up() {
        let now = 1_792_569_600_000_000;
        let entry = |hash: u64, ts_us: u64| UnifiedEntry {
            ts_us,
            hash,
            fields: Map::new(),
        };
        let mut d = Dedupe::starting_at(now);
        assert!(d.accept(&entry(1, now + DAY_US), false));
        // A clock that is only adjusted is not one that was set back.
        assert!(!d.follow_clock(now + DAY_US - 1_000_000));
        // While running: the next checkpoint is right again.
        let ahead = d.checkpoint();
        assert!(d.follow_clock(now));
        assert!(d.accept(&entry(2, now + 1_000_000), false));
        let mut restarted = Dedupe::from_checkpoint(Some(&d.checkpoint()));
        assert!(!restarted.follow_clock(now + 3_600_000_000));
        assert_eq!(
            restarted.catch_up_from(now + 3_600_000_000),
            Some(now + 1_000_000 - OVERLAP_US)
        );
        // While stopped.
        let mut restarted = Dedupe::from_checkpoint(Some(&ahead));
        assert!(restarted.follow_clock(now));
        restarted.catching_up = true;
        assert_eq!(restarted.catch_up_from(now), Some(now - OVERLAP_US));
        assert!(
            !restarted.accept(&entry(1, now + DAY_US), true),
            "sent before"
        );
        assert!(restarted.accept(&entry(3, now + 2_000_000), true));
        assert_eq!(restarted.watermark_us, now + 2_000_000);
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
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use agent_config::LogLevel;

    use super::UnifiedLog;
    use crate::{Checkpoint, Collector, EventTemplate};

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

    /// `log stream` throws events away when its output is not read: blocked for 8 seconds, it
    /// delivered 900 of 2,500 on macOS 26. So it must be read while `log show` catches up.
    #[test]
    fn the_live_stream_is_read_while_catching_up() {
        const LIVE: usize = 2_000;
        let (dir, mut c) = stand_in("live", LIVE, 200);
        let (live, missed, failed) = read_all(&mut c, LIVE + 1);
        assert_eq!(failed, None);
        assert!(
            dir.join("never-blocked").exists(),
            "the stream was blocked while `log show` ran"
        );
        assert_eq!((live, missed), (LIVE, 1));
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `log stream` delivers nothing for its first second, so `log show` must not be done by then.
    #[test]
    fn events_from_while_the_stream_starts_are_caught_up() {
        for (name, checkpoint) in [
            ("attach-new", None),
            (
                "attach-resumed",
                Some(Checkpoint::MacosUnified {
                    ts: crate::time::format_rfc3339_us(1_792_569_590_000_000),
                    seen: vec![],
                }),
            ),
        ] {
            let (dir, log) = script(
                name,
                r#"[ "$1" = stream ] && exec sleep 60
cat "${0%/*}/events" 2>/dev/null"#,
            );
            let template = EventTemplate::new("t", "macos.unified", None, &BTreeMap::new());
            let mut c = UnifiedLog::new(template, None, LogLevel::Default)
                .with_log(log, Duration::from_millis(1500));
            let started = crate::time::now_us();
            c.start(checkpoint).expect("start");
            // Held from the start, so that stopping now does not lose what is still to be read.
            let first = c.poll(10, Duration::from_millis(500)).expect("poll");
            assert_eq!(first.checkpoint.is_some(), name == "attach-new");
            // `log show` works times out from another clock: measured, 11 ms early.
            let event = format!(
                r#"{{"timestamp":"{}","eventType":"logEvent","machTimestamp":1,"eventMessage":"missed one"}}"#,
                crate::time::format_rfc3339_us(started - 50_000)
            );
            std::fs::write(dir.join("events"), event + "\n").expect("events");
            assert_eq!(read_all(&mut c, 1), (0, 1, None), "{name}");
            drop(c);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The log store may not be ready when the agent starts with the host.
    #[test]
    fn a_catch_up_that_fails_is_tried_again() {
        for (failures, want) in [(2, (1, 2)), (9, (1, 1))] {
            // It fails after its first event, which must not be sent twice.
            let (dir, log) = script(
                &format!("retry-{failures}"),
                &format!(
                    r#"dir="${{0%/*}}"
line() {{ echo '{{"timestamp":"2026-10-21 08:00:00.000000+0000","eventType":"logEvent","machTimestamp":'$1',"eventMessage":"'$2' '$1'"}}'; }}
if [ "$1" = stream ]; then line 1 live; exec sleep 60; fi
echo x >> "$dir/tries"
line 2 missed
[ $(wc -l < "$dir/tries") -le {failures} ] && {{ echo "log: Could not open local log store" >&2; exit 64; }}
line 3 missed"#
                ),
            );
            let template = EventTemplate::new("t", "macos.unified", None, &BTreeMap::new());
            let mut c =
                UnifiedLog::new(template, None, LogLevel::Default).with_log(log, Duration::ZERO);
            c.start(Some(Checkpoint::MacosUnified {
                ts: crate::time::format_rfc3339_us(1_792_569_590_000_000),
                seen: vec![],
            }))
            .expect("start");
            let total = want.0 + want.1;
            let (live, missed, failed) = read_all(&mut c, total);
            assert_eq!((live, missed, failed), (want.0, want.1, None), "{failures}");
            let tries = std::fs::read_to_string(dir.join("tries")).expect("tries");
            assert_eq!(tries.lines().count(), 3, "{failures}");
            drop(c);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Memory is bounded. What did not fit is read again from the checkpoint.
    #[test]
    fn a_flood_while_catching_up_starts_again_from_the_checkpoint() {
        // 20 MB, more than is held.
        let (dir, mut c) = stand_in("flood", 2_000, 10_000);
        let (live, missed, failed) = read_all(&mut c, usize::MAX);
        let failed = failed.expect("error");
        assert!(failed.contains("reading the rest again"), "{failed}");
        assert!((500..2_000).contains(&live), "{live}");
        assert_eq!(missed, 1, "what `log show` found is sent first");
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The writer stops taking events while the disk is full, and the stream drops its own.
    #[test]
    fn a_long_pause_starts_again_from_the_checkpoint() {
        let (dir, mut c) = stand_in("pause", 1, 10);
        let (live, ..) = read_all(&mut c, 2);
        assert_eq!(live, 1);
        c.unread_for(Duration::from_secs(2));
        assert!(c.poll(10, Duration::ZERO).is_ok());
        c.unread_for(Duration::from_secs(60));
        let err = c.poll(10, Duration::ZERO).expect_err("paused").0;
        assert!(err.contains("not read for 60 s"), "{err}");
        let checkpoint = c.dedupe.checkpoint();
        c.start(Some(checkpoint)).expect("start again");
        assert!(c.poll(10, Duration::ZERO).is_ok());
        // Nor does it wait while the agent itself is suspended, most likely while it reads.
        c.nap(Duration::from_secs(4));
        let err = c.poll(10, Duration::ZERO).expect_err("suspended").0;
        assert!(err.contains("not read for 4 s"), "{err}");
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Poll until `want` events, an error or 20 seconds: live events, caught-up ones, the error.
    fn read_all(c: &mut UnifiedLog, want: usize) -> (usize, usize, Option<String>) {
        let (mut live, mut missed) = (0, 0);
        let deadline = Instant::now() + Duration::from_secs(60);
        while live + missed < want && Instant::now() < deadline {
            let batch = match c.poll(100, Duration::from_millis(500)) {
                Ok(batch) => batch,
                Err(e) => return (live, missed, Some(e.0)),
            };
            for e in &batch.events {
                match e.fields["eventMessage"].as_str() {
                    Some(m) if m.starts_with("live ") => live += 1,
                    Some(m) if m.starts_with("missed ") => missed += 1,
                    other => panic!("{other:?}"),
                }
            }
        }
        (live, missed, None)
    }

    /// A started collector with a stand-in for `log`: `stream` has `lines` events at once, and
    /// `show` one, for which it takes until `stream` has got rid of all of its own, or 5 seconds.
    fn stand_in(name: &str, lines: usize, size: usize) -> (PathBuf, UnifiedLog) {
        let body = format!(
            r#"dir="${{0%/*}}"
line() {{ echo '{{"timestamp":"2026-10-21 08:00:00.000000+0000","eventType":"logEvent","machTimestamp":'$1',"eventMessage":"'$2' {pad}"}}'; }}
if [ "$1" = stream ]; then
    # Not a loop in the shell, which on a busy machine is slower than the agent reads.
    awk -v n={lines} -v l="$(line @ live)" 'BEGIN {{ for (i = 0; i < n; i++) {{ s = l; sub(/@/, i, s); print s }} }}'
    touch "$dir/delivered"; exec sleep 60
fi
i=0; while [ ! -e "$dir/delivered" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
[ -e "$dir/delivered" ] && touch "$dir/never-blocked"
line 999999 missed
"#,
            pad = "x".repeat(size),
        );
        let (dir, log) = script(name, &body);
        let template = EventTemplate::new("t", "macos.unified", None, &BTreeMap::new());
        let mut c =
            UnifiedLog::new(template, None, LogLevel::Default).with_log(log, Duration::ZERO);
        c.start(Some(Checkpoint::MacosUnified {
            ts: crate::time::format_rfc3339_us(1_792_569_590_000_000),
            seen: vec![],
        }))
        .expect("start");
        (dir, c)
    }

    /// An executable shell script named `log` in a new directory.
    fn script(name: &str, body: &str) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wt-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let log = dir.join("log");
        std::fs::write(&log, format!("#!/bin/sh\n{body}\n")).expect("script");
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        (dir, log)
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
