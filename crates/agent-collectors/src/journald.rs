//! systemd journal, read through `journalctl -o json --follow`.
//!
//! The checkpoint is the journal cursor of the last event. A restart passes it to `--cursor`,
//! which starts with that entry, and leaves the entry out here. `--after-cursor` would do that
//! itself, but up to at least systemd 252 it leaves out the next one if that entry is gone, as it
//! is after a reboot when the journal is only kept in memory. Until a rule has had an event the
//! checkpoint is the time the rule started, written as a cursor holding only that, so the first
//! event is not missed if it comes during a restart.
//! Parsing is portable so it is tested on every OS; the collector itself is
//! Linux only.

use serde_json::{Map, Value};

use crate::{Checkpoint, MAX_LINE_BYTES};

/// Journal fields kept in `fields` (the wire contract's subset).
pub const FIELDS: &[&str] = &[
    "MESSAGE",
    "_SYSTEMD_UNIT",
    "SYSLOG_IDENTIFIER",
    // The unit that a message of systemd is about. The text may only have its description.
    "UNIT",
    // The same, from the systemd of a user.
    "USER_UNIT",
    "_PID",
    "_UID",
    "PRIORITY",
    "SYSLOG_FACILITY",
    "_TRANSPORT",
    "_COMM",
    "_EXE",
];

/// One journal entry after parsing.
#[derive(Debug, PartialEq)]
pub struct JournalEntry {
    pub cursor: String,
    pub ts_us: u64,
    pub fields: Map<String, Value>,
    /// Some of the entry's text was cut.
    pub truncated: bool,
}

/// Parse one `journalctl -o json` line. Returns `None` for anything that is not an entry with
/// a cursor and realtime timestamp.
pub fn parse_line(line: &[u8]) -> Option<JournalEntry> {
    let Value::Object(mut obj) = serde_json::from_slice(line).ok()? else {
        return None;
    };
    let cursor = match obj.remove("__CURSOR")? {
        Value::String(c) if is_valid_cursor(&c) => c,
        _ => return None,
    };
    let ts_us = match obj.get("__REALTIME_TIMESTAMP")? {
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().ok()?
        }
        _ => return None,
    };
    let mut fields = Map::new();
    let mut truncated = false;
    for &name in FIELDS {
        if let Some(value) = obj
            .remove(name)
            .and_then(|v| field_value(v, &mut truncated))
        {
            fields.insert(name.to_owned(), value);
        }
    }
    Some(JournalEntry {
        cursor,
        ts_us,
        fields,
        truncated,
    })
}

/// Parse the start of an entry whose line was too long to keep whole. `journalctl` prints the
/// cursor and time first, so closing the JSON where it was cut keeps those, the fields before
/// the cut and the start of the text that made it so long.
pub fn parse_cut_line(line: &[u8]) -> Option<JournalEntry> {
    /// An escaped surrogate pair, the longest thing the cut can split: `\ud83d\ude00`.
    const LONGEST_ESCAPE: usize = 12;
    // Usually inside a string, or a byte array (text that is not plain printable UTF-8).
    let in_value = (0..=LONGEST_ESCAPE.min(line.len())).find_map(|back| {
        let kept = &line[..line.len() - back];
        [&b"\"}"[..], b"]}"]
            .iter()
            .find_map(|end| parse_line(&[kept, end].concat()))
    });
    let mut entry = in_value.or_else(|| {
        // Otherwise inside a key: `,"` starts one, as a quote inside a string is escaped.
        let key = line.windows(2).rposition(|w| w == b",\"")?;
        parse_line(&[&line[..key], b"}"].concat())
    })?;
    entry.truncated = true;
    Some(entry)
}

/// Journal values are strings, byte arrays (non-UTF-8 data) or arrays of those when a field
/// repeats. Anything is cut to [`MAX_LINE_BYTES`], which sets `truncated`.
fn field_value(value: Value, truncated: &mut bool) -> Option<Value> {
    match value {
        Value::String(s) => Some(Value::String(cut(s, truncated))),
        Value::Array(items)
            if !items.is_empty() && items.iter().all(|v| v.as_u64().is_some_and(|n| n <= 255)) =>
        {
            *truncated |= items.len() > MAX_LINE_BYTES;
            let bytes: Vec<u8> = items
                .iter()
                .take(MAX_LINE_BYTES)
                .filter_map(Value::as_u64)
                .map(|n| n as u8)
                .collect();
            Some(Value::String(cut(
                String::from_utf8_lossy(&bytes).into_owned(),
                truncated,
            )))
        }
        Value::Array(items) => {
            let values: Vec<Value> = items
                .into_iter()
                .take(16)
                .filter_map(|v| field_value(v, truncated))
                .collect();
            (!values.is_empty()).then_some(Value::Array(values))
        }
        _ => None,
    }
}

fn cut(mut s: String, truncated: &mut bool) -> String {
    if s.len() > MAX_LINE_BYTES {
        *truncated = true;
        let mut end = MAX_LINE_BYTES;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Whether `cursor` is a syntactically valid journald cursor token (non-empty printable
/// non-whitespace ASCII, at most 1,024 bytes).
pub fn is_valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty() && cursor.len() <= 1024 && cursor.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Whether a `journalctl` exit error indicates that it rejected the saved cursor.
pub fn is_cursor_error(message: &str) -> bool {
    message.to_ascii_lowercase().contains("cursor")
}

/// A cursor for a moment rather than an entry. journald's own cursors have several fields;
/// it accepts one with only `t`, the time in hexadecimal microseconds.
pub fn time_cursor(us: u64) -> String {
    format!("t={us:x}")
}

/// Whether both are cursors of the same entry: the same number in the same sequence.
pub fn is_same_entry(a: &str, b: &str) -> bool {
    let field = |cursor: &str, name: &str| {
        let mut fields = cursor.split(';').filter_map(|f| f.split_once('='));
        fields.find(|(n, _)| *n == name).map(|(_, v)| v.to_owned())
    };
    a == b
        || ["s", "i"]
            .iter()
            .all(|name| field(a, name).is_some_and(|v| field(b, name) == Some(v)))
}

/// The time in a [`time_cursor`]; `None` for the cursor of an entry.
fn cursor_time(cursor: &str) -> Option<u64> {
    u64::from_str_radix(cursor.strip_prefix("t=")?, 16).ok()
}

/// Pick the starting cursor for `journalctl`, dropping invalid checkpoints or a cursor that
/// `journalctl` already rejected so the collector recovers to live entries instead of looping.
pub fn select_start_cursor(
    checkpoint: Option<Checkpoint>,
    rejected_cursor: Option<&str>,
    now_us: u64,
) -> (Option<String>, Option<&'static str>) {
    match checkpoint {
        // journalctl would hold back every entry until the clock got there.
        Some(Checkpoint::Journald { cursor })
            if cursor_time(&cursor).is_some_and(|t| t > now_us) =>
        {
            (
                None,
                Some("the clock was set back; starting from live journal entries"),
            )
        }
        Some(Checkpoint::Journald { cursor }) if !is_valid_cursor(&cursor) => (
            None,
            Some("ignoring invalid journal cursor checkpoint; starting from live entries"),
        ),
        Some(Checkpoint::Journald { cursor }) if rejected_cursor == Some(cursor.as_str()) => (
            None,
            Some("journalctl rejected saved cursor; starting from live entries"),
        ),
        Some(Checkpoint::Journald { cursor }) => (Some(cursor), None),
        _ => (None, None),
    }
}

/// `journalctl` arguments for a start position, match list and highest priority kept.
pub fn journalctl_args(
    cursor: Option<&str>,
    matches: &[String],
    priority_max: Option<u8>,
) -> Vec<String> {
    let mut args = vec![
        "--output=json".to_owned(),
        // Otherwise a field of 4,096 bytes or more is printed as null, and a message that long
        // would arrive without its text.
        "--all".to_owned(),
        "--follow".to_owned(),
        "--no-pager".to_owned(),
        "--quiet".to_owned(),
        format!("--output-fields={}", FIELDS.join(",")),
    ];
    match cursor {
        Some(c) => args.extend([format!("--cursor={c}"), "--no-tail".to_owned()]),
        None => args.push("--lines=0".to_owned()),
    }
    // A single level keeps it and every more severe one.
    if let Some(p) = priority_max {
        args.push(format!("--priority={p}"));
    }
    // Validated as FIELD=value by agent-config, so none can be read as an option.
    args.extend(matches.iter().cloned());
    args
}

#[cfg(target_os = "linux")]
pub use collector::Journald;

#[cfg(target_os = "linux")]
mod collector {
    use std::path::Path;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::{
        is_cursor_error, is_same_entry, journalctl_args, parse_cut_line, parse_line,
        select_start_cursor, time_cursor,
    };
    use crate::subprocess::LineProcess;
    use crate::{
        Batch, Checkpoint, Collector, CollectorError, EventTemplate, MAX_POLL_BYTES, time,
    };

    pub(super) fn journalctl_bin() -> &'static str {
        agent_config::linux::journalctl_path(&|p| Path::new(p).exists())
            .unwrap_or(agent_config::linux::JOURNALCTL)
    }

    #[derive(Debug)]
    pub struct Journald {
        template: EventTemplate,
        matches: Vec<String>,
        priority_max: Option<u8>,
        cursor: Option<String>,
        resumed_with_cursor: Option<String>,
        rejected_cursor: Option<String>,
        process: Option<LineProcess>,
    }

    impl Journald {
        pub fn new(
            template: EventTemplate,
            matches: Vec<String>,
            priority_max: Option<u8>,
        ) -> Self {
            Self {
                template,
                matches,
                priority_max,
                cursor: None,
                resumed_with_cursor: None,
                rejected_cursor: None,
                process: None,
            }
        }
    }

    impl Collector for Journald {
        fn rule_id(&self) -> &str {
            &self.template.rule_id
        }

        fn start(&mut self, checkpoint: Option<Checkpoint>) -> Result<(), CollectorError> {
            let now_us = time::now_us();
            let (cursor, warning) =
                select_start_cursor(checkpoint, self.rejected_cursor.as_deref(), now_us);
            if let Some(msg) = warning {
                log::warn!("{}: {msg}", self.template.rule_id);
            }
            self.process = None;
            let mut command = Command::new(journalctl_bin());
            command.args(journalctl_args(
                cursor.as_deref(),
                &self.matches,
                self.priority_max,
            ));
            self.process = Some(LineProcess::spawn(command)?);
            self.resumed_with_cursor = cursor.clone();
            self.cursor = Some(cursor.unwrap_or_else(|| time_cursor(now_us)));
            Ok(())
        }

        fn poll(&mut self, max_events: usize, wait: Duration) -> Result<Batch, CollectorError> {
            let process = self
                .process
                .as_mut()
                .ok_or_else(|| CollectorError("journalctl is not running".into()))?;
            let deadline = Instant::now() + wait;
            let mut events = Vec::new();
            let mut bytes = 0;
            while events.len() < max_events && bytes < MAX_POLL_BYTES {
                let line = if events.is_empty() {
                    match process.recv(deadline.saturating_duration_since(Instant::now())) {
                        Ok(line) => line,
                        Err(e) => {
                            if let Some(bad) = self.resumed_with_cursor.take()
                                && is_cursor_error(&e.0)
                            {
                                self.rejected_cursor = Some(bad);
                            }
                            return Err(e);
                        }
                    }
                } else {
                    match process.try_recv() {
                        Ok(line) => line,
                        // Return events already collected first; the next poll surfaces the exit.
                        Err(_) => break,
                    }
                };
                let Some(line) = line else { break };
                let parsed = if line.cut {
                    parse_cut_line(&line.bytes)
                } else {
                    parse_line(&line.bytes)
                };
                let Some(entry) = parsed else {
                    log::debug!(
                        "{}: skipped an unparsable journal line",
                        self.template.rule_id
                    );
                    continue;
                };
                bytes += line.bytes.len();
                // Only the first entry can be the one that was read last.
                let resumed_with = self.resumed_with_cursor.take();
                if resumed_with.is_some_and(|c| is_same_entry(&c, &entry.cursor)) {
                    continue;
                }
                self.rejected_cursor = None;
                self.cursor = Some(entry.cursor);
                let mut event = self.template.event(entry.ts_us, None, entry.fields);
                if entry.truncated {
                    event.attrs.insert("truncated".into(), true.into());
                }
                events.push(event);
            }
            let checkpoint = self
                .cursor
                .clone()
                .map(|cursor| Checkpoint::Journald { cursor });
            Ok(Batch { events, checkpoint })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_792_569_600_000_000;

    #[test]
    fn parses_entry_and_keeps_contract_fields() {
        let line = br#"{"__CURSOR":"s=abc;i=1f","__REALTIME_TIMESTAMP":"1792569600123456","__MONOTONIC_TIMESTAMP":"1","_BOOT_ID":"x","MESSAGE":"Accepted publickey for alice from 192.0.2.10","_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"sshd","_PID":"812","_UID":"0","PRIORITY":"6","_TRANSPORT":"syslog","_COMM":"sshd","_EXE":"/usr/sbin/sshd","_HOSTNAME":"web-01"}"#;
        let entry = parse_line(line).expect("entry");
        assert_eq!(entry.cursor, "s=abc;i=1f");
        assert_eq!(entry.ts_us, 1_792_569_600_123_456);
        assert_eq!(
            entry.fields["MESSAGE"],
            "Accepted publickey for alice from 192.0.2.10"
        );
        assert_eq!(entry.fields["_SYSTEMD_UNIT"], "ssh.service");
        assert!(!entry.fields.contains_key("_HOSTNAME"));
        assert!(!entry.fields.contains_key("_BOOT_ID"));
    }

    #[test]
    fn binary_and_repeated_fields() {
        let line = br#"{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1","MESSAGE":[104,105,255],"_COMM":["a","b"],"SYSLOG_IDENTIFIER":[]}"#;
        let entry = parse_line(line).expect("entry");
        assert_eq!(entry.fields["MESSAGE"], "hi\u{fffd}");
        assert_eq!(entry.fields["_COMM"], serde_json::json!(["a", "b"]));
        assert!(!entry.fields.contains_key("SYSLOG_IDENTIFIER"));
    }

    #[test]
    fn hostile_lines_are_skipped_or_bounded() {
        for line in [
            &b""[..],
            b"not json",
            b"[]",
            b"{}",
            br#"{"__CURSOR":"c"}"#,
            br#"{"__CURSOR":"c","__REALTIME_TIMESTAMP":"-1"}"#,
            br#"{"__CURSOR":"c","__REALTIME_TIMESTAMP":"+1"}"#,
            br#"{"__CURSOR":"c","__REALTIME_TIMESTAMP":1}"#,
            br#"{"__CURSOR":1,"__REALTIME_TIMESTAMP":"1"}"#,
            br#"{"__CURSOR":"","__REALTIME_TIMESTAMP":"1"}"#,
        ] {
            assert_eq!(parse_line(line), None, "{}", String::from_utf8_lossy(line));
        }

        let big = format!(
            r#"{{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1","MESSAGE":"{}","PRIORITY":{{"x":1}},"_PID":[1,2,300]}}"#,
            "é".repeat(MAX_LINE_BYTES)
        );
        let entry = parse_line(big.as_bytes()).expect("entry");
        let msg = entry.fields["MESSAGE"].as_str().expect("str");
        assert!(msg.len() <= MAX_LINE_BYTES);
        assert!(!entry.fields.contains_key("PRIORITY"));
        assert!(!entry.fields.contains_key("_PID"));
    }

    #[test]
    fn cut_text_is_marked_truncated() {
        let line = |message: &str| {
            format!(r#"{{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1","MESSAGE":{message}}}"#)
        };
        let whole = format!("\"{}\"", "x".repeat(MAX_LINE_BYTES));
        assert!(
            !parse_line(line(&whole).as_bytes())
                .expect("entry")
                .truncated
        );
        let long = format!("\"{}\"", "x".repeat(MAX_LINE_BYTES + 1));
        assert!(parse_line(line(&long).as_bytes()).expect("entry").truncated);
        let bytes = format!("[{}27]", "27,".repeat(MAX_LINE_BYTES));
        assert!(
            parse_line(line(&bytes).as_bytes())
                .expect("entry")
                .truncated
        );
    }

    #[test]
    fn an_entry_cut_at_the_line_limit_keeps_what_was_read() {
        let entry = r#"{"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"7","_COMM":"sudo","_X":[104,105,255],"MESSAGE":"a\"b\\ \u00e9\ud83d\ude00 caf\u00e9 é end","_UID":"0"}"#.as_bytes();
        assert!(parse_line(entry).is_some());
        // Cut anywhere after the header: inside a string, an escape, a character, a byte array,
        // a key or between fields.
        let header = entry
            .windows(7)
            .position(|w| w == b"\"_COMM\"")
            .expect("header");
        for end in header..entry.len() {
            let cut = &entry[..end];
            assert_eq!(parse_line(cut), None, "{end}");
            let got = parse_cut_line(cut)
                .unwrap_or_else(|| panic!("lost {:?}", String::from_utf8_lossy(cut)));
            assert_eq!((got.cursor.as_str(), got.ts_us), ("s=1;i=2", 7));
            assert!(got.truncated);
        }
        let inside = entry.windows(3).position(|w| w == b"end").expect("end");
        let got = parse_cut_line(&entry[..inside]).expect("entry");
        assert_eq!(got.fields["_COMM"], "sudo");
        assert_eq!(
            got.fields["MESSAGE"],
            "a\"b\\ \u{e9}\u{1f600} caf\u{e9} \u{e9} "
        );
        assert_eq!(parse_cut_line(b"{\"__CURSOR\":\"s=1"), None);
        assert_eq!(parse_cut_line(b""), None);
    }

    #[test]
    fn args_resume_after_cursor() {
        let args = journalctl_args(
            Some("s=1;i=2"),
            &["_SYSTEMD_UNIT=ssh.service".to_owned()],
            Some(4),
        );
        assert!(args.contains(&"--priority=4".to_owned()));
        assert!(args.contains(&"--cursor=s=1;i=2".to_owned()));
        assert!(!args.contains(&"--lines=0".to_owned()));
        assert_eq!(
            args.last().map(String::as_str),
            Some("_SYSTEMD_UNIT=ssh.service")
        );
        // `--follow` alone shows only the last 10 entries.
        assert!(args.contains(&"--no-tail".to_owned()));
        let args = journalctl_args(Some("t=65e5a3c8f2a40"), &[], None);
        assert!(args.contains(&"--cursor=t=65e5a3c8f2a40".to_owned()));
        let args = journalctl_args(None, &[], None);
        assert!(!args.contains(&"--no-tail".to_owned()));
        assert!(args.contains(&"--lines=0".to_owned()));
        assert!(!args.iter().any(|a| a.starts_with("--priority")));
        assert!(args.contains(&"--output=json".to_owned()));
        // Without it journalctl prints null for any field of 4,096 bytes or more.
        assert!(args.contains(&"--all".to_owned()));
    }

    #[test]
    fn the_entry_of_a_cursor_is_recognised() {
        let last = "s=abc;i=1f;b=2;m=3;t=4;x=5";
        assert!(is_same_entry(last, last));
        assert!(is_same_entry(last, "s=abc;i=1f;b=2;m=3;t=9;x=5"));
        for other in [
            "s=abc;i=20;b=2;m=4;t=5;x=6",
            "s=def;i=1f;b=2;m=3;t=4;x=5",
            "t=4",
        ] {
            assert!(!is_same_entry(last, other), "{other}");
            assert!(!is_same_entry(other, last), "{other}");
        }
        // Neither has the fields: not the same just for that.
        assert!(!is_same_entry("t=4", "t=5"));
    }

    #[test]
    fn validates_cursors_and_recovers_from_bad_or_rejected_checkpoints() {
        assert!(is_valid_cursor("s=abc;i=1f;b=deadbeef;m=10;t=20;x=30"));
        assert!(!is_valid_cursor(""));
        assert!(!is_valid_cursor("s=1\ni=2"));
        assert!(!is_valid_cursor("s=1 i=2"));
        assert!(!is_valid_cursor(&"a".repeat(1025)));

        assert!(is_cursor_error(
            "/usr/bin/journalctl exited (exit status: 1): Failed to parse cursor: Invalid argument"
        ));
        assert!(is_cursor_error("Failed to seek to CURSOR"));
        assert!(!is_cursor_error(
            "/usr/bin/journalctl exited (exit status: 1): Permission denied"
        ));

        // Corrupt control-character checkpoint is ignored immediately.
        let bad = Checkpoint::Journald {
            cursor: "bad\ncursor".into(),
        };
        let (cur, warn) = select_start_cursor(Some(bad), None, NOW);
        assert_eq!(cur, None);
        assert!(warn.is_some());

        // A time is used only while it is in the past.
        let since = |us| Checkpoint::Journald {
            cursor: time_cursor(us),
        };
        assert!(is_valid_cursor(&time_cursor(NOW)));
        assert_eq!(
            select_start_cursor(Some(since(NOW - 1)), None, NOW),
            (Some(time_cursor(NOW - 1)), None)
        );
        let (cur, warn) = select_start_cursor(Some(since(NOW + 1)), None, NOW);
        assert_eq!(cur, None);
        assert!(warn.is_some());
        assert_eq!(cursor_time("s=abc;i=1f;b=2;m=3;t=4;x=5"), None);

        // A syntactically valid cursor that journalctl previously rejected falls back to live.
        let rejected = Checkpoint::Journald {
            cursor: "s=bad;i=zzz".into(),
        };
        assert_eq!(
            select_start_cursor(Some(rejected.clone()), None, NOW),
            (Some("s=bad;i=zzz".into()), None)
        );
        let (cur, warn) = select_start_cursor(Some(rejected), Some("s=bad;i=zzz"), NOW);
        assert_eq!(cur, None);
        assert!(warn.is_some());
    }
}

/// Runs the real `journalctl`; skipped where the journal is not readable.
#[cfg(all(test, target_os = "linux"))]
mod os_tests {
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{Journald, collector::journalctl_bin};
    use crate::{Checkpoint, Collector, EventTemplate};

    fn journal_readable() -> bool {
        Command::new(journalctl_bin())
            .args(["--lines=1", "--quiet"])
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn send(identifier: &str, message: &str) {
        let mut child = Command::new("systemd-cat")
            .args(["-t", identifier])
            .stdin(Stdio::piped())
            .spawn()
            .expect("systemd-cat");
        if let Some(stdin) = child.stdin.as_mut() {
            writeln!(stdin, "{message}").expect("write");
        }
        child.wait().expect("wait");
    }

    fn collect(c: &mut Journald, want: usize, secs: u64) -> (Vec<String>, Option<Checkpoint>) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let (mut got, mut cp) = (Vec::new(), None);
        while Instant::now() < deadline && got.len() < want {
            let batch = c.poll(100, Duration::from_millis(500)).expect("poll");
            got.extend(
                batch
                    .events
                    .iter()
                    .filter_map(|e| e.fields.get("MESSAGE")?.as_str().map(str::to_owned)),
            );
            cp = batch.checkpoint.or(cp);
        }
        (got, cp)
    }

    #[test]
    fn follows_and_resumes_after_cursor() {
        if !journal_readable() {
            eprintln!("journal not readable here; skipping");
            return;
        }
        let ident = format!("wt-test-{}", std::process::id());
        let template = EventTemplate::new("j", "journald", None, &BTreeMap::new());
        let matches = vec![format!("SYSLOG_IDENTIFIER={ident}")];
        let mut c = Journald::new(template.clone(), matches.clone(), None);
        c.start(None).expect("start");
        std::thread::sleep(Duration::from_secs(1));
        send(&ident, "one");
        let (got, cp) = collect(&mut c, 1, 20);
        assert_eq!(got, ["one"]);
        drop(c);

        // More than the 10 entries `journalctl --follow` shows by default.
        let missed: Vec<String> = (0..15).map(|i| format!("while stopped {i}")).collect();
        for m in &missed {
            send(&ident, m);
        }
        let mut c = Journald::new(template, matches, None);
        c.start(cp).expect("restart");
        let (got, _) = collect(&mut c, missed.len() + 1, 5);
        assert_eq!(got, missed);
    }

    /// The first event of a rule may come while the agent is stopped.
    #[test]
    fn a_rule_without_events_yet_resumes_from_when_it_started() {
        if !journal_readable() {
            eprintln!("journal not readable here; skipping");
            return;
        }
        let ident = format!("wt-quiet-{}", std::process::id());
        let template = EventTemplate::new("j", "journald", None, &BTreeMap::new());
        let matches = vec![format!("SYSLOG_IDENTIFIER={ident}")];
        send(&ident, "before the rule");
        std::thread::sleep(Duration::from_secs(1));
        let mut c = Journald::new(template.clone(), matches.clone(), None);
        c.start(None).expect("start");
        let batch = c.poll(100, Duration::from_millis(500)).expect("poll");
        assert!(batch.events.is_empty());
        let cp = batch.checkpoint;
        assert!(cp.is_some());
        drop(c);

        send(&ident, "first");
        send(&ident, "second");
        let mut c = Journald::new(template, matches, None);
        c.start(cp).expect("restart");
        let (got, _) = collect(&mut c, 3, 5);
        assert_eq!(got, ["first", "second"]);
    }

    /// The entry read last may be gone, as after a reboot with a journal kept in memory. Here it is
    /// one that the rule does not match, which `journalctl` cannot find either.
    #[test]
    fn nothing_is_skipped_if_the_last_entry_is_gone() {
        if !journal_readable() {
            eprintln!("journal not readable here; skipping");
            return;
        }
        let ident = format!("wt-gone-{}", std::process::id());
        let template = EventTemplate::new("j", "journald", None, &BTreeMap::new());
        let rule = |ident: &str| {
            let matches = vec![format!("SYSLOG_IDENTIFIER={ident}")];
            Journald::new(template.clone(), matches, None)
        };
        let other = format!("{ident}-other");
        let mut c = rule(&other);
        c.start(None).expect("start");
        std::thread::sleep(Duration::from_secs(1));
        send(&other, "gone");
        let (got, cp) = collect(&mut c, 1, 20);
        assert_eq!(got, ["gone"]);
        drop(c);

        send(&ident, "first");
        send(&ident, "second");
        let mut c = rule(&ident);
        c.start(cp).expect("restart");
        let (got, _) = collect(&mut c, 3, 5);
        assert_eq!(got, ["first", "second"]);
    }

    #[test]
    fn long_messages_arrive_whole() {
        if !journal_readable() {
            eprintln!("journal not readable here; skipping");
            return;
        }
        let ident = format!("wt-long-{}", std::process::id());
        let template = EventTemplate::new("j", "journald", None, &BTreeMap::new());
        let mut c = Journald::new(template, vec![format!("SYSLOG_IDENTIFIER={ident}")], None);
        c.start(None).expect("start");
        std::thread::sleep(Duration::from_secs(1));
        let long = "m".repeat(10_000);
        send(&ident, &long);
        let (got, _) = collect(&mut c, 1, 20);
        assert_eq!(got, [long]);
    }

    #[test]
    fn recovers_from_rejected_cursor() {
        if !journal_readable() {
            eprintln!("journal not readable here; skipping");
            return;
        }
        let ident = format!("wt-bad-cursor-{}", std::process::id());
        let template = EventTemplate::new("j", "journald", None, &BTreeMap::new());
        let matches = vec![format!("SYSLOG_IDENTIFIER={ident}")];
        let bad = Some(Checkpoint::Journald {
            cursor: "not-a-valid-systemd-cursor".into(),
        });
        let mut c = Journald::new(template, matches, None);
        c.start(bad.clone()).expect("start with bad cursor");
        let err = c
            .poll(100, Duration::from_secs(5))
            .expect_err("journalctl should reject bad cursor");
        assert!(super::is_cursor_error(&err.0), "{err}");

        // Restarting with the same rejected checkpoint falls back to live entries.
        c.start(bad).expect("restart after rejection");
        std::thread::sleep(Duration::from_secs(1));
        send(&ident, "recovered");
        let (got, cp) = collect(&mut c, 1, 20);
        assert_eq!(got, ["recovered"]);
        assert!(cp.is_some());
    }
}
