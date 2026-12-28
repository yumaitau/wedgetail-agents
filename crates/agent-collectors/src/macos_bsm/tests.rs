//! Fixtures in `presets/macos/fixtures/bsm`: `trail.bsm` is a hand-built trail of ten records
//! (fictional users, hosts and addresses): failed authentication, sudo with a wrong password,
//! sudo success with its command line, an OpenSSH login, a loginwindow login and logout, a
//! user created, an `execve`, a file read (class `fr`) and an event number missing from the
//! event table. `praudit.xml` is `praudit -x -r trail.bsm` from macOS 26.6; the macOS tests
//! run the real `praudit` again and compare. `audit_event` is a subset of the macOS file.

use serde_json::{Value, json};

use super::*;

const TRAIL: &[u8] = include_bytes!("../../../../presets/macos/fixtures/bsm/trail.bsm");
const XML: &str = include_str!("../../../../presets/macos/fixtures/bsm/praudit.xml");
const AUDIT_EVENT: &str = include_str!("../../../../presets/macos/fixtures/bsm/audit_event");

fn preset() -> EventFilter {
    EventFilter {
        classes: ["lo", "aa", "ad", "ex"].map(String::from).to_vec(),
        exclude: vec!["AUE_MAC_SYSCALL".into()],
    }
}

fn all(_: u32) -> bool {
    true
}

#[test]
fn frames_whole_records() {
    let f = frame_records(TRAIL, usize::MAX, all);
    assert_eq!(f.records, 10);
    assert_eq!((f.consumed, f.skipped), (TRAIL.len(), 0));
    assert_eq!(f.data, TRAIL);
    // The cap stops at a record boundary.
    let f = frame_records(TRAIL, 3, all);
    assert_eq!(f.records, 3);
    assert_eq!(f.consumed, f.data.len());
    assert_eq!(
        frame_records(&TRAIL[f.consumed..], usize::MAX, all).records,
        7
    );
}

#[test]
fn frames_only_wanted_events() {
    let f = frame_records(TRAIL, usize::MAX, |e| e == 45028);
    assert_eq!((f.records, f.filtered, f.consumed), (2, 8, TRAIL.len()));
    let table = EventTable::parse(AUDIT_EVENT);
    let preset = preset();
    let kept: Vec<bool> = [45028, 23, 72, 65000]
        .iter()
        .map(|&e| table.keeps(e, &preset))
        .collect();
    assert_eq!(kept, [true, true, false, false]);
    let no_sudo = EventFilter {
        exclude: vec!["AUE_sudo".into()],
        ..EventFilter::default()
    };
    assert!(!table.keeps(45028, &no_sudo));
    assert!(table.keeps(65000, &no_sudo));
}

#[test]
fn partial_record_waits_for_the_rest() {
    let whole = frame_records(TRAIL, usize::MAX, all);
    let first = frame_records(TRAIL, 1, all).consumed;
    for cut in [1, 3, 5, first - 1] {
        let f = frame_records(&TRAIL[..cut], usize::MAX, all);
        assert_eq!(
            (f.records, f.consumed, f.skipped),
            (0, 0, 0),
            "cut at {cut}"
        );
    }
    let f = frame_records(&TRAIL[..TRAIL.len() - 2], usize::MAX, all);
    assert_eq!(f.records, 9);
    assert!(f.consumed < whole.consumed);
    assert_eq!(f.skipped, 0);
}

#[test]
fn garbage_is_skipped_to_the_next_record() {
    let mut buf = b"\x00\x99junk\x14\x00\x00\x00\x02".to_vec();
    let junk = buf.len();
    buf.extend_from_slice(TRAIL);
    let f = frame_records(&buf, usize::MAX, all);
    assert_eq!((f.records, f.skipped, f.consumed), (10, junk, buf.len()));
    assert_eq!(f.data, TRAIL);

    // A header whose trailer does not match is not a record.
    let first = frame_records(TRAIL, 1, all).consumed;
    let mut bad = TRAIL.to_vec();
    bad[first - 1] ^= 0xff;
    let f = frame_records(&bad, usize::MAX, all);
    assert_eq!(f.records, 9);
    assert_eq!(f.skipped, first);

    // An absurd length is not waited for, nor one longer than a record can be but shorter
    // than the collector's read.
    let f = frame_records(b"\x14\xff\xff\xff\xff\x0b\x00\x00", usize::MAX, all);
    assert_eq!((f.records, f.skipped, f.consumed), (0, 8, 8));
    let mut buf = vec![0x14];
    buf.extend_from_slice(&(300u32 * 1024).to_be_bytes());
    buf.extend_from_slice(TRAIL);
    let f = frame_records(&buf, usize::MAX, all);
    assert_eq!((f.records, f.skipped), (10, 5));
}

#[test]
fn trail_names() {
    assert_eq!(
        trail_start("20261021080000.not_terminated"),
        Some("20261021080000")
    );
    assert_eq!(
        trail_start("20261021080000.20261021090000"),
        Some("20261021080000")
    );
    for other in [
        "current",
        "crash.20261021080000",
        "2026.not_terminated",
        "x.y",
        "",
    ] {
        assert_eq!(trail_start(other), None, "{other}");
    }
    let names: Vec<String> = [
        "current",
        "20261021100000.not_terminated",
        "20261021080000.20261021090000",
        "20261021090000.20261021100000",
    ]
    .map(String::from)
    .to_vec();
    assert_eq!(
        next_trail(&names, "20261021080000"),
        Some("20261021090000.20261021100000")
    );
    assert_eq!(
        next_trail(&names, "20261021090000"),
        Some("20261021100000.not_terminated")
    );
    assert_eq!(next_trail(&names, "20261021100000"), None);
}

#[test]
fn event_table() {
    let t = EventTable::parse(AUDIT_EVENT);
    assert_eq!(t.len(), AUDIT_EVENT.lines().count());
    assert_eq!(
        t.0[&23],
        ("AUE_EXECVE".to_owned(), vec!["pc".into(), "ex".into()])
    );
    let t = EventTable::parse("# comment\n\nx:AUE_x:x:lo\n1:AUE_short\n2:AUE_two:two(2):lo, aa\n");
    assert_eq!(t.len(), 1);
    assert_eq!(t.0[&2].1, ["lo", "aa"]);
}

#[test]
fn converts_praudit_xml() {
    let table = EventTable::parse(AUDIT_EVENT);
    let parsed = parse_praudit(XML, &table, &preset());
    assert_eq!(parsed.errors, 0);
    // The file read (`fr`) and the unknown event are outside lo, aa, ad and ex.
    assert_eq!(parsed.filtered, 2);
    let events: Vec<&str> = parsed
        .records
        .iter()
        .map(|r| r.fields["event"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(
        events,
        [
            "AUE_auth_user",
            "AUE_sudo",
            "AUE_sudo",
            "AUE_openssh",
            "AUE_lw_login",
            "AUE_logout",
            "AUE_create_user",
            "AUE_EXECVE"
        ]
    );
    let failed = &parsed.records[0];
    assert_eq!(failed.ts_us, 1_792_569_601_120_000);
    assert_eq!(
        Value::Object(failed.fields.clone()),
        json!({
            "event": "AUE_auth_user",
            "event_id": 45023,
            "classes": ["aa"],
            "modifier": 0,
            "subject": {"audit_uid": "-1", "uid": "0", "gid": "20", "ruid": "0", "rgid": "20",
                        "pid": "412", "sid": "100004", "tid": "0 0.0.0.0"},
            "text": ["Verify password for record type Users 'alice' node '/Local/Default'"],
            "return": {"errval": "255", "retval": "5000"}
        })
    );
    let sudo = &parsed.records[2].fields;
    assert_eq!(sudo["exec_args"], json!(["sudo", "/usr/bin/whoami"]));
    let ssh = &parsed.records[3].fields;
    assert_eq!(ssh["subject"]["tid"], "52113 192.0.2.10");
    let exec = &parsed.records[7].fields;
    assert_eq!(exec["path"], json!(["/bin/sh"]));
    assert_eq!(exec["attribute"][0]["mode"], "100755");
    assert_eq!(exec["classes"], json!(["pc", "ex"]));

    // No class filter: everything, and unknown events by number.
    let all = parse_praudit(XML, &table, &EventFilter::default());
    assert_eq!((all.records.len(), all.filtered), (10, 0));
    assert_eq!(all.records[9].fields["event"], "65000");
    assert_eq!(all.records[9].fields["classes"], json!([]));
}

fn doc(records: &str) -> String {
    format!("<?xml version='1.0' encoding='UTF-8'?>\n<audit>\n{records}\n</audit>\n")
}

const HEAD: &str =
    r#"<record version="11" event="45028" modifier="0" time="1792569600" msec="5" >"#;

#[test]
fn hostile_xml() {
    let table = EventTable::parse(AUDIT_EVENT);
    // Escaped markup, control characters and lossy-decoded bytes stay text.
    let xml = doc(&format!(
        "{HEAD}<text>a&lt;/text&gt;&lt;/record&gt; &amp;amp; &#x41; &bogus; \u{1}\u{fffd}\nend</text></record>"
    ));
    let p = parse_praudit(&xml, &table, &EventFilter::default());
    assert_eq!((p.records.len(), p.errors), (1, 0));
    assert_eq!(
        p.records[0].fields["text"],
        json!(["a</text></record> &amp; A  \u{1}\u{fffd}\nend"])
    );

    // praudit leaves a record it cannot decode unclosed and goes on with the next one.
    let xml = doc(&format!(
        "{HEAD}<text>1</text></record>\n{HEAD}<text>2</text>\n{HEAD}\n{HEAD}<text>4</text></record>\n{HEAD}<exec_args><arg>5"
    ));
    let p = parse_praudit(&xml, &table, &EventFilter::default());
    let got: Vec<_> = p
        .records
        .iter()
        .map(|r| (r.fields.get("text").cloned(), r.truncated))
        .collect();
    let text = |s: &str| Some(json!([s]));
    assert_eq!(
        got,
        [
            (text("1"), false),
            (text("2"), true),
            (None, true),
            (text("4"), false),
            (None, true),
        ]
    );
    assert_eq!(p.records[4].fields["exec_args"], json!(["5\n"]));
    assert_eq!(p.errors, 0);

    // No time, a bad time, leading '+', no event: counted, not sent.
    let xml = doc(concat!(
        r#"<record version="11" event="45028" modifier="0" ><text>x</text></record>"#,
        r#"<record version="11" event="45028" time="soon" ></record>"#,
        r#"<record version="11" event="45028" time="+1" ></record>"#,
        r#"<record version="11" event="+45028" time="1" ></record>"#,
        r#"<record version="11" time="1" ></record>"#,
    ));
    let p = parse_praudit(&xml, &table, &EventFilter::default());
    assert_eq!((p.records.len(), p.errors), (0, 5));

    // Environment variables: names only, values never leave the host.
    let xml = doc(&format!(
        "{HEAD}<exec_env><env>AWS_SECRET_ACCESS_KEY=abc123</env><env>PATH=/usr/bin</env><env>BARE</env></exec_env></record>"
    ));
    let p = parse_praudit(&xml, &table, &EventFilter::default());
    assert_eq!(
        p.records[0].fields["exec_env"],
        json!(["AWS_SECRET_ACCESS_KEY", "PATH", "BARE"])
    );

    // DOCTYPE (entity expansion) is refused.
    let p = parse_praudit(
        "<?xml version='1.0'?><!DOCTYPE a [<!ENTITY x 'y'>]><audit></audit>",
        &table,
        &EventFilter::default(),
    );
    assert_eq!((p.records.len(), p.errors), (0, 1));

    // Extreme timestamp does not overflow when adding milliseconds.
    let xml = doc(
        r#"<record version="11" event="45028" modifier="0" time="18446744073709551615" msec="5"><text>ok</text></record>"#,
    );
    let p = parse_praudit(&xml, &table, &EventFilter::default());
    assert_eq!((p.records.len(), p.errors), (1, 0));
    assert_eq!(p.records[0].ts_us, u64::MAX);

    // Not XML at all, and empty output.
    for junk in ["", "garbage", "<audit><record", "</audit></audit>"] {
        assert!(
            parse_praudit(junk, &table, &EventFilter::default())
                .records
                .is_empty(),
            "{junk}"
        );
    }
}

#[test]
fn huge_records_are_cut_not_dropped() {
    let table = EventTable::parse(AUDIT_EVENT);
    let arg = "x".repeat(1000);
    let args: String = (0..5000).map(|_| format!("<arg>{arg}</arg>")).collect();
    let texts: String = (0..400).map(|i| format!("<text>t{i}</text>")).collect();
    let xml = doc(&format!(
        "{HEAD}<exec_args>{args}</exec_args>{texts}<text>{}</text></record>",
        "y".repeat(MAX_LINE_BYTES * 3)
    ));
    let p = parse_praudit(&xml, &table, &EventFilter::default());
    assert_eq!(p.records.len(), 1);
    let r = &p.records[0];
    assert!(r.truncated);
    let size = serde_json::to_vec(&r.fields).map(|v| v.len()).unwrap_or(0);
    assert!(size < 200 * 1024, "{size} bytes");
    assert!(
        r.fields["exec_args"]
            .as_array()
            .is_some_and(|a| a.len() <= MAX_ARGS)
    );
    assert!(
        r.fields["text"]
            .as_array()
            .is_some_and(|a| a.len() < MAX_TOKENS)
    );

    // Many records in one document are fine.
    let many: String = (0..20_000)
        .map(|_| format!("{HEAD}<text>x</text></record>\n"))
        .collect();
    let p = parse_praudit(&doc(&many), &table, &preset());
    assert_eq!((p.records.len(), p.errors), (20_000, 0));
}

#[test]
fn dropped_tokens_and_args_do_not_corrupt_kept_tokens_or_leak_env_values() {
    let table = EventTable::parse(AUDIT_EVENT);

    // 255 <text> tokens + 1 <exec_args> fills MAX_TOKENS (256). Token #257 is <exec_env> with a
    // secret value, followed by another <text>: neither may bleed into <exec_args> or <text>.
    let filler: String = (0..MAX_TOKENS - 1)
        .map(|i| format!("<text>t{i}</text>"))
        .collect();
    let xml = doc(&format!(
        "{HEAD}{filler}<exec_args><arg>sudo</arg></exec_args><exec_env><env>AWS_SECRET_ACCESS_KEY=hunter2</env></exec_env><text>overflow-text</text></record>"
    ));
    let p = parse_praudit(&xml, &table, &EventFilter::default());
    assert_eq!((p.records.len(), p.errors), (1, 0));
    let r = &p.records[0];
    assert!(r.truncated);
    assert_eq!(r.fields["exec_args"], json!(["sudo"]));
    assert!(!r.fields.contains_key("exec_env"));
    let serialised = serde_json::to_string(&r.fields).expect("json");
    assert!(!serialised.contains("hunter2"), "{serialised}");
    assert!(!serialised.contains("overflow-text"), "{serialised}");

    // Token #256 is <text>last-kept</text> and token #257 is <text>must-not-append</text>.
    let filler: String = (0..MAX_TOKENS - 1)
        .map(|i| format!("<text>t{i}</text>"))
        .collect();
    let xml = doc(&format!(
        "{HEAD}{filler}<text>last-kept</text><text>must-not-append</text></record>"
    ));
    let p = parse_praudit(&xml, &table, &EventFilter::default());
    let texts = p.records[0].fields["text"].as_array().expect("texts");
    assert_eq!(texts.len(), MAX_TOKENS);
    assert_eq!(texts[MAX_TOKENS - 1], "last-kept");

    // Over MAX_ARGS: extra <arg> elements must not concatenate onto arg #1024.
    let args: String = (0..MAX_ARGS + 5)
        .map(|i| format!("<arg>a{i}</arg>"))
        .collect();
    let xml = doc(&format!("{HEAD}<exec_args>{args}</exec_args></record>"));
    let p = parse_praudit(&xml, &table, &EventFilter::default());
    assert!(p.records[0].truncated);
    let kept = p.records[0].fields["exec_args"].as_array().expect("args");
    assert_eq!(kept.len(), MAX_ARGS);
    assert_eq!(kept[MAX_ARGS - 1], format!("a{}", MAX_ARGS - 1));
}

/// The agent starting `praudit` must not become an event whose conversion starts it again.
#[test]
fn own_runs_of_praudit_are_recognised() {
    let start = |pid: &str, path: &str| {
        let Value::Object(fields) = json!({
            "event": "AUE_POSIX_SPAWN",
            "path": [path, path],
            "subject": {"uid": "0", "pid": pid}
        }) else {
            unreachable!()
        };
        fields
    };
    assert!(starts_praudit(&start("812", PRAUDIT), &[812, 0]));
    assert!(starts_praudit(&start("813", PRAUDIT), &[812, 813]));
    // Someone else's, or the agent starting something else, is kept.
    assert!(!starts_praudit(&start("900", PRAUDIT), &[812, 813]));
    assert!(!starts_praudit(&start("812", "/usr/bin/log"), &[812, 813]));
    assert!(!starts_praudit(&Map::new(), &[812, 0]));
}

/// Runs the real `praudit` and, through the collector, a trail directory with rotation.
#[cfg(target_os = "macos")]
mod os_tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::{Checkpoint, Collector, EventTemplate};

    fn praudit(data: &[u8]) -> String {
        let mut child = Command::new("/usr/sbin/praudit")
            .args(["-x", "-r"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("praudit");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(data)
            .expect("write");
        let out = child.wait_with_output().expect("output");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn real_praudit_matches_the_fixture() {
        let table = EventTable::parse(AUDIT_EVENT);
        let fixture = parse_praudit(XML, &table, &EventFilter::default());
        let live = parse_praudit(&praudit(TRAIL), &table, &EventFilter::default());
        assert_eq!(live.errors, 0);
        assert_eq!(live.records, fixture.records);
    }

    fn records(range: std::ops::Range<usize>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = TRAIL;
        for i in 0..10 {
            let f = frame_records(rest, 1, all);
            if range.contains(&i) {
                out.extend_from_slice(&f.data);
            }
            rest = &rest[f.consumed..];
        }
        out
    }

    /// Such as one with a token that is longer than what is left of the record.
    #[test]
    fn a_record_praudit_cannot_decode_does_not_hide_the_ones_after_it() {
        let table = EventTable::parse(AUDIT_EVENT);
        let whole = parse_praudit(&praudit(TRAIL), &table, &EventFilter::default());
        for damaged in 0..10 {
            let mut trail = records(0..damaged);
            // The first token comes after the header, which is 18 bytes long.
            let token = trail.len() + 18;
            trail.extend(records(damaged..10));
            // A text token (0x28) of 65,535 bytes.
            trail[token..token + 3].copy_from_slice(&[0x28, 0xff, 0xff]);
            let got = parse_praudit(&praudit(&trail), &table, &EventFilter::default());
            assert_eq!(got.records.len(), 10, "damaged {damaged}");
            for (i, (got, want)) in got.records.iter().zip(&whole.records).enumerate() {
                if i == damaged {
                    assert!(got.truncated);
                    assert_eq!(got.ts_us, want.ts_us);
                    assert_eq!(got.fields["event"], want.fields["event"]);
                } else {
                    assert_eq!(got, want, "damaged {damaged}, record {i}");
                }
            }
        }
    }

    fn append(path: &Path, data: &[u8]) {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open")
            .write_all(data)
            .expect("append");
    }

    fn link(dir: &Path, target: &str) {
        let current = dir.join("current");
        let _ = fs::remove_file(&current);
        std::os::unix::fs::symlink(dir.join(target), current).expect("symlink");
    }

    fn drain(c: &mut BsmTrail) -> (Vec<u64>, Option<Checkpoint>) {
        let mut ids = Vec::new();
        let mut checkpoint = None;
        for _ in 0..4 {
            let batch = c.poll(100, Duration::from_millis(100)).expect("poll");
            ids.extend(
                batch
                    .events
                    .iter()
                    .filter_map(|e| e.fields["event_id"].as_u64()),
            );
            checkpoint = batch.checkpoint.or(checkpoint);
        }
        (ids, checkpoint)
    }

    #[test]
    fn follows_the_trail_across_restart_and_rotation() {
        let dir = std::env::temp_dir().join(format!("wt-bsm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let events = dir.join("audit_event");
        fs::write(&events, AUDIT_EVENT).expect("events");
        let first = dir.join("20261021080000.not_terminated");
        append(&first, &records(0..2));
        link(&dir, "20261021080000.not_terminated");

        let template = EventTemplate::new("macos-audit.trail", "macos.bsm", None, &BTreeMap::new());
        let new = || {
            BsmTrail::with_paths(template.clone(), preset(), dir.clone(), events.clone())
                .with_run_interval(Duration::ZERO)
        };
        // No checkpoint: starts at the end, so the two existing records are not sent.
        let mut c = new();
        c.start(None).expect("start");
        assert!(drain(&mut c).0.is_empty());
        append(&first, &records(2..4));
        let (ids, checkpoint) = drain(&mut c);
        assert_eq!(ids, [45028, 32800]);
        drop(c);

        // While stopped: more records, then auditd rotates twice.
        append(&first, &records(4..5));
        fs::rename(&first, dir.join("20261021080000.20261021090000")).expect("rename");
        let second = dir.join("20261021090000.not_terminated");
        append(&second, &records(5..7));
        fs::rename(&second, dir.join("20261021090000.20261021100000")).expect("rename");
        append(&dir.join("20261021100000.not_terminated"), &records(7..10));
        link(&dir, "20261021100000.not_terminated");

        // The Mac restarted too, and the volume came up with another device number.
        let Some(Checkpoint::File { mut files, .. }) = checkpoint else {
            panic!("no checkpoint")
        };
        files.values_mut().for_each(|p| p.dev ^= 1);
        let mut c = new();
        c.start(Some(Checkpoint::File {
            files,
            rotated: Vec::new(),
            paths: None,
            audit_events: Vec::new(),
        }))
        .expect("restart");
        let (ids, checkpoint) = drain(&mut c);
        // The rest of the old trail, the whole middle one, then the current one (the file
        // read and the unknown event are filtered out).
        assert_eq!(ids, [45021, 6153, 6207, 23]);
        match checkpoint {
            Some(Checkpoint::File { files, .. }) => {
                let (path, pos) = files.into_iter().next().expect("position");
                assert!(path.ends_with("20261021100000.not_terminated"), "{path:?}");
                assert_eq!(pos.offset, records(7..10).len() as u64);
            }
            other => panic!("checkpoint {other:?}"),
        }

        // Records written to the old trail just before a switch are still read.
        let third = dir.join("20261021100000.not_terminated");
        append(&third, &records(1..2));
        fs::rename(&third, dir.join("20261021100000.20261021110000")).expect("rename");
        append(&dir.join("20261021110000.not_terminated"), &records(3..4));
        link(&dir, "20261021110000.not_terminated");
        assert_eq!(drain(&mut c).0, [45028, 32800]);

        // auditd stopped: `current` is gone.
        fs::remove_file(dir.join("current")).expect("unlink");
        let mut c = new();
        let err = c.start(None).expect_err("no trail");
        assert!(err.0.contains("no active audit trail"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// auditd deletes old trails (`expire-after` in `audit_control`), maybe the one that was being
    /// read when the agent stopped. Those after it are still to be read.
    #[test]
    fn trails_after_a_deleted_one_are_read() {
        let dir = std::env::temp_dir().join(format!("wt-bsm-expired-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let events = dir.join("audit_event");
        fs::write(&events, AUDIT_EVENT).expect("events");
        let first = dir.join("20261021080000.not_terminated");
        append(&first, &records(0..2));
        link(&dir, "20261021080000.not_terminated");
        let template = EventTemplate::new("macos-audit.trail", "macos.bsm", None, &BTreeMap::new());
        let new = || {
            BsmTrail::with_paths(template.clone(), preset(), dir.clone(), events.clone())
                .with_run_interval(Duration::ZERO)
        };
        let mut c = new();
        c.start(None).expect("start");
        let (ids, checkpoint) = drain(&mut c);
        assert!(ids.is_empty());
        drop(c);

        append(&dir.join("20261021090000.20261021100000"), &records(2..4));
        append(&dir.join("20261021100000.20261021110000"), &records(4..5));
        append(&dir.join("20261021110000.not_terminated"), &records(5..7));
        link(&dir, "20261021110000.not_terminated");
        // Last, so that no other trail gets its inode number.
        fs::remove_file(&first).expect("expire");
        let mut c = new();
        c.start(checkpoint).expect("restart");
        assert_eq!(drain(&mut c).0, [45028, 32800, 45021, 6153, 6207]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The real `praudit`, noting each run in `runs`.
    fn counting_praudit(dir: &Path) -> (PathBuf, impl Fn() -> usize + use<>) {
        use std::os::unix::fs::PermissionsExt;
        let (script, runs) = (dir.join("praudit"), dir.join("runs"));
        fs::write(
            &script,
            format!(
                "#!/bin/sh\necho >> '{}'\nexec /usr/sbin/praudit \"$@\"\n",
                runs.display()
            ),
        )
        .expect("script");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
        let count = move || fs::read_to_string(&runs).map_or(0, |t| t.lines().count());
        (script, count)
    }

    /// One process per audit record would cost more than the auditing itself.
    #[test]
    fn a_steady_trickle_of_records_is_converted_in_batches() {
        let dir = std::env::temp_dir().join(format!("wt-bsm-trickle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let events = dir.join("audit_event");
        fs::write(&events, AUDIT_EVENT).expect("events");
        let trail = dir.join("20261021080000.not_terminated");
        append(&trail, &records(0..1));
        link(&dir, "20261021080000.not_terminated");
        let (praudit, runs) = counting_praudit(&dir);
        let template = EventTemplate::new("macos-audit.trail", "macos.bsm", None, &BTreeMap::new());
        let mut c =
            BsmTrail::with_paths(template, preset(), dir.clone(), events).with_praudit(praudit);
        c.start(None).expect("start");

        let writer = {
            let (trail, record) = (trail.clone(), records(2..3));
            thread::spawn(move || {
                for _ in 0..60 {
                    append(&trail, &record);
                    thread::sleep(Duration::from_millis(25));
                }
            })
        };
        let mut got = 0;
        let started = Instant::now();
        while got < 60 && started.elapsed() < Duration::from_secs(20) {
            got += c
                .poll(100, Duration::from_millis(200))
                .expect("poll")
                .events
                .len();
        }
        writer.join().expect("join");
        assert_eq!(got, 60, "every record arrives");
        // At most one every half second, however long this took on a busy machine.
        let most = usize::try_from(started.elapsed().as_millis() / 500).expect("small") + 2;
        assert!(runs() <= most, "{} runs, at most {most}", runs());
        assert!(most < 60, "too slow to tell");

        // A backlog is not held up: 300 records, 10 at a time. Held up, each run but the first would
        // wait for an hour, which tells however slow the machine is.
        c = c.with_run_interval(Duration::from_secs(3600));
        let before = started.elapsed();
        for _ in 0..30 {
            append(&trail, &records(2..3).repeat(10));
        }
        let mut got = 0;
        while got < 300 && started.elapsed() - before < Duration::from_secs(120) {
            got += c
                .poll(10, Duration::from_millis(200))
                .expect("poll")
                .events
                .len();
        }
        assert_eq!(got, 300);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn praudit_failure_does_not_skip_records() {
        let dir = std::env::temp_dir().join(format!("wt-bsm-retry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let events = dir.join("audit_event");
        fs::write(&events, AUDIT_EVENT).expect("events");
        let first = dir.join("20261021080000.not_terminated");
        append(&first, &records(0..1));
        link(&dir, "20261021080000.not_terminated");

        let template = EventTemplate::new("macos-audit.trail", "macos.bsm", None, &BTreeMap::new());
        let mut c = BsmTrail::with_paths(template.clone(), preset(), dir.clone(), events.clone())
            .with_praudit(dir.join("missing-praudit"))
            .with_run_interval(Duration::ZERO);
        c.start(None).expect("start");
        append(&first, &records(2..4));
        // praudit cannot be spawned: error returned and the trail offset must not advance.
        assert!(c.poll(100, Duration::from_millis(50)).is_err());

        // praudit exits without producing any XML: still an error and the offset stays put.
        c = c.with_praudit(PathBuf::from("/usr/bin/false"));
        let err = c
            .poll(100, Duration::from_millis(50))
            .expect_err("empty praudit output");
        assert!(err.0.contains("produced no output"), "{err}");

        // Switching back to the real praudit (retaining the same trail handle and offset)
        // reads the exact same records without skipping them.
        c = c.with_praudit(PathBuf::from("/usr/sbin/praudit"));
        let (ids, _) = drain(&mut c);
        assert_eq!(ids, [45028, 32800]);
        let _ = fs::remove_dir_all(&dir);
    }
}
