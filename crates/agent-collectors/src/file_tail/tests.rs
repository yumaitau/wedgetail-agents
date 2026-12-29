use std::io::Write;

use super::*;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wt-tail-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn append(path: &Path, text: &str) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open");
    f.write_all(text.as_bytes()).expect("write");
}

fn template() -> EventTemplate {
    EventTemplate::new("t", "file", None, &BTreeMap::new())
}

fn tail_spec(spec: FileSpec, env: CollectorEnv) -> FileTail {
    let mut t = FileTail::new(template(), spec, env).expect("tail");
    // Expand globs on every poll, and let go of rotated files once drained, so tests need not
    // wait.
    t.scan_interval = Duration::ZERO;
    t.rotated_grace = Duration::ZERO;
    t
}

fn tail(path: &Path, start_at: StartAt) -> FileTail {
    tail_spec(
        FileSpec::new(vec![path.to_path_buf()], start_at),
        CollectorEnv::default(),
    )
}

fn bodies(t: &mut FileTail) -> Vec<String> {
    let batch = t.poll(1000, Duration::ZERO).expect("poll");
    batch
        .events
        .into_iter()
        .map(|e| e.body.unwrap_or_default())
        .collect()
}

fn paths_of(t: &mut FileTail) -> Vec<(String, String)> {
    let batch = t.poll(1000, Duration::ZERO).expect("poll");
    batch
        .events
        .into_iter()
        .map(|e| {
            let path = Path::new(e.attrs["path"].as_str().unwrap_or_default())
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            (path, e.body.unwrap_or_default())
        })
        .collect()
}

#[test]
fn starts_at_end_by_default_and_reads_new_lines() {
    let dir = Dir::new("end");
    let path = dir.0.join("a.log");
    append(&path, "old\n");
    let mut t = tail(&path, StartAt::End);
    t.start(None).expect("start");
    assert!(bodies(&mut t).is_empty());
    append(&path, "one\r\ntwo\npart");
    assert_eq!(bodies(&mut t), ["one", "two"]);
    append(&path, "ial\n");
    assert_eq!(bodies(&mut t), ["partial"]);
}

#[test]
fn beginning_and_resume_from_checkpoint() {
    let dir = Dir::new("resume");
    let path = dir.0.join("a.log");
    append(&path, "1\n2\n3");
    let mut t = tail(&path, StartAt::Beginning);
    t.start(None).expect("start");
    let batch = t.poll(10, Duration::ZERO).expect("poll");
    assert_eq!(batch.events.len(), 2);
    let cp = batch.checkpoint.expect("checkpoint");
    match &cp {
        Checkpoint::File { files, .. } => assert_eq!(files[&path].offset, 4),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        batch.events[0].attrs["path"],
        path.to_string_lossy().as_ref()
    );

    // A new process resumes after the last complete line.
    drop(t);
    append(&path, "\n4\n");
    let mut t = tail(&path, StartAt::End);
    t.start(Some(cp)).expect("start");
    assert_eq!(bodies(&mut t), ["3", "4"]);
}

#[test]
fn max_events_rewinds_and_continues() {
    let dir = Dir::new("max");
    let path = dir.0.join("a.log");
    let text: String = (0..100).map(|i| format!("line {i}\n")).collect();
    append(&path, &text);
    let mut t = tail(&path, StartAt::Beginning);
    t.start(None).expect("start");
    let mut all = Vec::new();
    loop {
        let batch = t.poll(7, Duration::ZERO).expect("poll");
        if batch.events.is_empty() {
            break;
        }
        assert!(batch.events.len() <= 7);
        all.extend(batch.events.into_iter().map(|e| e.body.unwrap_or_default()));
    }
    let want: Vec<String> = (0..100).map(|i| format!("line {i}")).collect();
    assert_eq!(all, want);
}

#[test]
fn follows_rename_rotation_without_losing_lines() {
    let dir = Dir::new("rotate");
    let path = dir.0.join("a.log");
    append(&path, "");
    let mut t = tail(&path, StartAt::End);
    t.start(None).expect("start");
    append(&path, "before\nlast-old-no-newline");
    std::fs::rename(&path, dir.0.join("a.log.1")).expect("rename");
    append(&path, "after\n");
    assert_eq!(bodies(&mut t), ["before", "last-old-no-newline", "after"]);
    append(&path, "more\n");
    assert_eq!(bodies(&mut t), ["more"]);
}

#[test]
fn handles_copytruncate() {
    let dir = Dir::new("truncate");
    let path = dir.0.join("a.log");
    append(&path, "");
    let mut t = tail(&path, StartAt::End);
    t.start(None).expect("start");
    append(&path, "a long line before truncation\n");
    assert_eq!(bodies(&mut t).len(), 1);
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .expect("truncate");
    append(&path, "new\n");
    assert_eq!(bodies(&mut t), ["new"]);
}

#[test]
fn missing_file_is_picked_up_when_created() {
    let dir = Dir::new("missing");
    let path = dir.0.join("later.log");
    let mut t = tail(&path, StartAt::End);
    t.start(None).expect("start");
    assert!(bodies(&mut t).is_empty());
    append(&path, "hello\n");
    assert_eq!(bodies(&mut t), ["hello"]);
}

#[test]
fn over_long_and_binary_lines_are_bounded() {
    let dir = Dir::new("long");
    let path = dir.0.join("a.log");
    let max = agent_config::DEFAULT_MAX_LINE_BYTES as usize;
    let mut f = File::create(&path).expect("create");
    f.write_all(&vec![b'x'; max * 3]).expect("write");
    f.write_all(b"\n\xff\xfe\x00bin\nok\n").expect("write");
    drop(f);
    let mut t = tail(&path, StartAt::Beginning);
    t.start(None).expect("start");
    let batch = t.poll(10, Duration::ZERO).expect("poll");
    assert_eq!(batch.events.len(), 3);
    assert_eq!(batch.events[0].body.as_ref().map(String::len), Some(max));
    assert_eq!(batch.events[0].attrs["truncated"], true);
    assert_eq!(
        batch.events[1].body.as_deref(),
        Some("\u{fffd}\u{fffd}\0bin")
    );
    assert_eq!(batch.events[2].body.as_deref(), Some("ok"));
    match batch.checkpoint.expect("cp") {
        Checkpoint::File { files, .. } => {
            assert_eq!(
                files[&path].offset,
                std::fs::metadata(&path).expect("meta").len()
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn max_line_bytes_per_rule() {
    let dir = Dir::new("maxline");
    let path = dir.0.join("a.log");
    append(&path, &format!("{}\nshort\n", "y".repeat(1000)));
    let mut spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
    spec.max_line_bytes = 256;
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(None).expect("start");
    let batch = t.poll(10, Duration::ZERO).expect("poll");
    assert_eq!(batch.events[0].body.as_ref().map(String::len), Some(256));
    assert_eq!(batch.events[0].attrs["truncated"], true);
    assert_eq!(batch.events[1].body.as_deref(), Some("short"));
}

#[test]
fn poll_waits_for_new_data() {
    let dir = Dir::new("wait");
    let path = dir.0.join("a.log");
    append(&path, "");
    let mut t = tail(&path, StartAt::End);
    t.start(None).expect("start");
    let writer_path = path.clone();
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        append(&writer_path, "late\n");
    });
    let batch = t.poll(10, Duration::from_secs(5)).expect("poll");
    writer.join().expect("join");
    assert_eq!(batch.events.len(), 1);
}

#[test]
fn globs_with_exclude_and_new_files() {
    let dir = Dir::new("glob");
    let logs = dir.0.join("logs");
    std::fs::create_dir_all(logs.join("sub")).expect("mkdir");
    append(&logs.join("a.log"), "a-old\n");
    append(&logs.join("b.log"), "b-old\n");
    append(&logs.join("old.log.gz"), "zipped\n");
    append(&logs.join("skip-me.log"), "skipped\n");
    append(&logs.join("sub/c.log"), "c-old\n");
    let mut spec = FileSpec::new(vec![logs.join("*.log*")], StartAt::Beginning);
    spec.exclude = vec![
        "*.gz".into(),
        logs.join("skip-*").to_string_lossy().into_owned(),
    ];
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(None).expect("start");
    let mut got = paths_of(&mut t);
    got.sort();
    // `*` does not cross directories; excluded names are skipped.
    assert_eq!(
        got,
        [
            ("a.log".to_owned(), "a-old".to_owned()),
            ("b.log".to_owned(), "b-old".to_owned())
        ]
    );
    // A file created later is read from its start, even with start_at = "end".
    append(&logs.join("new.log"), "n1\n");
    assert_eq!(paths_of(&mut t), [("new.log".to_owned(), "n1".to_owned())]);

    let mut recursive = tail_spec(
        FileSpec::new(vec![logs.join("**").join("*.log")], StartAt::Beginning),
        CollectorEnv::default(),
    );
    recursive.start(None).expect("start");
    let mut names: Vec<String> = paths_of(&mut recursive)
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    names.sort();
    assert_eq!(names, ["a.log", "b.log", "c.log", "new.log", "skip-me.log"]);
}

#[test]
fn glob_rotation_is_not_read_twice() {
    let dir = Dir::new("globrotate");
    let path = dir.0.join("app.log");
    append(&path, "");
    // Matches both the live file and its rotated copies.
    let mut t = tail_spec(
        FileSpec::new(vec![dir.0.join("app.log*")], StartAt::End),
        CollectorEnv::default(),
    );
    t.start(None).expect("start");
    append(&path, "one\n");
    assert_eq!(bodies(&mut t), ["one"]);
    append(&path, "two\n");
    std::fs::rename(&path, dir.0.join("app.log.1")).expect("rename");
    append(&path, "three\n");
    let mut got = bodies(&mut t);
    got.sort();
    assert_eq!(got, ["three", "two"]);
    for _ in 0..3 {
        assert!(bodies(&mut t).is_empty(), "duplicates");
    }
    append(&dir.0.join("app.log.1"), "late write to the old file\n");
    assert_eq!(bodies(&mut t), ["late write to the old file"]);
    match t.checkpoint() {
        Checkpoint::File { files, .. } => {
            let names: Vec<_> = files.keys().filter_map(|p| p.file_name()).collect();
            assert_eq!(names.len(), 2, "{files:?}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn open_files_are_capped_across_rules() {
    let dir = Dir::new("cap");
    for i in 0..5 {
        append(&dir.0.join(format!("{i}.log")), &format!("{i}\n"));
    }
    let env = CollectorEnv::new(Vec::new(), 3);
    let mut a = tail_spec(
        FileSpec::new(vec![dir.0.join("[01].log")], StartAt::Beginning),
        env.clone(),
    );
    let mut b = tail_spec(
        FileSpec::new(vec![dir.0.join("[234].log")], StartAt::Beginning),
        env.clone(),
    );
    a.start(None).expect("start");
    b.start(None).expect("start");
    assert_eq!(bodies(&mut a).len(), 2);
    assert_eq!(bodies(&mut b).len(), 1);
    assert_eq!(env.open_files.in_use(), 3);
    drop(a);
    assert_eq!(env.open_files.in_use(), 1);
    // Freed slots are used on the next scan.
    assert_eq!(bodies(&mut b).len(), 2);
    assert_eq!(env.open_files.in_use(), 3);
}

#[test]
fn protected_dirs_are_never_read() {
    let dir = Dir::new("protected");
    let state = dir.0.join("state");
    std::fs::create_dir_all(&state).expect("mkdir");
    append(&state.join("credential"), "wgh_secret\n");
    append(&dir.0.join("app.log"), "fine\n");
    let env = CollectorEnv::new(vec![state.clone()], 100);
    let mut t = tail_spec(
        FileSpec::new(vec![dir.0.join("**").join("*")], StartAt::Beginning),
        env,
    );
    t.start(None).expect("start");
    assert_eq!(bodies(&mut t), ["fine"]);
}

#[cfg(unix)]
#[test]
fn symlinks_outside_the_root_are_refused() {
    let dir = Dir::new("symlink");
    let logs = dir.0.join("logs");
    std::fs::create_dir_all(&logs).expect("mkdir");
    append(&dir.0.join("secret.txt"), "top secret\n");
    append(&logs.join("real.log"), "real\n");
    std::os::unix::fs::symlink(dir.0.join("secret.txt"), logs.join("evil.log")).expect("link");
    std::os::unix::fs::symlink(logs.join("real.log"), logs.join("current.log")).expect("link");
    let mut t = tail_spec(
        FileSpec::new(
            vec![logs.join("*.log"), logs.join("evil.log")],
            StartAt::Beginning,
        ),
        CollectorEnv::default(),
    );
    t.start(None).expect("start");
    // current.log and real.log are the same file: read once.
    assert_eq!(bodies(&mut t), ["real"]);
}

fn multiline_spec(path: &Path, toml_text: &str) -> FileSpec {
    let mut spec = FileSpec::new(vec![path.to_path_buf()], StartAt::Beginning);
    spec.multiline = Some(toml::from_str(toml_text).expect("multiline"));
    spec
}

#[test]
fn multiline_joins_and_checkpoints_at_the_pending_event() {
    let dir = Dir::new("multiline");
    let path = dir.0.join("app.log");
    append(
        &path,
        "2026-10-21 ERROR boom\nTraceback:\n  at x\n2026-10-21 INFO next\n  cont\n",
    );
    let spec = multiline_spec(&path, "pattern = '^\\d{4}-'\nnegate = true");
    let mut t = tail_spec(spec.clone(), CollectorEnv::default());
    t.start(None).expect("start");
    let batch = t.poll(100, Duration::ZERO).expect("poll");
    let got: Vec<_> = batch.events.iter().filter_map(|e| e.body.clone()).collect();
    assert_eq!(got, ["2026-10-21 ERROR boom\nTraceback:\n  at x"]);
    // The INFO event is still pending: the checkpoint points at its first line.
    let cp = batch.checkpoint.expect("checkpoint");
    let pending_at = "2026-10-21 ERROR boom\nTraceback:\n  at x\n".len() as u64;
    match &cp {
        Checkpoint::File { files, .. } => assert_eq!(files[&path].offset, pending_at),
        other => panic!("{other:?}"),
    }

    // After a restart the pending event is read and joined again.
    drop(t);
    append(&path, "2026-10-21 INFO third\n");
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(Some(cp)).expect("start");
    assert_eq!(bodies(&mut t), ["2026-10-21 INFO next\n  cont"]);

    // A pending event is sent once no line has arrived for a while.
    t.flush_after = Duration::from_millis(50);
    thread::sleep(Duration::from_millis(80));
    assert_eq!(bodies(&mut t), ["2026-10-21 INFO third"]);
}

#[test]
fn from_rule_builds_a_file_tail() {
    let dir = Dir::new("rule");
    let path = dir.0.join("x.log");
    append(&path, "");
    let rule: Rule = toml::from_str(&format!(
        "id = \"r\"\ntype = \"file\"\npaths = [{:?}]\nmax_line_bytes = 512\nmultiline = {{ pattern = '^\\s' }}",
        path.to_string_lossy()
    ))
    .expect("rule");
    let spec = FileSpec::from_rule(&rule);
    assert_eq!(spec.max_line_bytes, 512);
    assert!(spec.multiline.is_some());
    assert!(crate::from_rule(&rule, &CollectorEnv::default()).is_ok());
}

fn format_spec(path: &Path, format: FileFormat) -> FileSpec {
    let mut spec = FileSpec::new(vec![path.to_path_buf()], StartAt::Beginning);
    spec.format = format;
    spec
}

#[test]
fn auditd_format_merges_records_and_checkpoints_pending_events() {
    let dir = Dir::new("auditd");
    let path = dir.0.join("audit.log");
    let first = "type=SYSCALL msg=audit(1792569600.123:10): syscall=59 comm=\"id\"\ntype=PROCTITLE msg=audit(1792569600.123:10): proctitle=6964\n";
    append(
        &path,
        &format!(
            "{first}type=SYSCALL msg=audit(1792569600.200:11): syscall=2\ntype=EOE msg=audit(1792569600.123:10): \n"
        ),
    );
    let spec = format_spec(&path, FileFormat::Auditd);
    let mut t = tail_spec(spec.clone(), CollectorEnv::default());
    t.start(None).expect("start");
    let batch = t.poll(100, Duration::ZERO).expect("poll");
    assert_eq!(batch.events.len(), 1);
    let ev = &batch.events[0];
    assert_eq!(ev.ts_us, 1_792_569_600_123_000);
    assert!(ev.body.is_none());
    assert_eq!(ev.fields["serial"], 10);
    assert_eq!(ev.fields["records"][1]["proctitle"], "id");
    assert_eq!(
        ev.attrs["path"],
        Value::from(path.to_string_lossy().as_ref())
    );
    // Serial 11 is still open: the checkpoint is at its first record.
    let cp = batch.checkpoint.expect("checkpoint");
    match &cp {
        Checkpoint::File { files, .. } => assert_eq!(files[&path].offset, first.len() as u64),
        other => panic!("{other:?}"),
    }
    // After a restart it is read again and finished by its EOE.
    drop(t);
    append(&path, "type=EOE msg=audit(1792569600.200:11): \n");
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(Some(cp)).expect("start");
    let batch = t.poll(100, Duration::ZERO).expect("poll");
    let serials: Vec<_> = batch
        .events
        .iter()
        .map(|e| e.fields["serial"].clone())
        .collect();
    // Serial 10's EOE is read again without its records and ignored: 10 is not sent twice.
    assert_eq!(serials, [11]);
}

#[test]
fn utmp_format_reads_whole_records() {
    let dir = Dir::new("utmp");
    let path = dir.0.join("wtmp");
    let rec = |user: &str, sec: i32| {
        let mut r = vec![0u8; 384];
        r[0..2].copy_from_slice(&7i16.to_le_bytes());
        r[44..44 + user.len()].copy_from_slice(user.as_bytes());
        r[340..344].copy_from_slice(&sec.to_le_bytes());
        r
    };
    let mut data = rec("alice", 1_792_569_600);
    data.extend(rec("bob", 1_792_569_660));
    let third = rec("carol", 1_792_569_720);
    data.extend_from_slice(&third[..100]);
    std::fs::write(&path, &data).expect("write");

    // start_at = "end" on a file that is not a whole number of records starts at a boundary.
    let mut end = FileSpec::new(vec![path.clone()], StartAt::End);
    end.format = FileFormat::Utmp;
    end.utmp_layout = utmp::Layout::X86_64;
    let mut t = tail_spec(end, CollectorEnv::default());
    t.start(None).expect("start");
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(&third[100..]))
        .expect("append");
    let users: Vec<_> = t
        .poll(100, Duration::ZERO)
        .expect("poll")
        .events
        .iter()
        .map(|e| e.fields["user"].clone())
        .collect();
    assert_eq!(users, ["carol"]);

    let mut spec = format_spec(&path, FileFormat::Utmp);
    spec.utmp_layout = utmp::Layout::X86_64;
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(None).expect("start");
    let batch = t.poll(100, Duration::ZERO).expect("poll");
    let got: Vec<_> = batch
        .events
        .iter()
        .map(|e| {
            (
                e.fields["user"].clone(),
                e.fields["log"].clone(),
                e.ts_us,
                e.body.is_none(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                Value::from("alice"),
                Value::from("wtmp"),
                1_792_569_600_000_000,
                true
            ),
            (
                Value::from("bob"),
                Value::from("wtmp"),
                1_792_569_660_000_000,
                true
            ),
            (
                Value::from("carol"),
                Value::from("wtmp"),
                1_792_569_720_000_000,
                true
            ),
        ]
    );
    match batch.checkpoint.expect("checkpoint") {
        Checkpoint::File { files, .. } => assert_eq!(files[&path].offset, 3 * 384),
        other => panic!("{other:?}"),
    }
}

#[test]
fn round_robin_prevents_noisy_file_from_starving_quiet_file() {
    let dir = Dir::new("fairness");
    let noisy = dir.0.join("a-noisy.log");
    let quiet = dir.0.join("b-quiet.log");
    let bulk: String = (0..20).map(|i| format!("noisy-{i}\n")).collect();
    append(&noisy, &bulk);
    append(&quiet, "quiet-0\n");

    let mut t = tail_spec(
        FileSpec::new(vec![dir.0.join("*.log")], StartAt::Beginning),
        CollectorEnv::default(),
    );
    t.start(None).expect("start");

    // First poll hits max_events on the noisy file; the next poll must visit the quiet file
    // rather than starving it until the noisy file drains completely.
    let first = t.poll(2, Duration::ZERO).expect("poll 1");
    assert_eq!(first.events.len(), 2);
    let second = t.poll(2, Duration::ZERO).expect("poll 2");
    let second_bodies: Vec<_> = second
        .events
        .iter()
        .filter_map(|e| e.body.as_deref())
        .collect();
    assert!(
        second_bodies.contains(&"quiet-0"),
        "expected quiet file to be polled on second round, got {second_bodies:?}"
    );
}

#[test]
fn exact_max_line_bytes_with_crlf_is_not_truncated() {
    let dir = Dir::new("crlf-exact");
    let path = dir.0.join("a.log");
    let mut spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
    spec.max_line_bytes = 8;
    append(&path, "12345678\r\n123456789\r\n12345678\r");

    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(None).expect("start");
    // Exercise split between `\r` and `\n` across two polls as well.
    let first = t.poll(10, Duration::ZERO).expect("poll 1");
    assert_eq!(first.events.len(), 2);
    assert_eq!(first.events[0].body.as_deref(), Some("12345678"));
    assert!(
        !first.events[0].attrs.contains_key("truncated"),
        "exact max_line_bytes + CRLF should not be truncated: {:?}",
        first.events[0].attrs
    );
    assert_eq!(first.events[1].body.as_deref(), Some("12345678"));
    assert_eq!(first.events[1].attrs["truncated"], true);

    append(&path, "\n");
    let second = t.poll(10, Duration::ZERO).expect("poll 2");
    assert_eq!(second.events.len(), 1);
    assert_eq!(second.events[0].body.as_deref(), Some("12345678"));
    assert!(
        !second.events[0].attrs.contains_key("truncated"),
        "chunk-split exact max_line_bytes + CRLF should not be truncated: {:?}",
        second.events[0].attrs
    );
}

#[test]
fn copytruncate_flushes_pending_partial_line() {
    let dir = Dir::new("trunc-partial");
    let path = dir.0.join("a.log");
    append(&path, "first\npartial-before-truncate");
    let mut t = tail(&path, StartAt::Beginning);
    t.start(None).expect("start");
    assert_eq!(bodies(&mut t), ["first"]);

    // Truncate to empty and write a shorter replacement line.
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .expect("truncate");
    append(&path, "after\n");
    assert_eq!(bodies(&mut t), ["partial-before-truncate", "after"]);
}

#[test]
fn warned_path_recovers_after_open_slot_frees() {
    let dir = Dir::new("warn-recover");
    let a = dir.0.join("a.log");
    let b = dir.0.join("b.log");
    append(&a, "a1\n");
    append(&b, "b1\n");

    let env = CollectorEnv::new(Vec::new(), 1);
    let mut ta = tail_spec(
        FileSpec::new(vec![a.clone()], StartAt::Beginning),
        env.clone(),
    );
    let mut tb = tail_spec(FileSpec::new(vec![b.clone()], StartAt::Beginning), env);
    tb.slot_wait = Duration::ZERO;
    ta.start(None).expect("start a");
    tb.start(None).expect("start b");
    assert!(tb.warned.contains_key(&b));

    drop(ta);
    assert_eq!(bodies(&mut tb), ["b1"]);
    assert!(!tb.warned.contains_key(&b));
}

#[test]
fn a_rule_with_nothing_it_may_read_has_a_problem() {
    let dir = Dir::new("problem");
    let (a, b) = (dir.0.join("a.log"), dir.0.join("b.log"));
    // Not there yet is not a problem.
    let mut t = tail_spec(
        FileSpec::new(vec![a.clone(), b.clone()], StartAt::Beginning),
        CollectorEnv::default(),
    );
    t.start(None).expect("start");
    assert_eq!(t.problem(), None);
    // A directory is refused whoever runs the test.
    std::fs::create_dir(&a).expect("mkdir");
    assert!(bodies(&mut t).is_empty());
    let problem = t.problem().expect("problem");
    assert!(problem.contains("a.log"), "{problem}");
    // One readable file is enough.
    append(&b, "b1\n");
    assert_eq!(bodies(&mut t), ["b1"]);
    assert_eq!(t.problem(), None);
}

#[cfg(unix)]
#[test]
fn a_glob_in_a_directory_that_cannot_be_listed_has_a_problem() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("unlisted");
    let private = dir.0.join("private");
    std::fs::create_dir(&private).expect("mkdir");
    append(&private.join("a.log"), "a1\n");
    let mode = |mode| {
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };
    mode(0o000);
    if std::fs::read_dir(&private).is_ok() {
        eprintln!("running as root; skipping");
        return;
    }
    let mut t = tail_spec(
        FileSpec::new(vec![private.join("*.log")], StartAt::Beginning),
        CollectorEnv::default(),
    );
    t.start(None).expect("start");
    let problem = t.problem().map(str::to_owned);
    mode(0o700);
    assert!(problem.expect("problem").contains("private"));
    assert_eq!(bodies(&mut t), ["a1"]);
    assert_eq!(t.problem(), None);
}

#[test]
fn vanished_warned_paths_are_pruned_on_scan() {
    let dir = Dir::new("warn-prune");
    let keep = dir.0.join("keep.log");
    let gone = dir.0.join("gone.log");
    append(&keep, "k1\n");
    append(&gone, "g1\n");

    let env = CollectorEnv::new(Vec::new(), 1);
    let mut tk = tail_spec(
        FileSpec::new(vec![keep.clone()], StartAt::Beginning),
        env.clone(),
    );
    let mut tg = tail_spec(
        FileSpec::new(vec![dir.0.join("gone*.log")], StartAt::Beginning),
        env,
    );
    tg.slot_wait = Duration::ZERO;
    tk.start(None).expect("start keep");
    tg.start(None).expect("start gone");
    assert!(tg.warned.contains_key(&gone));

    // Deleting the warned path clears its entry on the next scan instead of leaking until MAX_WARNED.
    std::fs::remove_file(&gone).expect("remove gone");
    assert!(bodies(&mut tg).is_empty());
    assert!(!tg.warned.contains_key(&gone));
    assert!(!tg.warned_overflow);
}

#[test]
fn retired_evicts_oldest_fifo_instead_of_clearing_all() {
    let mut retired = Retired::default();
    retired.insert(FilePosition::at((1, 1), 10), 3);
    retired.insert(FilePosition::at((1, 2), 20), 3);
    retired.insert(FilePosition::at((1, 3), 30), 3);
    // Inserting a 4th entry evicts only the oldest (1, 1) while preserving recent ones.
    retired.insert(FilePosition::at((1, 4), 40), 3);
    assert_eq!(retired.remove(&(1, 1)), None);
    assert_eq!(retired.remove(&(1, 2)), Some(FilePosition::at((1, 2), 20)));
    assert_eq!(retired.remove(&(1, 3)), Some(FilePosition::at((1, 3), 30)));
    assert_eq!(retired.remove(&(1, 4)), Some(FilePosition::at((1, 4), 40)));
}

#[test]
fn utmp_rotation_and_resume_preserve_record_alignment() {
    let dir = Dir::new("utmp-align");
    let path = dir.0.join("wtmp");
    let rec = |user: &str, sec: i32| {
        let mut r = vec![0u8; 384];
        r[0..2].copy_from_slice(&7i16.to_le_bytes());
        r[44..44 + user.len()].copy_from_slice(user.as_bytes());
        r[340..344].copy_from_slice(&sec.to_le_bytes());
        r
    };
    let first = rec("alice", 1_792_569_600);
    let second = rec("bob", 1_792_569_660);
    let mut data = first.clone();
    data.extend_from_slice(&second[..100]);
    std::fs::write(&path, &data).expect("write");

    let mut spec = format_spec(&path, FileFormat::Utmp);
    spec.utmp_layout = utmp::Layout::X86_64;
    let mut t = tail_spec(spec.clone(), CollectorEnv::default());
    t.start(None).expect("start");
    let batch = t.poll(100, Duration::ZERO).expect("poll 1");
    assert_eq!(batch.events.len(), 1);
    assert_eq!(batch.events[0].fields["user"], "alice");

    // Rotate away while 100 partial bytes of `second` were read; harvester retires at offset 384.
    let rotated = dir.0.join("wtmp.1");
    std::fs::rename(&path, &rotated).expect("rename");
    assert!(
        t.poll(100, Duration::ZERO)
            .expect("retire")
            .events
            .is_empty()
    );

    // Finish writing `second` and rename back into the watched path: must resume at 384, not 484.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&rotated)
        .and_then(|mut f| f.write_all(&second[100..]))
        .expect("finish second");
    std::fs::rename(&rotated, &path).expect("rename back");
    let batch = t.poll(100, Duration::ZERO).expect("poll 2");
    let users: Vec<_> = batch
        .events
        .iter()
        .map(|e| e.fields["user"].clone())
        .collect();
    assert_eq!(users, ["bob"]);

    // Even a misaligned saved checkpoint offset aligns down to the record boundary on resume.
    let id = path_id(&path).expect("id").expect("exists").0;
    let mut files = BTreeMap::new();
    files.insert(
        path.clone(),
        FilePosition {
            dev: id.0,
            ino: id.1,
            offset: 384 + 100,
            mark: None,
            modified: None,
        },
    );
    let mut t2 = tail_spec(spec, CollectorEnv::default());
    t2.start(Some(Checkpoint::File {
        files,
        rotated: Vec::new(),
        paths: None,
        audit_events: Vec::new(),
    }))
    .expect("restart");
    let batch = t2.poll(100, Duration::ZERO).expect("poll aligned");
    let users: Vec<_> = batch
        .events
        .iter()
        .map(|e| e.fields["user"].clone())
        .collect();
    assert_eq!(users, ["bob"]);
}

#[test]
fn plain_path_checkpoint_survives_rotation_window_and_absent_sibling() {
    let dir = Dir::new("plain-cp-rotate");
    let a = dir.0.join("a.log");
    let b = dir.0.join("b.log");
    append(&a, "a1\n");
    append(&b, "b1\n");

    let spec = FileSpec::new(vec![a.clone(), b.clone()], StartAt::End);
    let mut t = tail_spec(spec.clone(), CollectorEnv::default());
    t.start(None).expect("start");
    append(&a, "a2\n");
    append(&b, "b2\n");
    let batch = t.poll(100, Duration::ZERO).expect("poll 1");
    assert_eq!(batch.events.len(), 2);

    // Rotate a.log away without immediately creating its replacement; b.log keeps running.
    std::fs::rename(&a, dir.0.join("a.log.1")).expect("rename a");
    append(&b, "b3\n");
    let batch = t.poll(100, Duration::ZERO).expect("poll 2");
    assert_eq!(batch.events.len(), 1);
    let cp = batch.checkpoint.expect("checkpoint");
    match &cp {
        Checkpoint::File { files, .. } => {
            assert!(files.contains_key(&a), "closed plain watch kept: {files:?}");
            assert!(files.contains_key(&b), "active sibling kept: {files:?}");
        }
        other => panic!("{other:?}"),
    }
    drop(t);

    // While stopped, a brand-new a.log appears with lines, and b.log is temporarily absent.
    append(&a, "a-new-1\na-new-2\n");
    std::fs::rename(&b, dir.0.join("b.log.1")).expect("rename b");

    let mut t2 = tail_spec(spec.clone(), CollectorEnv::default());
    t2.start(Some(cp)).expect("restart 1");
    let batch = t2.poll(100, Duration::ZERO).expect("poll 3");
    let got: Vec<_> = batch
        .events
        .iter()
        .filter_map(|e| e.body.as_deref())
        .collect();
    assert_eq!(got, ["a-new-1", "a-new-2"]);
    // b.log's saved checkpoint must survive even while b.log is absent during restart 1.
    let cp2 = batch.checkpoint.expect("checkpoint 2");
    drop(t2);

    // Now b.log is recreated before restart 2: start_at = "end" must read it from byte 0.
    append(&b, "b-new-1\n");
    let mut t3 = tail_spec(spec, CollectorEnv::default());
    t3.start(Some(cp2)).expect("restart 2");
    assert_eq!(bodies(&mut t3), ["b-new-1"]);
}

#[test]
fn failed_harvester_retires_at_multiline_pending_start() {
    let dir = Dir::new("failed-multiline-retire");
    let path = dir.0.join("app.log");
    let sibling = dir.0.join("other.log");
    append(
        &path,
        "2026-10-21 ERROR first\n2026-10-21 INFO pending\n  detail\n",
    );
    append(&sibling, "2026-10-21 INFO sib1\n");

    let mut spec = FileSpec::new(vec![path.clone(), sibling.clone()], StartAt::Beginning);
    spec.multiline =
        Some(toml::from_str("pattern = '^\\d{4}-'\nnegate = true").expect("multiline"));
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(None).expect("start");
    let first = t.poll(100, Duration::ZERO).expect("poll 1");
    let first_bodies: Vec<_> = first
        .events
        .iter()
        .filter_map(|e| e.body.as_deref())
        .collect();
    assert_eq!(first_bodies, ["2026-10-21 ERROR first"]);

    // Swap app.log's handle to a write-only descriptor so `read()` returns a real I/O error
    // while the second multiline event is still buffered in the assembler.
    let app_idx = t
        .harvesters
        .iter()
        .position(|h| h.path == path)
        .expect("app harvester");
    let pending_start = "2026-10-21 ERROR first\n".len() as u64;
    assert_eq!(t.harvesters[app_idx].checkpoint_offset(), pending_start);
    assert!(t.harvesters[app_idx].offset > pending_start);
    t.harvesters[app_idx].file = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("write-only open");

    // Multi-file isolation closes and retires app.log at pending_start while sibling keeps going.
    append(&sibling, "2026-10-21 INFO sib2\n");
    let batch = t.poll(100, Duration::ZERO).expect("poll isolates error");
    let sib_bodies: Vec<_> = batch
        .events
        .iter()
        .filter_map(|e| e.body.as_deref())
        .collect();
    assert_eq!(sib_bodies, ["2026-10-21 INFO sib1"]);
    match batch.checkpoint.expect("checkpoint") {
        Checkpoint::File { files, .. } => assert_eq!(files[&path].offset, pending_start),
        other => panic!("{other:?}"),
    }

    // Next scan reopens app.log from pending_start and completes the buffered multiline event.
    append(&path, "2026-10-21 INFO done\n");
    let resumed = bodies(&mut t);
    assert_eq!(resumed, ["2026-10-21 INFO pending\n  detail"]);
}

#[test]
fn rapid_double_rotation_keeps_newest_plain_path_checkpoint() {
    let dir = Dir::new("double-rotate-plain");
    let path = dir.0.join("app.log");
    append(&path, "old-1\nold-2\nold-3\nold-4\n");
    let id1 = path_id(&path).expect("id1").expect("exists").0;

    let spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(None).expect("start");
    // Read one line from file 1 so it still has remaining lines to drain.
    let first = t.poll(1, Duration::ZERO).expect("poll 1");
    assert_eq!(first.events.len(), 1);
    assert_eq!(first.events[0].body.as_deref(), Some("old-1"));

    // Rotate file 1 away and create file 2 with one line; open file 2.
    std::fs::rename(&path, dir.0.join("app.log.1")).expect("rename 1");
    append(&path, "new-1\n");
    let id2 = path_id(&path).expect("id2").expect("exists").0;
    assert_ne!(id1, id2);
    // Poll 1 event: file 1 still has unread lines, while file 2 is opened on scan.
    let _ = t.poll(1, Duration::ZERO).expect("poll 2");
    assert_eq!(t.harvesters.len(), 2);

    // Rotate file 2 away too so file 2 drains and closes BEFORE file 1 finishes draining.
    std::fs::rename(&path, dir.0.join("app.log.2")).expect("rename 2");
    let mut got = Vec::new();
    let mut last_cp = None;
    for _ in 0..10 {
        let batch = t.poll(1, Duration::ZERO).expect("drain");
        got.extend(batch.events.into_iter().filter_map(|e| e.body));
        last_cp = batch.checkpoint;
        if t.harvesters.is_empty() {
            break;
        }
    }
    assert!(t.harvesters.is_empty(), "both harvesters drained");
    assert!(got.contains(&"new-1".to_owned()), "{got:?}");
    assert!(got.contains(&"old-4".to_owned()), "{got:?}");

    // Even though file 1 closed last, the persisted plain-path checkpoint must retain file 2's
    // identity instead of regressing to stale file 1.
    match last_cp.expect("checkpoint") {
        Checkpoint::File { files, .. } => {
            let pos = files[&path];
            assert_eq!(
                (pos.dev, pos.ino),
                id2,
                "checkpoint regressed to stale file"
            );
            assert_eq!(pos.offset, "new-1\n".len() as u64);
        }
        other => panic!("{other:?}"),
    }
}

/// logrotate renames a log, then signals the daemon: until it reopens, lines still go to the
/// renamed file, which a plain path no longer matches.
#[cfg(unix)]
#[test]
fn late_writes_to_a_renamed_plain_path_are_read() {
    let dir = Dir::new("late-write");
    let path = dir.0.join("auth.log");
    let rotated = dir.0.join("auth.log.1");
    append(&path, "");
    // The default grace, not the zero one `tail_spec` sets.
    let mut t = FileTail::new(
        template(),
        FileSpec::new(vec![path.clone()], StartAt::End),
        CollectorEnv::default(),
    )
    .expect("tail");
    t.start(None).expect("start");
    append(&path, "one\n");
    std::fs::rename(&path, &rotated).expect("rename");
    append(&path, "");
    assert_eq!(bodies(&mut t), ["one"]);
    assert!(bodies(&mut t).is_empty());

    // The daemon has not reopened its log yet, and writes a line in two parts.
    append(&rotated, "two\nthr");
    assert_eq!(bodies(&mut t), ["two"]);
    append(&rotated, "ee\n");
    append(&path, "four\n");
    let mut got = bodies(&mut t);
    got.sort();
    assert_eq!(got, ["four", "three"]);
}

#[cfg(unix)]
#[test]
fn a_deleted_file_leaves_no_offset_for_a_reused_inode() {
    let dir = Dir::new("inode-reuse");
    let path = dir.0.join("app.log");
    append(&path, "one\ntwo\n");
    let id = path_id(&path).expect("id").expect("exists").0;
    let mut t = tail(&path, StartAt::Beginning);
    t.start(None).expect("start");
    let cp = t
        .poll(100, Duration::ZERO)
        .expect("poll")
        .checkpoint
        .expect("checkpoint");
    // As after a restart, so the identity is also in the saved positions.
    t.start(Some(cp)).expect("restart");
    std::fs::remove_file(&path).expect("remove");
    let batch = t.poll(100, Duration::ZERO).expect("drain");
    assert!(t.harvesters.is_empty());

    // A new file given the same inode number is a different file: read it all, whether the
    // agent is still running or has restarted since.
    assert_eq!(t.initial_position(&path, id, 1000, None).offset, 0);
    match batch.checkpoint.expect("checkpoint") {
        Checkpoint::File { files, .. } => assert_eq!(files[&path].offset, 0),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_rotated_file_is_let_go_after_the_grace_or_when_slots_run_out() {
    let dir = Dir::new("grace-end");
    let path = dir.0.join("a.log");
    append(&path, "one\n");
    let env = CollectorEnv::new(Vec::new(), 2);
    let mut t = tail_spec(
        FileSpec::new(vec![path.clone()], StartAt::Beginning),
        env.clone(),
    );
    t.rotated_grace = Duration::from_millis(200);
    t.start(None).expect("start");
    assert_eq!(bodies(&mut t), ["one"]);
    std::fs::rename(&path, dir.0.join("a.log.1")).expect("rename");
    append(&dir.0.join("a.log.1"), "unfinished");
    assert!(bodies(&mut t).is_empty());
    assert_eq!(env.open_files.in_use(), 1);
    // The partial last line is sent when the file is let go.
    thread::sleep(Duration::from_millis(250));
    assert_eq!(bodies(&mut t), ["unfinished"]);
    assert_eq!(env.open_files.in_use(), 0);

    // At the open-file cap a drained file does not hold its slot for the grace.
    t.rotated_grace = Duration::from_secs(3600);
    append(&path, "two\n");
    assert_eq!(bodies(&mut t), ["two"]);
    std::fs::rename(&path, dir.0.join("a.log.2")).expect("rename");
    assert!(bodies(&mut t).is_empty());
    assert_eq!(env.open_files.in_use(), 1);
    let _other = env.open_files.acquire().expect("slot");
    assert!(bodies(&mut t).is_empty());
    assert_eq!(env.open_files.in_use(), 1);
}

/// Long lines fill a batch by size well before the event limit, so the batches queued for the
/// writer stay small.
#[test]
fn batches_are_bounded_by_size_as_well_as_count() {
    let dir = Dir::new("batch-bytes");
    let path = dir.0.join("a.log");
    let line = |i: usize| format!("{i:03} {}", "x".repeat(60 * 1024));
    let text: String = (0..100).map(|i| line(i) + "\n").collect();
    append(&path, &text);
    let mut t = tail(&path, StartAt::Beginning);
    t.start(None).expect("start");
    let mut all = Vec::new();
    let mut polls = 0;
    while all.len() < 100 {
        let got = bodies(&mut t);
        let bytes: usize = got.iter().map(String::len).sum();
        assert!(bytes <= MAX_POLL_BYTES + READ_CHUNK, "{bytes}");
        assert!(!got.is_empty(), "stalled after {} lines", all.len());
        all.extend(got);
        polls += 1;
    }
    assert!(polls > 5, "{polls}");
    assert!(all.iter().enumerate().all(|(i, l)| *l == line(i)));
    assert!(bodies(&mut t).is_empty());
}

/// Reading on through a line far longer than one poll's worth is not slowed by idle waits.
#[test]
fn a_line_longer_than_a_poll_is_read_without_waiting() {
    let dir = Dir::new("huge-line");
    let path = dir.0.join("a.log");
    append(&path, &format!("{}\nok\n", "y".repeat(40 * 1024 * 1024)));
    let mut t = tail(&path, StartAt::Beginning);
    t.start(None).expect("start");
    // 40 polls' worth: with a wait after each this would take 10 seconds.
    let batch = t.poll(10, Duration::from_secs(8)).expect("poll");
    assert_eq!(batch.events[0].attrs["truncated"], true);
    assert_eq!(batch.events[1].body.as_deref(), Some("ok"));
}

fn file_positions(cp: &Checkpoint) -> BTreeMap<PathBuf, FilePosition> {
    match cp {
        Checkpoint::File { files, .. } => files.clone(),
        other => panic!("{other:?}"),
    }
}

/// Reads what is there and stops, returning the checkpoint.
fn read_and_stop(spec: &FileSpec) -> Checkpoint {
    let mut t = tail_spec(spec.clone(), CollectorEnv::default());
    t.start(None).expect("start");
    let batch = t.poll(1000, Duration::ZERO).expect("poll");
    batch.checkpoint.expect("checkpoint")
}

#[test]
fn lines_left_in_a_file_rotated_while_stopped_are_read_first() {
    for rotated in ["auth.log.1", "auth.log-20261227"] {
        let dir = Dir::new("rotated-stopped");
        let path = dir.0.join("auth.log");
        append(&path, "one\n");
        let spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
        let cp = read_and_stop(&spec);

        // While stopped: more lines, a rotation, an older compressed copy, a new file.
        append(&path, "two\nthree\n");
        std::fs::rename(&path, dir.0.join(rotated)).expect("rename");
        append(&dir.0.join("auth.log.2.gz"), "not text\n");
        append(&path, "four\n");

        let mut t = tail_spec(spec, CollectorEnv::default());
        t.start(Some(cp)).expect("restart");
        assert_eq!(
            paths_of(&mut t),
            [
                ("auth.log".to_owned(), "two".to_owned()),
                ("auth.log".to_owned(), "three".to_owned()),
                ("auth.log".to_owned(), "four".to_owned())
            ],
            "{rotated}"
        );
        assert!(bodies(&mut t).is_empty());
        assert_eq!(t.harvesters.len(), 1, "the rotated file is let go");
    }
}

#[test]
fn a_rotated_file_is_only_resumed_for_a_path_the_rule_still_reads() {
    let dir = Dir::new("rotated-scope");
    let (kept, dropped) = (dir.0.join("kept.log"), dir.0.join("dropped.log"));
    append(&kept, "k1\n");
    append(&dropped, "d1\n");
    let cp = read_and_stop(&FileSpec::new(
        vec![dir.0.join("*.log")],
        StartAt::Beginning,
    ));
    for path in [&kept, &dropped] {
        append(path, "while stopped\n");
        std::fs::rename(path, path.with_extension("log.1")).expect("rename");
    }
    // The rule now excludes one of them.
    let mut spec = FileSpec::new(vec![dir.0.join("*.log")], StartAt::Beginning);
    spec.exclude = vec!["dropped*".into()];
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(Some(cp)).expect("restart");
    assert_eq!(
        paths_of(&mut t),
        [("kept.log".to_owned(), "while stopped".to_owned())]
    );
}

/// st_dev is not stable across reboots on btrfs, LVM and some NVMe hosts.
#[test]
fn a_new_device_number_after_a_reboot_does_not_resend_the_file() {
    let dir = Dir::new("new-dev");
    let path = dir.0.join("a.log");
    append(&path, "one\ntwo\n");
    let spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
    let mut files = file_positions(&read_and_stop(&spec));
    files.get_mut(&path).expect("position").dev ^= 1;
    append(&path, "three\n");
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(Some(Checkpoint::File {
        files,
        rotated: Vec::new(),
        paths: None,
        audit_events: Vec::new(),
    }))
    .expect("restart");
    assert_eq!(bodies(&mut t), ["three"]);
}

/// A tail that takes slots back from files as soon as they are idle.
fn frugal(spec: FileSpec, env: &CollectorEnv) -> FileTail {
    let mut t = tail_spec(spec, env.clone());
    t.idle_after = Duration::ZERO;
    t
}

/// All that may be followed without being open are waiting to be read: one that is open and idle still
/// makes room for them. Files over both limits are left out.
#[test]
fn files_that_wait_do_not_keep_each_other_from_being_read() {
    for files in [3, 5] {
        let dir = Dir::new("all-waiting");
        let path = |n: usize| dir.0.join(format!("{n}.log"));
        for n in 0..files {
            append(&path(n), &format!("{n} old\n"));
        }
        let mut env = CollectorEnv::new(Vec::new(), 1);
        env.parked_files = OpenFiles::new(2);
        let spec = FileSpec::new(vec![dir.0.join("*.log")], StartAt::Beginning);
        let mut t = frugal(spec, &env);
        t.start(None).expect("start");
        for what in ["old", "new"] {
            let mut got = Vec::new();
            for _ in 0..12 {
                got.extend(bodies(&mut t));
                assert!(env.open_files.in_use() <= 1 && t.harvesters.len() + t.parked.len() <= 3);
            }
            got.sort();
            assert_eq!(
                got,
                [0, 1, 2].map(|n| format!("{n} {what}")),
                "{files} files"
            );
            assert_eq!(t.warned.len(), files - 3, "{:?}", t.warned);
            for n in 0..files {
                append(&path(n), &format!("{n} new\n"));
            }
        }
    }
}

/// Old files with nothing new in them must not keep the slots from the ones being written.
#[test]
fn more_files_than_slots_are_all_followed() {
    let dir = Dir::new("many-files");
    let names = ["a.log", "b.log", "c.log", "d.log", "e.log"];
    for n in names {
        append(&dir.0.join(n), &format!("{n} old\n"));
    }
    let env = CollectorEnv::new(Vec::new(), 2);
    let spec = FileSpec::new(vec![dir.0.join("*.log")], StartAt::Beginning);
    let mut t = frugal(spec.clone(), &env);
    t.start(None).expect("start");
    let read = |t: &mut FileTail| {
        let mut got = Vec::new();
        for _ in 0..8 {
            got.extend(bodies(t));
            assert!(env.open_files.in_use() <= 2);
        }
        got.sort();
        got
    };
    let want = |what: &str| names.map(|n| format!("{n} {what}")).to_vec();
    assert_eq!(read(&mut t), want("old"));
    assert!(t.warned.is_empty(), "{:?}", t.warned);
    // Each is noticed when it is written to again, and nothing is read twice.
    for n in names {
        append(&dir.0.join(n), &format!("{n} new\n"));
    }
    assert_eq!(read(&mut t), want("new"));
    assert!(read(&mut t).is_empty());

    // Their positions are kept over a restart, open or not.
    let cp = t.checkpoint();
    assert_eq!(file_positions(&cp).len(), names.len());
    drop(t);
    append(&dir.0.join("d.log"), "d.log while stopped\n");
    let mut t = frugal(spec, &env);
    t.start(Some(cp)).expect("restart");
    assert_eq!(read(&mut t), ["d.log while stopped"]);
}

/// With `start_at = "end"`, a file there was no slot for is not read from its start once there
/// is one.
#[test]
fn a_file_without_a_slot_at_the_start_keeps_its_place() {
    let dir = Dir::new("no-slot-at-start");
    for n in ["a.log", "b.log", "c.log"] {
        append(&dir.0.join(n), "history\n");
    }
    let env = CollectorEnv::new(Vec::new(), 1);
    let mut t = frugal(FileSpec::new(vec![dir.0.join("*.log")], StartAt::End), &env);
    t.start(None).expect("start");
    assert!(bodies(&mut t).is_empty());
    for n in ["c.log", "b.log", "a.log"] {
        append(&dir.0.join(n), &format!("{n}\n"));
    }
    let mut got: Vec<String> = (0..6).flat_map(|_| bodies(&mut t)).collect();
    got.sort();
    assert_eq!(got, ["a.log", "b.log", "c.log"]);
}

/// The cap is shared, so a rule with many idle files must make room for another rule.
#[test]
fn idle_files_make_room_for_another_rule() {
    let dir = Dir::new("other-rule");
    let archive = dir.0.join("archive");
    std::fs::create_dir(&archive).expect("mkdir");
    for n in ["1.log", "2.log", "3.log"] {
        append(&archive.join(n), "old\n");
    }
    let auth = dir.0.join("auth.log");
    append(&auth, "");
    let env = CollectorEnv::new(Vec::new(), 2);
    let mut big = frugal(
        FileSpec::new(vec![archive.join("*.log")], StartAt::End),
        &env,
    );
    big.start(None).expect("start");
    assert_eq!(env.open_files.in_use(), 2);
    let mut small = frugal(FileSpec::new(vec![auth.clone()], StartAt::End), &env);
    small.start(None).expect("start");
    append(&auth, "login\n");
    let mut got = Vec::new();
    for _ in 0..4 {
        assert!(bodies(&mut big).is_empty());
        got.extend(bodies(&mut small));
    }
    assert_eq!(got, ["login"]);
}

/// Two files and one slot: `b.log` has been read and closed, and `a.log` holds the slot.
fn with_b_parked(dir: &Dir) -> (FileTail, PathBuf) {
    let (a, b) = (dir.0.join("a.log"), dir.0.join("b.log"));
    append(&b, "b1\n");
    let env = CollectorEnv::new(Vec::new(), 1);
    let mut t = frugal(
        FileSpec::new(vec![a.clone(), b.clone()], StartAt::Beginning),
        &env,
    );
    t.start(None).expect("start");
    assert_eq!(bodies(&mut t), ["b1"]);
    append(&a, "a1\n");
    assert_eq!(drain(&mut t), ["a1"]);
    assert_eq!(t.parked.values().map(|p| &p.path).collect::<Vec<_>>(), [&b]);
    (t, b)
}

fn drain(t: &mut FileTail) -> Vec<String> {
    (0..6).flat_map(|_| bodies(t)).collect()
}

#[test]
fn a_file_rotated_while_it_is_not_open_is_read_to_its_end() {
    let dir = Dir::new("parked-rotated");
    let (mut t, b) = with_b_parked(&dir);
    t.rotated_grace = Duration::from_secs(3600);
    let old = dir.0.join("b.log.1");
    append(&b, "b2\n");
    std::fs::rename(&b, &old).expect("rename");
    append(&b, "new\n");
    let mut got = drain(&mut t);
    got.sort();
    assert_eq!(got, ["b2", "new"]);

    // Renamed with nothing left in it: its writer may not have moved on yet.
    let dir = Dir::new("parked-rotated-quiet");
    let (mut t, b) = with_b_parked(&dir);
    t.rotated_grace = Duration::from_secs(3600);
    let old = b.with_file_name("b.log.1");
    std::fs::rename(&b, &old).expect("rename");
    assert!(drain(&mut t).is_empty());
    assert_eq!(t.parked.len(), 1);
    append(&old, "late\n");
    assert_eq!(drain(&mut t), ["late"]);

    // It is let go after the grace.
    append(&b, "new\n");
    assert_eq!(drain(&mut t), ["new"]);
    append(&dir.0.join("a.log"), "a2\n");
    assert_eq!(drain(&mut t), ["a2"]);
    std::fs::rename(&b, dir.0.join("b.log.2")).expect("rename");
    t.rotated_grace = Duration::ZERO;
    assert!(drain(&mut t).is_empty());
    assert!(t.parked.is_empty(), "{:?}", t.parked);
}

#[test]
fn a_file_written_anew_while_it_is_not_open_is_read_from_its_start() {
    let dir = Dir::new("parked-truncated");
    let (mut t, b) = with_b_parked(&dir);
    // Shorter, and then longer than what was read.
    std::fs::write(&b, "x\n").expect("write");
    assert_eq!(drain(&mut t), ["x"]);
    append(&dir.0.join("a.log"), "a2\n");
    assert_eq!(drain(&mut t), ["a2"]);
    std::fs::write(&b, "longer than before\n").expect("write");
    assert_eq!(drain(&mut t), ["longer than before"]);
    // Deleted: a new file is not taken for the old one.
    append(&dir.0.join("a.log"), "a3\n");
    assert_eq!(drain(&mut t), ["a3"]);
    std::fs::remove_file(&b).expect("remove");
    assert!(drain(&mut t).is_empty());
    assert!(t.parked.is_empty(), "{:?}", t.parked);
    append(&b, "longer than before\nagain\n");
    assert_eq!(drain(&mut t), ["longer than before", "again"]);
}

/// A last line without its newline does not keep a file open, and is sent once, whole.
#[test]
fn an_unfinished_line_does_not_hold_a_slot() {
    let dir = Dir::new("parked-partial");
    let (a, b) = (dir.0.join("a.log"), dir.0.join("b.log"));
    append(&a, "a1\nunfin");
    append(&b, "b1\n");
    let env = CollectorEnv::new(Vec::new(), 1);
    let mut t = frugal(
        FileSpec::new(vec![a.clone(), b.clone()], StartAt::Beginning),
        &env,
    );
    t.start(None).expect("start");
    assert_eq!(drain(&mut t), ["a1", "b1"]);
    assert_eq!(file_positions(&t.checkpoint())[&a].offset, 3);
    append(&a, "ished\n");
    assert_eq!(drain(&mut t), ["unfinished"]);
}

/// The lines left in a file rotated while the agent was stopped wait for a slot as well.
#[test]
fn a_file_rotated_while_stopped_waits_for_a_slot() {
    let dir = Dir::new("stopped-no-slot");
    let path = dir.0.join("a.log");
    append(&path, "one\n");
    let env = CollectorEnv::new(Vec::new(), 1);
    let spec = FileSpec::new(vec![path.clone()], StartAt::End);
    let mut t = frugal(spec.clone(), &env);
    t.start(None).expect("start");
    let cp = t.checkpoint();
    drop(t);
    append(&path, "two\n");
    std::fs::rename(&path, dir.0.join("a.log.1")).expect("rename");
    append(&path, "three\n");
    let mut t = frugal(spec, &env);
    t.start(Some(cp)).expect("restart");
    let mut got = drain(&mut t);
    got.sort();
    assert_eq!(got, ["three", "two"]);
}

/// Killed while it still reads a file that was just rotated, the agent has two files of one path
/// to go on with.
#[test]
fn a_file_being_finished_after_rotation_is_resumed_after_a_crash() {
    let dir = Dir::new("rotated-crash");
    let path = dir.0.join("auth.log");
    append(&path, "one\ntwo\nthree\nfour\n");
    let spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
    let mut t = tail_spec(spec.clone(), CollectorEnv::default());
    t.start(None).expect("start");
    let some = |t: &mut FileTail, max: usize| {
        let batch = t.poll(max, Duration::ZERO).expect("poll");
        let bodies: Vec<String> = batch.events.into_iter().filter_map(|e| e.body).collect();
        (bodies, batch.checkpoint)
    };
    assert_eq!(some(&mut t, 1).0, ["one"]);
    std::fs::rename(&path, dir.0.join("auth.log.1")).expect("rename");
    append(&path, "five\n");

    // One event at a time, with a crash after each: only the checkpoint of the last batch is left.
    let mut got = Vec::new();
    for _ in 0..12 {
        let (bodies, cp) = some(&mut t, 1);
        got.extend(bodies);
        // As it is saved and read back.
        let json = serde_json::to_string(&cp.expect("checkpoint")).expect("json");
        let cp = serde_json::from_str(&json).expect("checkpoint");
        t = tail_spec(spec.clone(), CollectorEnv::default());
        t.start(Some(cp)).expect("restart");
    }
    got.sort();
    assert_eq!(got, ["five", "four", "three", "two"]);
    // Nothing is kept of a file that is done with.
    assert!(bodies(&mut t).is_empty());
    let cp = serde_json::to_string(&t.checkpoint()).expect("json");
    assert!(!cp.contains("\"rotated\":"), "{cp}");
}

/// The names of older files shift while the agent looks for the one it was reading.
#[test]
fn a_file_renamed_while_it_is_looked_for_is_still_found() {
    let dir = Dir::new("shifting");
    let path = dir.0.join("auth.log");
    let named = |i: u32| dir.0.join(format!("auth.log.{i}"));
    append(&path, "one\n");
    let spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
    let cp = read_and_stop(&spec);
    append(&path, "two\n");
    std::fs::rename(&path, named(1)).expect("rename");
    append(&path, "three\n");
    // As after the listing: the name it had is gone, and the new one is not there yet.
    std::fs::rename(named(1), dir.0.join("moving")).expect("rename");
    let mover = {
        let (from, to) = (dir.0.join("moving"), named(2));
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            std::fs::rename(from, to).expect("rename");
        })
    };
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(Some(cp)).expect("restart");
    mover.join().expect("join");
    let mut got = drain(&mut t);
    got.sort();
    assert_eq!(got, ["three", "two"]);
}

fn utf16(text: &str, big_endian: bool) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| {
            if big_endian {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            }
        })
        .collect()
}

fn append_bytes(path: &Path, bytes: &[u8]) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open");
    f.write_all(bytes).expect("write");
}

/// SQL Server and PowerShell 5.1 write such files. The bytes of some characters look like a line
/// feed: U+0A0A, U+010A, U+0A00. Others start a file in UTF-8 with a byte order mark.
#[test]
fn a_file_with_a_byte_order_mark_is_read_as_text_wherever_a_write_ends() {
    let dir = Dir::new("utf16");
    let text =
        "\u{feff}password=hunter2\r\n\r\n\u{a0a}\u{10a}\u{a00}\nna\u{ef}ve \u{1f600}\r\r\nlast\n";
    let want = [
        "password=hunter2",
        "\u{a0a}\u{10a}\u{a00}",
        "na\u{ef}ve \u{1f600}\r",
        "last",
    ];
    for (name, bytes) in [
        ("little", utf16(text, false)),
        ("big", utf16(text, true)),
        ("utf-8", text.as_bytes().to_vec()),
    ] {
        for split in 0..=bytes.len() {
            let path = dir.0.join(format!("{name}-{split}.log"));
            append_bytes(&path, &bytes[..split]);
            let mut t = tail(&path, StartAt::Beginning);
            t.start(None).expect("start");
            let first = t.poll(1000, Duration::ZERO).expect("poll");
            let mut got: Vec<String> = first.events.into_iter().filter_map(|e| e.body).collect();
            // Every other time the agent is restarted in between.
            if split % 2 == 0 {
                t = tail(&path, StartAt::Beginning);
                t.start(first.checkpoint).expect("restart");
            }
            append_bytes(&path, &bytes[split..]);
            got.extend(bodies(&mut t));
            assert_eq!(got, want, "{name}, split at {split}");
        }
    }
}

#[test]
fn utf_16_from_the_end_after_truncation_and_in_long_lines() {
    let dir = Dir::new("utf16-more");
    let path = dir.0.join("a.log");
    append_bytes(&path, &utf16("\u{feff}old\n", false));
    // The writer is half way through a character.
    append_bytes(&path, b"n");
    let mut spec = FileSpec::new(vec![path.clone()], StartAt::End);
    spec.max_line_bytes = 8;
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(None).expect("start");
    assert!(bodies(&mut t).is_empty());
    append_bytes(&path, b"\0");
    append_bytes(
        &path,
        &utf16("ew\n12345678\n123456789\n\u{20ac}\u{20ac}\u{20ac}\n", false),
    );
    let batch = t.poll(1000, Duration::ZERO).expect("poll");
    let got: Vec<_> = batch
        .events
        .iter()
        .map(|e| {
            (
                e.body.as_deref().unwrap_or_default(),
                e.attrs.contains_key("truncated"),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("new", false),
            ("12345678", false),
            ("12345678", true),
            ("\u{20ac}\u{20ac}", true),
        ]
    );

    // Emptied by copytruncate: the writer goes on without a byte order mark.
    std::fs::write(&path, b"").expect("truncate");
    assert!(bodies(&mut t).is_empty());
    append_bytes(&path, &utf16("next\n", false));
    assert_eq!(bodies(&mut t), ["next"]);
    // Then something else writes it anew, in UTF-8.
    std::fs::write(&path, b"").expect("truncate");
    assert!(bodies(&mut t).is_empty());
    append(&path, "plain\n");
    assert_eq!(bodies(&mut t), ["plain"]);
}

/// Empties `path` and writes `text`, keeping its identity: copytruncate, or a new file that was
/// given the inode number of a deleted one.
fn rewrite(path: &Path, text: &str) {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .expect("open");
    f.write_all(text.as_bytes()).expect("write");
}

const FIVE: [&str; 5] = ["new 1", "new 2", "new 3", "new 4", "new 5"];

#[test]
fn a_file_written_anew_while_stopped_is_read_from_its_start_even_if_longer() {
    for start_at in [StartAt::Beginning, StartAt::End] {
        let dir = Dir::new("anew-stopped");
        let path = dir.0.join("app.log");
        append(&path, "");
        let spec = FileSpec::new(vec![path.clone()], start_at);
        let mut t = tail_spec(spec.clone(), CollectorEnv::default());
        t.start(None).expect("start");
        append(&path, "old 1\nold 2\n");
        let cp = t.poll(100, Duration::ZERO).expect("poll").checkpoint;
        drop(t);
        rewrite(&path, &(FIVE.join("\n") + "\n"));

        let mut t = tail_spec(spec.clone(), CollectorEnv::default());
        t.start(cp).expect("restart");
        let batch = t.poll(100, Duration::ZERO).expect("poll");
        let got: Vec<_> = batch.events.into_iter().filter_map(|e| e.body).collect();
        assert_eq!(got, FIVE, "{start_at:?}");

        // Only added to, it is not read again.
        append(&path, "new 6\n");
        let mut t = tail_spec(spec, CollectorEnv::default());
        t.start(batch.checkpoint).expect("restart");
        assert_eq!(bodies(&mut t), ["new 6"], "{start_at:?}");
    }
}

/// The same while every slot is taken: it is only opened, and so recognised, later.
#[test]
fn a_file_written_anew_while_stopped_is_read_from_its_start_once_there_is_a_slot() {
    // Longer than it was, and as long.
    for new in [&FIVE[..], &FIVE[..2]] {
        let dir = Dir::new("anew-no-slot");
        let (a, b) = (dir.0.join("a.log"), dir.0.join("b.log"));
        append(&a, "a\n");
        append(&b, "old 1\nold 2\n");
        let spec = FileSpec::new(vec![dir.0.join("*.log")], StartAt::Beginning);
        let cp = read_and_stop(&spec);
        rewrite(&b, &(new.join("\n") + "\n"));
        let mut t = frugal(spec, &CollectorEnv::new(Vec::new(), 1));
        t.start(Some(cp)).expect("restart");
        let got: Vec<String> = (0..6).flat_map(|_| bodies(&mut t)).collect();
        assert_eq!(got, new);
    }
}

/// A file that was let go, and one that later has its identity.
#[test]
fn a_file_let_go_and_written_anew_is_read_from_its_start() {
    let dir = Dir::new("anew-retired");
    let (path, away) = (dir.0.join("app.log"), dir.0.join("away"));
    append(&path, "old 1\nold 2\n");
    let mut t = tail(&path, StartAt::Beginning);
    t.start(None).expect("start");
    assert_eq!(bodies(&mut t), ["old 1", "old 2"]);
    std::fs::rename(&path, &away).expect("rename");
    assert!(bodies(&mut t).is_empty());
    assert!(t.harvesters.is_empty());
    rewrite(&away, &(FIVE.join("\n") + "\n"));
    std::fs::rename(&away, &path).expect("rename back");
    assert_eq!(bodies(&mut t), FIVE);
}

/// Checkpoints written by 0.1.0 say only how far a file was read.
#[test]
fn a_position_without_a_mark_is_resumed() {
    let dir = Dir::new("no-mark");
    let path = dir.0.join("app.log");
    append(&path, "one\ntwo\n");
    let (dev, ino) = path_id(&path).expect("id").expect("exists").0;
    let cp = serde_json::json!({
        "kind": "file",
        "files": { path.to_str().expect("utf-8"): { "dev": dev, "ino": ino, "offset": 4 } },
    });
    let mut t = tail(&path, StartAt::Beginning);
    t.start(Some(serde_json::from_value(cp).expect("checkpoint")))
        .expect("start");
    assert_eq!(bodies(&mut t), ["two"]);
}

/// logrotate's copytruncate while the agent was stopped: what was written before it is only in
/// the copy, which is a file never seen before.
#[test]
fn lines_left_in_the_copy_of_a_file_truncated_while_stopped_are_read_first() {
    for (pattern, start_at) in [
        ("app.log", StartAt::Beginning),
        ("app.log", StartAt::End),
        ("app.log*", StartAt::Beginning),
        ("app.log*", StartAt::End),
    ] {
        // Shorter and longer than what was read before.
        for new in [&FIVE[..1], &FIVE[..]] {
            let what = format!("{pattern} {start_at:?} {}", new.len());
            let dir = Dir::new("copytruncate-stopped");
            let path = dir.0.join("app.log");
            append(&path, "");
            let spec = FileSpec::new(vec![dir.0.join(pattern)], start_at);
            let mut t = tail_spec(spec.clone(), CollectorEnv::default());
            t.start(None).expect("start");
            append(&path, "old 1\nold 2\n");
            let cp = t.poll(100, Duration::ZERO).expect("poll").checkpoint;
            drop(t);
            append(&path, "old 3\nold 4\n");
            std::fs::copy(&path, dir.0.join("app.log.1")).expect("copy");
            // Neither an earlier copy nor something else with a like name.
            let earlier = File::create(dir.0.join("app.log.2")).expect("create");
            (&earlier)
                .write_all(b"older 1\nolder 2\nolder 3\n")
                .expect("write");
            let yesterday = SystemTime::now() - Duration::from_secs(86_400);
            earlier.set_modified(yesterday).expect("set time");
            append(&dir.0.join("app.log.gz"), "old 1\nold 2\nnot text\n");
            if pattern.contains('*') {
                std::fs::remove_file(dir.0.join("app.log.2")).expect("remove");
                std::fs::remove_file(dir.0.join("app.log.gz")).expect("remove");
            }
            rewrite(&path, &(new.join("\n") + "\n"));

            let mut t = tail_spec(spec, CollectorEnv::default());
            t.start(cp).expect("restart");
            let mut want = vec!["old 3", "old 4"];
            want.extend(new);
            assert_eq!(bodies(&mut t), want, "{what}");
            assert!(bodies(&mut t).is_empty(), "{what}");
        }
    }
}

/// copytruncate while the agent runs, under a glob that matches the copy too.
#[test]
fn a_copy_made_by_copytruncate_is_not_sent_again() {
    for idle in [false, true] {
        let dir = Dir::new("copytruncate-glob");
        let path = dir.0.join("app.log");
        append(&path, "old 1\nold 2\n");
        let spec = FileSpec::new(vec![dir.0.join("app.log*")], StartAt::Beginning);
        let mut t = tail_spec(spec, CollectorEnv::default());
        t.start(None).expect("start");
        assert_eq!(bodies(&mut t), ["old 1", "old 2"]);
        // The last line may be written just before the copy is made.
        if !idle {
            append(&path, "old 3\n");
        }
        std::fs::copy(&path, dir.0.join("app.log.1")).expect("copy");
        rewrite(&path, "new 1\n");
        let mut got: Vec<String> = (0..3).flat_map(|_| bodies(&mut t)).collect();
        got.sort();
        let want: &[&str] = if idle {
            &["new 1"]
        } else {
            &["new 1", "old 3"]
        };
        assert_eq!(got, want, "idle: {idle}");
    }
}

/// Lines written between the last read and the truncation are only in the copy, which a plain
/// path does not match.
#[test]
fn lines_written_just_before_a_truncation_are_read_from_the_copy() {
    for slots in [8, 1] {
        let dir = Dir::new("copytruncate-late");
        let (path, other) = (dir.0.join("app.log"), dir.0.join("b.log"));
        append(&path, "old 1\nold 2\n");
        append(&other, "");
        let spec = FileSpec::new(vec![path.clone(), other.clone()], StartAt::Beginning);
        let mut t = frugal(spec, &CollectorEnv::new(Vec::new(), slots));
        t.start(None).expect("start");
        assert_eq!(bodies(&mut t), ["old 1", "old 2"]);
        // With one slot, app.log is closed for this.
        append(&other, "b\n");
        let got: Vec<String> = (0..3).flat_map(|_| bodies(&mut t)).collect();
        assert_eq!(got, ["b"], "{slots}");
        append(&path, "old 3\n");
        std::fs::copy(&path, dir.0.join("app.log.1")).expect("copy");
        rewrite(&path, "new 1\n");
        let mut got: Vec<String> = (0..6).flat_map(|_| bodies(&mut t)).collect();
        got.sort();
        assert_eq!(got, ["new 1", "old 3"], "{slots}");
    }
}

/// Seen while it is being made, before the truncation, and at every size.
#[test]
fn a_copy_is_left_alone_until_the_file_is_truncated() {
    let dir = Dir::new("copy-in-progress");
    let (path, copy) = (dir.0.join("app.log"), dir.0.join("app.log.1"));
    let old = "a line that is long enough to go past what is compared 1\nold 2\nold 3\n";
    append(&path, old);
    let spec = FileSpec::new(vec![dir.0.join("app.log*")], StartAt::Beginning);
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(None).expect("start");
    assert_eq!(bodies(&mut t).len(), 3);
    append(&copy, "");
    for part in old.as_bytes().chunks(7) {
        append_bytes(&copy, part);
        assert!(bodies(&mut t).is_empty());
    }
    append(&path, "old 4\n");
    append(&copy, "old 4\n");
    assert_eq!(bodies(&mut t), ["old 4"]);
    rewrite(&path, "new 1\n");
    let got: Vec<String> = (0..3).flat_map(|_| bodies(&mut t)).collect();
    assert_eq!(got, ["new 1"]);

    // The next time round, the first copy is renamed.
    std::fs::rename(&copy, dir.0.join("app.log.2")).expect("rename");
    append(&path, "new 2\n");
    std::fs::copy(&path, &copy).expect("copy");
    // Longer than what it replaces.
    rewrite(&path, "newer 1\nnewer 2\n");
    let mut got: Vec<String> = (0..3).flat_map(|_| bodies(&mut t)).collect();
    got.sort();
    assert_eq!(got, ["new 2", "newer 1", "newer 2"]);
}

/// A copy made by hand is not sent, but what is added to it later is; and a file that only has
/// a like name is read at once.
#[test]
fn a_copy_that_is_kept_is_followed_from_its_end() {
    let dir = Dir::new("copy-kept");
    let (path, copy) = (dir.0.join("app.log"), dir.0.join("app.log.bak"));
    append(&path, "old 1\nold 2\n");
    let spec = FileSpec::new(vec![dir.0.join("app.log*")], StartAt::Beginning);
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(None).expect("start");
    assert_eq!(bodies(&mut t), ["old 1", "old 2"]);
    std::fs::copy(&path, &copy).expect("copy");
    append(&dir.0.join("app.log2"), "another 1\n");
    assert_eq!(bodies(&mut t), ["another 1"]);
    t.copy_wait = Duration::ZERO;
    assert!(bodies(&mut t).is_empty());
    append(&copy, "added\n");
    assert_eq!(bodies(&mut t), ["added"]);
}

/// The one that was being read is `.3`, or was deleted since. `.2` and `.1` came and went.
#[test]
fn files_that_came_and_went_while_stopped_are_read_in_order() {
    for (deleted, slots) in [(false, 8), (true, 8), (false, 1), (true, 1)] {
        let dir = Dir::new("came-and-went");
        let path = dir.0.join("cron");
        let nth = |n: u32| dir.0.join(format!("cron.{n}"));
        append(&nth(1), "read long ago\n");
        append(&path, "one\n");
        let spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
        let cp = read_and_stop(&spec);
        std::fs::rename(nth(1), nth(4)).expect("rename");
        append(&path, "two\n");
        for text in ["three\n", "four\n", "five\n"] {
            // Apart, so that their times differ.
            thread::sleep(Duration::from_millis(5));
            for n in (1..3).rev() {
                let _ = std::fs::rename(nth(n), nth(n + 1));
            }
            std::fs::rename(&path, nth(1)).expect("rename");
            append(&path, text);
        }
        if deleted {
            std::fs::remove_file(nth(3)).expect("remove");
        }
        // Not rotations of it, and one that cannot be read as it is.
        for other in ["cron.log", "cron2", "cron.1.gz", "cron-apt.1"] {
            append(&dir.0.join(other), "something else\n");
        }
        let mut t = frugal(spec, &CollectorEnv::new(Vec::new(), slots));
        t.start(Some(cp)).expect("restart");
        let mut got: Vec<String> = (0..12).flat_map(|_| bodies(&mut t)).collect();
        let mut want = vec!["two", "three", "four", "five"];
        want.drain(..usize::from(deleted));
        if slots == 1 {
            got.sort();
            want.sort_unstable();
        }
        assert_eq!(got, want, "deleted: {deleted}, {slots} slots");
    }
}

/// Checkpoints written by 0.1.0 do not say when a file was read. If it is still there, what is newer
/// came after it.
#[test]
fn files_that_came_and_went_are_read_after_an_upgrade_from_0_1_0() {
    let dir = Dir::new("came-and-went-old");
    let path = dir.0.join("cron");
    let nth = |n: u32| dir.0.join(format!("cron.{n}"));
    append(&nth(1), "read long ago\n");
    thread::sleep(Duration::from_millis(15));
    append(&path, "one\n");
    let spec = FileSpec::new(vec![path.clone()], StartAt::End);
    let id = path_id(&path).expect("id").expect("there").0;
    let cp = Checkpoint::File {
        files: BTreeMap::from([(path.clone(), FilePosition::at(id, 4))]),
        rotated: Vec::new(),
        paths: None,
        audit_events: Vec::new(),
    };
    append(&path, "two\n");
    for text in ["three\n", "four\n", "five\n"] {
        thread::sleep(Duration::from_millis(15));
        for n in (1..5).rev() {
            let _ = std::fs::rename(nth(n), nth(n + 1));
        }
        std::fs::rename(&path, nth(1)).expect("rename");
        append(&path, text);
    }
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(Some(cp)).expect("start");
    let got: Vec<String> = (0..6).flat_map(|_| bodies(&mut t)).collect();
    assert_eq!(got, ["two", "three", "four", "five"]);
}

/// As if nothing had been read for a while.
fn stall(t: &mut FileTail) {
    t.last_look = Instant::now()
        .checked_sub(STALLED_AFTER)
        .expect("the host is up for longer");
}

/// While the disk is full nothing is read, maybe for days. The files that came and went meanwhile are
/// next to the log, as after a stop.
#[test]
fn files_that_came_and_went_while_nothing_was_read_are_read() {
    for deleted in [false, true] {
        let dir = Dir::new("stalled");
        let path = dir.0.join("audit.log");
        let nth = |n: u32| dir.0.join(format!("audit.log.{n}"));
        append(&nth(1), "read long ago\n");
        append(&path, "one\n");
        let spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
        let mut t = tail_spec(spec, CollectorEnv::default());
        t.start(None).expect("start");
        assert_eq!(bodies(&mut t), ["one"]);
        append(&path, "two\n");
        for text in ["three\n", "four\n", "five\n"] {
            thread::sleep(Duration::from_millis(15));
            for n in (1..5).rev() {
                let _ = std::fs::rename(nth(n), nth(n + 1));
            }
            std::fs::rename(&path, nth(1)).expect("rename");
            append(&path, text);
        }
        // Not on Windows, where it is not gone while it is open.
        if deleted && cfg!(unix) {
            std::fs::remove_file(nth(3)).expect("remove");
        }
        stall(&mut t);
        let got: Vec<String> = (0..12).flat_map(|_| bodies(&mut t)).collect();
        assert_eq!(got, ["two", "three", "four", "five"], "deleted: {deleted}");
        append(&path, "six\n");
        assert_eq!(bodies(&mut t), ["six"]);
    }
}

/// Writes, both kinds of rotation and restarts in any order: every line is sent, and only once.
/// `ROTATION_RUNS` sets how many orders are tried.
#[test]
fn any_order_of_writes_rotations_and_restarts_sends_each_line_once() {
    let runs: u64 = std::env::var("ROTATION_RUNS").map_or(24, |n| n.parse().expect("a number"));
    // Most of the time is spent waiting for files that are gone.
    thread::scope(|s| {
        for worker in 0..8 {
            s.spawn(move || {
                for seed in (worker..runs).step_by(8) {
                    rotate_in_any_order(seed, Kind::Lines);
                }
            });
        }
    });
}

/// The same for events of several lines. A rotation or the time may part them.
#[test]
fn any_order_of_writes_rotations_and_restarts_sends_each_line_of_an_event_once() {
    let runs: u64 = std::env::var("ROTATION_RUNS").map_or(24, |n| n.parse().expect("a number"));
    thread::scope(|s| {
        for worker in 0..8 {
            s.spawn(move || {
                for seed in (worker..runs).step_by(8) {
                    rotate_in_any_order(seed, Kind::Multiline);
                }
            });
        }
    });
}

/// The same for the audit log, whose events are several records, mixed with those of others. A
/// rotation or the time may part them, but each record is sent, and only once.
#[test]
fn any_order_of_writes_rotations_and_restarts_sends_each_audit_record_once() {
    let runs: u64 = std::env::var("ROTATION_RUNS").map_or(24, |n| n.parse().expect("a number"));
    thread::scope(|s| {
        for worker in 0..8 {
            s.spawn(move || {
                for seed in (worker..runs).step_by(8) {
                    rotate_in_any_order(seed, Kind::Audit);
                }
            });
        }
    });
}

/// What is written in [`rotate_in_any_order`].
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Lines,
    Multiline,
    Audit,
}

fn rotate_in_any_order(seed: u64, kind: Kind) {
    // xorshift: the same runs every time.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(seed + 1);
    let mut roll = |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % n
    };
    let dir = Dir::new(&format!("any-order-{kind:?}-{seed}"));
    let path = dir.0.join("app.log");
    append(&path, "");
    let pattern = if roll(2) == 0 { "app.log" } else { "app.log*" };
    let start_at = if roll(2) == 0 {
        StartAt::Beginning
    } else {
        StartAt::End
    };
    let slots = [1, 2, 8][usize::try_from(roll(3)).expect("small")];
    let mut spec = FileSpec::new(vec![dir.0.join(pattern)], start_at);
    match kind {
        Kind::Lines => {}
        Kind::Multiline => {
            spec.multiline = Some(MultilineConfig {
                pattern: "^event".into(),
                negate: true,
                match_: agent_config::MultilineMatch::After,
                max_lines: 500,
            });
        }
        Kind::Audit => spec.format = FileFormat::Auditd,
    }
    // Audit events that are not written to their end, and how many of their records are. `records`
    // are the parts of events that were written, `items` those in what was sent.
    let mut open: Vec<(u32, u32)> = Vec::new();
    let mut records = Vec::new();
    let items = |batch: Batch| -> Vec<String> {
        let mut out = Vec::new();
        for event in batch.events {
            if let Some(body) = event.body {
                let parts = body.lines().map(|l| l.trim_start_matches("event "));
                out.extend(parts.map(|l| l.trim().to_owned()));
                continue;
            }
            for record in event.fields["records"].as_array().expect("records") {
                out.push(record["item"].as_str().expect("item").to_owned());
            }
        }
        out
    };
    let tail = || frugal(spec.clone(), &CollectorEnv::new(Vec::new(), slots));
    let mut t = tail();
    t.start(None).expect("start");
    let mut cp = t.poll(100, Duration::ZERO).expect("poll").checkpoint;
    let mut running = true;
    let (mut written, mut got, mut history) = (0, Vec::new(), String::new());
    // How many rotations are waiting to be read.
    let mut rotated = 0;
    // Whether anything in the file now at `path` was read: without that, there is nothing to
    // know a copy by, and a plain path leaves it out.
    let mut begun = false;
    for _ in 0..40 {
        match roll(8) {
            0..=2 if kind == Kind::Multiline => {
                for _ in 0..=roll(9) {
                    let (serial, n) = open.pop().unwrap_or_default();
                    let new = n == 0 || roll(3) == 0;
                    let (serial, n) = if new { (serial + 1, 0) } else { (serial, n) };
                    let item = format!("{serial}.{n}");
                    let start = if new { "event " } else { "  " };
                    append(&path, &format!("{start}{item}\n"));
                    records.push(item);
                    open.push((serial, n + 1));
                }
                history += "write ";
            }
            0..=2 if kind == Kind::Audit => {
                for _ in 0..=roll(9) {
                    if open.is_empty() || roll(3) == 0 {
                        open.push((written, 0));
                        written += 1;
                    }
                    let at = usize::try_from(roll(open.len() as u64)).expect("small");
                    let (serial, n) = &mut open[at];
                    if *n == 3 {
                        append(&path, &format!("type=EOE msg=audit(10.000:{serial}): \n"));
                        open.remove(at);
                    } else {
                        let item = format!("{serial}.{n}");
                        append(
                            &path,
                            &format!("type=PATH msg=audit(10.000:{serial}): item={item}\n"),
                        );
                        records.push(item);
                        *n += 1;
                    }
                }
                history += "write ";
            }
            0..=2 => {
                for _ in 0..=roll(6) {
                    append(&path, &format!("line {written}\n"));
                    written += 1;
                }
                history += "write ";
            }
            3 | 4 if rotated < 3 => {
                let nth = |n: u32| dir.0.join(format!("app.log.{n}"));
                // Apart, so that the times of the files differ: Linux may count them in steps of
                // some milliseconds.
                thread::sleep(Duration::from_millis(15));
                // The oldest is deleted, and a new file may get its inode number, as on ext4,
                // unless the agent has it open. NTFS never does that.
                // An event may wait for seconds for its end, and files are not deleted that soon after
                // they were written.
                let keep = if kind == Kind::Lines { 4 } else { 40 };
                let oldest = path_id(&nth(keep)).expect("id").map(|(id, _)| id);
                let is_open = running && t.harvesters.iter().any(|h| Some(h.id) == oldest);
                let freed = dir.0.join("freed");
                let reused = std::fs::rename(nth(keep), &freed).is_ok()
                    && !is_open
                    && roll(3) > 0
                    && cfg!(unix);
                for n in (1..keep).rev() {
                    let _ = std::fs::rename(nth(n), nth(n + 1));
                }
                let create = |new: &Path, text: &str| {
                    if reused {
                        std::fs::rename(&freed, new).expect("reuse");
                        rewrite(new, text);
                    } else {
                        let _ = std::fs::remove_file(&freed);
                        append(new, text);
                    }
                };
                if roll(2) == 0 || (pattern == "app.log" && running && !begun) {
                    std::fs::rename(&path, nth(1)).expect("rename");
                    create(&path, "");
                    history += "rename ";
                } else {
                    create(&nth(1), &std::fs::read_to_string(&path).expect("read"));
                    rewrite(&path, "");
                    history += "copytruncate ";
                }
                if reused {
                    history += "(reused) ";
                }
                rotated += 1;
                begun = false;
            }
            5 if running => {
                running = false;
                history += "stop ";
            }
            _ => {
                if !running {
                    t = tail();
                    t.start(cp.clone()).expect("restart");
                    running = true;
                    history += "start ";
                }
                if rotated > 1 {
                    stall(&mut t);
                }
                for _ in 0..6 {
                    let batch = t.poll(100, Duration::ZERO).expect("poll");
                    cp.clone_from(&batch.checkpoint);
                    if kind != Kind::Lines {
                        got.extend(items(batch));
                    } else {
                        got.extend(batch.events.into_iter().filter_map(|e| e.body));
                    }
                }
                rotated = 0;
                begun = std::fs::metadata(&path).expect("metadata").len() > 0;
                history += "poll ";
                let mut sorted = got.clone();
                if kind != Kind::Lines {
                    sorted.sort();
                    let twice = sorted.windows(2).find(|w| w[0] == w[1]);
                    assert_eq!(
                        twice, None,
                        "seed {seed}, {pattern}, {slots} slots: {history}"
                    );
                    continue;
                }
                sorted.sort_by_key(|l| l[5..].parse::<u32>().unwrap_or(u32::MAX));
                let want: Vec<String> = (0..written).map(|n| format!("line {n}")).collect();
                assert_eq!(
                    sorted, want,
                    "seed {seed}, {pattern}, {start_at:?}, {slots} slots: {history}"
                );
            }
        }
    }
    if kind == Kind::Lines {
        return;
    }
    if !running {
        t = tail();
        t.start(cp).expect("restart");
    } else if rotated > 1 {
        stall(&mut t);
    }
    // Those that were never finished are sent after a while.
    let deadline = Instant::now() + Duration::from_secs(60);
    let quiet = Instant::now() + multiline::FLUSH_AFTER * 3 / 2;
    while Instant::now() < quiet || (got.len() < records.len() && Instant::now() < deadline) {
        got.extend(items(
            t.poll(100, Duration::from_millis(100)).expect("poll"),
        ));
    }
    got.sort();
    records.sort();
    assert_eq!(
        got, records,
        "seed {seed}, {pattern}, {start_at:?}, {slots} slots: {history}"
    );
}

/// `start_at = "end"` is for what was there before the rule: a file that is created while the
/// agent is stopped is new, as it would be if the agent were running.
#[test]
fn a_file_created_while_stopped_is_read_from_its_start() {
    let dir = Dir::new("created-stopped");
    let spec = FileSpec::new(vec![dir.0.join("*.log")], StartAt::End);
    // Whether or not there was a file before.
    for (day, new) in [("1.log", "2.log"), ("3.log", "4.log")] {
        append(&dir.0.join(day), "history\n");
        let cp = read_and_stop(&spec);
        append(&dir.0.join(new), "first\n");
        let mut t = tail_spec(spec.clone(), CollectorEnv::default());
        t.start(Some(cp)).expect("restart");
        assert_eq!(bodies(&mut t), ["first"], "{new}");
    }
    for n in 1..5 {
        std::fs::remove_file(dir.0.join(format!("{n}.log"))).expect("remove");
    }
    let cp = read_and_stop(&spec);
    append(&dir.0.join("5.log"), "first\n");
    let mut t = tail_spec(spec, CollectorEnv::default());
    t.start(Some(cp)).expect("restart");
    assert_eq!(bodies(&mut t), ["first"]);

    // Files the rule did not read before are not new.
    let cp = t.poll(100, Duration::ZERO).expect("poll").checkpoint;
    append(&dir.0.join("other.txt"), "history\n");
    let wider = FileSpec::new(vec![dir.0.join("*.log"), dir.0.join("*.txt")], StartAt::End);
    let mut t = tail_spec(wider, CollectorEnv::default());
    t.start(cp).expect("restart");
    assert!(bodies(&mut t).is_empty());
}

#[test]
fn rotations_are_told_from_other_logs_by_their_names() {
    for name in [
        "cron.1",
        "cron-20261228",
        "cron-20261228-1798412345",
        "cron.2026-12-28",
    ] {
        assert!(is_rotation_of("cron", name), "{name}");
    }
    for name in [
        "cron",
        "cron.",
        "cron2",
        "cron.log",
        "cron.log.1",
        "cron-apt.1",
        "cron.1.gz",
        "acron.1",
    ] {
        assert!(!is_rotation_of("cron", name), "{name}");
    }
}
