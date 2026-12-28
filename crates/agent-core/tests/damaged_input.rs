//! Damaged and hostile input. Whoever can write to a log can choose what the agent parses, and
//! a panic ends the whole agent: it would start again, read the same line and panic again. So
//! the samples of the presets and parsers are damaged at random and put through every parser
//! and the rule pipeline, which must not panic, must keep every event within its size limit
//! and valid NDJSON, and must not let a redacted secret through.
//!
//! The damage is the same in every run. To look for new problems, for example for a minute:
//! `DAMAGED_INPUT_SECONDS=60 cargo test -p agent-core --test damaged_input`

use std::collections::BTreeMap;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use agent_collectors::file_tail::{FileSpec, FileTail};
use agent_collectors::utmp::{self, Layout};
use agent_collectors::wineventlog::script_block::ScriptBlocks;
use agent_collectors::{Checkpoint, Collector, CollectorEnv, EventTemplate, RawEvent};
use agent_collectors::{auditd, journald, macos_bsm, macos_unified};
use agent_config::linux::OsRelease;
use agent_config::{FileFormat, ParserKind, Rule, StartAt};
use agent_core::{Processor, RuleProcessor, Verdict};
use fastrand::Rng;
use serde_json::{Map, Value};

/// Cases per target in a normal run.
const CASES: u32 = 1500;
const SECRET: &str = "hunter2";

/// What parsers trip over: delimiters, escapes, number limits, half characters.
const NASTY: &[&[u8]] = &[
    b"\"",
    b"\\",
    b"\\\"",
    b"'",
    b"=",
    b"[",
    b"]",
    b"{",
    b"}",
    b"<",
    b">",
    b"|",
    b":",
    b",",
    b" ",
    b"\0",
    b"\n",
    b"\r\n",
    b"\x1d",
    b"\xff",
    b"\xc3",
    b"\xf0\x9f\x98",
    b"\xef\xbb\xbf",
    b"&#0;",
    b"&#x110000;",
    b"&amp;",
    b"&x;",
    b"<![CDATA[",
    b"<!--",
    b"<!DOCTYPE",
    b"\\ud83d",
    b"\\u0000",
    b"-1",
    b"0",
    b"18446744073709551615",
    b"18446744073709551616",
    b"9223372036854775808",
    b"4294967296",
    b"99999999999999999999999999999999",
    b"1e999",
    b"null",
    b"msg=audit(",
    b"a0[1]=",
    b"CEF:",
    "\u{1F600}".as_bytes(),
    "é".as_bytes(),
    "٣".as_bytes(),
    SECRET.as_bytes(),
    b"\\u0068unter2",
];

fn damage(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut data = seeds[rng.usize(..seeds.len())].clone();
    for _ in 0..rng.u32(1..8) {
        let at = rng.usize(..=data.len());
        let most = (data.len() - at).min(1 << rng.u32(0..10));
        let end = at + rng.usize(..=most);
        match rng.u32(..9) {
            0 if at < data.len() => data[at] ^= 1 << rng.u32(..8),
            1 if at < data.len() => data[at] = rng.u8(..),
            2 => drop(data.drain(at..end)),
            3 => data.truncate(at),
            4 => {
                let again = data[at..end].to_vec();
                for _ in 0..rng.u32(1..4) {
                    data.splice(at..at, again.iter().copied());
                }
            }
            5 => {
                let other = &seeds[rng.usize(..seeds.len())];
                let from = rng.usize(..=other.len());
                data.truncate(at);
                data.extend_from_slice(&other[from..]);
            }
            6 => {
                let token = NASTY[rng.usize(..NASTY.len())];
                let times = [1, 1, 1, 2, 40, 3000][rng.usize(..6)];
                data.splice(at..at, token.repeat(times));
            }
            _ => {
                let token = NASTY[rng.usize(..NASTY.len())];
                data.splice(at..end, token.iter().copied());
            }
        }
    }
    data
}

/// Run `target` on damaged `seeds`; a failure shows the input that caused it.
fn attack(name: &str, seeds: &[Vec<u8>], target: impl FnMut(&[u8], &mut Rng)) {
    attack_times(CASES, name, seeds, target);
}

fn attack_times(
    times: u32,
    name: &str,
    seeds: &[Vec<u8>],
    mut target: impl FnMut(&[u8], &mut Rng),
) {
    assert!(!seeds.is_empty(), "{name}: no samples");
    let seconds = std::env::var("DAMAGED_INPUT_SECONDS")
        .ok()
        .map(|s| Duration::from_secs(s.parse().expect("DAMAGED_INPUT_SECONDS")));
    let mut rng = match seconds {
        Some(_) => Rng::new(),
        None => Rng::with_seed(1),
    };
    let started = Instant::now();
    let mut cases = 0;
    let mut slowest = Duration::ZERO;
    while seconds.map_or(cases < times, |s| started.elapsed() < s) {
        let data = damage(&mut rng, seeds);
        let before = Instant::now();
        let result = catch_unwind(AssertUnwindSafe(|| target(&data, &mut rng)));
        slowest = slowest.max(before.elapsed());
        assert!(
            result.is_ok(),
            "{name}, case {cases}: b\"{}\"",
            data.escape_ascii()
        );
        cases += 1;
    }
    let mut out = std::io::stdout();
    writeln!(out, "{name}: {cases} cases, slowest {slowest:?}").expect("print");
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn lines(path: &str) -> Vec<Vec<u8>> {
    read(path)
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

fn files(dir: &str, extension: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut dirs = vec![root().join(dir)];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == extension) {
                out.push(std::fs::read(&path).expect("read"));
            }
        }
    }
    out.sort();
    out
}

fn template() -> EventTemplate {
    EventTemplate::new("r", "test", None, &BTreeMap::new())
}

fn rule(extra: &str) -> Rule {
    toml::from_str(&format!(
        "id = \"r\"\ntype = \"file\"\npaths = [\"/var/log/x.log\"]\nredact = [{{ pattern = 'hunter\\d' }}]\n{extra}"
    ))
    .expect("rule")
}

/// `names`: also look at field names. Only a line that is parsed chooses its own; those of the
/// system's events are not redacted.
fn holds_secret(value: &Value, names: bool) -> bool {
    match value {
        Value::String(s) => s.contains(SECRET),
        Value::Array(items) => items.iter().any(|v| holds_secret(v, names)),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| (names && k.contains(SECRET)) || holds_secret(v, names)),
        _ => false,
    }
}

/// Send `event` on its way as the agent does and check what goes out.
fn send(processor: &mut RuleProcessor, event: RawEvent, rng: &mut Rng) {
    let from_line = event.body.is_some() && event.attrs.is_empty();
    let Verdict::Keep(event) = processor.process(event) else {
        panic!("not kept");
    };
    let max = [600, 4096, 256 * 1024][rng.usize(..3)];
    let Some(line) = event.to_wire_line_within(max) else {
        return;
    };
    assert!(line.len() <= max, "{} bytes, not {max}", line.len());
    assert!(!line.contains(&b'\n'), "more than one line");
    let sent: Value = serde_json::from_slice(&line).expect("valid JSON");
    assert_eq!(sent["v"], 1);
    assert!(sent["fields"].is_object());
    assert!(!holds_secret(&sent, from_line), "a secret got out: {sent}");
}

fn fields_only(ts_us: u64, fields: Map<String, Value>) -> RawEvent {
    template().event(ts_us, None, fields)
}

#[test]
fn line_parsers() {
    let mut seeds = files("crates/agent-config/tests/parsers", "log");
    for path in ["auth.log", "messages", "k8s-audit.log", "dnf5.log"] {
        seeds.extend(lines(&format!("presets/linux/fixtures/{path}")));
    }
    seeds.extend(
        files("crates/agent-config/tests/parsers", "log")
            .iter()
            .flat_map(|f| f.split(|b| *b == b'\n').map(<[u8]>::to_vec))
            .filter(|l| !l.is_empty()),
    );
    seeds.push(br#"{"\u0068unter2":"a","b":[{"c\u0068unter2":"hunter\u0032"}]}"#.to_vec());
    let mut processors: Vec<RuleProcessor> = ParserKind::ALL
        .iter()
        .map(|kind| {
            let mut rule = rule("");
            rule.parser = *kind;
            if *kind == ParserKind::Regex {
                rule.regex = Some(r"(?P<user>\w+)=(?P<value>.*)".into());
            }
            RuleProcessor::new(&[rule]).expect("processor")
        })
        .collect();
    attack("line parsers", &seeds, |data, rng| {
        let body = String::from_utf8_lossy(data).into_owned();
        for processor in &mut processors {
            let event = template().event(1, Some(body.clone()), Map::new());
            send(processor, event, rng);
        }
    });
}

#[test]
fn linux_sources() {
    let mut processor = RuleProcessor::new(&[rule("")]).expect("processor");

    let audit = [read("presets/linux/fixtures/audit.log")];
    attack("auditd", &audit, |data, rng| {
        let mut assembler = auditd::Assembler::new(16 * 1024);
        let mut out = Vec::new();
        let now = Instant::now();
        for (i, line) in data.split(|b| *b == b'\n').enumerate() {
            assembler.push(line, rng.bool(), i as u64, now, &mut out);
        }
        assembler.flush_idle(now + auditd::FLUSH_AFTER, &mut out);
        assert_eq!(assembler.pending_start(), None);
        for event in out {
            send(&mut processor, fields_only(event.ts_us, event.fields), rng);
        }
    });

    attack(
        "journald",
        &lines("presets/linux/fixtures/journal.json"),
        |data, rng| {
            for entry in [journald::parse_line(data), journald::parse_cut_line(data)]
                .into_iter()
                .flatten()
            {
                assert!(journald::is_valid_cursor(&entry.cursor));
                send(&mut processor, fields_only(entry.ts_us, entry.fields), rng);
            }
        },
    );

    for (layout, suffix) in [(Layout::X86_64, ""), (Layout::Aarch64, "-aarch64")] {
        let records: Vec<Vec<u8>> = ["wtmp", "btmp"]
            .iter()
            .flat_map(|log| {
                read(&format!("presets/linux/fixtures/{log}{suffix}"))
                    .chunks(layout.utmp_size())
                    .map(<[u8]>::to_vec)
                    .collect::<Vec<_>>()
            })
            .collect();
        attack("login records", &records, |data, rng| {
            let mut record = data.to_vec();
            record.resize(layout.utmp_size(), rng.u8(..));
            assert!(utmp::decode_utmp(&record[1..], "wtmp", layout).is_none());
            if let Some((ts_us, fields)) = utmp::decode_utmp(&record, "wtmp", layout) {
                send(&mut processor, fields_only(ts_us, fields), rng);
            }
            let _ = utmp::decode_lastlog(data, layout);
        });
    }

    let mut texts = files("presets/linux/fixtures/os-release", "04");
    texts.push(read("presets/linux/fixtures/passwd"));
    attack("os-release and passwd", &texts, |data, _| {
        let text = String::from_utf8_lossy(data);
        let _ = OsRelease::parse(&text).family();
        let _ = utmp::passwd_names(&text);
    });
}

#[test]
fn macos_sources() {
    let mut processor = RuleProcessor::new(&[rule("")]).expect("processor");
    let unified: Vec<Vec<u8>> = files("presets/macos/fixtures/unified", "ndjson")
        .iter()
        .flat_map(|f| f.split(|b| *b == b'\n').map(<[u8]>::to_vec))
        .filter(|l| !l.is_empty())
        .collect();
    attack("unified log", &unified, |data, rng| {
        if let Some(entry) = macos_unified::parse_line(data) {
            send(&mut processor, fields_only(entry.ts_us, entry.fields), rng);
        }
    });

    let names = String::from_utf8(read("presets/macos/fixtures/bsm/audit_event")).expect("utf8");
    let table = macos_bsm::EventTable::parse(&names);
    let filter = macos_bsm::EventFilter::default();
    let xml = [read("presets/macos/fixtures/bsm/praudit.xml")];
    attack("praudit", &xml, |data, rng| {
        let text = String::from_utf8_lossy(data);
        let _ = macos_bsm::EventTable::parse(&text).len();
        for record in macos_bsm::parse_praudit(&text, &table, &filter).records {
            send(
                &mut processor,
                fields_only(record.ts_us, record.fields),
                rng,
            );
        }
    });

    let trail = [read("presets/macos/fixtures/bsm/trail.bsm")];
    attack("audit trail", &trail, |data, rng| {
        let frames = macos_bsm::frame_records(data, rng.usize(1..50), |_| true);
        assert!(frames.consumed <= data.len());
        assert!(frames.data.len() + frames.skipped <= frames.consumed);
    });
}

#[test]
fn windows_events() {
    use agent_collectors::wineventlog;
    let mut processor = RuleProcessor::new(&[rule("")]).expect("processor");
    let xml = files("presets/windows/fixtures", "xml");
    let mut blocks = ScriptBlocks::default();
    attack("Windows events", &xml, |data, rng| {
        let text = String::from_utf8_lossy(data);
        let now = Instant::now();
        let mut events = blocks.push(wineventlog::to_event(&template(), &text), now);
        if rng.u32(..20) == 0 {
            events.extend(blocks.flush_expired(now + Duration::from_secs(60)));
            assert!(blocks.is_idle());
        }
        for event in events {
            send(&mut processor, event, rng);
        }
        let _ = wineventlog::bookmark_matches_query(&text, "Security", &text);
        let _ = wineventlog::reads_only("Security", &text);
    });
}

/// What the agent has of an event of a file: its line, its fields and whether it was cut.
type Seen = Vec<(Option<String>, Map<String, Value>, bool)>;

/// What a file tail sends of `pieces`, written one after the other to the file at `spec`'s path.
/// After those with `true` in `restarts` the agent starts again from its checkpoint.
fn read_file(spec: &FileSpec, pieces: &[&[u8]], restarts: &[bool], most: usize) -> Seen {
    let path = &spec.paths[0];
    // With a single slot a removed file is let go once it was read, not after a while.
    let start = |checkpoint: Option<Checkpoint>| {
        let env = CollectorEnv::new(Vec::new(), 1);
        let mut tail = FileTail::new(template(), spec.clone(), env).expect("tail");
        tail.start(checkpoint).expect("start");
        tail
    };
    let mut seen = Seen::new();
    let mut checkpoint = None;
    let mut drain = |tail: &mut FileTail, checkpoint: &mut Option<Checkpoint>, quiet: u32| {
        // A poll that has nothing to show may have read part of an event, or empty lines.
        let mut nothing = 0;
        while nothing < quiet {
            let batch = tail.poll(most, Duration::ZERO).expect("poll");
            let moved = batch.checkpoint.is_some() && batch.checkpoint != *checkpoint;
            nothing = if batch.events.is_empty() && !moved {
                nothing + 1
            } else {
                0
            };
            if batch.checkpoint.is_some() {
                *checkpoint = batch.checkpoint;
            }
            let events = batch.events.into_iter();
            seen.extend(events.map(|e| (e.body, e.fields, e.attrs.contains_key("truncated"))));
        }
    };
    let _ = std::fs::remove_file(path);
    let mut file = std::fs::File::create(path).expect("create");
    let mut tail = start(None);
    for (piece, restart) in pieces.iter().zip(restarts) {
        file.write_all(piece).expect("write");
        drain(&mut tail, &mut checkpoint, 1);
        if *restart {
            drop(tail);
            tail = start(checkpoint.clone());
        }
    }
    drop(file);
    drain(&mut tail, &mut checkpoint, 100);
    // The last line may have no end.
    std::fs::remove_file(path).expect("remove");
    drain(&mut tail, &mut checkpoint, 5);
    seen
}

/// Read damaged `seeds` at once and in pieces, with restarts in between, and compare.
fn read_in_pieces(
    name: &str,
    seeds: &[Vec<u8>],
    most_bytes: usize,
    most_lines: std::ops::Range<usize>,
    specs: &[FileSpec],
) {
    let mut compared = 0;
    attack_times(60, name, seeds, |data, rng| {
        let data = &data[..data.len().min(most_bytes)];
        let spec = &specs[rng.usize(..specs.len())];
        let mut pieces = Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            let most = [2, 5, 100, 5000][rng.usize(..4)];
            let (piece, r) = rest.split_at(rng.usize(1..=most).min(rest.len()));
            pieces.push(piece);
            rest = r;
        }
        let restarts: Vec<bool> = pieces.iter().map(|_| rng.u32(..8) == 0).collect();
        let started = Instant::now();
        let whole = read_file(spec, &[data], &[false], 1000);
        let in_pieces = read_file(spec, &pieces, &restarts, rng.usize(most_lines.clone()));
        // The agent does not wait for the rest of an event for ever, but sends what it has. On a very
        // busy machine that may be the case here.
        if started.elapsed() < auditd::FLUSH_AFTER {
            assert_eq!(whole, in_pieces, "{spec:?}, {pieces:?}, {restarts:?}");
            compared += 1;
        }
    });
    assert!(compared > 0, "{name}: too slow to tell");
}

fn piece_spec(name: &str) -> FileSpec {
    let path = std::env::temp_dir().join(format!("wt-pieces-{name}-{}.log", std::process::id()));
    FileSpec::new(vec![path], StartAt::Beginning)
}

/// What a file tail sends of a file must not depend on how the bytes got there: at once, in pieces
/// that end inside a character, a line end or the byte order mark, or while the agent was started
/// again in between.
#[test]
fn a_file_reads_the_same_however_it_was_written() {
    let text = "one\r\ntwo two\n\n\r\nna\u{ef}ve \u{1f600} \u{20ac}\r\r\n\u{a0a}\u{d0d} fifth line is longer\nlast\n";
    let utf16 = |unit: fn(u16) -> [u8; 2]| -> Vec<u8> {
        let text = format!("\u{feff}{text}");
        text.encode_utf16().flat_map(unit).collect()
    };
    let seeds = [
        text.as_bytes().to_vec(),
        format!("\u{feff}{text}").into_bytes(),
        utf16(u16::to_le_bytes),
        utf16(u16::to_be_bytes),
    ];
    let specs = [16, 64, 64 * 1024].map(|max_line_bytes| FileSpec {
        max_line_bytes,
        ..piece_spec("lines")
    });
    read_in_pieces("file pieces", &seeds, 4096, 1..5, &specs);
}

/// The same for events of several lines, of which the agent holds the first until the last is there.
#[test]
fn events_of_several_lines_read_the_same_however_they_were_written() {
    let text = "2026 one\n  more\n  and more\n2026 two\n\n  after an empty line\n2026 three \\\n goes on \\\nhere\n2026 four\n";
    let seeds = [
        text.as_bytes().to_vec(),
        text.replace('\n', "\r\n").into_bytes(),
    ];
    let mut specs = Vec::new();
    for pattern in [
        r"pattern = '^\d{4}', negate = true, match = 'after'",
        r"pattern = '^\s', match = 'after'",
        r"pattern = '\\$', match = 'before'",
        r"pattern = '^\s', match = 'after', max_lines = 2",
    ] {
        for max_line_bytes in [20, 64 * 1024] {
            specs.push(FileSpec {
                max_line_bytes,
                multiline: rule(&format!("multiline = {{ {pattern} }}")).multiline,
                ..piece_spec("multiline")
            });
        }
    }
    read_in_pieces("multiline pieces", &seeds, 4096, 40..100, &specs);
}

/// The same for the audit log, whose events are records that may come mixed with those of others.
#[test]
fn audit_events_read_the_same_however_they_were_written() {
    let seeds = [read("presets/linux/fixtures/audit.log")];
    let specs = [2000, 128 * 1024].map(|max_line_bytes| FileSpec {
        max_line_bytes,
        format: FileFormat::Auditd,
        ..piece_spec("audit")
    });
    read_in_pieces("audit pieces", &seeds, 16 * 1024, 40..100, &specs);
}

/// A reload reads the configuration while the agent runs. Whatever is in it, it is used or refused, and
/// soon.
#[test]
fn a_damaged_configuration_is_refused() {
    use agent_config::{AgentConfig, presets};

    // The packaged file, with its examples switched on.
    let packaged = String::from_utf8(read("packaging/common/agent.toml")).expect("utf8");
    let example = |line: &str| {
        let line = line.trim_start_matches('#').trim_start();
        let is_toml = line.starts_with('[')
            || line
                .split_once(" = ")
                .is_some_and(|(k, _)| !k.contains(' '));
        is_toml.then(|| format!("{line}\n"))
    };
    let all = r#"schema_version = 1
[agent]
endpoint = "https://ingest.example.com"
proxy = "http://proxy.example.com:3128"
state_dir = "/var/lib/wedgetail-agent"
buffer_max_mb = 512
presets = ["auto", "linux-containers"]
disable_rules = ["linux-core.auth"]
max_open_files = 100
[limits]
max_batch_records = 100
[heartbeat]
interval_s = 60
[[rule]]
id = "app"
type = "file"
paths = ["/var/log/app/**/*.log", "/srv/[ab]?.log"]
exclude = ["*.gz"]
start_at = "beginning"
multiline = { pattern = '^\d{4}-\d{2}', negate = true, match = "after", max_lines = 50 }
parser = "regex"
regex = '^(?P<time>\S+) (?P<rest>(?:a|b)*.{1,20})$'
include_match = ['(?i)error', '\bfoo\b']
redact = [{ pattern = 'password=\S+', replace = "[x]" }]
sample_rate = 0.5
rate_limit = { events_per_second = 10, burst = 20 }
source_label = "app"
tags = { env = "prod" }
"#;
    let mut seeds = files("presets", "toml");
    seeds.push(
        packaged
            .lines()
            .filter_map(example)
            .collect::<String>()
            .into_bytes(),
    );
    seeds.push(all.as_bytes().to_vec());
    let (mut used, mut refused) = (0, 0);
    attack_times(200, "configuration", &seeds, |data, rng| {
        let text = String::from_utf8_lossy(data).into_owned();
        let main = "[agent]\nendpoint = \"https://ingest.example.com\"\npresets = []\n".to_owned();
        let (main, extra) = if rng.bool() {
            (text, Vec::new())
        } else {
            (main, vec![(PathBuf::from("/etc/x/rules.d/a.toml"), text)])
        };
        let os = ["linux", "macos", "windows"][rng.usize(..3)];
        let dir = Some(PathBuf::from("/etc/x"));
        let path = Path::new("/etc/x/agent.toml");
        match AgentConfig::from_sources(path, &main, &extra, presets::BUILTIN, os, dir) {
            Ok(config) => {
                RuleProcessor::new(&config.rules).expect("a configuration that was accepted");
                used += 1;
            }
            Err(e) => {
                assert!(!e.problems.is_empty() && !e.to_string().is_empty());
                refused += 1;
            }
        }
    });
    assert!(used > 0 && refused > 0);
}

/// The agent starts whatever became of the positions it saved, and reads what is written after that.
#[test]
fn a_damaged_checkpoint_stops_nothing() {
    use agent_core::checkpoints::CheckpointStore;

    let dir = std::env::temp_dir().join(format!("wt-checkpoint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let logs = [
        dir.join("app.log"),
        dir.join("app.log.1"),
        dir.join("audit.log"),
    ];
    let record =
        |n: u32, end: &str| format!("type=PATH msg=audit(1792569600.120:{n}): item=0\n{end}");
    let eoe = |n: u32| format!("type=EOE msg=audit(1792569600.120:{n}): \n");
    std::fs::write(&logs[0], "one\n  more\ntwo\n").expect("write");
    std::fs::write(&logs[1], "zero\n").expect("write");
    let events = [record(1, ""), record(2, &eoe(2)), record(3, "")].concat();
    std::fs::write(&logs[2], events).expect("write");
    let specs = [
        FileSpec::new(vec![logs[0].clone()], StartAt::End),
        FileSpec::new(vec![dir.join("app.log*")], StartAt::Beginning),
        FileSpec {
            format: FileFormat::Auditd,
            ..FileSpec::new(vec![logs[2].clone()], StartAt::Beginning)
        },
    ];
    let start = |spec: &FileSpec, checkpoint: Option<Checkpoint>| {
        let env = CollectorEnv::new(Vec::new(), 8);
        let mut tail = FileTail::new(template(), spec.clone(), env).expect("tail");
        tail.start(checkpoint).expect("start");
        tail
    };
    let mut store = CheckpointStore::open(&dir).expect("open");
    for (n, spec) in specs.iter().enumerate() {
        let batch = start(spec, None).poll(100, Duration::ZERO).expect("poll");
        let checkpoint = batch.checkpoint.expect("checkpoint");
        store.save(&format!("r{n}"), checkpoint).expect("save");
    }
    let state = dir.join("checkpoints.json");
    let seeds = [std::fs::read(&state).expect("read")];
    let mut n = 100;
    attack_times(400, "checkpoints", &seeds, |data, rng| {
        std::fs::write(&state, data).expect("write");
        let store = CheckpointStore::open(&dir).expect("open");
        let r = rng.usize(..specs.len());
        let mut tail = start(&specs[r], store.get(&format!("r{r}")));
        let mut read = |want: &str| {
            for _ in 0..20 {
                let batch = tail.poll(1000, Duration::ZERO).expect("poll");
                if batch.events.iter().any(|e| {
                    e.body.as_deref() == Some(want)
                        || e.fields.get("serial")
                            == want.parse::<u64>().ok().map(Value::from).as_ref()
                }) {
                    return true;
                }
            }
            false
        };
        read("nothing");
        n += 1;
        let add = |path: &Path, text: &str| {
            let mut file = std::fs::File::options()
                .append(true)
                .open(path)
                .expect("open");
            file.write_all(text.as_bytes()).expect("write");
        };
        if r == 2 {
            add(&logs[2], &record(n, &eoe(n)));
        } else {
            add(&logs[0], &format!("{n}\n"));
        }
        assert!(read(&n.to_string()), "rule {r} does not see what is new");
    });
    let _ = std::fs::remove_dir_all(&dir);
}

/// Patterns must see text. In UTF-16 every other byte of `password` is zero.
#[test]
fn secrets_in_a_utf_16_file_are_redacted() {
    let path = std::env::temp_dir().join(format!("wt-utf16-{}.log", std::process::id()));
    let text = "\u{feff}2026-10-21 08:00:00.12 Logon password=hunter2 ok\r\n";
    let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    std::fs::write(&path, bytes).expect("write");
    let spec = FileSpec::new(vec![path.clone()], StartAt::Beginning);
    let mut tail = FileTail::new(template(), spec, CollectorEnv::default()).expect("tail");
    tail.start(None).expect("start");
    let batch = tail.poll(10, Duration::from_secs(5)).expect("poll");
    std::fs::remove_file(&path).expect("remove");
    let mut processor = RuleProcessor::new(&[rule("")]).expect("processor");
    let [event] = <[RawEvent; 1]>::try_from(batch.events).expect("one event");
    let Verdict::Keep(event) = processor.process(event) else {
        panic!("not kept");
    };
    assert_eq!(
        event.body.as_deref(),
        Some("2026-10-21 08:00:00.12 Logon password=[REDACTED] ok")
    );
}
