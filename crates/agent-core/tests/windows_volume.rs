//! Every user of a Windows host can write to the Application log, under any source name, as often as
//! they like, and a program that crashes over and over does so by accident. While the server cannot be
//! reached, that must not push the events of other rules out of the disk buffer.

use std::path::{Path, PathBuf};

use agent_collectors::RawEvent;
use agent_config::{AgentConfig, Rule, presets::BUILTIN};
use agent_core::buffer::DiskBuffer;
use agent_core::{Processor, RuleProcessor, Verdict};
use serde_json::Value;

/// Of the size of these events, more than twice what the smallest buffer holds.
const FLOOD: usize = 60_000;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rules() -> Vec<Rule> {
    let main =
        "[agent]\nendpoint = \"https://ingest.example.com\"\npresets = [\"windows-application\"]\n";
    let path = Path::new("agent.toml");
    let config = AgentConfig::from_sources(path, main, &[], BUILTIN, "windows", None);
    config.expect("preset").rules
}

/// The samples of the preset as they come from the collector.
fn samples() -> Vec<RawEvent> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../presets/windows/fixtures/windows-application/expected.ndjson");
    let text = std::fs::read_to_string(path).expect("samples");
    let event = |line: &str| {
        let mut v: Value = serde_json::from_str(line).expect("json");
        let Value::Object(fields) = v["fields"].take() else {
            panic!("fields")
        };
        RawEvent {
            source_type: v["source_type"].as_str().expect("source_type").to_owned(),
            rule_id: v["rule_id"].as_str().expect("rule_id").to_owned(),
            ts_us: 1_792_570_000_000_000,
            body: None,
            fields,
            attrs: serde_json::Map::new(),
        }
    };
    text.lines().map(event).collect()
}

fn id(event: &RawEvent) -> u64 {
    event.fields["System"]["EventID"].as_u64().expect("id")
}

#[test]
fn a_flood_does_not_push_out_the_events_of_other_rules() {
    for sample in samples() {
        let what = format!("{} {}", sample.rule_id, id(&sample));
        let dir = TempDir(std::env::temp_dir().join(format!(
            "wt-volume-{}-{}",
            std::process::id(),
            id(&sample)
        )));
        let mut buffer = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        buffer.append(&["a logon, not sent yet"]).expect("append");
        let mut processor = RuleProcessor::new(&rules()).expect("rules");
        let mut kept = Vec::new();
        for _ in 0..FLOOD {
            if let Verdict::Keep(event) = processor.process(sample.clone()) {
                kept.push(event.to_wire_line());
            }
            if kept.len() >= 1000 {
                buffer.append(&kept).expect("append");
                kept.clear();
            }
        }
        buffer.append(&kept).expect("append");
        let first = buffer.peek(1, u64::MAX).expect("peek").lines.remove(0);
        assert_eq!(buffer.dropped_full(), 0, "{what}: events were pushed out");
        assert_eq!(first, b"a logon, not sent yet", "{what}");
        assert!(buffer.pending_records() > 100, "{what}: some are sent");
    }
}

/// Such as a setting that is changed after the password was guessed.
#[test]
fn a_flood_of_failed_logins_does_not_hide_a_changed_setting() {
    let samples = samples();
    let find = |wanted| samples.iter().find(|e| id(e) == wanted).expect("sample");
    let (login, setting) = (find(18456), find(15457));
    let mut processor = RuleProcessor::new(&rules()).expect("rules");
    let mut limited = 0;
    for _ in 0..FLOOD {
        limited += usize::from(matches!(
            processor.process(login.clone()),
            Verdict::RateLimited
        ));
    }
    assert!(limited > 0);
    assert!(matches!(
        processor.process(setting.clone()),
        Verdict::Keep(_)
    ));
}
