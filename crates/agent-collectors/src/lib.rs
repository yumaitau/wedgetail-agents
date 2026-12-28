//! Collectors read events from the host and hand them to the agent pipeline.
//!
//! Every collector implements [`Collector`]. The runtime calls [`Collector::start`] with the
//! last saved [`Checkpoint`] for the rule, then calls [`Collector::poll`] in a loop on its own
//! thread. Each [`Batch`] carries the checkpoint that is valid once all of its events are
//! durably buffered; the runtime saves it only after that, so a crash replays at most the
//! events after the last saved checkpoint.
//!
//! [`from_rule`] maps a configured rule to its collector. A new collector type is a new
//! [`agent_config::RuleKind`] variant plus one arm there. [`CollectorEnv`] carries what rules
//! share: the open file cap and the directories no rule may read.

// Only the OS FFI modules under `os/` may use `unsafe`, and each block carries a SAFETY note.
#![deny(unsafe_code)]

use std::fmt;
use std::time::Duration;

use agent_config::{FileFormat, Rule, RuleKind};

pub mod auditd;
mod event;
pub mod file_tail;
mod hash;
pub mod journald;
pub mod lastlog;
pub mod lines;
pub mod macos_bsm;
pub mod macos_unified;
mod open;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod subprocess;
pub mod time;
pub mod utmp;
pub mod wineventlog;
mod writer;

#[cfg(windows)]
#[allow(unsafe_code)]
mod os;

pub use event::{Checkpoint, EventTemplate, FilePosition, RawEvent, WIRE_VERSION};
pub use file_tail::{CollectorEnv, FileSpec, OpenFiles};

/// Longest line or message a collector keeps; the rest is cut and `attrs.truncated` is set.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// A poll stops once it has read this much, whatever `max_events` allows, so the batches
/// waiting for the writer fit in memory even when every event is large.
pub const MAX_POLL_BYTES: usize = 1024 * 1024;

/// Events read since the last poll, plus the checkpoint that covers them.
#[derive(Debug, Default)]
pub struct Batch {
    pub events: Vec<RawEvent>,
    /// Position after the last event in `events`; `None` when nothing moved.
    pub checkpoint: Option<Checkpoint>,
}

/// A source of host events. Implementations must be cheap when idle: `poll` should block for
/// up to `wait` rather than spin.
pub trait Collector: Send {
    /// The rule id this collector serves, used for checkpoints and health.
    fn rule_id(&self) -> &str;

    /// Start (or restart after an error) from `checkpoint`, or from the rule's default start
    /// position when `None`. Must be safe to call again after a failed `poll`.
    fn start(&mut self, checkpoint: Option<Checkpoint>) -> Result<(), CollectorError>;

    /// Return up to `max_events` new events, waiting at most `wait` for the first one.
    fn poll(&mut self, max_events: usize, wait: Duration) -> Result<Batch, CollectorError>;

    /// Why a collector that is otherwise working has nothing to read, such as a file it may
    /// not open. The runtime reports it as an error until it is `None` again.
    fn problem(&self) -> Option<&str> {
        None
    }
}

/// A collector failure. The runtime records it in the heartbeat, backs off and restarts the
/// collector.
#[derive(Debug)]
pub struct CollectorError(pub String);

impl fmt::Display for CollectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CollectorError {}

impl From<std::io::Error> for CollectorError {
    fn from(e: std::io::Error) -> Self {
        Self(e.to_string())
    }
}

/// Build the collector for `rule`. Fails for rule types this OS does not support.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    allow(unused_variables)
)]
pub fn from_rule(rule: &Rule, env: &CollectorEnv) -> Result<Box<dyn Collector>, CollectorError> {
    let template = EventTemplate::from_rule(rule);
    match rule.kind {
        RuleKind::File if rule.format == FileFormat::Lastlog => {
            let path = rule.paths.first().cloned().unwrap_or_default();
            Ok(Box::new(lastlog::Lastlog::new(template, path, env.clone())))
        }
        RuleKind::File => Ok(Box::new(file_tail::FileTail::new(
            template,
            FileSpec::from_rule(rule),
            env.clone(),
        )?)),
        #[cfg(target_os = "linux")]
        RuleKind::Journald => Ok(Box::new(journald::Journald::new(
            template,
            rule.journal_matches(),
            rule.priority_max,
        ))),
        #[cfg(target_os = "macos")]
        RuleKind::MacosUnified => Ok(Box::new(macos_unified::UnifiedLog::new(
            template,
            rule.predicate.clone(),
            rule.level.unwrap_or_default(),
        ))),
        #[cfg(target_os = "macos")]
        RuleKind::MacosBsm => Ok(Box::new(macos_bsm::BsmTrail::new(
            template,
            macos_bsm::EventFilter {
                classes: rule.classes.clone(),
                exclude: rule.exclude_events.clone(),
            },
        ))),
        #[cfg(windows)]
        RuleKind::Wineventlog => {
            let channel = rule.channel.clone().unwrap_or_default();
            let query = wineventlog::build_xpath(&channel, &rule.event_ids, rule.xpath.as_deref());
            Ok(Box::new(os::windows::eventlog::EventLog::new(
                template, channel, query,
            )))
        }
        #[allow(unreachable_patterns)]
        kind => Err(CollectorError(format!(
            "rule {:?}: type {:?} is not supported on {}",
            rule.id,
            kind.name(),
            std::env::consts::OS
        ))),
    }
}

/// Read at most `max` bytes of a regular text file, replacing invalid UTF-8 sequences rather than
/// failing the whole read (for example legacy Latin-1 GECOS fields in `/etc/passwd` or a multibyte
/// character split by `max`).
pub(crate) fn read_bounded(path: &std::path::Path, max: u64) -> std::io::Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_rule_error_uses_config_type_name() {
        let unsupported = if cfg!(windows) {
            "id = \"r\"\ntype = \"journald\"\n"
        } else {
            "id = \"r\"\ntype = \"wineventlog\"\nchannel = \"Security\"\n"
        };
        let rule: Rule = toml::from_str(unsupported).expect("rule");
        let err = from_rule(&rule, &CollectorEnv::default())
            .err()
            .expect("unsupported")
            .to_string();
        let expected = if cfg!(windows) {
            "type \"journald\""
        } else {
            "type \"wineventlog\""
        };
        assert!(err.contains(expected), "{err}");
    }

    #[test]
    fn read_bounded_decodes_non_utf8_and_multibyte_cap_lossily() {
        let dir = std::env::temp_dir().join(format!("wt-read-bounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let latin1 = dir.join("latin1.txt");
        std::fs::write(&latin1, b"caf\xe9\nuser:ok\n").expect("write latin1");
        let text = read_bounded(&latin1, 64).expect("lossy read");
        assert!(text.contains("caf\u{fffd}\nuser:ok\n"), "{text:?}");

        let split = dir.join("split.txt");
        // "ab" (2 bytes) + U+1F600 (4 bytes): capping at 4 bytes splits the character mid-sequence.
        std::fs::write(&split, "ab\u{1f600}tail").expect("write split");
        let cut = read_bounded(&split, 4).expect("capped read");
        assert_eq!(cut, "ab\u{fffd}");

        assert!(read_bounded(&dir, 64).is_err(), "directory must be refused");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
