//! Collector checkpoints, saved to `checkpoints.json` in the state directory after the events
//! they cover are in the disk buffer.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use agent_collectors::Checkpoint;

use crate::buffer::write_atomic;

const FILE: &str = "checkpoints.json";
/// Largest `checkpoints.json` read on startup so a corrupt file cannot exhaust memory.
const MAX_CHECKPOINTS_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct CheckpointStore {
    dir: PathBuf,
    map: BTreeMap<String, Checkpoint>,
}

impl CheckpointStore {
    /// Load the store. An unreadable file or entry is logged and left out: collectors then use
    /// their default start position rather than the agent refusing to start.
    pub fn open(dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let map = match File::open(dir.join(FILE)) {
            Ok(file) => {
                if !file.metadata()?.is_file() {
                    return Err(io::Error::other(format!("{FILE} is not a regular file")));
                }
                let mut bytes = Vec::new();
                file.take(MAX_CHECKPOINTS_BYTES + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_CHECKPOINTS_BYTES {
                    log::warn!("ignoring oversized {FILE} (exceeds {MAX_CHECKPOINTS_BYTES} bytes)");
                    BTreeMap::new()
                } else {
                    parse(&bytes)
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            map,
        })
    }

    pub fn get(&self, rule_id: &str) -> Option<Checkpoint> {
        self.map.get(rule_id).cloned()
    }

    /// Forget where the rules that `unused` names were.
    pub fn forget(&mut self, unused: impl Fn(&str) -> bool) -> io::Result<()> {
        let before = self.map.len();
        self.map.retain(|rule_id, _| !unused(rule_id));
        if self.map.len() == before {
            return Ok(());
        }
        self.write()
    }

    fn write(&self) -> io::Result<()> {
        let bytes = serde_json::to_vec(&self.map).map_err(io::Error::other)?;
        write_atomic(&self.dir, FILE, &bytes)
    }

    /// Set and persist one rule's checkpoint.
    pub fn save(&mut self, rule_id: &str, checkpoint: Checkpoint) -> io::Result<()> {
        self.save_all(vec![(rule_id.to_owned(), checkpoint)])
    }

    /// Set the checkpoints of some rules, and persist them at once. If that fails, the in-memory map is
    /// rolled back so a retry with the same checkpoints will attempt the write again.
    pub fn save_all(&mut self, checkpoints: Vec<(String, Checkpoint)>) -> io::Result<()> {
        let mut previous = Vec::new();
        for (rule_id, checkpoint) in checkpoints {
            if self.map.get(&rule_id) != Some(&checkpoint) {
                let old = self.map.insert(rule_id.clone(), checkpoint);
                previous.push((rule_id, old));
            }
        }
        if previous.is_empty() {
            return Ok(());
        }
        self.write().inspect_err(|_| {
            // The latest first, should a rule be there twice.
            for (rule_id, old) in previous.into_iter().rev() {
                match old {
                    Some(old) => self.map.insert(rule_id, old),
                    None => self.map.remove(&rule_id),
                };
            }
        })
    }
}

/// Each entry on its own, so that one that cannot be read costs only its own rule its place.
fn parse(bytes: &[u8]) -> BTreeMap<String, Checkpoint> {
    let entries: BTreeMap<String, serde_json::Value> = serde_json::from_slice(bytes)
        .unwrap_or_else(|e| {
            log::warn!("ignoring unreadable {FILE}: {e}");
            BTreeMap::new()
        });
    let read = |(rule_id, entry)| match serde_json::from_value(entry) {
        Ok(checkpoint) => Some((rule_id, checkpoint)),
        Err(e) => {
            log::warn!("ignoring the unreadable position of {rule_id} in {FILE}: {e}");
            None
        }
    };
    entries.into_iter().filter_map(read).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_and_tolerates_garbage() {
        let dir = std::env::temp_dir().join(format!("wt-cp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = CheckpointStore::open(&dir).expect("open");
        store
            .save(
                "ssh",
                Checkpoint::Journald {
                    cursor: "s=1".into(),
                },
            )
            .expect("save");
        let store = CheckpointStore::open(&dir).expect("reopen");
        assert_eq!(
            store.get("ssh"),
            Some(Checkpoint::Journald {
                cursor: "s=1".into()
            })
        );
        std::fs::write(dir.join(FILE), "{garbage").expect("write");
        assert_eq!(
            CheckpointStore::open(&dir).expect("reopen").get("ssh"),
            None
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// Such as one that a newer version wrote before it was downgraded.
    #[test]
    fn an_entry_that_cannot_be_read_does_not_cost_the_others_theirs() {
        let dir = std::env::temp_dir().join(format!("wt-cp-entry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join(FILE),
            r#"{"new": {"kind": "from_the_future", "at": 1}, "odd": 7,
                "ssh": {"kind": "journald", "cursor": "s=1", "added": true}}"#,
        )
        .expect("write");
        let store = CheckpointStore::open(&dir).expect("open");
        assert_eq!(store.get("new"), None);
        assert_eq!(store.get("odd"), None);
        assert_eq!(
            store.get("ssh"),
            Some(Checkpoint::Journald {
                cursor: "s=1".into()
            })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_save_rolls_back_in_memory_state_so_retry_persists() {
        let dir = std::env::temp_dir().join(format!("wt-cp-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = CheckpointStore::open(&dir).expect("open");
        // Block the rename target with a directory so write_atomic fails.
        std::fs::create_dir_all(dir.join(FILE)).expect("mkdir blocker");
        let cp = Checkpoint::Journald {
            cursor: "s=42".into(),
        };
        assert!(store.save("ssh", cp.clone()).is_err());
        assert_eq!(store.get("ssh"), None);

        std::fs::remove_dir(dir.join(FILE)).expect("rmdir blocker");
        store.save("ssh", cp.clone()).expect("retry succeeds");
        assert_eq!(
            CheckpointStore::open(&dir).expect("reopen").get("ssh"),
            Some(cp)
        );
        // Opening fails cleanly if checkpoints.json is not a regular file.
        std::fs::remove_file(dir.join(FILE)).expect("rm file");
        std::fs::create_dir(dir.join(FILE)).expect("mkdir");
        assert!(CheckpointStore::open(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
