//! Whether the service that writes a rule's log file still runs. With rsyslog or auditd stopped,
//! as an attacker may do, its file looks like that of a quiet host.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use agent_config::linux;

/// How often it is looked at.
const CHECK_INTERVAL: Duration = Duration::from_secs(20);
/// How long it may be down, as while it is upgraded.
const DOWN_FOR: Duration = Duration::from_secs(30);

/// A service that writes log files.
#[derive(Debug)]
struct Writer {
    name: &'static str,
    units: &'static [&'static str],
    files: &'static [&'static str],
}

const WRITERS: &[Writer] = &[
    Writer {
        name: "the syslog service",
        units: linux::SYSLOG_UNITS,
        files: &[
            linux::AUTH_LOG,
            linux::SECURE_LOG,
            linux::CRON_LOG,
            linux::MESSAGES_LOG,
            "/var/log/syslog",
        ],
    },
    Writer {
        name: "auditd",
        units: linux::AUDIT_UNITS,
        files: &[linux::AUDIT_LOG],
    },
];

#[derive(Debug)]
pub(crate) struct WriterWatch {
    writer: &'static Writer,
    file: &'static str,
    slices: Vec<PathBuf>,
    next_check: Instant,
    down_since: Option<Instant>,
    problem: Option<String>,
}

impl WriterWatch {
    /// For a rule that names one of the files, on a host where the service that writes it is
    /// enabled or running. If it is not, something else writes the file.
    pub(crate) fn for_paths<'a>(paths: impl Iterator<Item = &'a Path>) -> Option<Self> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        let slices = linux::system_slices();
        let watch = Self::new(paths, slices)?;
        let units = watch.writer.units;
        let expected = linux::is_active(units, &watch.slices) == Some(true)
            || linux::is_enabled(units, &linux::systemd_dirs());
        expected.then_some(watch)
    }

    fn new<'a>(paths: impl Iterator<Item = &'a Path>, slices: Vec<PathBuf>) -> Option<Self> {
        let written_by = |path: &Path| {
            WRITERS.iter().find_map(|writer| {
                let file = writer.files.iter().find(|f| Path::new(f) == path)?;
                Some((writer, *file))
            })
        };
        let (writer, file) = paths.into_iter().find_map(written_by)?;
        Some(Self {
            writer,
            file,
            slices,
            next_check: Instant::now(),
            down_since: None,
            problem: None,
        })
    }

    /// Look, if it is time to.
    pub(crate) fn check(&mut self, now: Instant) {
        if now < self.next_check {
            return;
        }
        self.next_check = now + CHECK_INTERVAL;
        // Not known counts as running.
        if linux::is_active(self.writer.units, &self.slices) != Some(false) {
            self.down_since = None;
            self.problem = None;
            return;
        }
        let since = *self.down_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= DOWN_FOR && self.problem.is_none() {
            let problem = format!(
                "{} is not running: nothing new is written to {}",
                self.writer.name, self.file
            );
            log::warn!("{problem}");
            self.problem = Some(problem);
        }
    }

    pub(crate) fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_that_stays_down_is_a_problem_until_it_is_back() {
        let root = std::env::temp_dir().join(format!("wt-writer-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let unit = root.join("rsyslog.service");
        std::fs::create_dir_all(&unit).expect("mkdir");
        let watch =
            |path: &str| WriterWatch::new([Path::new(path)].into_iter(), vec![root.clone()]);
        assert!(watch("/var/log/nginx/access.log").is_none());
        let audit = watch("/var/log/audit/audit.log").expect("watched");
        assert_eq!(audit.writer.name, "auditd");

        let mut w = watch("/var/log/auth.log").expect("watched");
        let start = Instant::now();
        let mut at = |secs: u64| {
            w.check(start + Duration::from_secs(secs));
            w.problem().map(str::to_owned)
        };
        assert_eq!(at(1), None);
        std::fs::remove_dir(&unit).expect("stop");
        assert_eq!(at(30), None, "it may be starting again");
        let problem = at(70).expect("down for 40 s");
        assert!(problem.contains("/var/log/auth.log"), "{problem}");
        assert!(at(100).is_some());
        std::fs::create_dir(&unit).expect("start");
        assert_eq!(at(130), None);

        // Nothing can be told once the directory is gone, as in some containers.
        std::fs::remove_dir_all(&root).expect("remove");
        assert_eq!(at(160), None);
        assert_eq!(at(260), None);
    }
}
