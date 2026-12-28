//! Whether the service that writes a rule's log files still runs. With rsyslog stopped,
//! `/var/log/auth.log` looks like that of a quiet host, while the journal goes on.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use agent_config::linux;

/// How often it is looked at.
const CHECK_INTERVAL: Duration = Duration::from_secs(20);
/// How long it may be down, as while it is upgraded.
const DOWN_FOR: Duration = Duration::from_secs(30);

/// The files the distributions' syslog configurations write.
const FILES: &[&str] = &[
    linux::AUTH_LOG,
    linux::SECURE_LOG,
    linux::CRON_LOG,
    linux::MESSAGES_LOG,
    "/var/log/syslog",
];

#[derive(Debug)]
pub(crate) struct SyslogWatch {
    path: PathBuf,
    slices: Vec<PathBuf>,
    next_check: Instant,
    down_since: Option<Instant>,
    problem: Option<String>,
}

impl SyslogWatch {
    /// For a rule that names one of the files a syslog service writes, on a host where one is
    /// enabled or running. If there is none, something else writes them.
    pub(crate) fn for_paths<'a>(paths: impl Iterator<Item = &'a Path>) -> Option<Self> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        let slices = linux::system_slices();
        let expected = linux::syslog_active(&slices) == Some(true)
            || linux::syslog_enabled(&linux::systemd_dirs());
        Self::new(paths, slices, expected)
    }

    fn new<'a>(
        mut paths: impl Iterator<Item = &'a Path>,
        slices: Vec<PathBuf>,
        expected: bool,
    ) -> Option<Self> {
        let path = paths.find(|p| expected && FILES.iter().any(|f| Path::new(f) == *p))?;
        Some(Self {
            path: path.to_owned(),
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
        if linux::syslog_active(&self.slices) != Some(false) {
            self.down_since = None;
            self.problem = None;
            return;
        }
        let since = *self.down_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= DOWN_FOR && self.problem.is_none() {
            let problem = format!(
                "the syslog service is not running: nothing new is written to {}",
                self.path.display()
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
        let root = std::env::temp_dir().join(format!("wt-syslog-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let unit = root.join("rsyslog.service");
        std::fs::create_dir_all(&unit).expect("mkdir");
        let watch = |path: &str, expected| {
            SyslogWatch::new([Path::new(path)].into_iter(), vec![root.clone()], expected)
        };
        assert!(watch("/var/log/nginx/access.log", true).is_none());
        assert!(watch("/var/log/auth.log", false).is_none());

        let mut w = watch("/var/log/auth.log", true).expect("watched");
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
