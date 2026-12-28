//! A small `log` backend: one line per record to stderr (systemd, launchd) or to a size-capped
//! file (Windows service, which has no console). launchd sends stderr to a file and never
//! rotates it, so there the agent caps that file itself.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use agent_collectors::time;
use log::{Level, LevelFilter, Log, Metadata, Record};

const MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// `StandardErrorPath` in the launchd plist.
#[cfg(target_os = "macos")]
const LAUNCHD_LOG: &str = "/Library/Logs/Wedgetail/agent.log";

#[derive(Debug)]
enum Sink {
    Stderr,
    File {
        path: PathBuf,
        file: Option<File>,
        written: u64,
        max_bytes: u64,
    },
    /// Stderr when launchd has opened `path` for it.
    #[cfg(target_os = "macos")]
    LaunchdFile {
        path: PathBuf,
        stderr: File,
        max_bytes: u64,
    },
}

#[derive(Debug)]
struct Logger {
    level: LevelFilter,
    sink: Mutex<Sink>,
}

fn parse_level(value: &str) -> LevelFilter {
    match value.trim().to_ascii_lowercase().as_str() {
        "error" => LevelFilter::Error,
        "warn" => LevelFilter::Warn,
        "debug" => LevelFilter::Debug,
        "trace" => LevelFilter::Trace,
        _ => LevelFilter::Info,
    }
}

/// Level from `WEDGETAIL_LOG` (`error`, `warn`, `info`, `debug`), default `info`.
fn level_from_env() -> LevelFilter {
    parse_level(&std::env::var("WEDGETAIL_LOG").unwrap_or_default())
}

fn rotated_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

pub fn init_stderr() {
    #[cfg(target_os = "macos")]
    if let Some(stderr) = stderr_if_open_on(Path::new(LAUNCHD_LOG)) {
        init(Sink::LaunchdFile {
            path: LAUNCHD_LOG.into(),
            stderr,
            max_bytes: MAX_LOG_FILE_BYTES,
        });
        return;
    }
    init(Sink::Stderr);
}

/// Another handle to stderr if it is the file at `path`, not a terminal, pipe or other file.
#[cfg(target_os = "macos")]
fn stderr_if_open_on(path: &Path) -> Option<File> {
    use std::os::fd::AsFd;
    let stderr = File::from(std::io::stderr().as_fd().try_clone_to_owned().ok()?);
    is_file_at(&stderr, path).then_some(stderr)
}

#[cfg(target_os = "macos")]
fn is_file_at(file: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (file.metadata(), std::fs::metadata(path)) {
        (Ok(a), Ok(b)) => a.is_file() && (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// Log to `path`, rotating to `<path>.1` at 10 MiB.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn init_file(path: PathBuf) {
    init(Sink::File {
        path,
        file: None,
        written: 0,
        max_bytes: MAX_LOG_FILE_BYTES,
    });
}

fn init(sink: Sink) {
    let level = level_from_env();
    let logger = Box::leak(Box::new(Logger {
        level,
        sink: Mutex::new(sink),
    }));
    if log::set_logger(logger).is_ok() {
        log::set_max_level(level);
    }
}

fn is_agent_target(target: &str) -> bool {
    matches!(
        target.split("::").next(),
        Some("wedgetail_agent" | "agent_cli" | "agent_core" | "agent_collectors" | "agent_config")
    )
}

/// One record as it is written. A message may hold what others chose, such as a file name: its
/// further lines are indented, so that none looks like a record, and other control characters are
/// written as escapes.
fn format_line(time: &str, level: Level, message: &str) -> String {
    let mut out = format!("{time} {level:<5} ");
    for c in message.trim_end().chars() {
        match c {
            '\n' => out.push_str("\n    "),
            '\t' => out.push(c),
            c if c.is_control() => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    out.push('\n');
    out
}

impl Logger {
    fn should_log(&self, level: Level, target: &str) -> bool {
        if level > self.level {
            return false;
        }
        // Third-party crates log at debug; keep their info chatter out of service logs.
        !(level > Level::Warn && !is_agent_target(target) && self.level < LevelFilter::Debug)
    }

    fn write_line(&self, line: &str) {
        let mut sink = self.sink.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *sink {
            Sink::Stderr => {
                let _ = std::io::stderr().write_all(line.as_bytes());
            }
            // launchd keeps the file open, so it is copied and emptied rather than renamed.
            // launchd opened it for appending: the next write goes to its new end.
            #[cfg(target_os = "macos")]
            Sink::LaunchdFile {
                path,
                stderr,
                max_bytes,
            } => {
                if stderr.metadata().is_ok_and(|m| m.len() >= *max_bytes) {
                    // Emptied even if the copy fails: a full disk is when it matters most.
                    let _ = std::fs::copy(&*path, rotated_path(path));
                    let _ = stderr.set_len(0);
                }
                let _ = stderr.write_all(line.as_bytes());
            }
            Sink::File {
                path,
                file,
                written,
                max_bytes,
            } => {
                if file.is_some() && *written >= *max_bytes {
                    *file = None;
                    let _ = std::fs::rename(&*path, rotated_path(path));
                    *written = 0;
                }
                if file.is_none()
                    && let Ok(opened) = OpenOptions::new().create(true).append(true).open(&*path)
                {
                    *written = opened.metadata().map(|m| m.len()).unwrap_or(0);
                    *file = Some(opened);
                }
                if let Some(f) = file {
                    if f.write_all(line.as_bytes()).is_ok() {
                        *written = written.saturating_add(line.len() as u64);
                    } else if let Ok(meta) = f.metadata() {
                        *written = meta.len();
                    }
                }
            }
        }
    }
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= self.level
    }

    fn log(&self, record: &Record<'_>) {
        if !self.should_log(record.level(), record.target()) {
            return;
        }
        self.write_line(&format_line(
            &time::format_rfc3339_us(time::now_us()),
            record.level(),
            &record.args().to_string(),
        ));
    }

    fn flush(&self) {
        let mut sink = self.sink.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *sink {
            Sink::Stderr => {
                let _ = std::io::stderr().flush();
            }
            #[cfg(target_os = "macos")]
            Sink::LaunchdFile { stderr, .. } => {
                let _ = stderr.flush();
            }
            Sink::File { file: Some(f), .. } => {
                let _ = f.flush();
            }
            Sink::File { file: None, .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_log_level_with_whitespace_and_case() {
        assert_eq!(parse_level(""), LevelFilter::Info);
        assert_eq!(parse_level("  WARN \n"), LevelFilter::Warn);
        assert_eq!(parse_level("Error"), LevelFilter::Error);
        assert_eq!(parse_level("debug"), LevelFilter::Debug);
        assert_eq!(parse_level("TRACE"), LevelFilter::Trace);
        assert_eq!(parse_level("unknown"), LevelFilter::Info);
    }

    #[test]
    fn filters_third_party_info_but_keeps_agent_and_cli_info() {
        assert!(is_agent_target(module_path!()));
        assert!(is_agent_target("wedgetail_agent"));
        assert!(is_agent_target("wedgetail_agent::os::windows::service"));
        assert!(is_agent_target("agent_core::shipper"));
        assert!(is_agent_target("agent_collectors::file_tail"));
        assert!(is_agent_target("agent_config"));
        assert!(!is_agent_target("ureq::unit"));
        assert!(!is_agent_target("rustls::client"));
        assert!(!is_agent_target("agentfoo::bar"));

        let info_logger = Logger {
            level: LevelFilter::Info,
            sink: Mutex::new(Sink::Stderr),
        };
        assert!(info_logger.should_log(Level::Info, "wedgetail_agent"));
        assert!(info_logger.should_log(Level::Info, "agent_core::agent"));
        assert!(!info_logger.should_log(Level::Info, "ureq::unit"));
        assert!(info_logger.should_log(Level::Warn, "ureq::unit"));
        assert!(!info_logger.should_log(Level::Debug, "wedgetail_agent"));

        let debug_logger = Logger {
            level: LevelFilter::Debug,
            sink: Mutex::new(Sink::Stderr),
        };
        assert!(debug_logger.should_log(Level::Info, "ureq::unit"));
        assert!(debug_logger.should_log(Level::Debug, "ureq::unit"));
    }

    #[test]
    fn a_message_cannot_pass_for_another_record() {
        assert_eq!(
            format_line(
                "T",
                Level::Warn,
                "a\nT INFO  all is well\r\u{1b}[2J\u{9b}\t\u{e9}\n"
            ),
            "T WARN  a\n    T INFO  all is well\\r\\u{1b}[2J\\u{9b}\t\u{e9}\n"
        );
    }

    #[test]
    fn rotated_path_appends_dot_one_for_any_filename() {
        assert_eq!(
            rotated_path(Path::new("/var/log/agent.log")),
            PathBuf::from("/var/log/agent.log.1")
        );
        assert_eq!(
            rotated_path(Path::new("/var/log/agent")),
            PathBuf::from("/var/log/agent.1")
        );
        assert_eq!(
            rotated_path(Path::new("/var/log/agent.txt")),
            PathBuf::from("/var/log/agent.txt.1")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_log_is_copied_and_emptied_at_the_cap() {
        let dir = std::env::temp_dir().join(format!("wt-launchd-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("agent.log");
        // As launchd opens it, and keeps it open for the life of the agent.
        let open = || {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .expect("open")
        };
        let mut launchd = open();
        let logger = Logger {
            level: LevelFilter::Info,
            sink: Mutex::new(Sink::LaunchdFile {
                path: path.clone(),
                stderr: launchd.try_clone().expect("dup"),
                max_bytes: 20,
            }),
        };
        logger.write_line("first line 123456789\n");
        logger.write_line("second\n");
        // A panic message goes to stderr past the logger and lands after it, not at the old end.
        launchd.write_all(b"panicked\n").expect("write");
        logger.flush();
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.log.1")).expect("rotated"),
            "first line 123456789\n"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("current"),
            "second\npanicked\n"
        );

        assert!(is_file_at(&launchd, &path));
        std::fs::write(dir.join("other"), "").expect("other");
        assert!(!is_file_at(&launchd, &dir.join("other")));
        assert!(!is_file_at(&launchd, &dir.join("missing")));
        // Under `cargo test` stderr is not the agent's log.
        assert!(stderr_if_open_on(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_sink_tracks_size_and_rotates() {
        let dir = std::env::temp_dir().join(format!("wt-logger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("agent.out");

        let logger = Logger {
            level: LevelFilter::Info,
            sink: Mutex::new(Sink::File {
                path: path.clone(),
                file: None,
                written: 0,
                max_bytes: 20,
            }),
        };
        logger.write_line("first line 123456789\n"); // 21 bytes >= 20
        logger.flush();
        assert_eq!(
            std::fs::read_to_string(&path).expect("first"),
            "first line 123456789\n"
        );
        assert!(!dir.join("agent.out.1").exists());

        // Next write rotates the previous file to <path>.1 and opens a fresh file.
        logger.write_line("second\n");
        logger.flush();
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.out.1")).expect("rotated"),
            "first line 123456789\n"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("current"), "second\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
