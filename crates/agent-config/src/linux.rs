//! Host checks for the Linux presets: the distribution family (from `/etc/os-release`) and
//! where its security logs are written.
//!
//! Debian and Ubuntu write authentication messages to `/var/log/auth.log`, RHEL, Fedora and
//! Amazon Linux to `/var/log/secure`, but only when rsyslog is installed: Debian 12 and
//! Amazon Linux 2023 images log to the journal only. Alpine has no journal and busybox
//! syslogd writes everything to `/var/log/messages`. The pure functions here decide from an
//! os-release text and an availability test so they can be tested with fixtures; the
//! [`checks`] wrappers look at the running host and are registered in
//! [`crate::presets::RULE_CHECKS`]. On a host a log file counts only when the agent can open
//! it: RHEL's `/var/log/secure` is `0600 root`, so the packaged (unprivileged) service reads
//! the journal there unless it was granted `CAP_DAC_READ_SEARCH`. Next to a journal it also
//! counts only while a syslog service is enabled: removing or disabling rsyslog leaves its
//! files behind, and nothing would ever arrive from them.

use std::io::Read;
use std::path::{Path, PathBuf};

pub const AUTH_LOG: &str = "/var/log/auth.log";
pub const SECURE_LOG: &str = "/var/log/secure";
pub const MESSAGES_LOG: &str = "/var/log/messages";
pub const CRON_LOG: &str = "/var/log/cron";
pub const AUDIT_LOG: &str = "/var/log/audit/audit.log";
/// Exists while systemd-journald runs.
pub const JOURNAL_RUNTIME_DIR: &str = "/run/systemd/journal";
/// The binary the journald collector runs.
pub const JOURNALCTL: &str = "/usr/bin/journalctl";
/// Fallback location on older non-usrmerge Linux distributions.
pub const JOURNALCTL_FALLBACK: &str = "/bin/journalctl";

/// Services that write `/var/log/auth.log`, `secure` and `cron`.
pub const SYSLOG_UNITS: &[&str] = &["rsyslog.service", "syslog-ng.service", "syslogd.service"];
/// Writes [`AUDIT_LOG`].
pub const AUDIT_UNITS: &[&str] = &["auditd.service"];
/// Where systemd keeps units and the links of enabled ones: the administrator's directory
/// first, then the distribution's.
const SYSTEMD_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Where systemd keeps the control group of a service while it runs: with version 2, version 1
/// and both.
const SYSTEM_SLICES: &[&str] = &[
    "/sys/fs/cgroup/system.slice",
    "/sys/fs/cgroup/systemd/system.slice",
    "/sys/fs/cgroup/unified/system.slice",
];

/// Longest os-release file read.
const MAX_OS_RELEASE_BYTES: u64 = 64 * 1024;

/// The fields of `/etc/os-release` the agent uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsRelease {
    /// `ID`, for example `ubuntu`, `rhel`, `amzn`, `alpine`.
    pub id: String,
    /// `ID_LIKE`, for example `["debian"]` or `["fedora"]`.
    pub id_like: Vec<String>,
    /// `VERSION_ID`, for example `24.04`.
    pub version_id: String,
    /// `PRETTY_NAME`.
    pub pretty_name: String,
}

/// Distribution families that differ in where logs go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Debian, Ubuntu and derivatives: `/var/log/auth.log`.
    Debian,
    /// RHEL, Fedora, CentOS, Rocky, Alma, Amazon Linux: `/var/log/secure`.
    RedHat,
    /// SUSE: the journal (or `/var/log/messages` with rsyslog).
    Suse,
    /// Alpine: busybox syslogd, `/var/log/messages`, no journal.
    Alpine,
    Other,
}

impl OsRelease {
    /// Parse os-release text: `KEY=value` lines, values optionally in single or double
    /// quotes. Unknown keys, comments and malformed lines are ignored.
    pub fn parse(text: &str) -> Self {
        let mut out = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.trim().split_once('=') else {
                continue;
            };
            let value = unquote(value.trim());
            match key {
                "ID" => out.id = value.to_ascii_lowercase(),
                "ID_LIKE" => {
                    out.id_like = value
                        .split_whitespace()
                        .take(16)
                        .map(str::to_ascii_lowercase)
                        .collect();
                }
                "VERSION_ID" => out.version_id = value.chars().take(64).collect(),
                "PRETTY_NAME" => out.pretty_name = value.chars().take(128).collect(),
                _ => {}
            }
        }
        out
    }

    /// `/etc/os-release`, else `/usr/lib/os-release`; empty when neither can be read.
    pub fn read() -> Self {
        ["/etc/os-release", "/usr/lib/os-release"]
            .iter()
            .find_map(|p| read_small(Path::new(p)))
            .map(|text| Self::parse(&text))
            .unwrap_or_default()
    }

    pub fn family(&self) -> Family {
        let ids = std::iter::once(self.id.as_str()).chain(self.id_like.iter().map(String::as_str));
        for id in ids {
            match id {
                "debian" | "ubuntu" => return Family::Debian,
                "rhel" | "fedora" | "centos" | "amzn" | "rocky" | "almalinux" | "ol" => {
                    return Family::RedHat;
                }
                "suse" | "sles" | "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" => {
                    return Family::Suse;
                }
                "alpine" => return Family::Alpine,
                _ => {}
            }
        }
        Family::Other
    }
}

fn unquote(value: &str) -> &str {
    for q in ['"', '\''] {
        if let Some(inner) = value.strip_prefix(q).and_then(|v| v.strip_suffix(q)) {
            return inner;
        }
    }
    value
}

/// Read a small regular text file (at most 64 KiB), decoding lossily; `None` if it cannot be
/// read.
pub fn read_small(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_OS_RELEASE_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Where one kind of log is read from on a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The distribution's own file (`auth.log`, `secure`, `cron`).
    File,
    /// The systemd journal.
    Journald,
    /// `/var/log/messages` written by busybox syslogd (Alpine), filtered by facility.
    Messages,
}

/// Path to `journalctl` on this host (`/usr/bin/journalctl`, or `/bin/journalctl` on older
/// non-usrmerge distributions).
pub fn journalctl_path(exists: &dyn Fn(&str) -> bool) -> Option<&'static str> {
    [JOURNALCTL, JOURNALCTL_FALLBACK]
        .into_iter()
        .find(|&p| exists(p))
}

/// Whether the journal can be read: journald is running and `journalctl` is installed.
pub fn has_journal(exists: &dyn Fn(&str) -> bool) -> bool {
    exists(JOURNAL_RUNTIME_DIR) && journalctl_path(exists).is_some()
}

/// Whether one of `units` is enabled in the systemd unit directories `dirs` (the
/// administrator's first): it has a `multi-user.target.wants` link that resolves, so its
/// package is still installed, and it is not masked. Not whether it is running, which would
/// depend on the order services start in.
pub fn is_enabled(units: &[&str], dirs: &[PathBuf]) -> bool {
    units.iter().any(|unit| {
        let masked = dirs.first().is_some_and(|etc| {
            std::fs::read_link(etc.join(unit)).is_ok_and(|to| to == Path::new("/dev/null"))
        });
        !masked
            && dirs
                .iter()
                .any(|dir| dir.join("multi-user.target.wants").join(unit).exists())
    })
}

/// Whether one of `units` is running: systemd keeps a control group for it as long as it does.
/// `None` if there are no control groups to look at in `slices`.
pub fn is_active(units: &[&str], slices: &[PathBuf]) -> Option<bool> {
    let slice = slices.iter().find(|slice| slice.is_dir())?;
    Some(units.iter().any(|unit| slice.join(unit).is_dir()))
}

/// The directories of this host for [`is_enabled`].
pub fn systemd_dirs() -> Vec<PathBuf> {
    SYSTEMD_DIRS.iter().map(Into::into).collect()
}

/// The directories of this host for [`is_active`].
pub fn system_slices() -> Vec<PathBuf> {
    SYSTEM_SLICES.iter().map(Into::into).collect()
}

/// Where authentication messages (sshd, sudo, su, PAM, logind, useradd, ...) are read.
///
/// The family's own file wins when it exists and is still written (`syslog`: a syslog service
/// is enabled); otherwise the journal, which has the same messages; on a host without one,
/// any auth file, then busybox `/var/log/messages`. With nothing at all the file rule is kept
/// so the file is picked up if it appears.
pub fn auth_source(os: &OsRelease, exists: &dyn Fn(&str) -> bool, syslog: bool) -> Source {
    let any_file = || exists(AUTH_LOG) || exists(SECURE_LOG);
    let own_file = match os.family() {
        Family::Debian => exists(AUTH_LOG),
        Family::RedHat => exists(SECURE_LOG),
        Family::Suse | Family::Alpine | Family::Other => any_file(),
    };
    let journal = has_journal(exists);
    if own_file && (syslog || !journal) {
        Source::File
    } else if journal {
        Source::Journald
    } else if any_file() {
        Source::File
    } else if exists(MESSAGES_LOG) {
        Source::Messages
    } else {
        Source::File
    }
}

/// Where cron messages are read: `/var/log/cron` (RHEL family with rsyslog, while a syslog
/// service is enabled), else the journal, else busybox `/var/log/messages`.
pub fn cron_source(exists: &dyn Fn(&str) -> bool, syslog: bool) -> Source {
    let journal = has_journal(exists);
    if exists(CRON_LOG) && (syslog || !journal) {
        Source::File
    } else if journal {
        Source::Journald
    } else {
        Source::Messages
    }
}

/// Where kernel messages are read: the journal, else busybox `/var/log/messages`.
pub fn kernel_source(exists: &dyn Fn(&str) -> bool) -> Source {
    if has_journal(exists) {
        Source::Journald
    } else {
        Source::Messages
    }
}

/// Whether auditd runs: its pid file names a live `auditd` process, or the audit log can be
/// opened by the agent.
pub fn auditd_present(
    read: &dyn Fn(&str) -> Option<String>,
    readable: &dyn Fn(&str) -> bool,
) -> bool {
    let running = ["/run/auditd.pid", "/var/run/auditd.pid"]
        .iter()
        .any(|pid_file| {
            read(pid_file)
                .and_then(|pid| pid.trim().parse::<u32>().ok())
                .and_then(|pid| read(&format!("/proc/{pid}/comm")))
                .is_some_and(|comm| comm.trim() == "auditd")
        });
    running || readable(AUDIT_LOG)
}

/// The checks registered in [`crate::presets::RULE_CHECKS`], run against this host.
pub mod checks {
    use std::path::Path;

    use super::{OsRelease, Source};

    /// The journal runtime directory and `journalctl` must exist; log files must open.
    fn exists(path: &str) -> bool {
        if path == super::JOURNAL_RUNTIME_DIR
            || path == super::JOURNALCTL
            || path == super::JOURNALCTL_FALLBACK
        {
            Path::new(path).exists()
        } else {
            std::fs::File::open(path).is_ok()
        }
    }

    /// A package manager is installed (its log may not exist before its first run).
    fn installed(path: &str) -> bool {
        Path::new(path).exists()
    }

    fn syslog() -> bool {
        super::is_enabled(super::SYSLOG_UNITS, &super::systemd_dirs())
    }

    fn auth(source: Source) -> bool {
        super::auth_source(&OsRelease::read(), &exists, syslog()) == source
    }

    fn cron(source: Source) -> bool {
        super::cron_source(&exists, syslog()) == source
    }

    pub fn auth_file() -> bool {
        auth(Source::File)
    }

    pub fn auth_journald() -> bool {
        auth(Source::Journald)
    }

    pub fn auth_messages() -> bool {
        auth(Source::Messages)
    }

    pub fn cron_file() -> bool {
        cron(Source::File)
    }

    pub fn cron_journald() -> bool {
        cron(Source::Journald)
    }

    pub fn cron_messages() -> bool {
        cron(Source::Messages)
    }

    pub fn kernel_messages() -> bool {
        super::kernel_source(&exists) == Source::Messages
    }

    pub fn journal() -> bool {
        super::has_journal(&exists)
    }

    pub fn dpkg() -> bool {
        installed("/var/lib/dpkg/status")
    }

    pub fn apt() -> bool {
        installed("/var/log/apt")
    }

    pub fn dnf() -> bool {
        installed("/var/log/dnf.rpm.log") || installed("/usr/bin/dnf")
    }

    pub fn dnf5() -> bool {
        installed("/var/log/dnf5.log") || installed("/usr/bin/dnf5")
    }

    /// yum itself (RHEL 7, Amazon Linux 2); on RHEL 8+ `yum` is dnf and logs as dnf.
    pub fn yum() -> bool {
        installed("/var/log/yum.log") || (installed("/usr/bin/yum") && !installed("/usr/bin/dnf"))
    }

    pub fn zypp() -> bool {
        installed("/var/log/zypp")
    }

    /// `linux-auditd`: auditd is running or its log is readable.
    pub fn auditd() -> bool {
        super::auditd_present(&|p| super::read_small(Path::new(p)), &|p| {
            std::fs::File::open(p).is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UBUNTU_2204: &str =
        include_str!("../../../presets/linux/fixtures/os-release/ubuntu-22.04");
    const UBUNTU_2404: &str =
        include_str!("../../../presets/linux/fixtures/os-release/ubuntu-24.04");
    const DEBIAN_12: &str = include_str!("../../../presets/linux/fixtures/os-release/debian-12");
    const RHEL_9: &str = include_str!("../../../presets/linux/fixtures/os-release/rhel-9");
    const AMZN_2023: &str = include_str!("../../../presets/linux/fixtures/os-release/amzn-2023");
    const ALPINE_320: &str = include_str!("../../../presets/linux/fixtures/os-release/alpine-3.20");

    /// A host with these paths.
    fn host(paths: &'static [&'static str]) -> impl Fn(&str) -> bool {
        move |p| paths.contains(&p)
    }

    const SYSTEMD: [&str; 2] = [JOURNAL_RUNTIME_DIR, JOURNALCTL];

    #[test]
    fn parses_fixture_os_release_files() {
        let cases = [
            (UBUNTU_2204, "ubuntu", "22.04", Family::Debian),
            (UBUNTU_2404, "ubuntu", "24.04", Family::Debian),
            (DEBIAN_12, "debian", "12", Family::Debian),
            (RHEL_9, "rhel", "9.8", Family::RedHat),
            (AMZN_2023, "amzn", "2023", Family::RedHat),
            (ALPINE_320, "alpine", "3.20.10", Family::Alpine),
        ];
        for (text, id, version, family) in cases {
            let os = OsRelease::parse(text);
            assert_eq!(os.id, id);
            assert_eq!(os.version_id, version);
            assert_eq!(os.family(), family, "{id}");
            assert!(!os.pretty_name.is_empty());
        }
        assert_eq!(OsRelease::parse(RHEL_9).id_like, ["fedora"]);
        assert_eq!(OsRelease::parse("garbage\n=\nID").family(), Family::Other);
        assert_eq!(
            OsRelease::parse("ID=linuxmint\nID_LIKE=\"ubuntu debian\"").family(),
            Family::Debian
        );
    }

    /// `presets = ["auto"]` per distribution, as each ships by default.
    #[test]
    fn auth_source_per_distribution() {
        let cases: [(&str, &str, &'static [&'static str], Source); 9] = [
            // Ubuntu server images ship rsyslog.
            (
                "ubuntu 22.04",
                UBUNTU_2204,
                &[AUTH_LOG, JOURNAL_RUNTIME_DIR, JOURNALCTL],
                Source::File,
            ),
            (
                "ubuntu 24.04",
                UBUNTU_2404,
                &[AUTH_LOG, JOURNAL_RUNTIME_DIR, JOURNALCTL],
                Source::File,
            ),
            // Ubuntu minimal / containers without rsyslog.
            (
                "ubuntu 24.04 minimal",
                UBUNTU_2404,
                &SYSTEMD,
                Source::Journald,
            ),
            // Debian 12 no longer installs rsyslog by default.
            ("debian 12", DEBIAN_12, &SYSTEMD, Source::Journald),
            (
                "debian 12 + rsyslog",
                DEBIAN_12,
                &[AUTH_LOG, JOURNAL_RUNTIME_DIR, JOURNALCTL],
                Source::File,
            ),
            (
                "rhel 9",
                RHEL_9,
                &[SECURE_LOG, MESSAGES_LOG, JOURNAL_RUNTIME_DIR, JOURNALCTL],
                Source::File,
            ),
            // Amazon Linux 2023 has no rsyslog by default.
            ("amazon linux 2023", AMZN_2023, &SYSTEMD, Source::Journald),
            ("alpine 3.20", ALPINE_320, &[MESSAGES_LOG], Source::Messages),
            (
                "alpine 3.20 + rsyslog auth.log",
                ALPINE_320,
                &[AUTH_LOG, MESSAGES_LOG],
                Source::File,
            ),
        ];
        for (name, os_release, paths, want) in cases {
            let os = OsRelease::parse(os_release);
            assert_eq!(auth_source(&os, &host(paths), true), want, "{name}");
        }
        // A Debian host with a leftover /var/log/secure still prefers the journal; a RHEL host
        // with auth.log only (custom rsyslog) as well.
        let debian = OsRelease::parse(DEBIAN_12);
        assert_eq!(
            auth_source(
                &debian,
                &host(&[SECURE_LOG, JOURNAL_RUNTIME_DIR, JOURNALCTL]),
                true
            ),
            Source::Journald
        );
        // Nothing at all: keep the file rule waiting for a file.
        assert_eq!(auth_source(&debian, &host(&[]), false), Source::File);
        // A journal directory without journalctl cannot be read.
        assert_eq!(
            auth_source(&debian, &host(&[JOURNAL_RUNTIME_DIR, MESSAGES_LOG]), false),
            Source::Messages
        );
        // Non-usrmerge hosts with /bin/journalctl are also detected.
        assert_eq!(
            journalctl_path(&host(&[JOURNALCTL_FALLBACK])),
            Some(JOURNALCTL_FALLBACK)
        );
        assert_eq!(
            journalctl_path(&host(&[JOURNALCTL, JOURNALCTL_FALLBACK])),
            Some(JOURNALCTL)
        );
        assert_eq!(journalctl_path(&host(&[])), None);
        assert_eq!(
            auth_source(
                &debian,
                &host(&[JOURNAL_RUNTIME_DIR, JOURNALCTL_FALLBACK]),
                false
            ),
            Source::Journald
        );
    }

    #[test]
    fn cron_and_kernel_sources() {
        assert_eq!(
            cron_source(&host(&[CRON_LOG, JOURNAL_RUNTIME_DIR, JOURNALCTL]), true),
            Source::File
        );
        assert_eq!(cron_source(&host(&SYSTEMD), true), Source::Journald);
        assert_eq!(cron_source(&host(&[MESSAGES_LOG]), false), Source::Messages);
        assert_eq!(kernel_source(&host(&SYSTEMD)), Source::Journald);
        assert_eq!(kernel_source(&host(&[MESSAGES_LOG])), Source::Messages);
    }

    /// Removing or disabling rsyslog leaves its files behind. Nothing writes to them, so on a
    /// host with a journal they must not be chosen over it.
    #[test]
    fn leftover_syslog_files_are_not_chosen_over_the_journal() {
        let ubuntu = OsRelease::parse(UBUNTU_2404);
        let rhel = OsRelease::parse(RHEL_9);
        let left = host(&[
            AUTH_LOG,
            SECURE_LOG,
            CRON_LOG,
            JOURNAL_RUNTIME_DIR,
            JOURNALCTL,
        ]);
        for os in [&ubuntu, &rhel] {
            assert_eq!(auth_source(os, &left, true), Source::File);
            assert_eq!(auth_source(os, &left, false), Source::Journald);
        }
        assert_eq!(cron_source(&left, false), Source::Journald);
        // Without a journal the files are all there is, whatever writes them.
        let no_journal = host(&[AUTH_LOG, CRON_LOG]);
        assert_eq!(auth_source(&ubuntu, &no_journal, false), Source::File);
        assert_eq!(cron_source(&no_journal, false), Source::File);
    }

    #[cfg(unix)]
    #[test]
    fn syslog_service_states() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("wt-syslog-units-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (etc, lib) = (root.join("etc"), root.join("lib"));
        let wants = etc.join("multi-user.target.wants");
        std::fs::create_dir_all(&wants).expect("mkdir");
        std::fs::create_dir_all(&lib).expect("mkdir");
        let dirs = [etc.clone(), lib.clone()];
        let unit = lib.join("rsyslog.service");
        let link = wants.join("rsyslog.service");

        assert!(!is_enabled(SYSLOG_UNITS, &dirs), "not installed");
        std::fs::write(&unit, "[Service]\n").expect("unit");
        assert!(!is_enabled(SYSLOG_UNITS, &dirs), "installed, not enabled");
        symlink(&unit, &link).expect("enable");
        assert!(is_enabled(SYSLOG_UNITS, &dirs), "enabled");
        // `systemctl mask` leaves the wants link in place.
        symlink("/dev/null", etc.join("rsyslog.service")).expect("mask");
        assert!(!is_enabled(SYSLOG_UNITS, &dirs), "masked");
        std::fs::remove_file(etc.join("rsyslog.service")).expect("unmask");
        // A removed package can leave a dangling link.
        std::fs::remove_file(&unit).expect("remove");
        assert!(!is_enabled(SYSLOG_UNITS, &dirs), "removed");
        // syslog-ng instead, enabled by the distribution.
        let vendor = lib.join("multi-user.target.wants");
        std::fs::create_dir_all(&vendor).expect("mkdir");
        std::fs::write(vendor.join("syslog-ng.service"), "").expect("vendor link");
        assert!(is_enabled(SYSLOG_UNITS, &dirs), "syslog-ng");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn auditd_detection() {
        let files = |pairs: &'static [(&'static str, &'static str)]| {
            move |p: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == p)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        let no = |_: &str| false;
        let running = files(&[("/run/auditd.pid", "812\n"), ("/proc/812/comm", "auditd\n")]);
        assert!(auditd_present(&running, &no));
        // A stale pid file naming another process.
        let stale = files(&[("/run/auditd.pid", "812\n"), ("/proc/812/comm", "bash\n")]);
        assert!(!auditd_present(&stale, &no));
        let garbage = files(&[("/var/run/auditd.pid", "../../etc/passwd")]);
        assert!(!auditd_present(&garbage, &no));
        // Not running (or not visible) but the log is readable.
        assert!(auditd_present(&files(&[]), &|p| p == AUDIT_LOG));
        assert!(!auditd_present(&files(&[]), &no));
    }

    #[test]
    fn read_small_decodes_non_utf8_and_rejects_directories() {
        let dir = std::env::temp_dir().join(format!("wt-read-small-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("os-release");
        std::fs::write(&file, b"ID=ubuntu\nPRETTY_NAME=\"Caf\xe9 Linux\"\n").expect("write");
        let text = read_small(&file).expect("read_small");
        let os = OsRelease::parse(&text);
        assert_eq!(os.id, "ubuntu");
        assert_eq!(os.pretty_name, "Caf\u{fffd} Linux");
        assert!(read_small(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
