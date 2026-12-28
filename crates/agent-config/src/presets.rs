//! Built-in presets: curated rule files compiled into the agent.
//!
//! A preset is an ordinary rule file (schema 1, only `[[rule]]` tables) under
//! `presets/<os>/<id>.toml` at the repository root, registered in [`BUILTIN`]. Every rule id in
//! a preset starts with `<preset id>.` (for example `linux-core.sshd`) so operators can switch
//! single rules off with `[agent] disable_rules`.
//!
//! `[agent] presets` selects them: a list of preset ids, `"auto"` (the default), or a list
//! that includes `"auto"` plus opt-in presets. `"auto"` picks, for the running OS, every
//! preset whose [`Auto`] is [`Auto::Default`], and every [`Auto::Detect`] preset whose
//! detection function returns true.
//!
//! To add a preset (tickets #242 to #244):
//!
//! ```text
//! Preset {
//!     id: "linux-auditd",
//!     os: "linux",
//!     auto: Auto::Detect(detect::auditd),
//!     toml: include_str!("../../../presets/linux/linux-auditd.toml"),
//! },
//! ```
//!
//! The tests in this module load every registered preset, so a broken preset fails CI.

use std::collections::HashSet;

use crate::linux;

/// The value in `presets` that selects presets by detection.
pub const AUTO: &str = "auto";

/// Whether `"auto"` selects a preset.
#[derive(Debug, Clone, Copy)]
pub enum Auto {
    /// Selected on every host of its OS.
    Default,
    /// Selected when the function returns true. It runs once per (re)load and must be cheap
    /// and side-effect free: check that a file, directory or channel exists.
    Detect(fn() -> bool),
    /// Only when named in `presets`.
    OptIn,
}

/// One built-in preset.
#[derive(Debug, Clone, Copy)]
pub struct Preset {
    /// `[a-z0-9-]`, prefixed with the OS family: `linux-core`, `windows-security`,
    /// `macos-core`.
    pub id: &'static str,
    /// `std::env::consts::OS` value: `linux`, `windows` or `macos`.
    pub os: &'static str,
    pub auto: Auto,
    /// The rule file, usually `include_str!`.
    pub toml: &'static str,
}

#[cfg(windows)]
pub mod windows;

/// Every preset compiled into this agent.
pub static BUILTIN: &[Preset] = &[
    Preset {
        id: "linux-core",
        os: "linux",
        auto: Auto::Default,
        toml: include_str!("../../../presets/linux/linux-core.toml"),
    },
    Preset {
        id: "linux-auditd",
        os: "linux",
        auto: Auto::Detect(linux::checks::auditd),
        toml: include_str!("../../../presets/linux/linux-auditd.toml"),
    },
    Preset {
        id: "linux-containers",
        os: "linux",
        auto: Auto::OptIn,
        toml: include_str!("../../../presets/linux/linux-containers.toml"),
    },
    // Windows (docs/presets/windows.md).
    Preset {
        id: "windows-security",
        os: "windows",
        auto: Auto::Default,
        toml: include_str!("../../../presets/windows/windows-security.toml"),
    },
    Preset {
        id: "windows-security-objects",
        os: "windows",
        auto: Auto::OptIn,
        toml: include_str!("../../../presets/windows/windows-security-objects.toml"),
    },
    Preset {
        id: "windows-security-dc",
        os: "windows",
        auto: Auto::OptIn,
        toml: include_str!("../../../presets/windows/windows-security-dc.toml"),
    },
    Preset {
        id: "windows-security-ca",
        os: "windows",
        auto: Auto::Detect(detect::windows_certification_authority),
        toml: include_str!("../../../presets/windows/windows-security-ca.toml"),
    },
    Preset {
        id: "windows-system",
        os: "windows",
        auto: Auto::Default,
        toml: include_str!("../../../presets/windows/windows-system.toml"),
    },
    Preset {
        id: "windows-application",
        os: "windows",
        auto: Auto::Default,
        toml: include_str!("../../../presets/windows/windows-application.toml"),
    },
    Preset {
        id: "windows-powershell",
        os: "windows",
        auto: Auto::Default,
        toml: include_str!("../../../presets/windows/windows-powershell.toml"),
    },
    Preset {
        id: "windows-powershell-core",
        os: "windows",
        auto: Auto::Detect(detect::windows_powershell_core),
        toml: include_str!("../../../presets/windows/windows-powershell-core.toml"),
    },
    Preset {
        id: "windows-openssh",
        os: "windows",
        auto: Auto::Detect(detect::windows_openssh),
        toml: include_str!("../../../presets/windows/windows-openssh.toml"),
    },
    Preset {
        id: "windows-sysmon",
        os: "windows",
        auto: Auto::Detect(detect::windows_sysmon),
        toml: include_str!("../../../presets/windows/windows-sysmon.toml"),
    },
    Preset {
        id: "windows-defender",
        os: "windows",
        auto: Auto::Detect(detect::windows_defender),
        toml: include_str!("../../../presets/windows/windows-defender.toml"),
    },
    Preset {
        id: "windows-operational",
        os: "windows",
        auto: Auto::Default,
        toml: include_str!("../../../presets/windows/windows-operational.toml"),
    },
    Preset {
        id: "windows-app-control",
        os: "windows",
        auto: Auto::Default,
        toml: include_str!("../../../presets/windows/windows-app-control.toml"),
    },
    // AppLocker allowed events (ISM-1660): one per allowed program start, so opt-in.
    Preset {
        id: "windows-app-control-allowed",
        os: "windows",
        auto: Auto::OptIn,
        toml: include_str!("../../../presets/windows/windows-app-control-allowed.toml"),
    },
    // macOS (docs/presets/macos.md).
    Preset {
        id: "macos-core",
        os: "macos",
        auto: Auto::Default,
        toml: include_str!("../../../presets/macos/macos-core.toml"),
    },
    Preset {
        id: "macos-audit",
        os: "macos",
        auto: Auto::Detect(macos_audit_trail),
        toml: include_str!("../../../presets/macos/macos-audit.toml"),
    },
];

/// `macos-audit`: auditd has an active trail. `/var/audit` is readable by root only, so this
/// is false for other users (`check-config` without `sudo`).
fn macos_audit_trail() -> bool {
    std::path::Path::new("/var/audit/current").exists()
}

/// A built-in preset rule that only runs when `check` passes on the host, for sources that
/// differ between distributions: `linux-core.auth` reads `/var/log/auth.log` or
/// `/var/log/secure`, and `linux-core.auth.journald` replaces it on hosts that log to the
/// journal only. A rule whose check fails is loaded with `enabled = false`. Checks run once
/// per (re)load and, like [`Auto::Detect`], must be cheap and side-effect free.
#[derive(Debug, Clone, Copy)]
pub struct RuleCheck {
    pub rule_id: &'static str,
    pub check: fn() -> bool,
}

/// Host checks for built-in preset rules; rules not listed always run.
pub static RULE_CHECKS: &[RuleCheck] = &[
    RuleCheck {
        rule_id: "linux-core.sshd",
        check: linux::checks::auth_file,
    },
    RuleCheck {
        rule_id: "linux-core.sshd.journald",
        check: linux::checks::auth_journald,
    },
    RuleCheck {
        rule_id: "linux-core.sshd.messages",
        check: linux::checks::auth_messages,
    },
    RuleCheck {
        rule_id: "linux-core.auth",
        check: linux::checks::auth_file,
    },
    RuleCheck {
        rule_id: "linux-core.auth.journald",
        check: linux::checks::auth_journald,
    },
    RuleCheck {
        rule_id: "linux-core.auth.messages",
        check: linux::checks::auth_messages,
    },
    RuleCheck {
        rule_id: "linux-core.kernel",
        check: linux::checks::journal,
    },
    RuleCheck {
        rule_id: "linux-core.kernel.messages",
        check: linux::checks::kernel_messages,
    },
    RuleCheck {
        rule_id: "linux-core.cron",
        check: linux::checks::cron_file,
    },
    RuleCheck {
        rule_id: "linux-core.cron.journald",
        check: linux::checks::cron_journald,
    },
    RuleCheck {
        rule_id: "linux-core.cron.messages",
        check: linux::checks::cron_messages,
    },
    RuleCheck {
        rule_id: "linux-core.timers",
        check: linux::checks::journal,
    },
    RuleCheck {
        rule_id: "linux-core.firewall",
        check: linux::checks::journal,
    },
    RuleCheck {
        rule_id: "linux-core.services",
        check: linux::checks::journal,
    },
    RuleCheck {
        rule_id: "linux-core.dpkg",
        check: linux::checks::dpkg,
    },
    RuleCheck {
        rule_id: "linux-core.apt",
        check: linux::checks::apt,
    },
    RuleCheck {
        rule_id: "linux-core.dnf",
        check: linux::checks::dnf,
    },
    RuleCheck {
        rule_id: "linux-core.dnf5",
        check: linux::checks::dnf5,
    },
    RuleCheck {
        rule_id: "linux-core.yum",
        check: linux::checks::yum,
    },
    RuleCheck {
        rule_id: "linux-core.zypp",
        check: linux::checks::zypp,
    },
    RuleCheck {
        rule_id: "linux-containers.docker",
        check: linux::checks::journal,
    },
    RuleCheck {
        rule_id: "linux-containers.containerd",
        check: linux::checks::journal,
    },
    RuleCheck {
        rule_id: "linux-containers.kubelet",
        check: linux::checks::journal,
    },
    RuleCheck {
        rule_id: "linux-containers.crio",
        check: linux::checks::journal,
    },
    RuleCheck {
        rule_id: "linux-containers.k3s",
        check: linux::checks::journal,
    },
    RuleCheck {
        rule_id: "linux-containers.podman",
        check: linux::checks::journal,
    },
];

/// Whether `rule_id` passes its [`RULE_CHECKS`] entry (true when it has none).
pub fn rule_check_passes(rule_id: &str) -> bool {
    RULE_CHECKS
        .iter()
        .filter(|c| c.rule_id == rule_id)
        .all(|c| (c.check)())
}

/// Whether the host decides if `rule_id` runs.
pub fn has_rule_check(rule_id: &str) -> bool {
    RULE_CHECKS.iter().any(|c| c.rule_id == rule_id)
}

/// Detection functions for [`Auto::Detect`] presets. Each one exists on every OS (the registry
/// is the same everywhere) and returns false off its own OS.
mod detect {
    /// Active Directory Certificate Services has a certification authority on this host.
    pub(super) fn windows_certification_authority() -> bool {
        #[cfg(windows)]
        return super::windows::has_certification_authority();
        #[cfg(not(windows))]
        false
    }

    /// The channel of PowerShell 7 is registered.
    pub(super) fn windows_powershell_core() -> bool {
        windows_channel("PowerShellCore/Operational")
    }

    /// The channel of OpenSSH for Windows is registered.
    pub(super) fn windows_openssh() -> bool {
        windows_channel("OpenSSH/Operational")
    }

    /// The Sysmon channel is registered (Sysmon is installed).
    pub(super) fn windows_sysmon() -> bool {
        windows_channel("Microsoft-Windows-Sysmon/Operational")
    }

    /// The Microsoft Defender Antivirus channel is registered.
    pub(super) fn windows_defender() -> bool {
        windows_channel("Microsoft-Windows-Windows Defender/Operational")
    }

    #[cfg(windows)]
    fn windows_channel(channel: &str) -> bool {
        super::windows::channel_state(channel) != super::windows::ChannelState::Missing
    }

    #[cfg(not(windows))]
    fn windows_channel(_channel: &str) -> bool {
        false
    }
}

/// The result of resolving a `presets` selection.
#[derive(Debug, Default)]
pub struct Selection<'a> {
    /// Presets to load, in registry order.
    pub presets: Vec<&'a Preset>,
    /// Ids that name no preset (configuration errors).
    pub errors: Vec<String>,
    /// Presets named for another OS (skipped).
    pub warnings: Vec<String>,
}

/// Resolve `selection` against `registry` for `os`.
pub fn select<'a>(selection: &[String], registry: &'a [Preset], os: &str) -> Selection<'a> {
    let mut out = Selection::default();
    let auto = selection.iter().any(|s| s == AUTO);
    let mut seen = HashSet::new();
    for name in selection.iter().filter(|s| *s != AUTO) {
        if !seen.insert(name.as_str()) {
            continue;
        }
        match registry.iter().find(|p| p.id == name) {
            None => {
                let available: Vec<&str> = registry
                    .iter()
                    .filter(|p| p.os == os)
                    .map(|p| p.id)
                    .collect();
                let available = if available.is_empty() {
                    "none".to_owned()
                } else {
                    available.join(", ")
                };
                out.errors.push(format!(
                    "presets: unknown preset {name:?} (\"auto\" or one of: {available})"
                ));
            }
            Some(p) if p.os != os => out.warnings.push(format!(
                "presets: {name:?} is a {} preset; skipped on {os}",
                p.os
            )),
            Some(_) => {}
        }
    }
    for preset in registry.iter().filter(|p| p.os == os) {
        let named = selection.iter().any(|s| s == preset.id);
        let detected = auto
            && match preset.auto {
                Auto::Default => true,
                Auto::Detect(detect) => detect(),
                Auto::OptIn => false,
            };
        if named || detected {
            out.presets.push(preset);
        }
    }
    out
}

/// The presets that `selection` picks on this host now and that are not among `loaded`: auditd may
/// start after the agent, or Sysmon be installed later. One that is loaded and would not be picked
/// any more is not the caller's concern: its rules report that their source is gone.
pub fn newly_detected(
    selection: &[String],
    loaded: &[String],
    registry: &[Preset],
    os: &str,
) -> Vec<&'static str> {
    let now = select(selection, registry, os).presets;
    let ids = now.into_iter().map(|p| p.id);
    ids.filter(|id| !loaded.iter().any(|l| l == id)).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn yes() -> bool {
        true
    }

    fn no() -> bool {
        false
    }

    pub static TEST_REGISTRY: &[Preset] = &[
        Preset {
            id: "linux-core",
            os: "linux",
            auto: Auto::Default,
            toml: "[[rule]]\nid = \"linux-core.journal\"\ntype = \"journald\"\n\n[[rule]]\nid = \"linux-core.kernel\"\ntype = \"journald\"\nmatches = [\"_TRANSPORT=kernel\"]\n",
        },
        Preset {
            id: "linux-auditd",
            os: "linux",
            auto: Auto::Detect(yes),
            toml: "schema_version = 1\n[[rule]]\nid = \"linux-auditd.log\"\ntype = \"journald\"\n",
        },
        Preset {
            id: "linux-containers",
            os: "linux",
            auto: Auto::Detect(no),
            toml: "[[rule]]\nid = \"linux-containers.docker\"\ntype = \"journald\"\n",
        },
        Preset {
            id: "linux-extra",
            os: "linux",
            auto: Auto::OptIn,
            toml: "[[rule]]\nid = \"linux-extra.x\"\ntype = \"journald\"\n",
        },
        Preset {
            id: "windows-security",
            os: "windows",
            auto: Auto::Default,
            toml: "[[rule]]\nid = \"windows-security.log\"\ntype = \"wineventlog\"\nchannel = \"Security\"\n",
        },
    ];

    #[test]
    fn a_preset_that_applies_later_is_noticed() {
        let owned = |ids: &[&str]| ids.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let new = |selection: &[&str], loaded: &[&str]| {
            newly_detected(&owned(selection), &owned(loaded), TEST_REGISTRY, "linux")
        };
        assert_eq!(new(&["auto"], &["linux-core"]), ["linux-auditd"]);
        assert!(new(&["auto"], &["linux-core", "linux-auditd"]).is_empty());
        // Loaded, but not detected any more: nothing to do.
        assert!(
            new(
                &["auto"],
                &["linux-core", "linux-auditd", "linux-containers"]
            )
            .is_empty()
        );
        // Not asked for.
        assert!(new(&["linux-core"], &["linux-core"]).is_empty());
        assert!(new(&[], &[]).is_empty());
    }

    fn ids(selection: &[&str], os: &str) -> (Vec<&'static str>, Selection<'static>) {
        let selection: Vec<String> = selection.iter().map(|s| (*s).to_owned()).collect();
        let s = select(&selection, TEST_REGISTRY, os);
        (s.presets.iter().map(|p| p.id).collect(), s)
    }

    #[test]
    fn auto_selects_defaults_and_detected_for_the_os() {
        let (got, s) = ids(&["auto"], "linux");
        assert_eq!(got, ["linux-core", "linux-auditd"]);
        assert!(s.errors.is_empty() && s.warnings.is_empty());
        let (got, _) = ids(&["auto"], "windows");
        assert_eq!(got, ["windows-security"]);
        let (got, _) = ids(&["auto"], "macos");
        assert!(got.is_empty());
    }

    #[test]
    fn explicit_lists_and_auto_plus_opt_in() {
        let (got, _) = ids(&["linux-extra"], "linux");
        assert_eq!(got, ["linux-extra"]);
        let (got, _) = ids(&["auto", "linux-extra", "linux-containers"], "linux");
        assert_eq!(
            got,
            [
                "linux-core",
                "linux-auditd",
                "linux-containers",
                "linux-extra"
            ]
        );
        let (got, _) = ids(&[], "linux");
        assert!(got.is_empty());
    }

    #[test]
    fn unknown_and_other_os_presets() {
        let (got, s) = ids(&["linux-cor"], "linux");
        assert!(got.is_empty());
        assert_eq!(s.errors.len(), 1);
        assert!(s.errors[0].contains("linux-core"), "{:?}", s.errors);
        let (got, s) = ids(&["windows-security"], "linux");
        assert!(got.is_empty());
        assert!(s.errors.is_empty());
        assert_eq!(s.warnings.len(), 1);
        // Repeated preset names produce a single error or warning and load once.
        let (got, s) = ids(&["linux-cor", "linux-cor"], "linux");
        assert!(got.is_empty());
        assert_eq!(s.errors.len(), 1);
        let (got, s) = ids(&["windows-security", "windows-security"], "linux");
        assert!(got.is_empty());
        assert_eq!(s.warnings.len(), 1);
        let (got, s) = ids(&["linux-extra", "linux-extra"], "linux");
        assert_eq!(got, ["linux-extra"]);
        assert!(s.errors.is_empty() && s.warnings.is_empty());
    }

    fn builtin_rule_ids() -> Vec<String> {
        let mut ids = Vec::new();
        for preset in BUILTIN {
            let table: toml::Table = toml::from_str(preset.toml).expect("preset toml");
            for rule in table["rule"].as_array().expect("rules") {
                ids.push(rule["id"].as_str().expect("id").to_owned());
            }
        }
        ids
    }

    /// Every host check names a built-in rule, and each source has exactly one variant per
    /// host: the checks of `<id>`, `<id>.journald` and `<id>.messages` are exclusive.
    #[test]
    fn rule_checks_name_builtin_rules() {
        let ids = builtin_rule_ids();
        for check in RULE_CHECKS {
            assert!(
                ids.iter().any(|id| id == check.rule_id),
                "{}",
                check.rule_id
            );
        }
        for base in ["linux-core.sshd", "linux-core.auth", "linux-core.cron"] {
            let on = [
                base.to_owned(),
                format!("{base}.journald"),
                format!("{base}.messages"),
            ]
            .iter()
            .filter(|id| rule_check_passes(id))
            .count();
            assert_eq!(on, 1, "{base}");
        }
        let kernel = ["linux-core.kernel", "linux-core.kernel.messages"];
        assert_eq!(kernel.iter().filter(|id| rule_check_passes(id)).count(), 1);
        assert!(rule_check_passes("no-such-rule"));
    }

    #[test]
    fn macos_auto_selection() {
        let auto = [AUTO.to_owned()];
        let got: Vec<&str> = select(&auto, BUILTIN, "macos")
            .presets
            .iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(got.first(), Some(&"macos-core"));
        assert_eq!(
            got.contains(&"macos-audit"),
            std::path::Path::new("/var/audit/current").exists()
        );
        let audit = [AUTO.to_owned(), "macos-audit".to_owned()];
        let got = select(&audit, BUILTIN, "macos");
        assert!(got.presets.iter().any(|p| p.id == "macos-audit"));
    }

    /// Every built-in preset parses, validates and namespaces its rule ids.
    #[test]
    fn builtin_presets_load() {
        for preset in BUILTIN {
            assert!(
                preset.id.starts_with(&format!("{}-", preset.os)),
                "{}",
                preset.id
            );
            // Paths are only absolute on their own OS: elsewhere check the syntax only.
            if preset.os != std::env::consts::OS {
                if let Err(e) = toml::from_str::<toml::Table>(preset.toml) {
                    panic!("preset {}: {e}", preset.id);
                }
                continue;
            }
            let main = format!(
                "[agent]\nendpoint = \"https://ingest.example.com\"\npresets = [{:?}]\n",
                preset.id
            );
            let config = crate::AgentConfig::from_sources(
                std::path::Path::new("agent.toml"),
                &main,
                &[],
                BUILTIN,
                preset.os,
                None,
            );
            if let Err(e) = config {
                panic!("preset {}: {e}", preset.id);
            }
        }
    }
}
