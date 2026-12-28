//! Windows Installer custom actions for the wedgetail-agent MSI
//! (`packaging/windows/wedgetail-agent.wxs`), built as `wedgetail_msi.dll`.
//!
//! Six deferred actions, run as LocalSystem after the files are installed and before the
//! service is started:
//!
//! - `WedgetailDataFolder`: lets only administrators change `%ProgramData%\Wedgetail`, which by
//!   default every user can add files to, and creates `rules.d` in it.
//! - `WedgetailConfigure` (ENDPOINT, PRESETS, PROXY): sets `[agent] endpoint`, `presets` and
//!   `proxy` in `agent.toml`, keeping the rest of the file. The new file is checked with
//!   `wedgetail-agent check-config` first; an invalid one fails the install and the old file
//!   is left as it was.
//! - `WedgetailCheck` (on an upgrade without ENDPOINT): runs `wedgetail-agent check-config`. If this
//!   version refuses the configuration the install fails, and the old version goes on.
//! - `WedgetailEnrol` (ENROLTOKEN): runs `wedgetail-agent enrol --token-stdin` and writes the
//!   token to its standard input. The token is never on a command line, in a file or in the
//!   installer log (the property is hidden and the action hides its data). Skipped when the
//!   host is already enrolled.
//! - `WedgetailEventLogReaders` (ADD_EVENT_LOG_READERS=1): adds NT AUTHORITY\LOCAL SERVICE to
//!   the built-in Event Log Readers group (S-1-5-32-573).
//! - `WedgetailServiceRecovery`: has Windows start the service again when the agent fails, as
//!   systemd and launchd do. Windows Installer's own table for this is unreliable.

pub mod config;

#[cfg(windows)]
#[allow(unsafe_code)]
mod acl;
#[cfg(windows)]
#[allow(unsafe_code)]
mod msi;
