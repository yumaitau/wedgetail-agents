//! `wedgetail-agent`: collect host logs and ship them to Wedgetail.

// Only the Windows glue under `os/` may contain `unsafe`: the service entry macro and the DPAPI
// and file ACL FFI.
#![deny(unsafe_code)]

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use agent_collectors::time;
use agent_config::AgentConfig;
use agent_config::presets::{self, Auto, BUILTIN};
use agent_core::enrolment::RotationOptions;
use agent_core::telemetry::{AGENT_VERSION, STATUS_FILE};
use agent_core::{Agent, CredentialStore, Stop};
use serde_json::{Value, json};

mod enrol;
#[cfg(target_os = "macos")]
mod keychain;
mod logger;
#[cfg(windows)]
#[allow(unsafe_code)]
mod os;
#[cfg_attr(not(windows), allow(dead_code))]
mod winaudit;

const USAGE: &str = "\
Usage: wedgetail-agent <command> [options]

Commands:
  run            Run the agent in the foreground (the service manager runs this)
  enrol          Enrol this host with Wedgetail (run as root or an administrator)
  check-config   Validate agent.toml, rules.d and presets, print every problem with its
                 file and line, then exit (non-zero when invalid)
  list-presets   List built-in presets for this OS and whether \"auto\" selects them
  status         Show enrolment and the running agent's last status (on Windows also
                 audit policy and channels the presets need; read only)
  version        Print the version

Options:
  --config <path>    agent.toml location (default: the OS default path)
  --json             status, check-config, list-presets: print JSON output
  --service          run: run as a Windows service (set by the service installer)
  --endpoint <url>   enrol: ingest URL (default: endpoint in agent.toml)
  --token-stdin      enrol: read the token from standard input even if it is a terminal
  --force            enrol: replace an existing enrolment

The enrolment token is never accepted as an argument. enrol reads it from
WEDGETAIL_ENROL_TOKEN, else from standard input when that is not a terminal,
else from a prompt that does not echo:
  wedgetail-agent enrol < token.txt

Environment:
  WEDGETAIL_LOG          error, warn, info (default) or debug
  WEDGETAIL_ENROL_TOKEN  enrol: the enrolment token

Reloading the configuration (an invalid one is reported and the running one kept):
  Linux, macOS   send SIGHUP (systemctl reload wedgetail-agent)
  Windows        sc.exe control WedgetailAgent paramchange
";

/// Age in seconds after which a running `status.json` is considered stale.
const STALE_STATUS_SECS: u64 = 30;
/// Largest `status.json` read by `wedgetail-agent status`.
const MAX_STATUS_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Default)]
struct Args {
    command: String,
    config: Option<PathBuf>,
    json: bool,
    service: bool,
    endpoint: Option<String>,
    token_stdin: bool,
    force: bool,
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Args, String> {
    let argv: Vec<String> = args.collect();
    // Check every argument first so a secret passed as an option value (e.g. `--config wge_...`
    // or `--endpoint wgh_...`) is refused and never echoed in downstream error messages.
    if argv.iter().any(|arg| enrol::is_secret_arg(arg)) {
        return Err(enrol::TOKEN_IN_ARGV.into());
    }
    let mut args = argv.into_iter();
    let mut parsed = Args::default();
    while let Some(arg) = args.next() {
        if let Some(value) = arg.strip_prefix("--config=") {
            if value.is_empty() {
                return Err("--config needs a path".into());
            }
            parsed.config = Some(value.into());
            continue;
        }
        if let Some(value) = arg.strip_prefix("--endpoint=") {
            if value.is_empty() {
                return Err("--endpoint needs a URL".into());
            }
            parsed.endpoint = Some(value.to_owned());
            continue;
        }
        match arg.as_str() {
            "--config" => {
                let value = args.next().ok_or("--config needs a path")?;
                if value.is_empty() {
                    return Err("--config needs a path".into());
                }
                parsed.config = Some(value.into());
            }
            "--json" => parsed.json = true,
            "--service" => parsed.service = true,
            "--endpoint" => {
                let value = args.next().ok_or("--endpoint needs a URL")?;
                if value.is_empty() {
                    return Err("--endpoint needs a URL".into());
                }
                parsed.endpoint = Some(value);
            }
            "--token-stdin" => parsed.token_stdin = true,
            "--force" => parsed.force = true,
            "-h" | "--help" | "help" => parsed.command = "help".into(),
            "-V" | "--version" => parsed.command = "version".into(),
            flag if flag.starts_with('-') => {
                let name = flag.split('=').next().unwrap_or(flag);
                return Err(format!("unknown option {name}"));
            }
            command if parsed.command.is_empty() => parsed.command = command.to_owned(),
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }
    validate_args(&parsed)?;
    Ok(parsed)
}

fn validate_args(args: &Args) -> Result<(), String> {
    let cmd = args.command.as_str();
    if matches!(cmd, "" | "help" | "version") {
        return Ok(());
    }
    if args.service && cmd != "run" {
        return Err(format!("--service is only valid with run, not {cmd}"));
    }
    if args.json && !matches!(cmd, "status" | "check-config" | "list-presets") {
        return Err(format!(
            "--json is only valid with status, check-config or list-presets, not {cmd}"
        ));
    }
    if args.endpoint.is_some() && !matches!(cmd, "enrol" | "enroll") {
        return Err(format!("--endpoint is only valid with enrol, not {cmd}"));
    }
    if args.token_stdin && !matches!(cmd, "enrol" | "enroll") {
        return Err(format!("--token-stdin is only valid with enrol, not {cmd}"));
    }
    if args.force && !matches!(cmd, "enrol" | "enroll") {
        return Err(format!("--force is only valid with enrol, not {cmd}"));
    }
    if args.config.is_some() && cmd == "list-presets" {
        return Err("--config is not used with list-presets".into());
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        // A token on the command line gets its own message, not the usage text.
        Err(e) if e == enrol::TOKEN_IN_ARGV => return fail(&e),
        Err(e) => return fail(&format!("{e}\n\n{USAGE}")),
    };
    let explicit_config = args.config.is_some();
    let config_path = args
        .config
        .clone()
        .unwrap_or_else(agent_config::paths::default_config_path);
    let result = match args.command.as_str() {
        "run" if args.service => run_service(config_path).map(|()| ExitCode::SUCCESS),
        "run" => {
            logger::init_stderr();
            run(&config_path).map(|()| ExitCode::SUCCESS)
        }
        "enrol" | "enroll" => {
            enrol_command(&config_path, explicit_config, &args).map(|()| ExitCode::SUCCESS)
        }
        "check-config" => check_config(&config_path, args.json),
        "list-presets" => list_presets(args.json).map(|()| ExitCode::SUCCESS),
        "status" => status(&config_path, explicit_config, args.json).map(|()| ExitCode::SUCCESS),
        "version" => {
            out(&format!(
                "wedgetail-agent {AGENT_VERSION} ({} {})",
                std::env::consts::OS,
                std::env::consts::ARCH
            ));
            Ok(ExitCode::SUCCESS)
        }
        "help" => {
            out(USAGE);
            Ok(ExitCode::SUCCESS)
        }
        "" => Err(USAGE.trim_end().to_owned()),
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };
    match result {
        Ok(code) => code,
        Err(e) => fail(&e),
    }
}

/// Print to standard output. `println!` would panic when the reader has gone, as in
/// `status | head`; there is no one left to tell. Anything else, such as a full disk behind a
/// redirect, is an error.
fn out(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = writeln!(stdout, "{text}").and_then(|()| stdout.flush())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        let _ = fail(&format!("cannot write the output: {e}"));
        std::process::exit(1);
    }
}

#[allow(clippy::print_stderr)]
fn warn(message: &str) {
    eprintln!("wedgetail-agent: warning: {message}");
}

#[allow(clippy::print_stderr)]
fn fail(message: &str) -> ExitCode {
    eprintln!("wedgetail-agent: {message}");
    ExitCode::FAILURE
}

fn load(config_path: &Path) -> Result<AgentConfig, String> {
    AgentConfig::load(config_path).map_err(|e| e.to_string())
}

/// Build the agent for a loaded config. Shared by `run`, reloads and the Windows service.
fn build_agent(config: AgentConfig) -> Result<Agent, String> {
    for warning in &config.warnings {
        log::warn!("{warning}");
    }
    if let Some(warning) = enrol::endpoint_mismatch(&config.state_dir, config.endpoint_base()) {
        log::warn!("{warning}");
    }
    let store = credential_store(&config.state_dir);
    Agent::new(config, store.clone())
        .map(|agent| agent.with_rotation(store, RotationOptions::default()))
        .map_err(|e| e.to_string())
}

/// Where this OS keeps the host credential: a 0600 file in the state directory on Linux (and
/// other Unix), DPAPI on Windows, the System keychain on macOS.
#[cfg(not(any(windows, target_os = "macos")))]
fn credential_store(state_dir: &Path) -> Arc<dyn CredentialStore> {
    Arc::new(agent_core::FileCredential {
        path: state_dir.join("credential"),
    })
}

#[cfg(windows)]
fn credential_store(state_dir: &Path) -> Arc<dyn CredentialStore> {
    Arc::new(os::windows::dpapi::DpapiCredential {
        path: state_dir.join("credential.dpapi"),
    })
}

#[cfg(target_os = "macos")]
fn credential_store(_state_dir: &Path) -> Arc<dyn CredentialStore> {
    Arc::new(keychain::KeychainCredential::system())
}

fn enrol_command(config_path: &Path, explicit_config: bool, args: &Args) -> Result<(), String> {
    let config = AgentConfig::load(config_path);
    let proxy = config.as_ref().ok().and_then(|c| c.proxy.clone());
    let (endpoint, state_dir) = match (&args.endpoint, config) {
        (Some(endpoint), Ok(config)) => {
            let endpoint = endpoint.trim_end_matches('/').to_owned();
            agent_config::validate_endpoint(&endpoint)?;
            if config.endpoint_base() != endpoint {
                warn(&format!(
                    "{} sends to {}; set endpoint = \"{endpoint}\" there so the agent uses \
                     this enrolment",
                    config_path.display(),
                    config.endpoint_base()
                ));
            }
            (endpoint, config.state_dir)
        }
        (Some(endpoint), Err(e)) => {
            let default_dir = agent_config::paths::default_state_dir();
            if config_expected(config_path, explicit_config) {
                warn(&format!(
                    "cannot load {}: {e}\nUsing the default state directory {} and no proxy",
                    config_path.display(),
                    default_dir.display()
                ));
            }
            (endpoint.trim_end_matches('/').to_owned(), default_dir)
        }
        (None, Ok(config)) => (config.endpoint_base().to_owned(), config.state_dir),
        (None, Err(e)) => {
            return Err(format!(
                "{e}\nSet endpoint in agent.toml or pass --endpoint <url>."
            ));
        }
    };
    agent_config::validate_endpoint(&endpoint)?;
    let store = credential_store(&state_dir);
    let token = || {
        let stdin = std::io::stdin();
        let is_terminal = stdin.is_terminal();
        enrol::read_token(
            args.token_stdin,
            std::env::var(enrol::TOKEN_ENV).ok(),
            &mut stdin.lock(),
            is_terminal,
            &mut || rpassword::prompt_password("Enrolment token (not shown): "),
        )
    };
    let message = enrol::enrol(
        store.as_ref(),
        &endpoint,
        proxy.as_deref(),
        &state_dir,
        args.force,
        token,
    )?;
    out(&message);
    Ok(())
}

/// A request to the running agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Control {
    Stop,
    Reload,
}

/// How often to look whether a preset applies to this host that did not when it was loaded.
const DETECT_INTERVAL: Duration = Duration::from_secs(60);

/// What was asked for in `presets`, and what that loaded.
struct Selected {
    selection: Vec<String>,
    loaded: Vec<String>,
}

fn prepare(config_path: &Path) -> Result<(Agent, Selected), String> {
    let config = load(config_path)?;
    let selected = Selected {
        selection: config.preset_selection.clone(),
        loaded: config.presets.clone(),
    };
    Ok((build_agent(config)?, selected))
}

/// Run the agent until [`Control::Stop`] (or until every sender is gone). On
/// [`Control::Reload`] the configuration is loaded again; if it is valid the pipeline restarts
/// with it, otherwise the problems are logged and the running configuration is kept. The disk
/// buffer and checkpoints carry over, so a reload neither loses nor repeats events.
///
/// It is also loaded again when a preset starts to apply to the host. At boot auditd may start
/// after the agent, and its log would be left out until somebody noticed.
pub(crate) fn supervise(config_path: &Path, control: &Receiver<Control>) -> Result<(), String> {
    supervise_with(config_path, control, DETECT_INTERVAL, &|s| {
        presets::newly_detected(&s.selection, &s.loaded, BUILTIN, std::env::consts::OS)
    })
}

fn supervise_with(
    config_path: &Path,
    control: &Receiver<Control>,
    detect_interval: Duration,
    newly_detected: &dyn Fn(&Selected) -> Vec<&'static str>,
) -> Result<(), String> {
    let (mut agent, mut selected) = prepare(config_path)?;
    let mut next_detection = Instant::now() + detect_interval;
    // Each preset is a reason to load the configuration only once, whatever comes of it.
    let mut tried: Vec<&'static str> = Vec::new();
    loop {
        let stop = Stop::new();
        let handle = {
            let stop = stop.clone();
            thread::Builder::new()
                .name("agent".into())
                .spawn(move || agent.run(stop))
                .map_err(|e| format!("cannot start the agent: {e}"))?
        };
        let next = loop {
            match control.recv_timeout(Duration::from_millis(500)) {
                Ok(Control::Stop) | Err(RecvTimeoutError::Disconnected) => break None,
                Ok(Control::Reload) => match prepare(config_path) {
                    Ok(next) => break Some(next),
                    Err(e) => log::error!(
                        "reload: {} is invalid; keeping the running configuration:\n{e}",
                        config_path.display()
                    ),
                },
                Err(RecvTimeoutError::Timeout) if handle.is_finished() => break None,
                Err(RecvTimeoutError::Timeout) if Instant::now() >= next_detection => {
                    next_detection = Instant::now() + detect_interval;
                    let mut new = newly_detected(&selected);
                    new.retain(|id| !tried.contains(id));
                    if new.is_empty() {
                        continue;
                    }
                    tried.extend(&new);
                    let ids = new.join(", ");
                    log::info!("preset {ids} applies to this host now; loading the configuration");
                    match prepare(config_path) {
                        Ok(next) => break Some(next),
                        Err(e) => log::error!(
                            "{} is invalid; going on without preset {ids}:\n{e}",
                            config_path.display()
                        ),
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        };
        stop.stop();
        let result = handle
            .join()
            .map_err(|_| "the agent thread panicked".to_owned())?
            .map_err(|e| e.to_string());
        let mut next = match next {
            None => return result,
            Some(next) => {
                result?;
                next
            }
        };
        // Drain control messages that arrived while the previous agent was shutting down so a
        // queued stop does not launch a doomed generation and back-to-back reloads coalesce.
        let mut reload_again = false;
        loop {
            match control.try_recv() {
                Ok(Control::Stop) | Err(TryRecvError::Disconnected) => return Ok(()),
                Ok(Control::Reload) => reload_again = true,
                Err(TryRecvError::Empty) => break,
            }
        }
        if reload_again {
            match prepare(config_path) {
                Ok(latest) => next = latest,
                Err(e) => log::error!(
                    "reload: {} is invalid; keeping the reloaded configuration:\n{e}",
                    config_path.display()
                ),
            }
        }
        log::info!("configuration reloaded from {}", config_path.display());
        (agent, selected) = next;
    }
}

/// Foreground run: SIGINT and SIGTERM stop, SIGHUP reloads.
#[cfg(unix)]
fn run(config_path: &Path) -> Result<(), String> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let (tx, rx) = mpsc::channel();
    let mut signals = signal_hook::iterator::Signals::new([SIGHUP, SIGINT, SIGTERM])
        .map_err(|e| format!("cannot install the signal handler: {e}"))?;
    thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            for signal in signals.forever() {
                let control = if signal == SIGHUP {
                    log::info!("reload requested");
                    Control::Reload
                } else {
                    log::info!("stop requested");
                    Control::Stop
                };
                if tx.send(control).is_err() {
                    break;
                }
            }
        })
        .map_err(|e| format!("cannot start the signal thread: {e}"))?;
    supervise(config_path, &rx)
}

/// Foreground run on Windows: Ctrl+C stops. The service reloads on `paramchange`.
#[cfg(windows)]
fn run(config_path: &Path) -> Result<(), String> {
    let (tx, rx) = mpsc::channel();
    ctrlc::set_handler(move || {
        log::info!("stop requested");
        let _ = tx.send(Control::Stop);
    })
    .map_err(|e| format!("cannot install the signal handler: {e}"))?;
    supervise(config_path, &rx)
}

#[cfg(windows)]
fn run_service(config_path: PathBuf) -> Result<(), String> {
    os::windows::service::run(config_path)
}

#[cfg(not(windows))]
fn run_service(_config_path: PathBuf) -> Result<(), String> {
    Err("--service is only for Windows; use systemd or launchd elsewhere".into())
}

fn check_config(config_path: &Path, json: bool) -> Result<ExitCode, String> {
    let config = match AgentConfig::load(config_path) {
        Ok(config) => config,
        Err(e) => {
            if json {
                let problems: Vec<Value> = e
                    .problems
                    .iter()
                    .map(|p| {
                        json!({
                            "file": p.file.as_ref().map(|f| f.display().to_string()),
                            "line": p.line,
                            "message": p.message,
                        })
                    })
                    .collect();
                let payload = json!({
                    "ok": false,
                    "config": config_path.display().to_string(),
                    "problems": problems,
                    "warnings": [],
                });
                out(&serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?);
                return Ok(ExitCode::FAILURE);
            }
            let n = e.problems.len();
            let s = if n == 1 { "" } else { "s" };
            return Err(format!("configuration is invalid ({n} problem{s}):\n{e}"));
        }
    };
    // Building the agent checks every rule type is supported on this OS.
    if let Err(e) = Agent::new(config.clone(), Arc::new(agent_core::StaticCredential(None))) {
        if json {
            let payload = json!({
                "ok": false,
                "config": config_path.display().to_string(),
                "problems": [{ "file": null, "line": null, "message": e.to_string() }],
                "warnings": config.warnings,
            });
            out(&serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?);
            return Ok(ExitCode::FAILURE);
        }
        return Err(e.to_string());
    }
    if json {
        let rules: Vec<Value> = config
            .rules
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "type": r.kind.name(),
                    "source_type": r.source_type(),
                    "enabled": r.enabled,
                    "origin": r.origin.as_ref().map(ToString::to_string),
                })
            })
            .collect();
        let payload = json!({
            "ok": true,
            "config": config_path.display().to_string(),
            "endpoint": config.endpoint_base(),
            "proxy": config.proxy,
            "state_dir": config.state_dir.display().to_string(),
            "buffer_max_mb": config.buffer.max_mb,
            "presets": config.presets,
            "warnings": config.warnings,
            "rules": rules,
        });
        out(&serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?);
        return Ok(ExitCode::SUCCESS);
    }
    for warning in &config.warnings {
        out(&format!("warning: {warning}"));
    }
    let enabled = config.rules.iter().filter(|r| r.enabled).count();
    let presets = if config.presets.is_empty() {
        "none".to_owned()
    } else {
        config.presets.join(", ")
    };
    let proxy = config
        .proxy
        .as_ref()
        .map_or_else(String::new, |p| format!("\n  proxy: {p}"));
    out(&format!(
        "{}: OK\n  endpoint: {}{proxy}\n  state_dir: {}\n  buffer: {} MiB\n  presets: {presets}\n  rules: {enabled} enabled, {} disabled",
        config_path.display(),
        config.endpoint_base(),
        config.state_dir.display(),
        config.buffer.max_mb,
        config.rules.len() - enabled,
    ));
    for rule in &config.rules {
        let disabled = if rule.enabled { "" } else { " disabled" };
        let origin = rule
            .origin
            .as_ref()
            .map(|o| format!(" from {o}"))
            .unwrap_or_default();
        out(&format!(
            "    {} ({}, {}){disabled}{origin}",
            rule.id,
            rule.kind.name(),
            rule.source_type()
        ));
    }
    Ok(ExitCode::SUCCESS)
}

fn list_presets(json_output: bool) -> Result<(), String> {
    let os = std::env::consts::OS;
    let items: Vec<(&str, &str, bool)> = BUILTIN
        .iter()
        .filter(|p| p.os == os)
        .map(|p| match p.auto {
            Auto::Default => (p.id, "default", true),
            Auto::Detect(detect) => (p.id, "detect", detect()),
            Auto::OptIn => (p.id, "opt-in", false),
        })
        .collect();
    if json_output {
        let presets: Vec<Value> = items
            .iter()
            .map(|(id, mode, selected)| {
                json!({
                    "id": id,
                    "mode": mode,
                    "selected_by_auto": selected,
                })
            })
            .collect();
        let payload = json!({
            "os": os,
            "presets": presets,
        });
        out(&serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?);
        return Ok(());
    }
    if items.is_empty() {
        out(&format!("No built-in presets for {os}."));
        return Ok(());
    }
    let width = items.iter().map(|(id, _, _)| id.len()).max().unwrap_or(0);
    out(&format!("Built-in presets for {os}:"));
    for (id, mode, selected) in items {
        let auto = if selected { "yes" } else { "no" };
        out(&format!("  {id:<width$}  {mode:<7}  auto: {auto}"));
    }
    Ok(())
}

/// Whether a configuration that cannot be loaded is worth a word: not if there is none at the usual
/// place, as before the agent is set up.
fn config_expected(config_path: &Path, explicit_config: bool) -> bool {
    explicit_config || !matches!(config_path.try_exists(), Ok(false))
}

fn status(config_path: &Path, explicit_config: bool, json: bool) -> Result<(), String> {
    let mut config_error = None;
    let config = match AgentConfig::load(config_path) {
        Ok(c) => Some(c),
        Err(e) => {
            if config_expected(config_path, explicit_config) {
                warn(&format!(
                    "cannot load {}: {e}\nThe agent does not start with it; one that runs goes on \
                     with what it had. Looking in the default state directory {}",
                    config_path.display(),
                    agent_config::paths::default_state_dir().display()
                ));
                config_error = Some(e.to_string());
            }
            None
        }
    };
    let state_dir = config
        .as_ref()
        .map_or_else(agent_config::paths::default_state_dir, |c| {
            c.state_dir.clone()
        });
    let enrolment = enrol::status(
        &state_dir,
        credential_store(&state_dir).as_ref(),
        config.as_ref().map(AgentConfig::endpoint_base),
        agent_core::enrolment::now_s(),
    );
    if !json {
        out(&enrol::format_status(&enrolment));
    }
    let path = state_dir.join(STATUS_FILE);
    let text = read_status_file(&path).map_err(|e| {
        format!(
            "cannot read {} ({e}); is the agent running, and are you root or an administrator?",
            path.display()
        )
    })?;
    let mut s = parse_status_json(&path, &text)?;
    let now_us = time::now_us();
    let windows = windows_checks(config.as_ref());
    if json {
        s["stale"] = Value::Bool(stale_age_secs(&s, now_us).is_some());
        s["enrolment"] = enrolment;
        if let Some(e) = config_error {
            s["config_error"] = e.into();
        }
        if let Some(w) = windows {
            s["windows"] = w;
        }
        out(&serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?);
    } else {
        out(&format_status_at(&s, now_us));
        if let Some(w) = &windows {
            out(&winaudit::format_report(w));
        }
    }
    Ok(())
}

fn read_status_file(path: &Path) -> std::io::Result<String> {
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    if meta.len() > MAX_STATUS_BYTES {
        return Err(std::io::Error::other("file is larger than 1 MiB"));
    }
    let mut text = String::new();
    file.take(MAX_STATUS_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_STATUS_BYTES {
        return Err(std::io::Error::other("file is larger than 1 MiB"));
    }
    Ok(text)
}

fn parse_status_json(path: &Path, text: &str) -> Result<Value, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|e| format!("{}: {e}", path.display()))?;
    if !value.is_object() {
        return Err(format!("{}: expected a JSON object", path.display()));
    }
    Ok(value)
}

/// Returns how many seconds stale `status.json` is when `agent_state` is not `"stopped"` and
/// `updated` is older than [`STALE_STATUS_SECS`].
fn stale_age_secs(s: &Value, now_us: u64) -> Option<u64> {
    if s["agent_state"].as_str() == Some("stopped") {
        return None;
    }
    let updated_us = s["updated"].as_str().and_then(time::parse_timestamp_us)?;
    let age_s = now_us.saturating_sub(updated_us) / 1_000_000;
    (age_s > STALE_STATUS_SECS).then_some(age_s)
}

/// Audit policy, process command line and channel checks (Windows only, read only).
#[cfg(windows)]
fn windows_checks(config: Option<&AgentConfig>) -> Option<Value> {
    config.map(os::windows::audit::checks)
}

#[cfg(not(windows))]
fn windows_checks(_config: Option<&AgentConfig>) -> Option<Value> {
    None
}

fn format_status_at(s: &Value, now_us: u64) -> String {
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Null => "-".to_owned(),
        other => other.to_string(),
    };
    let agent_state = s["agent_state"]
        .as_str()
        .map(|st| format!(", {st}"))
        .unwrap_or_default();
    let stale_note = stale_age_secs(s, now_us)
        .map(|age| format!(" (stale: {age} s old; agent may not be running)"))
        .unwrap_or_default();
    let mut lines = vec![
        format!(
            "agent:       {} (pid {}{agent_state})",
            text(&s["agent_version"]),
            text(&s["pid"])
        ),
        format!("updated:     {}{stale_note}", text(&s["updated"])),
        format!("uptime:      {} s", text(&s["uptime_s"])),
        format!(
            "host:        {} ({}, {})",
            text(&s["hostname"]),
            text(&s["os"]),
            text(&s["os_version"])
        ),
        format!(
            "buffer:      {} events, {} bytes",
            text(&s["buffer_events"]),
            text(&s["buffer_bytes"])
        ),
        format!(
            "dropped:     buffer_full {}, oversize {}, sampled {}, rate_limited {}, rejected {}",
            text(&s["dropped"]["buffer_full"]),
            text(&s["dropped"]["oversize"]),
            text(&s["dropped"]["sampled"]),
            text(&s["dropped"]["rate_limited"]),
            text(&s["rejected_events"])
        ),
        format!(
            "sent:        {} events in {} batches",
            text(&s["sent_events"]),
            text(&s["sent_batches"])
        ),
        format!("last sent:   {}", text(&s["ship"]["last_success"])),
        format!("last error:  {}", text(&s["ship"]["last_error"])),
        "collectors:".to_owned(),
    ];
    let collectors = s["collectors"].as_array().cloned().unwrap_or_default();
    let width = collectors
        .iter()
        .map(|c| text(&c["rule_id"]).len())
        .max()
        .unwrap_or(0)
        .max(24);
    for c in &collectors {
        let err = c
            .get("last_error")
            .map(|e| format!(" last error: {}", text(e)))
            .unwrap_or_default();
        lines.push(format!(
            "  {:<width$} {:<8} errors {}{err}",
            text(&c["rule_id"]),
            text(&c["state"]),
            text(&c["errors"])
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Result<Args, String> {
        parse_args(list.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn parses_commands_and_options() {
        let a = args(&["run", "--config", "/etc/x.toml"]).expect("ok");
        assert_eq!(a.command, "run");
        assert_eq!(a.config, Some(PathBuf::from("/etc/x.toml")));
        let a = args(&["run", "--config=/etc/y.toml"]).expect("ok");
        assert_eq!(a.config, Some(PathBuf::from("/etc/y.toml")));
        assert!(args(&["status", "--json"]).expect("ok").json);
        assert!(args(&["check-config", "--json"]).expect("ok").json);
        assert!(args(&["list-presets", "--json"]).expect("ok").json);
        assert!(args(&["run", "--service"]).expect("ok").service);
        assert_eq!(args(&["--version"]).expect("ok").command, "version");
        assert!(args(&["run", "--config"]).is_err());
        assert!(args(&["run", "--config="]).is_err());
        assert!(args(&["run", "--config", ""]).is_err());
        assert!(args(&["run", "--insecure"]).is_err());
        assert!(args(&["run", "extra"]).is_err());
        let a = args(&[
            "enrol",
            "--endpoint=https://ingest.example.com",
            "--token-stdin",
            "--force",
        ])
        .expect("ok");
        assert_eq!(a.endpoint.as_deref(), Some("https://ingest.example.com"));
        assert!(a.token_stdin && a.force);
        assert!(args(&["enrol", "--endpoint"]).is_err());
        assert!(args(&["enrol", "--endpoint="]).is_err());
        assert!(args(&["enrol", "--endpoint", ""]).is_err());

        // Mismatched command/option combinations are rejected.
        assert!(args(&["run", "--force"]).is_err());
        assert!(args(&["run", "--token-stdin"]).is_err());
        assert!(args(&["run", "--json"]).is_err());
        assert!(args(&["status", "--service"]).is_err());
        assert!(args(&["status", "--endpoint", "https://ingest.example.com"]).is_err());
        assert!(args(&["enrol", "--json"]).is_err());
        assert!(args(&["enrol", "--service"]).is_err());
        assert!(args(&["list-presets", "--config", "/etc/x.toml"]).is_err());
        // Help always wins even with command flags.
        assert_eq!(
            args(&["run", "--service", "--help"]).expect("help").command,
            "help"
        );
    }

    #[test]
    fn refuses_tokens_in_argv_without_echoing_them() {
        let token = "wge_0123456789az_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO-_";
        let cred = "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        for argv in [
            vec!["enrol", "--token", token],
            vec!["enrol", &format!("--token={token}")],
            vec!["enrol", token],
            vec![&format!("--unknown={token}"), "enrol"],
            vec!["enrol", "--endpoint", token],
            vec!["run", "--config", cred],
            vec!["--help", token],
        ] {
            let err = args(&argv).expect_err("refused");
            assert_eq!(err, enrol::TOKEN_IN_ARGV, "{argv:?}");
            assert!(!err.contains(token));
            assert!(!err.contains(cred));
        }
        let err = args(&["--bogus=secret-value"]).expect_err("unknown");
        assert_eq!(err, "unknown option --bogus");
    }

    fn config_with_rules(dir: &Path, ids: &[&str]) -> String {
        let mut text = format!(
            "[agent]\nendpoint = \"https://ingest.example.invalid\"\nstate_dir = {:?}\npresets = []\n",
            dir.join("state")
        );
        for id in ids {
            text.push_str(&format!(
                "[[rule]]\nid = \"{id}\"\ntype = \"file\"\npaths = [{:?}]\n",
                dir.join("logs").join(format!("{id}.log"))
            ));
        }
        text
    }

    fn running_rules(dir: &Path) -> Vec<String> {
        let Ok(text) = std::fs::read_to_string(dir.join("state").join(STATUS_FILE)) else {
            return Vec::new();
        };
        let status: Value = serde_json::from_str(&text).unwrap_or_default();
        status["collectors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["rule_id"].as_str().map(str::to_owned))
            .collect()
    }

    fn wait_for_rules(dir: &Path, want: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while running_rules(dir) != want {
            assert!(
                Instant::now() < deadline,
                "still running {:?}, want {want:?}",
                running_rules(dir)
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// As when auditd starts after the agent. It is only tried once, also if that fails.
    #[test]
    fn a_preset_that_applies_later_loads_the_configuration_again() {
        let dir = std::env::temp_dir().join(format!("wt-cli-detect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc")).expect("mkdir");
        std::fs::create_dir_all(dir.join("logs")).expect("mkdir");
        let config = dir.join("etc").join("agent.toml");
        std::fs::write(&config, config_with_rules(&dir, &["a"])).expect("write");
        let detected = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (tx, rx) = mpsc::channel();
        let supervisor = {
            let (config, detected) = (config.clone(), Arc::clone(&detected));
            thread::spawn(move || {
                supervise_with(&config, &rx, Duration::ZERO, &|_| {
                    detected.lock().expect("lock").clone()
                })
            })
        };
        wait_for_rules(&dir, &["a"]);
        // Nothing new: the file is not read again by itself.
        std::fs::write(&config, config_with_rules(&dir, &["a", "b"])).expect("write");
        thread::sleep(Duration::from_millis(1500));
        wait_for_rules(&dir, &["a"]);
        detected.lock().expect("lock").push("one");
        wait_for_rules(&dir, &["a", "b"]);

        // "one" stays detected, as if it could not be loaded, and is left at that.
        std::fs::write(&config, config_with_rules(&dir, &["a", "b", "c"])).expect("write");
        thread::sleep(Duration::from_millis(1500));
        wait_for_rules(&dir, &["a", "b"]);
        std::fs::write(&config, "[[rule]]\nid = \"Bad Id\"\n").expect("write");
        detected.lock().expect("lock").push("two");
        thread::sleep(Duration::from_millis(1500));
        assert!(!supervisor.is_finished());
        wait_for_rules(&dir, &["a", "b"]);

        tx.send(Control::Stop).expect("send");
        supervisor.join().expect("join").expect("clean stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_applies_a_valid_config_and_keeps_the_last_good_one() {
        let dir = std::env::temp_dir().join(format!("wt-cli-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Not in the config directory: rules may not read the agent's own directories.
        std::fs::create_dir_all(dir.join("etc")).expect("mkdir");
        std::fs::create_dir_all(dir.join("logs")).expect("mkdir");
        let config = dir.join("etc").join("agent.toml");
        std::fs::write(&config, config_with_rules(&dir, &["a"])).expect("write");

        let (tx, rx) = mpsc::channel();
        let supervisor = {
            let config = config.clone();
            thread::spawn(move || supervise(&config, &rx))
        };
        wait_for_rules(&dir, &["a"]);

        std::fs::write(&config, config_with_rules(&dir, &["a", "b"])).expect("write");
        tx.send(Control::Reload).expect("send");
        wait_for_rules(&dir, &["a", "b"]);

        // An invalid file is refused; the agent keeps running the last good configuration.
        std::fs::remove_file(dir.join("state").join(STATUS_FILE)).expect("rm status");
        std::fs::write(&config, "[[rule]]\nid = \"Bad Id\"\n").expect("write");
        tx.send(Control::Reload).expect("send");
        thread::sleep(Duration::from_millis(1500));
        assert!(!supervisor.is_finished());
        // status.json is rewritten every few seconds by the still-running agent.
        wait_for_rules(&dir, &["a", "b"]);

        tx.send(Control::Stop).expect("send");
        supervisor.join().expect("join").expect("clean stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn supervise_honours_stop_queued_behind_reload() {
        let dir = std::env::temp_dir().join(format!("wt-cli-reload-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc")).expect("mkdir");
        std::fs::create_dir_all(dir.join("logs")).expect("mkdir");
        let config = dir.join("etc").join("agent.toml");
        std::fs::write(&config, config_with_rules(&dir, &["a"])).expect("write");

        let (tx, rx) = mpsc::channel();
        let supervisor = {
            let config = config.clone();
            thread::spawn(move || supervise(&config, &rx))
        };
        wait_for_rules(&dir, &["a"]);

        std::fs::write(&config, config_with_rules(&dir, &["a", "b"])).expect("write");
        tx.send(Control::Reload).expect("reload");
        tx.send(Control::Stop).expect("stop");
        supervisor.join().expect("join").expect("clean stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_status_file_rejects_directories_and_oversize_files() {
        let dir = std::env::temp_dir().join(format!("wt-cli-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let dir_err = read_status_file(&dir).expect_err("dir");
        #[cfg(unix)]
        assert!(
            dir_err.to_string().contains("not a regular file"),
            "{dir_err}"
        );
        #[cfg(not(unix))]
        assert!(
            dir_err.kind() == std::io::ErrorKind::PermissionDenied
                || dir_err.to_string().contains("not a regular file"),
            "{dir_err}"
        );

        let huge = dir.join("huge.json");
        std::fs::write(&huge, vec![b' '; (MAX_STATUS_BYTES + 1) as usize]).expect("write");
        let huge_err = read_status_file(&huge).expect_err("oversize");
        assert!(
            huge_err.to_string().contains("larger than 1 MiB"),
            "{huge_err}"
        );

        let non_object = parse_status_json(Path::new("status.json"), "[]").expect_err("array");
        assert!(
            non_object.contains("expected a JSON object"),
            "{non_object}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unusable_configuration_is_mentioned_unless_there_is_none() {
        let dir = std::env::temp_dir().join(format!("wt-expected-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("agent.toml");
        assert!(!config_expected(&path, false));
        assert!(config_expected(&path, true));
        std::fs::write(&path, "not valid").expect("write");
        assert!(config_expected(&path, false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_text() {
        let now_us = time::parse_timestamp_us("2026-10-21T08:05:00.000000Z").expect("ts");
        let s = serde_json::json!({
            "agent_version": "0.1.0", "agent_state": "running", "pid": 42,
            "updated": "2026-10-21T08:04:55.000000Z", "uptime_s": 61, "hostname": "web-01",
            "os": "linux", "os_version": "Ubuntu 24.04", "buffer_events": 3, "buffer_bytes": 300,
            "dropped": {"buffer_full": 0, "oversize": 1, "sampled": 0, "rate_limited": 0},
            "sent_events": 10, "sent_batches": 2, "rejected_events": 7, "ship": {"last_success": null, "last_error": "HTTP 503"},
            "collectors": [{"rule_id": "ssh", "state": "error", "errors": 2, "last_error": "journalctl exited"}]
        });
        let text = format_status_at(&s, now_us);
        assert!(text.contains("0.1.0 (pid 42, running)"), "{text}");
        assert!(!text.contains("stale"), "{text}");
        assert!(text.contains("web-01 (linux, Ubuntu 24.04)"));
        assert!(text.contains("last error:  HTTP 503"));
        assert!(text.contains("rate_limited 0, rejected 7"), "{text}");
        assert!(text.contains("journalctl exited"));

        // An old running status is flagged as stale; a cleanly stopped status is not.
        let mut stale = s.clone();
        stale["updated"] = Value::from("2026-10-21T08:03:00.000000Z");
        let stale_text = format_status_at(&stale, now_us);
        assert!(stale_text.contains("stale: 120 s old"), "{stale_text}");

        stale["agent_state"] = Value::from("stopped");
        let stopped_text = format_status_at(&stale, now_us);
        assert!(
            stopped_text.contains("0.1.0 (pid 42, stopped)"),
            "{stopped_text}"
        );
        assert!(!stopped_text.contains("stale"), "{stopped_text}");
    }
}
