//! `wedgetail-agent check-config` prints every problem with its file and line and exits
//! non-zero.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn setup(name: &str) -> Dir {
    let dir = std::env::temp_dir().join(format!("wt-check-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("etc/rules.d")).expect("mkdir");
    Dir(dir)
}

fn check(config: &Path) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_wedgetail-agent"))
        .args(["check-config", "--config"])
        .arg(config)
        .output()
        .expect("run");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn main_config(dir: &Path) -> String {
    format!(
        "[agent]\nendpoint = \"https://ingest.example.com\"\nstate_dir = {:?}\npresets = []\n",
        dir.join("state")
    )
}

#[test]
fn reports_problems_with_file_and_line() {
    let dir = setup("bad");
    let etc = dir.0.join("etc");
    std::fs::write(
        etc.join("agent.toml"),
        main_config(&dir.0) + "[[rule]]\nid = \"web\"\ntype = \"journald\"\npriority_max = 9\n",
    )
    .expect("write");
    std::fs::write(
        etc.join("rules.d").join("10-web.toml"),
        "# duplicate of agent.toml\n[[rule]]\nid = \"web\"\ntype = \"journald\"\n\n[[rule]]\nid = \"run\"\ntype = \"command\"\n",
    )
    .expect("write");
    let (ok, _, stderr) = check(&etc.join("agent.toml"));
    assert!(!ok, "{stderr}");
    let agent = etc.join("agent.toml");
    let rules = etc.join("rules.d").join("10-web.toml");
    assert!(stderr.contains("configuration is invalid"), "{stderr}");
    assert!(
        stderr.contains(&format!("{}:8: type \"command\"", rules.display())),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "{}:5: rule \"web\": priority_max",
            agent.display()
        )),
        "{stderr}"
    );
}

#[test]
fn reports_duplicates_across_files_and_accepts_a_valid_config() {
    let dir = setup("ok");
    let etc = dir.0.join("etc");
    let log = dir.0.join("app.log");
    std::fs::write(
        etc.join("agent.toml"),
        main_config(&dir.0)
            + &format!(
                "[[rule]]\nid = \"app\"\ntype = \"file\"\npaths = [{log:?}]\nparser = \"json\"\n"
            ),
    )
    .expect("write");
    let (ok, stdout, stderr) = check(&etc.join("agent.toml"));
    assert!(ok, "{stderr}");
    assert!(stdout.contains("OK"), "{stdout}");
    assert!(stdout.contains("app (file, file)"), "{stdout}");

    std::fs::write(
        etc.join("rules.d").join("50-dup.toml"),
        format!("[[rule]]\nid = \"app\"\ntype = \"file\"\npaths = [{log:?}]\n"),
    )
    .expect("write");
    let (ok, _, stderr) = check(&etc.join("agent.toml"));
    assert!(!ok);
    assert!(
        stderr.contains("rule id \"app\" is used more than once (first defined at"),
        "{stderr}"
    );
}

fn run_cli(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_wedgetail-agent"))
        .args(args)
        .output()
        .expect("run");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn check_config_json_and_equals_flag_syntax() {
    let dir = setup("json");
    let etc = dir.0.join("etc");
    let log = dir.0.join("app.log");
    let config = etc.join("agent.toml");
    std::fs::write(
        &config,
        main_config(&dir.0)
            + &format!("[[rule]]\nid = \"app\"\ntype = \"file\"\npaths = [{log:?}]\n"),
    )
    .expect("write");

    let config_arg = format!("--config={}", config.display());
    let (ok, stdout, stderr) = run_cli(&["check-config", "--json", &config_arg]);
    assert!(ok, "stderr={stderr}\nstdout={stdout}");
    assert!(stderr.is_empty(), "{stderr}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["endpoint"], "https://ingest.example.com");
    assert_eq!(parsed["rules"][0]["id"], "app");

    // Invalid config prints structured JSON problems and exits non-zero.
    std::fs::write(&config, "[agent]\nendpoint = \"http://bad.example.com\"\n").expect("write");
    let (ok, stdout, stderr) = run_cli(&["check-config", "--json", &config_arg]);
    assert!(!ok);
    assert!(stderr.is_empty(), "{stderr}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["problems"][0]["line"], 2);
}

#[test]
fn list_presets_and_flag_validation() {
    let (ok, stdout, stderr) = run_cli(&["list-presets"]);
    assert!(ok, "{stderr}");
    assert!(stdout.contains("Built-in presets for"), "{stdout}");

    let (ok, stdout, stderr) = run_cli(&["list-presets", "--json"]);
    assert!(ok, "{stderr}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    assert_eq!(parsed["os"], std::env::consts::OS);
    assert!(
        !parsed["presets"].as_array().expect("array").is_empty(),
        "{parsed}"
    );

    let (ok, _, stderr) = run_cli(&["run", "--force"]);
    assert!(!ok);
    assert!(
        stderr.contains("--force is only valid with enrol"),
        "{stderr}"
    );

    let token = "wge_0123456789az_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO-_";
    let (ok, _, stderr) = run_cli(&["enrol", "--endpoint", token]);
    assert!(!ok);
    assert!(
        stderr.contains("never accepted on the command line"),
        "{stderr}"
    );
    assert!(!stderr.contains(token), "must never echo token");
}

#[test]
fn check_config_surfaces_warnings_and_status_detects_stale_state() {
    let dir = setup("status-warn");
    let etc = dir.0.join("etc");
    let state = dir.0.join("state");
    std::fs::create_dir_all(&state).expect("state");
    let log = dir.0.join("app.log");
    let config = etc.join("agent.toml");
    // max_line_bytes larger than max_event_bytes produces a non-fatal warning.
    std::fs::write(
        &config,
        main_config(&dir.0)
            + &format!(
                "[limits]\nmax_event_bytes = 8192\n[[rule]]\nid = \"app\"\ntype = \"file\"\npaths = [{log:?}]\nmax_line_bytes = 16384\n"
            ),
    )
    .expect("write");

    let config_arg = format!("--config={}", config.display());
    let (ok, stdout, stderr) = run_cli(&["check-config", &config_arg]);
    assert!(ok, "stderr={stderr}");
    assert!(stdout.contains("warning:"), "{stdout}");

    let (ok, stdout, stderr) = run_cli(&["check-config", "--json", &config_arg]);
    assert!(ok, "stderr={stderr}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(parsed["ok"], true);
    assert!(
        !parsed["warnings"].as_array().expect("warnings").is_empty(),
        "{parsed}"
    );

    // A stale "running" status.json is flagged in both text and JSON output.
    let status_file = state.join("status.json");
    std::fs::write(
        &status_file,
        r#"{"agent_version":"0.1.0","agent_state":"running","pid":999,"updated":"2020-01-01T00:00:00.000000Z","uptime_s":10,"hostname":"web-01","os":"linux","os_version":"Ubuntu","buffer_events":0,"buffer_bytes":0,"dropped":{"buffer_full":0,"oversize":0,"sampled":0,"rate_limited":0},"sent_events":0,"sent_batches":0,"ship":{"last_success":null,"last_error":null},"collectors":[]}"#,
    )
    .expect("status");
    let (ok, stdout, stderr) = run_cli(&["status", &config_arg]);
    assert!(ok, "stderr={stderr}");
    assert!(stdout.contains("(stale:"), "{stdout}");

    let (ok, stdout, stderr) = run_cli(&["status", "--json", &config_arg]);
    assert!(ok, "stderr={stderr}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(parsed["stale"], true);
    assert_eq!(parsed["agent_state"], "running");

    // Cleanly stopped status.json is never flagged as stale.
    std::fs::write(
        &status_file,
        r#"{"agent_version":"0.1.0","agent_state":"stopped","pid":999,"updated":"2020-01-01T00:00:00.000000Z","uptime_s":10,"hostname":"web-01","os":"linux","os_version":"Ubuntu","buffer_events":0,"buffer_bytes":0,"dropped":{"buffer_full":0,"oversize":0,"sampled":0,"rate_limited":0},"sent_events":0,"sent_batches":0,"ship":{"last_success":null,"last_error":null},"collectors":[]}"#,
    )
    .expect("status");
    let (ok, stdout, stderr) = run_cli(&["status", "--json", &config_arg]);
    assert!(ok, "stderr={stderr}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(parsed["stale"], false);
    assert_eq!(parsed["agent_state"], "stopped");
}

#[test]
fn check_config_accepts_bare_relative_config_filename() {
    let dir = setup("bare-name");
    let etc = dir.0.join("etc");
    let log = dir.0.join("app.log");
    std::fs::write(
        etc.join("agent.toml"),
        main_config(&dir.0)
            + &format!("[[rule]]\nid = \"app\"\ntype = \"file\"\npaths = [{log:?}]\n"),
    )
    .expect("write");

    let out = Command::new(env!("CARGO_BIN_EXE_wedgetail-agent"))
        .current_dir(&etc)
        .args(["check-config", "--config", "agent.toml"])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("OK"), "{stdout}");
}

/// As in `wedgetail-agent help | head -1` or `status | grep -q ...`: the reader has gone before
/// everything is written.
#[test]
fn a_closed_pipe_is_not_a_crash() {
    for args in [&["help"][..], &["list-presets", "--json"], &["version"]] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_wedgetail-agent"))
            .args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn");
        drop(child.stdout.take());
        let out = child.wait_with_output().expect("wait");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {} {stderr}", out.status);
        assert!(stderr.is_empty(), "{args:?}: {stderr}");
    }
}
