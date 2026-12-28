use super::*;
use crate::presets::tests::TEST_REGISTRY;

fn base() -> String {
    "[agent]\nendpoint = \"https://ingest.example.com/\"\npresets = []\n".to_owned()
}

/// An absolute path on this OS.
fn abs(p: &str) -> String {
    if cfg!(windows) {
        format!("C:{}", p.replace('/', "\\"))
    } else {
        p.to_owned()
    }
}

fn load_text(text: &str) -> Result<AgentConfig, ConfigError> {
    AgentConfig::from_sources(Path::new("agent.toml"), text, &[], &[], "linux", None)
}

fn parse_ok(extra: &str) -> AgentConfig {
    match load_text(&(base() + extra)) {
        Ok(config) => config,
        Err(e) => panic!("{extra}\n{e}"),
    }
}

fn parse_err(extra: &str) -> String {
    match load_text(&(base() + extra)) {
        Ok(_) => panic!("should be invalid: {extra}"),
        Err(e) => e.to_string(),
    }
}

fn file_rule(extra: &str) -> String {
    format!(
        "[[rule]]\nid = \"r\"\ntype = \"file\"\npaths = ['{}']\n{extra}\n",
        abs("/var/log/app/*.log")
    )
}

fn typed_rule(kind: &str, extra: &str) -> String {
    match kind {
        "file" => file_rule(extra),
        "wineventlog" => {
            format!(
                "[[rule]]\nid = \"r\"\ntype = \"wineventlog\"\nchannel = \"Security\"\n{extra}\n"
            )
        }
        _ => format!("[[rule]]\nid = \"r\"\ntype = \"{kind}\"\n{extra}\n"),
    }
}

#[test]
fn defaults() {
    let config = parse_ok("");
    assert_eq!(config.endpoint_base(), "https://ingest.example.com");
    assert_eq!(config.buffer.max_mb, 256);
    assert_eq!(config.limits.max_batch_bytes, 1024 * 1024);
    assert_eq!(config.limits.max_batch_records, 5000);
    assert_eq!(config.limits.max_requests_per_minute, 120);
    assert_eq!(config.heartbeat.interval_s, 60);
    assert_eq!(config.state_dir, paths::default_state_dir());
    assert_eq!(config.max_open_files, 1000);
    let parsed =
        AgentConfig::parse("[agent]\nendpoint = \"https://x.example.com\"\n").expect("parse");
    assert_eq!(parsed.preset_selection, ["auto"]);
}

#[test]
fn agent_section_and_legacy_flat_settings() {
    let config = load_text(&format!(
        "schema_version = 1\nbuffer = {{ max_mb = 64 }}\n{}[limits]\nmax_batch_records = 100\n[heartbeat]\ninterval_s = 30\n{}",
        base(),
        typed_rule("journald", "")
    ))
    .expect("config");
    assert_eq!(config.buffer.max_mb, 64);
    assert_eq!(config.limits.max_batch_records, 100);
    assert_eq!(config.heartbeat.interval_s, 30);

    let wt = abs("/tmp/wt");
    let wt2 = abs("/tmp/wt2");
    let legacy = load_text(&format!(
        "endpoint = \"https://ingest.example.com\"\nstate_dir = '{wt}'\n[agent]\npresets = []\n[buffer]\nmax_mb = 32\n"
    ))
    .expect("legacy");
    assert_eq!(legacy.endpoint, "https://ingest.example.com");
    assert_eq!(legacy.buffer.max_mb, 32);
    assert_eq!(legacy.state_dir, PathBuf::from(&wt));

    let full = load_text(&format!(
        "[agent]\nendpoint = \"https://ingest.example.com\"\nstate_dir = '{wt2}'\nbuffer_max_mb = 512\npresets = []\nmax_open_files = 50\n"
    ))
    .expect("agent");
    assert_eq!(full.buffer.max_mb, 512);
    assert_eq!(full.state_dir, PathBuf::from(&wt2));
    assert_eq!(full.max_open_files, 50);

    for (text, want) in [
        (
            "endpoint = \"https://a.example.com\"\n[agent]\nendpoint = \"https://b.example.com\"\n",
            "agent.toml:1: endpoint is set twice",
        ),
        (
            "[agent]\nendpoint = \"https://a.example.com\"\nbuffer_max_mb = 64\n[buffer]\nmax_mb = 64\n",
            "set twice",
        ),
        ("[agent]\npresets = []\n", "endpoint is required"),
        (
            "[agent]\nendpoint = \"http://a.example.com\"\npresets = []\n",
            "agent.toml:2: endpoint must start with https://",
        ),
        (
            "[agent]\nendpoint = \"https://a.example.com\"\nbuffer_max_mb = 8\npresets = []\n",
            "agent.toml:3: buffer_max_mb must be between 16 and 65536",
        ),
        (
            "[agent]\nendpoint = \"https://a.example.com\"\nmax_open_files = 0\npresets = []\n",
            "agent.toml:3: max_open_files",
        ),
        (
            "[agent]\nendpoint = \"https://a.example.com\"\ncolour = 1\n",
            "agent.toml:3: unknown field `colour`",
        ),
        (
            "schema_version = 2\n[agent]\nendpoint = \"https://a.example.com\"\n",
            "agent.toml:1: schema_version 2 is not supported",
        ),
        ("schema_version = \"1\"\n", "agent.toml:1"),
        (
            "[agent]\nendpoint = \"https://a.example.com\"\npresets = 3\n",
            "agent.toml:3",
        ),
        (
            "[agent]\nendpoint = \"https://a.example.com\"\npresets = []\ndisable_rules = [\"Bad Id\"]\n",
            "agent.toml:4: disable_rules",
        ),
    ] {
        let err = load_text(text).expect_err(text).to_string();
        assert!(err.contains(want), "{text:?}\n{err}");
    }
}

#[test]
fn rejects_plain_http_and_odd_endpoints() {
    for endpoint in [
        "http://ingest.example.com",
        "https://",
        "https://:8443",
        "https://ingest.example.com:",
        "https://ingest.example.com:0",
        "https://ingest.example.com:0443",
        "https://ingest.example.com:+443",
        "https://ingest.example.com:70000",
        "https://ingest.example.com:abc",
        "https://.",
        "https://..",
        "https://.example.com",
        "https://a..b",
        "https://ingest.example.com..",
        "https://-bad.example.com",
        "https://bad-.example.com",
        "https://bad$host.example.com",
        "https://bad%20host.example.com",
        "https://[::1",
        "https://[]",
        "https://[not-ipv6]:8443",
        "https://[2001:db8::1]extra",
        "https://a:b:c",
        "https://user:pw@ingest.example.com",
        "https://ingest.example.com/?x=1",
        "https://ingest.example.com/#x",
        "https://ingest example.com",
        "ftp://ingest.example.com",
    ] {
        assert!(validate_endpoint(endpoint).is_err(), "{endpoint}");
    }
    assert!(validate_endpoint("https://ingest-01.example.net").is_ok());
    assert!(validate_endpoint("https://ingest.example.com./").is_ok());
    assert!(validate_endpoint("https://ingest.example.com:8443/base").is_ok());
    assert!(validate_endpoint("https://[2001:db8::1]").is_ok());
    assert!(validate_endpoint("https://[2001:db8::1]:8443/ingest").is_ok());
    assert!(validate_endpoint("https://192.0.2.10:8443").is_ok());
}

#[test]
fn rejects_limits_above_server() {
    assert!(parse_err("[limits]\nmax_batch_records = 5001").contains("max_batch_records"));
    assert!(parse_err("[limits]\nmax_batch_bytes = 2097152").contains("max_batch_bytes"));
    assert!(
        parse_err("[limits]\nmax_requests_per_minute = 121").contains("max_requests_per_minute")
    );
    assert!(parse_err("[heartbeat]\ninterval_s = 1").contains("agent.toml:4: heartbeat"));
}

/// Every rule field with values that must load.
#[test]
fn every_rule_field_accepts_valid_values() {
    let cases: &[(&str, &str)] = &[
        ("file", "enabled = false"),
        ("file", "source_type = \"web.nginx-access_1\""),
        ("file", "source_label = \"web/nginx\""),
        ("file", "tags = { env = \"prod\", app = \"shop\" }"),
        ("file", "include_match = ['\\s(4|5)\\d\\d\\s']"),
        ("file", "exclude_match = ['/healthz', 'kube-probe']"),
        (
            "file",
            "exclude_group = { key = 'request=(\\d+)', match = 'healthz' }",
        ),
        (
            "file",
            "redact = [{ pattern = 'password=\\S+', replace = \"password=[REDACTED]\" }]",
        ),
        ("file", "redact = [{ pattern = 'secret' }]"),
        ("file", "sample_rate = 1.0"),
        ("file", "sample_rate = 0.001"),
        (
            "file",
            "rate_limit = { events_per_second = 500, burst = 2000 }",
        ),
        ("file", "rate_limit = { events_per_second = 1 }"),
        ("file", "exclude = ['*.gz', '/var/log/app/old-*.log']"),
        ("file", "start_at = \"beginning\""),
        ("file", "start_at = \"end\""),
        (
            "file",
            "multiline = { pattern = '^\\d{4}-', negate = true, match = \"after\", max_lines = 500 }",
        ),
        (
            "file",
            "multiline = { pattern = '^\\s', match = \"before\" }",
        ),
        ("file", "parser = \"raw\""),
        ("file", "parser = \"json\""),
        ("file", "parser = \"syslog_rfc3164\""),
        ("file", "parser = \"syslog_rfc5424\""),
        ("file", "parser = \"cef\""),
        ("file", "parser = \"logfmt\""),
        ("file", "parser = \"nginx_combined\""),
        ("file", "parser = \"apache_combined\""),
        (
            "file",
            "parser = \"regex\"\nregex = '^(?P<level>\\w+) (?P<msg>.*)$'",
        ),
        ("file", "max_line_bytes = 256"),
        ("file", "max_line_bytes = 1048576"),
        ("journald", ""),
        (
            "journald",
            "matches = [\"_SYSTEMD_UNIT=ssh.service\", \"PRIORITY=3\"]",
        ),
        (
            "journald",
            "units = [\"myapp.service\", \"cron\", \"getty@tty1.service\"]",
        ),
        ("journald", "priority_max = 0"),
        ("journald", "priority_max = 7"),
        ("wineventlog", ""),
        ("wineventlog", "event_ids = [1149, 4624]"),
        ("wineventlog", "xpath = \"*[System[(EventID=4624)]]\""),
        ("macos_unified", ""),
        ("macos_unified", "predicate = 'process == \"sshd\"'"),
        ("macos_unified", "level = \"info\""),
        ("macos_unified", "level = \"default\""),
        ("macos_unified", "level = \"debug\""),
        ("macos_bsm", ""),
        ("macos_bsm", "classes = [\"lo\", \"aa\", \"ad\", \"ex\"]"),
        ("macos_bsm", "exclude_events = [\"AUE_MAC_SYSCALL\"]"),
        ("journald", "include_match = ['sshd']\nsample_rate = 0.5"),
    ];
    for (kind, extra) in cases {
        let config = parse_ok(&typed_rule(kind, extra));
        assert_eq!(config.rules.len(), 1, "{extra}");
    }
    let config = parse_ok(&file_rule("rate_limit = { events_per_second = 10 }"));
    assert_eq!(config.rules[0].rate_limit.map(|r| r.burst()), Some(10));
    let config = parse_ok(&typed_rule(
        "journald",
        "units = [\"cron\", \"a.socket\"]\nmatches = [\"PRIORITY=3\"]",
    ));
    assert_eq!(
        config.rules[0].journal_matches(),
        [
            "_SYSTEMD_UNIT=cron.service",
            "_SYSTEMD_UNIT=a.socket",
            "PRIORITY=3"
        ]
    );
}

/// Every rule field with values that must be refused, and the message that says why.
#[test]
fn every_rule_field_rejects_invalid_values() {
    let cases: &[(&str, &str, &str)] = &[
        ("file", "enabled = \"yes\"", "invalid type"),
        ("file", "source_type = \"a b\"", "source_type"),
        ("file", "source_label = \"\"", "source_label"),
        ("file", "source_label = \"a\\u0007\"", "source_label"),
        ("file", "tags = { \"\" = \"x\" }", "tags"),
        ("file", "tags = { env = 1 }", "invalid type"),
        ("file", "include_match = ['(']", "include_match"),
        ("file", "include_match = 'x'", "invalid type"),
        ("file", "exclude_match = ['(?=x)']", "exclude_match"),
        (
            "file",
            "exclude_group = { key = 'a' }",
            "missing field `match`",
        ),
        ("file", "redact = [{ pattern = '[' }]", "redact"),
        (
            "file",
            "redact = [{ replace = 'x' }]",
            "missing field `pattern`",
        ),
        (
            "file",
            "redact = [{ pattern = 'x', with = 'y' }]",
            "unknown field `with`",
        ),
        ("file", "sample_rate = 0.0", "sample_rate"),
        ("file", "sample_rate = 1.5", "sample_rate"),
        ("file", "sample_rate = -1.0", "sample_rate"),
        ("file", "sample_rate = nan", "sample_rate"),
        (
            "file",
            "rate_limit = { events_per_second = 0 }",
            "events_per_second",
        ),
        (
            "file",
            "rate_limit = { events_per_second = 5, burst = 0 }",
            "burst",
        ),
        (
            "file",
            "rate_limit = { burst = 5 }",
            "missing field `events_per_second`",
        ),
        ("file", "exclude = ['[']", "exclude"),
        ("file", "exclude = ['']", "exclude"),
        ("file", "exclude = [\"bad\\npat\"]", "control characters"),
        ("file", "start_at = \"middle\"", "unknown variant `middle`"),
        ("file", "multiline = { pattern = '(' }", "multiline.pattern"),
        (
            "file",
            "multiline = { pattern = 'a', max_lines = 0 }",
            "max_lines",
        ),
        (
            "file",
            "multiline = { pattern = 'a', match = \"around\" }",
            "unknown variant",
        ),
        (
            "file",
            "multiline = { negate = true }",
            "missing field `pattern`",
        ),
        ("file", "parser = \"xml\"", "unknown variant `xml`"),
        ("file", "parser = \"regex\"", "needs a regex"),
        (
            "file",
            "parser = \"regex\"\nregex = '(\\w+)'",
            "named capture",
        ),
        ("file", "parser = \"regex\"\nregex = '(?P<a>'", "regex"),
        (
            "file",
            "parser = \"json\"\nregex = '(?P<a>x)'",
            "only used with parser",
        ),
        ("file", "max_line_bytes = 255", "max_line_bytes"),
        ("file", "max_line_bytes = 1048577", "max_line_bytes"),
        (
            "file",
            "channel = \"Security\"",
            "channel is for type \"wineventlog\"",
        ),
        ("file", "units = [\"x\"]", "units is for type \"journald\""),
        (
            "file",
            "predicate = 'x'",
            "predicate is for type \"macos_unified\"",
        ),
        ("journald", "matches = [\"unit\"]", "FIELD=value"),
        ("journald", "matches = [\"_unit=x\"]", "FIELD=value"),
        ("journald", "units = [\"-x\"]", "systemd unit"),
        ("journald", "units = [\"a b\"]", "systemd unit"),
        ("journald", "priority_max = 8", "priority_max"),
        ("journald", "priority_max = -1", "invalid value"),
        ("journald", "paths = ['/x']", "paths is for type \"file\""),
        (
            "journald",
            "parser = \"json\"",
            "parser is for type \"file\"",
        ),
        (
            "journald",
            "max_line_bytes = 1024",
            "max_line_bytes is for type \"file\"",
        ),
        (
            "journald",
            "level = \"info\"",
            "level is for type \"macos_unified\"",
        ),
        ("wineventlog", "event_ids = [0]", "event_ids"),
        ("wineventlog", "event_ids = [70000]", "event_ids"),
        ("wineventlog", "xpath = \"\"", "xpath"),
        (
            "wineventlog",
            "start_at = \"beginning\"",
            "start_at is for type \"file\"",
        ),
        ("macos_unified", "predicate = ''", "predicate"),
        (
            "macos_unified",
            "level = \"error\"",
            "unknown variant `error`",
        ),
        (
            "macos_unified",
            "priority_max = 3",
            "priority_max is for type \"journald\"",
        ),
        (
            "macos_unified",
            "classes = [\"lo\"]",
            "classes is for type \"macos_bsm\"",
        ),
        ("macos_bsm", "classes = [\"LO\"]", "audit class name"),
        ("macos_bsm", "classes = [\"\"]", "audit class name"),
        (
            "macos_bsm",
            "exclude_events = [\"AUE x\"]",
            "audit event name",
        ),
        (
            "file",
            "exclude_events = [\"AUE_x\"]",
            "exclude_events is for type \"macos_bsm\"",
        ),
        (
            "macos_bsm",
            "predicate = 'x'",
            "predicate is for type \"macos_unified\"",
        ),
    ];
    for (kind, extra, want) in cases {
        let got = parse_err(&typed_rule(kind, extra));
        assert!(got.contains(want), "{kind} {extra:?}: {got}");
        // Every message points at a line.
        assert!(got.starts_with("agent.toml:"), "{kind} {extra:?}: {got}");
    }
}

#[test]
fn rule_ids_types_and_paths() {
    let bad = [
        (
            "[[rule]]\nid = \"Bad\"\ntype = \"journald\"",
            "id must match",
        ),
        ("[[rule]]\nid = \"\"\ntype = \"journald\"", "id must match"),
        (
            &format!("[[rule]]\nid = \"{}\"\ntype = \"journald\"", "a".repeat(65)),
            "id must match",
        ),
        (
            "[[rule]]\nid = \"a\"\ntype = \"syslog\"",
            "unknown variant `syslog`",
        ),
        ("[[rule]]\nid = \"a\"\ntype = \"command\"", "not supported"),
        ("[[rule]]\ntype = \"journald\"", "missing field `id`"),
        ("[[rule]]\nid = \"a\"", "missing field `type`"),
        ("[[rule]]\nid = \"a\"\ntype = \"file\"", "at least one path"),
        (
            "[[rule]]\nid = \"a\"\ntype = \"file\"\npaths = [\"rel/x\"]",
            "absolute",
        ),
        (
            &format!(
                "[[rule]]\nid = \"a\"\ntype = \"file\"\npaths = ['{}']",
                abs("/var/log/../../etc/shadow")
            ),
            ". or ..",
        ),
        (
            &format!(
                "[[rule]]\nid = \"a\"\ntype = \"file\"\npaths = ['{}']",
                abs("/var/log/[.log")
            ),
            "valid glob",
        ),
        (
            &format!(
                "[[rule]]\nid = \"a\"\ntype = \"file\"\npaths = [{:?}]",
                abs("/var/log/app\n.log")
            ),
            "control characters",
        ),
        (
            "[[rule]]\nid = \"a\"\ntype = \"journald\"\n[[rule]]\nid = \"a\"\ntype = \"journald\"",
            "agent.toml:7: rule id \"a\" is used more than once (first defined at agent.toml:4)",
        ),
    ];
    for (extra, want) in bad {
        let got = parse_err(extra);
        assert!(got.contains(want), "{extra:?}: {got}");
    }
    for id in ["a", "nginx-access", "linux-core.kernel", "0_x"] {
        assert!(is_valid_rule_id(id), "{id}");
    }
}

#[test]
fn rules_cannot_read_the_agents_own_files() {
    let state = abs("/var/lib/wedgetail-agent");
    let text = format!(
        "[agent]\nendpoint = \"https://ingest.example.com\"\nstate_dir = '{state}'\npresets = []\n"
    );
    for path in ["/credential", "/*", "/buffer/**/*.seg"] {
        let path = format!("{state}{}", abs(path).trim_start_matches("C:"));
        let err = load_text(&format!(
            "{text}[[rule]]\nid = \"a\"\ntype = \"file\"\npaths = ['{path}']\n"
        ))
        .expect_err(&path)
        .to_string();
        assert!(err.contains("agent's own files"), "{path}: {err}");
    }
    let err = AgentConfig::from_sources(
        Path::new("agent.toml"),
        &format!(
            "[agent]\nendpoint = \"https://ingest.example.com\"\npresets = []\n[[rule]]\nid = \"a\"\ntype = \"file\"\npaths = ['{}']\n",
            abs("/etc/wedgetail-agent/rules.d/*.toml")
        ),
        &[],
        &[],
        "linux",
        Some(PathBuf::from(abs("/etc/wedgetail-agent"))),
    )
    .expect_err("config dir")
    .to_string();
    assert!(err.contains("agent's own files"), "{err}");

    #[cfg(unix)]
    {
        let dir = TempDir::new("symlink-protected");
        let state = dir.0.join("state");
        let logs = dir.0.join("logs");
        std::fs::create_dir_all(&state).expect("state");
        std::fs::create_dir_all(&logs).expect("logs");
        let cred = state.join("credential");
        std::fs::write(&cred, "x").expect("cred");
        let link = logs.join("escape.log");
        std::os::unix::fs::symlink(&cred, &link).expect("symlink");
        let err = load_text(&format!(
            "[agent]\nendpoint = \"https://ingest.example.com\"\nstate_dir = {state:?}\npresets = []\n\
             [[rule]]\nid = \"a\"\ntype = \"file\"\npaths = [{link:?}]\n"
        ))
        .expect_err("symlink to protected file")
        .to_string();
        assert!(err.contains("agent's own files"), "{err}");
    }
}

/// Notepad starts a file with a byte order mark, and Windows PowerShell writes UTF-16.
#[test]
fn config_files_saved_on_windows() {
    let dir = TempDir::new("encodings");
    let path = dir.0.join("agent.toml");
    let text = "[agent]\r\nendpoint = \"https://ingest.example.com\"\r\npresets = []\r\n";
    let load = |bytes: &[u8]| {
        std::fs::write(&path, bytes).expect("write");
        AgentConfig::load(&path)
    };
    let config = load(format!("\u{feff}{text}").as_bytes()).expect("loads");
    assert_eq!(config.endpoint_base(), "https://ingest.example.com");
    let units: Vec<u16> = format!("\u{feff}{text}").encode_utf16().collect();
    for bytes in [
        units
            .iter()
            .flat_map(|u| u.to_le_bytes())
            .collect::<Vec<u8>>(),
        units.iter().flat_map(|u| u.to_be_bytes()).collect(),
    ] {
        let err = load(&bytes).expect_err("UTF-16").to_string();
        assert!(err.contains("is UTF-16: save it as UTF-8"), "{err}");
    }
    let err = load(b"# caf\xE9\n").expect_err("Latin-1").to_string();
    assert!(err.contains("not valid UTF-8"), "{err}");
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wt-config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("rules.d")).expect("mkdir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn load_merges_rules_d_in_name_order() {
    let dir = TempDir::new("order");
    let dir = &dir.0;
    std::fs::write(
        dir.join("agent.toml"),
        base() + "[[rule]]\nid = \"a\"\ntype = \"journald\"\n",
    )
    .expect("write");
    std::fs::write(
        dir.join("rules.d").join("20-c.toml"),
        "schema_version = 1\n[[rule]]\nid = \"c\"\ntype = \"journald\"\n",
    )
    .expect("write");
    std::fs::write(
        dir.join("rules.d").join("10-b.toml"),
        "[[rule]]\nid = \"b\"\ntype = \"journald\"\n",
    )
    .expect("write");
    std::fs::write(
        dir.join("rules.d").join("9-z.toml"),
        "[[rule]]\nid = \"z\"\ntype = \"journald\"\n",
    )
    .expect("write");
    std::fs::write(dir.join("rules.d").join("notes.txt"), "ignored").expect("write");
    let config = AgentConfig::load(&dir.join("agent.toml")).expect("loads");
    let ids: Vec<_> = config.rules.iter().map(|r| r.id.as_str()).collect();
    // Byte-wise order: "10-b" < "20-c" < "9-z".
    assert_eq!(ids, ["a", "b", "c", "z"]);
    assert_eq!(config.rules[1].origin.as_ref().map(|o| o.line), Some(1));
    assert_eq!(config.config_dir.as_deref(), Some(dir.as_path()));

    std::fs::write(
        dir.join("rules.d").join("30-bad.toml"),
        "\n[[rule]]\nid = \"d\"\n",
    )
    .expect("write");
    std::fs::write(
        dir.join("rules.d").join("40-dup.toml"),
        "\n\n[[rule]]\nid = \"b\"\ntype = \"journald\"\n",
    )
    .expect("write");
    std::fs::write(
        dir.join("rules.d").join("50-settings.toml"),
        "[agent]\nendpoint = \"https://other.example.com\"\n",
    )
    .expect("write");
    let err = AgentConfig::load(&dir.join("agent.toml")).expect_err("bad files");
    let text = err.to_string();
    let bad = dir.join("rules.d").join("30-bad.toml");
    assert!(
        text.contains(&format!("{}:2: missing field `type`", bad.display())),
        "{text}"
    );
    let dup = dir.join("rules.d").join("40-dup.toml");
    let first = dir.join("rules.d").join("10-b.toml");
    assert!(
        text.contains(&format!(
            "{}:3: rule id \"b\" is used more than once (first defined at {}:1)",
            dup.display(),
            first.display()
        )),
        "{text}"
    );
    assert!(
        text.contains("agent settings belong in agent.toml"),
        "{text}"
    );
    assert_eq!(err.problems.len(), 3, "{text}");
}

#[test]
fn presets_load_first_and_rules_can_be_disabled() {
    let main = "[agent]\nendpoint = \"https://ingest.example.com\"\npresets = [\"auto\", \"linux-extra\"]\ndisable_rules = [\"linux-core.kernel\", \"mine\", \"windows-security.log\"]\n[[rule]]\nid = \"mine\"\ntype = \"journald\"\n";
    let config = AgentConfig::from_sources(
        Path::new("agent.toml"),
        main,
        &[],
        TEST_REGISTRY,
        "linux",
        None,
    )
    .expect("config");
    assert_eq!(
        config.presets,
        ["linux-core", "linux-auditd", "linux-extra"]
    );
    let rules: Vec<(&str, bool)> = config
        .rules
        .iter()
        .map(|r| (r.id.as_str(), r.enabled))
        .collect();
    assert_eq!(
        rules,
        [
            ("linux-core.journal", true),
            ("linux-core.kernel", false),
            ("linux-auditd.log", true),
            ("linux-extra.x", true),
            ("mine", false),
        ]
    );
    assert_eq!(
        config.rules[1].origin.as_ref().map(ToString::to_string),
        Some("preset:linux-core:5".to_owned())
    );
    assert_eq!(config.warnings.len(), 1, "{:?}", config.warnings);

    // Presets are on by default, and a user rule cannot reuse a preset rule id.
    let main = "[agent]\nendpoint = \"https://ingest.example.com\"\n[[rule]]\nid = \"linux-core.kernel\"\ntype = \"journald\"\n";
    let err = AgentConfig::from_sources(
        Path::new("agent.toml"),
        main,
        &[],
        TEST_REGISTRY,
        "linux",
        None,
    )
    .expect_err("duplicate")
    .to_string();
    assert!(
        err.contains("first defined at preset:linux-core:5"),
        "{err}"
    );

    let main = "[agent]\nendpoint = \"https://ingest.example.com\"\npresets = [\"linux-cor\"]\n";
    let err = AgentConfig::from_sources(
        Path::new("agent.toml"),
        main,
        &[],
        TEST_REGISTRY,
        "linux",
        None,
    )
    .expect_err("unknown")
    .to_string();
    assert!(
        err.contains("agent.toml:3: presets: unknown preset \"linux-cor\""),
        "{err}"
    );

    let config = AgentConfig::from_sources(
        Path::new("agent.toml"),
        "[agent]\nendpoint = \"https://ingest.example.com\"\npresets = \"auto\"\ndisable_rules = [\"no.such\", \"no.such\"]\n",
        &[],
        TEST_REGISTRY,
        "windows",
        None,
    )
    .expect("windows");
    assert_eq!(config.presets, ["windows-security"]);
    assert_eq!(config.warnings.len(), 1, "{:?}", config.warnings);
}

static BAD_PRESETS: &[Preset] = &[Preset {
    id: "linux-bad",
    os: "linux",
    auto: presets::Auto::Default,
    toml: "[[rule]]\nid = \"other.x\"\ntype = \"journald\"\n[agent]\nendpoint = \"https://x.example.com\"\n",
}];

#[test]
fn presets_must_namespace_ids_and_hold_only_rules() {
    let err = AgentConfig::from_sources(
        Path::new("agent.toml"),
        &base().replace("presets = []", "presets = \"auto\""),
        &[],
        BAD_PRESETS,
        "linux",
        None,
    )
    .expect_err("bad preset")
    .to_string();
    assert!(err.contains("must start with \"linux-bad.\""), "{err}");
    assert!(
        err.contains("preset:linux-bad:4: agent settings belong in agent.toml"),
        "{err}"
    );
}

#[test]
fn errors_render_one_per_line_with_file_and_line() {
    let err = parse_err(&format!(
        "{}{}",
        typed_rule("journald", "priority_max = 9"),
        "[[rule]]\nid = \"two\"\ntype = \"file\"\nsample_rate = 2.0\n"
    ));
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 3, "{err}");
    assert!(
        lines[0].starts_with("agent.toml:4: rule \"r\": priority_max"),
        "{err}"
    );
    assert!(
        lines[1].starts_with("agent.toml:8: rule \"two\": sample_rate"),
        "{err}"
    );
    assert!(
        lines[2].starts_with("agent.toml:8: rule \"two\": type \"file\" needs"),
        "{err}"
    );
}

/// `schema/rules.v1.json` is generated from these types. Regenerate with
/// `UPDATE_SCHEMA=1 cargo test -p agent-config schema`.
#[test]
fn json_schema_is_current() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/rules.v1.json");
    let want = json_schema();
    if std::env::var_os("UPDATE_SCHEMA").is_some() {
        std::fs::write(&path, &want).expect("write schema");
    }
    let have = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        have == want,
        "{} is stale: run `UPDATE_SCHEMA=1 cargo test -p agent-config schema` and commit it",
        path.display()
    );
    let schema: serde_json::Value = serde_json::from_str(&want).expect("json");
    let rule = &schema["$defs"]["Rule"]["properties"];
    for field in [
        "id",
        "type",
        "paths",
        "exclude",
        "start_at",
        "multiline",
        "parser",
        "regex",
        "source_label",
        "tags",
        "include_match",
        "exclude_match",
        "exclude_group",
        "redact",
        "sample_rate",
        "rate_limit",
        "max_line_bytes",
        "channel",
        "event_ids",
        "xpath",
        "predicate",
        "level",
        "units",
        "priority_max",
        "classes",
        "exclude_events",
    ] {
        assert!(rule.get(field).is_some(), "schema has no rule.{field}");
    }
    assert!(rule.get("origin").is_none());
    let agent = &schema["$defs"]["AgentSection"]["properties"];
    for field in [
        "endpoint",
        "buffer_max_mb",
        "presets",
        "disable_rules",
        "max_open_files",
    ] {
        assert!(agent.get(field).is_some(), "schema has no agent.{field}");
    }
}

/// The packaged example config and the docs examples load.
#[test]
fn shipped_examples_load() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let example =
        std::fs::read_to_string(root.join("packaging/common/agent.toml")).expect("example");
    // The example leaves the endpoint commented out until the operator sets it.
    let text = example.replace(
        "# endpoint = \"https://<your ingest URL>\"",
        "endpoint = \"https://ingest.example.com\"",
    );
    let config = AgentConfig::from_sources(Path::new("agent.toml"), &text, &[], &[], "linux", None);
    if let Err(e) = config {
        panic!("packaging/common/agent.toml: {e}");
    }
}

/// The rules that are commented out in the packaged config: people copy them. They have to load,
/// and must not send what a preset sends already.
#[cfg(unix)]
#[test]
fn packaged_example_rules_load_and_repeat_no_preset() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let packaged =
        std::fs::read_to_string(root.join("packaging/common/agent.toml")).expect("example");
    let from = packaged.find("# [[rule]]").expect("example rules");
    let examples: String = packaged[from..]
        .lines()
        .map(|l| format!("{}\n", l.trim_start_matches('#').trim_start()))
        .collect();
    let mut kinds = Vec::new();
    for os in ["linux", "windows", "macos"] {
        let presets: Vec<String> = presets::BUILTIN
            .iter()
            .filter(|p| p.os == os)
            .map(|p| format!("{:?}", p.id))
            .collect();
        let text = format!(
            "[agent]\nendpoint = \"https://ingest.example.com\"\npresets = [{}]\n{examples}",
            presets.join(", ")
        );
        let main = Path::new("agent.toml");
        let config = AgentConfig::from_sources(main, &text, &[], presets::BUILTIN, os, None)
            .unwrap_or_else(|e| panic!("{os}: {e}"));
        let is_example = |r: &&Rule| {
            let origin = r.origin.as_ref().expect("origin");
            origin.file == main
        };
        let (own, preset): (Vec<&Rule>, Vec<&Rule>) = config.rules.iter().partition(is_example);
        assert!(own.len() >= 4 && !preset.is_empty(), "{os}");
        for (a, b) in own.iter().flat_map(|a| preset.iter().map(move |b| (a, b))) {
            if a.kind != b.kind {
                continue;
            }
            let predicate = |r: &Rule| r.predicate.clone().unwrap_or_default();
            // The names in quotes that a predicate looks for.
            let named = |p: String| p.split('"').skip(1).step_by(2).map(str::to_owned).collect();
            let (ours, theirs): (HashSet<String>, HashSet<String>) =
                (named(predicate(a)), named(predicate(b)));
            let same = match a.kind {
                RuleKind::File => a.paths.iter().any(|p| b.paths.contains(p)),
                RuleKind::Journald => {
                    let (a, b) = (a.journal_matches(), b.journal_matches());
                    a.iter().any(|m| b.contains(m) || m.contains("=ssh"))
                }
                RuleKind::Wineventlog => {
                    a.channel == b.channel && a.event_ids.iter().any(|id| b.event_ids.contains(id))
                }
                _ => !ours.is_disjoint(&theirs),
            };
            assert!(!same, "{os}: example {:?} repeats {:?}", a.id, b.id);
        }
        kinds.extend(own.iter().map(|r| r.kind));
    }
    for kind in [
        RuleKind::File,
        RuleKind::Journald,
        RuleKind::Wineventlog,
        RuleKind::MacosUnified,
    ] {
        assert!(kinds.contains(&kind), "no example for {kind:?}");
    }
}

/// The guides show how to change a preset's rule by copying it. A copy that lacks something
/// switches that off without a word.
#[test]
fn copies_of_preset_rules_in_the_guides_are_complete() {
    #[derive(Deserialize)]
    struct Rules {
        rule: Vec<Rule>,
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &str| std::fs::read_to_string(root.join(path)).expect(path);
    let rules = |text: &str| toml::from_str::<Rules>(text).expect("rules").rule;
    let find = |rules: Vec<Rule>, id: &str| {
        let mut found = rules.into_iter().filter(|r| r.id == id);
        found.next().unwrap_or_else(|| panic!("no rule {id}"))
    };
    let example = |guide: &str, id: &str| {
        let text = read(guide).replace("\r\n", "\n");
        let line = format!("id = \"{id}\"\n");
        let block = text
            .split("```toml\n")
            .filter_map(|b| b.split("```").next())
            .find(|b| b.contains(&line))
            .unwrap_or_else(|| panic!("{guide}: no example {id}"));
        #[derive(Deserialize)]
        struct Agent {
            disable_rules: Vec<String>,
        }
        #[derive(Deserialize)]
        struct Example {
            agent: Agent,
            rule: Vec<Rule>,
        }
        let example: Example = toml::from_str(block).expect(id);
        (example.agent.disable_rules, find(example.rule, id))
    };

    let (disabled, copy) = example("docs/presets/macos.md", "site-gatekeeper");
    assert_eq!(disabled, ["macos-core.gatekeeper"]);
    let original = find(
        rules(&read("presets/macos/macos-core.toml")),
        "macos-core.gatekeeper",
    );
    let words = |r: &Rule| -> Vec<String> {
        let predicate = r.predicate.clone().expect("predicate");
        predicate.split_whitespace().map(str::to_owned).collect()
    };
    assert_eq!(words(&copy), words(&original));

    let (disabled, copy) = example("docs/presets/windows.md", "site-windows-logon");
    assert_eq!(disabled, ["windows-security.logon"]);
    let original = find(
        rules(&read("presets/windows/windows-security.toml")),
        "windows-security.logon",
    );
    // What the text says is left out.
    let mut ids = copy.event_ids.clone();
    ids.extend([4624, 4634]);
    ids.sort_unstable();
    let mut all = original.event_ids.clone();
    all.sort_unstable();
    assert_eq!((copy.channel, ids), (original.channel, all));
}

#[test]
fn file_formats() {
    for format in ["lines", "auditd", "utmp"] {
        let config = parse_ok(&file_rule(&format!("format = \"{format}\"")));
        assert_eq!(config.rules[0].format.name(), format);
    }
    let config = parse_ok(&format!(
        "[[rule]]\nid = \"r\"\ntype = \"file\"\npaths = ['{}']\nformat = \"lastlog\"\n",
        abs("/var/log/lastlog")
    ));
    assert_eq!(config.rules[0].format, FileFormat::Lastlog);
    let config = parse_ok(&file_rule("format = \"auditd\"\nmax_line_bytes = 131072"));
    assert_eq!(config.rules[0].max_line_bytes(), 131_072);

    for (extra, want) in [
        (
            "format = \"utmp\"\nparser = \"json\"",
            "parser does not apply to format = \"utmp\"",
        ),
        (
            "format = \"auditd\"\nmultiline = { pattern = '^x' }",
            "multiline does not apply to format = \"auditd\"",
        ),
        (
            "format = \"utmp\"\nmax_line_bytes = 1024",
            "max_line_bytes does not apply to format = \"utmp\"",
        ),
        (
            "format = \"lastlog\"",
            "format = \"lastlog\" reads exactly one file",
        ),
        ("format = \"binary\"", "unknown variant `binary`"),
    ] {
        let err = parse_err(&file_rule(extra));
        assert!(err.contains(want), "{extra}: {err}");
    }
    let err = parse_err(&typed_rule("journald", "format = \"utmp\""));
    assert!(err.contains("format is for type \"file\""), "{err}");
}

#[test]
fn disable_rules_also_disables_rules_under_the_id() {
    let rules = "[[rule]]\nid = \"app\"\ntype = \"journald\"\n[[rule]]\nid = \"app.journald\"\ntype = \"journald\"\n[[rule]]\nid = \"apple\"\ntype = \"journald\"\n";
    let config = parse_ok(rules);
    assert!(config.rules.iter().all(|r| r.enabled));
    let text = base().replace("presets = []", "presets = []\ndisable_rules = [\"app\"]") + rules;
    let config = load_text(&text).expect("config");
    let enabled: Vec<(&str, bool)> = config
        .rules
        .iter()
        .map(|r| (r.id.as_str(), r.enabled))
        .collect();
    assert_eq!(
        enabled,
        [("app", false), ("app.journald", false), ("apple", true)]
    );
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
}

#[test]
fn validates_state_dir_limits_and_reports_all_problems_together() {
    let dot_path = format!("'{}'", abs("/var/lib/../state"));
    let ctrl_path = format!("\"{}\\u0007\"", abs("/var/lib/wt").replace('\\', "\\\\"));
    for (toml_value, want) in [
        (r#""""#, "absolute path"),
        (r#""relative/state""#, "absolute path"),
        (dot_path.as_str(), ". or .."),
        (ctrl_path.as_str(), "control characters"),
    ] {
        let err = load_text(&format!(
            "[agent]\nendpoint = \"https://ingest.example.com\"\nstate_dir = {toml_value}\npresets = []\n"
        ))
        .expect_err(toml_value)
        .to_string();
        assert!(
            err.contains("agent.toml:3: state_dir") && err.contains(want),
            "{toml_value}: {err}"
        );
    }

    #[cfg(windows)]
    {
        let err = load_text(
            "[agent]\nendpoint = \"https://ingest.example.com\"\nstate_dir = '\\Wedgetail\\state'\npresets = []\n",
        )
        .expect_err("root-relative path without drive")
        .to_string();
        assert!(err.contains("absolute path"), "{err}");

        let ok = load_text(
            "[agent]\nendpoint = \"https://ingest.example.com\"\nstate_dir = 'C:\\Wedgetail\\state'\npresets = []\n",
        )
        .expect("absolute Windows path");
        assert_eq!(ok.state_dir, PathBuf::from(r"C:\Wedgetail\state"));
    }

    // Setting endpoint twice still validates the rest of the file in the same pass.
    let err = load_text(
        "endpoint = \"https://a.example.com\"\n[agent]\nendpoint = \"https://b.example.com\"\nbuffer_max_mb = 4\npresets = []\n",
    )
    .expect_err("multiple problems")
    .to_string();
    assert!(err.contains("endpoint is set twice"), "{err}");
    assert!(
        err.contains("buffer_max_mb must be between 16 and 65536"),
        "{err}"
    );

    // journald matches are capped at 64.
    let many_matches: Vec<String> = (0..65)
        .map(|i| format!("\"SYSLOG_IDENTIFIER=s{i}\""))
        .collect();
    let err = parse_err(&typed_rule(
        "journald",
        &format!("matches = [{}]", many_matches.join(", ")),
    ));
    assert!(err.contains("at most 64 matches"), "{err}");
}

#[test]
fn warns_on_shadowed_event_ids_and_oversize_max_line_bytes() {
    let config = parse_ok(&typed_rule(
        "wineventlog",
        "event_ids = [4624]\nxpath = \"*[System[(EventID=4624)]]\"",
    ));
    assert!(
        config
            .warnings
            .iter()
            .any(|w| w.contains("event_ids is ignored when xpath is set")),
        "{:?}",
        config.warnings
    );

    let config = parse_ok(&file_rule("max_line_bytes = 524288"));
    assert!(
        config
            .warnings
            .iter()
            .any(|w| w.contains("max_line_bytes (524288) exceeds limits.max_event_bytes (262144)")),
        "{:?}",
        config.warnings
    );

    // Disabled rules do not emit these warnings.
    let config = parse_ok(&file_rule("enabled = false\nmax_line_bytes = 524288"));
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
}

#[test]
fn utf8_bom_is_accepted_in_agent_toml_and_rules_d() {
    let main = "\u{feff}[agent]\nendpoint = \"https://ingest.example.com/\"\npresets = []\n";
    let rule = (
        PathBuf::from("rules.d/01-bom.toml"),
        "\u{feff}schema_version = 1\n[[rule]]\nid = \"bom-rule\"\ntype = \"journald\"\n".to_owned(),
    );
    let config =
        AgentConfig::from_sources(Path::new("agent.toml"), main, &[rule], &[], "linux", None)
            .expect("BOM config should load");
    assert_eq!(config.endpoint_base(), "https://ingest.example.com");
    assert_eq!(config.rules.len(), 1);
    assert_eq!(config.rules[0].id, "bom-rule");
    assert_eq!(
        config.rules[0].origin.as_ref().map(|o| o.line),
        Some(2),
        "BOM must not shift rule line numbers"
    );

    // Line numbers in validation errors remain accurate with a leading BOM.
    let err = AgentConfig::from_sources(
        Path::new("agent.toml"),
        "\u{feff}[agent]\nendpoint = \"http://insecure.example.com\"\npresets = []\n",
        &[],
        &[],
        "linux",
        None,
    )
    .expect_err("http must fail")
    .to_string();
    assert!(err.starts_with("agent.toml:2:"), "{err}");
}

#[test]
fn proxy_setting() {
    let load = |proxy: &str| {
        AgentConfig::from_sources(
            Path::new("agent.toml"),
            &format!(
                "[agent]\nendpoint = \"https://ingest.example.com\"\npresets = []\nproxy = {proxy:?}\n"
            ),
            &[],
            &[],
            "linux",
            None,
        )
    };
    for good in [
        "http://proxy.example.com:3128",
        "http://proxy.example.com/",
        "http://192.0.2.10:8080",
        "http://[2001:db8::1]:3128",
    ] {
        assert_eq!(load(good).expect(good).proxy.as_deref(), Some(good));
    }
    for bad in [
        "",
        "proxy.example.com:3128",
        "https://proxy.example.com",
        "socks5://proxy.example.com",
        "http://",
        "http://proxy.example.com:0",
        "http://proxy.example.com/path",
    ] {
        let err = load(bad).expect_err(bad).to_string();
        assert!(err.contains("agent.toml:4: proxy must be"), "{bad}: {err}");
    }
    let err = load("http://alice:hunter2@proxy.example.com:3128")
        .expect_err("password")
        .to_string();
    assert!(err.contains("user name or password"), "{err}");
    assert!(!err.contains("hunter2"), "{err}");
}

/// 0.1.0 accepted these, so an upgrade must not leave a host with an agent that will not start.
#[test]
fn a_limit_can_be_lowered_on_its_own() {
    let limits = |text: &str| {
        let config = parse_ok(&format!("[limits]\n{text}"));
        (config.limits, config.warnings)
    };
    let (l, warnings) = limits("max_batch_uncompressed_bytes = 524288\n");
    assert_eq!((l.max_batch_bytes, l.max_event_bytes), (1_048_576, 262_144));
    assert!(warnings.is_empty(), "{warnings:?}");
    // One event, with its newline, has to fit in a request.
    for (text, most) in [
        ("max_batch_uncompressed_bytes = 65536\n", 65_535),
        ("max_batch_bytes = 65536\n", 65_536),
        (
            "max_batch_bytes = 16384\nmax_batch_uncompressed_bytes = 16384\nmax_event_bytes = 32768\n",
            16_383,
        ),
    ] {
        let (l, warnings) = limits(text);
        assert_eq!(l.max_event_bytes, most, "{text}");
        assert!(
            warnings.len() == 1 && warnings[0].contains(&format!("using {most}")),
            "{warnings:?}"
        );
    }
    // Out of range is still an error.
    let err = parse_err("[limits]\nmax_batch_bytes = 65536\nmax_event_bytes = 2000000\n");
    assert!(
        err.contains("limits.max_event_bytes must be between"),
        "{err}"
    );
}

#[test]
fn an_endpoint_host_may_have_an_underscore() {
    for host in ["ingest_dev.example.com", "_ingest.internal", "ingest_"] {
        let text = format!("[agent]\nendpoint = \"https://{host}:8443\"\npresets = []\n");
        load_text(&text).unwrap_or_else(|e| panic!("{e}"));
    }
}
