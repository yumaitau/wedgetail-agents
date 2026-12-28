//! The per-rule event pipeline, run by the writer before events reach the disk buffer:
//!
//! 1. `exclude_group`, then `include_match` / `exclude_match` (dropped events are filtered, not counted as loss);
//! 2. `sample_rate` (dropped events count as `dropped.sampled` in the heartbeat);
//! 3. `rate_limit`, a token bucket (dropped events count as `dropped.rate_limited`);
//! 4. `redact`, on the body and on every string in `fields`, so a secret never reaches the
//!    disk buffer, the wire or a parser;
//! 5. the `parser`, which fills `fields` from the redacted body. The parsed strings, and the
//!    field names of JSON and logfmt, are redacted too. If that finds a secret, or the line still holds one
//!    that is escaped, the line is not sent as it is: JSON is written again from the redacted
//!    fields, anything else is left out with `attrs.body_removed`. A line the parser does not
//!    recognise is kept with `attrs.parse_error` naming the parser, without its escapes if they
//!    hid a secret.
//!
//! Escapes are undone level by level to look for secrets, in every string.
//!
//! Matching uses the raw line, or for events without one (journald, unified log, Windows
//! Event Log) the event's fields as compact JSON.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use agent_collectors::RawEvent;
use agent_config::{CompiledRule, Parser, Rule};
use serde_json::{Map, Value};

use crate::processor::{Processor, Verdict};

/// A token bucket: `rate` tokens a second, holding at most `burst`.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// A full bucket.
    pub fn new(rate: u32, burst: u32, now: Instant) -> Self {
        Self {
            rate: f64::from(rate),
            burst: f64::from(burst.max(1)),
            tokens: f64::from(burst.max(1)),
            last: now,
        }
    }

    /// Take one token if there is one.
    pub fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The groups of events that `exclude_group` drops, the latest [`Self::MAX`] of them.
#[derive(Debug, Default)]
struct DroppedGroups(VecDeque<String>);

impl DroppedGroups {
    const MAX: usize = 1000;
    /// Longer ones are not remembered: only the event that matches is dropped then.
    const MAX_ID_BYTES: usize = 256;

    /// Whether the event with this text is dropped.
    fn drops(&mut self, rule: &CompiledRule, text: &str) -> bool {
        let Some((id, matches)) = rule.group(text) else {
            return false;
        };
        let Some(id) = id else { return matches };
        // The events of a group come soon after each other.
        if self.0.iter().rev().any(|dropped| dropped == id) {
            return true;
        }
        if matches && id.len() <= Self::MAX_ID_BYTES {
            if self.0.len() == Self::MAX {
                self.0.pop_front();
            }
            self.0.push_back(id.to_owned());
        }
        matches
    }
}

#[derive(Debug)]
struct RuleState {
    dropped_groups: DroppedGroups,
    compiled: CompiledRule,
    sample_rate: f64,
    bucket: Option<TokenBucket>,
}

/// [`Processor`] for the configured rules. Events from collectors without a rule (and the
/// heartbeat) pass through unchanged.
#[derive(Debug)]
pub struct RuleProcessor {
    rules: HashMap<String, RuleState>,
    rng: fastrand::Rng,
}

impl RuleProcessor {
    pub fn new(rules: &[Rule]) -> Result<Self, String> {
        let now = Instant::now();
        let mut states = HashMap::new();
        for rule in rules.iter().filter(|r| r.enabled) {
            let compiled =
                CompiledRule::new(rule).map_err(|e| format!("rule {:?}: {e}", rule.id))?;
            states.insert(
                rule.id.clone(),
                RuleState {
                    dropped_groups: DroppedGroups::default(),
                    compiled,
                    sample_rate: rule.sample_rate,
                    bucket: rule
                        .rate_limit
                        .map(|rl| TokenBucket::new(rl.events_per_second, rl.burst(), now)),
                },
            );
        }
        Ok(Self {
            rules: states,
            rng: fastrand::Rng::new(),
        })
    }

    /// Fix the sampling sequence (tests).
    pub fn with_seed(mut self, seed: u64) -> Self {
        self.rng = fastrand::Rng::with_seed(seed);
        self
    }
}

fn match_text(event: &RawEvent) -> Cow<'_, str> {
    match &event.body {
        Some(body) => Cow::Borrowed(body),
        None => Cow::Owned(serde_json::to_string(&event.fields).unwrap_or_default()),
    }
}

/// Redact every string inside `value`. Returns whether that changed anything.
fn redact_value(compiled: &CompiledRule, value: &mut Value) -> bool {
    match value {
        Value::String(s) => match compiled.redact_escaped(s) {
            Some(redacted) if redacted != *s => {
                *s = redacted;
                true
            }
            _ => false,
        },
        Value::Array(items) => redact_all(compiled, items.iter_mut()),
        Value::Object(map) => redact_all(compiled, map.values_mut()),
        _ => false,
    }
}

fn redact_all<'a>(compiled: &CompiledRule, values: impl Iterator<Item = &'a mut Value>) -> bool {
    // Not `any`, which would stop at the first secret and leave the rest.
    let mut changed = false;
    for value in values {
        changed |= redact_value(compiled, value);
    }
    changed
}

/// Redact the field names of parsed JSON or logfmt, which can hold a secret too. Returns whether that
/// changed anything. Other names are fixed, by the parser, the rule or the system.
fn redact_names(compiled: &CompiledRule, fields: &mut Map<String, Value>) -> bool {
    let mut changed = false;
    for value in fields.values_mut() {
        changed |= redact_names_in(compiled, value);
    }
    if fields
        .keys()
        .any(|name| compiled.redact_escaped(name).is_some())
    {
        *fields = std::mem::take(fields)
            .into_iter()
            .map(|(name, value)| match compiled.redact_escaped(&name) {
                Some(redacted) => {
                    changed |= redacted != name;
                    (redacted, value)
                }
                None => (name, value),
            })
            .collect();
    }
    changed
}

fn redact_names_in(compiled: &CompiledRule, value: &mut Value) -> bool {
    match value {
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |changed, v| changed | redact_names_in(compiled, v)),
        Value::Object(map) => redact_names(compiled, map),
        _ => false,
    }
}

/// Whether a line that was redacted as it is still holds a secret that is escaped.
fn hides_a_secret(compiled: &CompiledRule, body: &str) -> bool {
    body.contains('\\')
        && compiled
            .redact_escaped(body)
            .is_some_and(|redacted| redacted != body)
}

impl Processor for RuleProcessor {
    fn process(&mut self, mut event: RawEvent) -> Verdict {
        let Some(rule) = self.rules.get_mut(&event.rule_id) else {
            return Verdict::Keep(event);
        };
        if rule.compiled.has_filters() || rule.compiled.has_groups() {
            let text = match_text(&event);
            if rule.dropped_groups.drops(&rule.compiled, &text) || !rule.compiled.keeps(&text) {
                return Verdict::Filtered;
            }
        }
        if rule.sample_rate < 1.0 && self.rng.f64() >= rule.sample_rate {
            return Verdict::Sampled;
        }
        if let Some(bucket) = &mut rule.bucket
            && !bucket.take(Instant::now())
        {
            return Verdict::RateLimited;
        }
        let parser = &rule.compiled.parser;
        if rule.compiled.has_redactions() {
            // A parser needs the escapes as they are.
            let redact = if parser.is_raw() {
                CompiledRule::redact_escaped
            } else {
                CompiledRule::redact
            };
            if let Some(body) = &mut event.body
                && let Some(redacted) = redact(&rule.compiled, body)
            {
                *body = redacted;
            }
            redact_all(&rule.compiled, event.fields.values_mut());
        }
        if !parser.is_raw()
            && let Some(body) = &event.body
        {
            match parser.parse(body) {
                Some(mut fields) => {
                    let mut redacted = false;
                    if rule.compiled.has_redactions() {
                        redacted = redact_all(&rule.compiled, fields.values_mut());
                        if matches!(parser, Parser::Json | Parser::Logfmt) {
                            redacted |= redact_names(&rule.compiled, &mut fields);
                        }
                        // Not everything in the line is in the fields: of a name that is there
                        // twice, only the last value is.
                        redacted = redacted || hides_a_secret(&rule.compiled, body);
                    }
                    if redacted {
                        // The line still holds what was just redacted, escaped.
                        event.body = match parser {
                            Parser::Json => serde_json::to_string(&fields).ok(),
                            _ => None,
                        };
                        if event.body.is_none() {
                            event.attrs.insert("body_removed".into(), Value::Bool(true));
                        }
                    }
                    event.fields.extend(fields);
                }
                None => {
                    event
                        .attrs
                        .insert("parse_error".into(), Value::from(parser.name()));
                    if hides_a_secret(&rule.compiled, body) {
                        event.body = rule.compiled.redact_escaped(body);
                    }
                }
            }
        }
        Verdict::Keep(event)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use agent_collectors::EventTemplate;
    use serde_json::json;

    use super::*;

    fn rule(extra: &str) -> Rule {
        toml::from_str(&format!("id = \"r\"\ntype = \"journald\"\n{extra}")).expect("rule")
    }

    fn file_rule(extra: &str) -> Rule {
        toml::from_str(&format!(
            "id = \"r\"\ntype = \"file\"\npaths = [\"/var/log/x.log\"]\n{extra}"
        ))
        .expect("rule")
    }

    fn event(body: Option<&str>, fields: Value) -> RawEvent {
        let fields = match fields {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        EventTemplate::new("r", "file", None, &BTreeMap::new()).event(
            1,
            body.map(str::to_owned),
            fields,
        )
    }

    fn keep(p: &mut RuleProcessor, e: RawEvent) -> RawEvent {
        match p.process(e) {
            Verdict::Keep(e) => e,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn token_bucket() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(10, 3, t0);
        assert!(b.take(t0) && b.take(t0) && b.take(t0));
        assert!(!b.take(t0));
        assert!(b.take(t0 + Duration::from_millis(100)));
        assert!(!b.take(t0 + Duration::from_millis(100)));
        // Refills to the burst, not beyond.
        let later = t0 + Duration::from_secs(60);
        assert_eq!((0..10).filter(|_| b.take(later)).count(), 3);
    }

    #[test]
    fn filters_then_redacts_then_parses() {
        let mut p = RuleProcessor::new(&[file_rule(
            r#"include_match = ['user=']
exclude_match = ['healthz']
redact = [{ pattern = 'password=\S+', replace = "password=[REDACTED]" }]
parser = "logfmt""#,
        )])
        .expect("processor");
        assert!(matches!(
            p.process(event(Some("no match"), json!({}))),
            Verdict::Filtered
        ));
        assert!(matches!(
            p.process(event(Some("user=x path=/healthz"), json!({}))),
            Verdict::Filtered
        ));
        let e = keep(
            &mut p,
            event(Some("user=alice password=hunter2"), json!({})),
        );
        assert_eq!(e.body.as_deref(), Some("user=alice password=[REDACTED]"));
        assert_eq!(
            Value::Object(e.fields),
            json!({"user": "alice", "password": "[REDACTED]"})
        );
        let e = keep(&mut p, event(Some("user=\"unterminated"), json!({})));
        assert_eq!(e.attrs["parse_error"], "logfmt");
    }

    #[test]
    fn a_group_is_dropped_from_the_event_that_matches_on() {
        let mut p = RuleProcessor::new(&[file_rule(
            r"exclude_group = { key = 'id=(\d+)', match = 'check' }",
        )])
        .expect("processor");
        let mut kept = |text: &str| {
            let verdict = p.process(event(Some(text), json!({})));
            matches!(verdict, Verdict::Keep(_))
        };
        assert!(kept("id=1 start"));
        assert!(!kept("id=2 check"));
        assert!(!kept("id=2 result"));
        assert!(kept("id=1 result"));
        assert!(kept("id=22 result"), "another group");
        assert!(!kept("a check of nothing"), "in no group");
        assert!(kept("in no group"));
        // Only the latest are remembered, so memory stays bounded.
        for id in 100..100 + DroppedGroups::MAX {
            assert!(!kept(&format!("id={id} check")));
        }
        assert!(!kept("id=100 result"));
        assert!(kept("id=2 result"));
        let long = "9".repeat(DroppedGroups::MAX_ID_BYTES + 1);
        assert!(!kept(&format!("id={long} check")));
        assert!(kept(&format!("id={long} result")));
    }

    #[test]
    fn events_without_a_body_match_and_redact_on_fields() {
        let mut p = RuleProcessor::new(&[rule(
            r"include_match = ['sshd']
redact = [{ pattern = 'token=\w+' }]",
        )])
        .expect("processor");
        let fields = json!({"MESSAGE": "sshd: login token=abc123", "nested": ["token=zz", 1]});
        let e = keep(&mut p, event(None, fields));
        assert_eq!(e.fields["MESSAGE"], "sshd: login [REDACTED]");
        assert_eq!(e.fields["nested"], json!(["[REDACTED]", 1]));
        assert!(matches!(
            p.process(event(None, json!({"MESSAGE": "cron: ran"}))),
            Verdict::Filtered
        ));
    }

    #[test]
    fn sampling_and_rate_limits_drop_with_their_own_verdicts() {
        let mut p = RuleProcessor::new(&[rule("sample_rate = 0.25")])
            .expect("processor")
            .with_seed(7);
        let kept = (0..10_000)
            .filter(|_| matches!(p.process(event(Some("x"), json!({}))), Verdict::Keep(_)))
            .count();
        assert!((2_000..3_000).contains(&kept), "{kept}");

        let mut p =
            RuleProcessor::new(&[rule("rate_limit = { events_per_second = 1, burst = 5 }")])
                .expect("processor");
        let verdicts: Vec<bool> = (0..20)
            .map(|_| matches!(p.process(event(Some("x"), json!({}))), Verdict::RateLimited))
            .collect();
        assert_eq!(verdicts.iter().filter(|v| !**v).count(), 5);
    }

    #[test]
    fn other_rules_and_disabled_rules_pass_through() {
        let mut disabled = rule("include_match = ['never']");
        disabled.enabled = false;
        let mut p = RuleProcessor::new(&[disabled]).expect("processor");
        keep(&mut p, event(Some("anything"), json!({})));
        let mut other = event(Some("x"), json!({}));
        other.rule_id = "agent".into();
        keep(&mut p, other);
    }

    #[test]
    fn redacts_unescaped_secrets_in_parsed_fields() {
        // JSON unicode escapes (\u003d -> =) bypass raw-body matching before parsing;
        // parsed fields must still be redacted before the event enters the disk buffer.
        let mut p = RuleProcessor::new(&[file_rule(
            r#"parser = "json"
redact = [{ pattern = 'token=[A-Za-z0-9]+' }]"#,
        )])
        .expect("processor");
        let e = keep(
            &mut p,
            event(
                Some(r#"{"msg":"auth token\u003dsupersecret99","nested":["token\u003dxyz"]}"#),
                json!({}),
            ),
        );
        assert_eq!(e.fields["msg"], "auth [REDACTED]");
        assert_eq!(e.fields["nested"], json!(["[REDACTED]"]));
        // The line itself is sent too, so it must not keep the escaped form.
        let body: Value = serde_json::from_str(e.body.as_deref().expect("body")).expect("json");
        assert_eq!(body, Value::Object(e.fields));
    }

    /// The advice in docs/rules.md for JSON logs.
    #[test]
    fn a_pattern_that_stops_at_a_quote_keeps_json_parsable() {
        let line = r#"{"msg":"login password=hunter2","level":"info"}"#;
        let run = |pattern: &str| {
            let mut p = RuleProcessor::new(&[file_rule(&format!(
                "parser = \"json\"\nredact = [{{ pattern = '{pattern}' }}]"
            ))])
            .expect("processor");
            keep(&mut p, event(Some(line), json!({})))
        };
        let e = run(r"password=\S+");
        assert_eq!(e.attrs["parse_error"], "json");
        assert!(!e.body.expect("body").contains("hunter2"));
        let e = run(r#"password=[^\s"]+"#);
        assert_eq!(
            Value::Object(e.fields),
            json!({"msg": "login [REDACTED]", "level": "info"})
        );
    }

    #[test]
    fn a_line_that_hides_a_secret_from_the_patterns_is_not_sent() {
        let redact =
            r#"redact = [{ pattern = 'password="[^"]+"', replace = 'password="[REDACTED]"' }]"#;
        let mut p = RuleProcessor::new(&[file_rule(&format!("parser = \"logfmt\"\n{redact}"))])
            .expect("processor");
        let e = keep(
            &mut p,
            event(
                Some(r#"level=info msg="login password=\"hunter2\" ok""#),
                json!({}),
            ),
        );
        assert_eq!(e.fields["msg"], r#"login password="[REDACTED]" ok"#);
        assert_eq!(e.fields["level"], "info");
        assert_eq!(e.body, None);
        assert_eq!(e.attrs["body_removed"], true);

        // A line the patterns did cover is kept, whether or not the replacement matches again.
        let e = keep(
            &mut p,
            event(Some(r#"password="hunter2" level=info"#), json!({})),
        );
        assert_eq!(
            e.body.as_deref(),
            Some(r#"password="[REDACTED]" level=info"#)
        );
        assert!(!e.attrs.contains_key("body_removed"));
    }

    /// However deep it is escaped, and whether or not the line can be parsed.
    #[test]
    fn no_escaping_hides_a_secret() {
        const SECRET: &str = "hunter2";
        let inner = json!({"user": "a", "password": SECRET}).to_string();
        let once = json!({"log": inner, "n": 1}).to_string();
        let twice = json!({"log": once, "n": 1}).to_string();
        let thrice = json!({"log": twice, "n": 1}).to_string();
        let repeated = once.replace(r#""n":1"#, r#""log":"ok""#);
        let nginx = r#"{\x22password\x22:\x22hunter2\x22,\x22a\x22:1}"#;
        let quoted = format!("level=info msg={once:?}");
        let cef = format!(
            "CEF:0|V|P|1|9|n|3|msg={}",
            r#"{\\"password\\":\\"hunter2\\"}"#
        );
        for parser in ["raw", "json", "logfmt", "cef", "syslog_rfc3164"] {
            let mut p = RuleProcessor::new(&[file_rule(&format!(
                "parser = \"{parser}\"\nredact = [{{ pattern = '\"password\":\"[^\"]*\"' }}]"
            ))])
            .expect("processor");
            for line in [&once, &twice, &thrice, &repeated, nginx, &quoted, &cef] {
                // Cut anywhere after the secret, as a line that is too long is.
                let end = line.find(SECRET).expect("secret") + SECRET.len();
                for cut in (end + 1..=line.len()).filter(|&i| line.is_char_boundary(i)) {
                    let line = &line[..cut];
                    if !line[end..].contains('"') && !line[end..].contains("x22") {
                        // Not even the closing quote that the pattern asks for.
                        continue;
                    }
                    let sent = keep(&mut p, event(Some(line), json!({})));
                    let sent = String::from_utf8(sent.to_wire_line()).expect("utf-8");
                    assert!(!sent.contains(SECRET), "{parser}: {line}\n{sent}");
                    // Written again from its fields, a line has the last value of a name.
                    let is_kept = ["[REDACTED]", "body_removed", r#""log":"ok""#];
                    assert!(is_kept.iter().any(|k| sent.contains(k)), "{sent}");
                }
            }
        }
        // As a field, from journald or an event log.
        let mut p =
            RuleProcessor::new(&[rule("redact = [{ pattern = '\"password\":\"[^\"]*\"' }]")])
                .expect("processor");
        let sent = keep(
            &mut p,
            event(None, json!({"MESSAGE": twice, "path": r"C:\new\x"})),
        );
        assert!(
            !sent.fields["MESSAGE"].to_string().contains(SECRET),
            "{sent:?}"
        );
        // What holds no secret stays as it was.
        assert_eq!(sent.fields["path"], r"C:\new\x");
        let line = r#"C:\temp\new "quoted" \u0041"#;
        assert_eq!(
            keep(&mut p, event(Some(line), json!({}))).body.as_deref(),
            Some(line)
        );
    }

    #[test]
    fn an_escaped_secret_in_a_json_field_name_is_redacted() {
        let mut p = RuleProcessor::new(&[file_rule(
            "parser = \"json\"\nredact = [{ pattern = 'tok_\\w+' }]",
        )])
        .expect("processor");
        let line = r#"{"by":[{"\u0074ok_abc":{"\u0074ok_def":1}}],"\u0074ok_ghi":"x","ok":2}"#;
        let event = keep(&mut p, event(Some(line), json!({})));
        let want = json!({"by": [{"[REDACTED]": {"[REDACTED]": 1}}], "[REDACTED]": "x", "ok": 2});
        assert_eq!(Value::Object(event.fields), want);
        let body: Value = serde_json::from_str(&event.body.expect("body")).expect("json");
        assert_eq!(body, want);
    }
}
