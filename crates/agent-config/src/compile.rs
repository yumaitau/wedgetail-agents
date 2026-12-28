//! Rule regular expressions compiled once: include and exclude matching, redaction and the
//! parser. The `regex` crate runs in time linear in the input (no backtracking), and the
//! compiled size of every expression is capped, so a rule cannot make the agent hang or
//! balloon.

use std::borrow::Cow;

use regex::{NoExpand, Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use crate::{Parser, Rule};

/// Longest pattern accepted for `include_match`, `exclude_match`, `redact` and `multiline`.
pub const MAX_PATTERN_CHARS: usize = 1024;
/// Longest `regex` parser expression.
pub const MAX_PARSER_REGEX_CHARS: usize = 4096;
/// Most entries in each of `include_match`, `exclude_match` and `redact`.
pub const MAX_PATTERNS: usize = 32;
/// Cap on one compiled expression (bytes of program).
const REGEX_SIZE_LIMIT: usize = 1 << 20;
/// Cap on the lazy DFA cache of one expression.
const REGEX_DFA_LIMIT: usize = 2 << 20;

/// Compile `pattern` with the size caps. `what` names the setting in errors.
pub fn regex(what: &str, pattern: &str, max_chars: usize) -> Result<Regex, String> {
    check_len(what, pattern, max_chars)?;
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_LIMIT)
        .build()
        .map_err(|e| format!("{what}: {}", one_line(&e.to_string())))
}

/// [`regex`] for byte input (multiline matching runs before lines are decoded).
pub fn bytes_regex(
    what: &str,
    pattern: &str,
    max_chars: usize,
) -> Result<regex::bytes::Regex, String> {
    check_len(what, pattern, max_chars)?;
    regex::bytes::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_LIMIT)
        .build()
        .map_err(|e| format!("{what}: {}", one_line(&e.to_string())))
}

fn regex_set(what: &str, patterns: &[String]) -> Result<Option<RegexSet>, String> {
    if patterns.is_empty() {
        return Ok(None);
    }
    if patterns.len() > MAX_PATTERNS {
        return Err(format!("{what}: at most {MAX_PATTERNS} patterns"));
    }
    for p in patterns {
        // Compiled one by one first so an error names the bad pattern.
        regex(what, p, MAX_PATTERN_CHARS)?;
    }
    RegexSetBuilder::new(patterns)
        .size_limit(REGEX_SIZE_LIMIT * 4)
        .dfa_size_limit(REGEX_DFA_LIMIT * 2)
        .build()
        .map(Some)
        .map_err(|e| format!("{what}: {}", one_line(&e.to_string())))
}

fn check_len(what: &str, pattern: &str, max_chars: usize) -> Result<(), String> {
    if pattern.is_empty() {
        return Err(format!("{what}: the pattern is empty"));
    }
    if pattern.chars().count() > max_chars {
        return Err(format!(
            "{what}: the pattern is longer than {max_chars} characters"
        ));
    }
    Ok(())
}

/// regex errors draw a caret diagram over several lines; keep the last line, which says what
/// is wrong.
fn one_line(error: &str) -> String {
    error
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .unwrap_or(error)
        .trim()
        .trim_start_matches("error: ")
        .to_owned()
}

/// The parts of a rule that run on every event, compiled.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    include: Option<RegexSet>,
    exclude: Option<RegexSet>,
    /// The key and the match of `exclude_group`.
    group: Option<(Regex, Regex)>,
    redact: Vec<(Regex, String)>,
    pub parser: Parser,
}

impl CompiledRule {
    pub fn new(rule: &Rule) -> Result<Self, String> {
        if rule.redact.len() > MAX_PATTERNS {
            return Err(format!("redact: at most {MAX_PATTERNS} entries"));
        }
        let redact = rule
            .redact
            .iter()
            .map(|r| {
                Ok((
                    regex("redact", &r.pattern, MAX_PATTERN_CHARS)?,
                    r.replace.clone(),
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let group = match &rule.exclude_group {
            Some(group) => {
                let key = regex("exclude_group.key", &group.key, MAX_PATTERN_CHARS)?;
                if key.captures_len() < 2 {
                    return Err(
                        "exclude_group.key: needs a capture group, for example id=(\\d+)".into(),
                    );
                }
                let matches = regex("exclude_group.match", &group.match_, MAX_PATTERN_CHARS)?;
                Some((key, matches))
            }
            None => None,
        };
        Ok(Self {
            group,
            include: regex_set("include_match", &rule.include_match)?,
            exclude: regex_set("exclude_match", &rule.exclude_match)?,
            redact,
            parser: Parser::new(rule.parser, rule.regex.as_deref())?,
        })
    }

    /// Whether an event with this text passes `include_match` and `exclude_match`.
    pub fn keeps(&self, text: &str) -> bool {
        self.include.as_ref().is_none_or(|set| set.is_match(text))
            && self.exclude.as_ref().is_none_or(|set| !set.is_match(text))
    }

    /// Whether `include_match` or `exclude_match` is set.
    pub fn has_filters(&self) -> bool {
        self.include.is_some() || self.exclude.is_some()
    }

    pub fn has_groups(&self) -> bool {
        self.group.is_some()
    }

    /// The group that an event with this text belongs to, and whether the event is one for which it is
    /// dropped. `None` if it belongs to no group and may stay.
    pub fn group<'a>(&self, text: &'a str) -> Option<(Option<&'a str>, bool)> {
        let (key, matches) = self.group.as_ref()?;
        let id = key
            .captures(text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str());
        let drops = matches.is_match(text);
        (drops || id.is_some()).then_some((id, drops))
    }

    pub fn has_redactions(&self) -> bool {
        !self.redact.is_empty()
    }

    /// Apply every redaction in order. Returns `None` when nothing matched.
    pub fn redact(&self, text: &str) -> Option<String> {
        let mut out: Option<String> = None;
        for (re, replace) in &self.redact {
            let current = out.as_deref().unwrap_or(text);
            if let Cow::Owned(replaced) = re.replace_all(current, NoExpand(replace)) {
                out = Some(replaced);
            }
        }
        out
    }

    /// [`Self::redact`], and again with the escapes in the text undone, one level at a time, as
    /// for JSON in a string in JSON. If that finds something the text is returned as it was at
    /// that level, redacted: the escaped form would still hold it.
    pub fn redact_escaped(&self, text: &str) -> Option<String> {
        let mut found = self.redact(text);
        // Each level has at most half as many backslashes as the one before.
        let mut level = unescape(found.as_deref().unwrap_or(text));
        while let Some(plain) = level {
            level = match self.redact(&plain) {
                Some(redacted) if redacted != plain => {
                    let next = unescape(&redacted);
                    found = Some(redacted);
                    next
                }
                _ => unescape(&plain),
            };
        }
        found
    }
}

/// `text` with one level of escapes undone: those of JSON, `\x22` as nginx writes it, and a
/// backslash before any other character. `None` if it has none.
fn unescape(text: &str) -> Option<String> {
    fn hex(chars: &std::str::Chars<'_>, digits: usize) -> Option<u32> {
        let text = chars.as_str().get(..digits)?;
        let all = text.bytes().all(|b| b.is_ascii_hexdigit());
        all.then(|| u32::from_str_radix(text, 16).ok())?
    }
    if !text.contains('\\') {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(kind) = chars.next() else { break };
        let digits = match kind {
            'u' => 4,
            'x' => 2,
            _ => 0,
        };
        match (kind, hex(&chars, digits)) {
            ('n', _) => out.push('\n'),
            ('r', _) => out.push('\r'),
            ('t', _) => out.push('\t'),
            ('b' | 'f', _) => out.push(' '),
            ('u' | 'x', Some(code)) => {
                chars.nth(digits - 1);
                // Half of a pair stands for a character no pattern can name on its own.
                out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            (other, _) => out.push(other),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(extra: &str) -> Rule {
        toml::from_str(&format!("id = \"r\"\ntype = \"file\"\n{extra}")).expect("rule")
    }

    #[test]
    fn include_and_exclude() {
        let c = CompiledRule::new(&rule(
            r#"include_match = ['\s(4|5)\d\d\s', 'ERROR']
exclude_match = ['/healthz']"#,
        ))
        .expect("compile");
        assert!(c.keeps("GET /shop 500 12"));
        assert!(c.keeps("ERROR disk full"));
        assert!(!c.keeps("GET /shop 200 12"));
        assert!(!c.keeps("GET /healthz 503 1"));
        let all = CompiledRule::new(&rule("")).expect("compile");
        assert!(all.keeps("anything"));
    }

    #[test]
    fn redaction_is_literal_and_ordered() {
        let c = CompiledRule::new(&rule(
            r#"redact = [
  { pattern = 'password=\S+', replace = "password=[REDACTED]" },
  { pattern = '\b\d{4}-\d{4}-\d{4}-\d{4}\b' },
  { pattern = 'token=(\w+)', replace = "token=$1" },
]"#,
        ))
        .expect("compile");
        assert_eq!(
            c.redact("login password=hunter2 card 4111-1111-1111-1111 token=abc"),
            Some("login password=[REDACTED] card [REDACTED] token=$1".into())
        );
        assert_eq!(c.redact("nothing here"), None);
    }

    #[test]
    fn escapes_are_undone_one_level_at_a_time() {
        for (text, plain) in [
            (r#"\"a\": \\n\n"#, "\"a\": \\n\n"),
            (r"\u0041\x42\u004", "ABu004"),
            (r"\ud83d\ude00\=\|\]\/", "\u{fffd}\u{fffd}=|]/"),
            (r"caf\u00e9 \é \xé1 end\", "café é xé1 end"),
        ] {
            assert_eq!(unescape(text).as_deref(), Some(plain), "{text}");
        }
        assert_eq!(unescape("nothing"), None);
        // As many levels as fit in a line.
        let c = CompiledRule::new(&rule("redact = [{ pattern = 'a\"b' }]")).expect("compile");
        let deep = format!("a{}\"b", "\\".repeat((1 << 16) - 1));
        assert_eq!(c.redact_escaped(&deep).as_deref(), Some("[REDACTED]"));
        assert_eq!(c.redact_escaped(r"C:\new\x"), None);
    }

    #[test]
    fn bad_patterns_are_rejected_with_the_setting_name() {
        for (extra, want) in [
            ("include_match = ['(']", "include_match"),
            ("exclude_match = ['[z-a]']", "exclude_match"),
            (
                "exclude_group = { key = 'id=\\d+', match = 'x' }",
                "capture group",
            ),
            (
                "exclude_group = { key = 'id=(\\d+)', match = '(' }",
                "exclude_group.match",
            ),
            ("redact = [{ pattern = '' }]", "empty"),
            ("redact = [{ pattern = '(?<n>a' }]", "redact"),
            // Look-around and backreferences are not supported by a linear-time engine.
            ("include_match = ['(?=a)']", "include_match"),
            ("include_match = ['(a)\\1']", "include_match"),
        ] {
            let err = CompiledRule::new(&rule(extra)).expect_err(extra);
            assert!(err.contains(want), "{extra}: {err}");
            assert!(!err.contains('\n'), "{err}");
        }
        let long = format!("include_match = ['{}']", "a".repeat(MAX_PATTERN_CHARS + 1));
        assert!(CompiledRule::new(&rule(&long)).is_err());
        let many = format!(
            "include_match = [{}]",
            vec!["'a'"; MAX_PATTERNS + 1].join(",")
        );
        assert!(CompiledRule::new(&rule(&many)).is_err());
        let many_redact = format!(
            "redact = [{}]",
            vec!["{ pattern = '(' }"; MAX_PATTERNS + 1].join(",")
        );
        let err = CompiledRule::new(&rule(&many_redact)).expect_err("too many redact entries");
        assert!(err.contains("at most"), "{err}");
        // A huge repetition blows the compiled size cap rather than memory.
        let huge = "include_match = ['(\\w{1000}){1000}']";
        assert!(CompiledRule::new(&rule(huge)).is_err());
    }

    #[test]
    fn pathological_input_is_linear() {
        // (a+)+$ backtracks exponentially in other engines.
        let c = CompiledRule::new(&rule("include_match = ['(a+)+$']")).expect("compile");
        let input = format!("{}!", "a".repeat(100_000));
        let start = std::time::Instant::now();
        assert!(!c.keeps(&input));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }
}
