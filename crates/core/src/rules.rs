//! Rules catalog: strict parser for a small, valid subset of TOML (schema v1).
//!
//! Rules files are untrusted input. Accepted grammar, one item per line:
//!
//! ```text
//! blank | # comment | [[rule]] | key = value [# comment]
//! value := "basic string" | 'literal string' | true | false | integer
//! ```
//!
//! Everything else (other tables, inline tables, arrays, multi-line strings,
//! dotted/quoted keys, unknown or duplicate keys, extra text) is rejected with a
//! line number. Files stay valid TOML, so a full parser can replace this later
//! without changing user files.

const MAX_BYTES: usize = 64 * 1024;
const MAX_RULES: usize = 100;
const MAX_STR: usize = 1024;
pub const RULES_SCHEMA_VERSION: i64 = 1;

/// Only typed, reversible actions. No shell, URL or free-form command exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Normal → below-normal priority class.
    LowerPriority,
    /// Default → EcoQoS (execution-speed power throttling).
    Eco,
    /// Running → stopped, for the session (threat model VIB-8b). Needs the
    /// elevated helper; `match_name` is the service name and `match_path` its
    /// executable.
    StopService,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LowerPriority => "lower_priority",
            Self::Eco => "eco",
            Self::StopService => "stop_service",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::LowerPriority, Self::Eco, Self::StopService]
            .into_iter()
            .find(|a| a.as_str() == s)
    }

    /// The setting this action reads on a process.
    pub fn current(self, d: &crate::ProcessDetails) -> Option<crate::Setting> {
        match self {
            Self::LowerPriority => d.priority.map(crate::Setting::Priority),
            Self::Eco => d.qos.map(crate::Setting::Qos),
            Self::StopService => None,
        }
    }

    /// The only change this action may make: (from, to).
    pub fn transition(self) -> (crate::Setting, crate::Setting) {
        use crate::{Priority, Qos, Setting};
        match self {
            Self::LowerPriority => (
                Setting::Priority(Priority::Normal),
                Setting::Priority(Priority::BelowNormal),
            ),
            Self::Eco => (Setting::Qos(Qos::Default), Setting::Qos(Qos::Eco)),
            Self::StopService => (
                Setting::Service(crate::ServiceState::Running),
                Setting::Service(crate::ServiceState::Stopped),
            ),
        }
    }

    /// Acts on a process through the per-user journal (not a service).
    pub fn is_process_action(self) -> bool {
        !matches!(self, Self::StopService)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    /// Rules ship disabled; enabling one is an explicit user decision.
    pub enabled: bool,
    pub action: Action,
    /// Executable file name, compared ASCII case-insensitively.
    pub match_name: String,
    /// Full image path, compared ASCII case-insensitively. Required: a name alone
    /// is not identity.
    pub match_path: String,
    /// Human explanation shown in the plan.
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesError {
    /// 1-based; 0 = whole file.
    pub line: usize,
    pub msg: String,
}

impl std::fmt::Display for RulesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            write!(f, "rules: {}", self.msg)
        } else {
            write!(f, "rules line {}: {}", self.line, self.msg)
        }
    }
}

impl std::error::Error for RulesError {}

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Str(String),
    Bool(bool),
    Int(i64),
}

type Fields = Vec<(String, Value, usize)>;

/// Reads and parses a rules file. With `explicit = false` (the default
/// location) a missing file means "no rules", not an error.
pub fn load_rules(path: &std::path::Path, explicit: bool) -> Result<Vec<Rule>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => return Ok(vec![]),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.len() > MAX_BYTES as u64 {
        return Err(format!("{} is larger than 64 KiB", path.display()));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    parse_rules(&text).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn parse_rules(src: &str) -> Result<Vec<Rule>, RulesError> {
    let err = |line: usize, msg: &str| RulesError {
        line,
        msg: msg.into(),
    };
    if src.len() > MAX_BYTES {
        return Err(err(0, "file larger than 64 KiB"));
    }
    let mut top: Fields = Vec::new();
    let mut tables: Vec<(usize, Fields)> = Vec::new();

    for (i, raw) in src.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[rule]]" {
            if tables.len() == MAX_RULES {
                return Err(err(n, "more than 100 rules"));
            }
            tables.push((n, Vec::new()));
            continue;
        }
        let (key, rest) = line
            .split_once('=')
            .ok_or_else(|| err(n, "expected `key = value` or `[[rule]]`"))?;
        let key = key.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return Err(err(n, "keys must be bare lowercase words"));
        }
        let (value, tail) = parse_value(rest.trim()).map_err(|m| err(n, m))?;
        let tail = tail.trim_start();
        if !(tail.is_empty() || tail.starts_with('#')) {
            return Err(err(n, "unexpected text after value"));
        }
        let fields = match tables.last_mut() {
            Some((_, f)) => f,
            None => &mut top,
        };
        if fields.iter().any(|(k, _, _)| k == key) {
            return Err(err(n, &format!("duplicate key `{key}`")));
        }
        fields.push((key.to_string(), value, n));
    }

    let mut top = Table::new(top, 0);
    match top.take("schema_version")? {
        Value::Int(RULES_SCHEMA_VERSION) => {}
        _ => {
            return Err(err(
                top.line_of("schema_version"),
                "schema_version must be 1",
            ));
        }
    }
    top.finish()?;

    let mut rules: Vec<Rule> = Vec::with_capacity(tables.len());
    for (line, fields) in tables {
        let mut t = Table::new(fields, line);
        let rule = Rule {
            id: t.string("id")?,
            enabled: t.bool("enabled")?,
            action: Action::parse(&t.string("action")?)
                .ok_or_else(|| err(t.line_of("action"), "unknown action"))?,
            match_name: t.string("match_name")?,
            match_path: t.string("match_path")?,
            reason: t.string("reason")?,
        };
        t.finish()?;
        validate(&rule, &t, &rules)?;
        rules.push(rule);
    }
    Ok(rules)
}

fn validate(r: &Rule, t: &Table, earlier: &[Rule]) -> Result<(), RulesError> {
    let err = |key: &str, msg: &str| RulesError {
        line: t.line_of(key),
        msg: msg.into(),
    };
    let id_ok = (1..=64).contains(&r.id.len())
        && r.id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !id_ok {
        return Err(err("id", "id must be 1-64 chars of a-z, 0-9, -"));
    }
    if earlier.iter().any(|e| e.id == r.id) {
        return Err(err("id", "duplicate rule id"));
    }
    if r.match_name.is_empty() || r.match_name.contains(['\\', '/']) {
        return Err(err("match_name", "match_name must be a file name"));
    }
    let p = r.match_path.as_bytes();
    if !(p.len() > 3 && p[0].is_ascii_alphabetic() && p[1] == b':' && p[2] == b'\\') {
        return Err(err(
            "match_path",
            r"match_path must be absolute, like C:\dir\app.exe",
        ));
    }
    let file = r.match_path.rsplit('\\').next().unwrap_or("");
    // For processes the name is the exe file name; for services it is the
    // service name, and the path is its executable (any file name).
    if r.action.is_process_action() && !file.eq_ignore_ascii_case(&r.match_name) {
        return Err(err("match_path", "match_path must end with match_name"));
    }
    if !r.action.is_process_action() && !file.to_ascii_lowercase().ends_with(".exe") {
        return Err(err(
            "match_path",
            "match_path must be the service executable (.exe)",
        ));
    }
    if r.reason.trim().is_empty() {
        return Err(err("reason", "reason must not be empty"));
    }
    Ok(())
}

/// Required-key access over one table; `finish` rejects leftover (unknown) keys.
struct Table {
    fields: Fields,
    line: usize,
    lines: Vec<(String, usize)>,
}

impl Table {
    fn new(fields: Fields, line: usize) -> Self {
        let lines = fields.iter().map(|(k, _, n)| (k.clone(), *n)).collect();
        Self {
            fields,
            line,
            lines,
        }
    }

    fn line_of(&self, key: &str) -> usize {
        self.lines
            .iter()
            .find(|(k, _)| k == key)
            .map_or(self.line, |(_, n)| *n)
    }

    fn take(&mut self, key: &str) -> Result<Value, RulesError> {
        let i = self
            .fields
            .iter()
            .position(|(k, _, _)| k == key)
            .ok_or_else(|| RulesError {
                line: self.line,
                msg: format!("missing key `{key}`"),
            })?;
        Ok(self.fields.remove(i).1)
    }

    fn string(&mut self, key: &str) -> Result<String, RulesError> {
        match self.take(key)? {
            Value::Str(s) => Ok(s),
            _ => Err(RulesError {
                line: self.line_of(key),
                msg: format!("`{key}` must be a string"),
            }),
        }
    }

    fn bool(&mut self, key: &str) -> Result<bool, RulesError> {
        match self.take(key)? {
            Value::Bool(b) => Ok(b),
            _ => Err(RulesError {
                line: self.line_of(key),
                msg: format!("`{key}` must be true or false"),
            }),
        }
    }

    fn finish(&self) -> Result<(), RulesError> {
        match self.fields.first() {
            None => Ok(()),
            Some((k, _, n)) => Err(RulesError {
                line: *n,
                msg: format!("unknown key `{k}`"),
            }),
        }
    }
}

/// Parses one value at the start of `s`; returns it and the unparsed rest.
fn parse_value(s: &str) -> Result<(Value, &str), &'static str> {
    if let Some(rest) = s.strip_prefix("true") {
        return Ok((Value::Bool(true), rest));
    }
    if let Some(rest) = s.strip_prefix("false") {
        return Ok((Value::Bool(false), rest));
    }
    if let Some(body) = s.strip_prefix('\'') {
        if body.starts_with("''") {
            return Err("multi-line strings are not supported");
        }
        let end = body.find('\'').ok_or("unterminated string")?;
        return Ok((Value::Str(checked(&body[..end])?), &body[end + 1..]));
    }
    if let Some(body) = s.strip_prefix('"') {
        if body.starts_with("\"\"") {
            return Err("multi-line strings are not supported");
        }
        let mut out = String::new();
        let mut chars = body.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => return Ok((Value::Str(checked(&out)?), &body[i + 1..])),
                '\\' => out.push(match chars.next().map(|(_, c)| c) {
                    Some('\\') => '\\',
                    Some('"') => '"',
                    Some('n') => '\n',
                    Some('t') => '\t',
                    _ => return Err("unsupported escape (use 'literal' strings for paths)"),
                }),
                c => out.push(c),
            }
        }
        return Err("unterminated string");
    }
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || c == '-' || c == '+'))
        .unwrap_or(s.len());
    if end > 0 {
        let n = s[..end].parse().map_err(|_| "invalid integer")?;
        return Ok((Value::Int(n), &s[end..]));
    }
    Err("expected a string, true, false or an integer")
}

fn checked(s: &str) -> Result<String, &'static str> {
    if s.len() > MAX_STR {
        return Err("string longer than 1024 bytes");
    }
    if s.chars().any(char::is_control) {
        return Err("control characters are not allowed");
    }
    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
# VibeBooster rules
schema_version = 1

[[rule]]
id = "spotify-low"   # comment
enabled = true
action = "lower_priority"
match_name = "Spotify.exe"
match_path = 'C:\Apps\Spotify\Spotify.exe'
reason = "Music, not needed while coding"

[[rule]]
id = "chat"
enabled = false
action = "lower_priority"
match_name = "Chat.exe"
match_path = "D:\\Chat\\Chat.exe"
reason = "Chat client"
"#;

    fn with_rule(body: &str) -> Result<Vec<Rule>, RulesError> {
        parse_rules(&format!("schema_version = 1\n[[rule]]\n{body}"))
    }

    const BASE: &str = "id = \"a\"\nenabled = true\naction = \"lower_priority\"\nmatch_name = \"a.exe\"\nmatch_path = 'C:\\a.exe'\nreason = \"r\"\n";

    #[test]
    fn parses_valid_file() {
        let r = parse_rules(VALID).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].id, "spotify-low");
        assert!(r[0].enabled);
        assert_eq!(r[0].match_path, r"C:\Apps\Spotify\Spotify.exe");
        assert_eq!(r[1].match_path, r"D:\Chat\Chat.exe");
        assert!(!r[1].enabled);
        assert!(with_rule(BASE).is_ok());
    }

    #[test]
    fn empty_catalog_is_valid() {
        assert_eq!(parse_rules("schema_version = 1\n"), Ok(vec![]));
    }

    fn line_err(src: &str) -> (usize, String) {
        let e = parse_rules(src).unwrap_err();
        (e.line, e.msg)
    }

    #[test]
    fn rejects_bad_files_with_line_numbers() {
        assert_eq!(line_err("").1, "missing key `schema_version`");
        assert_eq!(line_err("schema_version = 2").0, 1);
        assert_eq!(line_err("schema_version = 1\nx = 1").1, "unknown key `x`");
        assert_eq!(line_err("schema_version = 1\n[rule]").0, 2);
        assert_eq!(line_err("schema_version = 1\na.b = 1").0, 2);
        assert_eq!(line_err("schema_version = 1\nschema_version = 1").0, 2);
        assert!(
            line_err("schema_version = 1 junk")
                .1
                .contains("after value")
        );
        assert!(
            line_err("schema_version = 1\nk = [1]")
                .1
                .contains("expected")
        );
        assert!(
            line_err("schema_version = 1\nk = { a = 1 }")
                .1
                .contains("expected")
        );
        assert!(
            line_err("schema_version = 1\nk = \"\"\"x\"\"\"")
                .1
                .contains("multi-line")
        );
        assert!(
            line_err("schema_version = 1\nk = \"C:\\x\"")
                .1
                .contains("escape")
        );
        assert!(
            line_err("schema_version = 1\nk = \"open")
                .1
                .contains("unterminated")
        );
    }

    #[test]
    fn rejects_bad_rules() {
        let bad = |from: &str, to: &str| with_rule(&BASE.replace(from, to)).unwrap_err().msg;
        assert_eq!(bad("lower_priority", "kill"), "unknown action");
        assert!(bad("id = \"a\"", "id = \"A B\"").contains("id must"));
        assert!(bad("'C:\\a.exe'", "'a.exe'").contains("absolute"));
        assert!(bad("'C:\\a.exe'", "'C:\\b.exe'").contains("end with"));
        assert!(bad("match_name = \"a.exe\"", "match_name = 'x\\a.exe'").contains("file name"));
        assert!(bad("enabled = true", "enabled = \"yes\"").contains("true or false"));
        assert!(bad("reason = \"r\"", "reason = \" \"").contains("empty"));
        assert!(bad("reason = \"r\"\n", "").contains("missing key `reason`"));
        assert!(bad("reason = \"r\"", "reason = \"r\"\nshell = \"x\"").contains("unknown key"));
        let dup = format!("schema_version = 1\n[[rule]]\n{BASE}[[rule]]\n{BASE}");
        assert_eq!(parse_rules(&dup).unwrap_err().msg, "duplicate rule id");
    }

    #[test]
    fn enforces_size_limits() {
        assert!(parse_rules(&"#".repeat(MAX_BYTES + 1)).is_err());
        let many = format!("schema_version = 1\n{}", "[[rule]]\n".repeat(MAX_RULES + 1));
        assert!(parse_rules(&many).unwrap_err().msg.contains("100"));
        let long = format!("schema_version = 1\nk = '{}'", "x".repeat(MAX_STR + 1));
        assert!(parse_rules(&long).unwrap_err().msg.contains("1024"));
    }
}
