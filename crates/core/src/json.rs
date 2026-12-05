//! Minimal JSON writer for [`Snapshot`]. Hand-written to avoid a serde dependency
//! for one fixed output shape. `None` is always written as `null` (unknown).

use crate::{ApiError, Decision, Plan, Process, ProtectionSet, Reason, Service, Skip, Snapshot};
use std::fmt::Write;

pub fn snapshot(s: &Snapshot, protection: Option<&ProtectionSet>) -> String {
    let mut o = String::with_capacity(64 * 1024 + s.processes.len() * 256);
    o.push('{');
    num(&mut o, "schema_version", Some(s.schema_version as u64));
    o.push(',');
    string(&mut o, "scanner_version", s.scanner_version);
    o.push(',');
    num(&mut o, "taken_at_unix_ms", s.taken_at_unix_ms);
    o.push(',');
    num(&mut o, "scan_duration_ms", Some(s.scan_duration_ms));
    o.push(',');
    num(&mut o, "scanner_pid", Some(s.scanner_pid as u64));
    o.push(',');
    key(&mut o, "windows_dir");
    opt_str(&mut o, s.windows_dir.as_deref());

    let m = &s.memory;
    o.push_str(",\"memory\":{");
    num(&mut o, "total_physical_bytes", m.total_physical_bytes);
    o.push(',');
    num(
        &mut o,
        "available_physical_bytes",
        m.available_physical_bytes,
    );
    o.push(',');
    num(&mut o, "commit_total_bytes", m.commit_total_bytes);
    o.push(',');
    num(&mut o, "commit_limit_bytes", m.commit_limit_bytes);
    o.push(',');
    num(&mut o, "commit_peak_bytes", m.commit_peak_bytes);
    o.push(',');
    num(&mut o, "system_cache_bytes", m.system_cache_bytes);
    o.push('}');

    o.push_str(",\"cpu\":{");
    key(&mut o, "busy_percent");
    match s.cpu.busy_percent {
        Some(p) if p.is_finite() => write!(o, "{p:.1}").unwrap(),
        _ => o.push_str("null"),
    }
    o.push(',');
    num(&mut o, "sample_interval_ms", Some(s.cpu.sample_interval_ms));
    o.push('}');

    o.push_str(",\"processes\":[");
    for (i, p) in s.processes.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        process(&mut o, p);
    }
    o.push(']');

    o.push_str(",\"services\":");
    match &s.services {
        Ok(list) => {
            o.push_str("{\"status\":\"ok\",\"items\":[");
            for (i, sv) in list.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                service(&mut o, sv);
            }
            o.push_str("]}");
        }
        Err(e) => unavailable(&mut o, e),
    }

    let c = &s.scanner_cost;
    o.push_str(",\"scanner_cost\":{");
    num(&mut o, "cpu_time_ms", c.cpu_time_ms);
    o.push(',');
    num(&mut o, "private_bytes", c.private_bytes);
    o.push(',');
    num(
        &mut o,
        "private_working_set_bytes",
        c.private_working_set_bytes,
    );
    o.push(',');
    num(&mut o, "peak_working_set_bytes", c.peak_working_set_bytes);
    o.push('}');
    if let Some(p) = protection {
        protection_set(&mut o, p);
    }
    o.push('}');
    o
}

fn protection_set(o: &mut String, p: &ProtectionSet) {
    let protected = p.verdicts.iter().filter(|v| v.is_protected()).count();
    o.push_str(",\"protection\":{");
    num(o, "protected", Some(protected as u64));
    o.push(',');
    num(
        o,
        "not_protected",
        Some((p.verdicts.len() - protected) as u64),
    );
    o.push_str(",\"items\":[");
    for (i, v) in p.verdicts.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push('{');
        num(o, "pid", Some(v.pid as u64));
        o.push(',');
        filetime(o, v.created_filetime);
        o.push(',');
        key(o, "protected");
        o.push_str(if v.is_protected() { "true" } else { "false" });
        o.push(',');
        reasons(o, &v.reasons);
        o.push('}');
    }
    o.push_str("]}");
}

fn reasons(o: &mut String, rs: &[Reason]) {
    o.push_str("\"reasons\":[");
    for (j, r) in rs.iter().enumerate() {
        if j > 0 {
            o.push(',');
        }
        o.push('{');
        string(o, "rule", r.label());
        if let Some(pid) = r.related_pid() {
            o.push(',');
            num(o, "pid", Some(pid as u64));
        }
        o.push('}');
    }
    o.push(']');
}

/// Dry-run plan. Items are proposals only; `requires_consent` is always true.
pub fn plan(p: &Plan) -> String {
    let mut o = String::with_capacity(1024 + p.items.len() * 512);
    o.push('{');
    num(&mut o, "schema_version", Some(crate::SCHEMA_VERSION as u64));
    o.push_str(",\"kind\":\"plan\",\"dry_run\":true,");
    num(
        &mut o,
        "snapshot_taken_at_unix_ms",
        p.snapshot_taken_at_unix_ms,
    );
    o.push(',');
    num(&mut o, "proposed", Some(p.proposed().count() as u64));
    o.push_str(",\"items\":[");
    for (i, it) in p.items.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push('{');
        string(&mut o, "rule_id", &it.rule_id);
        o.push(',');
        string(&mut o, "rule_reason", &it.rule_reason);
        o.push(',');
        string(&mut o, "action", it.action.as_str());
        o.push_str(",\"target\":");
        match &it.target {
            None => o.push_str("null"),
            Some(t) => {
                o.push('{');
                num(&mut o, "pid", Some(t.pid as u64));
                o.push(',');
                filetime(&mut o, Some(t.created_filetime));
                o.push(',');
                string(&mut o, "name", &t.name);
                o.push(',');
                string(&mut o, "path", &t.path);
                o.push('}');
            }
        }
        o.push(',');
        match &it.decision {
            Decision::Propose { from, to } => {
                string(&mut o, "decision", "propose");
                o.push(',');
                string(&mut o, "from", from.as_str());
                o.push(',');
                string(&mut o, "to", to.as_str());
                o.push_str(",\"requires_consent\":true");
            }
            Decision::Skip(s) => {
                string(&mut o, "decision", "skip");
                o.push(',');
                string(&mut o, "skip_reason", s.label());
                match s {
                    Skip::Protected(rs) => {
                        o.push(',');
                        reasons(&mut o, rs);
                    }
                    Skip::NotNormalPriority(p) => {
                        o.push(',');
                        string(&mut o, "current_priority", p.as_str());
                    }
                    Skip::QosNotDefault(q) => {
                        o.push(',');
                        string(&mut o, "current_qos", q.as_str());
                    }
                    _ => {}
                }
            }
        }
        o.push('}');
    }
    o.push_str("]}");
    o
}

/// FILETIME as a string: it exceeds 2^53 and would lose precision in JS parsers.
fn filetime(o: &mut String, v: Option<u64>) {
    key(o, "created_filetime");
    match v {
        Some(v) => write!(o, "\"{v}\"").unwrap(),
        None => o.push_str("null"),
    }
}

fn process(o: &mut String, p: &Process) {
    let d = &p.details;
    o.push('{');
    num(o, "pid", Some(p.pid as u64));
    o.push(',');
    num(o, "parent_pid", Some(p.parent_pid as u64));
    o.push(',');
    string(o, "name", &p.name);
    o.push(',');
    num(o, "threads", Some(p.threads as u64));
    o.push(',');
    string(o, "access", p.access.as_str());
    o.push(',');
    filetime(o, d.created_filetime);
    o.push(',');
    key(o, "path");
    opt_str(o, d.path.as_deref());
    o.push(',');
    num(o, "session_id", d.session_id.map(u64::from));
    o.push(',');
    num(o, "private_bytes", d.private_bytes);
    o.push(',');
    num(o, "private_working_set_bytes", d.private_working_set_bytes);
    o.push(',');
    num(o, "working_set_bytes", d.working_set_bytes);
    o.push(',');
    key(o, "priority");
    opt_str(o, d.priority.map(|p| p.as_str()));
    o.push(',');
    key(o, "qos");
    opt_str(o, d.qos.map(|q| q.as_str()));
    o.push('}');
}

fn service(o: &mut String, s: &Service) {
    o.push('{');
    string(o, "name", &s.name);
    o.push(',');
    string(o, "display_name", &s.display_name);
    o.push(',');
    string(o, "state", s.state.as_str());
    o.push(',');
    num(o, "pid", s.pid.map(u64::from));
    o.push(',');
    key(o, "shared_process");
    o.push_str(if s.shared_process { "true" } else { "false" });
    o.push('}');
}

fn unavailable(o: &mut String, e: &ApiError) {
    o.push_str("{\"status\":\"unavailable\",");
    string(o, "api", e.api);
    o.push(',');
    num(o, "error_code", Some(e.code as u64));
    o.push('}');
}

fn key(o: &mut String, k: &str) {
    quoted(o, k);
    o.push(':');
}

fn num(o: &mut String, k: &str, v: Option<u64>) {
    key(o, k);
    match v {
        Some(v) => write!(o, "{v}").unwrap(),
        None => o.push_str("null"),
    }
}

fn string(o: &mut String, k: &str, v: &str) {
    key(o, k);
    quoted(o, v);
}

fn opt_str(o: &mut String, v: Option<&str>) {
    match v {
        Some(v) => quoted(o, v),
        None => o.push_str("null"),
    }
}

/// RFC 8259 string escaping.
fn quoted(o: &mut String, s: &str) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => write!(o, "\\u{:04x}", c as u32).unwrap(),
            c => o.push(c),
        }
    }
    o.push('"');
}

#[cfg(test)]
mod tests {
    use super::quoted;

    #[test]
    fn escapes_quotes_backslashes_and_control_chars() {
        let mut o = String::new();
        quoted(&mut o, "C:\\a \"b\"\n\u{1}é");
        assert_eq!(o, r#""C:\\a \"b\"\n\u0001é""#);
    }
}
