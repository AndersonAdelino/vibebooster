//! `vibebooster diagnose`: what VibeBooster can see on this machine, for bug
//! reports. Counts and capabilities only: no process names, no paths, no user
//! name (the data directory is shown as `%LOCALAPPDATA%\VibeBooster`).

use serde_json::{Value, json};
use std::path::Path;
use vibebooster_core::{Access, ProtectionSet, Rule, Snapshot, Status};

pub const DATA_DIR_LABEL: &str = r"%LOCALAPPDATA%\VibeBooster";

/// Outcome of reading the default rules file.
pub enum RulesState {
    NoDataDir,
    Missing,
    Ok(Vec<Rule>),
    Error(String),
}

/// Replaces the real data directory (which contains the user name) by its label.
pub fn redact(text: &str, data_dir: Option<&Path>) -> String {
    match data_dir.and_then(Path::to_str) {
        Some(d) if !d.is_empty() => text.replace(d, DATA_DIR_LABEL),
        _ => text.to_string(),
    }
}

pub fn report(
    s: &Snapshot,
    prot: &ProtectionSet,
    rules: &RulesState,
    session: Option<&Status>,
    data_dir: Option<&Path>,
) -> Value {
    let count = |a: Access| s.processes.iter().filter(|p| p.access == a).count();
    let readable: Vec<_> = s
        .processes
        .iter()
        .filter(|p| p.access == Access::Ok)
        .map(|p| &p.details)
        .collect();
    let unknown =
        |f: fn(&vibebooster_core::ProcessDetails) -> bool| readable.iter().filter(|d| f(d)).count();
    let protected = prot.verdicts.iter().filter(|v| v.is_protected()).count();
    let own_session_known = s
        .processes
        .iter()
        .any(|p| p.pid == s.scanner_pid && p.details.session_id.is_some());

    let services = match &s.services {
        Ok(l) => json!({ "status": "ok", "count": l.len() }),
        Err(e) => json!({ "status": "unavailable", "api": e.api, "error_code": e.code }),
    };
    let rules = match rules {
        RulesState::NoDataDir => json!({ "file": "no_data_dir" }),
        RulesState::Missing => json!({ "file": "missing" }),
        RulesState::Ok(r) => json!({
            "file": "ok",
            "count": r.len(),
            "enabled": r.iter().filter(|r| r.enabled).count(),
        }),
        RulesState::Error(e) => json!({ "file": "error", "error": redact(e, data_dir) }),
    };
    let session = match session {
        None => json!({ "state": "unknown" }),
        Some(st) => json!({
            "state": st.state.as_str(),
            "lock_held": st.lock_held,
            "problem": st.problem.as_deref().map_or("none".into(), |p| redact(p, data_dir)),
        }),
    };
    let c = &s.scanner_cost;
    json!({
        "kind": "diagnose",
        "vibebooster_version": env!("CARGO_PKG_VERSION"),
        "actions_compiled": cfg!(feature = "experimental-actions"),
        "target": format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        "scan": {
            "duration_ms": s.scan_duration_ms,
            "cpu_sample_ms": s.cpu.sample_interval_ms,
            "cpu_busy_known": s.cpu.busy_percent.is_some(),
            "memory_known": s.memory.total_physical_bytes.is_some()
                && s.memory.commit_limit_bytes.is_some(),
            "processes": {
                "total": s.processes.len(),
                "readable": count(Access::Ok),
                "access_denied": count(Access::Denied),
                "exited_during_scan": count(Access::Exited),
                "unknown": count(Access::Unknown),
            },
            "unknown_fields_in_readable": {
                "created_filetime": unknown(|d| d.created_filetime.is_none()),
                "path": unknown(|d| d.path.is_none()),
                "session_id": unknown(|d| d.session_id.is_none()),
                "private_bytes": unknown(|d| d.private_bytes.is_none()),
                "private_working_set_bytes": unknown(|d| d.private_working_set_bytes.is_none()),
                "priority": unknown(|d| d.priority.is_none()),
            },
            "services": services,
        },
        "protection": {
            "protected": protected,
            "not_protected": prot.verdicts.len() - protected,
            "own_session_known": own_session_known,
            "windows_dir_known": s.windows_dir.is_some(),
        },
        "data_dir": DATA_DIR_LABEL,
        "rules": rules,
        "session": session,
        "scanner_cost": {
            "cpu_time_ms": c.cpu_time_ms,
            "private_bytes": c.private_bytes,
            "private_working_set_bytes": c.private_working_set_bytes,
            "peak_working_set_bytes": c.peak_working_set_bytes,
        },
    })
}

/// Indented `key: value` text for people; sections become headings.
pub fn render(v: &Value) -> String {
    fn walk(o: &mut String, v: &Value, depth: usize) {
        let pad = "  ".repeat(depth);
        if let Value::Object(m) = v {
            for (k, v) in m {
                match v {
                    Value::Object(_) => {
                        o.push_str(&format!("{pad}{k}\n"));
                        walk(o, v, depth + 1);
                    }
                    Value::Null => o.push_str(&format!("{pad}{k}: ?\n")),
                    Value::String(s) => o.push_str(&format!("{pad}{k}: {s}\n")),
                    other => o.push_str(&format!("{pad}{k}: {other}\n")),
                }
            }
        }
    }
    let mut o = String::from("VibeBooster diagnose (no process names or paths are included)\n\n");
    walk(&mut o, v, 0);
    o.push_str("\n'?' = unknown. Use --json to attach this to a bug report.\n");
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use vibebooster_core::{Cpu, Memory, Process, ProcessDetails, SelfCost};

    fn snapshot() -> Snapshot {
        let p = |pid, name: &str, path: &str| Process {
            pid,
            parent_pid: 1,
            name: name.into(),
            threads: 1,
            access: Access::Ok,
            details: ProcessDetails {
                created_filetime: Some(1),
                path: Some(path.into()),
                session_id: Some(1),
                ..Default::default()
            },
        };
        Snapshot {
            schema_version: 1,
            scanner_version: "test",
            taken_at_unix_ms: None,
            scan_duration_ms: 10,
            scanner_pid: 7,
            windows_dir: Some(r"C:\Windows".into()),
            memory: Memory::default(),
            cpu: Cpu {
                busy_percent: None,
                sample_interval_ms: 500,
            },
            processes: vec![
                p(7, "vibebooster.exe", r"C:\tools\vibebooster.exe"),
                p(8, "secretproject.exe", r"C:\Users\alice\secretproject.exe"),
            ],
            services: Ok(vec![]),
            service_configs: Vec::new(),
            scanner_cost: SelfCost::default(),
        }
    }

    #[test]
    fn report_has_counts_but_no_names_paths_or_user() {
        let s = snapshot();
        let prot = vibebooster_core::protect(&s);
        let dir = Path::new(r"C:\Users\alice\AppData\Local\VibeBooster");
        let rules = RulesState::Error(format!("{}\\rules.toml: line 3: bad", dir.display()));
        let v = report(&s, &prot, &rules, None, Some(dir));
        let text = v.to_string() + &render(&v);
        for leak in [
            "secretproject",
            "alice",
            "vibebooster.exe",
            r"C:\Users",
            r"C:\tools",
        ] {
            assert!(!text.contains(leak), "{leak} leaked: {text}");
        }
        assert_eq!(v["scan"]["processes"]["readable"], 2);
        assert_eq!(v["scan"]["unknown_fields_in_readable"]["priority"], 2);
        assert_eq!(v["protection"]["own_session_known"], true);
        assert!(
            v["rules"]["error"]
                .as_str()
                .unwrap()
                .starts_with(DATA_DIR_LABEL)
        );
    }
}
