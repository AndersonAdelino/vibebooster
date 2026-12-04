//! `vibebooster watchdog`: memory pressure and orphan candidates. Read-only.

use serde_json::{Value, json};
use std::fmt::Write;
use vibebooster_core::{
    AVAILABLE_LOW_PERCENT, COMMIT_HIGH_PERCENT, ORPHAN_MIN_AGE_SECS, PressureLevel, WatchReport,
};

fn level(l: PressureLevel) -> &'static str {
    match l {
        PressureLevel::Normal => "normal",
        PressureLevel::High => "high",
        PressureLevel::Unknown => "unknown",
    }
}

pub fn to_json(r: &WatchReport) -> Value {
    json!({
        "pressure": {
            "level": level(r.pressure.level),
            "commit_percent": r.pressure.commit_percent,
            "available_percent": r.pressure.available_percent,
            "thresholds": {
                "commit_high_percent": COMMIT_HIGH_PERCENT,
                "available_low_percent": AVAILABLE_LOW_PERCENT,
            },
        },
        "orphan_min_age_secs": ORPHAN_MIN_AGE_SECS,
        "orphan_candidates": r.orphans.as_ref().map(|v| v.iter().map(|c| json!({
            "pid": c.pid,
            "name": c.name,
            "parent_pid": c.parent_pid,
            "age_secs": c.age_secs,
            "private_bytes": c.private_bytes,
        })).collect::<Vec<_>>()),
    })
}

fn pct(v: Option<f64>) -> String {
    v.map_or("?".into(), |x| format!("{x:.0}%"))
}

pub fn render(r: &WatchReport) -> String {
    let mut o = String::new();
    let p = &r.pressure;
    let _ = writeln!(o, "VibeBooster watchdog (read-only)\n");
    let _ = writeln!(
        o,
        "  Memory pressure  {}  (commit {} of limit, high at {COMMIT_HIGH_PERCENT:.0}%; available {}, low under {AVAILABLE_LOW_PERCENT:.0}%)",
        level(p.level),
        pct(p.commit_percent),
        pct(p.available_percent),
    );
    let _ = writeln!(
        o,
        "  File cache is reusable and never counted as pressure.\n"
    );
    match &r.orphans {
        None => {
            let _ = writeln!(
                o,
                "  Orphan candidates: unknown (scan time or own session unreadable)."
            );
        }
        Some(v) if v.is_empty() => {
            let _ = writeln!(o, "  Orphan candidates: none.");
        }
        Some(v) => {
            let _ = writeln!(
                o,
                "  Orphan candidates (runtime whose parent exited, running {}+ min):",
                ORPHAN_MIN_AGE_SECS / 60
            );
            for c in v {
                let _ = writeln!(
                    o,
                    "    PID {:<6} {:<14} {:>10}  {} min  (parent {} gone)",
                    c.pid,
                    c.name,
                    crate::human::bytes(c.private_bytes),
                    c.age_secs / 60,
                    c.parent_pid
                );
            }
            let _ = writeln!(
                o,
                "\n  A candidate may still be in use (a detached server, a background job)."
            );
            let _ = writeln!(
                o,
                "  VibeBooster never closes them. Check each one before ending it yourself."
            );
        }
    }
    o
}
