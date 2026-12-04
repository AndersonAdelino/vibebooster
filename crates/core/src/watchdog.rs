//! Memory Watchdog v1 (PRD F07): memory pressure and orphan candidates.
//!
//! Read-only and advisory. It never terminates, suspends or changes anything:
//! an orphan is only a *candidate* (ARCHITECTURE: a missing parent or idleness
//! does not prove abandonment).

use crate::protection::{Category, valid_parent, workspace_category};
use crate::{FILETIME_UNIX_EPOCH, Snapshot};

/// Heuristics, documented in docs/WATCHDOG.md.
/// Commit above this share of the limit: new allocations may start to fail.
pub const COMMIT_HIGH_PERCENT: f64 = 90.0;
/// Available physical memory (free + standby cache) below this share of total.
pub const AVAILABLE_LOW_PERCENT: f64 = 10.0;
/// Orphan candidates must have been running at least this long.
pub const ORPHAN_MIN_AGE_SECS: u64 = 10 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureLevel {
    Normal,
    High,
    /// An input could not be read.
    Unknown,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pressure {
    pub level: PressureLevel,
    pub commit_percent: Option<f64>,
    pub available_percent: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OrphanCandidate {
    pub pid: u32,
    pub name: String,
    pub parent_pid: u32,
    pub age_secs: u64,
    pub private_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WatchReport {
    pub pressure: Pressure,
    /// `None` = could not be evaluated (scan time or own session unknown).
    pub orphans: Option<Vec<OrphanCandidate>>,
}

fn percent(part: Option<u64>, whole: Option<u64>) -> Option<f64> {
    match (part, whole) {
        (Some(p), Some(w)) if w > 0 => Some(p as f64 * 100.0 / w as f64),
        _ => None,
    }
}

pub fn pressure(s: &Snapshot) -> Pressure {
    let m = &s.memory;
    let commit_percent = percent(m.commit_total_bytes, m.commit_limit_bytes);
    let available_percent = percent(m.available_physical_bytes, m.total_physical_bytes);
    let high = commit_percent.is_some_and(|c| c >= COMMIT_HIGH_PERCENT)
        || available_percent.is_some_and(|a| a < AVAILABLE_LOW_PERCENT);
    let level = if high {
        PressureLevel::High
    } else if commit_percent.is_none() || available_percent.is_none() {
        PressureLevel::Unknown
    } else {
        PressureLevel::Normal
    };
    Pressure {
        level,
        commit_percent,
        available_percent,
    }
}

/// Runtime processes (node, python, ...) in our session whose parent is gone
/// (absent, or its PID now belongs to a newer process), running for at least
/// `ORPHAN_MIN_AGE_SECS`. Sorted by private bytes, largest first.
pub fn orphan_candidates(s: &Snapshot) -> Option<Vec<OrphanCandidate>> {
    let now = s
        .taken_at_unix_ms?
        .checked_mul(10_000)?
        .checked_add(FILETIME_UNIX_EPOCH)?;
    let ps = &s.processes;
    let own_session = ps
        .iter()
        .find(|p| p.pid == s.scanner_pid)?
        .details
        .session_id?;
    let mut out: Vec<OrphanCandidate> = ps
        .iter()
        .filter(|p| workspace_category(&p.name) == Some(Category::Runtime))
        .filter(|p| p.details.session_id == Some(own_session))
        .filter(|c| {
            !ps.iter()
                .any(|p| p.pid == c.parent_pid && valid_parent(p, c))
        })
        .filter_map(|p| {
            let age_secs = now.checked_sub(p.details.created_filetime?)? / 10_000_000;
            (age_secs >= ORPHAN_MIN_AGE_SECS).then(|| OrphanCandidate {
                pid: p.pid,
                name: p.name.clone(),
                parent_pid: p.parent_pid,
                age_secs,
                private_bytes: p.details.private_bytes,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.private_bytes
            .cmp(&a.private_bytes)
            .then(a.pid.cmp(&b.pid))
    });
    Some(out)
}

pub fn watch(s: &Snapshot) -> WatchReport {
    WatchReport {
        pressure: pressure(s),
        orphans: orphan_candidates(s),
    }
}
