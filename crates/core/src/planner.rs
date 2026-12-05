//! Planner: turns rules + snapshot + protection into a reviewable plan.
//!
//! Pure and deterministic: the same inputs always give the same plan. A plan is
//! a proposal only; nothing here executes it. Any future executor must call
//! [`revalidate`] against a fresh snapshot right before each action and must
//! not trust a plan it did not just compute.

use crate::{Action, Priority, ProtectionSet, Qos, Reason, Rule, ServiceState, Setting, Snapshot};

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub snapshot_taken_at_unix_ms: Option<u64>,
    pub items: Vec<PlanItem>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlanItem {
    pub rule_id: String,
    pub rule_reason: String,
    pub action: Action,
    /// `None` when the rule produced no candidate (disabled, no match).
    pub target: Option<Target>,
    pub decision: Decision,
}

/// Process identity the item is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub pid: u32,
    pub created_filetime: u64,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Would be applied after explicit, per-item consent.
    Propose {
        from: Setting,
        to: Setting,
    },
    Skip(Skip),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Skip {
    RuleDisabled,
    NoMatchingProcess,
    Protected(Vec<Reason>),
    /// Only normal-priority processes are lowered; anything else was set on
    /// purpose by someone and is left alone.
    NotNormalPriority(Priority),
    PriorityUnknown,
    /// EcoQoS only replaces the Windows default; an app's own choice is kept.
    QosNotDefault(Qos),
    QosUnknown,
    /// No service with this name and executable path.
    NoMatchingService,
    /// Service configuration or dependents could not be read.
    ServiceInfoUnknown,
    /// Runs in a host shared with other services (e.g. svchost).
    SharedServiceHost,
    /// Only running services are stopped.
    ServiceNotRunning(ServiceState),
    /// Other running services depend on it.
    HasRunningDependents(u32),
}

impl Skip {
    pub fn label(&self) -> &'static str {
        match self {
            Self::RuleDisabled => "rule_disabled",
            Self::NoMatchingProcess => "no_matching_process",
            Self::Protected(_) => "protected",
            Self::NotNormalPriority(_) => "not_normal_priority",
            Self::PriorityUnknown => "priority_unknown",
            Self::QosNotDefault(_) => "qos_not_default",
            Self::QosUnknown => "qos_unknown",
            Self::NoMatchingService => "no_matching_service",
            Self::ServiceInfoUnknown => "service_info_unknown",
            Self::SharedServiceHost => "shared_service_host",
            Self::ServiceNotRunning(_) => "service_not_running",
            Self::HasRunningDependents(_) => "has_running_dependents",
        }
    }
}

impl Plan {
    pub fn to_json(&self) -> String {
        crate::json::plan(self)
    }

    pub fn proposed(&self) -> impl Iterator<Item = &PlanItem> {
        self.items
            .iter()
            .filter(|i| matches!(i.decision, Decision::Propose { .. }))
    }
}

pub fn plan(s: &Snapshot, prot: &ProtectionSet, rules: &[Rule]) -> Plan {
    let mut items = Vec::new();
    for r in rules {
        let item = |target, decision| PlanItem {
            rule_id: r.id.clone(),
            rule_reason: r.reason.clone(),
            action: r.action,
            target,
            decision,
        };
        if !r.enabled {
            items.push(item(None, Decision::Skip(Skip::RuleDisabled)));
            continue;
        }
        if r.action == Action::StopService {
            let (target, decision) = plan_service(r, s);
            items.push(item(target, decision));
            continue;
        }
        let mut matched: Vec<usize> = (0..s.processes.len())
            .filter(|&i| matches_rule(r, &s.processes[i]))
            .collect();
        matched.sort_by_key(|&i| s.processes[i].pid);
        if matched.is_empty() {
            items.push(item(None, Decision::Skip(Skip::NoMatchingProcess)));
        }
        for i in matched {
            let p = &s.processes[i];
            let d = &p.details;
            // `matches_rule` guarantees path and creation time are known.
            let target = Target {
                pid: p.pid,
                created_filetime: d.created_filetime.unwrap_or_default(),
                name: p.name.clone(),
                path: d.path.clone().unwrap_or_default(),
            };
            let reasons = &prot.verdicts[i].reasons;
            let decision = if !reasons.is_empty() {
                Decision::Skip(Skip::Protected(reasons.clone()))
            } else {
                decide(r.action, r.action.current(d))
            };
            items.push(item(Some(target), decision));
        }
    }
    Plan {
        snapshot_taken_at_unix_ms: s.taken_at_unix_ms,
        items,
    }
}

/// One `stop_service` rule (VIB-8b). The target carries the service name and
/// executable; `pid`/`created_filetime` are the host process's when readable
/// (else 0). The helper identifies the service by name + executable again.
fn plan_service(r: &Rule, s: &Snapshot) -> (Option<Target>, Decision) {
    let Ok(services) = &s.services else {
        return (None, Decision::Skip(Skip::ServiceInfoUnknown));
    };
    let Some(svc) = services
        .iter()
        .find(|x| x.name.eq_ignore_ascii_case(&r.match_name))
    else {
        return (None, Decision::Skip(Skip::NoMatchingService));
    };
    let Some(cfg) = s
        .service_configs
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(&svc.name))
    else {
        return (None, Decision::Skip(Skip::ServiceInfoUnknown));
    };
    let Some(exe) = cfg.binary_path.as_deref() else {
        return (None, Decision::Skip(Skip::ServiceInfoUnknown));
    };
    if !exe.eq_ignore_ascii_case(&r.match_path) {
        return (None, Decision::Skip(Skip::NoMatchingService));
    }
    let host = svc
        .pid
        .and_then(|pid| s.processes.iter().find(|p| p.pid == pid));
    let target = Target {
        pid: svc.pid.unwrap_or(0),
        created_filetime: host.and_then(|p| p.details.created_filetime).unwrap_or(0),
        name: svc.name.clone(),
        path: exe.to_string(),
    };
    let reasons = crate::protection::service_reasons(exe, s.windows_dir.as_deref());
    let decision = if !reasons.is_empty() {
        Decision::Skip(Skip::Protected(reasons))
    } else if svc.shared_process || !cfg.own_process {
        Decision::Skip(Skip::SharedServiceHost)
    } else if svc.state != ServiceState::Running {
        Decision::Skip(Skip::ServiceNotRunning(svc.state))
    } else {
        match cfg.running_dependents {
            None => Decision::Skip(Skip::ServiceInfoUnknown),
            Some(n) if n > 0 => Decision::Skip(Skip::HasRunningDependents(n)),
            Some(_) => {
                let (from, to) = Action::StopService.transition();
                Decision::Propose { from, to }
            }
        }
    };
    (Some(target), decision)
}

fn matches_rule(r: &Rule, p: &crate::Process) -> bool {
    p.name.eq_ignore_ascii_case(&r.match_name)
        && p.details.created_filetime.is_some()
        && p.details
            .path
            .as_deref()
            .is_some_and(|path| path.eq_ignore_ascii_case(&r.match_path))
}

fn decide(action: Action, current: Option<Setting>) -> Decision {
    let (from, to) = action.transition();
    match current {
        Some(c) if c == from => Decision::Propose { from, to },
        Some(Setting::Priority(p)) => Decision::Skip(Skip::NotNormalPriority(p)),
        Some(Setting::Qos(q)) => Decision::Skip(Skip::QosNotDefault(q)),
        Some(Setting::Service(_)) => Decision::Skip(Skip::ServiceInfoUnknown),
        None => Decision::Skip(match action {
            Action::LowerPriority => Skip::PriorityUnknown,
            Action::Eco => Skip::QosUnknown,
            Action::StopService => Skip::ServiceInfoUnknown,
        }),
    }
}

/// Re-checks a proposed item against a fresh snapshot. `Err` = do not act.
pub fn revalidate(
    item: &PlanItem,
    fresh: &Snapshot,
    fresh_prot: &ProtectionSet,
) -> Result<(), &'static str> {
    let Decision::Propose { from, .. } = item.decision else {
        return Err("item is not a proposal");
    };
    if !item.action.is_process_action() {
        return Err("services are re-checked by the elevated helper");
    }
    let t = item.target.as_ref().ok_or("item has no target")?;
    if fresh_prot.is_protected(t.pid, t.created_filetime) {
        return Err("target is protected or its identity changed");
    }
    let p = fresh
        .processes
        .iter()
        .find(|p| p.pid == t.pid && p.details.created_filetime == Some(t.created_filetime))
        .ok_or("target exited")?;
    if !p
        .details
        .path
        .as_deref()
        .is_some_and(|x| x.eq_ignore_ascii_case(&t.path))
    {
        return Err("target path changed");
    }
    if item.action.current(&p.details) != Some(from) {
        return Err("target setting changed");
    }
    Ok(())
}
