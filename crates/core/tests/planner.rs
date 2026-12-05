//! Planner (dry-run) against the shared workspace fixture. No system access.

mod common;

use common::*;
use vibebooster_core::{
    Decision, Priority, Reason, Rule, Skip, Snapshot, parse_rules, plan, protect, revalidate,
};

const RULES: &str = r#"
schema_version = 1

[[rule]]
id = "spotify"
enabled = true
action = "lower_priority"
match_name = "spotify.exe"
match_path = 'c:\apps\spotify\SPOTIFY.EXE'
reason = "Music player"

[[rule]]
id = "chrome-off"
enabled = false
action = "lower_priority"
match_name = "chrome.exe"
match_path = 'C:\Program Files\Google\chrome.exe'
reason = "Browser"

[[rule]]
id = "node"
enabled = true
action = "lower_priority"
match_name = "node.exe"
match_path = 'C:\Program Files\nodejs\node.exe'
reason = "Trying to lower a protected runtime"

[[rule]]
id = "absent"
enabled = true
action = "lower_priority"
match_name = "absent.exe"
match_path = 'C:\absent.exe'
reason = "Not running"

[[rule]]
id = "wrong-path"
enabled = true
action = "lower_priority"
match_name = "Spotify.exe"
match_path = 'D:\Fake\Spotify.exe'
reason = "Same name, other path"
"#;

fn rules() -> Vec<Rule> {
    parse_rules(RULES).unwrap()
}

fn plan_for(s: &Snapshot) -> vibebooster_core::Plan {
    plan(s, &protect(s), &rules())
}

fn summary(s: &Snapshot) -> Vec<(String, Option<u32>, String)> {
    plan_for(s)
        .items
        .iter()
        .map(|i| {
            let d = match &i.decision {
                Decision::Propose { from, to } => {
                    format!("propose {}>{}", from.as_str(), to.as_str())
                }
                Decision::Skip(k) => format!("skip {}", k.label()),
            };
            (i.rule_id.clone(), i.target.as_ref().map(|t| t.pid), d)
        })
        .collect()
}

fn row(id: &str, pid: Option<u32>, d: &str) -> (String, Option<u32>, String) {
    (id.into(), pid, d.into())
}

#[test]
fn plan_is_deterministic_and_conservative() {
    let s = snapshot(&workspace());
    assert_eq!(
        summary(&s),
        [
            row("spotify", Some(4000), "propose normal>below_normal"),
            row("spotify", Some(4100), "propose normal>below_normal"),
            row("chrome-off", None, "skip rule_disabled"),
            // node.exe is a workspace runtime: protection wins over any rule.
            row("node", Some(2300), "skip protected"),
            row("absent", None, "skip no_matching_process"),
            row("wrong-path", None, "skip no_matching_process"),
        ]
    );
    assert_eq!(plan_for(&s), plan_for(&s));
}

#[test]
fn protected_targets_are_never_proposed() {
    let s = snapshot(&workspace());
    let prot = protect(&s);
    let p = plan(&s, &prot, &rules());
    for item in p.proposed() {
        let t = item.target.as_ref().unwrap();
        assert!(!prot.is_protected(t.pid, t.created_filetime));
    }
    let node = p.items.iter().find(|i| i.rule_id == "node").unwrap();
    assert_eq!(
        node.decision,
        Decision::Skip(Skip::Protected(vec![Reason::Workspace(
            vibebooster_core::Category::Runtime
        )]))
    );
}

#[test]
fn only_normal_priority_is_lowered() {
    let mut s = snapshot(&workspace());
    let i = s.processes.iter().position(|p| p.pid == 4000).unwrap();
    s.processes[i].details.priority = Some(Priority::High);
    let j = s.processes.iter().position(|p| p.pid == 4100).unwrap();
    s.processes[j].details.priority = None;
    let got = summary(&s);
    assert_eq!(
        got[0],
        row("spotify", Some(4000), "skip not_normal_priority")
    );
    assert_eq!(got[1], row("spotify", Some(4100), "skip priority_unknown"));
}

#[test]
fn revalidation_rejects_any_change() {
    let s = snapshot(&workspace());
    let p = plan_for(&s);
    let item = &p.items[0];
    let check = |fresh: &Snapshot| revalidate(item, fresh, &protect(fresh));

    assert_eq!(check(&s), Ok(()));

    let edit = |f: &dyn Fn(&mut vibebooster_core::Process)| {
        let mut fresh = snapshot(&workspace());
        let i = fresh.processes.iter().position(|p| p.pid == 4000).unwrap();
        f(&mut fresh.processes[i]);
        fresh
    };
    // PID reused by a new process.
    assert!(check(&edit(&|p| p.details.created_filetime = Some(T0 + 99))).is_err());
    assert!(check(&edit(&|p| p.details.priority = Some(Priority::BelowNormal))).is_err());
    assert!(
        check(&edit(
            &|p| p.details.path = Some(r"C:\Other\Spotify.exe".into())
        ))
        .is_err()
    );
    // Re-parented under Orca: now protected as a workspace descendant.
    assert!(check(&edit(&|p| p.parent_pid = 2000)).is_err());

    let mut gone = snapshot(&workspace());
    gone.processes.retain(|p| p.pid != 4000);
    assert!(check(&gone).is_err());

    let mut unknown = snapshot(&workspace());
    unknown.windows_dir = None;
    assert!(check(&unknown).is_err());

    // Skipped items can never be revalidated into actions.
    assert!(revalidate(&p.items[2], &s, &protect(&s)).is_err());
}

#[test]
fn plan_json_is_explicit_about_consent() {
    let s = snapshot(&workspace());
    let j = plan_for(&s).to_json();
    assert!(
        j.starts_with(r#"{"schema_version":1,"kind":"plan","dry_run":true,"#),
        "{j}"
    );
    assert!(j.contains(r#""proposed":2,"#), "{j}");
    assert!(j.contains(
        r#""decision":"propose","from":"normal","to":"below_normal","requires_consent":true"#
    ));
    assert!(j.contains(
        r#""decision":"skip","skip_reason":"protected","reasons":[{"rule":"workspace_runtime"}]"#
    ), "{j}");
    assert!(j.contains(r#""target":null,"decision":"skip","skip_reason":"rule_disabled""#));
}

/// VIB-8c (E2): eco only replaces the Windows default; an app's own QoS choice,
/// or an unreadable one, is skipped; revalidation checks QoS, not priority.
#[test]
fn eco_only_replaces_the_default_qos() {
    use vibebooster_core::Qos;
    let rules = parse_rules(
        r#"
schema_version = 1

[[rule]]
id = "eco"
enabled = true
action = "eco"
match_name = "spotify.exe"
match_path = 'C:\Apps\Spotify\Spotify.exe'
reason = "Background"
"#,
    )
    .unwrap();
    let mut s = snapshot(&workspace());
    let decisions = |s: &Snapshot| -> Vec<String> {
        plan(s, &protect(s), &rules)
            .items
            .iter()
            .map(|i| match &i.decision {
                Decision::Propose { from, to } => format!("{}>{}", from.as_str(), to.as_str()),
                Decision::Skip(k) => k.label().to_string(),
            })
            .collect()
    };
    assert_eq!(decisions(&s), ["default>eco", "default>eco"]);

    let i = s.processes.iter().position(|p| p.pid == 4000).unwrap();
    let j = s.processes.iter().position(|p| p.pid == 4100).unwrap();
    s.processes[i].details.qos = Some(Qos::High);
    s.processes[j].details.qos = None;
    assert_eq!(decisions(&s), ["qos_not_default", "qos_unknown"]);

    // A priority change does not invalidate an eco item; a QoS change does.
    let s = snapshot(&workspace());
    let p = plan(&s, &protect(&s), &rules);
    let mut fresh = snapshot(&workspace());
    fresh.processes[i].details.priority = Some(Priority::BelowNormal);
    assert_eq!(revalidate(&p.items[0], &fresh, &protect(&fresh)), Ok(()));
    fresh.processes[i].details.qos = Some(Qos::Eco);
    assert!(revalidate(&p.items[0], &fresh, &protect(&fresh)).is_err());
}
