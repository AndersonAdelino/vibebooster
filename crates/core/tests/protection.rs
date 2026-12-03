//! Protection Engine against a fixture of a typical agent workspace. No system access.

use vibebooster_core::{
    Access, Category, Cpu, Memory, Process, ProcessDetails, Reason, SelfCost, Snapshot, protect,
};

const SELF_PID: u32 = 9000;
const T0: u64 = 133_000_000_000_000_000;

/// (pid, parent, name, path, session, created offset, access)
type Row = (u32, u32, &'static str, &'static str, u32, u64, Access);

fn proc(r: Row) -> Process {
    let (pid, parent_pid, name, path, session, created, access) = r;
    let details = if access == Access::Ok {
        ProcessDetails {
            created_filetime: Some(T0 + created),
            path: Some(path.into()),
            session_id: Some(session),
            private_bytes: Some(1 << 20),
            private_working_set_bytes: Some(1 << 20),
            working_set_bytes: Some(2 << 20),
        }
    } else {
        ProcessDetails::default()
    };
    Process {
        pid,
        parent_pid,
        name: name.into(),
        threads: 1,
        access,
        details,
    }
}

fn snapshot(rows: &[Row]) -> Snapshot {
    Snapshot {
        schema_version: 1,
        scanner_version: "test",
        taken_at_unix_ms: None,
        scan_duration_ms: 0,
        scanner_pid: SELF_PID,
        windows_dir: Some(r"C:\Windows".into()),
        memory: Memory::default(),
        cpu: Cpu {
            busy_percent: None,
            sample_interval_ms: 0,
        },
        processes: rows.iter().copied().map(proc).collect(),
        services: Ok(vec![]),
        scanner_cost: SelfCost::default(),
    }
}

use Access::{Denied, Ok as A};

/// Orca hosting Claude Code (with a dev server and a Playwright browser), Codex,
/// plus Docker, a service host, an unrelated user app and an unreadable process.
fn workspace() -> Vec<Row> {
    vec![
        (4, 0, "System", "", 0, 0, Denied),
        (
            700,
            600,
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            0,
            1,
            A,
        ),
        (
            1000,
            900,
            "explorer.exe",
            r"C:\Windows\explorer.exe",
            1,
            2,
            A,
        ),
        (2000, 1000, "Orca.exe", r"C:\Apps\Orca\Orca.exe", 1, 10, A),
        (2001, 2000, "Orca.exe", r"C:\Apps\Orca\Orca.exe", 1, 11, A),
        (
            2100,
            2000,
            "pwsh.exe",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            1,
            12,
            A,
        ),
        (2200, 2100, "claude.exe", r"C:\Tools\claude.exe", 1, 13, A),
        (
            2300,
            2200,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            1,
            14,
            A,
        ),
        (
            2400,
            2300,
            "chrome.exe",
            r"C:\Users\u\pw\chrome.exe",
            1,
            15,
            A,
        ),
        (2500, 2000, "codex.exe", r"C:\Tools\codex.exe", 1, 16, A),
        (
            3000,
            1000,
            "Docker Desktop.exe",
            r"C:\Program Files\Docker\Docker Desktop.exe",
            1,
            20,
            A,
        ),
        (
            4000,
            1000,
            "Spotify.exe",
            r"C:\Apps\Spotify\Spotify.exe",
            1,
            30,
            A,
        ),
        (
            4100,
            4000,
            "Spotify.exe",
            r"C:\Apps\Spotify\Spotify.exe",
            1,
            31,
            A,
        ),
        (
            4200,
            1000,
            "chrome.exe",
            r"C:\Program Files\Google\chrome.exe",
            1,
            32,
            A,
        ),
        (5000, 1000, "secret-agent.exe", "", 1, 40, Denied),
        (
            SELF_PID,
            2100,
            "vibebooster.exe",
            r"C:\Tools\vibebooster.exe",
            1,
            50,
            A,
        ),
    ]
}

fn reasons(s: &Snapshot, pid: u32) -> Vec<Reason> {
    let p = protect(s);
    let i = s.processes.iter().position(|p| p.pid == pid).unwrap();
    p.verdicts[i].reasons.clone()
}

fn protected_pids(s: &Snapshot) -> Vec<(u32, bool)> {
    protect(s)
        .verdicts
        .iter()
        .map(|v| (v.pid, v.is_protected()))
        .collect()
}

#[test]
fn only_identified_unrelated_user_apps_are_unprotected() {
    let s = snapshot(&workspace());
    let unprotected: Vec<u32> = protected_pids(&s)
        .into_iter()
        .filter(|(_, p)| !p)
        .map(|(pid, _)| pid)
        .collect();
    // Spotify and the user's own Chrome: identified, no rule matches.
    assert_eq!(unprotected, [4000, 4100, 4200]);
}

#[test]
fn agent_tree_is_protected_down_to_the_preview_browser() {
    let s = snapshot(&workspace());
    assert!(reasons(&s, 2000).contains(&Reason::Workspace(Category::AgentOrEditor)));
    // Workspace processes under other workspace processes keep their own reason.
    assert_eq!(
        reasons(&s, 2001),
        [Reason::Workspace(Category::AgentOrEditor)]
    );
    assert_eq!(
        reasons(&s, 2500),
        [Reason::Workspace(Category::AgentOrEditor)]
    );
    // Playwright Chrome under node under claude: nearest workspace root is node.
    assert_eq!(reasons(&s, 2400), [Reason::DescendantOf(2300)]);
    // The scanner, launched from the agent's terminal.
    assert_eq!(
        reasons(&s, SELF_PID),
        [Reason::Scanner, Reason::DescendantOf(2100)]
    );
    assert!(reasons(&s, 3000).contains(&Reason::Workspace(Category::Virtualization)));
}

#[test]
fn not_every_chromium_belongs_to_the_ide() {
    let s = snapshot(&workspace());
    assert!(reasons(&s, 4200).is_empty());
}

#[test]
fn ancestors_of_workspace_are_protected() {
    let s = snapshot(&workspace());
    let r = reasons(&s, 1000);
    assert!(r.contains(&Reason::CriticalSystem));
    assert!(r.contains(&Reason::WindowsComponent));
    assert!(r.contains(&Reason::AncestorOf(2000)) || r.contains(&Reason::AncestorOf(3000)));
}

#[test]
fn system_session_and_unknown_are_protected() {
    let s = snapshot(&workspace());
    assert!(reasons(&s, 4).contains(&Reason::CriticalSystem));
    assert!(reasons(&s, 4).contains(&Reason::UnknownIdentity));
    let svc = reasons(&s, 700);
    assert!(svc.contains(&Reason::OtherSession));
    assert!(svc.contains(&Reason::CriticalSystem));
    assert_eq!(reasons(&s, 5000), [Reason::UnknownIdentity]);
    assert!(reasons(&s, SELF_PID).contains(&Reason::Scanner));
}

#[test]
fn other_user_session_is_protected() {
    let mut rows = workspace();
    rows.push((
        6000,
        1000,
        "Spotify.exe",
        r"C:\Apps\Spotify\Spotify.exe",
        2,
        60,
        A,
    ));
    let s = snapshot(&rows);
    assert_eq!(reasons(&s, 6000), [Reason::OtherSession]);
}

#[test]
fn reused_parent_pid_does_not_link_tree() {
    // 7000's real parent exited and PID 4000 was reused by Spotify (created at +30,
    // after the child at +5). The stale link must not donate tree protection.
    let mut rows = workspace();
    rows.push((7000, 4000, "node.exe", r"C:\node.exe", 1, 5, A));
    let s = snapshot(&rows);
    assert_eq!(reasons(&s, 7000), [Reason::Workspace(Category::Runtime)]);
    // Spotify is not an ancestor of node via a stale link.
    assert!(reasons(&s, 4000).is_empty());
}

#[test]
fn pid_reuse_cycle_terminates() {
    // Two processes claiming each other as parent (possible with PID reuse and
    // unknown creation times). Must terminate and protect both.
    let rows: Vec<Row> = vec![
        (10, 11, "node.exe", "", 1, 0, Denied),
        (11, 10, "foo.exe", "", 1, 0, Denied),
        (SELF_PID, 0, "vibebooster.exe", r"C:\vb.exe", 1, 0, A),
    ];
    let s = snapshot(&rows);
    assert!(protected_pids(&s).iter().all(|(_, p)| *p));
}

#[test]
fn unknown_policy_inputs_protect_everything() {
    let mut s = snapshot(&workspace());
    s.windows_dir = None;
    assert!(protected_pids(&s).iter().all(|(_, p)| *p));
    let mut s = snapshot(&workspace());
    s.scanner_pid = 1; // scanner not found → own session unknown
    assert!(protected_pids(&s).iter().all(|(_, p)| *p));
}

#[test]
fn lookup_is_fail_closed_on_identity() {
    let s = snapshot(&workspace());
    let p = protect(&s);
    assert!(!p.is_protected(4000, T0 + 30)); // exact identity, unprotected
    assert!(p.is_protected(4000, T0 + 31)); // same PID, other creation time
    assert!(p.is_protected(4242, T0)); // not in snapshot
    assert!(p.is_protected(2000, T0 + 10)); // protected identity
}

#[test]
fn json_lists_reasons_with_related_pid() {
    let s = snapshot(&workspace());
    let j = s.to_json_with(&protect(&s));
    assert!(
        j.contains(r#""protection":{"protected":13,"not_protected":3,"items":["#),
        "{j}"
    );
    assert!(j.contains(
        r#"{"pid":2400,"created_filetime":"133000000000000015","protected":true,"reasons":[{"rule":"descendant_of_workspace","pid":2300}]}"#
    ), "{j}");
    assert!(j.contains(r#""windows_dir":"C:\\Windows""#), "{j}");
}
