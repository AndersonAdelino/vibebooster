//! Journal and rollback with mock storage and a mock actuator, including a crash
//! injected at every journal write. No real process is touched.

use std::collections::HashMap;
use vibebooster_core::{
    ActError, Action, Actuator, Decision, EntryState, FileStore, Journal, JournalError, PlanItem,
    Priority, Qos, SessionLock, Setting, Store, Target, apply, journal_from_json, journal_to_json,
    restore,
};

const T0: u64 = 133_000_000_000_000_000;

/// Fake processes keyed by identity. Records every write.
#[derive(Default, Clone)]
struct Procs {
    prio: HashMap<(u32, u64), Priority>,
    qos: HashMap<(u32, u64), Qos>,
    deny_writes: bool,
    writes: usize,
}

impl Procs {
    fn new(pids: &[u32]) -> Self {
        Self {
            prio: pids
                .iter()
                .map(|&p| ((p, T0 + p as u64), Priority::Normal))
                .collect(),
            qos: pids
                .iter()
                .map(|&p| ((p, T0 + p as u64), Qos::Default))
                .collect(),
            ..Default::default()
        }
    }
    fn get(&self, pid: u32) -> Option<Priority> {
        self.prio.get(&(pid, T0 + pid as u64)).copied()
    }
    fn put(&mut self, pid: u32, p: Priority) {
        self.prio.insert((pid, T0 + pid as u64), p);
    }
}

impl Actuator for Procs {
    fn read(&mut self, t: &Target, action: Action) -> Result<Setting, ActError> {
        let k = (t.pid, t.created_filetime);
        if !self.prio.contains_key(&k) {
            return Err(ActError::Gone);
        }
        Ok(match action {
            Action::LowerPriority => Setting::Priority(self.prio[&k]),
            Action::Eco => Setting::Qos(self.qos.get(&k).copied().unwrap_or(Qos::Default)),
            Action::StopService => return Err(ActError::Other(87)),
        })
    }
    fn write(&mut self, t: &Target, from: Setting, to: Setting) -> Result<(), ActError> {
        if self.deny_writes {
            return Err(ActError::Denied);
        }
        let k = (t.pid, t.created_filetime);
        let action = match to {
            Setting::Priority(_) => Action::LowerPriority,
            Setting::Qos(_) => Action::Eco,
            Setting::Service(_) => return Err(ActError::Other(87)),
        };
        if self.read(t, action)? != from {
            return Err(ActError::Changed);
        }
        match to {
            Setting::Priority(p) => {
                self.prio.insert(k, p);
            }
            Setting::Qos(q) => {
                self.qos.insert(k, q);
            }
            Setting::Service(_) => unreachable!(),
        }
        self.writes += 1;
        Ok(())
    }
}

/// Stores the serialized JSON (exercising the real codec). `crash_at = n` makes
/// the n-th save fail without writing, as if power was lost.
#[derive(Default)]
struct Mem {
    data: Option<String>,
    saves: usize,
    crash_at: Option<usize>,
}

impl Store for Mem {
    fn load(&mut self) -> Result<Option<Journal>, JournalError> {
        self.data.as_deref().map(journal_from_json).transpose()
    }
    fn save(&mut self, j: &Journal) -> Result<(), JournalError> {
        let n = self.saves;
        self.saves += 1;
        if self.crash_at == Some(n) {
            return Err(JournalError::Io("simulated crash".into()));
        }
        self.data = Some(journal_to_json(j));
        Ok(())
    }
    fn clear(&mut self) -> Result<(), JournalError> {
        self.data = None;
        Ok(())
    }
}

fn item(pid: u32) -> PlanItem {
    PlanItem {
        rule_id: format!("r{pid}"),
        rule_reason: "test".into(),
        action: Action::LowerPriority,
        target: Some(Target {
            pid,
            created_filetime: T0 + pid as u64,
            name: "app.exe".into(),
            path: r"C:\app.exe".into(),
        }),
        decision: Decision::Propose {
            from: Setting::Priority(Priority::Normal),
            to: Setting::Priority(Priority::BelowNormal),
        },
    }
}

const PIDS: [u32; 3] = [10, 20, 30];

fn items() -> Vec<PlanItem> {
    PIDS.iter().map(|&p| item(p)).collect()
}

fn states(j: &Journal) -> Vec<EntryState> {
    j.entries.iter().map(|e| e.state).collect()
}

#[test]
fn apply_then_restore_returns_to_original_and_is_idempotent() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    let its = items();
    let refs: Vec<&PlanItem> = its.iter().collect();

    let j = apply(&refs, &mut store, &mut procs).unwrap();
    assert_eq!(states(&j), [EntryState::Applied; 3]);
    assert!(
        PIDS.iter()
            .all(|&p| procs.get(p) == Some(Priority::BelowNormal))
    );
    assert!(store.data.is_some());

    let r = restore(&mut store, &mut procs).unwrap();
    assert!(r.closed);
    assert_eq!(
        states(r.journal.as_ref().unwrap()),
        [EntryState::Restored; 3]
    );
    assert!(PIDS.iter().all(|&p| procs.get(p) == Some(Priority::Normal)));
    assert!(store.data.is_none());

    let writes = procs.writes;
    let again = restore(&mut store, &mut procs).unwrap();
    assert_eq!(again.journal, None);
    assert_eq!(procs.writes, writes);
}

#[test]
fn only_one_session_at_a_time() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    let its = items();
    apply(&[&its[0]], &mut store, &mut procs).unwrap();
    assert_eq!(
        apply(&[&its[1]], &mut store, &mut procs),
        Err(JournalError::SessionActive)
    );
}

#[test]
fn external_change_is_a_conflict_and_is_not_overwritten() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    let its = items();
    apply(&[&its[0]], &mut store, &mut procs).unwrap();
    procs.put(10, Priority::High); // the user changed it meanwhile
    let r = restore(&mut store, &mut procs).unwrap();
    assert_eq!(states(r.journal.as_ref().unwrap()), [EntryState::Conflict]);
    assert_eq!(procs.get(10), Some(Priority::High));
    assert!(r.closed);
}

#[test]
fn changed_before_apply_is_not_touched() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    procs.put(10, Priority::Idle);
    let its = items();
    let j = apply(&[&its[0]], &mut store, &mut procs).unwrap();
    assert_eq!(states(&j), [EntryState::Conflict]);
    assert_eq!(procs.writes, 0);
    // Nothing applied: no session is left behind.
    assert!(store.data.is_none());
}

#[test]
fn exited_target_needs_no_restore() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    let its = items();
    apply(&[&its[0]], &mut store, &mut procs).unwrap();
    procs.prio.clear();
    // PID reused by a newer process: different identity, must not be touched.
    procs.prio.insert((10, T0 + 999), Priority::BelowNormal);
    let r = restore(&mut store, &mut procs).unwrap();
    assert_eq!(
        states(r.journal.as_ref().unwrap()),
        [EntryState::TargetExited]
    );
    assert_eq!(procs.prio[&(10, T0 + 999)], Priority::BelowNormal);
}

#[test]
fn failed_restore_stays_open_and_retries() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    let its = items();
    apply(&[&its[0]], &mut store, &mut procs).unwrap();
    procs.deny_writes = true;
    let r = restore(&mut store, &mut procs).unwrap();
    assert!(!r.closed);
    let e = &r.journal.as_ref().unwrap().entries[0];
    assert_eq!(e.state, EntryState::Applied);
    assert_eq!(e.error.as_deref(), Some("restore priority: access denied"));
    procs.deny_writes = false;
    assert!(restore(&mut store, &mut procs).unwrap().closed);
    assert_eq!(procs.get(10), Some(Priority::Normal));
}

#[test]
fn apply_failure_changes_nothing() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    procs.deny_writes = true;
    let its = items();
    let j = apply(&[&its[0]], &mut store, &mut procs).unwrap();
    assert_eq!(states(&j), [EntryState::Failed]);
    assert_eq!(
        j.entries[0].error.as_deref(),
        Some("set priority: access denied")
    );
    assert_eq!(procs.get(10), Some(Priority::Normal));
}

#[test]
fn crash_at_every_journal_write_recovers_to_original() {
    // Count the saves of a clean run, then crash at each one.
    let its = items();
    let refs: Vec<&PlanItem> = its.iter().collect();
    let mut clean = Mem::default();
    apply(&refs, &mut clean, &mut Procs::new(&PIDS)).unwrap();
    let total = clean.saves;
    assert_eq!(total, 1 + 2 * PIDS.len());

    for n in 0..total {
        let mut procs = Procs::new(&PIDS);
        let mut store = Mem {
            crash_at: Some(n),
            ..Default::default()
        };
        assert!(apply(&refs, &mut store, &mut procs).is_err(), "crash {n}");
        // Write-ahead: every changed process has a durable journal entry.
        let durable = store.load().unwrap();
        for &p in &PIDS {
            if procs.get(p) != Some(Priority::Normal) {
                let j = durable.as_ref().expect("change without journal");
                assert!(
                    j.entries.iter().any(|e| e.target.pid == p),
                    "crash {n}, pid {p}"
                );
            }
        }
        // "Reboot": restart from what is on disk.
        store.crash_at = None;
        let r = restore(&mut store, &mut procs).unwrap();
        assert!(r.closed, "crash {n}");
        for &p in &PIDS {
            assert_eq!(procs.get(p), Some(Priority::Normal), "crash {n}, pid {p}");
        }
        assert!(store.data.is_none());
    }
}

#[test]
fn crash_during_restore_is_resumable() {
    let its = items();
    let refs: Vec<&PlanItem> = its.iter().collect();
    for n in 0..PIDS.len() {
        let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
        apply(&refs, &mut store, &mut procs).unwrap();
        store.crash_at = Some(store.saves + n);
        assert!(restore(&mut store, &mut procs).is_err());
        store.crash_at = None;
        assert!(restore(&mut store, &mut procs).unwrap().closed, "crash {n}");
        assert!(PIDS.iter().all(|&p| procs.get(p) == Some(Priority::Normal)));
    }
}

#[test]
fn corrupt_or_unknown_journal_is_refused_and_kept() {
    let mut procs = Procs::new(&PIDS);
    for bad in [
        "",
        "{",
        "[]",
        r#"{"version":1}"#,
        r#"{"version":1,"session_id":"s","started_at_unix_ms":1,"entries":[{"seq":0}]}"#,
    ] {
        let mut store = Mem {
            data: Some(bad.into()),
            ..Default::default()
        };
        assert!(
            matches!(
                restore(&mut store, &mut procs),
                Err(JournalError::Corrupt(_))
            ),
            "{bad:?}"
        );
        assert_eq!(store.data.as_deref(), Some(bad));
    }
    let mut store = Mem {
        data: Some(r#"{"version":3,"session_id":"s","started_at_unix_ms":1,"entries":[]}"#.into()),
        ..Default::default()
    };
    assert_eq!(
        restore(&mut store, &mut procs),
        Err(JournalError::UnsupportedVersion(3))
    );
    assert_eq!(procs.writes, 0);
}

/// T5: a hand-edited journal can only ask restore to set `normal` on an
/// absolute path; anything else is refused before any process is touched.
#[test]
fn tampered_journal_entries_are_refused() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    let its = items();
    apply(&[&its[0]], &mut store, &mut procs).unwrap();
    let good = store.data.clone().unwrap();
    procs.put(10, Priority::High); // so a tampered restore would be visible
    let writes = procs.writes;
    for (from, to) in [
        (r#""before":"normal""#, r#""before":"high""#),
        (r#""before":"normal""#, r#""before":"realtime""#),
        (r#""expected":"below_normal""#, r#""expected":"high""#),
        (r#""path":"C:\\app.exe""#, r#""path":"app.exe""#),
    ] {
        assert!(good.contains(from), "{from} not in {good}");
        let mut s = Mem {
            data: Some(good.replace(from, to)),
            ..Default::default()
        };
        assert!(
            matches!(restore(&mut s, &mut procs), Err(JournalError::Corrupt(_))),
            "{to}"
        );
    }
    assert_eq!(procs.writes, writes);
    assert_eq!(procs.get(10), Some(Priority::High));
}

#[test]
fn apply_skips_any_transition_other_than_normal_to_below_normal() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    let mut it = item(10);
    it.decision = Decision::Propose {
        from: Setting::Priority(Priority::Normal),
        to: Setting::Priority(Priority::Idle),
    };
    let j = apply(&[&it], &mut store, &mut procs).unwrap();
    assert!(j.entries.is_empty());
    assert_eq!(procs.writes, 0);
    assert!(store.data.is_none());
}

mod common;

/// T9: descendants started during the session that still run below normal are
/// reported; older, normal or unrelated processes are not.
#[test]
fn reports_children_that_inherited_low_priority() {
    let (mut procs, mut store) = (Procs::new(&[1]), Mem::default());
    let mut j = apply(&[&item(1)], &mut store, &mut procs).unwrap();
    // Session start = T0 + 10_000 FILETIME ticks (1 ms after T0).
    j.started_at_unix_ms = 1_655_526_400_001;

    let a = common::A;
    let mut s = common::snapshot(&[
        (1, 0, "app.exe", r"C:\app.exe", 1, 1, a),
        (2, 1, "early.exe", r"C:\e.exe", 1, 5_000, a), // before the session
        (3, 1, "late.exe", r"C:\l.exe", 1, 20_000, a),
        (4, 3, "grand.exe", r"C:\g.exe", 1, 30_000, a),
        (5, 1, "normal.exe", r"C:\n.exe", 1, 20_001, a),
        (6, 99, "other.exe", r"C:\o.exe", 1, 20_000, a),
    ]);
    for p in &mut s.processes {
        if p.pid != 1 && p.pid != 5 {
            p.details.priority = Some(Priority::BelowNormal);
        }
    }
    let pids: Vec<u32> = j.inherited_low_priority(&s).iter().map(|p| p.pid).collect();
    assert_eq!(pids, [3, 4]);
}

/// T9 after the lowered target exited: its children are still found through the
/// journal identity, unless a newer holder of the PID was already running when
/// the child started (PID reuse).
#[test]
fn reports_children_of_an_exited_target_but_not_after_pid_reuse() {
    let (mut procs, mut store) = (Procs::new(&[1]), Mem::default());
    let mut j = apply(&[&item(1)], &mut store, &mut procs).unwrap();
    j.started_at_unix_ms = 1_655_526_400_001;
    let a = common::A;
    let low = |rows: &[common::Row]| {
        let mut s = common::snapshot(rows);
        for p in &mut s.processes {
            p.details.priority = Some(Priority::BelowNormal);
        }
        s
    };

    // Target (PID 1) gone; its child and grandchild remain.
    let s = low(&[
        (3, 1, "late.exe", r"C:\l.exe", 1, 20_000, a),
        (4, 3, "grand.exe", r"C:\g.exe", 1, 30_000, a),
    ]);
    let pids: Vec<u32> = j.inherited_low_priority(&s).iter().map(|p| p.pid).collect();
    assert_eq!(pids, [3, 4]);

    // PID 1 reused by a process started at 15_000: the child born at 20_000 is
    // its child, not the target's.
    let s = low(&[
        (1, 0, "new.exe", r"C:\new.exe", 1, 15_000, a),
        (3, 1, "late.exe", r"C:\l.exe", 1, 20_000, a),
    ]);
    assert!(j.inherited_low_priority(&s).is_empty());
}

#[test]
fn json_round_trip_keeps_identity_exact() {
    let (mut procs, mut store) = (Procs::new(&PIDS), Mem::default());
    let its = items();
    let j = apply(&[&its[2]], &mut store, &mut procs).unwrap();
    let text = journal_to_json(&j);
    assert!(
        text.contains(r#""created_filetime":"133000000000000030""#),
        "{text}"
    );
    assert_eq!(journal_from_json(&text).unwrap(), j);
}

#[test]
fn file_store_and_lock() {
    let dir = std::env::temp_dir().join(format!("vibebooster-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (mut procs, mut store) = (Procs::new(&PIDS), FileStore::new(&dir));
    {
        let _lock = SessionLock::acquire(&dir).unwrap();
        #[cfg(windows)]
        assert!(matches!(
            SessionLock::acquire(&dir),
            Err(JournalError::Locked)
        ));
        let its = items();
        apply(&[&its[0]], &mut store, &mut procs).unwrap();
        assert!(store.path().exists());
        assert!(!dir.join("journal.json.tmp").exists());
    }
    assert!(SessionLock::acquire(&dir).is_ok()); // released on drop
    assert!(restore(&mut store, &mut procs).unwrap().closed);
    assert!(!store.path().exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("vibebooster-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn status_reports_idle_active_and_recovery_without_writing() {
    use vibebooster_core::{SessionState, status};
    let dir = temp_dir("status");

    // Missing directory: idle, and status must not create it.
    let s = status(&dir).unwrap();
    assert_eq!(s.state, SessionState::Idle);
    assert!(!s.lock_held);
    assert!(!dir.exists());

    let (mut procs, mut store) = (Procs::new(&PIDS), FileStore::new(&dir));
    let its = items();
    apply(&[&its[0], &its[1]], &mut store, &mut procs).unwrap();
    let s = status(&dir).unwrap();
    assert_eq!(s.state, SessionState::Active);
    assert!(
        s.to_json().contains(r#""entries":{"applied":2}"#),
        "{}",
        s.to_json()
    );
    assert!(s.to_json().contains(r#""session":"active""#));

    {
        let _lock = SessionLock::acquire(&dir).unwrap();
        #[cfg(windows)]
        assert!(status(&dir).unwrap().lock_held);
    }
    assert!(!status(&dir).unwrap().lock_held);

    // Interrupted session: a pending entry on disk.
    let mut j = store.load().unwrap().unwrap();
    j.entries[0].state = EntryState::Pending;
    store.save(&j).unwrap();
    let s = status(&dir).unwrap();
    assert_eq!(s.state, SessionState::RecoveryRequired);
    assert!(s.problem.unwrap().contains("pending"));

    // Corrupt journal: reported, kept untouched.
    std::fs::write(store.path(), "{oops").unwrap();
    let s = status(&dir).unwrap();
    assert_eq!(s.state, SessionState::RecoveryRequired);
    assert!(s.problem.unwrap().contains("corrupt"));
    assert_eq!(std::fs::read_to_string(store.path()).unwrap(), "{oops");

    std::fs::remove_dir_all(&dir).unwrap();
}

fn eco(pid: u32) -> PlanItem {
    let mut it = item(pid);
    it.action = Action::Eco;
    let (from, to) = Action::Eco.transition();
    it.decision = Decision::Propose { from, to };
    it
}

/// VIB-8c: a mixed session (priority + eco) applies and restores both, in
/// reverse order, and an eco target whose QoS was changed by the app is a conflict.
#[test]
fn eco_and_priority_in_one_session() {
    let (mut procs, mut store) = (Procs::new(&[1, 2, 3]), Mem::default());
    let (a, b, c) = (item(1), eco(2), eco(3));
    let j = apply(&[&a, &b, &c], &mut store, &mut procs).unwrap();
    assert_eq!(states(&j), [EntryState::Applied; 3]);
    assert_eq!(procs.get(1), Some(Priority::BelowNormal));
    assert_eq!(
        procs.get(2),
        Some(Priority::Normal),
        "eco leaves priority alone"
    );
    assert_eq!(procs.qos[&(2, T0 + 2)], Qos::Eco);

    procs.qos.insert((3, T0 + 3), Qos::High); // the app chose full speed itself
    let r = restore(&mut store, &mut procs).unwrap();
    assert!(r.closed);
    assert_eq!(
        states(r.journal.as_ref().unwrap()),
        [
            EntryState::Restored,
            EntryState::Restored,
            EntryState::Conflict
        ]
    );
    assert_eq!(procs.get(1), Some(Priority::Normal));
    assert_eq!(procs.qos[&(2, T0 + 2)], Qos::Default);
    assert_eq!(procs.qos[&(3, T0 + 3)], Qos::High, "never overwritten");
}

/// E8: a session opened by v0.1.0-alpha.2 (journal v1, priority only) can still
/// be restored; a v1 journal claiming an eco entry is refused; a tampered eco
/// entry (anything but default -> eco) is refused.
#[test]
fn v1_journals_stay_restorable_and_eco_entries_are_strict() {
    let (mut procs, mut store) = (Procs::new(&[1, 2]), Mem::default());
    apply(&[&item(1), &eco(2)], &mut store, &mut procs).unwrap();
    let v2 = store.data.clone().unwrap();
    assert!(v2.contains(r#""version":2"#), "{v2}");

    // Only the priority entry, written as v1.
    let (mut p1, mut s1) = (Procs::new(&[1]), Mem::default());
    apply(&[&item(1)], &mut s1, &mut p1).unwrap();
    s1.data = Some(s1.data.unwrap().replace(r#""version":2"#, r#""version":1"#));
    assert!(restore(&mut s1, &mut p1).unwrap().closed);
    assert_eq!(p1.get(1), Some(Priority::Normal));

    let as_v1 = v2.replace(r#""version":2"#, r#""version":1"#);
    assert!(matches!(
        journal_from_json(&as_v1),
        Err(JournalError::Corrupt(_))
    ));
    for (from, to) in [
        (r#""before":"default""#, r#""before":"high""#),
        (r#""expected":"eco""#, r#""expected":"high""#),
    ] {
        assert!(v2.contains(from), "{from}");
        let bad = v2.replace(from, to);
        assert!(
            matches!(journal_from_json(&bad), Err(JournalError::Corrupt(_))),
            "{to}"
        );
    }
}

/// VIB-8b: the per-user file journal never holds a service entry (those need
/// the admin-only machine journal), on save and on load.
#[test]
fn file_journal_refuses_service_entries() {
    let dir = std::env::temp_dir().join(format!("vb-kind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut store = FileStore::new(&dir);
    let (mut procs, mut mem) = (Procs::new(&[1]), Mem::default());
    let mut j = apply(&[&item(1)], &mut mem, &mut procs).unwrap();
    j.entries[0].action = Action::StopService;
    let (from, to) = Action::StopService.transition();
    (j.entries[0].before, j.entries[0].expected) = (from, to);
    assert!(matches!(store.save(&j), Err(JournalError::Corrupt(_))));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(store.path(), journal_to_json(&j)).unwrap();
    assert!(matches!(store.load(), Err(JournalError::Corrupt(_))));
    std::fs::remove_dir_all(&dir).unwrap();
}
