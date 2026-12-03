//! Real `SetPriorityClass` calls, but only on a throwaway child process this test
//! spawns itself (`ping` against loopback). No other process is ever touched.
#![cfg(windows)]

use std::process::{Child, Command, Stdio};
use vibebooster_core::{
    ActError, Action, Actuator, Decision, EntryState, FileStore, PlanItem, Priority, Source,
    Target, Win32Actuator, Win32Source, apply, restore,
};

struct Throwaway(Child);

impl Drop for Throwaway {
    fn drop(&mut self) {
        // Our own child only.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn() -> (Throwaway, Target) {
    use std::os::windows::process::CommandExt;
    // CI runners run tests below normal and children inherit that (T9), so ask
    // for normal explicitly.
    const NORMAL_PRIORITY_CLASS: u32 = 0x20;
    let child = Command::new("ping")
        .args(["-n", "60", "127.0.0.1"])
        .creation_flags(NORMAL_PRIORITY_CLASS)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ping");
    let pid = child.id();
    let child = Throwaway(child);
    let d = Win32Source::default().probe(pid).expect("probe own child");
    let path = d.path.expect("own child path");
    let target = Target {
        pid,
        created_filetime: d.created_filetime.expect("own child creation time"),
        name: path.rsplit('\\').next().unwrap().to_string(),
        path,
    };
    (child, target)
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("vb-act-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn lowers_and_restores_own_child_through_the_journal() {
    let (_child, t) = spawn();
    let mut act = Win32Actuator::default();
    assert_eq!(act.priority(&t), Ok(Priority::Normal));

    let item = PlanItem {
        rule_id: "test".into(),
        rule_reason: "test".into(),
        action: Action::LowerPriority,
        target: Some(t.clone()),
        decision: Decision::Propose {
            from: Priority::Normal,
            to: Priority::BelowNormal,
        },
    };
    let dir = temp_dir("apply");
    let mut store = FileStore::new(&dir);
    let j = apply(&[&item], &mut store, &mut act).unwrap();
    assert_eq!(j.entries[0].state, EntryState::Applied);
    assert_eq!(act.priority(&t), Ok(Priority::BelowNormal));

    let r = restore(&mut store, &mut act).unwrap();
    assert!(r.closed);
    assert_eq!(act.priority(&t), Ok(Priority::Normal));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn identity_mismatch_is_gone_and_writes_nothing() {
    let (_child, t) = spawn();
    let mut act = Win32Actuator::default();
    let mut wrong_time = t.clone();
    wrong_time.created_filetime += 1;
    let mut wrong_path = t.clone();
    wrong_path.path = r"C:\Windows\System32\notepad.exe".into();
    for bad in [&wrong_time, &wrong_path] {
        assert_eq!(act.priority(bad), Err(ActError::Gone));
        assert_eq!(
            act.set_priority(bad, Priority::Normal, Priority::BelowNormal),
            Err(ActError::Gone)
        );
    }
    assert_eq!(act.priority(&t), Ok(Priority::Normal));
}

#[test]
fn unexpected_current_priority_is_changed_and_writes_nothing() {
    let (_child, t) = spawn();
    let mut act = Win32Actuator::default();
    assert_eq!(
        act.set_priority(&t, Priority::BelowNormal, Priority::Normal),
        Err(ActError::Changed)
    );
    assert_eq!(act.priority(&t), Ok(Priority::Normal));
}

#[test]
fn never_raises_above_normal() {
    let (_child, t) = spawn();
    let mut act = Win32Actuator::default();
    for to in [Priority::AboveNormal, Priority::High, Priority::Realtime] {
        assert!(act.set_priority(&t, Priority::Normal, to).is_err());
    }
    assert_eq!(act.priority(&t), Ok(Priority::Normal));
}

#[test]
fn exited_child_is_gone() {
    let (mut child, t) = spawn();
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let mut act = Win32Actuator::default();
    assert_eq!(act.priority(&t), Err(ActError::Gone));
}
