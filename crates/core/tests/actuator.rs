//! Real `SetPriorityClass` calls, but only on a throwaway child process this test
//! spawns itself (`ping` against loopback). No other process is ever touched.
#![cfg(windows)]

use std::process::{Child, Command, Stdio};
use vibebooster_core::{
    ActError, Action, Actuator, Decision, EntryState, FileStore, PlanItem, Priority, Qos, Setting,
    Source, Target, Win32Actuator, Win32Source, apply, restore,
};

fn prio(a: &mut Win32Actuator, t: &Target) -> Result<Priority, ActError> {
    match a.read(t, Action::LowerPriority)? {
        Setting::Priority(p) => Ok(p),
        s => panic!("not a priority: {s:?}"),
    }
}

fn set_prio(
    a: &mut Win32Actuator,
    t: &Target,
    from: Priority,
    to: Priority,
) -> Result<(), ActError> {
    a.write(t, Setting::Priority(from), Setting::Priority(to))
}

fn qos(a: &mut Win32Actuator, t: &Target) -> Result<Setting, ActError> {
    a.read(t, Action::Eco)
}

struct Throwaway(Child);

impl Drop for Throwaway {
    fn drop(&mut self) {
        // Our own child only.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn() -> (Throwaway, Target) {
    spawn_cmd("ping", &["-n", "60", "127.0.0.1"])
}

fn spawn_cmd(exe: &str, args: &[&str]) -> (Throwaway, Target) {
    use std::os::windows::process::CommandExt;
    // CI runners run tests below normal and children inherit that (T9), so ask
    // for normal explicitly.
    const NORMAL_PRIORITY_CLASS: u32 = 0x20;
    let child = Command::new(exe)
        .args(args)
        .creation_flags(NORMAL_PRIORITY_CLASS)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn test child");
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
    assert_eq!(prio(&mut act, &t), Ok(Priority::Normal));

    let item = PlanItem {
        rule_id: "test".into(),
        rule_reason: "test".into(),
        action: Action::LowerPriority,
        target: Some(t.clone()),
        decision: Decision::Propose {
            from: Setting::Priority(Priority::Normal),
            to: Setting::Priority(Priority::BelowNormal),
        },
    };
    let dir = temp_dir("apply");
    let mut store = FileStore::new(&dir);
    let j = apply(&[&item], &mut store, &mut act).unwrap();
    assert_eq!(j.entries[0].state, EntryState::Applied);
    assert_eq!(prio(&mut act, &t), Ok(Priority::BelowNormal));

    let r = restore(&mut store, &mut act).unwrap();
    assert!(r.closed);
    assert_eq!(prio(&mut act, &t), Ok(Priority::Normal));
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
        assert_eq!(prio(&mut act, bad), Err(ActError::Gone));
        assert_eq!(
            set_prio(&mut act, bad, Priority::Normal, Priority::BelowNormal),
            Err(ActError::Gone)
        );
    }
    assert_eq!(prio(&mut act, &t), Ok(Priority::Normal));
}

#[test]
fn unexpected_current_priority_is_changed_and_writes_nothing() {
    let (_child, t) = spawn();
    let mut act = Win32Actuator::default();
    assert_eq!(
        set_prio(&mut act, &t, Priority::BelowNormal, Priority::Normal),
        Err(ActError::Changed)
    );
    assert_eq!(prio(&mut act, &t), Ok(Priority::Normal));
}

#[test]
fn never_raises_above_normal() {
    let (_child, t) = spawn();
    let mut act = Win32Actuator::default();
    for to in [Priority::AboveNormal, Priority::High, Priority::Realtime] {
        assert!(set_prio(&mut act, &t, Priority::Normal, to).is_err());
    }
    assert_eq!(prio(&mut act, &t), Ok(Priority::Normal));
}

#[test]
fn exited_child_is_gone() {
    let (mut child, t) = spawn();
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let mut act = Win32Actuator::default();
    assert_eq!(prio(&mut act, &t), Err(ActError::Gone));
}

// ---------- EcoQoS (VIB-8c) ----------

fn eco_item(t: &Target) -> PlanItem {
    PlanItem {
        rule_id: "eco".into(),
        rule_reason: "test".into(),
        action: Action::Eco,
        target: Some(t.clone()),
        decision: Decision::Propose {
            from: Setting::Qos(Qos::Default),
            to: Setting::Qos(Qos::Eco),
        },
    }
}

#[test]
fn eco_applies_and_restores_own_child_through_the_journal() {
    let (_child, t) = spawn();
    let mut act = Win32Actuator::default();
    assert_eq!(qos(&mut act, &t), Ok(Setting::Qos(Qos::Default)));
    let dir = temp_dir("eco");
    let mut store = FileStore::new(&dir);
    let j = apply(&[&eco_item(&t)], &mut store, &mut act).unwrap();
    assert_eq!(j.entries[0].state, EntryState::Applied);
    assert_eq!(qos(&mut act, &t), Ok(Setting::Qos(Qos::Eco)));
    assert_eq!(
        prio(&mut act, &t),
        Ok(Priority::Normal),
        "eco leaves priority alone"
    );
    assert!(restore(&mut store, &mut act).unwrap().closed);
    assert_eq!(qos(&mut act, &t), Ok(Setting::Qos(Qos::Default)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn eco_never_forces_high_and_detects_changes() {
    let (_child, t) = spawn();
    let mut act = Win32Actuator::default();
    let (d, e, h) = (
        Setting::Qos(Qos::Default),
        Setting::Qos(Qos::Eco),
        Setting::Qos(Qos::High),
    );
    assert!(act.write(&t, d, h).is_err(), "forcing high is refused");
    assert_eq!(
        act.write(&t, e, d),
        Err(ActError::Changed),
        "current is default, not eco"
    );
    assert!(
        act.write(&t, d, Setting::Priority(Priority::BelowNormal))
            .is_err(),
        "kind mismatch is refused"
    );
    assert_eq!(qos(&mut act, &t), Ok(d));
}

/// E6: does a child started by an EcoQoS process inherit it? Recorded, not
/// assumed. The grandchild ping exits on its own (~5 s); nothing is killed.
#[test]
fn eco_inheritance_by_children() {
    // cmd waits ~2 s (first ping), then starts the second ping as its child.
    let (_cmd, t) = spawn_cmd(
        "cmd",
        &["/c", "ping -n 3 127.0.0.1 >nul & ping -n 6 127.0.0.1 >nul"],
    );
    let mut act = Win32Actuator::default();
    act.write(&t, Setting::Qos(Qos::Default), Setting::Qos(Qos::Eco))
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(3500));
    let mut src = Win32Source::default();
    let kids: Vec<u32> = src
        .processes()
        .unwrap()
        .into_iter()
        .filter(|p| p.parent_pid == t.pid && p.name.eq_ignore_ascii_case("ping.exe"))
        .map(|p| p.pid)
        .collect();
    assert!(!kids.is_empty(), "second ping not started");
    let child_qos: Vec<Option<Qos>> = kids
        .iter()
        .map(|&k| src.probe(k).ok().and_then(|d| d.qos))
        .collect();
    println!("E6: parent eco, children qos = {child_qos:?}");
    // Observed on Windows 11 build 26300 (2026-12-04): not inherited. If a
    // Windows update changes this, the T9-style report must cover eco too.
    assert!(
        child_qos.iter().all(|q| *q == Some(Qos::Default)),
        "{child_qos:?}"
    );
}
