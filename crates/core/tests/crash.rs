//! Threat model section 5 item 3 / decision D6: kill a real process at random
//! points during `apply` and `restore`, then check that a fresh `restore` brings
//! every target back to normal. Runs on the GitHub Windows runner (a disposable
//! VM) and locally. Targets are `ping 127.0.0.1` children spawned by this test;
//! no other process is touched.
//!
//! The process that gets killed is this same test binary, re-run with
//! `--ignored --exact harness` and `VB_HARNESS=apply|restore`.
#![cfg(windows)]

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use vibebooster_core::{
    ActError, Action, Actuator, Decision, FileStore, Journal, JournalError, PlanItem, Priority,
    Qos, SessionLock, Setting, Source, Store, Target, Win32Actuator, Win32Source, apply, restore,
};

/// True if the target is in neither its original priority nor its original QoS.
fn touched(act: &mut Win32Actuator, t: &Target) -> bool {
    act.read(t, Action::LowerPriority) != Ok(Setting::Priority(Priority::Normal))
        || act.read(t, Action::Eco) != Ok(Setting::Qos(Qos::Default))
}

const RUNS: u64 = 25; // per phase: 25 kills during apply + 25 during restore
const TARGETS: usize = 3;

/// Small xorshift: reproducible "random" delays without a dependency.
struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Sleeps before every journal write and every process call, so a kill can
/// land between any two steps.
struct Slow<T> {
    inner: T,
    rng: Rng,
}
impl<T> Slow<T> {
    fn nap(&mut self) {
        std::thread::sleep(Duration::from_millis(self.rng.below(15)));
    }
}
impl<S: Store> Store for Slow<S> {
    fn load(&mut self) -> Result<Option<Journal>, JournalError> {
        self.inner.load()
    }
    fn save(&mut self, j: &Journal) -> Result<(), JournalError> {
        self.nap();
        self.inner.save(j)
    }
    fn clear(&mut self) -> Result<(), JournalError> {
        self.nap();
        self.inner.clear()
    }
}
impl<A: Actuator> Actuator for Slow<A> {
    fn read(&mut self, t: &Target, action: Action) -> Result<Setting, ActError> {
        self.nap();
        self.inner.read(t, action)
    }
    fn write(&mut self, t: &Target, from: Setting, to: Setting) -> Result<(), ActError> {
        self.nap();
        self.inner.write(t, from, to)
    }
}

struct Pings(Vec<Child>);
impl Drop for Pings {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_targets() -> (Pings, Vec<Target>) {
    const NORMAL_PRIORITY_CLASS: u32 = 0x20; // runners run tests below normal
    let mut kids = Pings(Vec::new());
    let mut targets = Vec::new();
    for _ in 0..TARGETS {
        let c = Command::new("ping")
            .args(["-n", "120", "127.0.0.1"])
            .creation_flags(NORMAL_PRIORITY_CLASS)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ping");
        let d = Win32Source::default()
            .probe(c.id())
            .expect("probe own child");
        let path = d.path.expect("path");
        targets.push(Target {
            pid: c.id(),
            created_filetime: d.created_filetime.expect("created"),
            name: path.rsplit('\\').next().unwrap().into(),
            path,
        });
        kids.0.push(c);
    }
    (kids, targets)
}

fn encode(ts: &[Target]) -> String {
    ts.iter()
        .map(|t| format!("{}|{}|{}", t.pid, t.created_filetime, t.path))
        .collect::<Vec<_>>()
        .join(";")
}

fn decode(s: &str) -> Vec<Target> {
    s.split(';')
        .map(|t| {
            let mut f = t.splitn(3, '|');
            let pid = f.next().unwrap().parse().unwrap();
            let created_filetime = f.next().unwrap().parse().unwrap();
            let path: String = f.next().unwrap().into();
            Target {
                pid,
                created_filetime,
                name: path.rsplit('\\').next().unwrap().into(),
                path,
            }
        })
        .collect()
}

/// Mixed session: the middle target gets EcoQoS, the others lower priority.
fn items(ts: &[Target]) -> Vec<PlanItem> {
    ts.iter()
        .enumerate()
        .map(|(i, t)| {
            let action = if i == 1 {
                Action::Eco
            } else {
                Action::LowerPriority
            };
            let (from, to) = action.transition();
            PlanItem {
                rule_id: format!("crash-{}", t.pid),
                rule_reason: "crash test".into(),
                action,
                target: Some(t.clone()),
                decision: Decision::Propose { from, to },
            }
        })
        .collect()
}

/// Entry point of the process that gets killed. Does nothing in a normal run.
#[test]
#[ignore = "run only as a child of the crash tests"]
fn harness() {
    let Ok(mode) = std::env::var("VB_HARNESS") else {
        return;
    };
    let dir = PathBuf::from(std::env::var("VB_DIR").unwrap());
    let seed: u64 = std::env::var("VB_SEED").unwrap().parse().unwrap();
    let _lock = SessionLock::acquire(&dir).unwrap();
    let mut store = Slow {
        inner: FileStore::new(&dir),
        rng: Rng(seed),
    };
    let mut act = Slow {
        inner: Win32Actuator::default(),
        rng: Rng(seed ^ 0x9e37_79b9),
    };
    match mode.as_str() {
        "apply" => {
            let its = items(&decode(&std::env::var("VB_TARGETS").unwrap()));
            let refs: Vec<&PlanItem> = its.iter().collect();
            apply(&refs, &mut store, &mut act).unwrap();
        }
        "restore" => {
            restore(&mut store, &mut act).unwrap();
        }
        _ => unreachable!(),
    }
}

/// Runs the harness and kills it after a random delay (it may also finish first).
fn run_and_kill(mode: &str, dir: &Path, ts: &[Target], seed: u64) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "harness",
            "--test-threads=1",
            "--quiet",
        ])
        .env("VB_HARNESS", mode)
        .env("VB_DIR", dir)
        .env("VB_SEED", seed.to_string())
        .env("VB_TARGETS", encode(ts))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn harness");
    // Process start-up is part of the window on purpose: some kills land before
    // the first write, some in the middle, some after the end.
    std::thread::sleep(Duration::from_millis(Rng(seed).below(250)));
    let _ = child.kill(); // TerminateProcess: no cleanup runs, like a crash
    child.wait().unwrap();
}

/// Where the kill landed: real priorities and journal entry states.
/// Returns (label, landed mid-way).
fn kill_point(dir: &Path, ts: &[Target]) -> (String, bool) {
    let mut act = Win32Actuator::default();
    let lowered = ts.iter().filter(|t| touched(&mut act, t)).count();
    let journal = match FileStore::new(dir).load() {
        Ok(None) => "none".to_string(),
        Ok(Some(j)) => {
            let mut s: Vec<&str> = j.entries.iter().map(|e| e.state.as_str()).collect();
            s.sort_unstable();
            format!("[{}]", s.join(","))
        }
        Err(e) => format!("unreadable: {e}"),
    };
    let mid = (lowered > 0 && lowered < ts.len()) || journal.contains("pending");
    (
        format!("changed {lowered}/{}, journal {journal}", ts.len()),
        mid,
    )
}

fn report(phase: &str, points: &[(String, bool)]) {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for (p, _) in points {
        match counts.iter_mut().find(|(k, _)| k == p) {
            Some((_, n)) => *n += 1,
            None => counts.push((p, 1)),
        }
    }
    counts.sort();
    eprintln!("kill points during {phase}:");
    for (k, n) in &counts {
        eprintln!("  {n:>3}x  {k}");
    }
    let mid = points.iter().filter(|(_, m)| *m).count();
    eprintln!("  mid-way kills: {mid}/{}", points.len());
    // The test is only meaningful if kills really land between steps.
    assert!(mid >= 3, "only {mid} kills landed mid-way during {phase}");
}

fn assert_all_normal_after_restore(dir: &Path, ts: &[Target], seed: u64) {
    // The killed process held the lock; the OS must have released it.
    let _lock = SessionLock::acquire(dir).unwrap_or_else(|e| panic!("seed {seed}: lock: {e}"));
    let mut act = Win32Actuator::default();
    let r = restore(&mut FileStore::new(dir), &mut act)
        .unwrap_or_else(|e| panic!("seed {seed}: restore failed: {e}"));
    assert!(r.closed, "seed {seed}: session left open: {:?}", r.journal);
    for t in ts {
        assert!(
            !touched(&mut act, t),
            "seed {seed}: PID {} not back to normal priority and default QoS",
            t.pid
        );
    }
    assert!(FileStore::new(dir).load().unwrap().is_none(), "seed {seed}");
}

fn temp_dir(tag: &str, i: u64) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vb-crash-{tag}-{}-{i}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn killed_during_apply_then_restore_returns_all_to_normal() {
    let mut points = Vec::new();
    for i in 0..RUNS {
        let seed = 0x5eed_0000 + i;
        let (_kids, ts) = spawn_targets();
        let dir = temp_dir("apply", i);
        run_and_kill("apply", &dir, &ts, seed);
        points.push(kill_point(&dir, &ts));
        assert_all_normal_after_restore(&dir, &ts, seed);
        let _ = std::fs::remove_dir_all(&dir);
    }
    report("apply", &points);
}

#[test]
fn killed_during_restore_then_restore_returns_all_to_normal() {
    let mut points = Vec::new();
    for i in 0..RUNS {
        let seed = 0x0dd5_0000 + i;
        let (_kids, ts) = spawn_targets();
        let dir = temp_dir("restore", i);
        let its = items(&ts);
        let refs: Vec<&PlanItem> = its.iter().collect();
        let j = apply(
            &refs,
            &mut FileStore::new(&dir),
            &mut Win32Actuator::default(),
        )
        .unwrap();
        assert!(j.is_open(), "seed {seed}: nothing applied");
        run_and_kill("restore", &dir, &ts, seed);
        points.push(kill_point(&dir, &ts));
        assert_all_normal_after_restore(&dir, &ts, seed);
        let _ = std::fs::remove_dir_all(&dir);
    }
    report("restore", &points);
}
