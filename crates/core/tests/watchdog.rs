//! Memory Watchdog on fixtures. No system access.

mod common;

use common::{A, SELF_PID};
use vibebooster_core::{Memory, PressureLevel, watch};

const MIN: u64 = 60 * 10_000_000; // one minute in FILETIME ticks
const T0_MS: u64 = 1_655_526_400_000; // common::T0 as Unix ms

fn mem(total: u64, avail: u64, commit: u64, limit: u64) -> Memory {
    Memory {
        total_physical_bytes: Some(total),
        available_physical_bytes: Some(avail),
        commit_total_bytes: Some(commit),
        commit_limit_bytes: Some(limit),
        ..Memory::default()
    }
}

#[test]
fn pressure_uses_commit_and_available_never_cache() {
    let mut s = common::snapshot(&[]);
    s.memory = mem(100, 50, 50, 100);
    s.memory.system_cache_bytes = Some(95); // big cache alone is not pressure
    assert_eq!(watch(&s).pressure.level, PressureLevel::Normal);

    s.memory = mem(100, 50, 90, 100);
    assert_eq!(watch(&s).pressure.level, PressureLevel::High);

    s.memory = mem(100, 9, 10, 100);
    assert_eq!(watch(&s).pressure.level, PressureLevel::High);

    s.memory = Memory::default();
    let p = watch(&s).pressure;
    assert_eq!(p.level, PressureLevel::Unknown);
    assert_eq!(p.commit_percent, None);
}

#[test]
fn orphan_candidates_are_old_runtimes_without_a_parent_in_our_session() {
    let now = 60 * MIN; // scan taken one hour after T0
    let mut s = common::snapshot(&[
        (
            SELF_PID,
            1,
            "vibebooster.exe",
            r"C:\vb\vibebooster.exe",
            1,
            now,
            A,
        ),
        (10, 0, "pwsh.exe", r"C:\pwsh.exe", 1, 0, A),
        (11, 10, "node.exe", r"C:\node.exe", 1, MIN, A), // parent alive
        (20, 999, "node.exe", r"C:\node.exe", 1, MIN, A), // parent gone, 59 min
        (21, 999, "python.exe", r"C:\py.exe", 1, 55 * MIN, A), // only 5 min old
        (22, 999, "notepad.exe", r"C:\n.exe", 1, MIN, A), // not a runtime
        (23, 999, "node.exe", r"C:\node.exe", 2, MIN, A), // other session
        (30, 0, "new.exe", r"C:\new.exe", 1, 30 * MIN, A), // PID 30 reused...
        (31, 30, "node.exe", r"C:\node.exe", 1, 2 * MIN, A), // ...after its child
    ]);
    s.taken_at_unix_ms = Some(T0_MS + now / 10_000);
    s.processes[3].details.private_bytes = Some(500 << 20);

    let o = watch(&s).orphans.unwrap();
    let pids: Vec<u32> = o.iter().map(|c| c.pid).collect();
    assert_eq!(pids, [20, 31], "largest private bytes first");
    assert_eq!(o[0].age_secs, 59 * 60);

    s.taken_at_unix_ms = None;
    assert_eq!(watch(&s).orphans, None, "no scan time: not evaluated");
}
