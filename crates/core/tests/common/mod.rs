//! Shared fixtures: a typical agent workspace snapshot. No system access.
#![allow(dead_code)]

use vibebooster_core::{
    Access, Cpu, Memory, Priority, Process, ProcessDetails, SelfCost, Snapshot,
};

pub const SELF_PID: u32 = 9000;
pub const T0: u64 = 133_000_000_000_000_000;

/// (pid, parent, name, path, session, created offset, access)
pub type Row = (u32, u32, &'static str, &'static str, u32, u64, Access);

pub fn proc(r: Row) -> Process {
    let (pid, parent_pid, name, path, session, created, access) = r;
    let details = if access == Access::Ok {
        ProcessDetails {
            created_filetime: Some(T0 + created),
            path: Some(path.into()),
            session_id: Some(session),
            private_bytes: Some(1 << 20),
            private_working_set_bytes: Some(1 << 20),
            working_set_bytes: Some(2 << 20),
            priority: Some(Priority::Normal),
            qos: Some(vibebooster_core::Qos::Default),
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

pub fn snapshot(rows: &[Row]) -> Snapshot {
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
        service_configs: Vec::new(),
        scanner_cost: SelfCost::default(),
    }
}

pub use Access::{Denied, Ok as A};

/// Orca hosting Claude Code (with a dev server and a Playwright browser), Codex,
/// plus Docker, a service host, an unrelated user app and an unreadable process.
pub fn workspace() -> Vec<Row> {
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
