//! Scanner logic against a scripted mock source. Runs on any OS; no system access.

use std::collections::HashMap;
use std::time::Duration;
use vibebooster_core::{
    Access, ApiError, CpuTimes, Memory, Priority, ProbeError, ProcessDetails, ProcessEntry,
    SelfCost, Service, ServiceState, Source, busy_percent, scan,
};

const LISTED_AT: u64 = 133_000_000_000_000_000; // FILETIME, 2022-06

#[derive(Default)]
struct Mock {
    times: Vec<Option<CpuTimes>>,
    slept: Vec<Duration>,
    memory: Memory,
    entries: Option<Result<Vec<ProcessEntry>, ApiError>>,
    probes: HashMap<u32, Result<ProcessDetails, ProbeError>>,
    services: Option<Result<Vec<Service>, ApiError>>,
    probed: Vec<u32>,
}

impl Source for Mock {
    fn now_filetime(&mut self) -> Option<u64> {
        Some(LISTED_AT)
    }
    fn system_times(&mut self) -> Option<CpuTimes> {
        self.times.remove(0)
    }
    fn sleep(&mut self, d: Duration) {
        self.slept.push(d);
    }
    fn memory(&mut self) -> Memory {
        self.memory.clone()
    }
    fn processes(&mut self) -> Result<Vec<ProcessEntry>, ApiError> {
        self.entries.take().unwrap_or(Ok(vec![]))
    }
    fn probe(&mut self, pid: u32) -> Result<ProcessDetails, ProbeError> {
        self.probed.push(pid);
        self.probes
            .remove(&pid)
            .unwrap_or(Err(ProbeError::Other(31)))
    }
    fn services(&mut self) -> Result<Vec<Service>, ApiError> {
        self.services.take().unwrap_or(Ok(vec![]))
    }
    fn self_cost(&mut self) -> SelfCost {
        SelfCost::default()
    }
    fn windows_dir(&mut self) -> Option<String> {
        Some(r"C:\Windows".into())
    }
}

fn entry(pid: u32, name: &str) -> ProcessEntry {
    ProcessEntry {
        pid,
        parent_pid: 4,
        name: name.into(),
        threads: 1,
    }
}

fn details(created: u64) -> ProcessDetails {
    ProcessDetails {
        created_filetime: Some(created),
        path: Some(r"C:\Tools\a.exe".into()),
        session_id: Some(1),
        private_bytes: Some(10 << 20),
        private_working_set_bytes: Some(4 << 20),
        working_set_bytes: Some(8 << 20),
        priority: Some(Priority::Normal),
        qos: None,
    }
}

fn cpu(idle: u64, kernel: u64, user: u64) -> Option<CpuTimes> {
    Some(CpuTimes { idle, kernel, user })
}

#[test]
fn access_outcomes_become_explicit_states_not_errors() {
    let mut m = Mock {
        times: vec![cpu(0, 0, 0), cpu(750, 1000, 1000)],
        entries: Some(Ok(vec![
            entry(0, "[System Process]"),
            entry(100, "ok.exe"),
            entry(200, "protected.exe"),
            entry(300, "gone.exe"),
            entry(400, "reused.exe"),
            entry(500, "weird.exe"),
        ])),
        ..Default::default()
    };
    m.probes.insert(100, Ok(details(LISTED_AT - 1)));
    m.probes.insert(200, Err(ProbeError::Denied));
    m.probes.insert(300, Err(ProbeError::Gone));
    // PID reused: the process now at 400 started after the list was taken.
    m.probes.insert(400, Ok(details(LISTED_AT + 1)));

    let s = scan(&mut m, Duration::from_millis(250)).expect("scan");
    let access: Vec<_> = s.processes.iter().map(|p| (p.pid, p.access)).collect();
    assert_eq!(
        access,
        [
            (0, Access::Unknown),
            (100, Access::Ok),
            (200, Access::Denied),
            (300, Access::Exited),
            (400, Access::Exited),
            (500, Access::Unknown),
        ]
    );
    // PID 0 is never opened.
    assert!(!m.probed.contains(&0));
    // Non-ok processes carry no stale details from another identity.
    for p in s.processes.iter().filter(|p| p.access != Access::Ok) {
        assert_eq!(p.details, ProcessDetails::default(), "pid {}", p.pid);
    }
    assert_eq!(s.processes[1].details, details(LISTED_AT - 1));
    assert_eq!(s.cpu.busy_percent, Some(62.5));
    assert_eq!(s.cpu.sample_interval_ms, 250);
    assert_eq!(m.slept, [Duration::from_millis(250)]);
}

#[test]
fn missing_metrics_are_unknown() {
    let mut m = Mock {
        times: vec![None, cpu(1, 1, 1)],
        services: Some(Err(ApiError {
            api: "OpenSCManagerW",
            code: 5,
        })),
        ..Default::default()
    };
    let s = scan(&mut m, Duration::from_millis(100)).expect("scan");
    assert_eq!(s.cpu.busy_percent, None);
    assert_eq!(s.memory, Memory::default());
    let j = s.to_json();
    assert!(j.contains(r#""busy_percent":null"#), "{j}");
    assert!(j.contains(r#""available_physical_bytes":null"#), "{j}");
    assert!(
        j.contains(r#""services":{"status":"unavailable","api":"OpenSCManagerW","error_code":5}"#),
        "{j}"
    );
}

#[test]
fn enumeration_failure_is_reported() {
    let mut m = Mock {
        times: vec![None, None],
        entries: Some(Err(ApiError {
            api: "CreateToolhelp32Snapshot",
            code: 8,
        })),
        ..Default::default()
    };
    let e = scan(&mut m, Duration::from_millis(100)).unwrap_err();
    assert_eq!(
        e.to_string(),
        "CreateToolhelp32Snapshot failed (Win32 error 8)"
    );
}

#[test]
fn json_units_and_identity_fields() {
    let mut m = Mock {
        times: vec![cpu(0, 0, 0), cpu(0, 10, 0)],
        memory: Memory {
            total_physical_bytes: Some(16 << 30),
            ..Default::default()
        },
        entries: Some(Ok(vec![entry(100, "a \"q\".exe")])),
        services: Some(Ok(vec![Service {
            name: "Svc".into(),
            display_name: "Some Service".into(),
            state: ServiceState::Running,
            pid: Some(42),
            shared_process: true,
        }])),
        ..Default::default()
    };
    m.probes.insert(100, Ok(details(LISTED_AT - 1)));
    let j = scan(&mut m, Duration::from_millis(100)).unwrap().to_json();
    assert!(j.starts_with(r#"{"schema_version":1,"#), "{j}");
    assert!(j.contains(r#""total_physical_bytes":17179869184"#), "{j}");
    assert!(j.contains(r#""busy_percent":100.0"#), "{j}");
    // FILETIME as string to survive JS number precision.
    assert!(
        j.contains(r#""created_filetime":"132999999999999999""#),
        "{j}"
    );
    assert!(j.contains(r#""path":"C:\\Tools\\a.exe""#), "{j}");
    assert!(j.contains(r#""name":"a \"q\".exe""#), "{j}");
    assert!(j.contains(r#""private_bytes":10485760"#), "{j}");
    assert!(j.contains(
        r#"{"name":"Svc","display_name":"Some Service","state":"running","pid":42,"shared_process":true}"#
    ));
    // taken_at derives from the same FILETIME clock: (LISTED_AT - epoch) / 10_000.
    assert!(j.contains(r#""taken_at_unix_ms":1655526400000"#), "{j}");
}

#[test]
fn busy_percent_rejects_impossible_samples() {
    let a = CpuTimes {
        idle: 10,
        kernel: 20,
        user: 20,
    };
    assert_eq!(busy_percent(a, a), None); // no time elapsed
    let back = CpuTimes { kernel: 10, ..a };
    assert_eq!(busy_percent(a, back), None); // counter went backwards
    let more_idle_than_total = CpuTimes {
        idle: 100,
        kernel: 21,
        user: 20,
    };
    assert_eq!(busy_percent(a, more_idle_than_total), None);
}

#[test]
fn service_state_mapping() {
    assert_eq!(ServiceState::from_raw(4), ServiceState::Running);
    assert_eq!(ServiceState::from_raw(1).as_str(), "stopped");
    assert_eq!(ServiceState::from_raw(99).as_str(), "unknown");
}
