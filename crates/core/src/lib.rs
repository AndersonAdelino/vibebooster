//! VibeBooster core: system scanner, Protection Engine, planner, journal and
//! the read-only Memory Watchdog.
//!
//! The only code that changes system state is the experimental `Win32Actuator`
//! (process priority, used through the journal after user consent). Every field that could not be read
//! (access denied, unsupported build, API failure) is `None` and serialized as
//! `null` ("unknown"); it is never guessed or defaulted to zero.

mod journal;
mod json;
mod planner;
#[cfg(windows)]
mod platform;
mod protection;
mod rules;
#[cfg(windows)]
mod services;
mod watchdog;

use std::time::{Duration, Instant};

pub use journal::{
    ActError, Actuator, Entry, EntryState, FileStore, JOURNAL_VERSION, Journal, JournalError,
    RestoreReport, SessionLock, SessionState, Status, Store, apply, journal_from_json,
    journal_to_json, recover, restore, status,
};
pub use planner::{Decision, Plan, PlanItem, Skip, Target, plan, revalidate};
#[cfg(windows)]
pub use platform::{Win32Actuator, Win32Source, add_service_configs};
pub use protection::{Category, ProtectionSet, Reason, Verdict, protect};
pub use rules::{Action, RULES_SCHEMA_VERSION, Rule, RulesError, load_rules, parse_rules};
#[cfg(windows)]
pub use services::{HelperLock, RegistryStore, ServiceActuator, is_elevated, launch_elevated};
pub use watchdog::{
    AVAILABLE_LOW_PERCENT, COMMIT_HIGH_PERCENT, ORPHAN_MIN_AGE_SECS, OrphanCandidate, Pressure,
    PressureLevel, WatchReport, watch,
};

/// Bumped on any breaking change to the JSON output.
pub const SCHEMA_VERSION: u32 = 1;

/// FILETIME ticks (100 ns) between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub schema_version: u32,
    pub scanner_version: &'static str,
    pub taken_at_unix_ms: Option<u64>,
    pub scan_duration_ms: u64,
    /// PID of the scanning process (VibeBooster itself).
    pub scanner_pid: u32,
    /// `GetSystemWindowsDirectoryW`, e.g. `C:\Windows`.
    pub windows_dir: Option<String>,
    pub memory: Memory,
    pub cpu: Cpu,
    pub processes: Vec<Process>,
    pub services: Result<Vec<Service>, ApiError>,
    /// Configuration of services named by `stop_service` rules only (filled by
    /// the caller after the scan; empty otherwise). Missing = unreadable.
    pub service_configs: Vec<ServiceConfig>,
    /// Cost of the scanner process itself, measured at the end of the scan.
    pub scanner_cost: SelfCost,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Memory {
    pub total_physical_bytes: Option<u64>,
    pub available_physical_bytes: Option<u64>,
    pub commit_total_bytes: Option<u64>,
    pub commit_limit_bytes: Option<u64>,
    pub commit_peak_bytes: Option<u64>,
    /// Reusable file cache; not memory pressure.
    pub system_cache_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cpu {
    /// System-wide busy time over the sample window, 0.0..=100.0.
    pub busy_percent: Option<f64>,
    pub sample_interval_ms: u64,
}

/// Raw `GetSystemTimes` values in 100 ns ticks. `kernel` includes `idle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
}

/// Whether the process could be opened with `PROCESS_QUERY_LIMITED_INFORMATION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Ok,
    Denied,
    /// Exited (or its PID was reused) between enumeration and query.
    Exited,
    /// Not queryable (PID 0) or failed with an unexpected error.
    Unknown,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Process {
    pub pid: u32,
    pub parent_pid: u32,
    /// Executable file name from the Tool Help snapshot (no path).
    pub name: String,
    pub threads: u32,
    pub access: Access,
    pub details: ProcessDetails,
}

/// Per-process fields that need an open handle. All `None` when not accessible.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProcessDetails {
    /// Creation time as FILETIME (100 ns since 1601). With the PID it identifies the process.
    pub created_filetime: Option<u64>,
    pub path: Option<String>,
    pub session_id: Option<u32>,
    /// Commit charge (`PrivateUsage`).
    pub private_bytes: Option<u64>,
    /// Requires Windows 10/11 22H2 with the 2023-09 update; `None` before that.
    pub private_working_set_bytes: Option<u64>,
    pub working_set_bytes: Option<u64>,
    /// Current priority class (`GetPriorityClass`).
    pub priority: Option<Priority>,
    /// Execution-speed power throttling (`GetProcessInformation`).
    pub qos: Option<Qos>,
}

/// Process priority class. Raw values are the documented `*_PRIORITY_CLASS` constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

impl Priority {
    pub fn from_raw(v: u32) -> Option<Self> {
        Some(match v {
            0x40 => Self::Idle,
            0x4000 => Self::BelowNormal,
            0x20 => Self::Normal,
            0x8000 => Self::AboveNormal,
            0x80 => Self::High,
            0x100 => Self::Realtime,
            _ => return None,
        })
    }

    pub fn raw(self) -> u32 {
        match self {
            Self::Idle => 0x40,
            Self::BelowNormal => 0x4000,
            Self::Normal => 0x20,
            Self::AboveNormal => 0x8000,
            Self::High => 0x80,
            Self::Realtime => 0x100,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::BelowNormal => "below_normal",
            Self::Normal => "normal",
            Self::AboveNormal => "above_normal",
            Self::High => "high",
            Self::Realtime => "realtime",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Idle,
            Self::BelowNormal,
            Self::Normal,
            Self::AboveNormal,
            Self::High,
            Self::Realtime,
        ]
        .into_iter()
        .find(|p| p.as_str() == s)
    }
}

/// Execution-speed power throttling of a process (EcoQoS), from
/// `PROCESS_POWER_THROTTLING_STATE`: control bit off = `Default`; control on and
/// state on = `Eco`; control on and state off = `High`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qos {
    /// Windows decides with its own heuristics.
    Default,
    /// Forced EcoQoS.
    Eco,
    /// Forced off: full speed requested.
    High,
}

impl Qos {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Eco => "eco",
            Self::High => "high",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Default, Self::Eco, Self::High]
            .into_iter()
            .find(|q| q.as_str() == s)
    }
}

/// A value an action reads and writes. The action decides which kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    Priority(Priority),
    Qos(Qos),
    Service(ServiceState),
}

impl Setting {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Priority(p) => p.as_str(),
            Self::Qos(q) => q.as_str(),
            Self::Service(s) => s.as_str(),
        }
    }
}

/// Raw Tool Help entry, before per-process queries.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub threads: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    Denied,
    Gone,
    Other(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    Unknown(u32),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Service {
    pub name: String,
    pub display_name: String,
    pub state: ServiceState,
    /// Host process; `None` when not running.
    pub pid: Option<u32>,
    /// Runs inside a shared host (e.g. svchost) with other services.
    pub shared_process: bool,
}

/// Startup type (`QUERY_SERVICE_CONFIGW::dwStartType`). Read only: VibeBooster
/// never changes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartType {
    Boot,
    System,
    Auto,
    Demand,
    Disabled,
    Unknown(u32),
}

impl StartType {
    pub fn from_raw(v: u32) -> Self {
        match v {
            0 => Self::Boot,
            1 => Self::System,
            2 => Self::Auto,
            3 => Self::Demand,
            4 => Self::Disabled,
            other => Self::Unknown(other),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::System => "system",
            Self::Auto => "auto",
            Self::Demand => "demand",
            Self::Disabled => "disabled",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Read-only configuration of one service named by a `stop_service` rule.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceConfig {
    pub name: String,
    /// Executable from the image path (quotes and arguments removed). `None`
    /// when it is not an absolute path VibeBooster can compare.
    pub binary_path: Option<String>,
    pub start_type: StartType,
    /// `SERVICE_WIN32_OWN_PROCESS` (never a shared host such as svchost).
    pub own_process: bool,
    /// Running services that depend on this one; `None` if unreadable.
    pub running_dependents: Option<u32>,
}

/// Executable path from a service image path such as `"C:\A B\x.exe" -k`
/// or `C:\x.exe /run`. `%SystemRoot%` / `\SystemRoot\` prefixes are expanded
/// with `windows_dir`. Returns `None` if the result is not `X:\...\*.exe`.
pub fn service_exe(image_path: &str, windows_dir: Option<&str>) -> Option<String> {
    let s = image_path.trim();
    let exe = if let Some(rest) = s.strip_prefix('"') {
        rest.split('"').next()?.to_string()
    } else {
        let lower = s.to_ascii_lowercase();
        let end = lower.find(".exe")? + 4;
        s[..end].to_string()
    };
    let exe = {
        let lower = exe.to_ascii_lowercase();
        let prefix = ["%systemroot%\\", "\\systemroot\\"]
            .into_iter()
            .find(|p| lower.starts_with(p));
        match (prefix, windows_dir) {
            (Some(p), Some(w)) => format!("{}\\{}", w.trim_end_matches('\\'), &exe[p.len()..]),
            (Some(_), None) => return None,
            (None, _) => exe,
        }
    };
    let b = exe.as_bytes();
    let absolute = b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\";
    (absolute && exe.to_ascii_lowercase().ends_with(".exe")).then_some(exe)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SelfCost {
    pub cpu_time_ms: Option<u64>,
    pub private_bytes: Option<u64>,
    pub private_working_set_bytes: Option<u64>,
    pub peak_working_set_bytes: Option<u64>,
}

/// A failed Win32 call: API name and `GetLastError` code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub api: &'static str,
    pub code: u32,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed (Win32 error {})", self.api, self.code)
    }
}

impl std::error::Error for ApiError {}

/// Read-only data source. Implemented by [`Win32Source`] and by test mocks.
pub trait Source {
    fn now_filetime(&mut self) -> Option<u64>;
    fn system_times(&mut self) -> Option<CpuTimes>;
    fn sleep(&mut self, d: Duration);
    fn memory(&mut self) -> Memory;
    fn processes(&mut self) -> Result<Vec<ProcessEntry>, ApiError>;
    fn probe(&mut self, pid: u32) -> Result<ProcessDetails, ProbeError>;
    fn services(&mut self) -> Result<Vec<Service>, ApiError>;
    fn self_cost(&mut self) -> SelfCost;
    fn windows_dir(&mut self) -> Option<String>;
}

/// Takes one read-only snapshot. Only failure to enumerate processes at all is fatal;
/// per-process and per-subsystem failures become unknown fields.
pub fn scan<S: Source>(src: &mut S, cpu_interval: Duration) -> Result<Snapshot, ApiError> {
    let started = Instant::now();
    // CPU first, while this process is idle, so our own enumeration work doesn't skew it.
    let t0 = src.system_times();
    src.sleep(cpu_interval);
    let t1 = src.system_times();
    let cpu = Cpu {
        busy_percent: t0.zip(t1).and_then(|(a, b)| busy_percent(a, b)),
        sample_interval_ms: cpu_interval.as_millis() as u64,
    };

    let memory = src.memory();
    let entries = src.processes()?;
    let listed_at = src.now_filetime();
    let processes = entries
        .into_iter()
        .map(|e| probe(src, e, listed_at))
        .collect();
    let services = src.services();
    let windows_dir = src.windows_dir();
    let scanner_cost = src.self_cost();

    Ok(Snapshot {
        schema_version: SCHEMA_VERSION,
        scanner_version: env!("CARGO_PKG_VERSION"),
        taken_at_unix_ms: listed_at
            .and_then(|ft| ft.checked_sub(FILETIME_UNIX_EPOCH))
            .map(|t| t / 10_000),
        scan_duration_ms: started.elapsed().as_millis() as u64,
        scanner_pid: std::process::id(),
        windows_dir,
        memory,
        cpu,
        processes,
        services,
        service_configs: Vec::new(),
        scanner_cost,
    })
}

fn probe<S: Source>(src: &mut S, e: ProcessEntry, listed_at: Option<u64>) -> Process {
    let (access, details) = if e.pid == 0 {
        // System Idle Process: pseudo-process, cannot be opened.
        (Access::Unknown, ProcessDetails::default())
    } else {
        match src.probe(e.pid) {
            // Created after the list was taken: the PID now belongs to another process.
            Ok(d) if matches!((d.created_filetime, listed_at), (Some(c), Some(l)) if c > l) => {
                (Access::Exited, ProcessDetails::default())
            }
            Ok(d) => (Access::Ok, d),
            Err(ProbeError::Denied) => (Access::Denied, ProcessDetails::default()),
            Err(ProbeError::Gone) => (Access::Exited, ProcessDetails::default()),
            Err(ProbeError::Other(_)) => (Access::Unknown, ProcessDetails::default()),
        }
    };
    Process {
        pid: e.pid,
        parent_pid: e.parent_pid,
        name: e.name,
        threads: e.threads,
        access,
        details,
    }
}

/// Busy share of total CPU time between two samples. `None` if counters went
/// backwards or no time elapsed.
pub fn busy_percent(a: CpuTimes, b: CpuTimes) -> Option<f64> {
    let idle = b.idle.checked_sub(a.idle)?;
    let total = b.kernel.checked_sub(a.kernel)? + b.user.checked_sub(a.user)?;
    if total == 0 || idle > total {
        return None;
    }
    Some((total - idle) as f64 * 100.0 / total as f64)
}

impl Snapshot {
    pub fn to_json(&self) -> String {
        json::snapshot(self, None)
    }

    /// JSON including the protection verdicts computed from this snapshot.
    pub fn to_json_with(&self, protection: &ProtectionSet) -> String {
        json::snapshot(self, Some(protection))
    }
}

impl ServiceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::StartPending => "start_pending",
            Self::StopPending => "stop_pending",
            Self::Running => "running",
            Self::ContinuePending => "continue_pending",
            Self::PausePending => "pause_pending",
            Self::Paused => "paused",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Maps `SERVICE_STATUS_PROCESS::dwCurrentState`.
    pub fn from_raw(v: u32) -> Self {
        match v {
            1 => Self::Stopped,
            2 => Self::StartPending,
            3 => Self::StopPending,
            4 => Self::Running,
            5 => Self::ContinuePending,
            6 => Self::PausePending,
            7 => Self::Paused,
            other => Self::Unknown(other),
        }
    }
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Exited => "exited",
            Self::Unknown => "unknown",
        }
    }
}
