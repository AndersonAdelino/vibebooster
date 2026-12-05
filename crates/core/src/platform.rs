//! Win32 data source (read-only) and the experimental `Win32Actuator`.
//!
//! `Win32Source` calls only documented query APIs with the minimum access rights:
//! `PROCESS_QUERY_LIMITED_INFORMATION` for processes and
//! `SC_MANAGER_ENUMERATE_SERVICE` for the service manager. The only writes are
//! `Win32Actuator`'s `SetPriorityClass` (normal <-> below normal, VIB-13) and
//! `SetProcessInformation(ProcessPowerThrottling)` (default <-> eco, VIB-8c),
//! identity checked on the same handle. Nothing here reads another
//! process's memory, environment or command line.
//! All `unsafe` is confined to this file; each block states its contract.

use crate::{
    ActError, Action, Actuator, ApiError, CpuTimes, Memory, Priority, ProbeError, ProcessDetails,
    ProcessEntry, Qos, Rule, SelfCost, Service, ServiceConfig, ServiceState, Setting, Snapshot,
    Source, StartType, Target,
};
use std::mem::size_of;
use std::ptr;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
    ERROR_NO_MORE_FILES, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{
    GetPerformanceInfo, GetProcessMemoryInfo, PERFORMANCE_INFORMATION, PROCESS_MEMORY_COUNTERS,
    PROCESS_MEMORY_COUNTERS_EX, PROCESS_MEMORY_COUNTERS_EX2,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_STATUSW, EnumDependentServicesW,
    EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_ENUMERATE_DEPENDENTS,
    SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL, SERVICE_WIN32, SERVICE_WIN32_OWN_PROCESS,
    SERVICE_WIN32_SHARE_PROCESS,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemTimeAsFileTime, GetSystemWindowsDirectoryW, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetPriorityClass, GetProcessInformation, GetProcessTimes, GetSystemTimes,
    OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_NAME_WIN32,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
    ProcessPowerThrottling, QueryFullProcessImageNameW, SetPriorityClass, SetProcessInformation,
};

/// Longest Win32 path in UTF-16 units.
const MAX_PATH_UNITS: usize = 32_768;
/// Documented per-call maximum for `EnumServicesStatusExW`.
const SERVICE_BUF_BYTES: usize = 256 * 1024;

pub struct Win32Source {
    path_buf: Vec<u16>,
}

impl Default for Win32Source {
    fn default() -> Self {
        Self {
            path_buf: vec![0; MAX_PATH_UNITS],
        }
    }
}

/// Owned kernel handle, closed exactly once on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: self.0 is a valid handle we own (constructed only from successful
        // OpenProcess/CreateToolhelp32Snapshot) and is closed only here.
        unsafe { CloseHandle(self.0) };
    }
}

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: self.0 is a valid SCM handle from a successful OpenSCManagerW, closed only here.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn last_error() -> u32 {
    // SAFETY: no arguments; reads the calling thread's last-error value.
    unsafe { GetLastError() }
}

fn ft(f: FILETIME) -> u64 {
    (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime)
}

const ZERO_FT: FILETIME = FILETIME {
    dwLowDateTime: 0,
    dwHighDateTime: 0,
};

/// UTF-16 up to the first NUL. Lossy: unpaired surrogates become U+FFFD.
fn wide_to_string(w: &[u16]) -> String {
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string valid for reads.
pub(crate) unsafe fn pwstr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: caller guarantees NUL termination, so every read up to and including
    // the terminator is in bounds.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` units starting at `p` were just read above.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

struct MemCounters {
    private_bytes: Option<u64>,
    private_working_set_bytes: Option<u64>,
    working_set_bytes: Option<u64>,
    peak_working_set_bytes: Option<u64>,
}

/// `GetProcessMemoryInfo` with EX2 (private working set), falling back to EX on
/// builds that predate EX2.
fn mem_counters(h: HANDLE) -> MemCounters {
    let mut c = PROCESS_MEMORY_COUNTERS_EX2 {
        cb: size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
        ..Default::default()
    };
    let p = (&raw mut c).cast::<PROCESS_MEMORY_COUNTERS>();
    // SAFETY: `p` points to a live EX2 struct whose size is passed as `cb`; the
    // handle has PROCESS_QUERY_LIMITED_INFORMATION (documented as sufficient).
    let mut ok = unsafe { GetProcessMemoryInfo(h, p, c.cb) } != 0;
    let mut has_ex2 = ok;
    if !ok {
        c.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        // SAFETY: EX is a layout prefix of EX2, so the same buffer is large enough for `cb`.
        ok = unsafe { GetProcessMemoryInfo(h, p, c.cb) } != 0;
        has_ex2 = false;
    }
    if !ok {
        return MemCounters {
            private_bytes: None,
            private_working_set_bytes: None,
            working_set_bytes: None,
            peak_working_set_bytes: None,
        };
    }
    // ponytail: a build that accepts the EX2 size but doesn't fill it leaves 0 here;
    // a live process with a working set always has private pages, so 0 + WS>0 = unknown.
    let pws = (has_ex2 && (c.PrivateWorkingSetSize > 0 || c.WorkingSetSize == 0))
        .then_some(c.PrivateWorkingSetSize as u64);
    MemCounters {
        private_bytes: Some(c.PrivateUsage as u64),
        private_working_set_bytes: pws,
        working_set_bytes: Some(c.WorkingSetSize as u64),
        peak_working_set_bytes: Some(c.PeakWorkingSetSize as u64),
    }
}

/// Full image path through an already open handle.
fn image_path(h: HANDLE, buf: &mut [u16]) -> Option<String> {
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` u16; the API updates `len` to the chars written.
    let ok =
        unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

/// The only code that changes another process. Every call opens one handle,
/// checks the full identity (creation time, path, not exited) on that handle,
/// and only then reads or writes the priority class through it, so a PID that
/// was reused can never be touched (threat model T1/T2).
pub struct Win32Actuator {
    path_buf: Vec<u16>,
}

impl Default for Win32Actuator {
    fn default() -> Self {
        Self {
            path_buf: vec![0; MAX_PATH_UNITS],
        }
    }
}

impl Win32Actuator {
    fn open(&mut self, t: &Target, rights: PROCESS_ACCESS_RIGHTS) -> Result<Handle, ActError> {
        // SAFETY: no pointers; returns an owned handle or null.
        let h = unsafe { OpenProcess(rights, 0, t.pid) };
        if h.is_null() {
            return Err(match last_error() {
                ERROR_ACCESS_DENIED => ActError::Denied,
                ERROR_INVALID_PARAMETER => ActError::Gone,
                code => ActError::Other(code),
            });
        }
        let h = Handle(h);
        match process_times(h.0) {
            Some((created, 0, _)) if created == t.created_filetime => {}
            Some(_) => return Err(ActError::Gone), // other process, or exited
            None => return Err(ActError::Other(last_error())),
        }
        match image_path(h.0, &mut self.path_buf) {
            Some(p) if p.eq_ignore_ascii_case(&t.path) => Ok(h),
            Some(_) => Err(ActError::Gone),
            None => Err(ActError::Other(last_error())),
        }
    }
}

fn priority_of(h: &Handle) -> Result<Priority, ActError> {
    // SAFETY: handle has PROCESS_QUERY_LIMITED_INFORMATION (documented as sufficient).
    let raw = unsafe { GetPriorityClass(h.0) };
    Priority::from_raw(raw).ok_or_else(|| ActError::Other(last_error()))
}

/// `None` if the call fails (e.g. a build without the information class).
fn qos_of(h: HANDLE) -> Option<Qos> {
    let mut st = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: 0,
        StateMask: 0,
    };
    // SAFETY: valid out-pointer to a correctly sized struct; handle has
    // PROCESS_QUERY_LIMITED_INFORMATION (documented as sufficient).
    let ok = unsafe {
        GetProcessInformation(
            h,
            ProcessPowerThrottling,
            (&raw mut st).cast(),
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    } != 0;
    let speed = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    ok.then_some(match (st.ControlMask & speed, st.StateMask & speed) {
        (0, _) => Qos::Default,
        (_, 0) => Qos::High,
        _ => Qos::Eco,
    })
}

fn set_qos(h: HANDLE, q: Qos) -> bool {
    let speed = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    let (control, state) = match q {
        Qos::Default => (0, 0),
        Qos::Eco => (speed, speed),
        Qos::High => (speed, 0),
    };
    let st = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: control,
        StateMask: state,
    };
    // SAFETY: pointer to a correctly sized struct that outlives the call; handle
    // has PROCESS_SET_INFORMATION, required by SetProcessInformation.
    let ok = unsafe {
        SetProcessInformation(
            h,
            ProcessPowerThrottling,
            (&raw const st).cast(),
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    };
    ok != 0
}

fn setting_of(h: &Handle, action: Action) -> Result<Setting, ActError> {
    match action {
        Action::LowerPriority => priority_of(h).map(Setting::Priority),
        Action::Eco => qos_of(h.0)
            .map(Setting::Qos)
            .ok_or_else(|| ActError::Other(last_error())),
        // Not a process setting: services go through the elevated helper.
        Action::StopService => Err(ActError::Other(ERROR_INVALID_PARAMETER)),
    }
}

impl Actuator for Win32Actuator {
    fn read(&mut self, t: &Target, action: Action) -> Result<Setting, ActError> {
        setting_of(&self.open(t, PROCESS_QUERY_LIMITED_INFORMATION)?, action)
    }

    fn write(&mut self, t: &Target, from: Setting, to: Setting) -> Result<(), ActError> {
        // Defense in depth: only the values the two actions use, never a raise
        // above normal or a forced QoS, and never a kind mismatch.
        let action = match (from, to) {
            (Setting::Priority(_), Setting::Priority(Priority::Normal | Priority::BelowNormal)) => {
                Action::LowerPriority
            }
            (Setting::Qos(_), Setting::Qos(Qos::Default | Qos::Eco)) => Action::Eco,
            _ => return Err(ActError::Other(ERROR_INVALID_PARAMETER)),
        };
        let h = self.open(
            t,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
        )?;
        if setting_of(&h, action)? != from {
            return Err(ActError::Changed);
        }
        let ok = match to {
            // SAFETY: handle has PROCESS_SET_INFORMATION, required by SetPriorityClass.
            Setting::Priority(p) => (unsafe { SetPriorityClass(h.0, p.raw()) }) != 0,
            Setting::Qos(q) => set_qos(h.0, q),
            Setting::Service(_) => unreachable!("rejected above"),
        };
        if !ok {
            return Err(match last_error() {
                ERROR_ACCESS_DENIED => ActError::Denied,
                code => ActError::Other(code),
            });
        }
        Ok(())
    }
}

/// Reads the configuration of every service named by an enabled `stop_service`
/// rule into `s.service_configs`. Query-only rights (`SC_MANAGER_CONNECT`,
/// `SERVICE_QUERY_CONFIG | SERVICE_ENUMERATE_DEPENDENTS`); unreadable services
/// are left out (the planner then skips them as unknown).
pub fn add_service_configs(s: &mut Snapshot, rules: &[Rule]) {
    let names: Vec<&str> = rules
        .iter()
        .filter(|r| r.enabled && r.action == Action::StopService)
        .map(|r| r.match_name.as_str())
        .collect();
    if names.is_empty() {
        return;
    }
    // SAFETY: null machine/database = local active database; connect-only right.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return;
    }
    let scm = ScHandle(scm);
    for name in names {
        if let Some(c) = service_config(&scm, name, s.windows_dir.as_deref()) {
            s.service_configs.push(c);
        }
    }
}

fn service_config(scm: &ScHandle, name: &str, windows_dir: Option<&str>) -> Option<ServiceConfig> {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: valid SCM handle and NUL-terminated name; query-only rights.
    let h = unsafe {
        OpenServiceW(
            scm.0,
            wide.as_ptr(),
            SERVICE_QUERY_CONFIG | SERVICE_ENUMERATE_DEPENDENTS,
        )
    };
    if h.is_null() {
        return None;
    }
    let h = ScHandle(h);
    // u64 storage keeps the buffer aligned for the struct.
    let mut buf = vec![0u64; 8 * 1024 / 8];
    let mut needed = 0u32;
    // SAFETY: `buf` is valid for 8 KiB (the documented maximum config size).
    let ok =
        unsafe { QueryServiceConfigW(h.0, buf.as_mut_ptr().cast(), 8 * 1024, &mut needed) } != 0;
    if !ok {
        return None;
    }
    // SAFETY: the API wrote a QUERY_SERVICE_CONFIGW at the start of `buf`; its
    // string pointers point into `buf`, which outlives these reads.
    let cfg = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    // SAFETY: API-provided NUL-terminated string inside `buf` (or null).
    let image = unsafe { pwstr_to_string(cfg.lpBinaryPathName) };
    Some(ServiceConfig {
        name: name.to_string(),
        binary_path: crate::service_exe(&image, windows_dir),
        start_type: StartType::from_raw(cfg.dwStartType),
        own_process: cfg.dwServiceType & SERVICE_WIN32_OWN_PROCESS != 0
            && cfg.dwServiceType & SERVICE_WIN32_SHARE_PROCESS == 0,
        running_dependents: running_dependents(&h),
    })
}

fn running_dependents(h: &ScHandle) -> Option<u32> {
    let mut buf = vec![0u64; 64 * 1024 / 8];
    let (mut needed, mut count) = (0u32, 0u32);
    // SAFETY: `buf` is valid for 64 KiB; out-pointers are live.
    let ok = unsafe {
        EnumDependentServicesW(
            h.0,
            SERVICE_ACTIVE,
            buf.as_mut_ptr().cast::<ENUM_SERVICE_STATUSW>(),
            64 * 1024,
            &mut needed,
            &mut count,
        )
    } != 0;
    ok.then_some(count)
}

/// Returns (creation, exit, kernel+user) FILETIME ticks.
fn process_times(h: HANDLE) -> Option<(u64, u64, u64)> {
    let (mut c, mut e, mut k, mut u) = (ZERO_FT, ZERO_FT, ZERO_FT, ZERO_FT);
    // SAFETY: four valid out-pointers to stack FILETIMEs; handle has limited query rights.
    let ok = unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) } != 0;
    ok.then(|| (ft(c), ft(e), ft(k) + ft(u)))
}

impl Source for Win32Source {
    fn now_filetime(&mut self) -> Option<u64> {
        let mut f = ZERO_FT;
        // SAFETY: valid out-pointer; the function cannot fail.
        unsafe { GetSystemTimeAsFileTime(&mut f) };
        Some(ft(f))
    }

    fn system_times(&mut self) -> Option<CpuTimes> {
        let (mut i, mut k, mut u) = (ZERO_FT, ZERO_FT, ZERO_FT);
        // SAFETY: three valid out-pointers to stack FILETIMEs.
        let ok = unsafe { GetSystemTimes(&mut i, &mut k, &mut u) } != 0;
        ok.then(|| CpuTimes {
            idle: ft(i),
            kernel: ft(k),
            user: ft(u),
        })
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }

    fn memory(&mut self) -> Memory {
        let mut m = Memory::default();
        let mut ms = MEMORYSTATUSEX {
            dwLength: size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        // SAFETY: valid pointer to a struct with dwLength set, as documented.
        if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 {
            m.total_physical_bytes = Some(ms.ullTotalPhys);
            m.available_physical_bytes = Some(ms.ullAvailPhys);
        }
        let mut pi = PERFORMANCE_INFORMATION {
            cb: size_of::<PERFORMANCE_INFORMATION>() as u32,
            ..Default::default()
        };
        // SAFETY: valid pointer; `cb` equals the struct size.
        if unsafe { GetPerformanceInfo(&mut pi, pi.cb) } != 0 {
            let pages = |n: usize| (n as u64).checked_mul(pi.PageSize as u64);
            m.commit_total_bytes = pages(pi.CommitTotal);
            m.commit_limit_bytes = pages(pi.CommitLimit);
            m.commit_peak_bytes = pages(pi.CommitPeak);
            m.system_cache_bytes = pages(pi.SystemCache);
        }
        m
    }

    fn processes(&mut self) -> Result<Vec<ProcessEntry>, ApiError> {
        let err = |api| ApiError {
            api,
            code: last_error(),
        };
        // SAFETY: plain flags; returns an owned handle or INVALID_HANDLE_VALUE.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return Err(err("CreateToolhelp32Snapshot"));
        }
        let snap = Handle(snap);
        let mut e = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut out = Vec::with_capacity(512);
        // SAFETY: valid snapshot handle; `e` has dwSize set as the API requires.
        let mut ok = unsafe { Process32FirstW(snap.0, &mut e) } != 0;
        while ok {
            out.push(ProcessEntry {
                pid: e.th32ProcessID,
                parent_pid: e.th32ParentProcessID,
                name: wide_to_string(&e.szExeFile),
                threads: e.cntThreads,
            });
            // SAFETY: same handle and struct as above.
            ok = unsafe { Process32NextW(snap.0, &mut e) } != 0;
        }
        match last_error() {
            ERROR_NO_MORE_FILES => Ok(out),
            code => Err(ApiError {
                api: "Process32NextW",
                code,
            }),
        }
    }

    fn probe(&mut self, pid: u32) -> Result<ProcessDetails, ProbeError> {
        // SAFETY: no pointers; returns an owned handle or null.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return Err(match last_error() {
                ERROR_ACCESS_DENIED => ProbeError::Denied,
                ERROR_INVALID_PARAMETER => ProbeError::Gone,
                code => ProbeError::Other(code),
            });
        }
        let h = Handle(h);
        let mut d = ProcessDetails::default();

        if let Some((created, exited, _)) = process_times(h.0) {
            if exited != 0 {
                return Err(ProbeError::Gone);
            }
            d.created_filetime = Some(created);
        }

        d.path = image_path(h.0, &mut self.path_buf);

        let m = mem_counters(h.0);
        d.private_bytes = m.private_bytes;
        d.private_working_set_bytes = m.private_working_set_bytes;
        d.working_set_bytes = m.working_set_bytes;

        // SAFETY: handle has PROCESS_QUERY_LIMITED_INFORMATION (documented as sufficient).
        d.priority = Priority::from_raw(unsafe { GetPriorityClass(h.0) });
        d.qos = qos_of(h.0);

        let mut session = 0;
        // SAFETY: valid out-pointer.
        if unsafe { ProcessIdToSessionId(pid, &mut session) } != 0 {
            d.session_id = Some(session);
        }
        Ok(d)
    }

    fn services(&mut self) -> Result<Vec<Service>, ApiError> {
        // SAFETY: null machine/database = local active database; enumerate-only right.
        let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
        if scm.is_null() {
            return Err(ApiError {
                api: "OpenSCManagerW",
                code: last_error(),
            });
        }
        let scm = ScHandle(scm);
        // u64 storage keeps the buffer 8-byte aligned for the struct array.
        let mut buf = vec![0u64; SERVICE_BUF_BYTES / 8];
        let mut resume = 0u32;
        let mut out = Vec::new();
        loop {
            let (mut needed, mut count) = (0u32, 0u32);
            // SAFETY: `buf` is valid for SERVICE_BUF_BYTES writes; all out-pointers are live.
            let ok = unsafe {
                EnumServicesStatusExW(
                    scm.0,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    buf.as_mut_ptr().cast(),
                    SERVICE_BUF_BYTES as u32,
                    &mut needed,
                    &mut count,
                    &mut resume,
                    ptr::null(),
                )
            } != 0;
            let code = if ok { 0 } else { last_error() };
            if !ok && (code != ERROR_MORE_DATA || count == 0) {
                return Err(ApiError {
                    api: "EnumServicesStatusExW",
                    code,
                });
            }
            let items = buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
            for i in 0..count as usize {
                // SAFETY: the API wrote `count` structs at the start of `buf`, and their
                // string pointers point into `buf`, which outlives this loop body.
                let s = unsafe { &*items.add(i) };
                let st = &s.ServiceStatusProcess;
                out.push(Service {
                    // SAFETY: API-provided NUL-terminated strings inside `buf`.
                    name: unsafe { pwstr_to_string(s.lpServiceName) },
                    // SAFETY: as above.
                    display_name: unsafe { pwstr_to_string(s.lpDisplayName) },
                    state: ServiceState::from_raw(st.dwCurrentState),
                    pid: (st.dwProcessId != 0).then_some(st.dwProcessId),
                    shared_process: st.dwServiceType & SERVICE_WIN32_SHARE_PROCESS != 0,
                });
            }
            if ok {
                return Ok(out);
            }
        }
    }

    fn self_cost(&mut self) -> SelfCost {
        // SAFETY: returns a pseudo-handle that needs no closing.
        let h = unsafe { GetCurrentProcess() };
        let m = mem_counters(h);
        SelfCost {
            cpu_time_ms: process_times(h).map(|(_, _, cpu)| cpu / 10_000),
            private_bytes: m.private_bytes,
            private_working_set_bytes: m.private_working_set_bytes,
            peak_working_set_bytes: m.peak_working_set_bytes,
        }
    }

    fn windows_dir(&mut self) -> Option<String> {
        let cap = self.path_buf.len() as u32;
        // SAFETY: buffer of `cap` u16 owned by self. Returns chars written (without
        // NUL), a larger required size if the buffer is too small, or 0 on failure.
        let n = unsafe { GetSystemWindowsDirectoryW(self.path_buf.as_mut_ptr(), cap) };
        (n > 0 && n < cap).then(|| String::from_utf16_lossy(&self.path_buf[..n as usize]))
    }
}
