//! Service stop/start for the elevated helper (threat model VIB-8b), plus the
//! machine journal and the UAC launch. Windows only; all `unsafe` is here,
//! each block with its contract.
//!
//! - [`ServiceActuator`]: identity = service name + executable + own-process,
//!   re-checked on the same service handle right before every control (S4).
//!   Only `running <-> stopped`; never changes the startup type.
//! - [`RegistryStore`]: the machine journal as a value under
//!   `HKLM\SOFTWARE\VibeBooster`. Users can read it (for `status`); only
//!   administrators and SYSTEM can write it, and standard users cannot create
//!   that key (S2, decision H3: admin-only write).
//! - [`HelperLock`]: one helper at a time (global named mutex).
//! - [`launch_elevated`]: starts this executable with UAC (`runas`) and waits.

use crate::{
    ActError, Action, Actuator, Journal, JournalError, ServiceState, Setting, Store, Target,
};
use std::ptr;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
    ERROR_SERVICE_DOES_NOT_EXIST, GetLastError, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_BINARY, REG_OPTION_NON_VOLATILE,
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegFlushKey, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, ENUM_SERVICE_STATUSW, EnumDependentServicesW,
    OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_ACTIVE, SERVICE_CONTROL_STOP,
    SERVICE_ENUMERATE_DEPENDENTS, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_START,
    SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_WIN32_OWN_PROCESS,
    SERVICE_WIN32_SHARE_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcessToken, ReleaseMutex,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};

/// How long to wait for a service to leave a pending state.
const SETTLE: Duration = Duration::from_secs(30);
const START_TYPE_DISABLED: u32 = 4;

fn last_error() -> u32 {
    // SAFETY: no arguments; reads the calling thread's last-error value.
    unsafe { GetLastError() }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: valid handle from OpenSCManagerW/OpenServiceW, closed only here.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn open_service(name: &str, rights: u32) -> Result<Sc, ActError> {
    // SAFETY: null machine/database = local active database; connect-only right.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(ActError::Other(last_error()));
    }
    let scm = Sc(scm);
    let n = wide(name);
    // SAFETY: valid SCM handle and NUL-terminated name.
    let h = unsafe { OpenServiceW(scm.0, n.as_ptr(), rights) };
    if h.is_null() {
        return Err(match last_error() {
            ERROR_SERVICE_DOES_NOT_EXIST => ActError::Gone,
            ERROR_ACCESS_DENIED => ActError::Denied,
            c => ActError::Other(c),
        });
    }
    Ok(Sc(h))
}

/// (executable, own process, startup type) of an open service.
fn config(h: &Sc) -> Result<(Option<String>, bool, u32), ActError> {
    let mut buf = vec![0u64; 8 * 1024 / 8];
    let mut needed = 0u32;
    // SAFETY: `buf` is valid for 8 KiB (documented maximum); handle has SERVICE_QUERY_CONFIG.
    let ok = unsafe { QueryServiceConfigW(h.0, buf.as_mut_ptr().cast(), 8 * 1024, &mut needed) };
    if ok == 0 {
        return Err(ActError::Other(last_error()));
    }
    // SAFETY: the API wrote a QUERY_SERVICE_CONFIGW at the start of `buf`; its
    // string pointers point into `buf`, which outlives this function.
    let c = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    // SAFETY: API-provided NUL-terminated string inside `buf` (or null).
    let image = unsafe { crate::platform::pwstr_to_string(c.lpBinaryPathName) };
    let own = c.dwServiceType & SERVICE_WIN32_OWN_PROCESS != 0
        && c.dwServiceType & SERVICE_WIN32_SHARE_PROCESS == 0;
    Ok((
        crate::service_exe(&image, windows_dir().as_deref()),
        own,
        c.dwStartType,
    ))
}

fn windows_dir() -> Option<String> {
    crate::Source::windows_dir(&mut crate::Win32Source::default())
}

fn state(h: &Sc) -> Result<ServiceState, ActError> {
    let mut st = empty_status();
    let mut needed = 0u32;
    // SAFETY: out-pointer to a correctly sized struct; handle has SERVICE_QUERY_STATUS.
    let ok = unsafe {
        QueryServiceStatusEx(
            h.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut st).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(ActError::Other(last_error()));
    }
    Ok(ServiceState::from_raw(st.dwCurrentState))
}

fn empty_status() -> SERVICE_STATUS_PROCESS {
    SERVICE_STATUS_PROCESS {
        dwServiceType: 0,
        dwCurrentState: 0,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
        dwProcessId: 0,
        dwServiceFlags: 0,
    }
}

/// Waits out `*_pending` states (bounded by `SETTLE`).
fn settled_state(h: &Sc) -> Result<ServiceState, ActError> {
    let end = Instant::now() + SETTLE;
    loop {
        let s = state(h)?;
        let pending = matches!(
            s,
            ServiceState::StartPending
                | ServiceState::StopPending
                | ServiceState::ContinuePending
                | ServiceState::PausePending
        );
        if !pending || Instant::now() >= end {
            return Ok(s);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Waits (bounded by `SETTLE`) until the service reports `want`.
fn wait_for(h: &Sc, want: Setting) -> bool {
    let end = Instant::now() + SETTLE;
    loop {
        if state(h).is_ok_and(|s| Setting::Service(s) == want) {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn running_dependents(h: &Sc) -> Result<u32, ActError> {
    let mut buf = vec![0u64; 64 * 1024 / 8];
    let (mut needed, mut count) = (0u32, 0u32);
    // SAFETY: `buf` is valid for 64 KiB; handle has SERVICE_ENUMERATE_DEPENDENTS.
    let ok = unsafe {
        EnumDependentServicesW(
            h.0,
            SERVICE_ACTIVE,
            buf.as_mut_ptr().cast::<ENUM_SERVICE_STATUSW>(),
            64 * 1024,
            &mut needed,
            &mut count,
        )
    };
    if ok == 0 {
        return Err(ActError::Other(last_error()));
    }
    Ok(count)
}

/// Stops and starts services named in the machine journal. Never changes the
/// startup type or any other configuration.
#[derive(Default)]
pub struct ServiceActuator;

impl ServiceActuator {
    /// Opens the service and checks the identity recorded in `t` (S4).
    fn open(t: &Target, rights: u32) -> Result<Sc, ActError> {
        let h = open_service(
            &t.name,
            rights | SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
        )?;
        let (exe, own, _) = config(&h)?;
        match exe {
            Some(e) if e.eq_ignore_ascii_case(&t.path) && own => Ok(h),
            _ => Err(ActError::Gone), // another binary or a shared host now
        }
    }
}

/// After a crash, how long a `running` service is watched for a stop that was
/// requested but not reported yet (VIB-8b, crash runs).
const RECOVERY_WATCH: Duration = Duration::from_secs(10);

impl Actuator for ServiceActuator {
    /// A stop accepted just before a crash may still be on its way: watch the
    /// service for `RECOVERY_WATCH`; if it starts stopping, follow it to the end.
    fn settle(&mut self, t: &Target, action: Action) {
        if action != Action::StopService {
            return;
        }
        let Ok(h) = Self::open(t, 0) else {
            return;
        };
        let end = Instant::now() + RECOVERY_WATCH;
        while Instant::now() < end {
            match state(&h) {
                Ok(ServiceState::Running) => std::thread::sleep(Duration::from_millis(250)),
                _ => break,
            }
        }
        let _ = settled_state(&h);
    }

    fn read(&mut self, t: &Target, action: Action) -> Result<Setting, ActError> {
        if action != Action::StopService {
            return Err(ActError::Other(ERROR_INVALID_PARAMETER));
        }
        settled_state(&Self::open(t, 0)?).map(Setting::Service)
    }

    fn write(&mut self, t: &Target, from: Setting, to: Setting) -> Result<(), ActError> {
        use ServiceState::{Running, Stopped};
        let stop = match (from, to) {
            (Setting::Service(Running), Setting::Service(Stopped)) => true,
            (Setting::Service(Stopped), Setting::Service(Running)) => false,
            _ => return Err(ActError::Other(ERROR_INVALID_PARAMETER)),
        };
        let rights = if stop {
            SERVICE_STOP | SERVICE_ENUMERATE_DEPENDENTS
        } else {
            SERVICE_START
        };
        let h = Self::open(t, rights)?;
        if Setting::Service(settled_state(&h)?) != from {
            return Err(ActError::Changed);
        }
        if stop {
            if running_dependents(&h)? > 0 {
                return Err(ActError::Changed); // something now depends on it
            }
            let mut st = SERVICE_STATUS {
                dwServiceType: 0,
                dwCurrentState: 0,
                dwControlsAccepted: 0,
                dwWin32ExitCode: 0,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 0,
                dwWaitHint: 0,
            };
            // SAFETY: handle has SERVICE_STOP; valid out-pointer.
            if unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut st) } == 0 {
                return Err(control_error());
            }
        } else {
            if config(&h)?.2 == START_TYPE_DISABLED {
                return Err(ActError::Changed); // someone disabled it meanwhile
            }
            // SAFETY: handle has SERVICE_START; no arguments.
            if unsafe { StartServiceW(h.0, 0, ptr::null()) } == 0 {
                return Err(control_error());
            }
        }
        // The request was accepted, so from here the change may happen at any
        // moment, even after a timeout: a service can keep reporting its old
        // state for a while before it goes pending (seen with a real VPN service
        // in the VIB-8b benchmark). Report success, so the entry is `applied`
        // and restore decides from the real state later; reporting failure
        // here would leave a stopped service that restore never starts.
        let _ = wait_for(&h, to);
        Ok(())
    }
}

fn control_error() -> ActError {
    match last_error() {
        ERROR_ACCESS_DENIED => ActError::Denied,
        c => ActError::Other(c),
    }
}

// ---------- machine journal ----------

const KEY: &str = r"SOFTWARE\VibeBooster";
/// Same cap as the file journal.
const MAX_BYTES: u32 = 4 * 1024 * 1024;

/// Machine journal stored as a binary (UTF-8 JSON) registry value. A value
/// write is atomic; `RegFlushKey` makes it durable before the action runs.
pub struct RegistryStore {
    value: Vec<u16>,
}

impl Default for RegistryStore {
    fn default() -> Self {
        Self::new("ServiceJournal")
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: valid key from RegOpenKeyExW/RegCreateKeyExW, closed only here.
        unsafe { RegCloseKey(self.0) };
    }
}

impl RegistryStore {
    /// `value` lets tests use their own value name.
    pub fn new(value: &str) -> Self {
        Self { value: wide(value) }
    }

    fn io(code: u32) -> JournalError {
        JournalError::Io(format!("machine journal: Win32 error {code}"))
    }

    fn key(write: bool) -> Result<Option<Key>, JournalError> {
        let k = wide(KEY);
        let mut h: HKEY = ptr::null_mut();
        // SAFETY: valid NUL-terminated subkey and out-pointer.
        let rc = unsafe {
            if write {
                RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    k.as_ptr(),
                    0,
                    ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_READ | KEY_WRITE,
                    ptr::null(),
                    &mut h,
                    ptr::null_mut(),
                )
            } else {
                RegOpenKeyExW(HKEY_LOCAL_MACHINE, k.as_ptr(), 0, KEY_READ, &mut h)
            }
        };
        match rc {
            0 => Ok(Some(Key(h))),
            ERROR_FILE_NOT_FOUND if !write => Ok(None),
            c => Err(Self::io(c)),
        }
    }
}

impl Store for RegistryStore {
    fn load(&mut self) -> Result<Option<Journal>, JournalError> {
        let Some(k) = Self::key(false)? else {
            return Ok(None);
        };
        let mut len = 0u32;
        // SAFETY: size query: null data pointer, valid out-pointer.
        let rc = unsafe {
            RegQueryValueExW(
                k.0,
                self.value.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut len,
            )
        };
        match rc {
            0 => {}
            ERROR_FILE_NOT_FOUND => return Ok(None),
            c => return Err(Self::io(c)),
        }
        if len > MAX_BYTES {
            return Err(JournalError::Corrupt("larger than 4 MiB".into()));
        }
        let mut buf = vec![0u8; len as usize];
        // SAFETY: `buf` is valid for `len` bytes.
        let rc = unsafe {
            RegQueryValueExW(
                k.0,
                self.value.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(Self::io(rc));
        }
        buf.truncate(len as usize);
        let text = String::from_utf8(buf).map_err(|_| JournalError::Corrupt("not UTF-8".into()))?;
        let j = crate::journal_from_json(&text)?;
        j.only_kind(false)?;
        Ok(Some(j))
    }

    fn save(&mut self, j: &Journal) -> Result<(), JournalError> {
        j.only_kind(false)?;
        let k = Self::key(true)?.ok_or_else(|| Self::io(ERROR_FILE_NOT_FOUND))?;
        let data = crate::journal_to_json(j);
        // SAFETY: `data` is valid for its length; the value name is NUL-terminated.
        let rc = unsafe {
            RegSetValueExW(
                k.0,
                self.value.as_ptr(),
                0,
                REG_BINARY,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        if rc != 0 {
            return Err(Self::io(rc));
        }
        // SAFETY: valid open key.
        match unsafe { RegFlushKey(k.0) } {
            0 => Ok(()),
            c => Err(Self::io(c)),
        }
    }

    fn clear(&mut self) -> Result<(), JournalError> {
        let Some(k) = Self::key(true)? else {
            return Ok(());
        };
        // SAFETY: valid key and NUL-terminated value name.
        match unsafe { RegDeleteValueW(k.0, self.value.as_ptr()) } {
            0 | ERROR_FILE_NOT_FOUND => {}
            c => return Err(Self::io(c)),
        }
        // SAFETY: valid open key.
        match unsafe { RegFlushKey(k.0) } {
            0 => Ok(()),
            c => Err(Self::io(c)),
        }
    }
}

// ---------- elevation ----------

/// True when this process runs with an elevated (administrator) token.
pub fn is_elevated() -> bool {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: pseudo-handle for the current process; valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    // SAFETY: valid token with TOKEN_QUERY; out-pointer to a correctly sized struct.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut e).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    // SAFETY: token handle from OpenProcessToken, closed once.
    unsafe { CloseHandle(token) };
    ok != 0 && e.TokenIsElevated != 0
}

/// One elevated helper at a time, machine-wide. Released by the OS if the
/// helper crashes (an abandoned mutex counts as acquired).
pub struct HelperLock(HANDLE);

impl HelperLock {
    pub fn acquire() -> Result<Self, JournalError> {
        let name = wide(r"Global\VibeBooster-ServiceHelper");
        // SAFETY: default security, not initially owned, NUL-terminated name.
        let h = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        if h.is_null() {
            return Err(JournalError::Io(format!(
                "helper lock: Win32 error {}",
                last_error()
            )));
        }
        // SAFETY: valid mutex handle; zero timeout.
        match unsafe { WaitForSingleObject(h, 0) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(h)),
            _ => {
                // SAFETY: handle from CreateMutexW, closed once.
                unsafe { CloseHandle(h) };
                Err(JournalError::Locked)
            }
        }
    }
}

impl Drop for HelperLock {
    fn drop(&mut self) {
        // SAFETY: we own the mutex (acquired above) and the handle, released once.
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

/// Starts this executable elevated (UAC prompt) with fixed `args` and waits
/// for it. Returns its exit code, or the Win32 error (1223 = the user said no).
pub fn launch_elevated(args: &str) -> Result<u32, u32> {
    let exe = std::env::current_exe().map_err(|e| e.raw_os_error().unwrap_or(0) as u32)?;
    let file = wide(&exe.to_string_lossy());
    let params = wide(args);
    let verb = wide("runas");
    // SAFETY: SHELLEXECUTEINFOW is plain data; all-zero is its documented
    // "unset" state, and the fields used are filled in below.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = 1; // SW_SHOWNORMAL: the helper's console is where consent is asked
    // SAFETY: `info` points to NUL-terminated strings that outlive the call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(last_error());
    }
    let h = info.hProcess;
    if h.is_null() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut code = 0u32;
    // SAFETY: process handle returned by ShellExecuteExW (NOCLOSEPROCESS); closed once.
    unsafe {
        WaitForSingleObject(h, INFINITE);
        GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
    }
    Ok(code)
}
