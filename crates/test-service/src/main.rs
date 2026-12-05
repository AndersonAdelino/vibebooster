//! Test-only Windows service (threat model VIB-8b, decision H4). It runs until
//! the service manager tells it to stop, and does nothing else. The CI service
//! tests register it under a throwaway name on the disposable runner, stop and
//! start it through VibeBooster, then delete it. Never packaged or shipped.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    win::main();
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicPtr, Ordering};
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
        SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
    };

    static STATUS: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static STOP: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

    /// Own-process services may use an empty name in the dispatch table.
    const NAME: [u16; 1] = [0];

    pub fn main() {
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: NAME.as_ptr().cast_mut(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        // SAFETY: NULL-terminated table that lives until the dispatcher returns
        // (it blocks for the life of the service).
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    }

    fn set(state: u32, accepts: u32) {
        let st = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepts,
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        // SAFETY: handle from RegisterServiceCtrlHandlerExW; pointer to a live struct.
        unsafe { SetServiceStatus(STATUS.load(Ordering::SeqCst), &st) };
    }

    unsafe extern "system" fn handler(
        control: u32,
        _event: u32,
        _data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        if control == SERVICE_CONTROL_STOP {
            // Like many real services (a VPN service in the VIB-8b benchmark):
            // accept the stop but keep reporting `running` for a while.
            // SAFETY: event handle created in service_main before the handler
            // was registered.
            unsafe { SetEvent(STOP.load(Ordering::SeqCst)) };
        }
        NO_ERROR
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
        // SAFETY: manual-reset, initially unsignaled, unnamed event.
        let stop = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        STOP.store(stop, Ordering::SeqCst);
        // SAFETY: empty name is valid for an own-process service; `handler`
        // matches LPHANDLER_FUNCTION_EX.
        let h = unsafe { RegisterServiceCtrlHandlerExW(NAME.as_ptr(), Some(handler), ptr::null()) };
        STATUS.store(h, Ordering::SeqCst);
        set(SERVICE_RUNNING, SERVICE_ACCEPT_STOP);
        // SAFETY: valid event handle.
        unsafe { WaitForSingleObject(stop, INFINITE) };
        std::thread::sleep(std::time::Duration::from_millis(1500));
        set(SERVICE_STOP_PENDING, 0);
        std::thread::sleep(std::time::Duration::from_millis(500));
        set(SERVICE_STOPPED, 0);
    }
}
