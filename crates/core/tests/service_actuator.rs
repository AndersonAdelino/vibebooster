//! Real service stop/start (threat model VIB-8b, decision H4). Runs **only** on
//! the disposable CI runner: it needs `VB_SERVICE_TESTS=1` and an elevated
//! token, and otherwise returns without touching anything. It registers the
//! test-only `vb-test-service.exe` under a throwaway name, drives it through
//! the journal + `ServiceActuator` + `RegistryStore`, and deletes it.
#![cfg(windows)]

use std::path::PathBuf;
use std::ptr;
use vibebooster_core::{
    ActError, Action, Actuator, Decision, EntryState, PlanItem, RegistryStore, ServiceActuator,
    ServiceState, Setting, Store, Target, apply, is_elevated, restore,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, CreateServiceW, DeleteService, OpenSCManagerW, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS, SERVICE_DEMAND_START,
    SERVICE_ERROR_NORMAL, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};

fn enabled() -> bool {
    if std::env::var("VB_SERVICE_TESTS").as_deref() != Ok("1") {
        eprintln!("service tests skipped (VB_SERVICE_TESTS=1 is set only on the CI runner)");
        return false;
    }
    // Asked for but not possible: fail loudly instead of passing silently.
    assert!(is_elevated(), "VB_SERVICE_TESTS=1 needs an elevated runner");
    true
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// target/<profile>/vb-test-service.exe, next to this test's `deps` folder.
fn service_exe() -> PathBuf {
    let me = std::env::current_exe().unwrap();
    let p = me
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("vb-test-service.exe");
    assert!(
        p.exists(),
        "build it first: cargo build -p vb-test-service ({p:?})"
    );
    p
}

/// A throwaway service, deleted on drop.
struct TestService {
    h: SC_HANDLE,
    target: Target,
}

impl TestService {
    fn create(tag: &str) -> Self {
        let name = format!("VibeBoosterTest-{tag}-{}", std::process::id());
        let exe = service_exe().to_string_lossy().into_owned();
        // SAFETY: connect + create rights on the local SCM.
        let scm = unsafe {
            OpenSCManagerW(
                ptr::null(),
                ptr::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
            )
        };
        assert!(!scm.is_null());
        let (n, path) = (wide(&name), wide(&format!("\"{exe}\"")));
        // SAFETY: valid SCM handle and NUL-terminated strings; LocalSystem, no dependencies.
        let h = unsafe {
            CreateServiceW(
                scm,
                n.as_ptr(),
                n.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                path.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        };
        // SAFETY: SCM handle closed once; the service handle stays valid.
        unsafe { CloseServiceHandle(scm) };
        assert!(!h.is_null(), "CreateServiceW failed");
        let s = Self {
            h,
            target: Target {
                pid: 0,
                created_filetime: 0,
                name,
                path: exe,
            },
        };
        s.start();
        s
    }

    fn start(&self) {
        // SAFETY: handle with SERVICE_ALL_ACCESS; no arguments.
        unsafe { StartServiceW(self.h, 0, ptr::null()) };
        let mut act = ServiceActuator;
        for _ in 0..40 {
            if act.read(&self.target, Action::StopService)
                == Ok(Setting::Service(ServiceState::Running))
            {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        panic!("test service did not start");
    }

    fn state(&self) -> Result<Setting, ActError> {
        ServiceActuator.read(&self.target, Action::StopService)
    }

    fn item(&self) -> PlanItem {
        let (from, to) = Action::StopService.transition();
        PlanItem {
            rule_id: "svc".into(),
            rule_reason: "test".into(),
            action: Action::StopService,
            target: Some(self.target.clone()),
            decision: Decision::Propose { from, to },
        }
    }
}

impl Drop for TestService {
    fn drop(&mut self) {
        let _ = ServiceActuator.write(
            &self.target,
            Setting::Service(ServiceState::Running),
            Setting::Service(ServiceState::Stopped),
        );
        // SAFETY: handle with SERVICE_ALL_ACCESS (includes DELETE); closed once.
        unsafe {
            DeleteService(self.h);
            CloseServiceHandle(self.h);
        }
    }
}

const RUNNING: Setting = Setting::Service(ServiceState::Running);
const STOPPED: Setting = Setting::Service(ServiceState::Stopped);

#[test]
fn stops_and_starts_a_test_service_through_the_machine_journal() {
    if !enabled() {
        return;
    }
    let svc = TestService::create("journal");
    let mut store = RegistryStore::new(&format!("TestJournal-{}", std::process::id()));
    let _ = store.clear();

    let j = apply(&[&svc.item()], &mut store, &mut ServiceActuator).unwrap();
    assert_eq!(
        j.entries[0].state,
        EntryState::Applied,
        "{:?}",
        j.entries[0].error
    );
    assert_eq!(svc.state(), Ok(STOPPED));
    assert!(store.load().unwrap().is_some(), "journal kept while open");

    let r = restore(&mut store, &mut ServiceActuator).unwrap();
    assert!(r.closed);
    assert_eq!(svc.state(), Ok(RUNNING));
    assert!(
        store.load().unwrap().is_none(),
        "journal removed when closed"
    );
    // Idempotent.
    assert!(restore(&mut store, &mut ServiceActuator).unwrap().closed);
}

#[test]
fn identity_and_state_are_checked_on_the_handle() {
    if !enabled() {
        return;
    }
    let svc = TestService::create("identity");
    let mut act = ServiceActuator;

    let mut wrong = svc.target.clone();
    wrong.path = r"C:\Elsewhere\vb-test-service.exe".into();
    assert_eq!(act.read(&wrong, Action::StopService), Err(ActError::Gone));
    assert_eq!(act.write(&wrong, RUNNING, STOPPED), Err(ActError::Gone));
    let mut missing = svc.target.clone();
    missing.name = "VibeBoosterTest-does-not-exist".into();
    assert_eq!(act.read(&missing, Action::StopService), Err(ActError::Gone));

    // Wrong expected state = Changed; other kinds or directions refused.
    assert_eq!(
        act.write(&svc.target, STOPPED, RUNNING),
        Err(ActError::Changed)
    );
    assert!(
        act.write(&svc.target, RUNNING, Setting::Service(ServiceState::Paused))
            .is_err()
    );
    assert!(act.read(&svc.target, Action::LowerPriority).is_err());
    assert_eq!(svc.state(), Ok(RUNNING), "nothing changed");
}

#[test]
fn restore_leaves_a_service_restarted_by_someone_else() {
    if !enabled() {
        return;
    }
    let svc = TestService::create("restarted");
    let mut store = RegistryStore::new(&format!("TestJournal2-{}", std::process::id()));
    let _ = store.clear();
    apply(&[&svc.item()], &mut store, &mut ServiceActuator).unwrap();
    svc.start(); // e.g. its own recovery settings, or the user
    let r = restore(&mut store, &mut ServiceActuator).unwrap();
    assert!(r.closed);
    assert_eq!(r.journal.unwrap().entries[0].state, EntryState::Restored);
    assert_eq!(svc.state(), Ok(RUNNING));
}
