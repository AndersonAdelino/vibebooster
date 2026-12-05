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

/// Built by CI with `cargo build -p vb-test-service`; CI passes its path.
fn service_exe() -> PathBuf {
    let p = PathBuf::from(std::env::var("VB_TEST_SERVICE_EXE").expect("VB_TEST_SERVICE_EXE"));
    assert!(p.is_absolute() && p.exists(), "{p:?}");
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

// ---------- crash runs (VIB-8b section 5 item 3) ----------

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

/// Sleeps before every journal write and every service call, so a kill can
/// land between any two steps.
struct Slow<T> {
    inner: T,
    rng: Rng,
}
impl<T> Slow<T> {
    fn nap(&mut self) {
        std::thread::sleep(std::time::Duration::from_millis(self.rng.below(40)));
    }
}
impl<S: Store> Store for Slow<S> {
    fn load(
        &mut self,
    ) -> Result<Option<vibebooster_core::Journal>, vibebooster_core::JournalError> {
        self.inner.load()
    }
    fn save(
        &mut self,
        j: &vibebooster_core::Journal,
    ) -> Result<(), vibebooster_core::JournalError> {
        self.nap();
        self.inner.save(j)
    }
    fn clear(&mut self) -> Result<(), vibebooster_core::JournalError> {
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
    fn settle(&mut self, t: &Target, action: Action) {
        self.inner.settle(t, action);
    }
}

fn items_for(ts: &[Target]) -> Vec<PlanItem> {
    let (from, to) = Action::StopService.transition();
    ts.iter()
        .map(|t| PlanItem {
            rule_id: t.name.clone(),
            rule_reason: "crash test".into(),
            action: Action::StopService,
            target: Some(t.clone()),
            decision: Decision::Propose { from, to },
        })
        .collect()
}

fn encode(ts: &[Target]) -> String {
    ts.iter()
        .map(|t| format!("{}|{}", t.name, t.path))
        .collect::<Vec<_>>()
        .join(";")
}

fn decode(s: &str) -> Vec<Target> {
    s.split(';')
        .map(|x| {
            let (name, path) = x.split_once('|').unwrap();
            Target {
                pid: 0,
                created_filetime: 0,
                name: name.into(),
                path: path.into(),
            }
        })
        .collect()
}

/// Entry point of the process that gets killed. Does nothing in a normal run.
#[test]
#[ignore = "run only as a child of the service crash test"]
fn svc_harness() {
    let Ok(mode) = std::env::var("VB_SVC_HARNESS") else {
        return;
    };
    let seed: u64 = std::env::var("VB_SEED").unwrap().parse().unwrap();
    let mut store = Slow {
        inner: RegistryStore::new(&std::env::var("VB_SVC_VALUE").unwrap()),
        rng: Rng(seed),
    };
    let mut act = Slow {
        inner: ServiceActuator,
        rng: Rng(seed ^ 0x9e37_79b9),
    };
    match mode.as_str() {
        "apply" => {
            let its = items_for(&decode(&std::env::var("VB_SVC_TARGETS").unwrap()));
            let refs: Vec<&PlanItem> = its.iter().collect();
            apply(&refs, &mut store, &mut act).unwrap();
        }
        "restore" => {
            restore(&mut store, &mut act).unwrap();
        }
        _ => unreachable!(),
    }
}

fn run_and_kill(mode: &str, value: &str, ts: &[Target], seed: u64) {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "svc_harness",
            "--test-threads=1",
            "--quiet",
        ])
        .env("VB_SVC_HARNESS", mode)
        .env("VB_SVC_VALUE", value)
        .env("VB_SEED", seed.to_string())
        .env("VB_SVC_TARGETS", encode(ts))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn harness");
    std::thread::sleep(std::time::Duration::from_millis(Rng(seed).below(600)));
    let _ = child.kill(); // TerminateProcess: no cleanup runs, like a crash
    child.wait().unwrap();
}

/// (label, landed mid-way): real service states and journal entry states.
fn kill_point(value: &str, ts: &[Target]) -> (String, bool) {
    let stopped = ts
        .iter()
        .filter(|t| ServiceActuator.read(t, Action::StopService) != Ok(RUNNING))
        .count();
    let journal = match RegistryStore::new(value).load() {
        Ok(None) => "none".to_string(),
        Ok(Some(j)) => {
            let mut s: Vec<&str> = j.entries.iter().map(|e| e.state.as_str()).collect();
            s.sort_unstable();
            format!("[{}]", s.join(","))
        }
        Err(e) => format!("unreadable: {e}"),
    };
    let mid = (stopped > 0 && stopped < ts.len()) || journal.contains("pending");
    (
        format!("stopped {stopped}/{}, journal {journal}", ts.len()),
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
    eprintln!("service kill points during {phase}:");
    for (k, n) in &counts {
        eprintln!("  {n:>3}x  {k}");
    }
    let mid = points.iter().filter(|(_, m)| *m).count();
    eprintln!("  mid-way kills: {mid}/{}", points.len());
    assert!(mid >= 2, "only {mid} kills landed mid-way during {phase}");
}

fn assert_all_running_after_restore(value: &str, ts: &[Target], seed: u64) {
    let mut store = RegistryStore::new(value);
    let r = restore(&mut store, &mut ServiceActuator)
        .unwrap_or_else(|e| panic!("seed {seed}: restore failed: {e}"));
    assert!(r.closed, "seed {seed}: session left open: {:?}", r.journal);
    for t in ts {
        assert_eq!(
            ServiceActuator.read(t, Action::StopService),
            Ok(RUNNING),
            "seed {seed}: {} not running again",
            t.name
        );
    }
    assert!(store.load().unwrap().is_none(), "seed {seed}");
}

const SVC_RUNS: u64 = 15;

#[test]
fn killed_helper_during_apply_or_restore_then_restore_starts_all_again() {
    if !enabled() {
        return;
    }
    let svcs = [
        TestService::create("crash-a"),
        TestService::create("crash-b"),
    ];
    let ts: Vec<Target> = svcs.iter().map(|s| s.target.clone()).collect();
    let value = format!("TestCrash-{}", std::process::id());
    let _ = RegistryStore::new(&value).clear();

    let mut points = Vec::new();
    for i in 0..SVC_RUNS {
        let seed = 0x5eed_5000 + i;
        run_and_kill("apply", &value, &ts, seed);
        points.push(kill_point(&value, &ts));
        assert_all_running_after_restore(&value, &ts, seed);
    }
    report("apply", &points);

    let mut points = Vec::new();
    for i in 0..SVC_RUNS {
        let seed = 0x0dd5_5000 + i;
        let its = items_for(&ts);
        let refs: Vec<&PlanItem> = its.iter().collect();
        let j = apply(&refs, &mut RegistryStore::new(&value), &mut ServiceActuator).unwrap();
        assert!(j.is_open(), "seed {seed}: nothing stopped");
        run_and_kill("restore", &value, &ts, seed);
        points.push(kill_point(&value, &ts));
        assert_all_running_after_restore(&value, &ts, seed);
    }
    report("restore", &points);
}

// ---------- ACL (VIB-8b section 5 item 4) ----------

/// The machine journal key is readable but not writable by a standard user:
/// re-checked with this process's token restricted like a standard user's
/// (Administrators deny-only, no privileges), impersonated on this thread.
#[test]
fn machine_journal_key_is_not_writable_by_a_standard_user() {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser,
        RevertToSelf, SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE,
        TOKEN_QUERY, WinBuiltinAdministratorsSid,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, RegCloseKey, RegOpenKeyExW,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    if !enabled() {
        return;
    }
    // Make sure the key exists (created elevated, as the helper does).
    let value = format!("TestAcl-{}", std::process::id());
    let mut store = RegistryStore::new(&value);
    store
        .save(&vibebooster_core::Journal {
            version: vibebooster_core::JOURNAL_VERSION,
            session_id: "acl".into(),
            started_at_unix_ms: 1,
            entries: vec![],
        })
        .unwrap();

    let open = |rights: u32| -> u32 {
        let k = wide(r"SOFTWARE\VibeBooster");
        let mut h: HKEY = ptr::null_mut();
        // SAFETY: valid subkey string and out-pointer.
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, k.as_ptr(), 0, rights, &mut h) };
        if rc == 0 {
            // SAFETY: key just opened, closed once.
            unsafe { RegCloseKey(h) };
        }
        rc
    };
    assert_eq!(open(KEY_SET_VALUE), 0, "elevated helper can write");

    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: pseudo-handle of this process; valid out-pointer.
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_ASSIGN_PRIMARY,
            &mut token,
        )
    };
    assert!(ok != 0);
    let mut sid = [0u8; 68];
    let mut len = sid.len() as u32;
    // SAFETY: buffer of SECURITY_MAX_SID_SIZE bytes; valid out-pointers.
    let ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut len,
        )
    };
    assert!(ok != 0);
    let disable = SID_AND_ATTRIBUTES {
        Sid: sid.as_mut_ptr().cast(),
        Attributes: 0,
    };
    let mut restricted: HANDLE = ptr::null_mut();
    // SAFETY: valid token; one SID to make deny-only; all privileges removed.
    let ok = unsafe {
        CreateRestrictedToken(
            token,
            DISABLE_MAX_PRIVILEGE,
            1,
            &disable,
            0,
            ptr::null(),
            0,
            ptr::null(),
            &mut restricted,
        )
    };
    assert!(ok != 0);
    // SAFETY: valid token from CreateRestrictedToken; reverted below.
    assert!(unsafe { ImpersonateLoggedOnUser(restricted) } != 0);
    let (write, read) = (open(KEY_SET_VALUE), open(KEY_QUERY_VALUE));
    // SAFETY: ends the impersonation started above; handles closed once.
    unsafe {
        RevertToSelf();
        CloseHandle(restricted);
        CloseHandle(token);
    }
    let _ = store.clear();
    assert_eq!(
        write, 5,
        "a standard user must get ERROR_ACCESS_DENIED for writing"
    );
    assert_eq!(
        read, 0,
        "a standard user can read (for `vibebooster status`)"
    );
}
