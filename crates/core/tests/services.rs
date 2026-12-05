//! `stop_service` planning (threat model VIB-8b, H1) on fixtures. Read-only:
//! nothing here stops anything.

mod common;

use vibebooster_core::{
    Decision, Reason, Service, ServiceConfig, ServiceState, Snapshot, StartType, parse_rules, plan,
    protect, service_exe,
};

#[test]
fn service_exe_parses_quotes_arguments_and_systemroot() {
    let w = Some(r"C:\Windows");
    for (image, want) in [
        (
            r#""C:\Program Files\Vendor\upd.exe" -run"#,
            Some(r"C:\Program Files\Vendor\upd.exe"),
        ),
        (r"C:\Vendor\svc.exe /service", Some(r"C:\Vendor\svc.exe")),
        (
            r"C:\Program Files\Vendor\svc.EXE",
            Some(r"C:\Program Files\Vendor\svc.EXE"),
        ),
        (
            r"%SystemRoot%\System32\svchost.exe -k netsvcs",
            Some(r"C:\Windows\System32\svchost.exe"),
        ),
        (
            r"\SystemRoot\System32\x.exe",
            Some(r"C:\Windows\System32\x.exe"),
        ),
        (r"System32\drivers\x.sys", None),
        (r"relative\x.exe", None),
        ("", None),
    ] {
        assert_eq!(service_exe(image, w).as_deref(), want, "{image}");
    }
    assert_eq!(service_exe(r"%SystemRoot%\x.exe", None), None);
}

const EXE: &str = r"C:\Program Files\Vendor\updater.exe";

fn rules(name: &str, path: &str) -> Vec<vibebooster_core::Rule> {
    parse_rules(&format!(
        "schema_version = 1\n\n[[rule]]\nid = \"svc\"\nenabled = true\naction = \"stop_service\"\nmatch_name = \"{name}\"\nmatch_path = '{path}'\nreason = \"Updater not needed while coding\"\n"
    ))
    .unwrap()
}

fn snap(state: ServiceState, shared: bool, cfg: Option<ServiceConfig>) -> Snapshot {
    let mut s = common::snapshot(&common::workspace());
    s.services = Ok(vec![Service {
        name: "VendorUpdate".into(),
        display_name: "Vendor Update".into(),
        state,
        pid: None,
        shared_process: shared,
    }]);
    s.service_configs = cfg.into_iter().collect();
    s
}

fn cfg(path: &str, deps: Option<u32>) -> ServiceConfig {
    ServiceConfig {
        name: "VendorUpdate".into(),
        binary_path: Some(path.into()),
        start_type: StartType::Auto,
        own_process: true,
        running_dependents: deps,
    }
}

fn decision(s: &Snapshot, name: &str, path: &str) -> String {
    let p = plan(s, &protect(s), &rules(name, path));
    match &p.items[0].decision {
        Decision::Propose { from, to } => format!("{}>{}", from.as_str(), to.as_str()),
        Decision::Skip(k) => k.label().to_string(),
    }
}

#[test]
fn only_running_own_process_third_party_services_without_dependents() {
    let ok = snap(ServiceState::Running, false, Some(cfg(EXE, Some(0))));
    assert_eq!(decision(&ok, "vendorupdate", EXE), "running>stopped");

    // Name and executable must both match.
    assert_eq!(decision(&ok, "Other", EXE), "no_matching_service");
    assert_eq!(
        decision(&ok, "VendorUpdate", r"C:\Elsewhere\updater.exe"),
        "no_matching_service"
    );

    let cases = [
        (
            snap(ServiceState::Stopped, false, Some(cfg(EXE, Some(0)))),
            "service_not_running",
        ),
        (
            snap(ServiceState::Running, true, Some(cfg(EXE, Some(0)))),
            "shared_service_host",
        ),
        (
            snap(ServiceState::Running, false, Some(cfg(EXE, Some(2)))),
            "has_running_dependents",
        ),
        (
            snap(ServiceState::Running, false, Some(cfg(EXE, None))),
            "service_info_unknown",
        ),
        (
            snap(ServiceState::Running, false, None),
            "service_info_unknown",
        ),
    ];
    for (s, want) in cases {
        assert_eq!(decision(&s, "VendorUpdate", EXE), want);
    }

    let mut shared = cfg(EXE, Some(0));
    shared.own_process = false;
    let s = snap(ServiceState::Running, false, Some(shared));
    assert_eq!(decision(&s, "VendorUpdate", EXE), "shared_service_host");
}

#[test]
fn windows_security_and_workspace_services_are_protected() {
    for (path, reason) in [
        (r"C:\Windows\System32\spoolsv.exe", Reason::WindowsComponent),
        (
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe",
            Reason::CriticalSystem,
        ),
        (
            r"C:\Program Files\Docker\Docker\resources\com.docker.backend.exe",
            Reason::Workspace(vibebooster_core::Category::Virtualization),
        ),
    ] {
        let s = snap(ServiceState::Running, false, Some(cfg(path, Some(0))));
        let p = plan(&s, &protect(&s), &rules("VendorUpdate", path));
        match &p.items[0].decision {
            Decision::Skip(vibebooster_core::Skip::Protected(rs)) => {
                assert!(rs.contains(&reason), "{path}: {rs:?}")
            }
            d => panic!("{path}: {d:?}"),
        }
    }
    // Unknown Windows directory: everything protected.
    let mut s = snap(ServiceState::Running, false, Some(cfg(EXE, Some(0))));
    s.windows_dir = None;
    assert_eq!(decision(&s, "VendorUpdate", EXE), "protected");
}

#[test]
fn services_are_never_applied_through_the_process_journal() {
    let s = snap(ServiceState::Running, false, Some(cfg(EXE, Some(0))));
    let p = plan(&s, &protect(&s), &rules("VendorUpdate", EXE));
    let item = &p.items[0];
    assert!(!item.action.is_process_action());
    assert!(vibebooster_core::revalidate(item, &s, &protect(&s)).is_err());
}
