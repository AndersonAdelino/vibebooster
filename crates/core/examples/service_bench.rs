//! Gain benchmark for `stop_service` (threat model VIB-8b, section 5 item 5).
//!
//! Must run elevated, on a service the maintainer chose and approved. Each rep:
//! measure (service running), stop it through the real machine journal +
//! `ServiceActuator`, wait, measure, `restore`, wait, measure. Memory is read
//! with the scanner's own APIs: commit charge, available physical memory and
//! the service process's private bytes. The journal uses its own registry value
//! (`BenchJournal`), never the real session's. A failure still runs `restore`.
//!
//! Run (elevated): `service_bench <service> <exe path> [reps] [out file]`

#[cfg(not(windows))]
fn main() {
    eprintln!("service_bench requires Windows.");
}

#[cfg(windows)]
fn main() {
    std::process::exit(win::main());
}

#[cfg(windows)]
mod win {
    use std::fmt::Write;
    use std::time::Duration;
    use vibebooster_core::{
        Action, Decision, EntryState, HelperLock, PlanItem, RegistryStore, ServiceActuator, Source,
        Store, Target, Win32Source, apply, is_elevated, restore,
    };

    const MIB: f64 = 1024.0 * 1024.0;
    const SETTLE: Duration = Duration::from_secs(8);

    struct Sample {
        commit_mib: f64,
        available_mib: f64,
        service_private_mib: Option<f64>,
    }

    fn sample(name: &str) -> Sample {
        let mut src = Win32Source::default();
        let m = src.memory();
        let pid = vibebooster_core::scan(&mut src, Duration::from_millis(100))
            .ok()
            .and_then(|s| {
                s.services
                    .ok()?
                    .into_iter()
                    .find(|x| x.name.eq_ignore_ascii_case(name))?
                    .pid
            });
        Sample {
            commit_mib: m.commit_total_bytes.unwrap_or(0) as f64 / MIB,
            available_mib: m.available_physical_bytes.unwrap_or(0) as f64 / MIB,
            service_private_mib: pid
                .and_then(|p| src.probe(p).ok())
                .and_then(|d| d.private_bytes)
                .map(|b| b as f64 / MIB),
        }
    }

    fn median(v: &mut [f64]) -> f64 {
        v.sort_by(|a, b| a.total_cmp(b));
        v[v.len() / 2]
    }

    pub fn main() -> i32 {
        let args: Vec<String> = std::env::args().collect();
        let (Some(name), Some(exe)) = (args.get(1), args.get(2)) else {
            eprintln!("usage: service_bench <service> <exe path> [reps] [out file]");
            return 2;
        };
        let reps: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);
        let out = args.get(4).cloned();
        if !is_elevated() {
            eprintln!("service_bench must run elevated.");
            return 2;
        }
        let _lock = match HelperLock::acquire() {
            Ok(l) => l,
            Err(e) => {
                eprintln!("{e}");
                return 1;
            }
        };
        let target = Target {
            pid: 0,
            created_filetime: 0,
            name: name.clone(),
            path: exe.clone(),
        };
        let (from, to) = Action::StopService.transition();
        let item = PlanItem {
            rule_id: "bench".into(),
            rule_reason: "bench".into(),
            action: Action::StopService,
            target: Some(target),
            decision: Decision::Propose { from, to },
        };
        let mut store = RegistryStore::new("BenchJournal");
        let mut log = String::new();
        let _ = writeln!(log, "service: {name}, reps: {reps}");
        let _ = writeln!(
            log,
            "rep  commit_run  commit_stop  commit_back  avail_run  avail_stop  avail_back  svc_private"
        );
        let (mut dc, mut da, mut back) = (Vec::new(), Vec::new(), Vec::new());
        let mut code = 0;
        for rep in 1..=reps {
            std::thread::sleep(SETTLE);
            let run = sample(name);
            let applied = apply(&[&item], &mut store, &mut ServiceActuator);
            let ok = matches!(&applied, Ok(j) if j.entries.first().map(|e| e.state) == Some(EntryState::Applied));
            std::thread::sleep(SETTLE);
            let stop = sample(name);
            // Always undo, whatever happened above.
            let restored = restore(&mut store, &mut ServiceActuator);
            std::thread::sleep(SETTLE);
            let after = sample(name);
            if !ok || !matches!(restored, Ok(ref r) if r.closed) {
                let _ = writeln!(log, "rep {rep}: apply {applied:?} / restore {restored:?}");
                code = 1;
                break;
            }
            let _ = writeln!(
                log,
                "{rep:>3}  {:>10.0}  {:>11.0}  {:>11.0}  {:>9.0}  {:>10.0}  {:>10.0}  {:>11}",
                run.commit_mib,
                stop.commit_mib,
                after.commit_mib,
                run.available_mib,
                stop.available_mib,
                after.available_mib,
                run.service_private_mib
                    .map_or("?".into(), |v| format!("{v:.1}"))
            );
            dc.push(run.commit_mib - stop.commit_mib);
            da.push(stop.available_mib - run.available_mib);
            back.push(after.service_private_mib.is_some());
        }
        if code == 0 && !dc.is_empty() {
            let _ = writeln!(
                log,
                "median freed: commit {:.0} MiB, available +{:.0} MiB; service running again after every rep: {}",
                median(&mut dc),
                median(&mut da),
                back.iter().all(|b| *b)
            );
        }
        // The real machine journal value is untouched; make sure ours is gone.
        let _ = store.clear();
        print!("{log}");
        if let Some(p) = out {
            let _ = std::fs::write(p, &log);
        }
        code
    }
}
