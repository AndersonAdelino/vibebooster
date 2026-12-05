//! `boost --experimental`: per-item consent, revalidation and apply.
//! Compiled only with the `experimental-actions` feature (threat model D4).

use crate::{Opts, data_dir, human, rules_for, scan};
use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;
use vibebooster_core::{Decision, PlanItem};

/// Only an explicit "y" or "yes" is consent. Empty, EOF or anything else is no.
fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Asks once per proposal (threat model T8). Nothing is remembered as consent.
pub(crate) fn ask_each<'a>(
    items: &[&'a PlanItem],
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> std::io::Result<Vec<&'a PlanItem>> {
    let mut yes = Vec::new();
    for &i in items {
        let (Decision::Propose { from, to }, Some(t)) = (&i.decision, &i.target) else {
            continue;
        };
        write!(
            out,
            "\n[{}] {} PID {}\n    {}\n    why: {}\n    {}: {} -> {}. Apply? [y/N] ",
            i.rule_id,
            t.name,
            t.pid,
            t.path,
            i.rule_reason,
            i.action.as_str(),
            from.as_str(),
            to.as_str()
        )?;
        out.flush()?;
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            break; // EOF: no further consent
        }
        if is_yes(&line) {
            yes.push(i);
        }
    }
    Ok(yes)
}

const BOOST_WARNING: &str = "\
EXPERIMENTAL.
- lower_priority only changes how Windows shares CPU time. eco (EcoQoS) asks
  Windows to run the process slower and more efficiently, even when the CPU is
  idle. Neither frees memory or speeds up disk; no gain is promised.
- Programs started by a lowered process also start at below normal priority
  (EcoQoS is not inherited). `vibebooster restore` reports them but does not
  change them.
- Undo everything with: vibebooster restore";

pub fn run_boost(o: &Opts) -> ExitCode {
    let processes = run_process_boost(o);
    #[cfg(all(windows, feature = "experimental-services"))]
    if processes == ExitCode::SUCCESS && has_service_rules(o) {
        return crate::helper::offer_apply();
    }
    processes
}

#[cfg(all(windows, feature = "experimental-services"))]
fn has_service_rules(o: &Opts) -> bool {
    rules_for(o).is_ok_and(|(_, rules)| {
        rules
            .iter()
            .any(|r| r.enabled && !r.action.is_process_action())
    })
}

fn run_process_boost(o: &Opts) -> ExitCode {
    if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        eprintln!("vibebooster: boost --experimental needs an interactive console (no piping).");
        return ExitCode::from(2);
    }
    let Some(dir) = data_dir() else {
        eprintln!("vibebooster: LOCALAPPDATA is not set; cannot keep a journal.");
        return ExitCode::from(1);
    };
    let (_, rules) = match rules_for(o) {
        Ok(r) => r,
        Err(code) => return code,
    };
    if let Err(e) = session_free(&dir) {
        eprintln!("vibebooster: {e}");
        return ExitCode::from(1);
    }
    let s = match scan(o) {
        Ok(s) => crate::with_service_configs(s, &rules),
        Err(code) => return code,
    };
    let plan = vibebooster_core::plan(&s, &vibebooster_core::protect(&s), &rules);
    let mut proposed: Vec<&PlanItem> = plan.proposed().collect();
    proposed.retain(|i| {
        let svc = !i.action.is_process_action();
        if svc {
            println!(
                "  [{}] stop_service: {}",
                i.rule_id,
                if cfg!(feature = "experimental-services") {
                    "asked next in the administrator window"
                } else {
                    "not available in this build"
                }
            );
        }
        !svc
    });
    if !cfg!(feature = "experimental-eco") {
        proposed.retain(|i| {
            let eco = i.action == vibebooster_core::Action::Eco;
            if eco {
                println!(
                    "  skipped [{}]: eco is not available in this build (no measured gain yet)",
                    i.rule_id
                );
            }
            !eco
        });
    }
    if proposed.is_empty() {
        println!(
            "Nothing to propose (see `vibebooster boost --dry-run` for why). Nothing changed."
        );
        return ExitCode::SUCCESS;
    }
    println!("{BOOST_WARNING}");
    let consented = match ask_each(
        &proposed,
        &mut std::io::stdin().lock(),
        &mut std::io::stdout(),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vibebooster: cannot read your answer: {e}. Nothing changed.");
            return ExitCode::from(1);
        }
    };
    if consented.is_empty() {
        println!("\nNo change approved. Nothing changed.");
        return ExitCode::SUCCESS;
    }

    // The world may have moved while the user was reading: re-check everything.
    let fresh = match scan(o) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let fresh_prot = vibebooster_core::protect(&fresh);
    let mut ready = Vec::new();
    for i in consented {
        match vibebooster_core::revalidate(i, &fresh, &fresh_prot) {
            Ok(()) => ready.push(i),
            Err(why) => println!("  skipped [{}]: {why}", i.rule_id),
        }
    }
    if ready.is_empty() {
        println!("\nNothing applied. Nothing changed.");
        return ExitCode::SUCCESS;
    }
    apply_with_lock(&dir, &ready)
}

/// Refuses early (before any question) when a session is already open.
fn session_free(dir: &std::path::Path) -> Result<(), String> {
    use vibebooster_core::SessionState;
    match vibebooster_core::status(dir)
        .map_err(|e| e.to_string())?
        .state
    {
        SessionState::Idle => Ok(()),
        _ => Err("a session is already open; run `vibebooster restore` first.".into()),
    }
}

#[cfg(windows)]
fn apply_with_lock(dir: &std::path::Path, items: &[&PlanItem]) -> ExitCode {
    use vibebooster_core::{FileStore, SessionLock, Win32Actuator};
    let _lock = match SessionLock::acquire(dir) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("vibebooster: {e}");
            return ExitCode::from(1);
        }
    };
    match vibebooster_core::apply(
        items,
        &mut FileStore::new(dir),
        &mut Win32Actuator::default(),
    ) {
        Ok(j) => {
            print!("{}", human::render_entries("Applied", &j));
            if j.is_open() {
                println!("\nUndo with: vibebooster restore");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("vibebooster: {e}. Run `vibebooster status`.");
            ExitCode::from(1)
        }
    }
}

#[cfg(not(windows))]
fn apply_with_lock(_dir: &std::path::Path, _items: &[&PlanItem]) -> ExitCode {
    eprintln!("vibebooster: boost requires Windows.");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proposal(id: &str) -> PlanItem {
        PlanItem {
            rule_id: id.into(),
            rule_reason: "test".into(),
            action: vibebooster_core::Action::LowerPriority,
            target: Some(vibebooster_core::Target {
                pid: 1,
                created_filetime: 1,
                name: "a.exe".into(),
                path: r"C:\a.exe".into(),
            }),
            decision: Decision::Propose {
                from: vibebooster_core::Setting::Priority(vibebooster_core::Priority::Normal),
                to: vibebooster_core::Setting::Priority(vibebooster_core::Priority::BelowNormal),
            },
        }
    }

    /// T8: only an explicit yes per item counts; EOF stops asking.
    #[test]
    fn consent_is_explicit_per_item() {
        for a in ["y\n", "YES\n", " y \r\n"] {
            assert!(is_yes(a), "{a:?}");
        }
        for a in ["", "\n", "n\n", "yy\n", "ye\n", "sure\n", "1\n"] {
            assert!(!is_yes(a), "{a:?}");
        }
        let (a, b, c) = (proposal("a"), proposal("b"), proposal("c"));
        let items = [&a, &b, &c];
        let mut out = Vec::new();
        let got = ask_each(&items, &mut "y\n\nyes\n".as_bytes(), &mut out).unwrap();
        assert_eq!(
            got.iter().map(|i| i.rule_id.as_str()).collect::<Vec<_>>(),
            ["a", "c"]
        );
        assert_eq!(String::from_utf8(out).unwrap().matches("[y/N]").count(), 3);
        let got = ask_each(&items, &mut "y\n".as_bytes(), &mut Vec::new()).unwrap();
        assert_eq!(got.len(), 1, "EOF after first answer is not consent");
        assert!(
            ask_each(&items, &mut "".as_bytes(), &mut Vec::new())
                .unwrap()
                .is_empty()
        );
    }
}
