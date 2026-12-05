//! Elevated helper for services (threat model VIB-8b, decision H2).
//!
//! `vibebooster helper apply|restore` is started by `boost --experimental` /
//! `restore` through UAC. It trusts nothing from the non-elevated side: it
//! re-reads the rules, re-scans, re-plans and asks per service **in its own
//! elevated console** (UIPI keeps non-elevated programs from typing there). It
//! does one job and exits. The machine journal is the admin-only registry store.

use crate::human;
use std::io::{BufRead, Write};
use std::process::ExitCode;
use vibebooster_core::{
    HelperLock, Journal, RegistryStore, ServiceActuator, Store, is_elevated, launch_elevated,
};

const UAC_NOTE: &str = "\
Services need administrator rights. Windows will ask for permission (UAC).
The publisher shows as unknown: VibeBooster is not code-signed yet.
The questions continue in the new window.";

/// Shown in the elevated window before any question.
#[cfg(feature = "experimental-services")]
const HELPER_WARNING: &str = "\
VibeBooster administrator helper (experimental).
- Stops the services you approve below until `vibebooster restore`.
- Never changes their startup type and never touches Windows or security services.
- A service may restart itself (its own recovery settings); then nothing is saved.";

fn pause() {
    print!("\nPress Enter to close this window.");
    let _ = std::io::stdout().flush();
    let _ = std::io::stdin().lock().read_line(&mut String::new());
}

fn render(title: &str, j: &Journal) {
    print!("{}", human::render_entries(title, j));
}

/// `vibebooster helper <mode>`; only meaningful when started elevated.
pub fn run(mode: &str) -> ExitCode {
    if !is_elevated() {
        eprintln!(
            "vibebooster: `helper` is started by `boost --experimental` or `restore` with \
             administrator rights; it does nothing on its own."
        );
        return ExitCode::from(2);
    }
    let _lock = match HelperLock::acquire() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("vibebooster: {e}");
            pause();
            return ExitCode::from(1);
        }
    };
    let code = match mode {
        #[cfg(feature = "experimental-services")]
        "apply" => apply(),
        "restore" => restore(),
        _ => {
            eprintln!("vibebooster: unknown helper mode");
            ExitCode::from(2)
        }
    };
    pause();
    code
}

#[cfg(feature = "experimental-services")]
fn apply() -> ExitCode {
    let mut store = RegistryStore::default();
    match store.load() {
        Ok(Some(j)) if j.is_open() => {
            println!("A services session is already open. Run `vibebooster restore` first.");
            return ExitCode::from(1);
        }
        Ok(_) => {}
        Err(e) => {
            eprintln!("vibebooster: {e}");
            return ExitCode::from(1);
        }
    }
    // The rules file is untrusted input; the per-service question below is the
    // consent, not the file.
    let Some(dir) = crate::data_dir() else {
        eprintln!("vibebooster: LOCALAPPDATA is not set; cannot find the rules.");
        return ExitCode::from(1);
    };
    let rules = match vibebooster_core::load_rules(&dir.join("rules.toml"), false) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("vibebooster: {e}");
            return ExitCode::from(1);
        }
    };
    let opts = crate::parse_opts(&[], false).expect("defaults parse");
    let s = match crate::scan(&opts) {
        Ok(s) => crate::with_service_configs(s, &rules),
        Err(code) => return code,
    };
    let plan = vibebooster_core::plan(&s, &vibebooster_core::protect(&s), &rules);
    let proposed: Vec<&vibebooster_core::PlanItem> = plan
        .proposed()
        .filter(|i| !i.action.is_process_action())
        .collect();
    if proposed.is_empty() {
        println!(
            "No service to stop (see `vibebooster boost --dry-run` for why). Nothing changed."
        );
        return ExitCode::SUCCESS;
    }
    println!("{HELPER_WARNING}");
    let consented = match crate::boost::ask_each(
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
        println!("\nNo service approved. Nothing changed.");
        return ExitCode::SUCCESS;
    }
    // The actuator re-checks name, executable, own process, state and running
    // dependents on the service handle right before each stop (S4).
    match vibebooster_core::apply(&consented, &mut store, &mut ServiceActuator) {
        Ok(j) => {
            render("Services", &j);
            if j.is_open() {
                println!("\nUndo with: vibebooster restore");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("vibebooster: {e}. Run `vibebooster restore`.");
            ExitCode::from(1)
        }
    }
}

fn restore() -> ExitCode {
    match vibebooster_core::restore(&mut RegistryStore::default(), &mut ServiceActuator) {
        Ok(r) => {
            match &r.journal {
                None => println!("No service to start again."),
                Some(j) => render("Services restore", j),
            }
            if r.closed {
                println!("\nServices session closed.");
                ExitCode::SUCCESS
            } else {
                println!("\nSome services are still open; run `vibebooster restore` again.");
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("vibebooster: {e}");
            ExitCode::from(1)
        }
    }
}

fn launch(args: &str) -> ExitCode {
    println!("\n{UAC_NOTE}");
    match launch_elevated(args) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(c) => {
            println!("The administrator helper ended with code {c}. Run `vibebooster status`.");
            ExitCode::from(1)
        }
        Err(1223) => {
            println!("You declined the Windows prompt. No service was changed.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("vibebooster: could not start the administrator helper (Win32 error {e}).");
            ExitCode::from(1)
        }
    }
}

/// After the process part of `boost --experimental`, when enabled
/// `stop_service` rules exist.
#[cfg(feature = "experimental-services")]
pub fn offer_apply() -> ExitCode {
    launch("helper apply")
}

/// Machine journal with something still to undo (read-only check).
pub fn services_open() -> Option<Journal> {
    RegistryStore::default()
        .load()
        .ok()
        .flatten()
        .filter(Journal::is_open)
}

/// After the process part of `restore`.
pub fn offer_restore() -> Option<ExitCode> {
    services_open()?;
    println!("\nServices stopped by VibeBooster must be started again.");
    Some(launch("helper restore"))
}
