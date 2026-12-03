//! `vibebooster` CLI. `scan`, `boost --dry-run` and `status` are read-only.
//! `boost --experimental` lowers priorities after per-item consent; `restore`
//! undoes it (threat model: docs/security/THREAT-MODEL-VIB-8.md).
//!
//! Exit codes: 0 success, 1 scan, rules or journal failure, 2 usage error or not implemented.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use vibebooster_core::{Decision, PlanItem};

const USAGE: &str = "\
VibeBooster (pre-release).

USAGE:
    vibebooster scan [--json] [--interval-ms <100..5000>]
    vibebooster boost --dry-run [--rules <file>] [--json] [--interval-ms <100..5000>]
    vibebooster boost --experimental [--rules <file>] [--interval-ms <100..5000>]
    vibebooster restore
    vibebooster status [--json]
    vibebooster --help | --version

COMMANDS:
    scan                  Read memory, CPU, processes, services and protection verdicts.
    boost --dry-run       Show what enabled rules would do. Executes nothing.
    boost --experimental  EXPERIMENTAL, not reviewed for release. Asks before each
                          change (interactive console only) and lowers the chosen
                          processes from normal to below normal priority.
    restore               Undo the last boost. Safe to repeat.
    status                Show whether a session is idle, active or needs recovery.

Data (rules.toml, journal.json) lives in %LOCALAPPDATA%\\VibeBooster (see rules/example.toml).
diagnose is not implemented yet.

EXIT CODES:
    0 success   1 scan, rules or journal failure   2 usage error / not implemented";

const DEFAULT_INTERVAL_MS: u64 = 500;

#[derive(Debug, PartialEq)]
struct Opts {
    json: bool,
    interval: Duration,
    dry_run: bool,
    experimental: bool,
    rules: Option<PathBuf>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            println!("vibebooster {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("scan") => match parse_opts(&args[1..], false) {
            Ok(o) => run_scan(&o),
            Err(e) => usage_error(&e),
        },
        Some("boost") => match parse_opts(&args[1..], true) {
            Ok(o) if o.dry_run => run_dry_run(&o),
            Ok(o) if o.experimental => run_boost(&o),
            Ok(_) => usage_error("boost needs --dry-run or --experimental"),
            Err(e) => usage_error(&e),
        },
        Some("restore") => match &args[1..] {
            [] => run_restore(),
            _ => usage_error("restore takes no options"),
        },
        Some("status") => match &args[1..] {
            [] => run_status(false),
            [j] if j == "--json" => run_status(true),
            _ => usage_error("status accepts only --json"),
        },
        Some(cmd @ "diagnose") => not_implemented(cmd),
        Some(other) => usage_error(&format!("unknown command '{other}'")),
    }
}

fn not_implemented(what: &str) -> ExitCode {
    eprintln!("vibebooster: '{what}' is not implemented yet.");
    ExitCode::from(2)
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("vibebooster: {msg}\n\n{USAGE}");
    ExitCode::from(2)
}

fn parse_opts(args: &[String], boost: bool) -> Result<Opts, String> {
    let mut o = Opts {
        json: false,
        interval: Duration::from_millis(DEFAULT_INTERVAL_MS),
        dry_run: false,
        experimental: false,
        rules: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => o.json = true,
            "--interval-ms" => {
                let v = it.next().ok_or("--interval-ms needs a value")?;
                let ms = v
                    .parse()
                    .ok()
                    .filter(|n| (100..=5000).contains(n))
                    .ok_or("--interval-ms must be an integer from 100 to 5000")?;
                o.interval = Duration::from_millis(ms);
            }
            "--dry-run" if boost => o.dry_run = true,
            "--experimental" if boost => o.experimental = true,
            "--rules" if boost => {
                o.rules = Some(it.next().ok_or("--rules needs a file path")?.into());
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    if o.experimental && (o.dry_run || o.json) {
        return Err("--experimental cannot be combined with --dry-run or --json".into());
    }
    Ok(o)
}

/// Per-user data directory (rules, journal, lock): `%LOCALAPPDATA%\VibeBooster`.
fn data_dir() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("VibeBooster"))
}

fn run_status(json: bool) -> ExitCode {
    let Some(dir) = data_dir() else {
        eprintln!("vibebooster: LOCALAPPDATA is not set; cannot locate the journal.");
        return ExitCode::from(1);
    };
    match vibebooster_core::status(&dir) {
        Ok(s) if json => {
            println!("{}", s.to_json());
            ExitCode::SUCCESS
        }
        Ok(s) => {
            print!("{}", human::render_status(&s));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("vibebooster: {e}");
            ExitCode::from(1)
        }
    }
}

/// Rules file to use and whether the user named it explicitly.
fn rules_path(o: &Opts) -> Option<(PathBuf, bool)> {
    if let Some(p) = &o.rules {
        return Some((p.clone(), true));
    }
    Some((data_dir()?.join("rules.toml"), false))
}

/// Reads and parses rules. A missing default file means "no rules", not an error.
fn load_rules(
    path: &std::path::Path,
    explicit: bool,
) -> Result<Vec<vibebooster_core::Rule>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => return Ok(vec![]),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.len() > 64 * 1024 {
        return Err(format!("{} is larger than 64 KiB", path.display()));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    vibebooster_core::parse_rules(&text).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(windows)]
fn scan(o: &Opts) -> Result<vibebooster_core::Snapshot, ExitCode> {
    let mut src = vibebooster_core::Win32Source::default();
    vibebooster_core::scan(&mut src, o.interval).map_err(|e| {
        eprintln!("vibebooster: scan failed: {e}");
        ExitCode::from(1)
    })
}

#[cfg(not(windows))]
fn scan(_o: &Opts) -> Result<vibebooster_core::Snapshot, ExitCode> {
    eprintln!("vibebooster: scan requires Windows.");
    Err(ExitCode::from(1))
}

fn run_scan(o: &Opts) -> ExitCode {
    let s = match scan(o) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let prot = vibebooster_core::protect(&s);
    if o.json {
        println!("{}", s.to_json_with(&prot));
    } else {
        print!("{}", human::render(&s, &prot));
    }
    ExitCode::SUCCESS
}

/// Rules file (path, named explicitly) and its parsed rules.
type Rules = (Option<(PathBuf, bool)>, Vec<vibebooster_core::Rule>);

/// Rules for `boost`, validated before spending time on a scan.
fn rules_for(o: &Opts) -> Result<Rules, ExitCode> {
    let source = rules_path(o);
    let rules = match &source {
        Some((path, explicit)) => load_rules(path, *explicit).map_err(|e| {
            eprintln!("vibebooster: {e}");
            ExitCode::from(1)
        })?,
        None => vec![],
    };
    Ok((source, rules))
}

fn run_dry_run(o: &Opts) -> ExitCode {
    let (source, rules) = match rules_for(o) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let s = match scan(o) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let plan = vibebooster_core::plan(&s, &vibebooster_core::protect(&s), &rules);
    if o.json {
        println!("{}", plan.to_json());
    } else {
        print!(
            "{}",
            human::render_plan(
                &plan,
                source.as_ref().map(|(p, _)| p.as_path()),
                rules.len()
            )
        );
    }
    ExitCode::SUCCESS
}

/// Only an explicit "y" or "yes" is consent. Empty, EOF or anything else is no.
fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Asks once per proposal (threat model T8). Nothing is remembered as consent.
fn ask_each<'a>(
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
            "\n[{}] {} PID {}\n    {}\n    why: {}\n    {} -> {}. Apply? [y/N] ",
            i.rule_id,
            t.name,
            t.pid,
            t.path,
            i.rule_reason,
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
EXPERIMENTAL: not independently reviewed and not part of any release.
- Priority only changes how Windows shares CPU time. It does not free memory
  or speed up disk; no gain is promised.
- Programs started by a lowered process also start at below normal priority.
  `vibebooster restore` reports them but does not change them.
- Undo everything with: vibebooster restore";

fn run_boost(o: &Opts) -> ExitCode {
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
        Ok(s) => s,
        Err(code) => return code,
    };
    let plan = vibebooster_core::plan(&s, &vibebooster_core::protect(&s), &rules);
    let proposed: Vec<&PlanItem> = plan.proposed().collect();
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

#[cfg(windows)]
fn run_restore() -> ExitCode {
    use vibebooster_core::{FileStore, SessionLock, Win32Actuator};
    let Some(dir) = data_dir() else {
        eprintln!("vibebooster: LOCALAPPDATA is not set; cannot locate the journal.");
        return ExitCode::from(1);
    };
    let _lock = match SessionLock::acquire(&dir) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("vibebooster: {e}");
            return ExitCode::from(1);
        }
    };
    let r =
        match vibebooster_core::restore(&mut FileStore::new(&dir), &mut Win32Actuator::default()) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("vibebooster: {e}");
                return ExitCode::from(1);
            }
        };
    let Some(j) = r.journal else {
        println!("Nothing to restore.");
        return ExitCode::SUCCESS;
    };
    print!("{}", human::render_entries("Restore", &j));
    // T9: report only.
    let opts = parse_opts(&[], false).expect("defaults parse");
    if let Ok(s) = scan(&opts) {
        let kids = j.inherited_low_priority(&s);
        if !kids.is_empty() {
            println!("\nStarted by a lowered process during the session and still below normal");
            println!("(inherited from it; left as is, change them yourself if you want):");
            for p in kids {
                println!("  PID {}  {}", p.pid, p.name);
            }
        }
    }
    if r.closed {
        println!("\nSession closed.");
        ExitCode::SUCCESS
    } else {
        println!("\nSome entries are still open; run `vibebooster restore` again.");
        ExitCode::from(1)
    }
}

#[cfg(not(windows))]
fn apply_with_lock(_dir: &std::path::Path, _items: &[&PlanItem]) -> ExitCode {
    eprintln!("vibebooster: boost requires Windows.");
    ExitCode::from(1)
}

#[cfg(not(windows))]
fn run_restore() -> ExitCode {
    eprintln!("vibebooster: restore requires Windows.");
    ExitCode::from(1)
}

mod human {
    use std::fmt::Write;
    use vibebooster_core::{Access, Decision, Plan, ProtectionSet, ServiceState, Skip, Snapshot};

    pub fn render_status(s: &vibebooster_core::Status) -> String {
        use vibebooster_core::SessionState;
        let mut o = String::new();
        let w = &mut o;
        let state = match s.state {
            SessionState::Idle => "idle (nothing to restore)",
            SessionState::Active => "active (changes applied; restore would undo them)",
            SessionState::RecoveryRequired => "RECOVERY REQUIRED (no new session until resolved)",
        };
        writeln!(w, "VibeBooster status\n").unwrap();
        writeln!(w, "  Session   {state}").unwrap();
        writeln!(w, "  Journal   {}", s.journal_path.display()).unwrap();
        if let Some(j) = &s.journal {
            let mut counts: Vec<(&str, usize)> = Vec::new();
            for e in &j.entries {
                match counts.iter_mut().find(|(k, _)| *k == e.state.as_str()) {
                    Some((_, n)) => *n += 1,
                    None => counts.push((e.state.as_str(), 1)),
                }
            }
            let list: Vec<String> = counts.iter().map(|(k, n)| format!("{n} {k}")).collect();
            writeln!(w, "  Session id {} ({})", j.session_id, list.join(", ")).unwrap();
        }
        if let Some(p) = &s.problem {
            writeln!(w, "  Problem   {p}").unwrap();
        }
        writeln!(
            w,
            "  Lock      {}",
            if s.lock_held {
                "held by another VibeBooster process"
            } else {
                "free"
            }
        )
        .unwrap();
        o
    }

    pub fn render_entries(title: &str, j: &vibebooster_core::Journal) -> String {
        let mut o = format!("\n{title} (session {}):\n", j.session_id);
        for e in &j.entries {
            let _ = writeln!(
                o,
                "  [{}] PID {} {}: {}{}",
                e.rule_id,
                e.target.pid,
                e.target.name,
                e.state.as_str(),
                e.error
                    .as_deref()
                    .map_or(String::new(), |m| format!(" ({m})"))
            );
        }
        o
    }

    pub fn render_plan(
        p: &Plan,
        rules_file: Option<&std::path::Path>,
        rule_count: usize,
    ) -> String {
        let mut o = String::new();
        let w = &mut o;
        writeln!(w, "VibeBooster boost --dry-run (nothing is changed)\n").unwrap();
        match rules_file {
            Some(f) if rule_count > 0 => writeln!(w, "Rules: {} ({rule_count})", f.display()),
            Some(f) => writeln!(
                w,
                "Rules: none at {} (copy rules/example.toml there to start)",
                f.display()
            ),
            None => writeln!(
                w,
                "Rules: none (LOCALAPPDATA is not set; use --rules <file>)"
            ),
        }
        .unwrap();

        let proposed: Vec<_> = p.proposed().collect();
        writeln!(
            w,
            "\nProposed ({}), each would need your explicit consent:",
            proposed.len()
        )
        .unwrap();
        if proposed.is_empty() {
            writeln!(w, "  (none)").unwrap();
        }
        for i in &proposed {
            let (Decision::Propose { from, to }, Some(t)) = (&i.decision, &i.target) else {
                continue;
            };
            writeln!(
                w,
                "  [{}] {} {} -> {}  PID {}  {}\n      {}\n      why: {}",
                i.rule_id,
                i.action.as_str(),
                from.as_str(),
                to.as_str(),
                t.pid,
                t.name,
                t.path,
                i.rule_reason
            )
            .unwrap();
        }

        let skipped: Vec<_> = p
            .items
            .iter()
            .filter_map(|i| match &i.decision {
                Decision::Skip(s) => Some((i, s)),
                _ => None,
            })
            .collect();
        writeln!(w, "\nSkipped ({}):", skipped.len()).unwrap();
        for (i, s) in skipped {
            let target = i
                .target
                .as_ref()
                .map_or(String::new(), |t| format!(" PID {} {}", t.pid, t.name));
            let detail = match s {
                Skip::Protected(rs) => format!(
                    " ({})",
                    rs.iter().map(|r| r.label()).collect::<Vec<_>>().join(", ")
                ),
                Skip::NotNormalPriority(p) => format!(" (currently {})", p.as_str()),
                _ => String::new(),
            };
            writeln!(w, "  [{}]{target}: {}{detail}", i.rule_id, s.label()).unwrap();
        }
        writeln!(
            w,
            "\nNothing was changed. To apply (experimental, asks per item): vibebooster boost --experimental"
        )
        .unwrap();
        o
    }

    const TOP: usize = 10;

    pub fn bytes(v: Option<u64>) -> String {
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        const MIB: f64 = 1024.0 * 1024.0;
        match v {
            None => "?".into(),
            Some(b) if b as f64 >= GIB => format!("{:.1} GiB", b as f64 / GIB),
            Some(b) => format!("{:.1} MiB", b as f64 / MIB),
        }
    }

    pub fn render(s: &Snapshot, prot: &ProtectionSet) -> String {
        let mut o = String::new();
        let m = &s.memory;
        let w = &mut o;
        writeln!(
            w,
            "VibeBooster scan (read-only, schema v{})",
            s.schema_version
        )
        .unwrap();
        writeln!(
            w,
            "  taken at unix ms {}, scan took {} ms\n",
            s.taken_at_unix_ms.map_or("?".into(), |t| t.to_string()),
            s.scan_duration_ms
        )
        .unwrap();
        writeln!(w, "Memory").unwrap();
        writeln!(
            w,
            "  Physical    {} available of {}",
            bytes(m.available_physical_bytes),
            bytes(m.total_physical_bytes)
        )
        .unwrap();
        writeln!(
            w,
            "  Commit      {} of limit {} (peak {})",
            bytes(m.commit_total_bytes),
            bytes(m.commit_limit_bytes),
            bytes(m.commit_peak_bytes)
        )
        .unwrap();
        writeln!(
            w,
            "  File cache  {} (reusable, not memory pressure)",
            bytes(m.system_cache_bytes)
        )
        .unwrap();
        let cpu = s
            .cpu
            .busy_percent
            .map_or("?".into(), |p| format!("{p:.1} %"));
        writeln!(
            w,
            "CPU\n  Busy        {cpu} over {} ms",
            s.cpu.sample_interval_ms
        )
        .unwrap();

        let count = |a: Access| s.processes.iter().filter(|p| p.access == a).count();
        writeln!(
            w,
            "\nProcesses   {} total: {} readable, {} access denied, {} exited during scan, {} unknown",
            s.processes.len(),
            count(Access::Ok),
            count(Access::Denied),
            count(Access::Exited),
            count(Access::Unknown)
        )
        .unwrap();
        let mut top: Vec<_> = s
            .processes
            .iter()
            .zip(&prot.verdicts)
            .filter(|(p, _)| p.details.private_bytes.is_some())
            .collect();
        top.sort_by_key(|(p, _)| std::cmp::Reverse(p.details.private_bytes));
        writeln!(
            w,
            "  Top {TOP} by private bytes (denied processes not included):"
        )
        .unwrap();
        writeln!(
            w,
            "  {:>7}  {:>10}  {:>10}  {:<9}  NAME",
            "PID", "PRIVATE", "PRIV WS", "PROTECTED"
        )
        .unwrap();
        for (p, v) in top.iter().take(TOP) {
            writeln!(
                w,
                "  {:>7}  {:>10}  {:>10}  {:<9}  {}",
                p.pid,
                bytes(p.details.private_bytes),
                bytes(p.details.private_working_set_bytes),
                if v.is_protected() { "yes" } else { "no" },
                p.name
            )
            .unwrap();
        }

        let protected = prot.verdicts.iter().filter(|v| v.is_protected()).count();
        writeln!(
            w,
            "\nProtection  {protected} protected, {} not protected (fail-closed; protected processes are never changed)",
            prot.verdicts.len() - protected
        )
        .unwrap();
        let mut by_rule: Vec<(&str, usize)> = Vec::new();
        for r in prot.verdicts.iter().flat_map(|v| &v.reasons) {
            match by_rule.iter_mut().find(|(l, _)| *l == r.label()) {
                Some((_, n)) => *n += 1,
                None => by_rule.push((r.label(), 1)),
            }
        }
        by_rule.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (label, n) in by_rule {
            writeln!(w, "  {n:>5}  {label}").unwrap();
        }

        match &s.services {
            Ok(list) => {
                let running = list
                    .iter()
                    .filter(|x| x.state == ServiceState::Running)
                    .count();
                let stopped = list
                    .iter()
                    .filter(|x| x.state == ServiceState::Stopped)
                    .count();
                writeln!(
                    w,
                    "\nServices    {} total: {running} running, {stopped} stopped, {} other",
                    list.len(),
                    list.len() - running - stopped
                )
                .unwrap();
            }
            Err(e) => writeln!(w, "\nServices    unavailable: {e}").unwrap(),
        }

        let c = &s.scanner_cost;
        writeln!(
            w,
            "\nScanner cost  CPU {} ms, private {}, private WS {}, peak WS {}",
            c.cpu_time_ms.map_or("?".into(), |v| v.to_string()),
            bytes(c.private_bytes),
            bytes(c.private_working_set_bytes),
            bytes(c.peak_working_set_bytes)
        )
        .unwrap();
        writeln!(
            w,
            "\n'?' = unknown (not readable or not supported). A process can match several\nprotection rules. Use --json for all fields and per-process reasons."
        )
        .unwrap();
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_options() {
        let o = parse_opts(&args(&["--json", "--interval-ms", "250"]), false).unwrap();
        assert!(o.json && !o.dry_run && o.rules.is_none());
        assert_eq!(o.interval, Duration::from_millis(250));
        let d = parse_opts(&[], false).unwrap();
        assert_eq!(d.interval, Duration::from_millis(DEFAULT_INTERVAL_MS));
        assert!(parse_opts(&args(&["--interval-ms", "50"]), false).is_err());
        assert!(parse_opts(&args(&["--interval-ms"]), false).is_err());
        assert!(parse_opts(&args(&["--force"]), true).is_err());
        // boost-only flags are rejected for scan.
        assert!(parse_opts(&args(&["--dry-run"]), false).is_err());
        let b = parse_opts(&args(&["--dry-run", "--rules", "r.toml"]), true).unwrap();
        assert!(b.dry_run);
        assert_eq!(b.rules, Some(PathBuf::from("r.toml")));
        assert!(parse_opts(&args(&["--rules"]), true).is_err());
    }

    #[test]
    fn experimental_is_exclusive_and_boost_only() {
        assert!(
            parse_opts(&args(&["--experimental"]), true)
                .unwrap()
                .experimental
        );
        assert!(parse_opts(&args(&["--experimental"]), false).is_err());
        assert!(parse_opts(&args(&["--experimental", "--dry-run"]), true).is_err());
        assert!(parse_opts(&args(&["--experimental", "--json"]), true).is_err());
        assert!(parse_opts(&args(&["--yes"]), true).is_err());
    }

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
                from: vibebooster_core::Priority::Normal,
                to: vibebooster_core::Priority::BelowNormal,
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

    #[test]
    fn missing_default_rules_is_empty_but_missing_explicit_is_error() {
        let p = std::path::Path::new("definitely-missing-vibebooster-rules.toml");
        assert_eq!(load_rules(p, false), Ok(vec![]));
        assert!(load_rules(p, true).is_err());
    }

    #[test]
    fn example_rules_file_is_valid_and_disabled() {
        let p = std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../rules/example.toml"
        ));
        let rules = load_rules(p, true).unwrap();
        assert!(!rules.is_empty());
        assert!(rules.iter().all(|r| !r.enabled));
    }

    #[test]
    fn formats_units_and_unknown() {
        assert_eq!(human::bytes(None), "?");
        assert_eq!(human::bytes(Some(1024 * 1024)), "1.0 MiB");
        assert_eq!(human::bytes(Some(3 * 1024 * 1024 * 1024)), "3.0 GiB");
    }
}
