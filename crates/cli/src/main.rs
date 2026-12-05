//! `vibebooster` CLI. `scan`, `boost --dry-run` and `status` are read-only.
//! `boost --experimental` lowers priorities after per-item consent; `restore`
//! undoes it (threat model: docs/security/THREAT-MODEL-VIB-8.md). The boost
//! code exists only in builds with the `experimental-actions` feature.
//!
//! Exit codes: 0 success, 1 scan, rules or journal failure, 2 usage error or not implemented.

#[cfg(feature = "experimental-actions")]
mod boost;
mod diagnose;
#[cfg(all(windows, feature = "experimental-actions"))]
mod helper;
mod watchdog;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
VibeBooster (pre-release).

USAGE:
    vibebooster scan [--json] [--interval-ms <100..5000>]
    vibebooster boost --dry-run [--rules <file>] [--json] [--interval-ms <100..5000>]
    vibebooster boost --experimental [--rules <file>] [--interval-ms <100..5000>]
    vibebooster restore
    vibebooster status [--json]
    vibebooster diagnose [--json]
    vibebooster watchdog [--json]
    vibebooster --help | --version

COMMANDS:
    scan                  Read memory, CPU, processes, services and protection verdicts.
    boost --dry-run       Show what enabled rules would do. Executes nothing.
    boost --experimental  Asks before each change (interactive console only) and
                          lowers the chosen processes to below normal.
    restore               Undo the last boost. Safe to repeat.
    status                Show whether a session is idle, active or needs recovery.
    diagnose              What VibeBooster can read on this machine, for bug reports.
                          Counts only: no process names, paths or user name.
    watchdog              Memory pressure and orphan candidates. Advisory only:
                          never closes or changes anything.

Data (rules.toml, journal.json) lives in %LOCALAPPDATA%\\VibeBooster (see rules/example.toml).

EXIT CODES:
    0 success   1 scan, rules or journal failure   2 usage error / not available in this build";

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
            #[cfg(feature = "experimental-actions")]
            Ok(o) if o.experimental => boost::run_boost(&o),
            #[cfg(not(feature = "experimental-actions"))]
            Ok(o) if o.experimental => {
                eprintln!(
                    "vibebooster: this build has no actions (pre-release). \
                     Developers: build with --features experimental-actions."
                );
                ExitCode::from(2)
            }
            Ok(_) => usage_error("boost needs --dry-run or --experimental"),
            Err(e) => usage_error(&e),
        },
        #[cfg(all(windows, feature = "experimental-actions"))]
        Some("helper") => match &args[1..] {
            [m] => helper::run(m),
            _ => usage_error("helper is internal"),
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
        Some("diagnose") => match &args[1..] {
            [] => run_diagnose(false),
            [j] if j == "--json" => run_diagnose(true),
            _ => usage_error("diagnose accepts only --json"),
        },
        Some("watchdog") => match &args[1..] {
            [] => run_watchdog(false),
            [j] if j == "--json" => run_watchdog(true),
            _ => usage_error("watchdog accepts only --json"),
        },
        Some(other) => usage_error(&format!("unknown command '{other}'")),
    }
}

fn run_watchdog(json: bool) -> ExitCode {
    let s = match scan(&parse_opts(&[], false).expect("defaults parse")) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let r = vibebooster_core::watch(&s);
    if json {
        println!("{}", watchdog::to_json(&r));
    } else {
        print!("{}", watchdog::render(&r));
    }
    ExitCode::SUCCESS
}

fn run_diagnose(json: bool) -> ExitCode {
    use diagnose::RulesState;
    let s = match scan(&parse_opts(&[], false).expect("defaults parse")) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let prot = vibebooster_core::protect(&s);
    let dir = data_dir();
    let rules = match &dir {
        None => RulesState::NoDataDir,
        Some(d) => {
            let path = d.join("rules.toml");
            match load_rules(&path, true) {
                Ok(r) => RulesState::Ok(r),
                Err(_) if !path.exists() => RulesState::Missing,
                Err(e) => RulesState::Error(e),
            }
        }
    };
    let session = dir
        .as_deref()
        .and_then(|d| vibebooster_core::status(d).ok());
    let v = diagnose::report(&s, &prot, &rules, session.as_ref(), dir.as_deref());
    if json {
        println!("{v}");
    } else {
        print!("{}", diagnose::render(&v));
    }
    ExitCode::SUCCESS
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
            #[cfg(all(windows, feature = "experimental-actions"))]
            if let Some(j) = helper::services_open() {
                let n = j.entries.iter().filter(|e| e.state.is_open()).count();
                println!(
                    "  Services  {n} stopped by VibeBooster (start again with: vibebooster restore)"
                );
            }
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

use vibebooster_core::load_rules;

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

/// Reads the configuration of services named by `stop_service` rules (read-only).
fn with_service_configs(
    #[allow(unused_mut)] mut s: vibebooster_core::Snapshot,
    #[allow(unused_variables)] rules: &[vibebooster_core::Rule],
) -> vibebooster_core::Snapshot {
    #[cfg(windows)]
    vibebooster_core::add_service_configs(&mut s, rules);
    s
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
        Ok(s) => with_service_configs(s, &rules),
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

#[cfg(all(windows, feature = "experimental-actions"))]
fn run_restore() -> ExitCode {
    use vibebooster_core::SessionLock;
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
    let processes = restore_processes(&dir);
    // Services (VIB-8b) live in the machine journal and need the elevated helper.
    match helper::offer_restore() {
        Some(services) if processes == ExitCode::SUCCESS => services,
        _ => processes,
    }
}

#[cfg(all(windows, feature = "experimental-actions"))]
fn restore_processes(dir: &std::path::Path) -> ExitCode {
    use vibebooster_core::{FileStore, Win32Actuator};
    let r = match vibebooster_core::restore(&mut FileStore::new(dir), &mut Win32Actuator::default())
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("vibebooster: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(j) = r.journal else {
        println!("No process to restore.");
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

/// Builds without actions never create a session, so they never change anything
/// back either: the binary contains no write API at all.
#[cfg(not(all(windows, feature = "experimental-actions")))]
fn run_restore() -> ExitCode {
    eprintln!(
        "vibebooster: this build has no actions (pre-release), so there is nothing to restore. \
         A session made by a developer build must be restored with that build."
    );
    ExitCode::from(2)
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

    #[cfg(feature = "experimental-actions")]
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
                Skip::QosNotDefault(q) => format!(" (currently {})", q.as_str()),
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
