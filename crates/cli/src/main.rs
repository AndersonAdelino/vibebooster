//! `vibebooster` CLI. Only `scan` exists; it is read-only.
//!
//! Exit codes: 0 success, 1 scan failed, 2 usage error or command not implemented.

use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
VibeBooster — read-only scanner (pre-release)

USAGE:
    vibebooster scan [--json] [--interval-ms <100..5000>]
    vibebooster --help | --version

COMMANDS:
    scan    Read memory, CPU, processes and services. Changes nothing.

status, boost, restore and diagnose are not implemented yet.

EXIT CODES:
    0 success   1 scan failed   2 usage error / not implemented";

const DEFAULT_INTERVAL_MS: u64 = 500;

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
        Some("scan") => match parse_scan(&args[1..]) {
            Ok((json, interval)) => run_scan(json, interval),
            Err(e) => usage_error(&e),
        },
        Some(cmd @ ("status" | "boost" | "restore" | "diagnose")) => {
            eprintln!("vibebooster: '{cmd}' is not implemented yet; only 'scan' is available.");
            ExitCode::from(2)
        }
        Some(other) => usage_error(&format!("unknown command '{other}'")),
    }
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("vibebooster: {msg}\n\n{USAGE}");
    ExitCode::from(2)
}

fn parse_scan(args: &[String]) -> Result<(bool, Duration), String> {
    let mut json = false;
    let mut interval = DEFAULT_INTERVAL_MS;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "--interval-ms" => {
                let v = it.next().ok_or("--interval-ms needs a value")?;
                interval = v
                    .parse()
                    .ok()
                    .filter(|n| (100..=5000).contains(n))
                    .ok_or("--interval-ms must be an integer from 100 to 5000")?;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    Ok((json, Duration::from_millis(interval)))
}

#[cfg(windows)]
fn run_scan(json: bool, interval: Duration) -> ExitCode {
    let mut src = vibebooster_core::Win32Source::default();
    match vibebooster_core::scan(&mut src, interval) {
        Ok(s) if json => {
            println!("{}", s.to_json_with(&vibebooster_core::protect(&s)));
            ExitCode::SUCCESS
        }
        Ok(s) => {
            print!("{}", human::render(&s, &vibebooster_core::protect(&s)));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("vibebooster: scan failed: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(not(windows))]
fn run_scan(_json: bool, _interval: Duration) -> ExitCode {
    eprintln!("vibebooster: scan requires Windows.");
    ExitCode::from(1)
}

mod human {
    use std::fmt::Write;
    use vibebooster_core::{Access, ProtectionSet, ServiceState, Snapshot};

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
            "\nProtection  {protected} protected, {} not protected (fail-closed; this version acts on nothing)",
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
    fn parses_scan_options() {
        assert_eq!(
            parse_scan(&args(&["--json", "--interval-ms", "250"])),
            Ok((true, Duration::from_millis(250)))
        );
        assert_eq!(
            parse_scan(&[]),
            Ok((false, Duration::from_millis(DEFAULT_INTERVAL_MS)))
        );
        assert!(parse_scan(&args(&["--interval-ms", "50"])).is_err());
        assert!(parse_scan(&args(&["--interval-ms"])).is_err());
        assert!(parse_scan(&args(&["--force"])).is_err());
    }

    #[test]
    fn formats_units_and_unknown() {
        assert_eq!(human::bytes(None), "?");
        assert_eq!(human::bytes(Some(1024 * 1024)), "1.0 MiB");
        assert_eq!(human::bytes(Some(3 * 1024 * 1024 * 1024)), "3.0 GiB");
    }
}
