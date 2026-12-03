# Scanner (G1) — read-only

`vibebooster scan [--json] [--interval-ms <100..5000>]` takes one snapshot and changes nothing.
Exit codes: `0` success, `1` scan failed (process enumeration impossible or non-Windows OS), `2` usage error or command not available in this build.

`vibebooster diagnose [--json]` runs the same scan and reports only counts and capabilities, for bug reports: processes readable/denied/exited, unknown fields among readable processes (e.g. private working set on builds without EX2), services reachable, protection policy inputs known, rules file state (missing/ok/error, counts), session state, whether the action is compiled in, and the scanner's own cost. It never includes process names, paths or the user name: the data directory is shown as `%LOCALAPPDATA%\VibeBooster` and that prefix is replaced in error texts. A unit test checks a fake process name, path and user name never appear.

## What it reads and how

| Data | API (Win32, documented) | Rights |
|---|---|---|
| Physical total/available | `GlobalMemoryStatusEx` | none |
| Commit total/limit/peak, file cache | `GetPerformanceInfo` (pages × `PageSize`) | none |
| System CPU busy % | `GetSystemTimes`, two samples `--interval-ms` apart (default 500), taken **before** enumeration so the scanner's own work does not skew it | none |
| Process list: PID, parent PID, exe name, threads | `CreateToolhelp32Snapshot` + `Process32FirstW/NextW` | none |
| Creation time, exit check | `GetProcessTimes` | `PROCESS_QUERY_LIMITED_INFORMATION` |
| Full image path | `QueryFullProcessImageNameW` | same |
| Private bytes, private working set, working set | `GetProcessMemoryInfo` with `PROCESS_MEMORY_COUNTERS_EX2`, fallback to `_EX` | same |
| Priority class (read only) | `GetPriorityClass` | `PROCESS_QUERY_LIMITED_INFORMATION` |
| Session ID | `ProcessIdToSessionId` | — |
| Win32 services: name, display name, state, host PID, shared host | `OpenSCManagerW(SC_MANAGER_ENUMERATE_SERVICE)` + `EnumServicesStatusExW(SC_ENUM_PROCESS_INFO)` | enumerate only |
| Scanner's own cost | `GetProcessTimes`/`GetProcessMemoryInfo` on itself | — |

Not read, by design: command lines, environment variables, process memory, file contents, registry, tokens. No elevation is requested. All `unsafe` lives in `crates/core/src/platform.rs` with a `SAFETY` note per block (enforced by `clippy::undocumented_unsafe_blocks`).

Docs consulted (learn.microsoft.com, 2026-12-03): `GetProcessMemoryInfo` (accepts `PROCESS_QUERY_LIMITED_INFORMATION`), `PROCESS_MEMORY_COUNTERS_EX2` (requires Windows 10/11 22H2 with the 2023-09 cumulative update), `EnumServicesStatusExW` (256 KiB max buffer, `ERROR_MORE_DATA` + resume handle).

## Unknown is explicit

Every field that could not be read is `null` in JSON and `?` in human output. Never zero, never guessed.

| `access` | Meaning | Per-process fields |
|---|---|---|
| `ok` | Opened with limited query rights | filled where each call succeeded |
| `denied` | `ERROR_ACCESS_DENIED` (protected/system/other-user processes) | all `null` |
| `exited` | Gone before query (`ERROR_INVALID_PARAMETER`), has an exit time, **or** its creation time is later than the list time (PID reused) | all `null` |
| `unknown` | PID 0 (never opened) or an unexpected error | all `null` |

Service enumeration failure does not fail the scan: `"services": {"status": "unavailable", "api": "...", "error_code": N}`. Only a failed process enumeration exits with `1`.

## JSON notes (schema v1)

- Units are in field names: `_bytes`, `_ms`, `_percent`.
- `created_filetime` is a **string** of FILETIME ticks (100 ns since 1601). It exceeds 2^53, so as a JSON number it would lose precision in JavaScript. PID + `created_filetime` is the process identity key for the next gate (Protection Engine).
- `taken_at_unix_ms` comes from the same clock as the PID-reuse check.
- `scanner_pid` and `windows_dir` (`GetSystemWindowsDirectoryW`) are inputs to the Protection Engine; `--json` also carries a `protection` object (see [PROTECTION.md](PROTECTION.md)).
- Paths are local data and may contain the user name. The scanner prints them only to stdout; it stores and sends nothing.

## Known limits

- Exe names and paths with unpaired UTF-16 surrogates are converted lossily (U+FFFD).
- On builds without EX2, `private_working_set_bytes` is `null`. If a build accepts the EX2 size but leaves the field at 0 while the working set is > 0, it is reported as `null` (heuristic, see `ponytail:` note in `platform.rs`).
- Per-process CPU % is not measured (needs two process snapshots); only system CPU.
- No elevation detection yet; `denied` counts depend on whether the shell is elevated.
- Linux/macOS: the core compiles and mock tests run, but `scan` exits `1`. Win32 integration is only validated on Windows.
- `cpu_time_ms` resolution follows the Windows clock tick (~15.6 ms).

## Benchmark — 2026-12-03 (single machine, not a release gate)

**Environment.** Intel Core i5-10210U, 11.8 GiB RAM, Windows 11 Home build 26300, non-elevated PowerShell. Rust 1.100.1 MSVC, release profile (`opt-level="z"`, LTO, `codegen-units=1`, `strip`). Machine was under real load during the run (~57 % CPU busy, ~1.1 GiB available, ~250 processes, 298 services), so numbers include contention.

**Method.** 10 sequential runs of `vibebooster scan --json` (default 500 ms CPU window). Values are the scanner's self-measurement at the end of each scan (`scanner_cost`), plus `scan_duration_ms − 500` for enumeration time. No warm-up discarded.

| Metric | min | median | max |
|---|---|---|---|
| Enumeration time (processes + services), ms | 35 | 56.5 | 108 |
| Scanner CPU time (user+kernel), ms | 15 | 62 | 93 |
| Private bytes, KiB | 1304 | 1342 | 1344 |
| Private working set, KiB | 968 | 992 | 1004 |
| Peak working set (includes shared pages), KiB | 5648 | 5672 | 5676 |

Release binary: **179,200 bytes** (`vibebooster.exe`).

Not yet measured: opt-level `2`/`3` comparison, idle/resident consumption (there is no resident mode), cold start, other machines. PRD targets (5 MB private WS at rest, < 0.5 % CPU) apply to a resident core that doesn't exist yet; the one-shot numbers above are not evidence for them.

To reproduce (PowerShell):

```powershell
$exe = ".\target\release\vibebooster.exe"
1..10 | % { $s = & $exe scan --json | ConvertFrom-Json
  [pscustomobject]@{ enum_ms = $s.scan_duration_ms - $s.cpu.sample_interval_ms
    cpu_ms = $s.scanner_cost.cpu_time_ms
    priv_kib = [int]($s.scanner_cost.private_bytes / 1KB)
    pws_kib = [int]($s.scanner_cost.private_working_set_bytes / 1KB)
    peak_ws_kib = [int]($s.scanner_cost.peak_working_set_bytes / 1KB) } } | ft
```
