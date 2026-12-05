# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow SemVer.

## [0.2.0-alpha.1] - 2026-12-05

Adds the read-only Memory Watchdog for everyone. Two new actions, EcoQoS and stopping services, are built and tested but stay in **developer builds**: their benchmarks showed no measurable gain on the reference notebook. Release builds can still **undo** them, so a session started by a developer build can always be restored.

### Added

- `vibebooster watchdog [--json]`: memory pressure (commit and available memory; file cache never counted) and orphan candidates (runtimes whose parent exited, running 10+ minutes). Read-only and advisory: never closes or changes anything. See docs/WATCHDOG.md.
- `boost --dry-run` plans two new rule actions:
  - `eco` (EcoQoS, threat model VIB-8c): Windows default QoS to EcoQoS; skipped when the app chose its own QoS; not inherited by child processes (tested).
  - `stop_service` (threat model VIB-8b): only running, third-party, own-process services with no running dependents; Windows, security, critical and workspace services are protected.
- Applying them needs `--features experimental-eco` / `experimental-services` (developer builds). Stopping a service goes through a one-shot administrator helper (UAC) that re-plans and asks per service in its own window; the services journal is an admin-only registry value (`HKLM\SOFTWARE\VibeBooster`).
- `vibebooster restore` (release builds too) undoes EcoQoS and starts services stopped by a developer build; for services it asks Windows for administrator rights (UAC). `status` shows stopped services.
- `scan --json` reports each process's `qos` (`default`, `eco`, `high` or `null`).

### Changed

- Journal format v2 (adds `eco`); journals from 0.1.0-alpha.2 are still restored.

### Fixed

- A service that accepts a stop but keeps reporting "running" for a moment was recorded as not stopped and never started again by `restore`. Found by the benchmark on the maintainer's machine (Tailscale had to be started by hand); fixed and covered by the CI crash runs.

### Security

- Threat models VIB-8b (services) and VIB-8c (EcoQoS) approved by the maintainer. Real service tests, helper crash runs (30, all recovered) and an ACL test run only on the disposable CI runner, against a test-only service.

### Known limitations

- No measurable gain from `eco` or `stop_service` on the reference notebook (docs/BENCHMARK.md); that is why they stay developer-only.
- The UAC prompt shows "unknown publisher": binaries are not code-signed.
- Same as before: GUI memory above budget, no screen-reader support.

## [0.1.0-alpha.2] - 2026-12-04

First pre-release with an action. The **CLI** can lower the CPU priority of processes you approve, one by one, and undo it. The GUI stays read-only.

### Added

- `vibebooster boost --experimental`: for each enabled rule, shows the target and asks `[y/N]`; then re-scans, re-checks protection and identity, writes the journal **before** acting, and changes the priority from normal to below normal. Never above normal; never a protected process.
- `vibebooster restore`: puts every changed process back to normal, in reverse order, without overwriting changes made by someone else. Safe to repeat and to run after a crash.
- Restore lists processes started by a lowered process during the session that inherited below normal (report only), also when the lowered process already exited.
- Gain benchmark (docs/BENCHMARK.md): under synthetic CPU contention, foreground work took 45% less time with the background hog lowered (median of 5 runs, one notebook). Not a claim about real workloads.

### Security

- Threat model VIB-8 reviewed by the maintainer (independent of the code author), with documented residual risks: priority value race between read and write, ambiguous recovery of an interrupted step, protection changes in the short window before the write (section 8).
- 50 crash runs (process killed at random points during apply and restore) all recovered, on the CI runner.

### Known limitations

- Changes only CPU priority: memory, disk and GPU are not affected. There is a gain only when a lowered process actually competes for the CPU.
- Hard power-off is not tested; it cannot leave a process lowered (priorities do not survive it).
- Same as 0.1.0-alpha.1: GUI memory above budget, binaries not signed, no screen-reader support.

## [0.1.0-alpha.1] - 2026-12-03

First pre-release. **Read-only**: neither binary contains any API that changes system state (checked in CI). No performance gain is claimed.

### Added

- `vibebooster scan [--json]`: memory, commit, file cache, sampled CPU, processes (PID + creation time, path, session, private bytes, private working set, priority) and services. Anything unreadable is reported as unknown, never guessed.
- Protection Engine: fail-closed verdicts for the scanner itself, unknown identities, other sessions, critical OS and security components, the Windows directory, and the developer workspace (agents/editors, terminals, Git, runtimes, virtualization) with their process trees.
- Rules file (`%LOCALAPPDATA%\VibeBooster\rules.toml`, strict TOML subset) and `vibebooster boost --dry-run [--json]`: shows what enabled rules would do. Nothing is applied.
- `vibebooster status [--json]`: session state from the journal (idle / active / recovery required).
- `vibebooster diagnose [--json]`: counts and capabilities for bug reports; no process names, paths or user name.
- `vibebooster-gui.exe`: window with Overview, Processes, Plan (dry run) and Session tabs, plus an optional tray icon. Scans only while visible.

### Not in this release

- The priority action (`boost --experimental`, `restore`) exists only in developer builds (`--features experimental-actions`). It stays out of releases until an independent human review (threat model VIB-8, D4/D7).
- Services, elevated helper, memory watchdog, EcoQoS, profiles.

### Known limitations

- GUI memory: ~105–137 MiB working set on the reference notebook (hybrid Intel + NVIDIA graphics, OpenGL drivers), above the PRD's 50 MiB budget. See docs/GUI.md. The CLI uses ~1 MiB private working set.
- Binaries are **not signed** (no Authenticode). Windows SmartScreen may warn.
- No screen-reader support in the GUI yet; keyboard navigation works.
- Windows 11 x64 is the tested target; Windows 10 22H2 is best effort.
