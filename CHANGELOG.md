# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow SemVer.

## [0.1.0-alpha.1] — unreleased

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
