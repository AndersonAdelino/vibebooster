# Protection Engine (G2, VIB-5)

`protect(&Snapshot) -> ProtectionSet` decides which processes must never be acted on. It is pure (no system calls) and runs inside `vibebooster scan`; the result appears in the human output and under `"protection"` in `--json`. **This version performs no actions**; "not protected" only means a future, explicitly consented rule may consider the process.

## Principles

- **Fail-closed.** A process is not protected only if its identity is fully known (`access: ok`, creation time, path) and no rule matches.
- **Names only widen protection.** Executable names add protection; nothing removes it. Name is never proof of identity for an action.
- **Identity = PID + creation time.** `ProtectionSet::is_protected(pid, created_filetime)` returns `true` for anything not found with that exact identity (PID reused, process gone, never scanned).

## Rules (a process can match several)

| Rule (`rule` in JSON) | When |
|---|---|
| `scanner` | VibeBooster itself |
| `unknown_identity` | Access denied / exited / unknown, or creation time or path missing |
| `policy_input_unknown` | Our own session or the Windows directory is unknown: **every** process gets it |
| `other_session` | Session differs from the scanner's (session 0 services, other users) |
| `critical_system` | PID 4 or a denylisted OS/security name (`svchost.exe`, `lsass.exe`, `csrss.exe`, `explorer.exe`, `dwm.exe`, Defender, ...) |
| `windows_component` | Image under `GetSystemWindowsDirectoryW` (component-bounded, case-insensitive) |
| `workspace_*` | Agent/editor (Orca, Claude Code, Codex, OpenCode, VS Code, Cursor, JetBrains...), terminal, git/credentials (git, ssh, gpg, gh, password managers), runtime (node, python, rustc, cargo, java, dotnet, go...), virtualization (WSL, vmmem, Docker, Podman) |
| `descendant_of_workspace` | Below any workspace process; `pid` = nearest workspace ancestor. Covers dev servers and Playwright/preview browsers |
| `ancestor_of_workspace` | Above any workspace process; `pid` = the workspace process |

Lists live in `crates/core/src/protection.rs` (`CRITICAL`, `WORKSPACE`). Browsers are **not** protected by name: a Chromium is protected only when it descends from a workspace process ("not every Chromium belongs to the IDE").

## Process tree and PID reuse

Tool Help parent PIDs can point to a process that exited and whose PID was reused. A link is dropped when the parent was created **after** the child. When either creation time is unknown the link is kept, because here it can only add protection. Traversals keep visited sets, so cycles created by PID reuse terminate.

## Known limits

- No publisher/signature check yet (F02). Unknown vendor driver/hardware helpers outside the Windows directory are only protected if listed.
- Orphans of an exited workspace parent (e.g. a `tail.exe` left by a closed terminal) lose tree protection. That is the Watchdog's domain (docs/WATCHDOG.md), which only lists them as candidates.
- Session 0 services that deny access are protected by `unknown_identity` (session not readable), not `other_session`.
- No user-defined protection list yet (Settings, B09).

## Tests

`crates/core/tests/protection.rs`: fixture with Orca → pwsh → claude → node → Playwright Chrome, Codex, Docker, svchost in session 0, user apps, a denied process and the scanner itself. Covers descendants/ancestors, unrelated Chromium, other user session, stale parent link (PID reuse), parent cycle, unknown policy inputs, fail-closed lookup and JSON shape.

Local run (2026-12-03, same machine as docs/SCANNER.md, not elevated): 275 processes, 221 protected, 54 not protected; all Orca/Claude/node/scanner processes protected. Unprotected were user desktop apps and a browser not launched by the workspace, plus two helpers that led to adding `defendersessionhelper.exe` and `nvcontainer.exe` to `CRITICAL`.
