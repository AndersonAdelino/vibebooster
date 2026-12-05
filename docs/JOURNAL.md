# Journal and rollback (VIB-7)

`crates/core/src/journal.rs`. Records every change before it happens and undoes it later, surviving crashes. Effects go through the `Actuator` trait: a mock in tests and `Win32Actuator` (VIB-13, **experimental**, see below and [the threat model](security/THREAT-MODEL-VIB-8.md)).

## How it works

| Step | What is persisted |
|---|---|
| `apply` start | Refuses if any journal exists (`SessionActive`): one session at a time. Saves an empty journal with a session id |
| Before each action | Entry `pending` with target identity (PID + creation time + name + path), `before` and `expected` priority. **Saved before acting** (write-ahead) |
| Pre-check | Current priority must still equal `before`; otherwise `conflict`, nothing changed |
| After each action | `applied`, `failed` (nothing changed) or `target_exited` |
| `apply` end | If nothing is left `applied`, the journal is removed |
| `recover` (start of `restore`) | Each `pending` is resolved from the **real state**: at `expected` → `applied`; at `before` → `failed`; other → `conflict`; gone → `target_exited`; unreadable → stays `pending` |
| `restore` | Reverse order. At `before` → `restored`; at `expected` → set back → `restored`; other value → `conflict` (someone else changed it: **left as is**); gone or PID reused → `target_exited`; write fails → stays `applied` with error, retried next time |
| Closed session | When nothing is `pending`/`applied`, the journal is removed. A second `restore` is a no-op |

Errors stored in entries are fixed texts plus a Win32 code; no user data.

## Storage

- `FileStore`: `journal.json` in a per-user directory (CLI will use `%LOCALAPPDATA%\VibeBooster`). Writes go to `journal.json.tmp`, `sync_all`, then rename over the old file, so a crash leaves either the old or the new journal.
- Limits: 4 MiB. Format: JSON, `version: 1`, strict reader (missing/wrong-typed field, unknown state/action/priority, other version → error). `created_filetime` is a string (exceeds 2^53).
- A corrupt or unknown-version journal is **never deleted automatically**: `restore` refuses and touches nothing; a human decides.
- Tampering (T5): the journal is writable by the same user, so every entry must be `before = normal`, `expected = below_normal` with an absolute `X:\` path, or the whole journal is `Corrupt`. `apply` never writes any other transition. Restore can therefore only ever set `normal`.
- `SessionLock`: `session.lock` opened with share mode 0 (Windows). A second holder gets `Locked`. The OS releases it if the process dies.

Rename uses `MoveFileExW(REPLACE_EXISTING)` via `std::fs::rename`, without `MOVEFILE_WRITE_THROUGH`. Good enough for process crashes; power-loss durability on real disks is not proven yet (noted in code).

## Dependency decision

`serde_json` (no derive) was added for reading the journal back. ARCHITECTURE already chose JSON for journal/state and allows serde "when justified"; parsing a possibly corrupt file after a crash is that case. Added crates: serde_json, serde_core, itoa, memchr, zmij (MIT/Apache-2.0; memchr Unlicense OR MIT; MIT chosen). Build scripts reviewed. See THIRD_PARTY_NOTICES.md.

## Tests (`crates/core/tests/journal.rs`, mocks only)

Apply/restore round trip and idempotent second restore; single session; conflict before apply and before restore (never overwritten); target exited and PID reused (new identity untouched); failed apply changes nothing; failed restore stays open and retries; **crash injected at every journal write during apply** (7 points for 3 targets) and **during restore**, each followed by a "reboot" restore that must return every target to its original priority; corrupt/unknown journals refused and kept; JSON round trip; `FileStore` + lock on disk.

Mutation check: moving the intent write to after the action (same number of writes) makes the crash test fail with "change without journal". Restored before commit.

## `vibebooster status` (VIB-4)

Reads the journal without creating, locking or changing anything (a missing data directory stays missing). States: `idle` (no journal), `active` (applied entries, `restore` would undo them), `recovery_required` (pending entries, corrupt or unknown-version journal, or a finished session not cleaned up). Also reports whether another process holds `session.lock`. `--json` gives the same data with entry counts per state. Exit `1` only on I/O errors.

## `Win32Actuator` (VIB-13, experimental)

Every call opens **one** handle (`PROCESS_QUERY_LIMITED_INFORMATION`, plus `PROCESS_SET_INFORMATION` only for writes) and, on that handle, checks creation time, not exited (`GetProcessTimes`) and full path (`QueryFullProcessImageNameW`, case-insensitive). Any mismatch is `Gone`. The open handle pins the process object, so a reused PID cannot be hit between check and write (T1/T2). Writes then check the current priority on the same handle (`Changed` if it is not the expected one) and call `SetPriorityClass`. It refuses any target priority above `normal`. Access denied (elevated, other user) is `Denied`: nothing changed, no retry with more rights.

**Services** (VIB-8b) use a separate machine journal (same format and rules) in the registry value `HKLM\SOFTWARE\VibeBooster\ServiceJournal`, written only by the elevated helper; see the VIB-8b threat model.

**Format v2** (VIB-8c) adds the `eco` action: `before`/`expected` are `default`/`eco` for it, and each entry is still checked against its action's only transition. v1 journals (priority only, written by 0.1.0-alpha.2) are read and restored; a v1 journal with an `eco` entry is refused.

Children of a process at `below_normal` start at `below_normal` too (Windows rule). `Journal::inherited_low_priority(snapshot)` lists descendants of this session's targets started after the session began that still run below normal, also when the target itself already exited (found through its journal identity; PID reuse excluded); `vibebooster restore` prints them and **does not change them** (decision D3).

## CLI

Both commands exist only with the `experimental-actions` Cargo feature (off by default). Release builds turn it on for the CLI since v0.1.0-alpha.2 (threat model D8); the GUI never has it. CI checks that the default build contains no `SetPriorityClass`, and the release workflow checks that only `vibebooster.exe` does. Without the feature, `boost --experimental` and `restore` exit `2` with an explanation.

- `vibebooster boost --experimental [--rules <file>]`: requires an interactive console (stdin and stdout are terminals); no `--yes`, no `--json`. Refuses if a session is open. Scans, plans, prints the warning (CPU only; children inherit; how to undo), asks `[y/N]` per proposal (only `y`/`yes` counts; EOF stops), then re-scans, re-protects and `revalidate`s each approved item before `apply` under `SessionLock`.
- `vibebooster restore`: takes the lock, runs `restore`, prints each entry and the inherited-priority report. Exit `1` if something is still open (run again).

## Tests

- `tests/journal.rs` (mocks): the list above plus tampered journals refused before any write, `apply` skipping any other transition, and the T9 report.
- `tests/actuator.rs` (Windows, real API): runs only against a `ping 127.0.0.1` child **spawned by the test itself**. Lower and restore through the journal on disk; wrong creation time or path → `Gone` and nothing written; unexpected current priority → `Changed`; never above normal; exited child → `Gone`.
- CLI unit tests: consent parsing and per-item asking (T8), flag exclusivity.
- `tests/crash.rs` (Windows, real API, decision D6): 25 runs that kill a real process (`TerminateProcess`, no cleanup) at a random point during `apply`, and 25 during `restore`, each on 3 test-owned `ping` children. Random delays before every journal write and every process call spread the kills over every step. After each kill: the lock must be free, a fresh `restore` must close the session, and all 3 children must be back at `normal`. The test prints where each kill landed (real priorities + journal states) and fails if too few landed mid-way. Local run: kills landed at every transition, including after `SetPriorityClass` and before the outcome was saved, in both phases; all 50 recovered. CI keeps the distribution in the log ("Crash runs (evidence)").

## Not done

- Independent review (D4): approved by the maintainer on 2026-12-03 (threat model, section 8).
- Hard power-off is not tested (cannot be simulated on the runner, D6). Process kills are.
- Elevated-target denial (T12) is not tested: needs a VM.
- The interactive `boost --experimental` flow itself has no automated end-to-end test (needs a console); its parts are tested separately.
- No history of closed sessions (B09 History).
- Machine-wide actions (services) would need an ACL-protected location and the elevated helper; out of scope.
