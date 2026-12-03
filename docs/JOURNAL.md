# Journal and rollback (VIB-7)

`crates/core/src/journal.rs`. Records every change before it happens and undoes it later, surviving crashes. **No real action is wired to it yet**: effects go through the `Actuator` trait, which only has test implementations. The Win32 actuator (`SetPriorityClass`) is VIB-8 and needs the security review required by GOVERNANCE (high risk).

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
- `SessionLock`: `session.lock` opened with share mode 0 (Windows). A second holder gets `Locked`. The OS releases it if the process dies.

Rename uses `MoveFileExW(REPLACE_EXISTING)` via `std::fs::rename`, without `MOVEFILE_WRITE_THROUGH`. Good enough for process crashes; power-loss durability on real disks is not proven yet (noted in code).

## Dependency decision

`serde_json` (no derive) was added for reading the journal back. ARCHITECTURE already chose JSON for journal/state and allows serde "when justified"; parsing a possibly corrupt file after a crash is that case. Added crates: serde_json, serde_core, itoa, memchr, zmij (MIT/Apache-2.0; memchr Unlicense OR MIT; MIT chosen). Build scripts reviewed. See THIRD_PARTY_NOTICES.md.

## Tests (`crates/core/tests/journal.rs`, mocks only)

Apply/restore round trip and idempotent second restore; single session; conflict before apply and before restore (never overwritten); target exited and PID reused (new identity untouched); failed apply changes nothing; failed restore stays open and retries; **crash injected at every journal write during apply** (7 points for 3 targets) and **during restore**, each followed by a "reboot" restore that must return every target to its original priority; corrupt/unknown journals refused and kept; JSON round trip; `FileStore` + lock on disk.

Mutation check: moving the intent write to after the action (same number of writes) makes the crash test fail with "change without journal". Restored before commit.

## `vibebooster status` (VIB-4)

Reads the journal without creating, locking or changing anything (a missing data directory stays missing). States: `idle` (no journal), `active` (applied entries, `restore` would undo them), `recovery_required` (pending entries, corrupt or unknown-version journal, or a finished session not cleaned up). Also reports whether another process holds `session.lock`. `--json` gives the same data with entry counts per state. Exit `1` only on I/O errors.

## Not done

- No Win32 actuator, no `restore` CLI command (nothing can create a session yet). `status` exists and reads the journal.
- No history of closed sessions (B09 History).
- Machine-wide actions (services) would need an ACL-protected location and the elevated helper; out of scope.
