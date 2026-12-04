# Threat model — VIB-8 (first real action)

Status: **approved by the maintainer (2026-12-03)**, decisions in section 7. VIB-8a implemented as **experimental** in VIB-13 (T1, T2, T5, T8, T9, T14 controls and section 5 items 1–2, except the T12 VM test); section 5 item 3 done for process kills on the CI runner (D6, `crates/core/tests/crash.rs`; hard power-off not possible there); item 4 done by the maintainer (one rule, Notepad, apply/status/restore). Independent review (D4): the maintainer is the reviewer (the code author is the AI agent); **approved 2026-12-03** after one round (section 8). Shipped in the v0.1.0-alpha.2 CLI (D8) after the gain benchmark (docs/BENCHMARK.md). Written against the code merged from PRs #4 (planner), #5 (journal) and #6 (status). Risk class: **high** (GOVERNANCE: priority changes).

## 1. Proposed scope

Split VIB-8 so the first real action needs no privilege at all:

| Part | Scope | Privilege |
|---|---|---|
| **VIB-8a (this model)** | `lower_priority`: `SetPriorityClass(BELOW_NORMAL)` on processes of the **same user and session**, then restore | None. No UAC, no helper, no service, no IPC |
| VIB-8b (later, own model) | Optional services (stop/start), elevated helper, IPC | Admin via UAC on demand |

Explicitly out of VIB-8a: services, EcoQoS, process termination, raising any priority, any target in another session or user, any elevated target, background/scheduled operation.

## 2. Assets

1. The user's running work (editors, agents, terminals, dev servers): must not slow down or lose state.
2. System stability and security components.
3. Journal integrity: it is the only way back.
4. User consent: nothing happens without an explicit, informed yes.
5. Privacy: paths in the journal; no telemetry.

## 3. Trust boundaries and actors

| Boundary / actor | Trust | Note |
|---|---|---|
| User at the console | Trusted to consent | Consent is per item, per run |
| `rules.toml` | Untrusted input | Strict parser; can only express `lower_priority` on name + full path |
| `journal.json` | Untrusted input on read | Same-user writable; validated before any restore action |
| Target processes | Untrusted | Can exit, be replaced (PID reuse), rename, change their own priority |
| Other software of the same user | Same privilege | Can already do anything VibeBooster can; not a privilege boundary. In scope only for confusing VibeBooster into harming the user |
| Elevated / other-user / system processes | Out of reach by design | `OpenProcess` is expected to fail; failure = nothing changed |

## 4. Threats and controls

Status: **done** = in merged/open PRs; **8a** = must be implemented and tested in VIB-8a.

| # | Threat (STRIDE) | Control | Status |
|---|---|---|---|
| T1 | PID reused between plan and action: the wrong process is lowered (Tampering) | Re-scan + re-plan + `revalidate()` right before acting; then open **one handle** with `PROCESS_QUERY_LIMITED_INFORMATION` + `PROCESS_SET_INFORMATION`, and on **that handle** re-check creation time (`GetProcessTimes`), path (`QueryFullProcessImageNameW`) and current priority before `SetPriorityClass`. The handle pins the process object, closing the TOCTOU window | revalidate done; handle check **8a** |
| T2 | Same TOCTOU during restore | Restore uses the same handle-based identity check; mismatch = `target_exited`, nothing written | **8a** (mock logic done) |
| T3 | Protected or unknown process is lowered (rule mistake or malicious rule) | Protection recomputed from the fresh snapshot; any reason = skip; no override flag exists; unknown identity is never a candidate | done |
| T4 | Malicious or broken rules file | Strict TOML subset, typed action only, limits, line-numbered errors, rules ship disabled | done |
| T5 | Tampered journal makes restore change arbitrary processes (Tampering / Elevation) | Before restore, validate each entry: action `lower_priority`, `before = normal`, `expected = below_normal` (the only values VibeBooster can write); restore only **raises back to normal**, never above; identity + path must match via handle. Worst case of tampering: a same-user process goes from below normal to normal, which that user could do anyway | **8a** |
| T6 | Crash, kill or power loss mid-apply/restore leaves processes lowered (Denial of service) | Write-ahead journal, recovery from real state, idempotent restore | done with mocks; **8a**: VM tests (kill at random points, hard power-off) |
| T7 | Two instances race | `SessionLock` + `apply` refuses when a journal exists | done |
| T8 | Consent bypass (scripted or accidental) | 8a CLI: `boost` shows the plan and asks per item; requires an interactive console; **no `--yes`**; `enabled = true` in rules is not consent; nothing is stored as consent | **8a** |
| T9 | Children inherit below-normal (documented: a process created by an IDLE or BELOW_NORMAL process inherits its class); restore does not revert them | Restore report lists processes started by a lowered target during the session that still run below normal; **report only, never auto-change** (they may want it). Docs warn before consent | **8a** |
| T10 | User's own work slowed (e.g. an audio app or a build lowered by mistake) | Only `normal` targets are proposed; protection covers dev workspace; plan shows path and reason; `restore` is one command; `status` shows active session | done + **8a** |
| T11 | Privilege escalation through VibeBooster | Runs as the user; requests no elevation; no service, task, helper or IPC in 8a | by design |
| T12 | Elevated/other-user target | `OpenProcess` fails → `failed`, nothing changed; no retry with more rights | **8a** test |
| T13 | Information disclosure | Journal in `%LOCALAPPDATA%` (per-user ACL); errors are fixed text + Win32 code; no telemetry, no upload | done |
| T14 | Overstated benefit (Repudiation of product claims) | Microsoft docs: priority class affects CPU scheduling only; disk/memory-heavy processes still interfere. No gain is claimed without the PRD benchmark | **8a** docs |
| T15 | Supply chain | No new dependency: `SetPriorityClass` is in the already enabled `Win32_System_Threading` feature | by design |

## 5. Tests required before merging VIB-8a

Automated tests never touch the user's real processes. They spawn **their own** throwaway child process (e.g. a test binary that sleeps) and change only its priority.

1. Unit (mock): validation of journal entries (T5), handle identity mismatch (T1/T2), consent refusal (T8).
2. Windows integration (CI runner or VM): lower and restore the test child; restore after it exited; restore after its priority was changed externally (conflict); child spawned by the lowered test process is reported (T9); elevated target denied (VM only, T12).
3. Crash (disposable VM): kill the CLI at random points during apply and restore (≥ 20 runs); one hard power-off; next `status` shows `recovery_required` or `active`, and `restore` returns the test processes to normal.
4. Manual, on the maintainer's machine only after 1–3 pass and with an explicit plan approved: one rule, one non-workspace app, apply, `status`, restore.

## 6. Merge gate for VIB-8a

- This document approved by the maintainer (decisions in section 7).
- Independent human review of PR #5 (journal) and of the VIB-8a PR. GOVERNANCE: high-risk changes require it or stay blocked for release.
- Evidence from section 5 attached to the PR.
- Still not a public release: G7 gates (SBOM, checksums, signing) apply separately.

## 7. Maintainer decisions

Recorded 2026-12-03: the maintainer accepted every recommendation below.

| # | Decision | Recommendation | Outcome |
|---|---|---|---|
| D1 | Split VIB-8 into 8a (priority, no privilege) and 8b (services, helper) | Yes | **Approved** |
| D2 | Consent model for 8a: interactive per-item confirmation, no `--yes`, no stored consent | Yes; stored consent ("repeat approved actions", PRD) after 8a is proven | **Approved** |
| D3 | Inherited child priority (T9): report only, or also restore children | Report only | **Approved** |
| D4 | Who does the independent review (GOVERNANCE requires a human other than the author) | Maintainer names a reviewer; without one, 8a can merge only as experimental and never ships in a release | **Accepted, no reviewer named yet**: 8a may merge as experimental only; it is excluded from any release until a named human reviews PR #5 and the 8a PR |
| D5 | Where the crash/VM tests run (disposable VM availability) | Maintainer provides or approves a VM; CI runner covers items 1–2 | **Accepted, no VM provided yet**: items 1–2 run on CI/locally against a test-owned child process; item 3 (VM crash runs) stays open and blocks release |

### Later decisions (2026-12-03, v0.1 planning)

| # | Decision | Outcome |
|---|---|---|
| D6 | D5 alternative: use the GitHub-hosted Windows runner (a fresh VM destroyed after each job) as the disposable VM for the kill-at-random-points runs | **Approved.** Hard power-off cannot be simulated there; it stays a documented limitation |
| D8 | Ship the action after the review (D4 approved, section 8) and the gain benchmark (docs/BENCHMARK.md) | **Approved for v0.1.0-alpha.2**: the release CLI is built with `experimental-actions`; the GUI stays read-only; the release workflow checks both. Supersedes D7 from that version on |
| D7 | Release without a named independent reviewer | **Pre-release only, without the action**: the action is behind the `experimental-actions` Cargo feature, off by default; release builds contain no write API (checked in CI) |

## 8. Independent review (D4), first round

The maintainer reviewed the code and the CI logs of commit `be8dece` (50/50 crash runs recovered, 19 of them between intermediate steps) and asked five questions before approving. Answers below; "residual" means a risk the Windows API does not let us remove.

**Outcome (2026-12-03): the maintainer approved the answers and accepted the residual risks in R1, R2, R4 and R5.**

### R1. Race between `GetPriorityClass` and `SetPriorityClass`

- **What is fixed:** both calls go through one handle, opened after the identity check (creation time, not exited, path). The handle pins the process object, so the *process* cannot change between the two calls (T1/T2).
- **What is not:** the *value*. Another program can change the priority after our read and before our write; our write then overwrites it. Windows has no compare-and-set for the priority class and no lock on it.
- **Options considered:**
  - Read again after the write: it only detects changes made *after* the write, and could not undo safely anyway. Rejected (adds code, removes no risk).
  - Suspend the target around the two calls: a stronger intervention than the change itself, and it does not stop a third program from writing. Rejected.
- **Residual, accepted.** The window is two consecutive system calls. The worst outcome is bounded: apply only ever writes `below_normal`, restore only writes `normal` (the value the process had when the user consented); nothing is ever raised above normal. The overwritten program can set its value again.

### R2. `MOVEFILE_WRITE_THROUGH` for the journal

`FileStore::save` writes a temp file, flushes it (`sync_all` = `FlushFileBuffers`), then renames it over the journal (`MoveFileExW(MOVEFILE_REPLACE_EXISTING)`, atomic on NTFS, without `MOVEFILE_WRITE_THROUGH`).

| Event | What survives | Effect |
|---|---|---|
| VibeBooster killed or crashes | The OS keeps running and finishes the rename. The journal is the old or the new version, never a mix | Covered: this is what the 50 crash runs test |
| Power loss / hard reset | The rename may be lost (old journal on disk), or a `clear` may be lost (stale journal) | **Harmless:** a priority class lives in process memory. After power loss every target is gone; recovery sees a different creation time and marks each entry `target_exited`, then closes the session |
| Hibernate / sleep | Memory, processes and the file cache are kept together | Same as no event |

- **Decision: not added.** It would protect journal durability only in the one case where the journal no longer guards anything (no lowered process survives power loss). Adding it also needs a new `unsafe` FFI wrapper (std does not expose the flag). The temp-file flush already prevents a torn journal.
- **Not tested:** a real hard power-off (the CI runner cannot do it, D6). The argument above does not depend on it.

### R3. Children that inherit the lowered priority

- **Windows behaviour:** a process started by an `IDLE` or `BELOW_NORMAL` process gets that class, unless its creator asks for another one.
- **Restore** changes only the targets it lowered (D3). Children are never changed.
- **Report:** after `restore`, VibeBooster lists running descendants started after the session began that still run below normal.
  - Before this review, children of a target that had **already exited** were missed. **Fixed:** the journal keeps the target's PID and creation time, so the search starts from it even when it is gone. Test: `reports_children_of_an_exited_target_but_not_after_pid_reuse`.
  - PID reuse: if a newer process now holds that PID and was already running when the child started, the child belongs to it and is not listed.
- **Residual, accepted:** descendants of an *exited child* are not found (its identity was never recorded); a child that changed its own priority is indistinguishable from an inherited one, so it may be listed. Report only, nothing is changed, so either case costs at most one line too many or too few.

### R4. Recovering a `pending` entry whose priority equals the expected value

After a crash between "intent saved" and "outcome saved", recovery reads the real priority. If it already equals `expected` (`below_normal`), two histories look identical: we applied it, or another program set the same value in that window. Windows keeps no record of who set a priority.

- **Decision:** treat it as **applied**, so restore puts it back to `normal`.
- **Why this direction:** the alternative (conflict, leave as is) would, in the far more likely case, leave our own change in place for good, which is exactly the failure T6 exists to prevent. The chosen error, in the rare case, restores the process to the value it had when the user consented, never higher.
- **Residual, accepted.** It needs a crash *and* a foreign change to the same value within one apply step (a journal write plus two system calls).

### R5. Protection at the moment of application

- **Flow:** plan, consent, then a **fresh scan** and a **fresh protection set**, `revalidate` (protected, exited, path, priority), then `apply`, then the handle-level identity check right before `SetPriorityClass`.
- **Why that holds:** almost every protection reason depends on facts that cannot change for the same process: image name and path, session, the Windows directory, VibeBooster itself, and *descendant of* a workspace process (a parent is fixed at creation). The handle check guarantees it is the same process.
- **One reason can change:** *ancestor of* a workspace process. If the target starts a terminal or editor in the short time between the fresh scan and the write, it would now be protected but is still lowered.
- **Residual, accepted.** Re-scanning before each write would only shrink this window, not close it: the same thing can happen one second after apply, for the whole session. That case is the T9 situation (the new child inherits below normal and is listed after restore), and `restore` is one command.

## References

- SetPriorityClass (requires `PROCESS_SET_INFORMATION`): https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass
- Scheduling priorities (children inherit IDLE / BELOW_NORMAL): https://learn.microsoft.com/windows/win32/procthread/scheduling-priorities
- GetPriorityClass, GetProcessTimes, QueryFullProcessImageNameW: see docs/SCANNER.md
- Project rules: SECURITY.md, GOVERNANCE.md (risk classes), ARCHITECTURE.md (journal, IPC/elevation)
