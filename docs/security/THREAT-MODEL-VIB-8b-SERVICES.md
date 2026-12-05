# Threat model VIB-8b: temporary stop of optional services

Status: **approved by the maintainer (2026-12-05)**: H1-H5 accepted as recommended. Implementation in progress, in small PRs. Step 1 done: read-only planning (`stop_service` in `boost --dry-run`, H1 target rules, tests in `crates/core/tests/services.rs`). Step 2 done: elevated helper (`vibebooster helper apply|restore`, UAC via `ShellExecuteExW` `runas`), `ServiceActuator`, machine journal, helper lock, and real stop/start tests on the CI runner against a test-only service (`crates/test-service`, `crates/core/tests/service_actuator.rs`). `stop_service` is applied only in developer builds (`experimental-services`); `restore` can start services again in every build with actions. Step 3 done: crash runs (section 5 item 3: the helper is killed at random points during apply and restore, 15 + 15 runs on two test services; a fresh restore must start both again and close the journal) and the ACL test (item 4: with this token restricted like a standard user's, the machine journal key can be read but not written). Both run only on the CI runner. Benchmark (item 5) done on 2026-12-05 with Tailscale: no measurable system-level gain (docs/BENCHMARK.md), 5/5 restores correct after the PR #27 fix; per H5 `stop_service` stays in developer builds. Next: maintainer review (item 6). Risk class: **high** (GOVERNANCE: stop/start service, helper). First action that needs administrator rights.

## 1. Scope

`stop_service`: stop a Windows service the user approved, for the session, and start it again on `restore`.

- Never changes the service's startup type (PRD F05, ARCHITECTURE).
- Never touches a service that is not running, or is disabled.
- No permanent elevation, no installed service, no scheduled task, no IPC server.

Out of scope: changing startup type, disabling, deleting, killing a service process, any Windows/security/network/audio/input service, background or automatic use.

## 2. Why this needs a new design

- Most services can only be stopped by administrators (`SERVICE_STOP` in their security descriptor). VibeBooster runs as the user, so stopping needs **UAC elevation**.
- Elevation creates a new boundary: other software running as the same user must not be able to use VibeBooster's elevated part to stop or start services the user did not approve.
- A stopped service is machine-wide, not just the user's session.

## 3. Proposed design

| Part | Proposal |
|---|---|
| Who may be a target | Third-party only: service binary **outside** the Windows directory; **own-process** service (`SERVICE_WIN32_OWN_PROCESS`, never a shared `svchost` host); state `running`; no **running** dependent services (`EnumDependentServices`); not on the security/critical denylist; matched by a rule naming both the service name and its binary path |
| Elevation | A **one-shot helper**: the same `vibebooster.exe` started with UAC (`runas`) in a `helper` mode. It does one job (apply or restore) and exits. Nothing stays elevated |
| Consent | Asked **inside the elevated console**, per service, after the helper re-scans and re-plans by itself. Windows UIPI stops non-elevated programs from typing into an elevated window, so other same-user software cannot answer for the user. The non-elevated command only starts the helper; the helper trusts nothing it passes |
| Journal | A separate **machine journal**, writable only by Administrators and SYSTEM (users read, for `status`). **Implemented as a registry value under `HKLM\SOFTWARE\VibeBooster`** instead of a folder in `%ProgramData%`: standard users can create folders in `%ProgramData%` (and so could pre-create ours with their own ACL), but cannot create keys under `HKLM\SOFTWARE`. Same requirement (H3: admin-only write) with no ACL code. A value write is atomic; `RegFlushKey` makes it durable before each action. Same write-ahead, recovery and validation rules as the process journal |
| Restore | Helper again (UAC). Starts only services the machine journal says it stopped, that are still stopped, still own-process and still at the same binary path. Running already = nothing to do. Startup type is never touched, so a service that Windows or the app restarted is simply left as is |

## 4. Threats and controls

| # | Threat | Control |
|---|---|---|
| S1 | Same-user malware drives the helper to stop services the user did not choose | Helper re-plans itself and asks in its own elevated console (UIPI). Rules file is untrusted input; the per-service prompt shows name, binary path and publisher state |
| S2 | Tampered journal makes restore start an arbitrary service | Machine journal writable only by Administrators/SYSTEM; entries validated (only `running → stopped`, own-process, outside the Windows directory) before any call |
| S3 | Stopping breaks something else | Only own-process, third-party, no running dependents, denylist; plan shows what depends on what; one command to undo |
| S4 | Service binary or config swapped between plan and stop (TOCTOU) | Re-read config (`QueryServiceConfig`) and status on the same service handle right before `ControlService`; mismatch = skip |
| S5 | Service restarted by its own recovery settings or by an app | Not prevented (we do not change startup or recovery settings). Shown as "running again" in status; restore leaves it alone |
| S6 | Crash or reboot during a session | Write-ahead machine journal; after a reboot, services with automatic start are back on their own; restore resolves entries from the real state |
| S7 | UAC prompt fatigue / spoofing | One prompt per apply and per restore, announced in the console right before it. Binaries are **not signed yet**, so the UAC dialog shows "unknown publisher" until code signing exists; this is stated before the prompt |
| S8 | Helper used as a general elevation tool | Fixed modes only (`helper apply`, `helper restore`); no paths, commands or service names accepted from arguments |

## 5. Tests required before release

1. Mocks: planner rules (shared host, Windows dir, dependents, not running, disabled → skip), machine journal validation, recovery.
2. Real API **only on the CI runner** (disposable VM, D6): a test-only dummy service created by the test, stopped and started through the helper path, then deleted. Never on the maintainer's machine without an approved plan.
3. Crash runs: kill the helper at random points; restore must bring the dummy service back.
4. ACL test: the machine journal is not writable by a non-admin token.
5. Benchmark: memory and CPU freed by stopping a real optional service (maintainer picks it and approves the run).
6. Maintainer review (as D4).

## 6. Residual risks (known now)

- Unsigned binary: UAC shows "unknown publisher". Users cannot verify the helper from the prompt alone.
- An administrator-level attacker can do anything anyway; this model only protects against same-user, non-elevated software.
- Third-party services may restart themselves (S5); the gain then disappears silently.

### Found by the benchmark and the crash runs (2026-12-05)

- **Slow stop:** a real service (Tailscale) accepted the stop but kept reporting `running` for a moment. The actuator read it too early and recorded `failed`, so restore never started it; the maintainer started it by hand. Fix: once the service manager accepts a request, the entry is `applied` and restore decides from the real state. The test service now behaves the same way (reports `running` ~1.5 s after a stop).
- **Crash right after an accepted stop:** recovery saw `running` and concluded "not applied". Fix: before reading a `pending` service entry, recovery watches a `running` service for 10 s and follows a stop to the end.
- **Residual:** a service that waits longer than 10 s after accepting a stop before it reports anything, combined with a crash in that window, can still be left stopped. `status` shows nothing in that case; starting it again is the user's call. Accepted: the window needs a crash during the few seconds of an apply.

## 7. Decisions for the maintainer

| # | Decision | Recommendation |
|---|---|---|
| H1 | Targets limited to running, third-party, own-process services with no running dependents | Yes |
| H2 | One-shot helper with UAC; consent inside the elevated console; no IPC, service or task | Yes |
| H3 | Machine journal in `%ProgramData%\VibeBooster`, admin-only write | Yes |
| H4 | Real-service tests only on the CI runner with a test-only dummy service | Yes |
| H5 | Release only after the benchmark and your review (as for priority) | Yes |

Outcome: all five **approved** as recommended (2026-12-05).
