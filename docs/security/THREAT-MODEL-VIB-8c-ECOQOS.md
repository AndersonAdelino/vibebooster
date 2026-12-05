# Threat model VIB-8c: EcoQoS action

Status: **approved by the maintainer (2026-12-04)**: G1-G4 accepted as recommended. Implemented (section 4 items 1-3 done). Benchmark (item 4) done on 2026-12-04: **no measurable gain** on the maintainer's machine (docs/BENCHMARK.md), so per G4 `eco` stays experimental: `boost` applies it only in developer builds (`experimental-eco` feature); `restore` undoes eco entries in every build with actions. Maintainer review (item 5) pending. Builds on VIB-8 (priority action): same consent, journal, protection and identity controls. Risk class: **high** (GOVERNANCE: changes another process's scheduling).

## 1. Scope

`eco`: put a process the user approves into **EcoQoS** (Windows power throttling, `PROCESS_POWER_THROTTLING_EXECUTION_SPEED`), then restore it exactly.

- Same user and session only; no elevation, no helper, no service.
- Out of scope: timer-resolution throttling, memory priority, combining with idle priority (Task Manager's "Efficiency mode" does both), any automatic or background use.

## 2. Windows API (documented)

- Write: `SetProcessInformation(h, ProcessPowerThrottling, PROCESS_POWER_THROTTLING_STATE)`, handle needs `PROCESS_SET_INFORMATION` (same right as the priority action).
- Read: `GetProcessInformation(h, ProcessPowerThrottling, ...)`, needs only `PROCESS_QUERY_LIMITED_INFORMATION`.
- Three states, by `ControlMask` / `StateMask` on the execution-speed bit:

| State | ControlMask | StateMask | Meaning |
|---|---|---|---|
| `default` | 0 | 0 | Windows decides (its own heuristics) |
| `eco` | 1 | 1 | Forced EcoQoS: lower clock, efficient cores where they exist |
| `high` | 1 | 0 | Forced off: the app asked for full speed |

- Probe on 2026-12-04 (maintainer's machine, a test-owned `ping` child, Windows 11 build 26300): read works on another process with query-only rights; `default → eco → high → default` all set and read back exactly.
- Microsoft: "EcoQoS should not be used for performance critical or foreground user experiences."

## 3. Threats and controls

| # | Threat | Control |
|---|---|---|
| E1 | Wrong process (PID reuse) | Same as T1/T2: one handle, identity (creation time, path, not exited) checked on it before reading and writing |
| E2 | Overriding an app that chose its own QoS | Propose and apply **only `default → eco`**. `high` or `eco` set by the app itself = skip. Restore writes `default` only if the state is still `eco` (else conflict, left as is) |
| E3 | User's work slowed (EcoQoS on a build, a dev server, an agent) | Protection Engine unchanged (workspace, OS, other session, unknown = never a target); per-item consent; warning text says it slows the process when the CPU is busy *and* when it is idle |
| E4 | Leftover state after a crash | Write-ahead journal, recovery from real state (VIB-8 R2/R4 reasoning applies: the state lives in the process; power loss resets it) |
| E5 | Read/write race (VIB-8 R1) | Same residual: no compare-and-set; window of two calls; worst case `default` or `eco`, never raised |
| E6 | Children | **Tested: not inherited.** A child started by an EcoQoS process reads `default` (Windows 11 build 26300, 2026-12-04; `crates/core/tests/actuator.rs`, `eco_inheritance_by_children`). The test fails if a Windows update changes this, so the T9-style report would then be extended |
| E7 | No gain on this hardware | On CPUs without efficiency cores (e.g. the maintainer's i5-10210U) EcoQoS mainly lowers clock speed: the gain may be heat/fan/battery, not foreground speed. **Benchmark before release**; ship only if the result is honest and published |
| E8 | Journal format change breaks an open session | Journal v2 adds a typed state per action; the new reader still accepts v1 (priority) entries, so a session opened by alpha.2 can be restored by the next version |

## 4. Tests required before release

1. Mocks: transitions allowed (`default → eco` only), conflicts, recovery, tampered journal, v1 journal still restorable.
2. Real API on test-owned children: apply/restore, identity mismatch, app-set `high` skipped, inheritance check (E6).
3. Crash runs extended to `eco` entries (CI runner, D6).
4. Benchmark: foreground time and the hog's own throughput, baseline/eco/restored, 5 reps (E7).
5. Maintainer review, as for VIB-8 (D4).

## 5. Out of scope, by design

Automatic EcoQoS, any target outside the user's session, timer resolution, memory priority, idle priority.

## 6. Decisions for the maintainer

| # | Decision | Recommendation |
|---|---|---|
| G1 | `eco` as its own rule action (`action = "eco"`), separate from `lower_priority` | Yes: the user chooses per rule; no hidden combination |
| G2 | Only `default → eco`; never override an app's own choice | Yes |
| G3 | Journal v2 that still reads v1 | Yes |
| G4 | Ship only after the benchmark (E7) and your review | Yes; if there is no gain on your machine, say so and keep it experimental |

Outcome: all four **approved** as recommended (2026-12-04).
