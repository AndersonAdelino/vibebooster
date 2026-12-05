# Priority action benchmark (PRD F12)

Gain of `boost --experimental` (normal to below normal) under **synthetic** CPU contention. It shows what the action can do when a background process competes for the CPU; it is not a claim about any real workload.

## Method

`crates/core/examples/priority_bench.rs`, run with
`cargo run --release -p vibebooster-core --example priority_bench 5`.

- The bench starts its own **hog** (itself with `--hog`): one busy thread per logical CPU, normal priority.
- It times a fixed **foreground** job (one thread per logical CPU, fixed iterations) in four phases: **idle** (no hog), **baseline** (hog normal), **active** (hog lowered through the real `apply` + `Win32Actuator`), **restored** (after the real `restore`, priority checked back at normal).
- 5 repetitions; the median is reported. Journal in a temp dir. No other process is touched; the hog is killed at the end.
- The bench refuses to run if it is not at normal priority itself.

## Result: 2026-12-03, maintainer's notebook (run approved by the maintainer)

Environment: Intel Core i5-10210U (4 cores / 8 threads), 19.8 GB RAM, Windows 11 Home build 26300, on AC power, Rust 1.100.1, release build at commit of this change.

| Rep | Idle (s) | Baseline (s) | Active (s) | Restored (s) |
|---|---|---|---|---|
| 1 | 2.05 | 4.94 | 2.70 | 4.68 |
| 2 | 2.43 | 5.16 | 3.41 | 6.04 |
| 3 | 5.00 | 5.69 | 3.43 | 4.30 |
| 4 | 2.67 | 4.44 | 1.85 | 3.77 |
| 5 | 2.18 | 4.36 | 2.32 | 3.95 |
| **Median** | **2.43** | **4.94** | **2.70** | **4.30** |

- Foreground time, active vs baseline (medians): **-45%**. Active is close to idle: the lowered hog mostly yields the CPU.
- Restored returns to baseline-like times: `restore` removes the effect.
- Noise: rep 3 idle (5.00 s) is an outlier, likely other activity on the machine; laptop turbo and thermals also vary. One machine, one run: not a general figure.

## EcoQoS (`eco`): 2026-12-04, same notebook (run approved by the maintainer)

Same method, `priority_bench 5 eco`: the hog is moved to EcoQoS instead of below normal. On AC power.

| Rep | Idle (s) | Baseline (s) | Active (s) | Restored (s) |
|---|---|---|---|---|
| 1 | 3.51 | 9.07 | 9.46 | 8.98 |
| 2 | 3.60 | 10.51 | 8.50 | 6.68 |
| 3 | 4.06 | 8.46 | 5.61 | 5.32 |
| 4 | 2.64 | 9.29 | 7.74 | 8.33 |
| 5 | 3.73 | 9.65 | 5.58 | 5.87 |
| **Median** | **3.60** | **9.29** | **7.74** | **6.68** |

- **No measurable gain.** Active is 17% below baseline, but restored (EcoQoS already undone) is lower still (-28%): the drift between phases is larger than any effect of EcoQoS. Active vs restored: EcoQoS was slower.
- The whole run was slower than the priority run (idle 3.60 s vs 2.43 s): the machine was in a different thermal/turbo state, which is the dominant factor here.
- Expected for this CPU: the i5-10210U has no efficiency cores, so EcoQoS mostly lowers the hog's clock while it still gets its share of CPU time. Heat, fan and battery effects were not measured.
- Decision (threat model VIB-8c, G4): `eco` stays in developer builds only.

## Stopping a service (`stop_service`): 2026-12-05, same notebook (run approved by the maintainer)

`service_bench Tailscale "C:\Program Files\Tailscale\tailscaled.exe" 5`, elevated (UAC accepted by the maintainer). Tailscale was the only running third-party, own-process service on this machine that passes the VIB-8b rules. Each rep: measure with the service running, stop it through the real machine journal, wait 8 s, measure, `restore`, wait 8 s, measure. Values in MiB.

| Rep | Commit running | Commit stopped | Commit back | Available running | Available stopped | Available back | Service private |
|---|---|---|---|---|---|---|---|
| 1 | 22551 | 22609 | 22949 | 4220 | 4281 | 4136 | 52.5 |
| 2 | 22541 | 21883 | 21716 | 4383 | 4712 | 4935 | 53.9 |
| 3 | 22128 | 22540 | 22350 | 4622 | 4389 | 4628 | 55.1 |
| 4 | 22807 | 22701 | 22355 | 4241 | 4263 | 4476 | 54.7 |
| 5 | 21796 | 22074 | 22049 | 4901 | 4509 | 4505 | 55.0 |

- **No measurable gain at system level.** The service's own private memory (~54 MiB) is released when it stops, but the rest of the machine moved commit by several hundred MiB between samples (median "freed" commit: -58 MiB, available: +22 MiB). The effect is smaller than the noise.
- **Safety result:** the service was running again after every rep (5/5) and the journal closed each time. The first attempt, before the fix in PR #27, left Tailscale stopped; see the VIB-8b threat model.
- Decision (VIB-8b, H5): `stop_service` stays in developer builds only.

## Limits

- Synthetic and CPU-only. Real gains depend on whether a lowered process actually competes for the CPU; with an idle background there is nothing to gain. Memory, disk and GPU are not affected by this action.
- `below_normal` does not stop the process: it still runs whenever the CPU has spare time.
