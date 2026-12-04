# Memory Watchdog (v1)

`vibebooster watchdog [--json]`: one-shot, **read-only** report (PRD F07, issue #19). It never terminates, suspends or changes anything and adds no write API.

## Memory pressure

| Input | Source | High when |
|---|---|---|
| Commit | `commit_total / commit_limit` (`GetPerformanceInfo`) | ≥ 90%: new allocations may start to fail |
| Available physical | `available / total` (`GlobalMemoryStatusEx`; free + standby) | < 10% |

- **File cache is never pressure**: standby/cache memory is reusable and already counted as available.
- Any unreadable input → `unknown`, unless the other one already says `high`.
- The thresholds are heuristics (`COMMIT_HIGH_PERCENT`, `AVAILABLE_LOW_PERCENT` in `crates/core/src/watchdog.rs`), not measured limits.

## Orphan candidates

A process is listed when **all** hold:

- it is a runtime from the Protection Engine list (node, python, deno, bun, java, dotnet, ...);
- it runs in the user's own session;
- its parent is gone: the parent PID is absent, or now belongs to a process created after it (PID reuse);
- it has been running for at least 10 minutes.

Sorted by private bytes, largest first. If the scan time or the scanner's own session is unreadable, the list is `unknown` (`null` in JSON).

**A candidate is not proof of abandonment** (ARCHITECTURE): detached servers and background jobs look the same. VibeBooster never closes them; the user checks and decides.

## Not done

- Continuous monitoring and notifications (needs the session/tray loop, B10).
- Leak trends over time (one snapshot cannot show growth).
- Orphans of other kinds (editors, browsers, terminals); runtimes first because they are the common leftovers of closed terminals and agents.
