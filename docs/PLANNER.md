# Planner and `boost --dry-run` (VIB-6)

`vibebooster boost --dry-run [--rules <file>] [--json]` scans, computes protection and prints what enabled rules **would** do. It executes nothing. Applying the plan is `boost --experimental` (see [JOURNAL.md](JOURNAL.md#cli)); `boost` with neither flag exits `2`.

## Rules file

Default location: `%LOCALAPPDATA%\VibeBooster\rules.toml`. A missing default file means "no rules" (exit 0); a missing `--rules` file, a file over 64 KiB, invalid UTF-8 or any schema error exits `1` with the line number. Template: [`rules/example.toml`](../rules/example.toml).

Format: strict subset of TOML parsed by `crates/core/src/rules.rs` (no dependency). Only `schema_version = 1` at the top and `[[rule]]` tables with exactly these keys:

| Key | Type | Rule |
|---|---|---|
| `id` | string | 1-64 chars `a-z 0-9 -`, unique |
| `enabled` | bool | required; examples ship `false` |
| `action` | string | `lower_priority` (normal → below normal), `eco` (QoS default → EcoQoS) or `stop_service` (running → stopped; `match_name` = service name, `match_path` = its executable; planned only, applying needs the elevated helper, threat model VIB-8b) |
| `match_name` | string | exe file name |
| `match_path` | string | absolute `X:\...` path ending in `match_name` |
| `reason` | string | non-empty, shown in the plan |

Rejected: unknown or duplicate keys, other tables, arrays, inline tables, multi-line strings, escapes other than `\\`, `\"`, `\n`, `\t`, control characters, strings over 1024 bytes, more than 100 rules. No shell, URL or free-form command can be expressed.

Why hand-written: the `toml` crate would bring ~8 transitive crates for six fixed keys. Files stay valid TOML, so it can replace this parser later without changing user files.

## Planning (`crates/core/src/planner.rs`)

Pure and deterministic: rules in file order, matches sorted by PID.

| Situation | Decision |
|---|---|
| Rule `enabled = false` | `skip rule_disabled` |
| No process with that name **and** full path (case-insensitive) and known creation time | `skip no_matching_process` |
| Match is protected (any Protection Engine reason) | `skip protected` + reasons. No rule can override protection |
| Priority unknown | `skip priority_unknown` |
| Priority is not `normal` (idle, below/above normal, high, realtime) | `skip not_normal_priority`: someone set it on purpose |
| Otherwise | `propose normal -> below_normal`, `requires_consent: true` |

Each proposal is bound to PID + `created_filetime` + path. `revalidate(item, fresh_snapshot, fresh_protection)` must pass right before any future action; it fails if the process exited, the PID was reused, the path or priority changed, or the target became protected. `boost --experimental` re-scans and calls it for every item the user approved.

## Not done

- No plan hash/ID or expiry: there is no executor that could accept a stored plan. The executor must re-plan and revalidate instead of trusting a plan.
- No EcoQoS action and no service rules yet.
- Publisher/signature matching (F02) not available; matching is name + full path.

## Evidence (2026-12-03, local, not elevated)

Rules file with one enabled rule for a WebView2 host path and one for `node.exe`: 4 proposals, 2 skipped as `not_normal_priority` (above_normal, idle), both `node.exe` skipped as `protected`. Priority of the candidate was `normal` before and after (no write API exists in the code).
