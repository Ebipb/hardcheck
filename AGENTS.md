# AGENTS.md

Guidance for AI agents (and other contributors) working on this codebase.

## What this is

`hardcheck` is a **zero-dependency Bash security audit tool** for Linux. It
audits a single host (hardware + hardening) and the network it is attached to
(host discovery, port scanning, dangerous-service detection, ARP/DHCP
heuristics, per-device behavioral history), then emits a ranked report.

Hard constraints (do not break):

- **No mandatory dependencies** beyond `bash` + coreutils. `nmap`, `jq`, `curl`,
  `ssh` are optional and must keep a pure-Bash fallback.
- **`set -euo pipefail`** is active in `hardcheck.sh`. Be defensive: every
  command substitution and pipeline that can legitimately fail must be
  guarded (`|| true`, `if`/`else`, or a trailing `||`).
- Exit codes: `0` clean, `1` warnings, `2` failures (CRITICAL or BAD).
- Log files and device/baseline files must be `chmod 600`.
- `--json`/`--csv` must emit **only** machine-readable data on stdout.

## How to test

There is no build step. These are the verification commands:

```bash
# syntax check every shell file
for f in hardcheck.sh report.sh lib/*.sh tests/*.sh; do bash -n "$f" || echo "FAIL $f"; done

# automated test suite (dependency-free; no bats/shellcheck required)
./tests/run_tests.sh

# help / smoke tests
./hardcheck.sh --help
./hardcheck.sh system                     # system checks, exit 2 if any BAD
./hardcheck.sh why localhost              # safe, no network confirmation needed
./hardcheck.sh host 127.0.0.1 --json --yes   # validate JSON output
python3 -m json.tool hardcheck_*.json 2>/dev/null   # or pipe --json through it
```

For a subnet scan in a test environment use a tiny range (`--range 192.168.1.0/30`)
and always pass `-y`. The dev box has `proxychains-ng` injecting
`[proxychains] DLL init` into every subprocess stderr — ignore it; it is
environmental, not a bug.

## Architecture

Entry point is `hardcheck.sh` (argument parsing + orchestration). Everything
else is sourced as functions and runs inside the single `main()` call.

| File                 | Responsibility |
|----------------------|----------------|
| `hardcheck.sh`       | commands/flags, interactive menu, mode selection, authorization, remote SSH, `finalize` |
| `lib/common.sh`      | colors, `report`/`ok/warn/bad/critical/note/unknown`, logging, `RESULT_RECORDS`, lock, temp, `parallel_map` |
| `lib/severity.sh`    | whitelist, exposure, danger scoring, risk rank, OUI vendor |
| `lib/devices.sh`     | per-device JSON history + profiling |
| `lib/syscheck.sh`    | system checks (`run_syscheck`) |
| `lib/netcheck.sh`    | network scan core (`run_netcheck`, `scan_host_produce`) |
| `lib/subcommands.sh` | `why`, `watch`, `net --danger`, `report --last-week`, `history`, `inventory`, `import-dhcp` |
| `report.sh`          | text/JSON/CSV/HTML, baseline save+diff, notifications, rotation |

### Data flow (network scan)

1. `run_netcheck` discovers live hosts, then runs `scan_host_produce <ip>` for
   each (in parallel via `parallel_map`).
2. `scan_host_produce` writes **parseable lines** to stdout — never touches the
   shared result arrays directly, because it runs in a background subshell:
   - `R|STATUS|msg|fix|score` — a finding (score present only for CRITICAL/WARN)
   - `D|mac|ip|hostname` — a discovered device
   - `P|ip|port|proto|service|version` — an open port
3. The parent reads each job's output file and feeds lines to
   `consume_host_line`, which calls `ok/warn/bad/critical/note` and fills
   `DANGER_RECORDS`, `NET_DEVICES`, `NET_PORTS`.

This producer/consumer split exists because parallel jobs cannot safely mutate
the parent's arrays. **Keep it**: any new parallel scan work must emit lines,
not call `ok()`/`bad()` directly.

### Reporting model

- Counters: `OK_COUNT`, `WARN_COUNT`, `BAD_COUNT`, `CRITICAL_COUNT`,
  `INFO_COUNT`, `UNKNOWN_COUNT`. Only `SYSTEM_SECURITY` / `NETWORK_SECURITY`
  findings increment them; `CONNECTIVITY` / `MANUAL_VERIFICATION` are recorded
  but never counted (so they never affect the score or exit code).
- Structured results in `RESULT_RECORDS`
  (`id|category|target|status|message|fix|fix_id|evidence|confidence`). `id` is
  a deterministic slug of `category+target+status+message`; `fix_id` is a slug
  of the fix (the remediation id); `confidence` ∈ `high`/`medium`/`low`/
  `low`. Messages are stored single-line (newlines → `; `, `|` → `/`) so
  the `|`-delimited record stays parseable.
- `category` ∈ `SYSTEM_SECURITY`, `NETWORK_SECURITY`, `CONNECTIVITY`,
  `MANUAL_VERIFICATION`. `status` ∈ `CRITICAL`, `BAD`, `WARN`, `OK`, `INFO`,
  `UNKNOWN`.
- Danger findings additionally land in `DANGER_RECORDS`
  (`score|status|message|fix`) for `--danger` and the risk-ranked summary.
- All findings funnel through `report()` in `common.sh`; `ok/bad/warn/critical/
  note/unknown` are thin wrappers that pass `(message, fix, evidence)`.
- The 0–100 risk score is `compute_risk_score()` in `severity.sh`:
  `score = 10000 / (100 + 25*CRITICAL + 8*BAD + 2*WARN)`.
- `CATEGORY` and `TARGET` globals tag each record; set them before reporting.
- Producer/consumer scan lines use `R|CATEGORY|STATUS|MESSAGE|FIX|SCORE`
  (6 fields); `consume_host_line` sets `CATEGORY` from the line.

## Conventions

- Function names: `check_*` (system/network checks), `cmd_*` (subcommands).
- Every `ok/warn/bad/critical/note/unknown` call takes
  `(message, fix, evidence)`; `fix` and `evidence` may be empty. `critical`
  counts as a failure but is tracked separately from `bad`.
- `note()` is informational and `unknown()` reports an undetermined state;
  neither is counted toward the score.
- Connectivity/diagnostics (`CONNECTIVITY`) and human-confirmation items
  (`MANUAL_VERIFICATION`) must be reported with `note()`/`unknown()`, never
  `bad()`/`warn()`/`critical()`.
- Remediator text is deduplicated in the summary via `dedupe_fixes()` in
  `report.sh`; distinct findings remain intact in the full results.
- `console()` respects `QUIET`; `emit()`/`info()`/`section()` use it. Do not
  `printf` human output directly (except `print_danger_only`, which is guarded).
- Config keys are whitelisted in `CONFIG_KEYS` in `common.sh`; add new keys there.

## Gotchas that have already bitten

- **`set -e` + trailing `[ cond ] && ok`** returns 1 when `cond` is false and
  aborts the script. Use `if [ cond ]; then ok ...; fi` (or `|| bad ...`).
- **`ip neigh show <host>`** returns non-zero for unknown/unresolvable hosts;
  always append `|| true` when capturing its output.
- **`set -u` + empty arrays**: iterate with `"${arr[@]+"${arr[@]}"}"`, never
  bare `"${arr[@]}"`.
- **`--json` leaks**: any direct `printf` (not via `console`) pollutes stdout.
  `print_fix` used `printf` and broke `--json` until switched to `console`.
- The bundled remote script must define `SCRIPT_DIR=""` (see `build_remote_script`)
  or `set -u` aborts on `$SCRIPT_DIR` references in `check_suid_sgid`.

## Adding a check or subcommand

- **New system check**: add a `check_*` function in `lib/syscheck.sh`, call it
  from `run_syscheck`. Keep it `set -e`-safe (guard `grep -q` with `if`, append
  `|| true` to fallible substitutions, and end with `if [ found -eq 0 ]; then
  ok ...; fi` rather than `[ ... ] && ok`).
- **New subcommand**: add the command to the leading-token list in `parse_args`
  and the `run_subcommand` case in `hardcheck.sh`; implement `cmd_*` in
  `lib/subcommands.sh`. Mode-only verbs (`system`, `network`, `all`) set `MODE`
  and fall through to `run_audit` — no duplicated audit logic.
- **New severity rule**: edit `service_danger`/`severity_of`/`fix_for` in
  `lib/severity.sh`.
- **New config key**: add it to `CONFIG_KEYS`, document it in
  `config/hardcheck.conf` and `docs/reference.md`.
