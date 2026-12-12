# Contributing to hardcheck

Thanks for your interest in contributing. `hardcheck` is a zero-dependency Bash
security audit tool; please keep it that way.

## Development setup

No build step. You only need **Bash 4.3+** and coreutils.

```bash
git clone <your-fork-url> hardcheck
cd hardcheck
chmod +x hardcheck.sh
./hardcheck.sh --help
```

`shellcheck` is recommended but not required. The test suite is dependency-free.

## Project structure

```
hardcheck.sh          # entry point: commands, flags, menu, orchestration
report.sh             # text/JSON/CSV/HTML, baseline, notify, rotate
lib/common.sh         # reporting, logging, lock, temp, parallel_map
lib/severity.sh       # whitelist, exposure, danger, severity, risk score
lib/devices.sh        # per-device history & profiling
lib/syscheck.sh       # system checks
lib/netcheck.sh       # network scan core
lib/subcommands.sh    # why / watch / net / history / inventory / import-dhcp
config/               # optional config + whitelist templates
docs/reference.md     # full reference
tests/run_tests.sh    # dependency-free test suite
```

See [AGENTS.md](AGENTS.md) for the internal data-flow and conventions.

## Coding conventions

- `set -euo pipefail` is active — guard every fallible command substitution and
  pipeline (`|| true`, `if`/`else`, or a trailing `||`).
- End checks with `if [ found -eq 0 ]; then ok ...; fi`, never a bare
  `[ cond ] && ok` (that returns non-zero and aborts under `set -e`).
- Report through `ok`/`warn`/`bad`/`critical`/`note`/`unknown`, never raw
  `printf` for human output.
- Keep the four finding categories: `SYSTEM_SECURITY`, `NETWORK_SECURITY`,
  `CONNECTIVITY`, `MANUAL_VERIFICATION`. Connectivity and manual-verification
  findings must not use `bad`/`warn`/`critical`.
- Read-only: never execute a remediation command.

## How to run tests

```bash
# syntax check every shell file
for f in hardcheck.sh report.sh lib/*.sh tests/*.sh; do bash -n "$f" || echo "FAIL $f"; done

# full suite
./tests/run_tests.sh

# shellcheck (if installed)
shellcheck hardcheck.sh report.sh lib/*.sh
```

The suite is deterministic and uses `localhost` only — never a real external
network.

## How to report bugs

Open an issue using the bug-report template. Include:

- OS and distribution (`/etc/os-release`).
- Bash version (`bash --version`).
- The exact command you ran.
- The `--json` output (or the log file) with any private values redacted.

## How to submit changes

1. Fork and create a feature branch.
2. Make focused, reviewable changes; update tests and docs.
3. Run the syntax checks and the test suite.
4. Open a pull request using the PR template.

Do not include real scan results, device history, logs, or credentials in a PR.
