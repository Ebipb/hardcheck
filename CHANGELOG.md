# Changelog

All notable changes to hardcheck are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/).

## [1.4.0] — 2026-12-12

### Added

- MIT license, `.gitignore`, `CONTRIBUTING.md`, and `SECURITY.md`.
- GitHub issue/PR templates and a CI workflow (Bash syntax checks, test suite,
  optional ShellCheck, JSON/CSV validation on Ubuntu runners).
- Release-readiness documentation: supported distributions, security/read-only
  guarantees, and known limitations.

### Fixed

- Removed machine-specific paths and private-network examples from
  documentation and the systemd unit (sanitized for publication).

## [1.4.0-rc] — 2026-12-12

### Fixed

- **Exposure no longer conflates non-RFC1918 with internet exposure.** Exposure
  is now `local` / `LAN` / `unknown` / `external-confirmed`; a local scan never
  claims external reachability, so `CRITICAL` is only assigned to
  `external-confirmed` findings (not produced by a local scan).
- **Device novelty no longer raises severity** (already removed in 1.3.0;
  documented and regression-tested).
- **Confidence is now service-identification confidence** (`high`/`medium`/
  `low`) and is kept separate from severity. Port-only findings are downgraded
  so they are never presented as confirmed vulnerabilities.

### Added

- `sysctl_configured` supports `SYSCTL_CONF`/`SYSCTL_CONF_DIR` overrides for
  testing, and the suite covers existing / conflicting / unavailable config.
- Read-only guarantee is now enforced by a static regression test (no mutating
  command is ever executed in audit mode).
- 100 passing tests.

## [1.3.0] — 2026-12-12

### Fixed

- **RDP no longer auto-CRITICAL on the LAN.** CRITICAL now requires exposure to
  an untrusted network (gateway or internet); a dangerous service on the LAN,
  even on a new device, is `WARN`. Evidence records the exposure and confidence.
- **Sysctl remediation no longer overwrites** `/etc/sysctl.d/99-hardcheck.conf`
  per setting. Wrong settings are collected into one consolidated block (each
  line exactly once) with `sysctl --system` vs reboot guidance, and the tool
  notes when a key is already present in an existing config file.
- **Multi-line finding messages no longer corrupt JSON/CSV** (embedded newlines
  are stored single-line; console output stays readable).

### Added

- **`confidence` field** on every finding (`high` / `medium` / `low` /
  `unverified`) in JSON/CSV/HTML, and evidence for network findings
  (exposure + service signature).
- **Lockout warnings** on firewall, SSH, RDP, FTP, SMB and VNC remediations.

## [1.2.0] — 2026-12-12

### Fixed

- **Risk score no longer collapses to 0** on a handful of findings. New
  deterministic formula `score = 10000 / (100 + 25*CRITICAL + 8*BAD + 2*WARN)`.
- **TOP FINDING showed the remediation instead of the finding** (off-by-one
  field parse in `print_risk_summary`); now shows the actual finding message.
- **Connectivity diagnostics were counted as security failures.** Gateway/DNS
  reachability, ICMP filtering, router and DHCP checks now use the
  `CONNECTIVITY` / `MANUAL_VERIFICATION` categories and never affect the score
  or exit code.
- **ICMP filtering was treated as proof a host is offline.** A host that does
  not answer ping is now noted and still port-scanned.
- **Remediation lists repeated the same advice** per host/port. Identical
  remediations are now deduplicated (with a `[N findings]` count).

### Added

- Finding categories: `SYSTEM_SECURITY`, `NETWORK_SECURITY`, `CONNECTIVITY`,
  `MANUAL_VERIFICATION` (recorded in JSON/CSV/HTML and the console).
- Stable `remediation_id` on every finding (slug of its fix).
- Detection accuracy: a running legacy service is `BAD`, one merely installed
  and enabled is `WARN`; sysctl remediations now state runtime vs persistent
  change explicitly.

## [1.1.0] — 2026-12-12

### Added

- **Interactive main menu** — running `hardcheck` with no arguments in a TTY
  opens a menu (system / network / full / host / report / help / quit). In a
  non-TTY it defaults to the safe, read-only **system** audit instead of
  hanging on a prompt.
- **New subcommands** — `system`, `network`, `all`, `host <ip|hostname>`,
  `report`, and `help`.
- **Legacy flag aliases** — single-dash forms (`-sys`, `-net`, `-host`,
  `-range`, `-json`, …) are accepted alongside the `--` forms.
- **New flags** — `--quiet`/`-q` and `--no-color`.
- **Risk score** — every run produces a deterministic 0–100 score.
- **UNKNOWN status** — findings whose state cannot be determined are reported
  as `UNKNOWN` and never reduce the score.
- **Stable finding IDs** — each finding carries a deterministic `id` slug so
  baselines can match findings across runs.
- **Evidence field** — findings can carry supporting evidence
  (`evidence` in JSON/CSV/HTML).
- **Concurrent-execution protection** — a per-user directory lock prevents two
  runs from corrupting shared state.
- **Signal handling** — `INT`/`TERM`/`HUP`/`EXIT` clean up temporary files,
  directories, and the lock.
- **Input validation** — CIDR and host targets are validated before any work.
- **Expanded system checks** — OS/kernel identification, kernel hardening
  (kptr/dmesg restrictions, suid core dumps, unprivileged BPF, module loading),
  effective SSH config via `sshd -T` (root login, empty passwords, auth methods,
  forwarding, MaxAuthTries, LoginGraceTime, weak ciphers/KEX/MACs), firewall
  installed-vs-enforcing, account security (duplicate UIDs, privileged groups,
  sudo/NOPASSWD, locked/inactive accounts, unexpected shells), file permissions
  (sensitive files, SSH keys, world-writable dirs/configs), risky legacy
  services, security updates, AppArmor/SELinux, journald/log rotation, Secure
  Boot, TPM, virtualization, CPU vulnerabilities, firmware, and container
  security (Docker/Podman).
- **Automated test suite** — `tests/run_tests.sh` (dependency-free).

### Changed

- `--json`/`--csv`/`--html` now include finding IDs, evidence, the risk score,
  and `info`/`unknown` summary counts.
- CSV columns are now `id,category,target,status,message,fix,evidence`.
- Baseline save is atomic (temp file + rename); `--baseline-diff` now compares
  findings, severity changes, devices, and newly-opened ports, and validates
  the baseline is parseable JSON.
- `why`/`watch`/`net` subcommands report `mode` correctly in JSON output.
- SUID/SGID and world-writable scans are limited to common binary/library
  paths instead of a full filesystem walk.

### Fixed

- Mode selection: `parse_args` no longer forces `MODE=all`, so the interactive
  menu actually runs.
- `set -e` crash in `scan_host_produce` (`ports_list` unbound variable).
- `set -e` crash from trailing `[ cond ] && ok` patterns in several new checks.
- A dangerous service bound to `localhost` is no longer flagged as a risk.

## [1.0.0]

- Initial release: system + network audit, per-device history, reporting,
  baselines, and notifications.
