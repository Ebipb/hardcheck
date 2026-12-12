# hardcheck — Reference

This document is the detailed reference for `hardcheck`. For a quick start see
[README.md](../README.md). For contributor/agent guidance see
[AGENTS.md](../AGENTS.md).

## Installation

No build step. `hardcheck` is a self-contained Bash script plus a `lib/`
directory that it sources.

```bash
git clone <repo> hardcheck        # or unpack the tarball
cd hardcheck
chmod +x hardcheck.sh
./hardcheck.sh --help
```

Optionally symlink onto `PATH`:

```bash
sudo ln -s "$PWD/hardcheck.sh" /usr/local/bin/hardcheck
```

The `SCRIPT_DIR` is resolved from `$0`, so the script and `lib/` must stay
together (a symlink is fine).

## Command-line reference

### Commands

| Invocation | Action |
|------------|--------|
| `hardcheck` | Interactive menu (TTY) or default **system** audit (non-TTY) |
| `hardcheck system` | System security audit |
| `hardcheck network` | Network security audit |
| `hardcheck all` | Full audit (system + network) |
| `hardcheck host <ip\|hostname>` | Deep scan a single host |
| `hardcheck report [--last-week]` | Weekly aggregate: device count trend, new devices, recurring risky ports |
| `hardcheck help` | Show help |
| `hardcheck why <ip>` | Plain-language explanation of why a host is suspicious, plus remediation |
| `hardcheck watch` | Fast daily diff against device history (new / missing / returned devices) |
| `hardcheck net [--danger]` | Network scan; `--danger` prints only dangerous findings, sorted by severity |
| `hardcheck history <ip\|mac>` | Full per-device profile across all recorded runs |
| `hardcheck inventory --ansible` | Emit discovered devices as an Ansible inventory |
| `hardcheck import-dhcp <file>` | Seed device history from dnsmasq or ISC `dhcpd` leases |

### Flags

| Flag | Applies to | Meaning |
|------|-----------|---------|
| `--sys` / `-sys` | audit | System checks only |
| `--net` / `-net` | audit | Network checks only |
| `--all` / `-all` | audit | Full audit (default in non-TTY) |
| `--host` / `-host <ip>` | audit, `net` | Deep-scan a single host |
| `--range` / `-range <cidr>` | audit, `net`, `watch` | Scan a custom subnet |
| `--hosts-file <f>` | audit | Run system checks over SSH on an inventory |
| `--danger` | `net` | Dangerous findings only |
| `--last-week` | `report` | Weekly comparison |
| `--ansible` | `inventory` | Ansible format (implied by the command) |
| `--html` | audit | Write a colored HTML report |
| `--json` | any | Machine-readable JSON to stdout |
| `--csv` | any | Flat CSV summary to stdout |
| `--baseline` | audit | Save a findings+device JSON baseline |
| `--baseline-diff` | audit | Diff current findings vs latest baseline (needs `jq`) |
| `--notify <m>` | any | `telegram` \| `slack` \| `email` \| `syslog` |
| `--rotate` | any | Delete old logs, keep newest `ROTATE_KEEP` |
| `-q`, `--quiet` | any | Suppress human console output |
| `--no-color` | any | Disable colored output |
| `-v`, `--verbose` | any | Print scan duration and extra detail |
| `-y`, `--yes` | any | Skip network-scan confirmation (CI/cron/agents) |
| `-h`, `--help` | any | Help |

Single-dash aliases (`-sys`, `-net`, `-host`, …) are accepted for backward
compatibility with older invocations.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Clean (no CRITICAL/BAD/WARN) |
| `1` | Warnings present |
| `2` | Failures present (CRITICAL or BAD) |

The exit code is CI-friendly: fail the build on `2`, warn on `1`.

## Configuration reference

`config/hardcheck.conf` is optional `key=value` with `#` comments. Unknown keys
are ignored.

| Key | Default | Meaning |
|-----|---------|---------|
| `SUBNET` | *(auto-detect)* | CIDR to scan; overrides interface auto-detection |
| `MAX_CONCURRENCY` | `20` | Max parallel host scans / SSH jobs |
| `HOST_TIMEOUT` | `5` | Per-host connect/ping timeout, seconds |
| `ROTATE_KEEP` | `30` | Log files kept by `--rotate` |
| `WATCH_STALE` | `86400` | "Recently online" window (s) for `watch` |
| `SSHD_CONFIG` | `/etc/ssh/sshd_config` | SSH config path |
| `SUID_WHITELIST` | `lib/suid_whitelist.txt` | SUID/SGID allow-list |
| `KNOWN_DEVICES_FILE` | `output/known_devices.txt` | Legacy known-device store |
| `WHITELIST_FILE` | `config/whitelist.conf` | Per-device/port false-positive suppression |
| `NOTIFY_TELEGRAM_TOKEN` | — | Telegram bot token |
| `NOTIFY_TELEGRAM_CHAT_ID` | — | Telegram chat id |
| `NOTIFY_SLACK_WEBHOOK` | — | Slack incoming-webhook URL |
| `NOTIFY_EMAIL_TO` | — | Email recipient (uses `mail`/`mailx`) |

`config/whitelist.conf` suppresses false positives. One `device  ports` pair per
line:

```
# <device> = * | IP | MAC      <ports> = * | port | port,port
aa:bb:cc:dd:ee:ff  445         # printer SMB is intentional
192.168.1.50       *           # ignore this device entirely
*                  5900        # never warn about VNC anywhere
```

## Finding categories

Every finding carries one of four categories:

| Category | Counted in score? |
|----------|-------------------|
| `SYSTEM_SECURITY` | yes |
| `NETWORK_SECURITY` | yes |
| `CONNECTIVITY` | no |
| `MANUAL_VERIFICATION` | no |

## Severity model

Each network finding is scored from the service's intrinsic danger and its
actual exposure; system findings are classified directly against documented
hardening rules. Device age / discovery novelty does **not** raise severity.

| Level | Trigger |
|-------|---------|
| `CRITICAL` | Dangerous service (telnet/RDP/VNC/Redis/SMB) with **confirmed external exposure** |
| `BAD` | A concrete local problem (no firewall, sysctl off, auditd down) |
| `WARN` | Dangerous service on the LAN or with **unknown** exposure, or a weak setting |
| `OK` / `INFO` | Fine / neutral |
| `UNKNOWN` | State that could not be determined (never counted as a failure) |

### Exposure

Exposure is a distinct attribute from severity, with four states:

| State | Meaning |
|-------|---------|
| `local` | localhost/loopback (never network-reachable) |
| `LAN` | RFC1918 private address (visible on the local network) |
| `unknown` | non-RFC1918 address; external reachability **not** confirmed |
| `external-confirmed` | reachable from the internet (only via an authorized external test) |

A local scan never assigns `external-confirmed`: a non-RFC1918 IP is `unknown`
until an actual external test proves reachability, so external exposure is
never inferred from an address alone. `CRITICAL` requires `external-confirmed`.

### Confidence

Each finding carries a confidence level, distinct from severity:

| Value | Meaning |
|-------|---------|
| `high` | strong service-specific identification + reliable evidence |
| `medium` | probable identification by protocol/port signature |
| `low` | port-only or weak/unverified identification |

A low-confidence finding may still warrant investigation but is never presented
as a confirmed vulnerability (port-only findings are downgraded from
dangerous-service severity).

Connectivity findings (unreachable gateway/DNS, ICMP filtered) are
`CONNECTIVITY`/`INFO`; router/DHCP items needing human confirmation are
`MANUAL_VERIFICATION`. Neither affects the score or the exit code.

### Risk score

A deterministic **0–100** score:

```
score = 10000 / (100 + 25*CRITICAL + 8*BAD + 2*WARN)
```

Only `SYSTEM_SECURITY` / `NETWORK_SECURITY` findings contribute; `OK`, `INFO`,
`UNKNOWN`, `CONNECTIVITY` and `MANUAL_VERIFICATION` contribute nothing.

## Output formats

### JSON (`--json`)

```json
{
  "timestamp": "2026-09-01T12:00:00+03:30",
  "hostname": "server1",
  "mode": "all",
  "score": 72,
  "summary": { "critical": 1, "bad": 2, "warn": 3, "ok": 14, "info": 2, "unknown": 0 },
  "results": [
    { "id": "network-8.8.8.8-critical-3389-tcp-rdp",
      "category": "NETWORK_SECURITY", "target": "8.8.8.8", "status": "CRITICAL",
      "message": "8.8.8.8: 3389/tcp rdp", "fix": "restrict RDP...",
      "remediation_id": "restrict-rdp", "evidence": "exposure=unknown; service=ms-wbt-server",
      "confidence": "high" }
  ],
  "devices": [
    { "ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff", "hostname": "router",
      "ports": [ { "port": 22, "proto": "tcp", "service": "ssh", "version": "OpenSSH 8.9" } ] }
  ]
}
```

`category` ∈ `SYSTEM_SECURITY`, `NETWORK_SECURITY`, `CONNECTIVITY`,
`MANUAL_VERIFICATION`; `status` ∈ `CRITICAL`, `BAD`, `WARN`, `OK`, `INFO`,
`UNKNOWN`. Each finding has a stable `id` (deterministic slug) and a
`remediation_id` (slug of its fix) so baselines can match findings and identical
remediations can be grouped. This is the same shape used for saved baselines, so
it pipes into Splunk/Graylog/Grafana.

### CSV (`--csv`)

```
id,category,target,status,message,fix,remediation_id,evidence,confidence
network-local-ok-gateway-reachable,CONNECTIVITY,local,INFO,Gateway reachable (192.168.1.1),,,,high
...
```

### HTML (`--html`)

Writes `hardcheck_<timestamp>.html` next to the log, with a colored results
table and a discovered-devices table.

### Log

Every run writes `hardcheck_<timestamp>.log` (mode `0600`) with the full
human-readable output.

## Remote execution (`--hosts-file`)

Run system checks on a list of servers over SSH (keys only, never passwords):

```
web1 ansible_host=10.0.0.5 ansible_user=admin
db1  ansible_host=10.0.0.6 ansible_user=admin ansible_port=2222
```

Supported per-host keys: `ansible_host`, `ansible_user` (or `user`),
`ansible_port`. Jobs run in parallel (`MAX_CONCURRENCY`), aggregate into one
report, and tag each result with `ssh://user@host`.

## Baselines & device history

- `output/devices/<key>.json` — one compact JSON file per device (keyed by MAC,
  falling back to IP). Records MAC, IP, hostname, OUI vendor, first/last seen,
  an online-hour histogram, and open ports over time. Rewritten on each scan.
- `output/baselines/<host>_<date>.json` — a per-run snapshot written by
  `--baseline`; compared by `--baseline-diff`.
- `output/known_devices.txt` — legacy `MAC IP` list.

`--rotate` deletes old logs; device history is pruned by file age
(`prune_devices`, 30 days by default).

## Scheduling

```bash
sudo cp systemd/hardcheck.service systemd/hardcheck.timer /etc/systemd/system/
# edit the ExecStart path in hardcheck.service, then:
sudo systemctl daemon-reload
sudo systemctl enable --now hardcheck.timer
```

Or cron:

```cron
0 7 * * *  cd /path/to/hardcheck && ./hardcheck watch -y --notify syslog
```

## Speed

- Full `--net` for a `/24` targets under 30s; `watch` targets under 10s.
- Host discovery and port scanning run in parallel (`MAX_CONCURRENCY`), with a
  per-host timeout (`HOST_TIMEOUT`) so dead hosts don't stall the run.
- `watch` does a ping-sweep only and reuses cached device history; it does not
  port-scan.
- Pass `-v` to print the wall-clock duration.

## Notifications

`--notify <method>` sends a summary of CRITICAL/BAD/WARN findings (when any
exist). Credentials come from `config/hardcheck.conf`.

| Method | Uses |
|--------|------|
| `telegram` | `curl` to the Bot API (`NOTIFY_TELEGRAM_TOKEN`, `NOTIFY_TELEGRAM_CHAT_ID`) |
| `slack` | `curl` to `NOTIFY_SLACK_WEBHOOK` |
| `email` | `mail`/`mailx` to `NOTIFY_EMAIL_TO` |
| `syslog` | `logger -t hardcheck` |

## System checks

The `system` audit is read-only and grouped by area:

- **OS & kernel** — distro/kernel/arch, ASLR, kptr/dmesg restrictions, suid core
  dumps, unprivileged BPF, module loading.
- **SSH** — effective config via `sshd -T` (root login, empty passwords,
  pubkey/password auth, X11/TCP forwarding, MaxAuthTries, LoginGraceTime, weak
  ciphers/KEX/MACs).
- **Firewall** — UFW/nftables/iptables/firewalld, distinguishing installed vs
  active vs enforcing.
- **Accounts** — UID 0, duplicate UIDs, privileged groups, sudo/NOPASSWD,
  password aging, locked/inactive accounts, unexpected login shells.
- **Files** — sensitive-file modes, SSH private keys, SUID/SGID, world-writable
  dirs/files, writable service configs.
- **Services** — listening TCP/UDP sockets, risky legacy services.
- **Updates** — pending/security updates, unattended-upgrades, reboot required.
- **MAC** — AppArmor and SELinux state.
- **Audit & logging** — auditd, journald, log permissions/rotation, time sync.
- **Hardware & boot** — Secure Boot, TPM, virtualization, CPU vulnerabilities,
  firmware.
- **Containers** — Docker/Podman privileged, host-network, and root containers.

## Testing

```bash
./tests/run_tests.sh
```

Dependency-free test harness covering the pure functions and the CLI
(help, invalid input, subcommands, legacy flags, JSON/CSV, non-interactive
default, baselines). Network tests use `localhost` only.

## Safety

`hardcheck` refuses to probe non-localhost hosts without either an interactive
`y` confirmation or the `--yes` flag. `--json`/`--csv` never emit human text on
stdout. Logs and device/baseline files are `chmod 600` (they contain network
topology).
