# hardcheck

A zero-dependency Bash security audit tool for Linux. It checks a machine's
hardware and hardening settings **and** audits the network it is attached to —
live host discovery, port scanning, dangerous-service detection, ARP/DHCP
heuristics and per-device behavioral history — then produces a ranked report.

> **Ethics & safety.** Only scan networks you own or are explicitly
> authorized to audit. `hardcheck` asks for confirmation before probing any
> host other than `localhost`, and `nmap`/`jq` are optional dependencies.

---

## Layout

```
hardcheck/
├── hardcheck.sh          # entry point: commands, flags, orchestration
├── report.sh             # text/JSON/CSV/HTML, baseline, notify, rotate
├── lib/
│   ├── common.sh         # colors, ok/warn/bad/critical, logging, parallelism
│   ├── severity.sh       # whitelist, exposure, danger, risk scoring, OUI
│   ├── devices.sh        # per-device history & profiling
│   ├── syscheck.sh       # system checks
│   ├── netcheck.sh       # network scan core
│   ├── subcommands.sh    # why / watch / danger / history / inventory / import
│   └── suid_whitelist.txt
├── config/
│   ├── hardcheck.conf    # optional configuration
│   └── whitelist.conf    # per-device / per-port false-positive suppression
├── docs/
│   └── reference.md      # full reference (flags, config, schema, severity)
├── systemd/
│   ├── hardcheck.service
│   └── hardcheck.timer
├── tests/
│   └── run_tests.sh       # dependency-free test suite
├── .github/               # issue/PR templates + CI workflow
├── CONTRIBUTING.md
├── SECURITY.md
├── CHANGELOG.md
├── LICENSE
├── AGENTS.md              # guidance for AI agents / contributors
└── README.md
```

## Install

No build step — it's Bash + coreutils. Clone or unpack, make it executable,
optionally symlink onto `PATH`:

```bash
chmod +x hardcheck.sh
sudo ln -s "$PWD/hardcheck.sh" /usr/local/bin/hardcheck
```

More detail: [docs/reference.md](docs/reference.md) · contributor/agent notes:
[AGENTS.md](AGENTS.md).

## Dependencies

| Tool    | Required? | Used for                                        |
|---------|-----------|-------------------------------------------------|
| `bash` 4.3+ | **required** | everything                                     |
| `ip`, `ss`, `df`, `awk`, `getent`, `sed` | required | discovery + local checks |
| `ping`, `nc` | required | reachability + port-scan fallback          |
| `nmap`  | optional   | fast discovery + service version detection      |
| `curl`/`wget` | optional | router HTTP banner, notifications          |
| `jq`    | optional   | `--baseline-diff` only                          |
| `ssh`   | optional   | `--hosts-file` remote execution                 |

Debian/Ubuntu:

```bash
sudo apt-get install iproute2 iputils-ping netcat-openbsd nmap curl jq openssh-client
```

## Supported distributions

Tested on **Debian** and **Ubuntu** (desktop and server). The code is plain
Bash 4.3+ and coreutils, so it generally runs on other Linux distributions, but
distribution-specific checks (package manager, `apt`, `ufw`, AppArmor, systemd
units) are tuned for Debian/Ubuntu and degrade gracefully elsewhere — missing
tools or unsupported package managers are reported as `INFO`/`UNKNOWN`, never as
a false security failure.

## Security & read-only guarantee

`hardcheck` is an **auditing** tool, not a remediation tool:

- It **never** modifies system configuration, firewall rules, sysctl settings,
  services, packages, users, or SSH configuration.
- It **never** executes remediation commands automatically — remediation text is
  advisory only.
- It **never** scans external networks without authorization: non-`localhost`
  targets require an interactive `y` confirmation or the `-y/--yes` flag.
- It only writes its own outputs: the log file, optional `--html`/`--baseline`
  reports, and per-device history under `output/` (all `chmod 600`).

## Commands

```
hardcheck                        # interactive menu (TTY) / system audit (non-TTY)
hardcheck system                 # system security audit
hardcheck network                # network security audit
hardcheck all                    # full audit (system + network)
hardcheck host <ip|hostname>     # deep scan a single host
hardcheck report [--last-week]   # weekly aggregate for management
hardcheck help                   # show help
hardcheck why <ip>               # plain-language explanation + remediation
hardcheck watch                  # fast daily diff: only changes since last run
hardcheck net [--danger]         # dangerous services only, sorted by severity
hardcheck history <ip|mac>       # everything known about one device over time
hardcheck inventory --ansible    # discovered devices as Ansible inventory
hardcheck import-dhcp <leases>   # learn devices from dnsmasq/ISC leases
```

Running `hardcheck` with no arguments opens an interactive menu in a terminal.
When run non-interactively (no TTY, or `--quiet`), it defaults to the safe,
read-only **system** audit rather than hanging on a prompt.

### Flags (audit + subcommands)

```
--sys / -sys                  system checks only
--net / -net                  network checks only
--all / -all                  full audit
--host / -host <ip>           deep scan a single host
--range / -range <cidr>       scan a custom subnet
--hosts-file <file>           remote system checks over SSH
--danger                      (with `net`) dangerous findings only
--last-week                   (with `report`) weekly comparison
--ansible                     (with `inventory`) Ansible format
--html / --json / --csv       report formats
--baseline / --baseline-diff  save / diff a findings+device baseline
--notify <m>                  telegram | slack | email | syslog
--rotate                      keep newest $ROTATE_KEEP logs (30)
-q, --quiet                   suppress human console output
    --no-color                disable colored output
-v, --verbose                 print scan duration
-y, --yes                     skip network-scan confirmation (CI/cron)
-h, --help
```

Exit codes: `0` clean · `1` warnings · `2` failures (CRITICAL or BAD).

## What it checks

**System** — OS/kernel identification, ASLR and kernel hardening (kptr/dmesg
restrictions, suid core dumps, unprivileged BPF, module loading), SSH effective
config (`sshd -T`: root login, empty passwords, pubkey/password auth, X11/TCP
forwarding, MaxAuthTries, LoginGraceTime, weak ciphers/KEX/MACs), firewall
(installed vs active vs enforcing), accounts (UID 0, duplicate UIDs, privileged
groups, sudo/NOPASSWD, password aging, locked/inactive accounts, unexpected
shells), file permissions (sensitive files, SSH private keys, SUID/SGID,
world-writable dirs/files, writable service configs), listening TCP/UDP ports,
risky legacy services, pending updates, reboot required, AppArmor/SELinux,
auditd/journald/log rotation/time sync, sysctl hardening, Secure Boot, TPM,
virtualization, CPU vulnerabilities, firmware, and container security
(Docker/Podman privileged/host-network/root).

**Network** — subnet detection, live host discovery, port scanning, dangerous
service flagging, gateway/DNS checks, ARP-spoofing and rogue-DHCP heuristics,
router banner, unknown/new-device tracking, and per-device history.

## Finding categories & severity

Every finding is tagged with one of four categories:

| Category | Meaning | Counted? |
|----------|---------|----------|
| `SYSTEM_SECURITY` | host hardening findings | yes |
| `NETWORK_SECURITY` | network exposure findings | yes |
| `CONNECTIVITY` | reachability / diagnostics | no |
| `MANUAL_VERIFICATION` | needs a human to confirm | no |

A network finding's severity depends on the service's intrinsic danger and its
**actual exposure**; system findings are classified directly against documented
hardening rules. Device age / discovery novelty never raises severity.

Exposure is kept separate from severity: `local`, `LAN`, `unknown`
(non-RFC1918, not confirmed), and `external-confirmed` (only via an actual
external test). A local scan never assigns `external-confirmed`.

| Level    | Meaning |
|----------|---------|
| CRITICAL | dangerous service with **confirmed external exposure** |
| BAD      | a concrete local problem (no firewall, sysctl off, auditd down) |
| WARN     | dangerous service on the LAN or with **unknown** exposure, or a weak setting |
| OK / INFO | fine / neutral observation |
| UNKNOWN  | state that could not be determined (never counted as a failure) |

Connectivity issues (a host that blocks ICMP, a DNS server that won't respond)
are reported as `CONNECTIVITY`/`INFO` and never raise the risk score. A service
bound to `localhost` is never a risk (→ INFO).

### Risk score

Every run produces a deterministic **0–100** score:

```
score = 10000 / (100 + 25*CRITICAL + 8*BAD + 2*WARN)
```

Only `SYSTEM_SECURITY` / `NETWORK_SECURITY` findings contribute. `OK`, `INFO`,
`UNKNOWN`, `CONNECTIVITY` and `MANUAL_VERIFICATION` contribute nothing, so an
unconfirmed or non-security finding never reduces the score. The reciprocal
form stays informative as findings accumulate instead of collapsing to 0.

### Whitelist (kill false positives)

Edit `config/whitelist.conf` — one `device  ports` pair per line, `#` comments:

```
# our printer always has SMB open
aa:bb:cc:dd:ee:ff  445
192.168.1.50        *        # ignore this device entirely
*                   5900     # never warn about VNC anywhere
```

## Device history & profiling

Every full network scan records each device under `output/devices/` as one
compact JSON file: MAC, IP, hostname, vendor (MAC OUI), first/last seen,
online-hour histogram, and open ports over time. `watch` uses this to flag
new, returned and disappeared devices; `history` prints the full profile;
`import-dhcp` seeds it from your existing leases so you don't start from zero.

## JSON output schema

`--json` emits one object (also the format of saved baselines):

| Field      | Type   | Description |
|------------|--------|-------------|
| `timestamp`| string | ISO-8601 run time |
| `hostname` | string | machine that ran the scan |
| `mode`     | string | `sys`, `net`, or `all` |
| `score`    | number | 0–100 deterministic risk score |
| `summary`  | object | `{critical, bad, warn, ok, info, unknown}` counts (security findings only) |
| `results[]`| array  | `{id, category, target, status, message, fix, remediation_id, evidence, confidence}` |
| `devices[]`| array  | `{ip, mac, hostname, ports:[{port,proto,service,version}]}` |

`category` is one of `SYSTEM_SECURITY`, `NETWORK_SECURITY`, `CONNECTIVITY`,
`MANUAL_VERIFICATION`. `status` is one of `CRITICAL`, `BAD`, `WARN`, `OK`,
`INFO`, `UNKNOWN`. `confidence` is `high` (strong service identification +
reliable evidence), `medium` (probable identification by port/protocol
signature) or `low` (port-only or weak/unverified). Each finding has a stable
`id` (deterministic slug) and a `remediation_id` (slug of its fix) so baselines
can match findings and identical remediations can be grouped. Pipe `--json`
straight into Splunk, Graylog, or Grafana.

## Daily workflow

```bash
# every morning: what changed overnight?
./hardcheck watch -y

# Monday morning: a management-facing summary
./hardcheck report --last-week

# investigate an alert
./hardcheck why 192.168.1.50
./hardcheck history 192.168.1.50

# weekly deep scan, keep a baseline + HTML report
./hardcheck --all --baseline --html -y
```

Schedule the morning watch with the included systemd unit (edit the
`ExecStart` path), or a cron line:

```cron
0 7 * * *  cd /path/to/hardcheck && ./hardcheck watch -y --notify syslog
```

## Running the tests

The test suite is dependency-free (no bats/shellcheck required):

```bash
./tests/run_tests.sh
```

It unit-tests the pure functions (escaping, CIDR/IP validation, severity,
scoring, finding IDs, locking) and exercises the CLI end-to-end (help, invalid
input, new subcommands, legacy flags, JSON/CSV output, non-interactive default,
baseline creation). Network tests use `localhost` only — never a real external
network.

## Configuration

`config/hardcheck.conf` (optional): `SUBNET`, `MAX_CONCURRENCY` (20),
`HOST_TIMEOUT` (5), `ROTATE_KEEP` (30), `WATCH_STALE` (86400), path overrides,
and notification credentials. `config/whitelist.conf` holds the whitelist.

## Notifications

`--notify <telegram|slack|email|syslog>` sends only CRITICAL/BAD/WARN findings
when any exist. Credentials live in `config/hardcheck.conf`.

## Automation, CI & agents

Everything runs non-interactively with `-y/--yes`, and exit codes are
CI-friendly (`0` clean, `1` warnings, `2` failures):

```bash
# CI gate: fail the build on any CRITICAL/BAD
./hardcheck --sys --yes || exit $?

# agent-style: machine-readable output only
./hardcheck --all --json --yes | your-ingest-tool
```

Subcommands keep a clean, redirectable stdout (important for `inventory` and
`history`). See [AGENTS.md](AGENTS.md) for how the tool is structured and
tested.

## Sample output

```
======================================================================
 SYSTEM CHECKS
======================================================================
[ OK ]  CPU: 4 cores
[BAD]   No firewall detected
[ OK ]  Only root has UID 0
...
TOP FINDING: 8.8.8.8: 3389/tcp rdp
Score: 1 CRITICAL, 4 BAD, 5 WARN, 13 OK
```

## Known limitations

- `--baseline-diff` requires the optional `jq` tool.
- Service version detection is best-effort: without `nmap`, only the port number
  is used (confidence is reported as `medium`/`low` accordingly).
- "External exposure" is never assumed — a non-RFC1918 address is reported as
  `unknown`, not `external-confirmed`, unless an actual external test is done.
- Some checks (e.g. `/etc/shadow`, firewall rules, Secure Boot) require root and
  report `INFO`/`UNKNOWN` when run unprivileged.
- SUID/world-writable scans are bounded to common binary/library paths, not the
  whole filesystem.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the
development setup, project structure, conventions, and how to run the tests.
Security issues should be reported privately — see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © hardcheck contributors.

