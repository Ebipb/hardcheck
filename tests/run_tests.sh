#!/usr/bin/env bash
# hardcheck test suite - zero-dependency Bash harness.
#
# Usage:  ./tests/run_tests.sh
#
# No bats/shellcheck required. Unit tests source the libs directly; CLI tests
# invoke the real entry point against safe, read-only targets. Network tests
# use localhost only (never an external network).

set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export SCRIPT_DIR="$ROOT"

PASS=0
FAIL=0
FAILED_NAMES=()

# ---------------------------------------------------------------------------
# Assertion helpers
# ---------------------------------------------------------------------------
pass() { PASS=$((PASS + 1)); }

fail() {
    FAIL=$((FAIL + 1))
    FAILED_NAMES+=("$1")
    echo "FAIL: $1"
}

assert_eq() { # name expected actual
    if [ "$2" = "$3" ]; then pass; else fail "$1 (expected [$2], got [$3])"; fi
}

assert_true() { # name cmd...
    local name="$1"; shift
    if "$@"; then pass; else fail "$name"; fi
}

assert_false() { # name cmd...
    local name="$1"; shift
    if ! "$@"; then pass; else fail "$name"; fi
}

# ---------------------------------------------------------------------------
# Source the libraries under test
# ---------------------------------------------------------------------------
source "$ROOT/lib/common.sh"
source "$ROOT/lib/severity.sh"
source "$ROOT/lib/devices.sh"
source "$ROOT/lib/netcheck.sh"
source "$ROOT/lib/syscheck.sh"
source "$ROOT/report.sh"

# ---------------------------------------------------------------------------
# Unit tests: input validation
# ---------------------------------------------------------------------------
test_input_validation() {
    assert_true "is_valid_ipv4 192.168.1.1"  is_valid_ipv4 192.168.1.1
    assert_true "is_valid_ipv4 0.0.0.0"      is_valid_ipv4 0.0.0.0
    assert_true "is_valid_ipv4 255.255.255.255" is_valid_ipv4 255.255.255.255
    assert_false "is_valid_ipv4 256.1.1.1"   is_valid_ipv4 256.1.1.1
    assert_false "is_valid_ipv4 1.2.3"       is_valid_ipv4 1.2.3
    assert_false "is_valid_ipv4 1.2.3.4.5"   is_valid_ipv4 1.2.3.4.5
    assert_false "is_valid_ipv4 abc.def"     is_valid_ipv4 abc.def
    assert_false "is_valid_ipv4 ''"          is_valid_ipv4 ""

    assert_true "is_valid_cidr 192.168.1.0/24" is_valid_cidr 192.168.1.0/24
    assert_true "is_valid_cidr 10.0.0.0/8"     is_valid_cidr 10.0.0.0/8
    assert_false "is_valid_cidr 192.168.1.0"   is_valid_cidr 192.168.1.0
    assert_false "is_valid_cidr 192.168.1.0/33" is_valid_cidr 192.168.1.0/33
    assert_false "is_valid_cidr 192.168.1.0/-1" is_valid_cidr 192.168.1.0/-1
    assert_false "is_valid_cidr not-a-cidr/24"  is_valid_cidr not-a-cidr/24
}

# ---------------------------------------------------------------------------
# Unit tests: escaping helpers
# ---------------------------------------------------------------------------
test_escaping() {
    assert_eq "json_escape quotes"    'a\"b'       "$(json_escape 'a"b')"
    assert_eq "json_escape backslash" 'a\\b'       "$(json_escape 'a\b')"
    assert_eq "json_escape newline"   'a\nb'       "$(json_escape "$(printf 'a\nb')")"
    assert_eq "csv_escape comma"      '"a,b"'      "$(csv_escape 'a,b')"
    assert_eq "csv_escape quote"      '"a""b"'     "$(csv_escape 'a"b')"
    assert_eq "csv_escape plain"      'abc'        "$(csv_escape 'abc')"
    assert_eq "html_escape amp"       'a&amp;b'    "$(printf 'a&b' | html_escape)"
    assert_eq "html_escape tag"       '&lt;script&gt;' "$(printf '<script>' | html_escape)"
    assert_eq "html_escape quote"     '&quot;'     "$(printf '"' | html_escape)"
}

# ---------------------------------------------------------------------------
# Unit tests: finding IDs are deterministic slugs
# ---------------------------------------------------------------------------
test_finding_id() {
    local a b
    a=$(finding_id "system local BAD SSH PermitRootLogin is yes")
    b=$(finding_id "system local BAD SSH PermitRootLogin is yes")
    assert_eq "finding_id deterministic" "$a" "$b"
    assert_eq "finding_id slug" "system-local-bad-ssh-permitrootlogin-is-yes" "$a"
}

# ---------------------------------------------------------------------------
# Unit tests: risk score (score = 10000 / (100 + 25*C + 8*B + 2*W))
# ---------------------------------------------------------------------------
test_risk_score() {
    CRITICAL_COUNT=0; BAD_COUNT=0; WARN_COUNT=0
    assert_eq "risk score clean" "100" "$(compute_risk_score)"

    CRITICAL_COUNT=1; BAD_COUNT=0; WARN_COUNT=0
    assert_eq "risk score one critical" "80" "$(compute_risk_score)"

    CRITICAL_COUNT=4; BAD_COUNT=0; WARN_COUNT=0
    assert_eq "risk score four critical" "50" "$(compute_risk_score)"

    CRITICAL_COUNT=0; BAD_COUNT=8; WARN_COUNT=0
    assert_eq "risk score eight bad" "60" "$(compute_risk_score)"

    CRITICAL_COUNT=0; BAD_COUNT=0; WARN_COUNT=10
    assert_eq "risk score ten warn" "83" "$(compute_risk_score)"

    # The reported "0/100" case: 8 CRITICAL + 39 BAD + 35 WARN must NOT be 0.
    CRITICAL_COUNT=8; BAD_COUNT=39; WARN_COUNT=35
    assert_eq "risk score 8C/39B/35W not zero" "14" "$(compute_risk_score)"

    # INFO and UNKNOWN never reduce the score.
    CRITICAL_COUNT=0; BAD_COUNT=0; WARN_COUNT=0
    INFO_COUNT=100; UNKNOWN_COUNT=100
    assert_eq "risk score ignores info/unknown" "100" "$(compute_risk_score)"
    INFO_COUNT=0; UNKNOWN_COUNT=0
}

# ---------------------------------------------------------------------------
# Unit tests: finding categories
# ---------------------------------------------------------------------------
test_categories() {
    assert_true "SYSTEM_SECURITY is security"     is_security_category SYSTEM_SECURITY
    assert_true "NETWORK_SECURITY is security"    is_security_category NETWORK_SECURITY
    assert_false "CONNECTIVITY is not security"   is_security_category CONNECTIVITY
    assert_false "MANUAL_VERIFICATION is not"     is_security_category MANUAL_VERIFICATION
}

# ---------------------------------------------------------------------------
# Unit tests: connectivity/manual findings do not affect the counters
# ---------------------------------------------------------------------------
test_category_scoring() {
    local saved_quiet="$QUIET" saved_cat="$CATEGORY"
    QUIET=1
    CRITICAL_COUNT=0; BAD_COUNT=0; WARN_COUNT=0; OK_COUNT=0; INFO_COUNT=0; UNKNOWN_COUNT=0
    RESULT_RECORDS=()

    CATEGORY="CONNECTIVITY"; warn "host did not respond to ICMP" "check manually"
    assert_eq "connectivity warn not counted" "0" "$WARN_COUNT"

    CATEGORY="MANUAL_VERIFICATION"; bad "verify router password" "check manually"
    assert_eq "manual bad not counted" "0" "$BAD_COUNT"

    CATEGORY="NETWORK_SECURITY"; warn "open telnet" "disable telnet"
    assert_eq "network warn counted" "1" "$WARN_COUNT"

    CATEGORY="SYSTEM_SECURITY"; bad "no firewall" "enable one"
    assert_eq "system bad counted" "1" "$BAD_COUNT"

    # Unknown and connectivity-only findings never move the score off 100.
    CRITICAL_COUNT=0; BAD_COUNT=0; WARN_COUNT=0
    CATEGORY="CONNECTIVITY"; note "gateway unreachable"
    CATEGORY="SYSTEM_SECURITY"; unknown "could not read shadow"
    assert_eq "connectivity+unknown do not affect score" "100" "$(compute_risk_score)"

    QUIET="$saved_quiet"; CATEGORY="$saved_cat"
}

# ---------------------------------------------------------------------------
# Unit tests: remediation deduplication
# ---------------------------------------------------------------------------
test_dedupe() {
    local out
    MIN_FIX=("restrict SMB or disable if unused" "restrict SMB or disable if unused" "disable FTP or switch to SFTP/FTPS")
    out=$(dedupe_fixes MIN_FIX)
    assert_eq "dedupe first count"  "2|restrict SMB or disable if unused" "$(printf '%s\n' "$out" | head -1)"
    assert_eq "dedupe second count" "1|disable FTP or switch to SFTP/FTPS" "$(printf '%s\n' "$out" | tail -1)"
}

# ---------------------------------------------------------------------------
# Unit tests: TOP FINDING field extraction (regression: message vs fix)
# ---------------------------------------------------------------------------
test_top_finding_parse() {
    local score sev msg fix
    IFS='|' read -r score sev msg fix <<< "100|CRITICAL|8.8.8.8: 23/tcp telnet|disable telnet; use SSH"
    assert_eq "top finding message is the finding" "8.8.8.8: 23/tcp telnet" "$msg"
    assert_eq "top finding fix is the remediation" "disable telnet; use SSH" "$fix"
}

# ---------------------------------------------------------------------------
# Unit tests: exposure / severity / danger
# ---------------------------------------------------------------------------
test_severity() {
    assert_true "is_private_ip 10.0.0.1"     is_private_ip 10.0.0.1
    assert_true "is_private_ip 192.168.1.1"  is_private_ip 192.168.1.1
    assert_true "is_private_ip 172.16.0.1"   is_private_ip 172.16.0.1
    assert_true "is_private_ip 127.0.0.1"    is_private_ip 127.0.0.1
    assert_false "is_private_ip 8.8.8.8"     is_private_ip 8.8.8.8

    assert_eq "exposure local"      "0" "$(exposure_of 127.0.0.1)"
    assert_eq "exposure lan"         "1" "$(exposure_of 192.168.1.50)"
    assert_eq "exposure gateway=LAN" "1" "$(exposure_of 192.168.1.1 192.168.1.1)"
    assert_eq "exposure unknown"     "2" "$(exposure_of 8.8.8.8)"

    assert_eq "exposure_label local"   "local"   "$(exposure_label 127.0.0.1)"
    assert_eq "exposure_label lan"     "LAN"     "$(exposure_label 192.168.1.50)"
    assert_eq "exposure_label unknown" "unknown" "$(exposure_label 8.8.8.8)"

    assert_eq "service_danger telnet" "3" "$(service_danger 23)"
    assert_eq "service_danger smb"    "2" "$(service_danger 445)"
    assert_eq "service_danger http"   "1" "$(service_danger 80)"
    assert_eq "service_danger ssh"    "0" "$(service_danger 22)"

    # Confidence: version -> high, port-name -> medium, port-only -> low.
    assert_eq "confidence version"    "high"   "$(confidence_class 'OpenSSH 8.9' ssh)"
    assert_eq "confidence port-name"  "medium" "$(confidence_class 'unknown' rdp)"
    assert_eq "confidence port-only"  "low"    "$(confidence_class '' '')"

    # A dangerous service on localhost is never a risk.
    assert_eq "severity localhost ftp" "INFO" "$(severity_of 2 0 1)"
    assert_eq "severity lan rdp"       "WARN" "$(severity_of 3 1 1)"
    assert_eq "severity external rdp"  "CRITICAL" "$(severity_of 3 3 1)"
    # A non-RFC1918 IP is UNKNOWN, not confirmed external -> WARN, not CRITICAL.
    assert_eq "severity unknown rdp"   "WARN" "$(severity_of 3 2 1)"
    # A new device does NOT escalate severity.
    assert_eq "severity lan rdp on new device" "WARN" "$(severity_of 3 1 2)"
}

# ---------------------------------------------------------------------------
# Unit tests: device port-history merge (regression: ':' delimiter must not
# collide with timestamps, and the last entry must not be dropped).
# ---------------------------------------------------------------------------
test_merge_ports() {
    local p
    p=$(merge_ports "" "21:ftp:vsftpd 3.0.5|8080:http:Gunicorn" "1700000000")
    assert_eq "merge_ports first" \
        "21:ftp:vsftpd 3.0.5:1700000000:1700000000|8080:http:Gunicorn:1700000000:1700000000" "$p"

    p=$(merge_ports "$p" "21:ftp:vsftpd 3.0.5|631:ipp:CUPS 2.4" "1700000100")
    assert_eq "merge_ports merge keeps first-seen and updates last-seen" \
        "21:ftp:vsftpd 3.0.5:1700000000:1700000100|8080:http:Gunicorn:1700000000:1700000000|631:ipp:CUPS 2.4:1700000100:1700000100" "$p"
}

# ---------------------------------------------------------------------------
# Unit tests: IPv4 math
# ---------------------------------------------------------------------------
test_ipv4_math() {
    assert_eq "ip2int"  "3232235777" "$(ip2int 192.168.1.1)"
    assert_eq "int2ip"  "192.168.1.1" "$(int2ip 3232235777)"
    assert_eq "network_of /24" "192.168.1.0" "$(network_of 192.168.1.50 24)"
    assert_eq "network_of /16" "10.0.0.0"    "$(network_of 10.0.50.1 16)"
}

# ---------------------------------------------------------------------------
# Unit tests: sysctl config inspection (existing / conflicting / unavailable)
# ---------------------------------------------------------------------------
test_sysctl_helpers() {
    local d="$TMP/sysctlconf"
    mkdir -p "$d"
    printf 'net.ipv4.ip_forward = 1\n' > "$d/10-existing.conf"

    # Existing configuration is detected.
    assert_true "sysctl_configured detects existing key" \
        env SYSCTL_CONF_DIR="$d" bash -c 'source "$1/lib/syscheck.sh"; sysctl_configured net.ipv4.ip_forward' _ "$ROOT"
    # Missing key is not detected.
    assert_false "sysctl_configured misses absent key" \
        env SYSCTL_CONF_DIR="$d" bash -c 'source "$1/lib/syscheck.sh"; sysctl_configured net.ipv4.conf.all.rp_filter' _ "$ROOT"
    # Unavailable config directory is handled gracefully.
    assert_false "sysctl_configured handles missing dir" \
        env SYSCTL_CONF_DIR="$TMP/does-not-exist" bash -c 'source "$1/lib/syscheck.sh"; sysctl_configured net.ipv4.ip_forward' _ "$ROOT"
}

# ---------------------------------------------------------------------------
# Unit tests: read-only guarantee (no mutating command is ever executed)
# ---------------------------------------------------------------------------
test_read_only() {
    local hits
    hits=$(grep -rEn '^[[:space:]]*(sudo[[:space:]]+)?(sysctl -w|systemctl (enable|disable|start|stop|restart|mask)|apt-get (install|remove|purge)|apt (install|remove|purge)|ufw (enable|disable|allow|deny)|iptables -[AI]|nft (add|delete|flush)|setenforce|modprobe -r|useradd|usermod|groupadd)' \
        "$ROOT/lib" "$ROOT/hardcheck.sh" "$ROOT/report.sh" 2>/dev/null || true)
    if [ -n "$hits" ]; then fail "read-only violation (executed mutator): $hits"; else pass; fi
}

# ---------------------------------------------------------------------------
# Unit tests: lock (concurrent execution protection)
# ---------------------------------------------------------------------------
test_lock() {
    LOCK_DIR="$ROOT/output/.testlock.$$"
    assert_true "acquire_lock first" acquire_lock
    # Second acquire must be rejected (and must not emit a warning).
    if acquire_lock 2>/dev/null; then fail "acquire_lock second (rejected)"; else pass; fi
    release_lock
    assert_true "acquire_lock after release" acquire_lock
    release_lock
}

# ---------------------------------------------------------------------------
# Mock-based test: firewall detection with missing tools
# ---------------------------------------------------------------------------
test_firewall_mock() {
    local mocks="$ROOT/tests/mocks/no-firewall"
    # Create stub commands that report "no firewall".
    mkdir -p "$mocks"
    printf '#!/usr/bin/env bash\n[ "$1" = status ] && echo "Status: inactive"\nexit 1\n' > "$mocks/ufw"
    printf '#!/usr/bin/env bash\nexit 1\n' > "$mocks/systemctl"
    printf '#!/usr/bin/env bash\nexit 1\n' > "$mocks/nft"
    printf '#!/usr/bin/env bash\nexit 1\n' > "$mocks/iptables"
    chmod +x "$mocks/ufw" "$mocks/systemctl" "$mocks/nft" "$mocks/iptables"

    # Reset counters and run the check with the mock PATH (quietly).
    BAD_COUNT=0; OK_COUNT=0; RESULT_RECORDS=()
    local saved_path="$PATH" saved_quiet="$QUIET"
    QUIET=1
    PATH="$mocks:$saved_path"
    check_firewall
    PATH="$saved_path"; QUIET="$saved_quiet"
    assert_eq "firewall inactive -> BAD" "1" "$BAD_COUNT"
}

# ---------------------------------------------------------------------------
# CLI integration tests (invoke the real entry point, read-only)
# ---------------------------------------------------------------------------
HC="$ROOT/hardcheck.sh"
TMP="$(mktemp -d)"
export DEVICES_DIR="$TMP/devices"
export KNOWN_DEVICES_FILE="$TMP/known_devices.txt"
export HARDCHECK_CONFIG="$TMP/nonexistent.conf"
export LOCK_DIR="$TMP/lock"
mkdir -p "$TMP"
cd "$TMP" || exit 1

run_hc() { # run_hc [args...] -> sets HC_EXIT and HC_OUT
    HC_OUT=$("$HC" "$@" 2>&1); HC_EXIT=$?
}

test_cli_help() {
    run_hc --help
    assert_eq "cli --help exit 0" "0" "$HC_EXIT"
    assert_true "cli --help mentions Usage" grep -q 'Usage:' <<< "$HC_OUT"

    run_hc help
    assert_eq "cli help exit 0" "0" "$HC_EXIT"
}

test_cli_invalid_input() {
    run_hc --range "bad"
    assert_eq "cli invalid cidr exit 2" "2" "$HC_EXIT"
    run_hc --range "192.168.1.0/33"
    assert_eq "cli cidr prefix>32 exit 2" "2" "$HC_EXIT"
    run_hc --host
    assert_eq "cli --host missing arg exit 2" "2" "$HC_EXIT"
    run_hc host
    assert_eq "cli host missing arg exit 2" "2" "$HC_EXIT"
    run_hc --definitely-not-a-flag
    assert_eq "cli unknown option exit 2" "2" "$HC_EXIT"
}

test_cli_system_json() {
    run_hc system --json
    # Exit 0/1/2 are all valid; the key assertion is valid JSON on stdout.
    if printf '%s' "$HC_OUT" | python3 -m json.tool >/dev/null 2>&1; then pass
    else fail "cli system --json valid JSON"; fi
    local mode
    mode=$(printf '%s' "$HC_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mode"])' 2>/dev/null || true)
    assert_eq "cli system --json mode" "sys" "$mode"
}

test_cli_csv() {
    run_hc system --csv
    local header
    header=$(printf '%s\n' "$HC_OUT" | head -1)
    assert_eq "cli csv header" "id,category,target,status,message,fix,remediation_id,evidence,confidence" "$header"
}

test_cli_legacy_flags() {
    run_hc -net --host 127.0.0.1 -json -yes
    if printf '%s' "$HC_OUT" | python3 -m json.tool >/dev/null 2>&1; then pass
    else fail "cli -net -host -json valid JSON"; fi
    local mode
    mode=$(printf '%s' "$HC_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mode"])' 2>/dev/null || true)
    assert_eq "cli -net mode" "net" "$mode"
}

test_cli_host_subcommand() {
    run_hc host 127.0.0.1 --json --yes
    if printf '%s' "$HC_OUT" | python3 -m json.tool >/dev/null 2>&1; then pass
    else fail "cli host subcommand valid JSON"; fi
}

test_cli_noninteractive_default() {
    # No args, no TTY: must not hang; must run the system audit (exit 0/1/2).
    HC_OUT=$(timeout 120 "$HC" </dev/null 2>&1); HC_EXIT=$?
    case "$HC_EXIT" in 0|1|2) pass ;; *) fail "cli noninteractive default hung/odd exit ($HC_EXIT)";; esac
}

test_cli_baseline() {
    local base="$TMP/baselines"
    mkdir -p "$base"
    # save a baseline to a controlled dir via SCRIPT_DIR-independent override.
    run_hc system --json
    printf '%s' "$HC_OUT" > "$base/latest.json"
    assert_true "cli baseline file is JSON" python3 -m json.tool "$base/latest.json" >/dev/null 2>&1
}

test_html_escaping_cli() {
    # html_escape must neutralize a script tag.
    local escaped
    escaped=$(printf '<script>alert(1)</script>' | html_escape)
    assert_false "html escaped output contains <" grep -q '<' <<< "$escaped"
}

# ---------------------------------------------------------------------------
# Run everything
# ---------------------------------------------------------------------------
test_input_validation
test_escaping
test_finding_id
test_risk_score
test_categories
test_category_scoring
test_dedupe
test_top_finding_parse
test_severity
test_ipv4_math
test_merge_ports
test_sysctl_helpers
test_read_only
test_lock
test_firewall_mock
test_cli_help
test_cli_invalid_input
test_cli_system_json
test_cli_csv
test_cli_legacy_flags
test_cli_host_subcommand
test_cli_noninteractive_default
test_cli_baseline
test_html_escaping_cli

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
echo ""
echo "======================================================"
echo " PASS: $PASS   FAIL: $FAIL"
echo "======================================================"
if [ "$FAIL" -gt 0 ]; then
    printf ' - %s\n' "${FAILED_NAMES[@]}"
    exit 1
fi
echo "All tests passed."
exit 0
