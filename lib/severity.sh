#!/usr/bin/env bash
# severity.sh - context-aware severity, whitelist, risk scoring and OUI vendor.
#
# Zero-dependency: only bash + coreutils. Used by netcheck to turn a raw open
# port into a ranked finding, and by the subcommands.

WHITELIST_FILE="${WHITELIST_FILE:-$SCRIPT_DIR/config/whitelist.conf}"

declare -a WL_ENTRIES=()   # "device|ports"  (device = * | IP | MAC)

# ---------------------------------------------------------------------------
# Whitelist (per device / per port, comments supported)
# ---------------------------------------------------------------------------
# Each non-comment line:  <device>  <ports>
#   <device> = * (all), an IP, or a MAC
#   <ports>  = * (all), a single port, or a comma-separated list
load_whitelist() {
    WL_ENTRIES=()
    [ -f "$WHITELIST_FILE" ] || return 0
    local line device ports
    while IFS= read -r line; do
        line=${line%%#*}
        line=$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
        [ -z "$line" ] && continue
        read -r device ports <<< "$line"
        [ -z "$device" ] && continue
        WL_ENTRIES+=("$device|${ports:-*}")
    done < "$WHITELIST_FILE"
}

# is_whitelisted <ip> <mac> <port> -> 0 if suppressed
is_whitelisted() {
    local ip="$1" mac="$2" port="$3" entry dev ports p
    for entry in "${WL_ENTRIES[@]+"${WL_ENTRIES[@]}"}"; do
        dev=${entry%%|*}; ports=${entry#*|}
        if [ "$dev" != "*" ] && [ "$dev" != "$ip" ] && [ "$dev" != "${mac:-}" ]; then
            continue
        fi
        [ "$ports" = "*" ] && return 0
        IFS=',' read -ra plist <<< "$ports"
        for p in "${plist[@]}"; do
            [ "$p" = "$port" ] && return 0
        done
    done
    return 1
}

# ---------------------------------------------------------------------------
# Exposure
# ---------------------------------------------------------------------------
is_private_ip() {
    local ip="$1" a b c d
    case "$ip" in localhost|127.*|::1) return 0 ;; esac
    IFS=. read -r a b c d <<< "$ip" 2>/dev/null || return 1
    [ -n "${a:-}" ] && [ -n "${b:-}" ] && [ -n "${c:-}" ] && [ -n "${d:-}" ] || return 1
    [ "$a" = "10" ] && return 0
    [ "$a" = "192" ] && [ "$b" = "168" ] && return 0
    [ "$a" = "172" ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ] && return 0
    [ "$a" = "169" ] && [ "$b" = "254" ] && return 0
    return 1
}

# Exposure states (visibility of a service), kept distinct from vulnerability
# severity:
#   0 = LOCAL               localhost / loopback, never network-reachable
#   1 = LAN                 RFC1918 private address (visible on the local net)
#   2 = UNKNOWN             non-RFC1918; external reachability NOT confirmed
#   3 = EXTERNAL_CONFIRMED  reachable from the internet (only via an external test)
#
# A local scan never assigns EXTERNAL_CONFIRMED: a non-RFC1918 IP is only ever
# UNKNOWN until an actual authorized external test proves reachability.
exposure_of() {
    local ip="$1" gw="${2:-}"
    case "$ip" in localhost|127.*|::1) echo 0; return ;; esac
    if ! is_private_ip "$ip"; then echo 2; return; fi
    echo 1
}

exposure_label() {
    case "$(exposure_of "$1" "${2:-}")" in
        0) echo "local" ;;
        1) echo "LAN" ;;
        2) echo "unknown" ;;
        3) echo "external-confirmed" ;;
    esac
}

# confidence_class <version> <service> -> high|medium|low for service id.
confidence_class() {
    local ver="$1" svc="$2"
    if [ -n "$ver" ] && [ "$ver" != "unknown" ]; then echo high
    elif [ -n "$svc" ] && [ "$svc" != "unknown" ]; then echo medium
    else echo low; fi
}

# ---------------------------------------------------------------------------
# Service danger
# ---------------------------------------------------------------------------
# 3 = critical protocol, 2 = dangerous, 1 = low/contextual, 0 = benign
service_danger() {
    local port="$1" svc="${2:-}" ver="${3:-}"
    case "$port" in
        23) echo 3 ;;               # telnet
        3389) echo 3 ;;             # rdp
        5900|5901|5902) echo 3 ;;   # vnc
        6379) echo 3 ;;             # redis (unauthenticated)
        21) echo 2 ;;               # ftp
        445) echo 2 ;;              # smb
        135|139) echo 2 ;;          # netbios/smb
        3306|5432) echo 2 ;;        # databases
        80|443|8080|8000|8443|8888)
            if printf '%s %s' "$svc" "$ver" | grep -Eiq 'router|dd-wrt|tomato|openwrt|linksys|netgear|tplink|d-link|cisco|mikrotik|admin|login'; then
                echo 2
            else
                echo 1
            fi ;;
        *) echo 0 ;;
    esac
}

# ---------------------------------------------------------------------------
# Severity & risk scoring
# ---------------------------------------------------------------------------
# severity_of <danger> <exposure> [novelty] -> CRITICAL|WARN|INFO
# Severity is derived from the service's intrinsic danger and its actual
# exposure. Novelty (new/known device) does NOT raise severity; it is reported
# separately as a new-device finding. EXTERNAL_CONFIRMED (3) is the only state
# that yields CRITICAL, and a local scan never produces it.
severity_of() {
    local danger="$1" exposure="$2" novelty="${3:-1}"
    case "$exposure" in
        0) echo INFO; return ;;          # LOCAL: not network-exposed
        3)                                # EXTERNAL_CONFIRMED
            if [ "$danger" -ge 2 ]; then echo CRITICAL
            elif [ "$danger" -eq 1 ]; then echo WARN
            else echo INFO; fi
            return ;;
        *)                                # LAN or UNKNOWN: not confirmed external
            if [ "$danger" -ge 2 ]; then echo WARN
            else echo INFO; fi
            return ;;
    esac
}

risk_score() {
    local danger="$1" exposure="$2" novelty="${3:-1}"
    echo $(( danger * 10 + exposure * 3 + novelty * 2 ))
}

# compute_risk_score -> 0..100 overall host score, deterministic.
#
# score = 10000 / (100 + 25*CRITICAL + 8*BAD + 2*WARN), floored to [0,100].
#
# Each CRITICAL contributes 25 penalty units, BAD 8, WARN 2, against a base of
# 100. The reciprocal form is monotonic, never bottoms out to 0 for any finite
# (realistic) number of findings, and stays informative as findings accumulate.
# Only SYSTEM_SECURITY / NETWORK_SECURITY findings reach the counters; INFO,
# OK, UNKNOWN, CONNECTIVITY and MANUAL_VERIFICATION contribute nothing.
compute_risk_score() {
    local denom
    denom=$(( 100 + CRITICAL_COUNT * 25 + BAD_COUNT * 8 + WARN_COUNT * 2 ))
    [ "$denom" -lt 100 ] && denom=100
    echo $(( 10000 / denom ))
}

# fix_for <port> -> concrete remediation string (with lockout warnings where a
# change could cut off remote access).
fix_for() {
    case "$1" in
        21) echo "disable FTP or switch to SFTP/FTPS (test access first; disabling may disrupt existing transfers)" ;;
        23) echo "disable telnet; use SSH (verify SSH access works first to avoid lockout)" ;;
        135|139) echo "disable NetBIOS/SMB if unused (verify no file/print sharing depends on it)" ;;
        445) echo "restrict SMB or disable if unused (verify no dependencies before disabling)" ;;
        3389) echo "restrict RDP: block 3389 from untrusted networks or require VPN (keep a console/out-of-band path so you do not lock yourself out)" ;;
        5900|5901|5902) echo "restrict VNC or tunnel it over SSH (keep an alternative access path)" ;;
        6379) echo "require authentication on Redis (set requirepass)" ;;
        3306|5432) echo "restrict database access to localhost/trusted hosts" ;;
        80|443|8080|8000|8443|8888) echo "review web service exposure and authentication" ;;
        *) echo "review this service" ;;
    esac
}

# ---------------------------------------------------------------------------
# OUI vendor lookup (local db first, small built-in fallback)
# ---------------------------------------------------------------------------
oui_vendor() {
    local mac="$1" oui f v
    [ -n "$mac" ] || { echo unknown; return; }
    oui=$(printf '%s' "$mac" | tr 'a-f' 'A-F' | cut -d: -f1-3 | tr ':' '-')
    [ -n "$oui" ] || { echo unknown; return; }

    for f in /usr/share/hwdata/oui.txt /usr/share/ieee-data/oui.txt /var/lib/misc/oui.txt; do
        [ -r "$f" ] || continue
        v=$(awk -v o="$oui" 'toupper($1)==o { sub(/^[^ \t]+[ \t]+\(hex\)[ \t]+/, ""); print; exit }' "$f" 2>/dev/null | tr -d '\r')
        [ -n "$v" ] && { echo "$v"; return; }
    done

    echo unknown
}
