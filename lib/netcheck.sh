#!/usr/bin/env bash
# netcheck.sh - network security audit.
#
# Discovers the local subnet, finds live hosts, port-scans them, flags
# dangerous services, checks gateway/DNS, and looks for ARP spoofing, rogue
# DHCP and unknown devices. nmap is preferred with a pure-bash fallback.

# ---------------------------------------------------------------------------
# IPv4 math helpers
# ---------------------------------------------------------------------------
ip2int() {
    local a b c d
    IFS=. read -r a b c d <<< "$1"
    printf '%d\n' "$(( (a << 24) + (b << 16) + (c << 8) + d ))"
}

int2ip() {
    local n="$1"
    printf '%d.%d.%d.%d\n' "$(( (n >> 24) & 255 ))" "$(( (n >> 16) & 255 ))" "$(( (n >> 8) & 255 ))" "$(( n & 255 ))"
}

# network_of <ip> <prefix> -> network address of the containing subnet
network_of() {
    local ip="$1" prefix="$2" mask
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    int2ip "$(( $(ip2int "$ip") & mask ))"
}

# ---------------------------------------------------------------------------
# Gateway / interface discovery
# ---------------------------------------------------------------------------
get_gateway() {
    ip route show default 2>/dev/null | awk '/default/{print $3; exit}'
}

# detect_subnet sets GLOBAL_IFACE, LOCAL_IP, PREFIX, SUBNET_CIDR for the first
# globally-routed IPv4 interface.
detect_subnet() {
    local line
    line=$(ip -o -4 addr show scope global 2>/dev/null | head -1 || true)
    [ -n "$line" ] || return 1
    GLOBAL_IFACE=$(awk '{print $2}' <<< "$line")
    LOCAL_IP_CIDR=$(awk '{print $4}' <<< "$line")
    LOCAL_IP=${LOCAL_IP_CIDR%/*}
    PREFIX=${LOCAL_IP_CIDR#*/}
    SUBNET_CIDR="$(network_of "$LOCAL_IP" "$PREFIX")/$PREFIX"
}

# ---------------------------------------------------------------------------
# Host enumeration (fallback for nmap -sn)
# ---------------------------------------------------------------------------
enum_hosts() {
    local ip="$1" prefix="$2" hostbits net start last i
    hostbits=$((32 - prefix))
    if [ "$hostbits" -gt 12 ]; then
        warn "Subnet /$prefix too large for a ping sweep (max /20); use nmap or --range" "use nmap for large subnets"
        return 1
    fi
    net=$(ip2int "$(network_of "$ip" "$prefix")")
    start=$((net + 1))
    last=$(( net + (1 << hostbits) - 2 ))
    for (( i = start; i <= last; i++ )); do
        int2ip "$i"
    done
}

# ping_sweep <cidr> - parallel ICMP sweep, prints live IPs
ping_sweep() {
    local cidr="$1" ip prefix tmp h running=0
    ip=${cidr%/*}; prefix=${cidr#*/}
    tmp=$(hc_mktemp_file)
    local hosts
    hosts=$(enum_hosts "$ip" "$prefix") || { rm -f "$tmp"; return 1; }

    while IFS= read -r h; do
        [ -z "$h" ] && continue
        ( ping -c 1 -W 1 "$h" >/dev/null 2>&1 && echo "$h" >> "$tmp" ) &
        running=$((running + 1))
        if [ "$running" -ge "${MAX_CONCURRENCY:-20}" ]; then
            if [ "$HAS_WAIT_N" -eq 1 ]; then wait -n 2>/dev/null || true; running=$((running - 1))
            else wait; running=0; fi
        fi
    done <<< "$hosts"
    wait
    sort -V "$tmp" 2>/dev/null
    rm -f "$tmp"
}

discover_hosts() {
    local cidr="$1"
    if have nmap; then
        nmap -sn "$cidr" 2>/dev/null | awk '/^Nmap scan report/{print $NF}' | tr -d '()'
    else
        ping_sweep "$cidr"
    fi
}

# ---------------------------------------------------------------------------
# Port scanning
# ---------------------------------------------------------------------------
COMMON_PORTS=(21 22 23 25 53 80 110 135 139 143 443 445 993 995 3306 3389 5432 5900 6379 8080)

port_name() {
    case "$1" in
        21) echo ftp;; 22) echo ssh;; 23) echo telnet;; 25) echo smtp;; 53) echo dns;;
        80) echo http;; 110) echo pop3;; 135) echo msrpc;; 139) echo netbios;;
        143) echo imap;; 443) echo https;; 445) echo smb;; 993) echo imaps;;
        995) echo pop3s;; 3306) echo mysql;; 3389) echo rdp;; 5432) echo postgresql;;
        5900) echo vnc;; 6379) echo redis;; 8080) echo http-alt;; *) echo unknown;;
    esac
}

# scan_open_ports <host> -> lines of "PORT SERVICE VERSION" (open TCP ports)
scan_open_ports() {
    local host="$1" port
    if have nmap; then
        nmap -sV --top-ports 100 -oG - "$host" 2>/dev/null \
        | awk 'match($0, /Ports: /){
                 s=substr($0, RSTART+7)
                 n=split(s, arr, ", ")
                 for (i=1; i<=n; i++)
                   if (arr[i] ~ /\/open\//) {
                     split(arr[i], f, "/")
                     printf "%s %s %s\n", f[1], f[5], f[7]
                   }
               }'
    else
        for port in "${COMMON_PORTS[@]}"; do
            if nc -z -w "${HOST_TIMEOUT:-5}" "$host" "$port" >/dev/null 2>&1; then
                echo "$port $(port_name "$port") unknown"
            fi
        done
    fi
}

# ---------------------------------------------------------------------------
# Service classification (emits R|STATUS|msg|fix|score lines for danger)
# ---------------------------------------------------------------------------
classify_service() {
    local host="$1" port="$2" svc="$3" ver="$4" mac="$5" novelty="$6"
    local msg="$host: $port/tcp ${svc:-unknown}${ver:+ ($ver)}"

    if is_whitelisted "$host" "$mac" "$port"; then
        printf 'R|NETWORK_SECURITY|INFO|%s|%s||||high\n' "$msg" "(whitelisted)"
        return
    fi

    local danger exposure sev score fix evidence confidence
    confidence=$(confidence_class "$ver" "$svc")
    danger=$(service_danger "$port" "$svc" "$ver")
    # A port-only finding (no service signature) is not a confirmed vulnerable
    # service; downgrade it so it cannot be presented as CRITICAL/WARN.
    if [ "$confidence" = "low" ] && [ "$danger" -ge 2 ]; then danger=1; fi
    exposure=$(exposure_of "$host" "${GATEWAY:-}")
    sev=$(severity_of "$danger" "$exposure" "$novelty")
    score=$(risk_score "$danger" "$exposure" "$novelty")
    # A port scan confirms the port is open and (for high/medium) the service
    # signature, but not authentication, access restrictions, or reachability
    # from untrusted networks.
    evidence="exposure=$(exposure_label "$host" "${GATEWAY:-}"); service=${svc:-unknown}${ver:+ version=$ver}"

    case "$sev" in
        CRITICAL)
            fix=$(fix_for "$port")
            printf 'R|NETWORK_SECURITY|CRITICAL|%s|%s|%s|%s|%s\n' "$msg" "$fix" "$score" "$evidence" "$confidence" ;;
        WARN)
            fix=$(fix_for "$port")
            printf 'R|NETWORK_SECURITY|WARN|%s|%s|%s|%s|%s\n' "$msg" "$fix" "$score" "$evidence" "$confidence" ;;
        *)
            printf 'R|NETWORK_SECURITY|INFO|%s|%s||%s|%s\n' "$msg" "" "$evidence" "$confidence" ;;
    esac
}

# ---------------------------------------------------------------------------
# Per-host scan (writes R/D/P lines to stdout; safe to run in parallel)
# ---------------------------------------------------------------------------
scan_host_produce() {
    local host="$1" line port svc ver mac hostname gw novelty ports_list=""
    TARGET="$host"

    mac=$(ip neigh show "$host" 2>/dev/null | awk '/lladdr/{print $5; exit}' || true)
    hostname=$(getent hosts "$host" 2>/dev/null | awk '{print $2; exit}' || true)
    gw=$(get_gateway 2>/dev/null || true); GATEWAY="$gw"
    printf 'D|%s|%s|%s\n' "${mac:-}" "$host" "${hostname:-}"

    # A host that blocks ICMP is not necessarily offline; record a connectivity
    # note but continue to the port scan, which is the real liveness test.
    if [ "$host" != "127.0.0.1" ] && [ "$host" != "localhost" ]; then
        if ! ping -c 1 -W "${HOST_TIMEOUT:-5}" "$host" >/dev/null 2>&1; then
            printf 'R|CONNECTIVITY|INFO|%s|%s||||high\n' "$host did not respond to ICMP (may be blocking ping)" ""
        fi
    fi

    # novelty: never-seen-before devices raise severity and get flagged
    if device_is_new "$mac" "$host"; then novelty=2; else novelty=1; fi

    local open
    open=$(scan_open_ports "$host" || true)
    if [ -z "$open" ]; then
        printf 'R|NETWORK_SECURITY|OK|%s|%s||||high\n' "no open ports on $host" ""
        update_device "$mac" "$host" "$hostname" ""
        return
    fi

    while IFS= read -r line; do
        [ -z "$line" ] && continue
        read -r port svc ver <<< "$line"
        printf 'P|%s|%s|tcp|%s|%s\n' "$host" "$port" "$svc" "${ver:-}"
        ports_list="${ports_list}${port}:${svc}:${ver}|"
        classify_service "$host" "$port" "$svc" "$ver" "$mac" "$novelty"
    done <<< "$open"
    ports_list=${ports_list%|}

    update_device "$mac" "$host" "$hostname" "$ports_list"
}

# consume_host_line <line> - feed a produced R/D/P line into the shared state.
# R lines are "R|CATEGORY|STATUS|MESSAGE|FIX|SCORE|EVIDENCE|CONFIDENCE"
# (all fields present; score/evidence/confidence may be empty).
consume_host_line() {
    local line="$1" kind rest category status msg fix score evidence confidence
    kind=${line%%|*}; rest=${line#*|}
    case "$kind" in
        R)
            category=${rest%%|*}; rest=${rest#*|}
            status=${rest%%|*}; rest=${rest#*|}
            msg=${rest%%|*}; rest=${rest#*|}
            fix=${rest%%|*}; rest=${rest#*|}
            score=${rest%%|*}; rest=${rest#*|}
            evidence=${rest%%|*}; confidence=${rest#*|}
            CATEGORY="$category"
            case "$status" in
                OK)       ok       "$msg" "$fix" "$evidence" "$confidence" ;;
                WARN)     warn     "$msg" "$fix" "$evidence" "$confidence" ;;
                BAD)      bad      "$msg" "$fix" "$evidence" "$confidence" ;;
                CRITICAL) critical "$msg" "$fix" "$evidence" "$confidence" ;;
                INFO)     note     "$msg" "$evidence" "$confidence" ;;
                UNKNOWN)  unknown  "$msg" "$fix" "$evidence" "$confidence" ;;
            esac
            if [ -n "$score" ]; then DANGER_RECORDS+=("$score|$status|$msg|$fix"); fi
            ;;
        D) NET_DEVICES+=("$rest") ;;
        P) NET_PORTS+=("$rest") ;;
    esac
}

# ---------------------------------------------------------------------------
# Infrastructure checks
# ---------------------------------------------------------------------------
check_gateway() {
    CATEGORY="CONNECTIVITY"
    local gw
    gw=$(get_gateway)
    if [ -z "$gw" ]; then
        note "No default gateway configured (check network configuration)"
        return
    fi
    GATEWAY="$gw"
    if ping -c 1 -W 2 "$gw" >/dev/null 2>&1; then
        note "Gateway reachable ($gw)"
    else
        note "Gateway unreachable ($gw) - check router and cabling manually"
    fi
}

check_dns() {
    CATEGORY="CONNECTIVITY"
    local ns found=0
    while IFS= read -r ns; do
        [ -z "$ns" ] && continue
        if ping -c 1 -W 2 "$ns" >/dev/null 2>&1 || nc -z -w 2 "$ns" 53 >/dev/null 2>&1; then
            note "DNS server reachable ($ns)"; found=1
        else
            note "DNS server unreachable ($ns) - check DNS configuration"
        fi
    done < <(awk '/^nameserver/{print $2}' /etc/resolv.conf 2>/dev/null)

    if [ "$found" -eq 0 ]; then note "No reachable DNS servers configured"; fi

    if getent hosts example.com >/dev/null 2>&1; then
        note "DNS resolution works"
    else
        note "DNS resolution failed - check DNS servers"
    fi
}

check_arp_spoofing() {
    CATEGORY="NETWORK_SECURITY"
    local dup
    dup=$(ip neigh 2>/dev/null | awk '{print $1}' | sort | uniq -d)
    if [ -n "$dup" ]; then
        bad "Duplicate ARP entries detected (possible spoofing): $dup" "investigate with: ip neigh"
    else
        ok "No duplicate ARP entries" ""
    fi
}

check_rogue_dhcp() {
    CATEGORY="NETWORK_SECURITY"
    local gw dhcp_server f
    gw=$(get_gateway); dhcp_server=""
    for f in /var/lib/dhcp/dhclient*.leases /var/lib/dhcpcd/*.lease /var/lib/NetworkManager/*.lease; do
        [ -f "$f" ] || continue
        dhcp_server=$(grep -m1 'dhcp-server-identifier' "$f" 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1 || true)
        [ -n "$dhcp_server" ] && break
    done

    if [ -z "$dhcp_server" ]; then
        CATEGORY="MANUAL_VERIFICATION"
        note "Could not determine DHCP server (static IP or lease not readable) - verify manually" "" "low"
        return
    fi
    if [ -n "$gw" ] && [ "$dhcp_server" != "$gw" ]; then
        bad "DHCP server ($dhcp_server) differs from gateway ($gw)" "investigate for a rogue DHCP server"
    else
        ok "DHCP server matches gateway ($dhcp_server)" ""
    fi
}

check_router() {
    CATEGORY="MANUAL_VERIFICATION"
    local gw banner
    gw=$(get_gateway); [ -n "$gw" ] || return

    if have curl; then
        banner=$(curl -s -m 5 -I "http://$gw/" 2>/dev/null | tr -d '\r' | grep -i '^server:' | head -1 || true)
    elif have wget; then
        banner=$(wget -q -S --timeout=5 -O /dev/null "http://$gw/" 2>&1 | grep -i '^server:' | head -1 || true)
    fi

    if [ -n "$banner" ]; then
        note "Router HTTP banner ($gw): ${banner#*: }" "" "low"
        if printf '%s' "$banner" | grep -Eiq 'dd-wrt|tomato|openwrt|linksys|netgear|tplink|d-link|cisco|mikrotik'; then
            note "Router firmware identified - verify default admin credentials are changed" "" "low"
        else
            note "Router HTTP banner present ($gw) - verify admin password is not default" "" "low"
        fi
    else
        note "Router web interface not detected or no HTTP banner ($gw) - verify the admin password is not default" "" "low"
    fi
}

# ---------------------------------------------------------------------------
# Known-device tracking (persisted between runs)
# ---------------------------------------------------------------------------
update_known_devices() {
    local tmp="$1" new removed line
    local store="${KNOWN_DEVICES_FILE:-$SCRIPT_DIR/output/known_devices.txt}"
    mkdir -p "$(dirname "$store")"

    if [ ! -f "$store" ]; then
        if [ -s "$tmp" ]; then
            note "First run: recording $(wc -l < "$tmp") known device(s)"
        fi
        sort -u "$tmp" > "$store"
        return
    fi

    new=$(comm -13 <(sort -u "$store") <(sort -u "$tmp"))
    removed=$(comm -23 <(sort -u "$store") <(sort -u "$tmp"))

    if [ -n "$new" ]; then
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            bad "New device on network: $line" "verify this device is authorized"
        done <<< "$new"
    fi
    if [ -n "$removed" ]; then
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            note "Device no longer seen: $line (may be offline)"
        done <<< "$removed"
    fi
    sort -u "$tmp" > "$store"
}

# ---------------------------------------------------------------------------
# Network scan orchestration
# ---------------------------------------------------------------------------
scan_network_hosts() {
    local cidr="$1" host outdir tmpdir
    emit "Discovering live hosts on $cidr ..."
    local -a hosts
    mapfile -t hosts < <(discover_hosts "$cidr")

    if [ "${#hosts[@]}" -eq 0 ]; then
        warn "No live hosts discovered on $cidr" "check the subnet or scanning permissions"
        return
    fi
    ok "Discovered ${#hosts[@]} live host(s) on $cidr" ""

    tmpdir=$(hc_mktemp_dir)
    outdir="$tmpdir/out"
    parallel_map "${MAX_CONCURRENCY:-20}" "$outdir" scan_host_produce <<< "$(printf '%s\n' "${hosts[@]}")"

    local f
    for f in "$outdir"/*.out; do
        [ -f "$f" ] || continue
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            consume_host_line "$line"
        done < "$f"
    done

    # Collect device identities for known-device tracking
    local dev mac ip hn
    for dev in "${NET_DEVICES[@]}"; do
        IFS='|' read -r mac ip hn <<< "$dev"
        [ -n "$mac" ] && printf '%s %s\n' "$mac" "$ip"
    done | sort -u > "$tmpdir/devices"
    update_known_devices "$tmpdir/devices"

    rm -rf "$tmpdir"
}

run_netcheck() {
    CATEGORY="NETWORK_SECURITY"; TARGET="local"
    section "NETWORK CHECKS"

    check_gateway
    check_dns
    check_arp_spoofing
    check_rogue_dhcp
    check_router

    local cidr="${SUBNET:-}"
    if [ -n "$HOST_TARGET" ]; then
        emit "Single-host deep scan: $HOST_TARGET"
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            consume_host_line "$line"
        done < <(scan_host_produce "$HOST_TARGET")
    elif [ -n "$RANGE_TARGET" ]; then
        scan_network_hosts "$RANGE_TARGET"
    else
        if [ -z "$cidr" ] && detect_subnet; then cidr="$SUBNET_CIDR"; fi
        if [ -n "$cidr" ]; then
            ok "Local subnet detected: $cidr" ""
            scan_network_hosts "$cidr"
        else
            warn "Could not detect the local subnet" "specify --range <cidr> or set SUBNET in config"
        fi
    fi
}
