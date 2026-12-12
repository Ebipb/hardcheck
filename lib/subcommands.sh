#!/usr/bin/env bash
# subcommands.sh - the hardcheck subcommands: why, watch, net --danger,
# report --last-week, history, inventory --ansible, import-dhcp.

WATCH_STALE="${WATCH_STALE:-86400}"   # 24h: "recently online" window for watch

resolve_cidr() {
    [ -n "$RANGE_TARGET" ] && { echo "$RANGE_TARGET"; return; }
    [ -n "${SUBNET:-}" ] && { echo "$SUBNET"; return; }
    if detect_subnet; then echo "$SUBNET_CIDR"; else echo ""; fi
}

# ---------------------------------------------------------------------------
# why <ip> - explain, in plain language, why a host is suspicious
# ---------------------------------------------------------------------------
cmd_why() {
    local ip="$1"
    [ -n "$ip" ] || { echo "usage: hardcheck why <ip>" >&2; exit 2; }

    CATEGORY="NETWORK_SECURITY"; TARGET="$ip"

    local mac hostname vendor exposure pf
    mac=$(ip neigh show "$ip" 2>/dev/null | awk '/lladdr/{print $5; exit}' || true)
    hostname=$(getent hosts "$ip" 2>/dev/null | awk '{print $2; exit}' || true)
    vendor=$(oui_vendor "$mac")
    exposure=$(exposure_label "$ip" "${GATEWAY:-}")

    # Live single-host scan (populates CRITICAL/WARN/INFO + danger records).
    local saved_quiet=$QUIET
    QUIET=1
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        consume_host_line "$line"
    done < <(scan_host_produce "$ip")
    QUIET=$saved_quiet

    emit "WHY IS $ip SUSPICIOUS?"
    emit "  Exposure:  $exposure"
    emit "  Identity:  MAC ${mac:-?}  hostname ${hostname:-?}  vendor ${vendor:-unknown}"
    if device_is_new "$mac" "$ip"; then
        emit "  Novelty:   NEW DEVICE - never seen on this network before."
    else
        emit "  Novelty:   known device (seen before)."
    fi

    pf=$(device_file "$mac" "$ip")
    [ -f "$pf" ] && device_profile "$pf"

    emit ""
    if [ "$CRITICAL_COUNT" -eq 0 ] && [ "$WARN_COUNT" -eq 0 ]; then
        emit "Nothing suspicious detected on $ip."
        return 0
    fi

    emit "Findings:"
    local d
    for d in "${CRITICAL_LINES[@]+"${CRITICAL_LINES[@]}"}"; do emit "  [CRIT] $d"; done
    for d in "${WARN_LINES[@]+"${WARN_LINES[@]}"}"; do emit "  [WARN] $d"; done

    emit ""
    emit "Remediation:"
    local f
    for f in "${MIN_FIX[@]+"${MIN_FIX[@]}"}"; do emit "  - $f"; done
}

# ---------------------------------------------------------------------------
# watch - fast daily diff against the device history (new/missing/returned)
# ---------------------------------------------------------------------------
cmd_watch() {
    CATEGORY="NETWORK_SECURITY"; TARGET="local"
    local cidr tmp hosts h mac f changes=0
    cidr=$(resolve_cidr)
    [ -n "$cidr" ] || { warn "Could not determine subnet" "pass --range <cidr> or set SUBNET"; return; }

    tmp=$(hc_mktemp_file)
    mapfile -t hosts < <(discover_hosts "$cidr" 2>/dev/null || true)
    for h in "${hosts[@]+"${hosts[@]}"}"; do
        [ -z "$h" ] && continue
        mac=$(ip neigh show "$h" 2>/dev/null | awk '/lladdr/{print $5; exit}' || true)
        printf '%s|%s\n' "${mac:-}" "$h"
    done | sort -u > "$tmp"

    # Online devices: detect new / returned, then refresh presence (no port scan).
    local df kls age
    while IFS='|' read -r mac h; do
        [ -z "$mac" ] && continue
        df=$(device_file "$mac" "$h")
        if [ ! -f "$df" ]; then
            changes=$((changes + 1))
            bad "New device appeared: $h ($mac)" "run 'hardcheck why $h' to profile it"
        else
            kls=$(dev_get "$df" last_seen); age=$(epoch_age "$kls")
            if [ "$age" -gt "$WATCH_STALE" ]; then
                changes=$((changes + 1))
                note "Device returned after absence: $h ($mac) (last seen $(human_age "$age"))"
            fi
        fi
        update_device "$mac" "$h" "$(getent hosts "$h" 2>/dev/null | awk '{print $2; exit}' || true)" ""
    done < "$tmp"

    # Known devices that are offline now: disappeared if recently online.
    for f in "$DEVICES_DIR"/*.json; do
        [ -f "$f" ] || continue
        local kmac kip
        kmac=$(dev_get "$f" mac); kip=$(dev_get "$f" ip); kls=$(dev_get "$f" last_seen)
        if [ -n "$kmac" ] && grep -qF "${kmac}|" "$tmp" 2>/dev/null; then continue; fi
        age=$(epoch_age "$kls")
        if [ "$age" -le "$WATCH_STALE" ]; then
            changes=$((changes + 1))
            note "Device disappeared: $kip ($kmac) (was online $(human_age "$age"))"
        fi
    done

    rm -f "$tmp"
    if [ "$changes" -eq 0 ]; then
        emit "No changes since last run."
    fi
}

# ---------------------------------------------------------------------------
# net --danger - only dangerous findings, sorted by severity
# ---------------------------------------------------------------------------
print_danger_only() {
    if [ "${#DANGER_RECORDS[@]}" -eq 0 ]; then
        emit "No dangerous services detected."
        return 0
    fi
    local rec score sev msg fix
    while IFS= read -r rec; do
        [ -z "$rec" ] && continue
        IFS='|' read -r score sev msg fix <<< "$rec"
        case "$sev" in
            CRITICAL) emit "[CRIT] $msg  ->  $fix" ;;
            WARN)     emit "[WARN] $msg  ->  $fix" ;;
        esac
    done < <(printf '%s\n' "${DANGER_RECORDS[@]}" | sort -t'|' -k1,1nr)
}

# ---------------------------------------------------------------------------
# report --last-week - aggregate comparison for management
# ---------------------------------------------------------------------------
cmd_report_week() {
    local f total=0 new=0 now_epoch week_ago fs age
    now_epoch=$(date +%s); week_ago=$(( now_epoch - 7 * 86400 ))

    emit "WEEKLY NETWORK REPORT ($(hostname))"
    emit ""

    local -a port_list=()
    if [ -d "$DEVICES_DIR" ]; then
        for f in "$DEVICES_DIR"/*.json; do
            [ -f "$f" ] || continue
            total=$((total + 1))
            fs=$(dev_get "$f" first_seen); age=$(epoch_age "$fs")
            [ "$age" -le "$((7 * 86400))" ] && new=$((new + 1))

            # aggregate dangerous ports across devices
            local ports e port svc ver
            ports=$(dev_get "$f" ports)
            [ -n "$ports" ] || continue
            while IFS='|' read -r e; do
                [ -z "$e" ] && continue
                IFS=':' read -r port svc ver _ _ <<< "$e"
                [ "$(service_danger "$port" "$svc" "$ver")" -ge 2 ] && port_list+=("$port:$svc")
            done <<< "$ports"
        done
    fi

    emit "Devices on record: $total"
    emit "New devices this week: $new"
    emit ""

    if [ "${#port_list[@]}" -gt 0 ]; then
        emit "Recurring high-risk open ports (device count):"
        printf '%s\n' "${port_list[@]}" | sort | uniq -c | sort -rn | head -10 \
            | while read -r count portsvc; do
                emit "  $count  $portsvc"
              done
    else
        emit "No recurring high-risk ports on record."
    fi
}

# ---------------------------------------------------------------------------
# history <ip|mac> - everything known about one device
# ---------------------------------------------------------------------------
cmd_history() {
    local target="$1" f
    [ -n "$target" ] || { echo "usage: hardcheck history <ip|mac>" >&2; exit 2; }
    f=$(find_device_file "$target")
    if [ -z "$f" ]; then
        emit "No history recorded for '$target'."
        exit 0
    fi
    emit "DEVICE HISTORY: $target"
    device_profile "$f"
}

# ---------------------------------------------------------------------------
# inventory --ansible - emit discovered devices as Ansible inventory
# ---------------------------------------------------------------------------
cmd_inventory() {
    emit "[discovered]"
    local f ip hn mac name
    [ -d "$DEVICES_DIR" ] || { emit ""; return; }
    for f in "$DEVICES_DIR"/*.json; do
        [ -f "$f" ] || continue
        ip=$(dev_get "$f" ip); hn=$(dev_get "$f" hostname); mac=$(dev_get "$f" mac)
        [ -n "$ip" ] || continue
        name="${hn:-$ip}"; name=$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' '_')
        printf '%s ansible_host=%s' "$name" "$ip"
        [ -n "$mac" ] && printf '  # mac=%s' "$mac"
        printf '\n'
    done
}

# ---------------------------------------------------------------------------
# import-dhcp <leases-file> - learn devices from dnsmasq/ISC DHCP leases
# ---------------------------------------------------------------------------
cmd_import_dhcp() {
    local file="$1" mac ip hn count=0 line cur_ip
    [ -f "$file" ] || { bad "DHCP leases file not found: $file" "provide a valid leases file"; return; }

    if grep -q 'lease ' "$file" && grep -q 'hardware ethernet' "$file"; then
        # ISC dhcpd.leases
        cur_ip=""; mac=""
        while IFS= read -r line; do
            case "$line" in
                lease\ *) cur_ip=$(awk '{print $2}' <<< "$line") ;;
                *hardware\ ethernet\ *) mac=$(printf '%s' "$line" | awk '{print $3}' | tr -d ';') ;;
                *\}*)
                    if [ -n "$cur_ip" ] && [ -n "$mac" ]; then
                        update_device "$mac" "$cur_ip" "" ""; count=$((count + 1))
                    fi
                    cur_ip=""; mac="" ;;
            esac
        done < "$file"
    else
        # dnsmasq: <expiry> <mac> <ip> <hostname> <client-id>
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            case "$line" in \#*) continue ;; esac
            read -r _ mac ip hn _ <<< "$line"
            [ -n "$mac" ] || continue
            update_device "$mac" "$ip" "$hn" ""; count=$((count + 1))
        done < "$file"
    fi
    ok "Imported $count device(s) from $file" ""
}
