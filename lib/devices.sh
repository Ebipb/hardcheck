#!/usr/bin/env bash
# devices.sh - per-device history and behavioral profiling.
#
# One compact JSON file per device under output/devices/. The schema is flat
# (all arrays encoded as delimiter-joined strings) so it can be read/written
# with pure bash + coreutils (no jq required).

DEVICES_DIR="${DEVICES_DIR:-$SCRIPT_DIR/output/devices}"

# device_file <mac> <ip> -> path keyed by MAC (fallback IP), sanitized
device_file() {
    local mac="$1" ip="$2" key
    key="${mac:-$ip}"
    key=$(printf '%s' "$key" | tr -c 'A-Za-z0-9' '_')
    echo "$DEVICES_DIR/$key.json"
}

# dev_get <file> <key> [is_num]
dev_get() {
    local file="$1" key="$2" num="${3:-0}"
    [ -f "$file" ] || return 1
    if [ "$num" = "1" ]; then
        sed -E "s/.*\"${key}\":(-?[0-9]+).*/\1/" "$file"
    else
        sed -E "s/.*\"${key}\":\"([^\"]*)\".*/\1/" "$file"
    fi
}

# increment a comma-separated integer list at position idx
incr_hist() {
    local list="$1" idx="$2" i=0 v out=""
    local -a arr
    IFS=',' read -ra arr <<< "$list"
    for (( i = 0; i < ${#arr[@]}; i++ )); do
        v=${arr[$i]:-0}
        [ "$i" -eq "$idx" ] && v=$((v + 1))
        out="${out}${v},"
    done
    echo "${out%,}"
}

# merge_ports <old_ports> <new_ports> <now>
#   old_ports / new_ports use '|' separators; each entry is
#   port:service:version[:first_seen:last_seen].
# first_seen/last_seen are stored as epoch seconds (integers, no colons) so
# they cannot collide with the ':' field delimiter.
merge_ports() {
    local old="$1" new_in="$2" now="$3"
    local -A map=()
    local -a order=()
    local e port svc ver first last

    if [ -n "$old" ]; then
        while IFS= read -r e; do
            [ -z "$e" ] && continue
            IFS=':' read -r port svc ver first last <<< "$e"
            map["$port"]="$port:$svc:$ver:$first:$last"
            order+=("$port")
        done < <(printf '%s\n' "$old" | tr '|' '\n')
    fi

    if [ -n "$new_in" ]; then
        while IFS= read -r e; do
            [ -z "$e" ] && continue
            IFS=':' read -r port svc ver <<< "$e"
            if [ -n "${map[$port]:-}" ]; then
                IFS=':' read -r _ _ _ first _ <<< "${map[$port]}"
                map["$port"]="$port:$svc:$ver:$first:$now"
            else
                map["$port"]="$port:$svc:$ver:$now:$now"
                order+=("$port")
            fi
        done < <(printf '%s\n' "$new_in" | tr '|' '\n')
    fi

    local out="" p
    for p in "${order[@]}"; do
        [ -n "${map[$p]:-}" ] || continue
        out="${out}${map[$p]}|"
    done
    echo "${out%|}"
}

# fmt_epoch <epoch> -> human-readable timestamp (falls back to the raw value).
fmt_epoch() {
    local e="$1"
    case "$e" in ''|*[!0-9]*) printf '%s' "$e"; return ;; esac
    date -d "@$e" '+%Y-%m-%d %H:%M' 2>/dev/null || printf '%s' "$e"
}

# update_device <mac> <ip> <hostname> <ports>   (ports = "port:service:version|...")
update_device() {
    local mac="$1" ip="$2" hostname="$3" ports_in="$4"
    [ -n "$ip" ] || return 1
    local f now now_epoch hour day
    f=$(device_file "$mac" "$ip")
    mkdir -p "$DEVICES_DIR"
    now=$(date -Is)
    now_epoch=$(date +%s)       # colon-free, for the ports field
    hour=$((10#$(date +%H)))
    day=$((10#$(date +%u)))     # 1=Mon..7=Sun

    hostname=$(printf '%s' "${hostname:-}" | tr -d '"|\\')
    local vendor; vendor=$(oui_vendor "$mac" | tr -d '"|\\')

    local mac_s ip_s hn_s fs_s ls_s sc hours days ports
    if [ -f "$f" ]; then
        mac_s=$(dev_get "$f" mac); ip_s=$(dev_get "$f" ip); hn_s=$(dev_get "$f" hostname)
        fs_s=$(dev_get "$f" first_seen); ls_s=$(dev_get "$f" last_seen)
        sc=$(dev_get "$f" seen_count 1)
        hours=$(dev_get "$f" hours); days=$(dev_get "$f" days); ports=$(dev_get "$f" ports)
    else
        mac_s="$mac"; hn_s="$hostname"; fs_s="$now"; sc=0
        hours="0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0"
        days="0,0,0,0,0,0,0"
        ports=""
    fi

    sc=$((sc + 1))
    hours=$(incr_hist "$hours" "$hour")
    days=$(incr_hist "$days" "$((day - 1))")
    ports=$(merge_ports "$ports" "$ports_in" "$now_epoch")

    {
        printf '{"mac":"%s","ip":"%s","hostname":"%s","vendor":"%s","first_seen":"%s","last_seen":"%s","seen_count":%d,"hours":"%s","days":"%s","ports":"%s"}\n' \
            "$mac_s" "$ip" "$hn_s" "$vendor" "$fs_s" "$now" "$sc" "$hours" "$days" "$ports"
    } > "$f"
    chmod 600 "$f"
}

# device_is_new <mac> <ip> -> 0 if never seen before
device_is_new() {
    local f
    f=$(device_file "$1" "$2")
    [ ! -f "$f" ]
}

day_name() {
    case "$1" in 0) echo Mon;; 1) echo Tue;; 2) echo Wed;; 3) echo Thu;;
        4) echo Fri;; 5) echo Sat;; 6) echo Sun;; *) echo "?";; esac
}

# device_profile <file> -> human-readable profile lines
device_profile() {
    local file="$1" mac ip hn vendor fs ls sc hours days ports
    [ -f "$file" ] || { echo "no history for this device"; return 1; }
    mac=$(dev_get "$file" mac); ip=$(dev_get "$file" ip); hn=$(dev_get "$file" hostname)
    vendor=$(dev_get "$file" vendor); fs=$(dev_get "$file" first_seen); ls=$(dev_get "$file" last_seen)
    sc=$(dev_get "$file" seen_count 1)
    hours=$(dev_get "$file" hours); days=$(dev_get "$file" days); ports=$(dev_get "$file" ports)

    echo "  IP: ${ip:-?}   MAC: ${mac:-?}   Hostname: ${hn:-?}   Vendor: ${vendor:-unknown}"
    echo "  First seen: ${fs:-?}"
    echo "  Last seen:  ${ls:-?}  (${sc} observations)"

    # active hours
    local -a h d
    IFS=',' read -ra h <<< "$hours"; IFS=',' read -ra d <<< "$days"
    local i max=0 thr ranges="" start=-1 prev=-1
    for (( i = 0; i < 24; i++ )); do [ "${h[$i]:-0}" -gt "$max" ] && max=${h[$i]}; done
    if [ "$max" -gt 0 ]; then
        thr=$(( max / 2 )); [ "$thr" -lt 1 ] && thr=1
        for (( i = 0; i <= 24; i++ )); do
            local act=0
            if [ "$i" -lt 24 ] && [ "${h[$i]:-0}" -ge "$thr" ]; then act=1; fi
            if [ "$act" -eq 1 ]; then [ "$start" -eq -1 ] && start=$i; prev=$i
            elif [ "$start" -ne -1 ]; then ranges="${ranges}${start}-${prev}  "; start=-1; fi
        done
        local wd=""
        for (( i = 0; i < 7; i++ )); do [ "${d[$i]:-0}" -gt 0 ] && wd="${wd}$(day_name $i) "; done
        echo "  Typically active: ${ranges:-spread}  days: ${wd:-?}"
    fi

    # ports over time
    if [ -n "$ports" ]; then
        echo "  Open ports (first -> last seen):"
        local e port svc ver first last
        while IFS='|' read -r e; do
            [ -z "$e" ] && continue
            IFS=':' read -r port svc ver first last <<< "$e"
            printf '    - %-5s %-12s %s  (%s -> %s)\n' "$port" "$svc" "$ver" "$(fmt_epoch "$first")" "$(fmt_epoch "$last")"
        done <<< "$ports"
    else
        echo "  Open ports: none recorded"
    fi
}

# prune_devices <keep_days> - remove device files untouched for N days
prune_devices() {
    local keep_days="${1:-30}"
    find "$DEVICES_DIR" -type f -name '*.json' -mtime +"$keep_days" -delete 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------
epoch_age() {  # seconds elapsed since an ISO timestamp
    local iso="$1" e
    e=$(date -d "$iso" +%s 2>/dev/null || echo 0)
    echo $(( $(date +%s) - e ))
}

human_age() {  # seconds -> compact human string
    local s="$1" d h m
    d=$(( s / 86400 )); h=$(( (s % 86400) / 3600 )); m=$(( (s % 3600) / 60 ))
    if [ "$d" -gt 0 ]; then echo "${d}d ${h}h ago"
    elif [ "$h" -gt 0 ]; then echo "${h}h ${m}m ago"
    else echo "${m}m ago"; fi
}

# find_device_file <ip-or-mac> -> matching device history file (or empty)
find_device_file() {
    local target="$1" f
    [ -d "$DEVICES_DIR" ] || return 1
    for f in "$DEVICES_DIR"/*.json; do
        [ -f "$f" ] || continue
        if [ "$(dev_get "$f" mac)" = "$target" ] || [ "$(dev_get "$f" ip)" = "$target" ]; then
            echo "$f"; return 0
        fi
    done
    return 1
}
