#!/usr/bin/env bash
# report.sh - report generation: text summary, JSON/CSV/HTML output, baseline
# save & diff, notifications and log rotation.

print_fix() { console "   - $1"; log "   - $1"; }

# ---------------------------------------------------------------------------
# Risk-ranked summary (leads with the single most critical finding)
# ---------------------------------------------------------------------------
print_risk_summary() {
    local top
    if [ "${#DANGER_RECORDS[@]}" -gt 0 ]; then
        top=$(printf '%s\n' "${DANGER_RECORDS[@]}" | sort -t'|' -k1,1nr | head -1)
        IFS='|' read -r score sev msg fix <<< "$top"
        emit "TOP FINDING: ${msg}"
    elif [ "${#CRITICAL_LINES[@]}" -gt 0 ]; then
        emit "TOP FINDING: ${CRITICAL_LINES[0]}"
    fi

    local info_count=$(( OK_COUNT ))
    emit "Risk score: $(compute_risk_score)/100"
    if [ "$CRITICAL_COUNT" -gt 0 ] || [ "$BAD_COUNT" -gt 0 ]; then
        emit "Score: ${CRITICAL_COUNT} CRITICAL, ${BAD_COUNT} BAD, ${WARN_COUNT} WARN, ${info_count} OK"
    elif [ "$WARN_COUNT" -gt 0 ]; then
        emit "Score: ${WARN_COUNT} WARN, ${info_count} OK"
    else
        emit "Score: ${info_count} OK"
    fi
}

# ---------------------------------------------------------------------------
# Human-readable summary and remediation lists
# ---------------------------------------------------------------------------
# dedupe_fixes <arrayname> -> prints "count|fix" lines for each unique,
# non-empty fix, preserving first-seen order. Identical remediations are shown
# once (with the number of findings they apply to); distinct findings remain
# untouched in the full results.
dedupe_fixes() {
    local -n __arr="$1"
    local -A __count=()
    local -a __order=()
    local __f
    for __f in "${__arr[@]+"${__arr[@]}"}"; do
        [ -n "$__f" ] || continue
        if [ -z "${__count[$__f]:-}" ]; then
            __order+=("$__f"); __count[$__f]=1
        else
            __count[$__f]=$((__count[$__f] + 1))
        fi
    done
    for __f in "${__order[@]}"; do
        printf '%d|%s\n' "${__count[$__f]}" "$__f"
    done
}

generate_text_report() {
    section "WHAT YOU NEED TO FIX"

    if [ "${#MIN_FIX[@]}" -eq 0 ]; then
        emit " Minimum security: nothing to fix, you are covered."
    else
        emit " For MINIMUM security, fix these first:"
        local count fix
        while IFS='|' read -r count fix; do
            [ -n "$fix" ] || continue
            if [ "$count" -gt 1 ]; then print_fix "$fix  [$count findings]"
            else print_fix "$fix"; fi
        done < <(dedupe_fixes MIN_FIX)
    fi

    if [ "${#MAX_FIX[@]}" -eq 0 ]; then
        emit " Maximum security: no further improvements found."
    else
        emit " For MAXIMUM security, additionally:"
        local count fix
        while IFS='|' read -r count fix; do
            [ -n "$fix" ] || continue
            if [ "$count" -gt 1 ]; then print_fix "$fix  [$count findings]"
            else print_fix "$fix"; fi
        done < <(dedupe_fixes MAX_FIX)
    fi
}

# ---------------------------------------------------------------------------
# JSON output (also used as the baseline document)
# ---------------------------------------------------------------------------
build_devices_json() {
    local dev ip mac hn p pip pport pproto psvc pver first i n
    n=${#NET_DEVICES[@]}; i=0
    for dev in "${NET_DEVICES[@]+"${NET_DEVICES[@]}"}"; do
        IFS='|' read -r mac ip hn <<< "$dev"
        printf '    {\n'
        printf '      "ip": "%s",\n' "$(json_escape "$ip")"
        printf '      "mac": "%s",\n' "$(json_escape "$mac")"
        printf '      "hostname": "%s",\n' "$(json_escape "$hn")"
        printf '      "ports": ['
        first=1
        for p in "${NET_PORTS[@]+"${NET_PORTS[@]}"}"; do
            IFS='|' read -r pip pport pproto psvc pver <<< "$p"
            [ "$pip" = "$ip" ] || continue
            [ "$first" -eq 1 ] && first=0 || printf ','
            printf '{"port": %s, "proto": "%s", "service": "%s", "version": "%s"}' \
                "$pport" "$(json_escape "$pproto")" "$(json_escape "$psvc")" "$(json_escape "$pver")"
        done
        printf ']\n'
        printf '    }'
        i=$((i + 1)); [ "$i" -lt "$n" ] && printf ',\n' || printf '\n'
    done
}

build_json() {
    local ts host i n rec id cat tgt st msg fix fixid ev conf score
    ts=$(date -Is); host=$(hostname)
    score=$(compute_risk_score)
    n=${#RESULT_RECORDS[@]}; i=0

    printf '{\n'
    printf '  "timestamp": "%s",\n' "$(json_escape "$ts")"
    printf '  "hostname": "%s",\n' "$(json_escape "$host")"
    printf '  "mode": "%s",\n' "$(json_escape "${MODE:-all}")"
    printf '  "score": %d,\n' "$score"
    printf '  "summary": {"critical": %d, "bad": %d, "warn": %d, "ok": %d, "info": %d, "unknown": %d},\n' \
        "$CRITICAL_COUNT" "$BAD_COUNT" "$WARN_COUNT" "$OK_COUNT" "$INFO_COUNT" "$UNKNOWN_COUNT"
    printf '  "results": [\n'
    for rec in "${RESULT_RECORDS[@]+"${RESULT_RECORDS[@]}"}"; do
        IFS='|' read -r id cat tgt st msg fix fixid ev conf <<< "$rec"
        printf '    {"id": "%s", "category": "%s", "target": "%s", "status": "%s", "message": "%s", "fix": "%s", "remediation_id": "%s", "evidence": "%s", "confidence": "%s"}' \
            "$(json_escape "$id")" "$(json_escape "$cat")" "$(json_escape "$tgt")" "$(json_escape "$st")" "$(json_escape "$msg")" "$(json_escape "$fix")" "$(json_escape "$fixid")" "$(json_escape "$ev")" "$(json_escape "$conf")"
        i=$((i + 1)); [ "$i" -lt "$n" ] && printf ',\n' || printf '\n'
    done
    printf '  ],\n'
    printf '  "devices": [\n'
    build_devices_json
    printf '  ]\n'
    printf '}\n'
}

# ---------------------------------------------------------------------------
# CSV output
# ---------------------------------------------------------------------------
build_csv() {
    printf 'id,category,target,status,message,fix,remediation_id,evidence,confidence\n'
    local rec id cat tgt st msg fix fixid ev conf
    for rec in "${RESULT_RECORDS[@]+"${RESULT_RECORDS[@]}"}"; do
        IFS='|' read -r id cat tgt st msg fix fixid ev conf <<< "$rec"
        printf '%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
            "$(csv_escape "$id")" "$(csv_escape "$cat")" "$(csv_escape "$tgt")" "$(csv_escape "$st")" \
            "$(csv_escape "$msg")" "$(csv_escape "$fix")" "$(csv_escape "$fixid")" "$(csv_escape "$ev")" "$(csv_escape "$conf")"
    done
}

# ---------------------------------------------------------------------------
# HTML output
# ---------------------------------------------------------------------------
status_class() { case "$1" in OK) echo ok;; WARN) echo warn;; BAD|FAIL|CRITICAL) echo bad;; *) echo info;; esac; }

build_html() {
    local ts host rec id cat tgt st msg fix fixid ev conf score osinfo kernel
    ts=$(date); host=$(hostname); score=$(compute_risk_score)
    osinfo=$(awk -F= '$1=="PRETTY_NAME"{gsub(/"/,"",$2); print $2}' /etc/os-release 2>/dev/null || true)
    kernel=$(uname -r 2>/dev/null || true)

    cat <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>hardcheck report - $host</title>
<style>
body{font-family:system-ui,sans-serif;margin:2em;color:#1a1a1a}
h1,h2{border-bottom:1px solid #ddd;padding-bottom:.2em}
table{border-collapse:collapse;width:100%;margin:1em 0}
th,td{border:1px solid #ddd;padding:.45em .6em;text-align:left;font-size:.92em}
th{background:#f5f5f5}
.ok{color:#1a7f37}.warn{color:#9a6700}.bad{color:#cf222e}.info{color:#57606a}
.score{font-size:2em;font-weight:bold}
.meta{color:#57606a;font-size:.9em}
</style>
</head>
<body>
<h1>hardcheck report</h1>
<p class="meta">Host: <strong>$(html_escape <<< "$host")</strong> &middot; OS: $(html_escape <<< "${osinfo:-unknown}") &middot; Kernel: $(html_escape <<< "${kernel:-unknown}") &middot; Generated: $(html_escape <<< "$ts")</p>
<p>Risk score: <span class="score">$score</span> / 100 &nbsp;(
<span class="bad">${CRITICAL_COUNT} CRITICAL</span> /
<span class="bad">${BAD_COUNT} BAD</span> /
<span class="warn">${WARN_COUNT} WARN</span> /
<span class="ok">${OK_COUNT} OK</span> /
<span class="info">${INFO_COUNT} INFO</span> /
<span class="info">${UNKNOWN_COUNT} UNKNOWN</span>)</p>
<h2>Results</h2>
<table>
<tr><th>Category</th><th>Target</th><th>Status</th><th>Message</th><th>Fix</th><th>Evidence</th></tr>
EOF

    for rec in "${RESULT_RECORDS[@]+"${RESULT_RECORDS[@]}"}"; do
        IFS='|' read -r id cat tgt st msg fix fixid ev conf <<< "$rec"
        printf '<tr><td>%s</td><td>%s</td><td class="%s">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n' \
            "$(html_escape <<< "$cat")" "$(html_escape <<< "$tgt")" "$(status_class "$st")" \
            "$st" "$(html_escape <<< "$msg")" "$(html_escape <<< "$fix")" "$(html_escape <<< "$ev")"
    done

    cat <<EOF
</table>
<h2>Discovered devices</h2>
<table>
<tr><th>IP</th><th>MAC</th><th>Hostname</th><th>Open ports</th></tr>
EOF

    local dev ip mac hn p pip pport psvc pver ports
    for dev in "${NET_DEVICES[@]+"${NET_DEVICES[@]}"}"; do
        IFS='|' read -r mac ip hn <<< "$dev"
        ports=""
        for p in "${NET_PORTS[@]+"${NET_PORTS[@]}"}"; do
            IFS='|' read -r pip pport pproto psvc pver <<< "$p"
            [ "$pip" = "$ip" ] || continue
            ports="${ports}${pport}/${psvc} "
        done
        printf '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n' \
            "$(html_escape <<< "$ip")" "$(html_escape <<< "$mac")" "$(html_escape <<< "$hn")" "$(html_escape <<< "$ports")"
    done

    echo "</table></body></html>"
}

# ---------------------------------------------------------------------------
# Baseline save & diff
# ---------------------------------------------------------------------------
save_baseline() {
    local dir="$SCRIPT_DIR/output/baselines" host stamp file tmp
    mkdir -p "$dir"
    host=$(hostname); stamp=$(date +%Y%m%d_%H%M%S)
    file="$dir/${host}_${stamp}.json"
    # Atomic write: build to a temp file in the same dir, then rename.
    tmp=$(hc_mktemp_file) || { warn "Could not create temp file" ""; return; }
    build_json > "$tmp"
    chmod 600 "$tmp"
    mv "$tmp" "$file"
    emit "Baseline saved: $file"
    BASELINE_FILE="$file"
}

baseline_diff() {
    local dir="$SCRIPT_DIR/output/baselines" latest
    latest=$(ls -1t "$dir"/*.json 2>/dev/null | head -1)
    if [ -z "$latest" ]; then
        warn "No baseline found to diff against" "run once to create a baseline"
        return
    fi
    if ! have jq; then
        warn "jq not installed; cannot diff baseline" "install jq to use --baseline-diff"
        return
    fi
    if ! jq empty "$latest" 2>/dev/null; then
        warn "Baseline file is not valid JSON: $latest" "remove or regenerate the baseline"
        return
    fi

    local tmpdir
    tmpdir=$(hc_mktemp_dir)

    emit "Baseline diff against: $latest"

    # ---- findings diff (CRITICAL/BAD/WARN only) ----
    local rec id cat tgt st msg fix fixid ev conf newd removedd
    for rec in "${RESULT_RECORDS[@]+"${RESULT_RECORDS[@]}"}"; do
        IFS='|' read -r id cat tgt st msg fix fixid ev conf <<< "$rec"
        case "$st" in CRITICAL|BAD|WARN) printf '%s|%s|%s\n' "$id" "$st" "$msg" ;; esac
    done | sort > "$tmpdir/cur"
    jq -r '.results[]? | select(.status=="CRITICAL" or .status=="BAD" or .status=="WARN") | "\(.id)|\(.status)|\(.message)"' "$latest" 2>/dev/null | sort > "$tmpdir/old" || true

    cut -d'|' -f1 "$tmpdir/cur" | sort -u > "$tmpdir/cur_ids"
    cut -d'|' -f1 "$tmpdir/old" | sort -u > "$tmpdir/old_ids"

    newd=$(comm -23 "$tmpdir/cur_ids" "$tmpdir/old_ids")
    removedd=$(comm -13 "$tmpdir/cur_ids" "$tmpdir/old_ids")

    if [ -n "$newd" ]; then
        while IFS= read -r id; do
            [ -z "$id" ] && continue
            msg=$(grep "^${id}|" "$tmpdir/cur" | head -1 | cut -d'|' -f2- || true)
            bad "New finding since baseline: ${msg}" "review this finding" "id=$id"
        done <<< "$newd"
    else
        ok "No new findings since baseline" ""
    fi

    if [ -n "$removedd" ]; then
        while IFS= read -r id; do
            [ -z "$id" ] && continue
            msg=$(grep "^${id}|" "$tmpdir/old" | head -1 | cut -d'|' -f2- || true)
            note "Resolved since baseline: ${msg}"
        done <<< "$removedd"
    fi

    # Severity changes (same id, different status).
    join -t'|' "$tmpdir/cur" "$tmpdir/old" 2>/dev/null \
        | awk -F'|' '$2!=$4 {print $1 " (" $4 " -> " $2 ") " $3}' \
        | while IFS= read -r line; do
            [ -z "$line" ] && continue
            warn "Severity changed since baseline: $line" "review this finding" ""
        done

    # ---- devices diff ----
    local dev mac ip hn line
    for dev in "${NET_DEVICES[@]+"${NET_DEVICES[@]}"}"; do
        IFS='|' read -r mac ip hn <<< "$dev"
        printf '%s|%s|%s\n' "$ip" "$mac" "$hn"
    done | sort > "$tmpdir/cur_dev"
    jq -r '.devices[]? | "\(.ip)|\(.mac)|\(.hostname)"' "$latest" 2>/dev/null | sort > "$tmpdir/old_dev" || true

    newd=$(comm -13 "$tmpdir/old_dev" "$tmpdir/cur_dev")
    removedd=$(comm -23 "$tmpdir/old_dev" "$tmpdir/cur_dev")

    if [ -n "$newd" ]; then
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            bad "New/changed device since baseline: $line" "verify this device is authorized"
        done <<< "$newd"
    else
        ok "No new devices since baseline" ""
    fi
    if [ -n "$removedd" ]; then
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            warn "Device present in baseline but now gone: $line" "informational"
        done <<< "$removedd"
    fi

    # ---- ports diff ----
    local p pip pport pproto psvc pver newports
    for p in "${NET_PORTS[@]+"${NET_PORTS[@]}"}"; do
        IFS='|' read -r pip pport pproto psvc pver <<< "$p"
        printf '%s|%s|%s|%s\n' "$pip" "$pport" "$pproto" "$psvc"
    done | sort -u > "$tmpdir/cur_ports"
    jq -r '.devices[]? | .ip as $ip | (.ports[]? // empty) | "\($ip)|\(.port)|\(.proto)|\(.service)"' "$latest" 2>/dev/null | sort -u > "$tmpdir/old_ports" || true

    newports=$(comm -23 "$tmpdir/cur_ports" "$tmpdir/old_ports")
    if [ -n "$newports" ]; then
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            warn "Newly opened port since baseline: $line" "review this service"
        done <<< "$newports"
    else
        ok "No newly opened ports since baseline" ""
    fi

    rm -rf "$tmpdir"
}

# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------
build_notify_message() {
    local n="${#BAD_LINES[@]}" m="${#WARN_LINES[@]}"
    if [ "$n" -eq 0 ] && [ "$m" -eq 0 ]; then return 1; fi
    local msg
    msg="hardcheck on $(hostname): ${OK_COUNT} OK / ${WARN_COUNT} WARN / ${BAD_COUNT} BAD"
    if [ "$n" -gt 0 ]; then msg="${msg}\nBAD:\n$(printf ' - %s\n' "${BAD_LINES[@]}" | head -20)"; fi
    if [ "$m" -gt 0 ]; then msg="${msg}\nWARN:\n$(printf ' - %s\n' "${WARN_LINES[@]}" | head -20)"; fi
    printf '%s\n' "$msg"
}

notify_telegram() {
    local msg="$1"
    have curl || { warn "curl required for Telegram notifications" ""; return; }
    curl -s -m 10 -X POST "https://api.telegram.org/bot${NOTIFY_TELEGRAM_TOKEN}/sendMessage" \
        --data-urlencode "chat_id=${NOTIFY_TELEGRAM_CHAT_ID}" \
        --data-urlencode "text=${msg}" >/dev/null 2>&1
}

notify_slack() {
    local msg="$1" payload
    have curl || { warn "curl required for Slack notifications" ""; return; }
    payload="{\"text\": \"$(json_escape "$msg")\"}"
    curl -s -m 10 -X POST -H 'Content-type: application/json' \
        --data "$payload" "$NOTIFY_SLACK_WEBHOOK" >/dev/null 2>&1
}

notify_email() {
    local msg="$1"
    if have mail; then
        printf '%s\n' "$msg" | mail -s "hardcheck report: $(hostname)" "$NOTIFY_EMAIL_TO"
    elif have mailx; then
        printf '%s\n' "$msg" | mailx -s "hardcheck report: $(hostname)" "$NOTIFY_EMAIL_TO"
    else
        warn "mail/mailx required for email notifications" ""
    fi
}

notify_syslog() {
    local msg="$1"
    have logger && logger -t hardcheck "$msg" || warn "logger not available" ""
}

send_notifications() {
    local msg
    msg=$(build_notify_message) || return 0
    case "${NOTIFY_METHOD:-}" in
        telegram) notify_telegram "$msg" ;;
        slack)    notify_slack    "$msg" ;;
        email)    notify_email    "$msg" ;;
        syslog)   notify_syslog   "$msg" ;;
    esac
}

# ---------------------------------------------------------------------------
# Log rotation
# ---------------------------------------------------------------------------
rotate_logs() {
    local keep="${ROTATE_KEEP:-30}" files
    files=$(ls -1t hardcheck_*.log 2>/dev/null || true)
    [ -n "$files" ] || return 0
    printf '%s\n' "$files" | tail -n +"$((keep + 1))" | xargs -r rm -f || true
}
