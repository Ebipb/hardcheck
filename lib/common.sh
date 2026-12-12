#!/usr/bin/env bash
# common.sh - shared helpers for hardcheck
# Colors, result reporting, structured records, logging, config loading,
# escaping helpers and a generic parallel runner.
#
# This file is sourced by hardcheck.sh (which sets `set -euo pipefail`),
# by the report generator, and (in "remote" output mode) it is bundled into
# a self-contained script that runs the system checks over SSH.

# Force a predictable locale so awk/grep/sort output is stable everywhere.
export LC_ALL=C

# ---------------------------------------------------------------------------
# Colors (disabled automatically when stdout is not a TTY)
# ---------------------------------------------------------------------------
GREEN=$'\033[0;32m'; YELLOW=$'\033[0;33m'; RED=$'\033[0;31m'; NC=$'\033[0m'
BOLD=$'\033[1m'; CYAN=$'\033[0;36m'
if [ ! -t 1 ] || [ -n "${NO_COLOR:-}" ]; then GREEN=''; YELLOW=''; RED=''; NC=''; BOLD=''; CYAN=''; fi

# ---------------------------------------------------------------------------
# Global counters and buffers
# ---------------------------------------------------------------------------
declare -i OK_COUNT=0 WARN_COUNT=0 BAD_COUNT=0 CRITICAL_COUNT=0 INFO_COUNT=0 UNKNOWN_COUNT=0
declare -a OK_LINES=() WARN_LINES=() BAD_LINES=() CRITICAL_LINES=()
declare -a MIN_FIX=() MAX_FIX=()                        # remediation lists
declare -a RESULT_RECORDS=()                            # structured results
declare -a NET_DEVICES=()                               # "ip|mac|hostname"
declare -a NET_PORTS=()                                 # "ip|port|proto|service|version"
declare -a DANGER_RECORDS=()                            # "score|severity|message|fix"

# Category / target context used to tag structured results.
# Categories:
#   SYSTEM_SECURITY    - host hardening findings (count toward the risk score)
#   NETWORK_SECURITY   - network exposure findings (count toward the risk score)
#   CONNECTIVITY       - reachability/diagnostics (never count toward the score)
#   MANUAL_VERIFICATION - things a human must confirm (never count toward score)
CATEGORY="SYSTEM_SECURITY"
TARGET="local"

is_security_category() {
    case "$1" in SYSTEM_SECURITY|NETWORK_SECURITY) return 0 ;; *) return 1 ;; esac
}

# OUTPUT_FORMAT=remote makes ok/bad/warn emit parseable lines instead of
# colored console output. It is used when the checks run over SSH.
OUTPUT_FORMAT="${OUTPUT_FORMAT:-}"

# QUIET=1 suppresses all human console output (still writes the log). It is
# used for --json / --csv so stdout carries only machine-readable data.
QUIET="${QUIET:-0}"

# NO_COLOR=1 forces plain (uncolored) output even on a TTY.
NO_COLOR="${NO_COLOR:-0}"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOGFILE="${LOGFILE:-hardcheck_$(date +%Y%m%d_%H%M%S).log}"

# In "remote" output mode we suppress all human formatting (stdout carries
# only parseable R/D/P lines back to the local runner). In "quiet" mode we
# suppress console output but keep writing the log.
log()  { [ "${OUTPUT_FORMAT:-}" = "remote" ] && return; printf '%s\n' "$*" >> "$LOGFILE"; }
console() { [ "${QUIET:-0}" -eq 1 ] && return; [ "${OUTPUT_FORMAT:-}" = "remote" ] && return; printf '%s\n' "$*"; }
emit() { console "$*"; log "$*"; }
info() { console "$*"; log "$*"; }

section() {
    local title="$1"
    emit ""
    emit "======================================================================"
    emit " $title"
    emit "======================================================================"
}

# ---------------------------------------------------------------------------
# Result reporting
# ---------------------------------------------------------------------------
# All findings funnel through report(). A finding carries:
#   id | category | target | status | message | fix | fix_id | evidence | confidence
# id is a deterministic slug derived from category+target+status+message so the
# same finding on the same host keeps the same id across runs (stable for
# baseline diffing). fix_id is the remediation id (slug of the fix text).
# confidence ∈ high (strong service-specific identification + reliable evidence)
#             | medium (probable identification by protocol/port signature)
#             | low (port-only or weak/unverified identification).
# status is one of CRITICAL/BAD/WARN/OK/INFO/UNKNOWN.
finding_id() {
    printf '%s' "$1" | tr -cs 'A-Za-z0-9' '-' | tr 'A-Z' 'a-z' | sed -e 's/-\{2,\}/-/g' -e 's/^-//' -e 's/-$//'
}

report() {
    local status="$1" msg="$2" fix="${3:-}" evidence="${4:-}" confidence="${5:-high}" id fix_id
    local msg_s fix_s ev_s
    # The structured record is '|'-delimited and line-oriented; store a
    # single-line, pipe-free form so embedded newlines/pipes cannot break the
    # readers. Console/log output below still uses the original text.
    msg_s=${msg//$'\n'/; }; msg_s=${msg_s//|/\/}
    fix_s=${fix//$'\n'/; }; fix_s=${fix_s//|/\/}
    ev_s=${evidence//$'\n'/; }; ev_s=${ev_s//|/\/}
    id=$(finding_id "$CATEGORY $TARGET $status $msg")
    fix_id=$(finding_id "$fix")
    RESULT_RECORDS+=("$id|$CATEGORY|$TARGET|$status|$msg_s|$fix_s|$fix_id|$ev_s|$confidence")

    # Only security categories drive the counters, the risk score, and the
    # exit code. CONNECTIVITY / MANUAL_VERIFICATION are recorded for display
    # but never counted as security failures.
    if is_security_category "$CATEGORY"; then
        case "$status" in
            OK)       OK_COUNT=$((OK_COUNT + 1)); OK_LINES+=("$msg") ;;
            WARN)     WARN_COUNT=$((WARN_COUNT + 1)); WARN_LINES+=("$msg"); MAX_FIX+=("$fix") ;;
            BAD)      BAD_COUNT=$((BAD_COUNT + 1)); BAD_LINES+=("$msg"); MIN_FIX+=("$fix") ;;
            CRITICAL) CRITICAL_COUNT=$((CRITICAL_COUNT + 1)); CRITICAL_LINES+=("$msg"); MIN_FIX+=("$fix") ;;
            INFO)     INFO_COUNT=$((INFO_COUNT + 1)) ;;
            UNKNOWN)  UNKNOWN_COUNT=$((UNKNOWN_COUNT + 1)) ;;
        esac
    fi

    if [ "${OUTPUT_FORMAT:-}" = "remote" ]; then
        printf 'R|%s|%s|%s|%s|%s|%s|%s\n' "$CATEGORY" "$status" "$msg" "$fix" "" "$evidence" "$confidence"
        return
    fi

    case "$status" in
        OK)       [ "${QUIET:-0}" -eq 0 ] && printf '%s[ OK ]%s  %s\n' "$GREEN" "$NC" "$msg"; log "[ OK ]  $msg" ;;
        BAD)      [ "${QUIET:-0}" -eq 0 ] && printf '%s[BAD]%s   %s\n' "$RED" "$NC" "$msg"; log "[BAD]   $msg" ;;
        WARN)     [ "${QUIET:-0}" -eq 0 ] && printf '%s[WARN]%s  %s\n' "$YELLOW" "$NC" "$msg"; log "[WARN]  $msg" ;;
        CRITICAL) [ "${QUIET:-0}" -eq 0 ] && printf '%s[CRIT]%s %s\n' "$RED" "$NC" "$msg"; log "[CRIT]  $msg" ;;
        INFO)     [ "${QUIET:-0}" -eq 0 ] && printf '        %s\n' "$msg"; log "        $msg" ;;
        UNKNOWN)  [ "${QUIET:-0}" -eq 0 ] && printf '%s[ ?? ]%s  %s\n' "$CYAN" "$NC" "$msg"; log "[ ?? ]  $msg" ;;
    esac
}

# Convenience wrappers: (message, fix, evidence, confidence).
ok()       { report "OK"       "$1" "${2:-}" "${3:-}" "${4:-}"; }
bad()      { report "BAD"      "$1" "${2:-}" "${3:-}" "${4:-}"; }
warn()     { report "WARN"     "$1" "${2:-}" "${3:-}" "${4:-}"; }
critical() { report "CRITICAL" "$1" "${2:-}" "${3:-}" "${4:-}"; }
note()     { report "INFO"     "$1" "" "${2:-}" "${3:-}"; }
unknown()  { report "UNKNOWN"  "$1" "${2:-}" "${3:-}" "${4:-low}"; }

# ---------------------------------------------------------------------------
# User interaction
# ---------------------------------------------------------------------------
confirm() {
    local prompt="$1" answer=""
    if [ -t 0 ]; then
        IFS= read -r -p "$prompt [y/N] " answer || true
    fi
    case "$answer" in
        [yY]|[yY][eE][sS]) return 0 ;;
        *) return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# Escaping helpers (for JSON / CSV / HTML output)
# ---------------------------------------------------------------------------
json_escape() {
    local s="$1"
    s=${s//\\/\\\\}; s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}; s=${s//$'\r'/\\r}; s=${s//$'\t'/\\t}
    printf '%s' "$s"
}

csv_escape() {
    local s="$1"
    case "$s" in *[,\"]*|*$'\n'*|*$'\r'*)
        s=${s//\"/\"\"}
        printf '"%s"' "$s" ;;
    *) printf '%s' "$s" ;;
    esac
}

html_escape() {
    sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'
}

# ---------------------------------------------------------------------------
# Configuration loading
# ---------------------------------------------------------------------------
# Reads simple key=value lines from a config file and only ever assigns known
# keys (so a config file can never clobber arbitrary script variables).
CONFIG_KEYS="SUBNET MAX_CONCURRENCY HOST_TIMEOUT ROTATE_KEEP WATCH_STALE
SSHD_CONFIG SUID_WHITELIST KNOWN_DEVICES_FILE WHITELIST_FILE
NOTIFY_TELEGRAM_TOKEN NOTIFY_TELEGRAM_CHAT_ID
NOTIFY_SLACK_WEBHOOK NOTIFY_EMAIL_TO NOTIFY_SYSLOG"

load_config() {
    local cfg="${HARDCHECK_CONFIG:-$SCRIPT_DIR/config/hardcheck.conf}"
    CONFIG_FILE="$cfg"
    [ -f "$cfg" ] || return 0

    local key value
    while IFS='=' read -r key value; do
        # trim whitespace
        key=$(printf '%s' "$key" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
        value=$(printf '%s' "$value" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
        # skip blank lines and comments
        case "$key" in ''|\#*) continue ;; esac
        # strip trailing inline comments (naive, but fine for our keys)
        value=${value%%#*}; value=$(printf '%s' "$value" | sed -e 's/[[:space:]]*$//')

        case " $CONFIG_KEYS " in
            *" $key "*) printf -v "$key" '%s' "$value" ;;
        esac
    done < "$cfg"
}

# ---------------------------------------------------------------------------
# Dependency helper
# ---------------------------------------------------------------------------
# Returns 0 if a command exists, otherwise warns once and returns 1.
have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
# Concurrent execution protection (directory lock)
# ---------------------------------------------------------------------------
# A single hardcheck instance may write logs/devices/baselines at once; a
# directory lock serializes runs and detects a stale lock left by a crash.
LOCK_DIR="${LOCK_DIR:-${TMPDIR:-/tmp}/hardcheck-$(id -u).lock}"

acquire_lock() {
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true
        return 0
    fi
    local pid
    pid=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        echo "hardcheck: another instance is already running (PID $pid)" >&2
        return 1
    fi
    # Stale lock left by a dead process: take it over.
    rm -rf "$LOCK_DIR" 2>/dev/null || true
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true
        return 0
    fi
    echo "hardcheck: could not acquire lock $LOCK_DIR" >&2
    return 1
}

release_lock() {
    [ -d "$LOCK_DIR" ] || return 0
    local pid
    pid=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
    [ "$pid" = "$$" ] && rm -rf "$LOCK_DIR" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Temporary file/dir management (registered for cleanup on exit/signals)
# ---------------------------------------------------------------------------
declare -a HC_TMP_DIRS=()
declare -a HC_TMP_FILES=()

hc_mktemp_dir() {
    local d
    d=$(mktemp -d "${TMPDIR:-/tmp}/hardcheck.XXXXXX") || return 1
    HC_TMP_DIRS+=("$d")
    echo "$d"
}

hc_mktemp_file() {
    local f
    f=$(mktemp "${TMPDIR:-/tmp}/hardcheck.XXXXXX") || return 1
    HC_TMP_FILES+=("$f")
    echo "$f"
}

hc_cleanup() {
    local f d
    for f in "${HC_TMP_FILES[@]+"${HC_TMP_FILES[@]}"}"; do rm -f "$f" 2>/dev/null || true; done
    for d in "${HC_TMP_DIRS[@]+"${HC_TMP_DIRS[@]}"}"; do rm -rf "$d" 2>/dev/null || true; done
    release_lock 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------
is_valid_ipv4() {
    local ip="$1" a b c d
    IFS=. read -r a b c d <<< "$ip" 2>/dev/null || return 1
    local o
    for o in "$a" "$b" "$c" "$d"; do
        case "$o" in
            ''|*[!0-9]*) return 1 ;;
        esac
        [ "$o" -ge 0 ] 2>/dev/null && [ "$o" -le 255 ] 2>/dev/null || return 1
    done
    return 0
}

is_valid_cidr() {
    local cidr="$1" ip prefix
    ip=${cidr%/*}; prefix=${cidr#*/}
    [ "$ip" = "$cidr" ] && return 1   # no slash present
    is_valid_ipv4 "$ip" || return 1
    case "$prefix" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$prefix" -ge 0 ] 2>/dev/null && [ "$prefix" -le 32 ] 2>/dev/null || return 1
    return 0
}

# ---------------------------------------------------------------------------
# Parallel runner
# ---------------------------------------------------------------------------
# parallel_map <max_concurrency> <outdir> <func> [extra-args...]
# Reads one item per line from stdin, runs "<func> <item> [extra-args...]" in
# the background, and captures each job's stdout to <outdir>/<n>.out and stderr
# to <outdir>/<n>.err. The caller is responsible for reading <outdir>/*.out.
# Running jobs write only to their own files, so shared globals stay safe.
HAS_WAIT_N=$(( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 3) ))

parallel_map() {
    local max="$1" outdir="$2" func="$3" i=0 running=0 item
    shift 3
    mkdir -p "$outdir"
    while IFS= read -r item; do
        [ -z "$item" ] && continue
        i=$((i + 1))
        "$func" "$item" "$@" > "$outdir/$i.out" 2> "$outdir/$i.err" &
        running=$((running + 1))
        if [ "$running" -ge "$max" ]; then
            if [ "$HAS_WAIT_N" -eq 1 ]; then
                wait -n 2>/dev/null || true
                running=$((running - 1))
            else
                wait; running=0
            fi
        fi
    done
    wait
}
