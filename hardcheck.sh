#!/usr/bin/env bash
# hardcheck.sh - network & system security audit
# Entry point: argument parsing, mode selection, authorization, orchestration.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="$SCRIPT_DIR/lib"

# shellcheck source=lib/common.sh
source "$LIB_DIR/common.sh"
# shellcheck source=lib/severity.sh
source "$LIB_DIR/severity.sh"
# shellcheck source=lib/devices.sh
source "$LIB_DIR/devices.sh"
# shellcheck source=lib/syscheck.sh
source "$LIB_DIR/syscheck.sh"
# shellcheck source=lib/netcheck.sh
source "$LIB_DIR/netcheck.sh"
# shellcheck source=lib/subcommands.sh
source "$LIB_DIR/subcommands.sh"
# shellcheck source=report.sh
source "$SCRIPT_DIR/report.sh"

# ---------------------------------------------------------------------------
# Runtime flags / defaults
# ---------------------------------------------------------------------------
COMMAND=""              # why|watch|net|report|history|inventory|import-dhcp
MODE=""                 # sys | net | all
HOST_TARGET=""          # --host <ip>
RANGE_TARGET=""         # --range <cidr>
HOSTS_FILE=""           # --hosts-file <inventory>
WHY_TARGET=""           # why <ip>
HISTORY_TARGET=""       # history <ip|mac>
DHCP_FILE=""            # import-dhcp <file>
DANGER_ONLY=0           # net --danger
REPORT_WEEK=0           # report --last-week
GEN_HTML=0
GEN_JSON=0
GEN_CSV=0
ASSUME_YES=0
VERBOSE=0
DO_BASELINE=0
DO_BASELINE_DIFF=0
DO_ROTATE=0
NOTIFY_METHOD=""        # telegram | slack | email | syslog

MAX_CONCURRENCY="${MAX_CONCURRENCY:-20}"
HOST_TIMEOUT="${HOST_TIMEOUT:-5}"
ROTATE_KEEP="${ROTATE_KEEP:-30}"

usage() {
    cat <<EOF
Usage: $0 [command] [options]

Commands:
  (none)                    Interactive menu (TTY) or system audit (non-TTY)
  system                    System security audit
  network                   Network security audit
  all                       Full audit (system + network)
  host <ip|hostname>        Deep scan a single host
  report [--last-week]      Weekly aggregate for management
  help                      Show this help and exit
  why <ip>                  Explain why a host is suspicious + remediation
  watch                     Fast daily diff: only changes since last run
  net [--danger]            Network scan (--danger = dangerous findings only)
  history <ip|mac>          Everything known about one device over time
  inventory --ansible       Emit discovered devices as an Ansible inventory
  import-dhcp <file>        Learn known devices from dnsmasq/ISC leases

Modes (also usable as flags):
  --sys, -sys               System checks only
  --net, -net               Network checks only
  --all, -all               Full audit (system + network)

Network targets:
  --host, -host <ip>        Deep scan a single host
  --range, -range <cidr>    Scan a custom subnet (e.g. 192.168.1.0/24)

Remote execution:
  --hosts-file <f>          Run system checks over SSH against an inventory file

Output & actions:
  --html            Generate a colored HTML report
  --json            Print machine-readable JSON to stdout
  --csv             Print a flat CSV summary to stdout
  --baseline        Save a JSON baseline of devices and open ports
  --baseline-diff   Compare current findings against the latest baseline
  --notify <m>      Send results via: telegram | slack | email | syslog
  --rotate          Rotate old log files (keep newest \$ROTATE_KEEP, default 30)
  -q, --quiet       Suppress human console output
      --no-color    Disable colored output
  -v, --verbose     Print scan duration and extra detail

Safety / automation:
  -y, --yes         Skip the interactive network-scan confirmation
  -h, --help        Show this help and exit

Exit codes: 0 = clean, 1 = warnings, 2 = failures
EOF
}

# require a non-empty value for an option; exits with usage on failure.
need_value() {
    local flag="$1" val="$2"
    if [ -z "$val" ]; then
        echo "hardcheck: $flag requires an argument" >&2
        usage; exit 2
    fi
}

parse_args() {
    # A leading non-option token is a subcommand.
    if [ $# -gt 0 ]; then
        case "$1" in
            why|watch|net|report|history|inventory|import-dhcp)
                COMMAND="$1"; shift ;;
            system) MODE="sys"; shift ;;
            network) MODE="net"; shift ;;
            all) MODE="all"; shift ;;
            host)
                shift
                if [ $# -eq 0 ]; then
                    echo "hardcheck: 'host' requires an IP or hostname" >&2; usage; exit 2
                fi
                HOST_TARGET="$1"; MODE="net"; shift ;;
            help) usage; exit 0 ;;
        esac
    fi

    while [ $# -gt 0 ]; do
        case "$1" in
            --sys|-sys)  MODE="sys" ;;
            --net|-net)  MODE="net" ;;
            --all|-all)  MODE="all" ;;
            --host|-host) shift; HOST_TARGET="${1:-}"; need_value "--host" "$HOST_TARGET" ;;
            --range|-range) shift; RANGE_TARGET="${1:-}"; need_value "--range" "$RANGE_TARGET" ;;
            --hosts-file|-hosts-file) shift; HOSTS_FILE="${1:-}"; need_value "--hosts-file" "$HOSTS_FILE" ;;
            --danger|-danger) DANGER_ONLY=1 ;;
            --last-week|-last-week) REPORT_WEEK=1 ;;
            --ansible|-ansible) : ;;
            --html|-html) GEN_HTML=1 ;;
            --json|-json) GEN_JSON=1 ;;
            --csv|-csv)  GEN_CSV=1 ;;
            --baseline|-baseline) DO_BASELINE=1 ;;
            --baseline-diff|-baseline-diff) DO_BASELINE_DIFF=1 ;;
            --rotate|-rotate) DO_ROTATE=1 ;;
            --notify|-notify) shift; NOTIFY_METHOD="${1:-}"; need_value "--notify" "$NOTIFY_METHOD" ;;
            --quiet|-q|-quiet) QUIET=1 ;;
            --no-color|-no-color) NO_COLOR=1 ;;
            -v|--verbose|-verbose) VERBOSE=1 ;;
            -y|--yes|-yes) ASSUME_YES=1 ;;
            -h|--help|-help) usage; exit 0 ;;
            -*)
                echo "Unknown option: $1" >&2; usage; exit 2 ;;
            *)
                # Positional argument for the active subcommand.
                case "$COMMAND" in
                    why) WHY_TARGET="$1" ;;
                    history) HISTORY_TARGET="$1" ;;
                    import-dhcp) DHCP_FILE="$1" ;;
                    host) HOST_TARGET="$1" ;;
                    *) echo "Unexpected argument: $1" >&2; usage; exit 2 ;;
                esac ;;
        esac
        shift
    done

    # A target implies a network scan unless a mode was explicitly chosen.
    if [ -z "$MODE" ] && { [ -n "$HOST_TARGET" ] || [ -n "$RANGE_TARGET" ]; }; then
        MODE="net"
    fi
}

banner() {
    emit "hardcheck - network & system security audit"
    emit "PASS = meets minimum | WARN = works but weak | BAD = problem found"
    emit ""
}

# interactive_menu() - shown when `hardcheck` runs in a TTY with no arguments.
# It only chooses WHAT to run; the actual work happens in run_audit /
# run_subcommand, so there is no duplicated audit logic. Returns 0 after a
# selection, or non-zero when the user quits/requests help.
interactive_menu() {
    local choice
    while true; do
        echo ""
        echo "hardcheck - what would you like to do?"
        echo "  1) System audit"
        echo "  2) Network audit"
        echo "  3) Full audit (system + network)"
        echo "  4) Audit a single host"
        echo "  5) Weekly report"
        echo "  6) Help"
        echo "  0) Quit"
        IFS= read -r -p "Choice [0-6]: " choice || { echo ""; return 1; }
        case "$choice" in
            1) MODE="sys"; return 0 ;;
            2) MODE="net"; return 0 ;;
            3) MODE="all"; return 0 ;;
            4)
                IFS= read -r -p "Host (IP or hostname): " HOST_TARGET || { echo ""; return 1; }
                if [ -z "$HOST_TARGET" ]; then echo "No host entered."; continue; fi
                MODE="net"; return 0 ;;
            5) COMMAND="report"; return 0 ;;
            6) usage; return 1 ;;
            0|q|Q) return 1 ;;
            *) echo "Invalid choice: '$choice'. Enter 0-6." ;;
        esac
    done
}

# Require explicit authorization before probing hosts other than localhost.
authorize_network() {
    local target="$1"
    # Only localhost targets are implicitly safe.
    case "$target" in
        localhost|127.0.0.1|127.0.0.0/8|::1) return 0 ;;
    esac
    if [ "$ASSUME_YES" -eq 1 ]; then
        emit "Proceeding without interactive confirmation (--yes)."
        return 0
    fi
    emit "NOTE: this will probe hosts other than this machine."
    emit "Only scan networks you own or are explicitly authorized to audit."
    if confirm "Authorize scanning your network?"; then
        return 0
    fi
    emit "Scan cancelled."
    exit 0
}

# ---------------------------------------------------------------------------
# Remote execution (system checks over SSH)
# ---------------------------------------------------------------------------
build_remote_script() {
    {
        echo '#!/usr/bin/env bash'
        echo 'set -euo pipefail'
        echo 'OUTPUT_FORMAT=remote'
        # SCRIPT_DIR is meaningless when bundled over stdin; define it so any
        # path lookups fall back gracefully (e.g. the SUID whitelist).
        echo 'SCRIPT_DIR=""'
        cat "$LIB_DIR/common.sh"
        cat "$LIB_DIR/syscheck.sh"
        echo 'run_syscheck'
    }
}

# parse one inventory line into "name|ssh_host|user|port"
parse_inventory_line() {
    local line="$1" name rest kv key val ssh_host user port=22
    read -r name rest <<< "$line"
    ssh_host="$name"; user=""
    for kv in $rest; do
        key=${kv%%=*}; val=${kv#*=}
        case "$key" in
            ansible_host) ssh_host="$val" ;;
            ansible_user|user) user="$val" ;;
            ansible_port) port="$val" ;;
        esac
    done
    printf '%s|%s|%s|%s\n' "$name" "$ssh_host" "$user" "$port"
}

# run_remote_host <entry> -> prints R lines to stdout (safe for parallel_map)
run_remote_host() {
    local entry="$1" name ssh_host user port target ssh_opt out rc
    IFS='|' read -r name ssh_host user port <<< "$entry"
    [ -n "$user" ] && ssh_opt="${user}@" || ssh_opt=""
    target="ssh://${ssh_opt}${ssh_host}"

    out=$(ssh -o BatchMode=yes -o ConnectTimeout="$HOST_TIMEOUT" -p "$port" \
        "${ssh_opt}${ssh_host}" 'bash -s' < <(build_remote_script) 2>/dev/null) || rc=$?

    if [ "${rc:-0}" -ne 0 ]; then
        printf 'R|CONNECTIVITY|INFO|%s|%s||||high\n' "$target unreachable or SSH failed" "check SSH access and credentials"
        return
    fi

    # tag each remote result line with the target host.
    # R lines are "R|CATEGORY|STATUS|MESSAGE|FIX|SCORE|EVIDENCE|CONFIDENCE".
    local line kind rest category status msg fix score evidence confidence
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        case "$line" in
            R\|*)
                kind=${line%%|*}; rest=${line#*|}
                category=${rest%%|*}; rest=${rest#*|}
                status=${rest%%|*}; rest=${rest#*|}
                msg=${rest%%|*}; rest=${rest#*|}
                fix=${rest%%|*}; rest=${rest#*|}
                score=${rest%%|*}; rest=${rest#*|}
                evidence=${rest%%|*}; confidence=${rest#*|}
                printf 'R|%s|%s|[%s] %s|%s|%s|%s|%s\n' "$category" "$status" "$target" "$msg" "$fix" "$score" "$evidence" "$confidence"
                ;;
        esac
    done <<< "$out"
}

run_remote() {
    local file="$1" tmpdir outdir entry
    [ -f "$file" ] || { bad "Inventory file not found: $file" "provide a valid --hosts-file"; return; }

    local -a entries=()
    while IFS= read -r entry; do
        [ -z "$entry" ] && continue
        case "$entry" in \#*) continue ;; esac
        entries+=("$(parse_inventory_line "$entry")")
    done < "$file"

    if [ "${#entries[@]}" -eq 0 ]; then
        warn "Inventory file contained no hosts" "check $file"
        return
    fi

    CATEGORY="SYSTEM_SECURITY"
    tmpdir=$(hc_mktemp_dir); outdir="$tmpdir/out"
    parallel_map "$MAX_CONCURRENCY" "$outdir" run_remote_host <<< "$(printf '%s\n' "${entries[@]}")"

    local f line
    for f in "$outdir"/*.out; do
        [ -f "$f" ] || continue
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            consume_host_line "$line"
        done < "$f"
    done
    rm -rf "$tmpdir"
}

# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
run_checks() {
    case "$MODE" in
        sys) run_syscheck ;;
        net) run_netcheck ;;
        all) run_syscheck; run_netcheck ;;
    esac

    if [ -n "$HOSTS_FILE" ]; then
        section "REMOTE HOSTS"
        run_remote "$HOSTS_FILE"
    fi
}

# Default full-audit flow (no subcommand). MODE must already be set.
run_audit() {
    banner

    local scan=0 target=""
    case "$MODE" in net|all) scan=1 ;; esac
    [ -n "$HOST_TARGET" ] && { scan=1; target="$HOST_TARGET"; }
    [ -n "$RANGE_TARGET" ] && scan=1
    if [ "$scan" -eq 1 ]; then authorize_network "$target"; fi

    run_checks
    generate_text_report
}

# Subcommand dispatcher.
run_subcommand() {
    case "$COMMAND" in
        why)
            MODE="net"
            authorize_network "$WHY_TARGET"
            cmd_why "$WHY_TARGET" ;;
        watch)
            MODE="net"
            authorize_network ""
            cmd_watch ;;
        net)
            MODE="net"
            authorize_network "$HOST_TARGET"
            if [ "$DANGER_ONLY" -eq 1 ]; then
                local saved_quiet=$QUIET
                QUIET=1; run_netcheck; QUIET=$saved_quiet
                print_danger_only
            else
                run_netcheck
            fi ;;
        report)
            cmd_report_week ;;
        history)
            cmd_history "$HISTORY_TARGET" ;;
        inventory)
            cmd_inventory ;;
        import-dhcp)
            cmd_import_dhcp "$DHCP_FILE" ;;
        *)
            echo "Unknown command: $COMMAND" >&2; usage; exit 2 ;;
    esac
}

emit_machine_output() {
    if [ "$GEN_JSON" -eq 1 ]; then
        build_json
    elif [ "$GEN_CSV" -eq 1 ]; then
        build_csv
    fi
}

finalize() {
    if [ "$GEN_HTML" -eq 1 ]; then
        HTML_FILE="${LOGFILE%.log}.html"
        build_html > "$HTML_FILE"
        chmod 600 "$HTML_FILE"
        emit "HTML report: $HTML_FILE"
    fi
    if [ "$DO_BASELINE" -eq 1 ]; then
        save_baseline
    fi
    if [ "$DO_BASELINE_DIFF" -eq 1 ]; then
        baseline_diff
    fi

    send_notifications
    emit_machine_output

    if [ "$VERBOSE" -eq 1 ]; then
        local end elapsed
        end=$(date +%s%N)
        elapsed=$(( (end - START_NS) / 1000000 ))
        emit "Duration: ${elapsed} ms"
    fi

    # The score summary is meaningful for the full audit; subcommands keep a
    # clean, redirectable output (history/inventory especially).
    if [ -z "$COMMAND" ]; then
        emit ""
        print_risk_summary
        emit "Full log: $LOGFILE"
    elif [ "$VERBOSE" -eq 1 ]; then
        emit "Full log: $LOGFILE"
    fi

    if [ "$CRITICAL_COUNT" -gt 0 ] || [ "$BAD_COUNT" -gt 0 ]; then exit 2
    elif [ "$WARN_COUNT" -gt 0 ]; then exit 1
    else exit 0; fi
}

# Reject malformed targets before any network or filesystem work happens.
validate_inputs() {
    if [ -n "$RANGE_TARGET" ] && ! is_valid_cidr "$RANGE_TARGET"; then
        echo "hardcheck: invalid CIDR: $RANGE_TARGET" >&2
        exit 2
    fi
    if [ -n "${SUBNET:-}" ] && ! is_valid_cidr "$SUBNET"; then
        echo "hardcheck: invalid SUBNET in config: $SUBNET" >&2
        exit 2
    fi
    local target
    for target in "$HOST_TARGET" "$WHY_TARGET" "$HISTORY_TARGET"; do
        [ -n "$target" ] || continue
        case "$target" in
            *[[:space:]]*) echo "hardcheck: invalid target: $target" >&2; exit 2 ;;
        esac
    done
}

main() {
    parse_args "$@"
    acquire_lock || exit 1
    trap 'hc_cleanup' EXIT
    trap 'hc_cleanup; exit 130' INT
    trap 'hc_cleanup; exit 143' TERM
    trap 'hc_cleanup; exit 129' HUP
    load_config
    load_whitelist
    validate_inputs
    # For machine-readable output, keep stdout clean (JSON/CSV only).
    if [ "$GEN_JSON" -eq 1 ] || [ "$GEN_CSV" -eq 1 ]; then QUIET=1; fi
    # Re-apply color suppression now that --no-color has been parsed.
    if [ "${NO_COLOR:-0}" -eq 1 ]; then
        GREEN=''; YELLOW=''; RED=''; NC=''; BOLD=''; CYAN=''
    fi

    # Rotate before writing a fresh log.
    if [ "$DO_ROTATE" -eq 1 ]; then rotate_logs; fi
    : > "$LOGFILE" && chmod 600 "$LOGFILE"

    START_NS=$(date +%s%N)

    if [ -n "$COMMAND" ]; then
        run_subcommand
    else
        # No subcommand and no explicit mode: interactive menu in a TTY,
        # otherwise default safely to the read-only system audit.
        if [ -z "$MODE" ]; then
            if [ "${QUIET:-0}" -eq 0 ] && [ -t 0 ]; then
                interactive_menu || exit 0
            else
                MODE="sys"
            fi
        fi
        if [ -n "$COMMAND" ]; then
            run_subcommand
        else
            run_audit
        fi
    fi

    finalize
}

main "$@"
