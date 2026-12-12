#!/usr/bin/env bash
# syscheck.sh - local system security checks.
#
# Every check reports through ok/bad/warn/note/unknown (from common.sh). The
# functions are self-contained so the whole file can be bundled and run over
# SSH by hardcheck.sh's --hosts-file mode.
#
# Design rules:
#   - Read-only. Never modify the audited system.
#   - A finding is only BAD/WARN when there is a technically justified rule.
#   - Unavailable or undetectable state is reported as UNKNOWN or INFO, never
#     as a confirmed failure.

# ---------------------------------------------------------------------------
# sshd effective-config helper
# ---------------------------------------------------------------------------
# sshd_get <keyword> -> effective value via `sshd -T` (follows Include and
# Match blocks), falling back to grepping the main config file.
sshd_get() {
    local kw="$1" cfg="${2:-${SSHD_CONFIG:-/etc/ssh/sshd_config}}" v
    v=$(sshd -T 2>/dev/null | awk -v k="$kw" 'tolower($1)==tolower(k){sub(/^[^ ]+[ ]+/,""); print; exit}')
    if [ -n "$v" ]; then printf '%s\n' "$v"; return; fi
    [ -r "$cfg" ] || return 0
    awk -v k="$kw" 'tolower($1)==tolower(k){$1=""; sub(/^[ \t]+/,""); sub(/[ \t]+$/,""); print; exit}' "$cfg" 2>/dev/null
}

# ---------------------------------------------------------------------------
# A. OS and kernel
# ---------------------------------------------------------------------------
check_os_info() {
    local distro="" kernel arch
    if [ -r /etc/os-release ]; then
        distro=$(awk -F= '$1=="PRETTY_NAME"{gsub(/"/,"",$2); print $2}' /etc/os-release 2>/dev/null || true)
    fi
    kernel=$(uname -r 2>/dev/null || true)
    arch=$(uname -m 2>/dev/null || true)
    note "OS: ${distro:-unknown}"
    note "Kernel: ${kernel:-unknown}  Architecture: ${arch:-unknown}"
}

check_hardware() {
    local cores ram disk
    cores=$(nproc 2>/dev/null || echo 0)
    ram=$(awk '/MemTotal/{printf "%.0f", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
    disk=$(df -P / 2>/dev/null | awk 'NR==2{print int($4/1048576)}' || echo 0)

    if [ "$cores" -ge 2 ]; then ok "CPU: $cores cores" ""
    else bad "CPU: only $cores core" "use a machine with at least 2 cores"; fi

    if [ "$ram" -ge 1024 ]; then ok "RAM: ${ram} MB" ""
    else bad "RAM: ${ram} MB (need >= 1024)" "add more RAM or use a lighter distro"; fi

    if [ "$disk" -ge 10 ]; then ok "Disk: ${disk} GB free on /" ""
    else bad "Disk: ${disk} GB free on / (need >= 10)" "free up disk space on /"; fi
}

check_aslr() {
    local got
    got=$(sysctl -n kernel.randomize_va_space 2>/dev/null || true)
    case "$got" in
        2) ok "ASLR fully enabled (randomize_va_space=2)" "" ;;
        '') unknown "ASLR state unreadable" "run with sudo" ;;
        *) bad "ASLR not fully enabled (randomize_va_space=$got)" "run: sudo sysctl -w kernel.randomize_va_space=2" "value=$got" ;;
    esac
}

check_kernel_hardening() {
    local got
    # Kernel pointer restrictions: hide kernel addresses from unprivileged users.
    got=$(sysctl -n kernel.kptr_restrict 2>/dev/null || true)
    case "$got" in
        1|2) ok "kernel.kptr_restrict=$got" "" ;;
        '')  unknown "kernel.kptr_restrict unreadable" "run with sudo" ;;
        0)   bad "kernel.kptr_restrict=0 (kernel pointers exposed)" "sysctl -w kernel.kptr_restrict=1" "value=$got" ;;
        *)   warn "kernel.kptr_restrict=$got (unexpected value)" "review this setting" "value=$got" ;;
    esac

    # dmesg access restriction: prevent unprivileged users reading the ring buffer.
    got=$(sysctl -n kernel.dmesg_restrict 2>/dev/null || true)
    case "$got" in
        1)   ok "kernel.dmesg_restrict=1" "" ;;
        '')  unknown "kernel.dmesg_restrict unreadable" "run with sudo" ;;
        0)   warn "kernel.dmesg_restrict=0 (dmesg readable by all)" "sysctl -w kernel.dmesg_restrict=1" "value=$got" ;;
    esac

    # suid core dumps: a setuid process dumping core can leak sensitive memory.
    got=$(sysctl -n fs.suid_dumpable 2>/dev/null || true)
    case "$got" in
        0) ok "fs.suid_dumpable=0 (suid core dumps disabled)" "" ;;
        '') unknown "fs.suid_dumpable unreadable" "run with sudo" ;;
        *) bad "fs.suid_dumpable=$got (suid core dumps allowed)" "sysctl -w fs.suid_dumpable=0" "value=$got" ;;
    esac

    # Unprivileged BPF: an attack surface for container/kernel exploits.
    got=$(sysctl -n kernel.unprivileged_bpf_disabled 2>/dev/null || true)
    case "$got" in
        1|2) ok "kernel.unprivileged_bpf_disabled=$got" "" ;;
        '')  unknown "kernel.unprivileged_bpf_disabled unreadable (old kernel?)" "run with sudo" ;;
        0)   warn "unprivileged BPF allowed (kernel.unprivileged_bpf_disabled=0)" "sysctl -w kernel.unprivileged_bpf_disabled=1" "value=$got" ;;
    esac

    # Kernel module loading: disabled only on locked-down systems.
    got=$(sysctl -n kernel.modules_disabled 2>/dev/null || true)
    case "$got" in
        1) ok "kernel module loading disabled (modules_disabled=1)" "" ;;
        '') unknown "kernel.modules_disabled unreadable" "run with sudo" ;;
        *) note "kernel module loading enabled (modules_disabled=${got:-0})" ;;
    esac
}

# ---------------------------------------------------------------------------
# B. SSH security (effective configuration via sshd -T)
# ---------------------------------------------------------------------------
check_ssh_config() {
    local cfg="${SSHD_CONFIG:-/etc/ssh/sshd_config}"
    if ! have sshd; then
        note "SSH server not installed (sshd not found)"
        return
    fi
    if [ ! -r "$cfg" ]; then
        unknown "sshd_config not readable ($cfg)" "run with sudo to audit SSH config"
        return
    fi

    local v
    v=$(sshd_get PermitRootLogin "$cfg")
    case "$v" in
        '') warn "SSH: PermitRootLogin not set (defaults vary)" "set 'PermitRootLogin no' in $cfg (test with a non-root user first to avoid lockout)" ;;
        yes) bad "SSH: PermitRootLogin is yes" "set 'PermitRootLogin no' in $cfg (ensure a working non-root SSH login or console access first)" "value=$v" ;;
        no) ok "SSH: PermitRootLogin disabled" "" ;;
        *) warn "SSH: PermitRootLogin is $v" "prefer 'no' for root login" "value=$v" ;;
    esac

    v=$(sshd_get PermitEmptyPasswords "$cfg")
    case "$v" in
        yes) bad "SSH: PermitEmptyPasswords is yes" "set 'PermitEmptyPasswords no' in $cfg" "value=$v" ;;
        no) ok "SSH: empty passwords disabled" "" ;;
        '') warn "SSH: PermitEmptyPasswords not set" "set 'PermitEmptyPasswords no' in $cfg" ;;
    esac

    v=$(sshd_get PubkeyAuthentication "$cfg")
    case "$v" in
        no) bad "SSH: PubkeyAuthentication disabled" "enable public-key authentication" "value=$v" ;;
        yes) ok "SSH: public-key authentication enabled" "" ;;
        '') note "SSH: PubkeyAuthentication not set (defaults to yes)" ;;
    esac

    v=$(sshd_get PasswordAuthentication "$cfg")
    case "$v" in
        yes) warn "SSH: password authentication enabled" "prefer key-based auth: set 'PasswordAuthentication no' (install your SSH key first to avoid lockout)" "value=$v" ;;
        no) ok "SSH: password authentication disabled" "" ;;
        '') note "SSH: PasswordAuthentication not set" ;;
    esac

    v=$(sshd_get X11Forwarding "$cfg")
    case "$v" in
        yes) warn "SSH: X11 forwarding enabled" "set 'X11Forwarding no' unless needed" "value=$v" ;;
        no) ok "SSH: X11 forwarding disabled" "" ;;
        '') note "SSH: X11Forwarding not set" ;;
    esac

    v=$(sshd_get AllowTcpForwarding "$cfg")
    case "$v" in
        no) ok "SSH: TCP forwarding disabled" "" ;;
        yes) note "SSH: TCP forwarding enabled (${v})" ;;
        '') note "SSH: AllowTcpForwarding not set" ;;
    esac

    v=$(sshd_get MaxAuthTries "$cfg")
    case "$v" in
        ''|[1-6]) ok "SSH: MaxAuthTries=${v:-default}" "" ;;
        *) warn "SSH: MaxAuthTries=$v (high)" "lower to 6 or less" "value=$v" ;;
    esac

    v=$(sshd_get LoginGraceTime "$cfg")
    case "$v" in
        ''|[0-9]|[0-9][0-9]) ok "SSH: LoginGraceTime=${v:-default}" "" ;;
        1[3-9][0-9]*|[2-9][0-9][0-9]*) warn "SSH: LoginGraceTime=$v (long)" "lower to 60s or less" "value=$v" ;;
        *) ok "SSH: LoginGraceTime=$v" "" ;;
    esac

    v=$(sshd_get Protocol "$cfg")
    case "$v" in
        *1*) bad "SSH: legacy Protocol 1 enabled" "remove 'Protocol 1' from $cfg" "value=$v" ;;
        '') note "SSH: no explicit Protocol directive" ;;
        *) ok "SSH: no legacy Protocol 1" "" ;;
    esac

    # Deprecated/weak algorithms.
    local ciphers kex macs weak=""
    ciphers=$(sshd_get Ciphers "$cfg")
    kex=$(sshd_get KexAlgorithms "$cfg")
    macs=$(sshd_get MACs "$cfg")
    if printf '%s\n' "$ciphers $kex $macs" | grep -Eqi '3des|arcfour|blowfish|cast128|hmac-md5|hmac-sha1|diffie-hellman-group1|diffie-hellman-group14-sha1|aes128-cbc|aes192-cbc|aes256-cbc'; then
        weak=$(printf '%s\n' "$ciphers $kex $macs" | tr ',' ' ' | grep -Eio '3des[^ ]*|arcfour[^ ]*|blowfish[^ ]*|cast128[^ ]*|hmac-md5[^ ]*|hmac-sha1[^ ]*|diffie-hellman-group1[^ ]*|diffie-hellman-group14-sha1[^ ]*|aes[0-9]+-cbc[^ ]*' | sort -u | tr '\n' ' ')
        warn "SSH: weak/deprecated algorithms enabled: ${weak}" "disable CBC/3DES/MD5/SHA-1 algorithms in sshd_config" "algorithms=$weak"
    else
        ok "SSH: no weak ciphers/KEX/MACs detected" ""
    fi
}

# ---------------------------------------------------------------------------
# C. Firewall (installed vs enabled vs rules present vs enforcing)
# ---------------------------------------------------------------------------
check_firewall() {
    local installed=0 active=0 rules=0 name=""

    if have ufw; then
        installed=1
        if ufw status 2>/dev/null | grep -q "Status: active"; then
            active=1; rules=1; name="ufw"
        elif systemctl is-active --quiet ufw 2>/dev/null; then
            active=1; name="ufw"
        fi
    fi

    if systemctl is-active --quiet firewalld 2>/dev/null; then
        installed=1; active=1; rules=1
        name="${name:+$name,}firewalld"
    fi

    if have nft; then
        if nft list ruleset 2>/dev/null | grep -q chain; then
            installed=1; rules=1
            name="${name:+$name,}nftables"
        fi
    fi
    systemctl is-active --quiet nftables 2>/dev/null && { active=1; name="${name:+$name,}nftables"; }

    if have iptables; then
        if iptables -L -n 2>/dev/null | grep -qvE '^(Chain|target|$|[[:space:]]*$)' ; then
            installed=1; rules=1
            name="${name:+$name,}iptables"
        fi
    fi

    if [ "$active" -eq 1 ] || [ "$rules" -eq 1 ]; then
        ok "Firewall active (${name:-rules present})" ""
    elif [ "$installed" -eq 1 ]; then
        bad "Firewall installed but not active/enforcing" "enable it (allow your SSH port first, e.g. 'sudo ufw allow ssh', to avoid lockout): sudo ufw enable / systemctl enable --now firewalld" "firewall=${name:-detected}"
    else
        bad "No firewall detected" "enable one (allow SSH first to avoid lockout): sudo ufw allow ssh && sudo ufw enable"
    fi
}

# ---------------------------------------------------------------------------
# D. User and account security
# ---------------------------------------------------------------------------
check_uid0() {
    local extra
    extra=$(getent passwd 2>/dev/null | awk -F: '$3==0{print $1}' | grep -v '^root$' || true)
    if [ -n "$extra" ]; then
        bad "Extra UID 0 accounts found: $(echo "$extra" | tr '\n' ' ')" "remove root-equivalent accounts" "accounts=$extra"
    else
        ok "Only root has UID 0" ""
    fi
}

check_duplicate_uids() {
    local dups uid names found=0
    dups=$(getent passwd 2>/dev/null | awk -F: '$3!=0 && $3!=65534{print $3}' | sort | uniq -d || true)
    if [ -n "$dups" ]; then
        while IFS= read -r uid; do
            [ -n "$uid" ] || continue
            names=$(getent passwd 2>/dev/null | awk -F: -v u="$uid" '$3==u{print $1}' | paste -sd, - || true)
            found=1
            bad "Duplicate UID $uid shared by: $names" "assign unique UIDs in /etc/passwd" "uid=$uid accounts=$names"
        done <<< "$dups"
    fi
    if [ "$found" -eq 0 ]; then ok "No duplicate UIDs" ""; fi
}

check_privileged_groups() {
    local g0 sudoers
    g0=$(getent group 2>/dev/null | awk -F: '$3==0{print $1}' | grep -v '^root$' || true)
    if [ -n "$g0" ]; then
        bad "Groups with GID 0 other than root: $(echo "$g0" | tr '\n' ' ')" "remove or rename these groups" "groups=$g0"
    else
        ok "No unexpected GID 0 groups" ""
    fi

    sudoers=""
    if getent group sudo >/dev/null 2>&1; then sudoers=$(getent group sudo 2>/dev/null | cut -d: -f4); fi
    if getent group wheel >/dev/null 2>&1; then sudoers="${sudoers:+$sudoers,}$(getent group wheel 2>/dev/null | cut -d: -f4)"; fi
    if [ -n "$sudoers" ]; then
        note "Users in sudo/wheel: $sudoers"
    else
        note "No members of sudo/wheel groups"
    fi
}

check_sudo_config() {
    local nopass files="/etc/sudoers"
    if [ ! -r /etc/sudoers ]; then
        unknown "Cannot read /etc/sudoers" "run with sudo to audit sudo config"
        return
    fi
    nopass=$(grep -hE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v '^[[:space:]]*#' || true)
    if [ -n "$nopass" ]; then
        warn "NOPASSWD sudo rules present" "remove NOPASSWD to require a password" "rule=$(echo "$nopass" | head -1)"
    else
        ok "No NOPASSWD sudo rules" ""
    fi
}

check_password_policy() {
    local maxdays mindays warnage inactive
    maxdays=$(awk '$1=="PASS_MAX_DAYS"{print $2}' /etc/login.defs 2>/dev/null || true)
    mindays=$(awk '$1=="PASS_MIN_DAYS"{print $2}' /etc/login.defs 2>/dev/null || true)
    warnage=$(awk '$1=="PASS_WARN_AGE"{print $2}' /etc/login.defs 2>/dev/null || true)
    inactive=$(awk '$1=="INACTIVE"{print $2}' /etc/default/useradd 2>/dev/null || true)

    if [ -n "$maxdays" ] && [ "$maxdays" -le 90 ] 2>/dev/null; then
        ok "Password max age: $maxdays days" ""
    elif [ -n "$maxdays" ]; then
        bad "PASS_MAX_DAYS too high: $maxdays" "set PASS_MAX_DAYS 90 in /etc/login.defs" "value=$maxdays"
    else
        warn "PASS_MAX_DAYS not set" "set PASS_MAX_DAYS 90 in /etc/login.defs"
    fi

    if [ -n "$inactive" ] && [ "$inactive" -ge 0 ] 2>/dev/null; then
        ok "Account inactivity lockout: ${inactive} days" ""
    else
        warn "Account inactivity not configured (INACTIVE)" "set INACTIVE in /etc/default/useradd" "value=${inactive:-unset}"
    fi

    if have pwscore || [ -f /etc/security/pwquality.conf ]; then
        ok "Password quality policy (pwquality) present" ""
    else
        warn "pwquality not installed" "install libpwquality and configure /etc/security/pwquality.conf"
    fi
}

check_locked_accounts() {
    local locked
    locked=$(awk -F: '$2 ~ /^[!*]/ {print $1}' /etc/shadow 2>/dev/null | wc -l || true)
    if [ -n "$locked" ] && [ "$locked" -gt 0 ]; then
        note "Locked accounts (no password login): $locked"
    else
        note "No locked accounts detected"
    fi
}

check_inactive_accounts() {
    if ! have lastlog; then
        note "lastlog not available; skipping inactive-account check"
        return
    fi
    local never
    never=$(lastlog 2>/dev/null | awk 'NR>1 && $NF=="**Never" && $1!="root"{print $1}' | tr '\n' ' ' || true)
    if [ -n "$never" ]; then
        warn "Accounts never logged in: $never" "disable unused accounts" "accounts=$never"
    else
        ok "No never-logged-in user accounts" ""
    fi
}

check_unexpected_shells() {
    local found=0 u uid shell
    while IFS=':' read -r u _ uid _ _ _ shell; do
        [ -n "$u" ] || continue
        case "$shell" in
            /usr/sbin/nologin|/sbin/nologin|/usr/bin/nologin|/bin/false|/bin/sync|/sbin/shutdown|/sbin/halt|/sbin/reboot|'') continue ;;
        esac
        if [ "$uid" -lt 1000 ] && [ "$u" != "root" ]; then
            found=1
            warn "System account '$u' (UID $uid) has a login shell ($shell)" "set its shell to /usr/sbin/nologin if unused" "uid=$uid shell=$shell"
        fi
    done < <(getent passwd 2>/dev/null || true)
    if [ "$found" -eq 0 ]; then ok "No unexpected login shells on system accounts" ""; fi
}

# ---------------------------------------------------------------------------
# E. File and permission security
# ---------------------------------------------------------------------------
check_sensitive_files() {
    local f perms ok_modes found=0
    while IFS=':' read -r f ok_modes; do
        [ -e "$f" ] || continue
        perms=$(stat -c '%a' "$f" 2>/dev/null || true)
        [ -n "$perms" ] || continue
        if [[ " $ok_modes " == *" $perms "* ]]; then
            ok "$f permissions OK ($perms)" ""
        else
            found=1
            bad "$f has insecure permissions ($perms)" "set to one of: $ok_modes" "mode=$perms"
        fi
    done <<'EOF'
/etc/passwd:644
/etc/group:644
/etc/shadow:600 640
/etc/gshadow:600 640
/etc/sudoers:400 440
EOF
}

check_ssh_private_keys() {
    local found=0 d f perms
    for d in /root/.ssh /home/*/.ssh; do
        [ -d "$d" ] || continue
        while IFS= read -r f; do
            [ -f "$f" ] || continue
            perms=$(stat -c '%a' "$f" 2>/dev/null || true)
            [ -n "$perms" ] || continue
            if [ "$perms" -gt 600 ]; then
                found=1
                bad "SSH private key group/world readable: $f ($perms)" "chmod 600 $f" "mode=$perms"
            fi
        done < <(find "$d" -maxdepth 1 -type f ! -name '*.pub' ! -name 'known_hosts*' ! -name 'authorized_keys*' ! -name 'config' 2>/dev/null)
    done
    if [ "$found" -eq 0 ]; then ok "No group/world-readable SSH private keys" ""; fi
}

check_world_writable_dirs() {
    local found=0 d perms
    while IFS= read -r d; do
        [ -z "$d" ] && continue
        perms=$(stat -c '%a' "$d" 2>/dev/null || true)
        found=1
        bad "World-writable directory: $d" "review: chmod o-w or add sticky bit" "mode=$perms"
    done < <(find /etc /usr/local /opt /var -maxdepth 3 -type d -perm -o+w ! -perm -1000 2>/dev/null | head -20)
    if [ "$found" -eq 0 ]; then ok "No world-writable directories in system paths" ""; fi
}

check_writable_service_configs() {
    local found=0 f perms
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        perms=$(stat -c '%a' "$f" 2>/dev/null || true)
        found=1
        bad "World-writable service config: $f" "check ownership and permissions" "mode=$perms"
    done < <(find /etc/systemd/system /etc/init.d /etc/init 2>/dev/null -type f -perm -o+w)
    if [ "$found" -eq 0 ]; then ok "No world-writable service configs" ""; fi
}

# SUID/SGID files (matched against a basename whitelist). Searches common
# binary/library paths only to avoid a full filesystem walk.
check_suid_sgid() {
    local whitelist="${SUID_WHITELIST:-$SCRIPT_DIR/lib/suid_whitelist.txt}"
    if [ ! -f "$whitelist" ]; then
        warn "SUID whitelist missing ($whitelist)" "create $whitelist"
        return
    fi

    local f base found=0
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        base=$(basename "$f")
        if ! grep -qxF "$base" "$whitelist"; then
            found=1
            bad "Suspicious SUID/SGID file: $f" "inspect with: ls -l $f; remove the suid/sgid bit if not needed" "file=$f"
        fi
    done < <(find /bin /sbin /usr/bin /usr/sbin /usr/lib /usr/libexec /lib /lib64 /usr/local/bin /usr/local/sbin /opt -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null)

    if [ "$found" -eq 0 ]; then ok "No suspicious SUID/SGID files" ""; fi
}

check_world_writable_path() {
    local dirs f found=0
    IFS=':' read -r -a dirs <<< "${PATH:-}"

    for d in "${dirs[@]+"${dirs[@]}"}"; do
        [ -d "$d" ] || continue
        while IFS= read -r f; do
            [ -z "$f" ] && continue
            found=1
            bad "World-writable file in PATH: $f" "chmod o-w $f" "file=$f"
        done < <(find "$d" -maxdepth 1 -type f -perm -o+w 2>/dev/null)
    done

    if [ "$found" -eq 0 ]; then ok "No world-writable files in PATH" ""; fi
}

check_users_no_password() {
    if [ ! -r /etc/shadow ]; then
        warn "Cannot read /etc/shadow" "run with sudo for password checks"
        return
    fi
    local u found=0
    while IFS= read -r u; do
        [ -z "$u" ] && continue
        found=1
        bad "User with empty password: $u" "set a password: sudo passwd $u" "user=$u"
    done < <(awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null)

    if [ "$found" -eq 0 ]; then ok "No users with empty passwords" ""; fi
}

# ---------------------------------------------------------------------------
# F. Services and listening ports
# ---------------------------------------------------------------------------
check_open_ports() {
    local tcp udp
    tcp=$(ss -tlnH 2>/dev/null | awk '{print $4}' | grep -vE '^127\.|^\[::1\]' || true)
    udp=$(ss -ulnH 2>/dev/null | awk '{print $4}' | grep -vE '^127\.|^\[::1\]' || true)
    if [ -n "$tcp" ]; then
        warn "Public TCP listeners found" "close unneeded services or restrict them (run: ss -tlnp)" "listeners=$(echo "$tcp" | tr '\n' ' ')"
    else
        ok "No public TCP listeners" ""
    fi
    if [ -n "$udp" ]; then
        warn "Public UDP listeners found" "close unneeded services or restrict them (run: ss -ulnp)" "listeners=$(echo "$udp" | tr '\n' ' ')"
    else
        ok "No public UDP listeners" ""
    fi
}

check_risky_services() {
    local svc found=0 active
    for svc in telnet rsh rlogin rexec vsftpd proftpd tftpd xinetd; do
        # Distinguish a running service (real exposure) from one that is merely
        # installed and enabled but not currently listening.
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            found=1; active=1
            bad "Legacy/insecure service running: $svc" "disable and stop it: systemctl disable --now $svc" "service=$svc state=running"
        elif systemctl is-enabled --quiet "$svc" 2>/dev/null; then
            found=1
            warn "Legacy/insecure service enabled but not running: $svc" "disable it: systemctl disable $svc" "service=$svc state=enabled"
        fi
    done
    if [ "$found" -eq 0 ]; then ok "No legacy insecure services enabled" ""; fi
}

# ---------------------------------------------------------------------------
# G. Updates and package security
# ---------------------------------------------------------------------------
check_updates() {
    local n="" sec=""
    if have apt-get; then
        n=$(apt list --upgradable 2>/dev/null | grep -c 'upgradable' || true)
        sec=$(apt-get -s upgrade 2>/dev/null | grep -ci 'security' || true)
    elif have checkupdates; then
        n=$(checkupdates 2>/dev/null | wc -l || true)
    fi
    if [ -z "$n" ]; then
        unknown "Could not determine pending updates (unsupported distro)" "check for updates manually"
    elif [ "$n" -eq 0 ]; then
        ok "System up to date" ""
    else
        bad "$n updates pending${sec:+ ($sec security)}" "install updates now (security patches!)" "upgradable=$n security=${sec:-unknown}"
    fi

    if have apt-get && [ -f /etc/apt/apt.conf.d/20auto-upgrades ]; then
        if grep -qE '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then
            ok "Unattended security upgrades enabled" ""
        else
            warn "Unattended upgrades not enabled" "install and enable unattended-upgrades"
        fi
    fi
}

check_pending_reboot() {
    local running installed
    running=$(uname -r 2>/dev/null || true)
    installed=$(ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's/.*vmlinuz-//' | sort -V | tail -1 || true)

    if [ -f /var/run/reboot-required ]; then
        bad "Reboot required (/var/run/reboot-required present)" "reboot to apply updates"
    elif [ -n "$installed" ] && [ "$installed" != "$running" ]; then
        warn "Running kernel ($running) is older than installed ($installed)" "reboot to load the new kernel" "running=$running installed=$installed"
    else
        ok "Kernel up to date ($running)" ""
    fi
}

# ---------------------------------------------------------------------------
# H. Mandatory access control (AppArmor / SELinux)
# ---------------------------------------------------------------------------
check_mac() {
    local found=0

    if [ -d /sys/kernel/security/apparmor ]; then
        found=1
        if [ -r /sys/kernel/security/apparmor/profiles ]; then
            local modes
            modes=$(awk '{print $2}' /sys/kernel/security/apparmor/profiles 2>/dev/null | sort | uniq -c | tr '\n' ' ' || true)
            if printf '%s' "$modes" | grep -q enforce; then
                ok "AppArmor active (enforcing profiles)" "" "profiles=$modes"
            else
                warn "AppArmor loaded but no enforcing profiles" "put profiles into enforce mode" "profiles=$modes"
            fi
        else
            unknown "AppArmor present but state unreadable" "run with sudo"
        fi
    fi

    if [ -d /sys/fs/selinux ] || have getenforce; then
        found=1
        local mode
        mode=$(getenforce 2>/dev/null || true)
        case "$mode" in
            Enforcing) ok "SELinux enforcing" "" ;;
            Permissive) warn "SELinux permissive" "setenforce 1 and fix denials" "mode=$mode" ;;
            Disabled) note "SELinux disabled" ;;
            '') unknown "SELinux present but state unreadable" "run with sudo" ;;
            *) warn "SELinux mode: $mode" "review SELinux policy" "mode=$mode" ;;
        esac
    fi

    if [ "$found" -eq 0 ]; then note "No mandatory access control framework (AppArmor/SELinux) detected"; fi
}

# ---------------------------------------------------------------------------
# I. Audit and logging
# ---------------------------------------------------------------------------
check_auditd() {
    if have auditd; then
        if systemctl is-active --quiet auditd 2>/dev/null; then
            ok "auditd running" ""
        else
            bad "auditd installed but not running" "systemctl enable --now auditd"
        fi
    else
        warn "auditd not installed" "install auditd (Linux audit framework)"
    fi
}

check_journald() {
    if systemctl is-active --quiet systemd-journald 2>/dev/null; then
        ok "journald running" ""
    elif have journalctl; then
        bad "journald not running" "systemctl enable --now systemd-journald"
    else
        note "journald not available (non-systemd init)"
    fi
}

check_log_permissions() {
    local perms
    perms=$(stat -c '%a' /var/log 2>/dev/null || true)
    if [ -n "$perms" ] && [ "$perms" -gt 755 ]; then
        bad "/var/log too permissive ($perms)" "chmod 755 /var/log" "mode=$perms"
    elif [ -n "$perms" ]; then
        ok "/var/log permissions OK ($perms)" ""
    else
        unknown "/var/log not accessible" "run with sudo"
    fi
}

check_log_rotation() {
    if have logrotate; then
        if [ -f /etc/logrotate.conf ]; then ok "logrotate configured" ""
        else warn "logrotate installed but no /etc/logrotate.conf" "configure logrotate"; fi
    elif have journalctl; then
        ok "journald handles log rotation" ""
    else
        warn "No log rotation mechanism detected" "install logrotate"
    fi
}

check_time_sync() {
    if systemctl is-active --quiet systemd-timesyncd 2>/dev/null \
       || systemctl is-active --quiet chronyd 2>/dev/null \
       || systemctl is-active --quiet ntpd 2>/dev/null; then
        ok "Time synchronization active" ""
    else
        bad "No time sync service active" "enable systemd-timesyncd or install chrony/ntp"
    fi
}

# sysctl_configured <key> -> 0 if the key already appears in a sysctl config
# file (so we can flag conflicts rather than blindly recommending a new line).
# SYSCTL_CONF / SYSCTL_CONF_DIR override the paths for testing.
sysctl_configured() {
    local key="$1" f
    for f in "${SYSCTL_CONF:-/etc/sysctl.conf}" "${SYSCTL_CONF_DIR:-/etc/sysctl.d}"/*.conf; do
        [ -f "$f" ] || continue
        grep -qF "$key" "$f" 2>/dev/null && return 0
    done
    return 1
}

check_sysctl_hardening() {
    local key want got
    local -a settings=(
        "net.ipv4.conf.all.rp_filter:1"
        "net.ipv4.conf.all.accept_redirects:0"
        "net.ipv4.conf.all.log_martians:1"
        "net.ipv4.conf.all.send_redirects:0"
        "net.ipv4.conf.all.accept_source_route:0"
        "net.ipv4.icmp_echo_ignore_broadcasts:1"
        "net.ipv4.conf.all.secure_redirects:0"
        "net.ipv6.conf.all.accept_redirects:0"
        "net.ipv6.conf.all.accept_source_route:0"
    )
    local -a block=()
    local found=0 conf

    for s in "${settings[@]}"; do
        key=${s%%:*}; want=${s##*:}
        got=$(sysctl -n "$key" 2>/dev/null || true)

        if [ "$key" = "net.ipv4.conf.all.rp_filter" ]; then
            if [ "$got" = "1" ] || [ "$got" = "2" ]; then
                ok "sysctl $key = $got" ""; continue
            fi
        elif [ "$got" = "$want" ]; then
            ok "sysctl $key = $got" ""; continue
        fi
        found=1
        block+=("$key = $want")
        conf="no"; sysctl_configured "$key" && conf="yes"
        bad "sysctl $key = ${got:-unset} (want $want)" \
            "apply the consolidated sysctl block below" \
            "current=${got:-unset} want=$want already_in_config=$conf"
    done

    if [ "$found" -eq 1 ]; then
        local body
        body=$(printf '%s\n' "${block[@]}")
        note "Persistent sysctl block - write these lines (each once) to /etc/sysctl.d/99-hardcheck.conf, then run 'sysctl --system' to apply without a reboot. Reboot only if a setting cannot be applied live:
$body"
    fi
}

# ---------------------------------------------------------------------------
# J. Hardware and boot security
# ---------------------------------------------------------------------------
check_secure_boot() {
    if [ -d /sys/firmware/efi ]; then
        if have mokutil; then
            local sb
            sb=$(mokutil --sb-state 2>/dev/null | awk '{print $2}' || true)
            case "$sb" in
                enabled) ok "Secure Boot enabled" "" ;;
                disabled) warn "Secure Boot disabled" "enable Secure Boot in firmware" "state=$sb" ;;
                *) unknown "Secure Boot state unknown (${sb:-unreadable})" "check with mokutil --sb-state" ;;
            esac
        else
            unknown "UEFI present but mokutil not installed" "install mokutil to check Secure Boot"
        fi
    else
        note "Legacy BIOS (Secure Boot not applicable)"
    fi
}

check_tpm() {
    if [ -d /sys/class/tpm ] && [ -n "$(ls -A /sys/class/tpm 2>/dev/null || true)" ]; then
        ok "TPM device present" ""
    elif [ -e /dev/tpm0 ]; then
        ok "TPM device present (/dev/tpm0)" ""
    else
        note "No TPM device detected"
    fi
}

check_virtualization() {
    local virt
    virt=$(systemd-detect-virt 2>/dev/null || true)
    if [ -z "$virt" ] && [ -r /proc/cpuinfo ]; then
        if grep -qi hypervisor /proc/cpuinfo 2>/dev/null; then virt="hypervisor"; fi
    fi
    if [ -n "$virt" ] && [ "$virt" != "none" ]; then
        note "Running in virtualization: $virt"
    else
        note "Bare metal (no virtualization detected)"
    fi
}

check_cpu_vulns() {
    local d=/sys/devices/system/cpu/vulnerabilities v f state vuln="" total=0
    [ -d "$d" ] || { unknown "CPU vulnerability info unavailable" "older kernel"; return; }
    for v in "$d"/*; do
        [ -f "$v" ] || continue
        f=$(basename "$v")
        state=$(tr -d '\n' < "$v" 2>/dev/null || true)
        total=$((total + 1))
        case "$state" in
            *"Vulnerable"*) vuln="${vuln}${f}:${state}; " ;;
        esac
    done
    if [ -n "$vuln" ]; then
        warn "CPU marked vulnerable: ${vuln}" "apply microcode and kernel updates" "vulnerabilities=$vuln"
    else
        ok "No CPU vulnerabilities marked 'Vulnerable' ($total checked)" ""
    fi
}

check_firmware() {
    local vendor="" ver=""
    if [ -r /sys/class/dmi/id/bios_vendor ]; then vendor=$(cat /sys/class/dmi/id/bios_vendor 2>/dev/null || true); fi
    if [ -r /sys/class/dmi/id/bios_version ]; then ver=$(cat /sys/class/dmi/id/bios_version 2>/dev/null || true); fi
    if [ -n "$vendor" ] || [ -n "$ver" ]; then
        note "Firmware: ${vendor:-unknown} ${ver:-unknown}"
    else
        unknown "Firmware information unavailable"
    fi
}

# ---------------------------------------------------------------------------
# K. Container security (Docker / Podman)
# ---------------------------------------------------------------------------
check_containers() {
    local engine=""
    if have docker; then engine="docker"; elif have podman; then engine="podman"; fi
    if [ -z "$engine" ]; then
        note "No container engine (Docker/Podman) detected"
        return
    fi
    note "Container engine: $engine"

    # Docker daemon socket exposure.
    if [ "$engine" = "docker" ] && [ -S /var/run/docker.sock ]; then
        local perms
        perms=$(stat -c '%a' /var/run/docker.sock 2>/dev/null || true)
        if [ -n "$perms" ] && [ "$perms" -gt 660 ]; then
            bad "Docker socket is world-accessible ($perms)" "chmod 660 /var/run/docker.sock" "mode=$perms"
        else
            ok "Docker socket permissions OK ($perms)" ""
        fi
    fi

    # Only docker has a stable inspect CLI here; podman mirrors it.
    local cid insp privileged=0 hostnet=0 root=0
    while IFS= read -r cid; do
        [ -n "$cid" ] || continue
        insp=$("$engine" inspect -f '{{.Name}} {{.HostConfig.Privileged}} {{.HostConfig.NetworkMode}} {{.Config.User}}' "$cid" 2>/dev/null || true)
        [ -n "$insp" ] || continue
        if printf '%s' "$insp" | grep -q 'true'; then privileged=1; fi
        if printf '%s' "$insp" | grep -qE 'host'; then hostnet=1; fi
        if printf '%s' "$insp" | awk '{print $4}' | grep -qE '^(root|0|)$'; then root=1; fi
    done < <("$engine" ps -q 2>/dev/null || true)

    if [ "$privileged" -eq 1 ]; then
        bad "Privileged containers running" "remove --privileged from containers" "engine=$engine"
    else
        ok "No privileged containers" ""
    fi
    if [ "$hostnet" -eq 1 ]; then
        warn "Containers using host network mode" "prefer bridge networks unless required" "engine=$engine"
    fi
    if [ "$root" -eq 1 ]; then
        warn "Containers running as root" "run containers as a non-root user" "engine=$engine"
    fi
}

# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------
run_syscheck() {
    CATEGORY="SYSTEM_SECURITY"; TARGET="local"
    section "SYSTEM CHECKS"

    # A. OS and kernel
    check_os_info
    check_hardware
    check_aslr
    check_kernel_hardening

    # B. SSH
    check_ssh_config

    # C. Firewall
    check_firewall

    # D. Users and accounts
    check_uid0
    check_duplicate_uids
    check_privileged_groups
    check_sudo_config
    check_password_policy
    check_locked_accounts
    check_inactive_accounts
    check_unexpected_shells
    check_users_no_password

    # E. Files and permissions
    check_sensitive_files
    check_ssh_private_keys
    check_suid_sgid
    check_world_writable_path
    check_world_writable_dirs
    check_writable_service_configs

    # F. Services and ports
    check_open_ports
    check_risky_services

    # G. Updates
    check_updates
    check_pending_reboot

    # H. Mandatory access control
    check_mac

    # I. Audit and logging
    check_auditd
    check_journald
    check_log_permissions
    check_log_rotation
    check_time_sync
    check_sysctl_hardening

    # J. Hardware and boot
    check_secure_boot
    check_tpm
    check_virtualization
    check_cpu_vulns
    check_firmware

    # K. Containers
    check_containers
}
