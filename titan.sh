#!/usr/bin/env bash
# =============================================================================
# TITAN NIX V2 - Linux Forensic Collector
# TITAN Suite - SOC/DFIR Evidence Collection
# Version: 2.0.0
# Compatibility: Debian/Ubuntu, RHEL/CentOS/Rocky, Alpine, Arch
# Run as ROOT for full artifact coverage
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

# ─── Globals ──────────────────────────────────────────────────────────────────
SCRIPT_VERSION="2.0.0"
START_TS=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
HOSTNAME_=$(hostname -s 2>/dev/null || hostname)
TIMESTAMP=$(date -u +"%Y%m%d_%H%M%S")
OUTPUT_DIR="/tmp/TITAN_NIX_${HOSTNAME_}_${TIMESTAMP}"
LOG_FILE="${OUTPUT_DIR}/titan_collection.log"
ERRORS=0
COLLECTED=0

# Colors
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; NC='\033[0m'; BOLD='\033[1m'

# ─── Helpers ──────────────────────────────────────────────────────────────────
log()  { echo -e "${CYAN}[$(date -u +%H:%M:%S)]${NC} $*" | tee -a "$LOG_FILE"; }
ok()   { echo -e "${GREEN}[OK]${NC} $*"   | tee -a "$LOG_FILE"; COLLECTED=$((COLLECTED+1)); }
warn() { echo -e "${YELLOW}[WARN]${NC} $*" | tee -a "$LOG_FILE"; }
err()  { echo -e "${RED}[ERR]${NC} $*"    | tee -a "$LOG_FILE"; ERRORS=$((ERRORS+1)); }

need_root() {
    if [[ $EUID -ne 0 ]]; then
        warn "Not running as root — some artifacts will be incomplete/missing"
    fi
}

cmd_exists() { command -v "$1" &>/dev/null; }

# Safe CSV writer: escape quotes, handle null
safe_csv() {
    # Usage: safe_csv "field1" "field2" ...
    local out=""
    for arg in "$@"; do
        local val="${arg//\"/\"\"}"  # escape double quotes
        out+="\"${val}\","
    done
    echo "${out%,}"
}

# Run command, capture output, return empty string on failure
try_cmd() { "$@" 2>/dev/null || true; }

# Collect a file safely
collect_file() {
    local src="$1" dst="$2"
    if [[ -f "$src" ]]; then
        cp "$src" "$dst" 2>/dev/null && ok "Copied: $src" || warn "Could not copy: $src"
    else
        warn "Not found: $src"
    fi
}

# SHA256 of a file
sha256_file() {
    if [[ -f "$1" ]]; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}' || echo "N/A"
    else
        echo "N/A"
    fi
}

# Detect distro family
detect_distro() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        DISTRO_ID="${ID:-unknown}"
        DISTRO_NAME="${PRETTY_NAME:-unknown}"
        DISTRO_VERSION="${VERSION_ID:-unknown}"
        DISTRO_FAMILY="unknown"
        case "$ID" in
            debian|ubuntu|linuxmint|kali|parrot) DISTRO_FAMILY="debian" ;;
            rhel|centos|fedora|rocky|almalinux|ol) DISTRO_FAMILY="rhel" ;;
            arch|manjaro|endeavouros) DISTRO_FAMILY="arch" ;;
            alpine) DISTRO_FAMILY="alpine" ;;
        esac
    else
        DISTRO_ID="unknown"; DISTRO_NAME="unknown"
        DISTRO_VERSION="unknown"; DISTRO_FAMILY="unknown"
    fi
}

# ─── Banner ───────────────────────────────────────────────────────────────────
print_banner() {
    echo -e "${BOLD}${CYAN}"
    cat << 'EOF'
  ████████╗██╗████████╗ █████╗ ███╗   ██╗
     ██╔══╝██║╚══██╔══╝██╔══██╗████╗  ██║
     ██║   ██║   ██║   ███████║██╔██╗ ██║
     ██║   ██║   ██║   ██╔══██║██║╚██╗██║
     ██║   ██║   ██║   ██║  ██║██║ ╚████║
     ╚═╝   ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═══╝
  NIX Forensic Collector V2 — SOC/DFIR Suite
EOF
    echo -e "${NC}"
    echo -e "  Host     : ${BOLD}${HOSTNAME_}${NC}"
    echo -e "  Started  : ${START_TS}"
    echo -e "  Output   : ${OUTPUT_DIR}"
    echo -e "  UID/EUID : $(id)"
    echo ""
}

# =============================================================================
# SECTION 1 — SYSTEM INFORMATION
# =============================================================================
collect_system() {
    log "=== [1/9] SYSTEM INFORMATION ==="
    local d="${OUTPUT_DIR}/01_system"
    mkdir -p "$d"

    # OS full info
    {
        echo "key,value"
        safe_csv "hostname" "${HOSTNAME_}"
        safe_csv "fqdn" "$(hostname -f 2>/dev/null || echo N/A)"
        safe_csv "os_name" "${DISTRO_NAME}"
        safe_csv "os_id" "${DISTRO_ID}"
        safe_csv "os_version" "${DISTRO_VERSION}"
        safe_csv "os_family" "${DISTRO_FAMILY}"
        safe_csv "kernel" "$(uname -r)"
        safe_csv "kernel_full" "$(uname -a)"
        safe_csv "architecture" "$(uname -m)"
        safe_csv "boot_time" "$(who -b 2>/dev/null | awk '{print $3,$4}' || uptime -s 2>/dev/null)"
        safe_csv "uptime" "$(uptime -p 2>/dev/null || uptime)"
        safe_csv "timezone" "$(timedatectl 2>/dev/null | grep 'Time zone' | awk '{print $3}' || cat /etc/timezone 2>/dev/null)"
        safe_csv "ntp_synced" "$(timedatectl 2>/dev/null | grep 'NTP synchronized' | awk '{print $3}')"
        safe_csv "collection_time" "${START_TS}"
        safe_csv "collector_version" "${SCRIPT_VERSION}"
    } > "${d}/os_info.csv"
    ok "os_info.csv"

    # CPU
    {
        echo "key,value"
        grep -E "^(model name|cpu cores|siblings|vendor_id|cpu MHz|cache size|flags)" /proc/cpuinfo 2>/dev/null \
            | head -40 | while IFS=: read -r k v; do
            safe_csv "$(echo "$k" | xargs)" "$(echo "$v" | xargs)"
        done
        safe_csv "physical_cores" "$(grep -c ^processor /proc/cpuinfo 2>/dev/null)"
    } > "${d}/cpu_info.csv"
    ok "cpu_info.csv"

    # Memory
    {
        echo "key,value"
        while IFS=: read -r k v; do
            safe_csv "$(echo "$k" | xargs)" "$(echo "$v" | xargs)"
        done < /proc/meminfo 2>/dev/null
    } > "${d}/memory_info.csv"
    ok "memory_info.csv"

    # Disks & mounts
    {
        echo "device,mountpoint,fstype,size,used,available,use_pct,options"
        df -hT 2>/dev/null | tail -n +2 | while read -r dev fstype size used avail pct mnt; do
            safe_csv "$dev" "$mnt" "$fstype" "$size" "$used" "$avail" "$pct" ""
        done
    } > "${d}/disk_usage.csv"
    ok "disk_usage.csv"

    # Mount points with options
    {
        echo "device,mountpoint,fstype,options"
        while IFS=' ' read -r dev mnt fstype opts _; do
            safe_csv "$dev" "$mnt" "$fstype" "$opts"
        done < /proc/mounts 2>/dev/null
    } > "${d}/mount_points.csv"
    ok "mount_points.csv"

    # Block devices
    if cmd_exists lsblk; then
        lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL,SERIAL,UUID,VENDOR -J 2>/dev/null \
            > "${d}/block_devices.json" && ok "block_devices.json" || warn "lsblk failed"
    fi

    # Kernel messages (last boot errors)
    dmesg 2>/dev/null | tail -500 > "${d}/dmesg_tail.txt" && ok "dmesg_tail.txt" || warn "dmesg unavailable"

    # Sysctl security params
    {
        echo "parameter,value"
        sysctl -a 2>/dev/null | grep -E \
            "(net\.ipv4\.ip_forward|net\.ipv4\.conf\.all\.(accept_redirects|send_redirects|rp_filter)|net\.ipv6\.conf\.all\.disable_ipv6|kernel\.randomize_va_space|kernel\.dmesg_restrict|kernel\.kptr_restrict|kernel\.perf_event_paranoid|kernel\.yama\.ptrace_scope|net\.core\.bpf_jit_enable|fs\.protected_hardlinks|fs\.protected_symlinks|kernel\.modules_disabled|vm\.mmap_min_addr)" \
            | while IFS='=' read -r k v; do
            safe_csv "$(echo "$k" | xargs)" "$(echo "$v" | xargs)"
        done
    } > "${d}/sysctl_security.csv"
    ok "sysctl_security.csv"

    # Kernel modules
    {
        echo "module,size,used_by,dependencies"
        lsmod 2>/dev/null | tail -n +2 | while read -r name size used deps; do
            safe_csv "$name" "$size" "$used" "${deps:-}"
        done
    } > "${d}/kernel_modules.csv"
    ok "kernel_modules.csv"

    # Loaded module details (suspicious: not signed, not from distro)
    {
        echo "module,filename,sig_key"
        while read -r mod _; do
            local info
            info=$(modinfo "$mod" 2>/dev/null)
            local fname sig
            fname=$(echo "$info" | grep ^filename | awk '{print $2}')
            sig=$(echo "$info" | grep ^sig_key | awk '{print $2}')
            safe_csv "$mod" "${fname:-N/A}" "${sig:-UNSIGNED}"
        done < <(lsmod 2>/dev/null | tail -n +2)
    } > "${d}/kernel_modules_details.csv"
    ok "kernel_modules_details.csv"

    # Environment variables (system-wide)
    try_cmd env > "${d}/env_system.txt" && ok "env_system.txt"
}

# =============================================================================
# SECTION 2 — NETWORK
# =============================================================================
collect_network() {
    log "=== [2/9] NETWORK ==="
    local d="${OUTPUT_DIR}/02_network"
    mkdir -p "$d"

    # TCP connections with process info
    {
        echo "local_address,local_port,remote_address,remote_port,state,pid,process_name"
        ss -tnp 2>/dev/null | tail -n +2 | while read -r state recv send local remote proc; do
            local laddr lport raddr rport pid pname
            laddr=$(echo "$local"  | rev | cut -d: -f2- | rev)
            lport=$(echo "$local"  | rev | cut -d: -f1 | rev)
            raddr=$(echo "$remote" | rev | cut -d: -f2- | rev)
            rport=$(echo "$remote" | rev | cut -d: -f1 | rev)
            pid=$(echo "$proc" | grep -oP 'pid=\K[0-9]+' || echo "N/A")
            pname=$(echo "$proc" | grep -oP 'users:\(\("\K[^"]+' || echo "N/A")
            safe_csv "$laddr" "$lport" "$raddr" "$rport" "$state" "$pid" "$pname"
        done
    } > "${d}/tcp_connections.csv"
    ok "tcp_connections.csv"

    # UDP listeners
    {
        echo "local_address,local_port,state,pid,process_name"
        ss -unp 2>/dev/null | tail -n +2 | while read -r state recv send local remote proc; do
            local laddr lport pid pname
            laddr=$(echo "$local" | rev | cut -d: -f2- | rev)
            lport=$(echo "$local" | rev | cut -d: -f1 | rev)
            pid=$(echo "$proc" | grep -oP 'pid=\K[0-9]+' || echo "N/A")
            pname=$(echo "$proc" | grep -oP 'users:\(\("\K[^"]+' || echo "N/A")
            safe_csv "$laddr" "$lport" "$state" "$pid" "$pname"
        done
    } > "${d}/udp_listeners.csv"
    ok "udp_listeners.csv"

    # Raw ss output for full details
    ss -tulpan 2>/dev/null > "${d}/ss_all.txt" && ok "ss_all.txt"

    # Listening services summary
    {
        echo "proto,local_address,port,pid,process"
        ss -tlnp 2>/dev/null | tail -n +2 | while read -r state recv send local remote proc; do
            local laddr lport pid pname
            laddr=$(echo "$local" | rev | cut -d: -f2- | rev)
            lport=$(echo "$local" | rev | cut -d: -f1 | rev)
            pid=$(echo "$proc" | grep -oP 'pid=\K[0-9]+' || echo "N/A")
            pname=$(echo "$proc" | grep -oP 'users:\(\("\K[^"]+' || echo "N/A")
            safe_csv "tcp" "$laddr" "$lport" "$pid" "$pname"
        done
        ss -ulnp 2>/dev/null | tail -n +2 | while read -r state recv send local remote proc; do
            local laddr lport pid pname
            laddr=$(echo "$local" | rev | cut -d: -f2- | rev)
            lport=$(echo "$local" | rev | cut -d: -f1 | rev)
            pid=$(echo "$proc" | grep -oP 'pid=\K[0-9]+' || echo "N/A")
            pname=$(echo "$proc" | grep -oP 'users:\(\("\K[^"]+' || echo "N/A")
            safe_csv "udp" "$laddr" "$lport" "$pid" "$pname"
        done
    } > "${d}/listening_services.csv"
    ok "listening_services.csv"

    # ARP cache
    {
        echo "ip_address,mac_address,interface,flags,type"
        arp -an 2>/dev/null | while read -r host ip hw mac flags iface; do
            local clean_ip
            clean_ip=$(echo "$ip" | tr -d '()')
            safe_csv "$clean_ip" "${mac:-N/A}" "${iface:-N/A}" "${flags:-N/A}" "${hw:-N/A}"
        done
    } > "${d}/arp_cache.csv"
    ok "arp_cache.csv"

    # Routing table
    {
        echo "destination,gateway,genmask,flags,metric,interface"
        route -n 2>/dev/null | tail -n +3 | while read -r dst gw mask flags metric ref use iface; do
            safe_csv "$dst" "$gw" "$mask" "$flags" "$metric" "$iface"
        done
    } > "${d}/routes.csv"
    ok "routes.csv"
    ip route show 2>/dev/null > "${d}/ip_routes_full.txt" && ok "ip_routes_full.txt"

    # Network interfaces
    {
        echo "interface,mac_address,ip_address,prefix,state,mtu"
        ip -o addr show 2>/dev/null | while read -r idx iface proto addr bcast; do
            local mac state mtu ip_addr prefix
            mac=$(ip link show "$iface" 2>/dev/null | grep -oP 'link/ether \K[^ ]+' || echo "N/A")
            state=$(ip link show "$iface" 2>/dev/null | grep -oP 'state \K\S+' || echo "N/A")
            mtu=$(ip link show "$iface" 2>/dev/null | grep -oP 'mtu \K[0-9]+' || echo "N/A")
            ip_addr=$(echo "$addr" | cut -d/ -f1)
            prefix=$(echo "$addr" | cut -d/ -f2)
            safe_csv "$iface" "$mac" "$ip_addr" "$prefix" "$state" "$mtu"
        done
    } > "${d}/interfaces.csv"
    ok "interfaces.csv"

    # DNS configuration
    collect_file /etc/resolv.conf "${d}/resolv.conf"
    collect_file /etc/hosts "${d}/hosts_file.txt"
    collect_file /etc/nsswitch.conf "${d}/nsswitch.conf"

    # iptables rules (all tables)
    if cmd_exists iptables; then
        for table in filter nat mangle raw; do
            iptables -t "$table" -L -n -v --line-numbers 2>/dev/null \
                > "${d}/iptables_${table}.txt" && ok "iptables_${table}.txt" || warn "iptables $table failed"
        done
        iptables-save 2>/dev/null > "${d}/iptables_save.txt" && ok "iptables_save.txt"
    else
        warn "iptables not found"
    fi

    # ip6tables
    if cmd_exists ip6tables; then
        ip6tables -L -n -v 2>/dev/null > "${d}/ip6tables_filter.txt" && ok "ip6tables_filter.txt"
    fi

    # nftables
    if cmd_exists nft; then
        nft list ruleset 2>/dev/null > "${d}/nftables_ruleset.txt" && ok "nftables_ruleset.txt"
    fi

    # firewalld
    if cmd_exists firewall-cmd; then
        firewall-cmd --list-all-zones 2>/dev/null > "${d}/firewalld_zones.txt" && ok "firewalld_zones.txt"
    fi

    # lsof network connections
    if cmd_exists lsof; then
        lsof -i -nP 2>/dev/null > "${d}/lsof_network.txt" && ok "lsof_network.txt"
    fi

    # Network namespaces
    ip netns list 2>/dev/null > "${d}/network_namespaces.txt" && ok "network_namespaces.txt"

    # Wireless
    if cmd_exists iwconfig; then
        iwconfig 2>/dev/null > "${d}/wifi_interfaces.txt" && ok "wifi_interfaces.txt"
    fi
    if [[ -d /etc/NetworkManager/system-connections ]]; then
        ls -la /etc/NetworkManager/system-connections/ > "${d}/nm_connections_list.txt" && ok "nm_connections_list.txt"
        # Copy configs (contain PSK in cleartext)
        mkdir -p "${d}/nm_connections"
        cp /etc/NetworkManager/system-connections/*.nmconnection "${d}/nm_connections/" 2>/dev/null || true
    fi
}

# =============================================================================
# SECTION 3 — PROCESSES
# =============================================================================
collect_processes() {
    log "=== [3/9] PROCESSES ==="
    local d="${OUTPUT_DIR}/03_processes"
    mkdir -p "$d"

    # Full process list
    {
        echo "pid,ppid,user,cpu_pct,mem_pct,vsz_kb,rss_kb,tty,stat,start_time,command"
        ps auxww --no-header 2>/dev/null | while read -r user pid cpu mem vsz rss tty stat start _ cmd; do
            # Get PPID
            local ppid
            ppid=$(awk '/^PPid:/{print $2}' /proc/"$pid"/status 2>/dev/null || echo "N/A")
            safe_csv "$pid" "$ppid" "$user" "$cpu" "$mem" "$vsz" "$rss" "$tty" "$stat" "$start" "$cmd"
        done
    } > "${d}/processes.csv"
    ok "processes.csv"

    # Process tree
    if cmd_exists pstree; then
        pstree -p -a -u 2>/dev/null > "${d}/process_tree.txt" && ok "process_tree.txt"
    fi

    # Processes running from suspicious locations
    {
        echo "pid,user,exe_path,cmdline"
        for pid in /proc/[0-9]*/; do
            pid_num=$(basename "$pid")
            exe=$(readlink "${pid}exe" 2>/dev/null || echo "N/A")
            user=$(awk '/^Uid:/{print $2}' "${pid}status" 2>/dev/null | xargs getent passwd 2>/dev/null | cut -d: -f1 || echo "N/A")
            cmdline=$(tr '\0' ' ' < "${pid}cmdline" 2>/dev/null || echo "N/A")
            if echo "$exe" | grep -qE "^(/tmp|/dev/shm|/run/shm|/var/tmp|/dev/mqueue|\.\.)" 2>/dev/null; then
                safe_csv "$pid_num" "$user" "$exe" "$cmdline"
            fi
        done
    } > "${d}/suspicious_process_locations.csv"
    ok "suspicious_process_locations.csv"

    # Processes with deleted executables (possible fileless malware)
    {
        echo "pid,user,exe_path,cmdline"
        for pid in /proc/[0-9]*/; do
            pid_num=$(basename "$pid")
            exe=$(readlink "${pid}exe" 2>/dev/null || continue)
            if echo "$exe" | grep -q "(deleted)"; then
                user=$(awk '/^Uid:/{print $2}' "${pid}status" 2>/dev/null | xargs getent passwd 2>/dev/null | cut -d: -f1 || echo "N/A")
                cmdline=$(tr '\0' ' ' < "${pid}cmdline" 2>/dev/null || echo "N/A")
                safe_csv "$pid_num" "$user" "$exe" "$cmdline"
            fi
        done
    } > "${d}/deleted_exe_processes.csv"
    ok "deleted_exe_processes.csv"

    # Open files (lsof)
    if cmd_exists lsof; then
        lsof -nP 2>/dev/null > "${d}/lsof_all.txt" && ok "lsof_all.txt"
        # Files opened from /tmp or /dev/shm
        lsof -nP 2>/dev/null | grep -E "(/tmp|/dev/shm|/run/shm)" \
            > "${d}/lsof_suspicious_files.txt" && ok "lsof_suspicious_files.txt"
    fi

    # /proc/<pid>/maps for all processes (memory maps — detect injected libs)
    {
        echo "pid,exe,mapped_region,perms,path"
        for pid in /proc/[0-9]*/; do
            pid_num=$(basename "$pid")
            exe=$(readlink "${pid}exe" 2>/dev/null || echo "N/A")
            grep -E "^[0-9a-f]" "${pid}maps" 2>/dev/null | while read -r addr perms off dev inode path; do
                if echo "$path" | grep -qE "(/tmp|/dev/shm|\.so.*deleted)" 2>/dev/null; then
                    safe_csv "$pid_num" "$exe" "$addr" "$perms" "${path:-anon}"
                fi
            done
        done
    } > "${d}/suspicious_memory_maps.csv"
    ok "suspicious_memory_maps.csv"
}

# =============================================================================
# SECTION 4 — PERSISTENCE & SECURITY
# =============================================================================
collect_persistence() {
    log "=== [4/9] PERSISTENCE & SECURITY ==="
    local d="${OUTPUT_DIR}/04_persistence"
    mkdir -p "$d"

    # ── Crontabs ──────────────────────────────────────────────────────────────
    {
        echo "source,user,schedule,command"
        # System crontabs
        for f in /etc/crontab /etc/cron.d/*; do
            [[ -f "$f" ]] || continue
            grep -v "^#" "$f" 2>/dev/null | grep -v "^$" | while read -r min hr dom mon dow user cmd; do
                safe_csv "$f" "${user:-system}" "${min} ${hr} ${dom} ${mon} ${dow}" "$cmd"
            done
        done
        # Cron directories
        for crondir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
            [[ -d "$crondir" ]] || continue
            for f in "$crondir"/*; do
                [[ -f "$f" ]] && safe_csv "$crondir" "root" "$(basename "$crondir")" "$f"
            done
        done
        # Per-user crontabs
        for user in $(cut -d: -f1 /etc/passwd 2>/dev/null); do
            crontab -u "$user" -l 2>/dev/null | grep -v "^#" | grep -v "^$" | while read -r line; do
                safe_csv "crontab -u $user" "$user" "" "$line"
            done
        done
    } > "${d}/crontabs.csv"
    ok "crontabs.csv"

    # ── Systemd ───────────────────────────────────────────────────────────────
    if cmd_exists systemctl; then
        {
            echo "unit,load,active,sub,description,unit_file_path"
            systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null | \
                while read -r unit load active sub desc; do
                local fpath
                fpath=$(systemctl show "$unit" -p FragmentPath 2>/dev/null | cut -d= -f2)
                safe_csv "$unit" "$load" "$active" "$sub" "$desc" "$fpath"
            done
        } > "${d}/systemd_services.csv"
        ok "systemd_services.csv"

        {
            echo "unit,load,active,sub,description,next_trigger"
            systemctl list-timers --all --no-pager --no-legend 2>/dev/null | \
                while read -r next_left next_tstamp last_left last_tstamp unit activates; do
                safe_csv "$unit" "" "active" "" "$activates" "$next_tstamp"
            done
        } > "${d}/systemd_timers.csv"
        ok "systemd_timers.csv"

        # Enabled systemd units (persistence)
        {
            echo "unit,state,preset"
            systemctl list-unit-files --no-pager --no-legend 2>/dev/null | \
                while read -r unit state preset; do
                safe_csv "$unit" "$state" "${preset:-}"
            done
        } > "${d}/systemd_enabled_units.csv"
        ok "systemd_enabled_units.csv"

        # Failed units
        systemctl --failed --no-pager 2>/dev/null > "${d}/systemd_failed.txt" && ok "systemd_failed.txt"
    fi

    # ── Startup Scripts ───────────────────────────────────────────────────────
    {
        echo "file,type,owner,permissions,size"
        for f in /etc/rc.local /etc/rc.d/* /etc/init.d/* /etc/profile /etc/profile.d/*.sh \
                  /etc/environment /etc/bash.bashrc /etc/bashrc; do
            [[ -f "$f" ]] || continue
            local owner perms size
            owner=$(stat -c '%U' "$f" 2>/dev/null || echo "N/A")
            perms=$(stat -c '%a' "$f" 2>/dev/null || echo "N/A")
            size=$(stat -c '%s' "$f" 2>/dev/null || echo "N/A")
            safe_csv "$f" "startup_script" "$owner" "$perms" "$size"
        done
    } > "${d}/startup_scripts.csv"
    ok "startup_scripts.csv"

    # ── at jobs ───────────────────────────────────────────────────────────────
    if cmd_exists atq; then
        atq 2>/dev/null > "${d}/at_jobs.txt" && ok "at_jobs.txt"
    fi

    # ── SUID/SGID binaries ────────────────────────────────────────────────────
    {
        echo "path,permissions,owner,group,size,sha256"
        find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | while read -r f; do
            local owner grp perm size hash
            owner=$(stat -c '%U' "$f" 2>/dev/null || echo "N/A")
            grp=$(stat -c '%G' "$f" 2>/dev/null || echo "N/A")
            perm=$(stat -c '%a' "$f" 2>/dev/null || echo "N/A")
            size=$(stat -c '%s' "$f" 2>/dev/null || echo "N/A")
            hash=$(sha256_file "$f")
            safe_csv "$f" "$perm" "$owner" "$grp" "$size" "$hash"
        done
    } > "${d}/suid_sgid_binaries.csv"
    ok "suid_sgid_binaries.csv"

    # ── Capabilities ──────────────────────────────────────────────────────────
    if cmd_exists getcap; then
        getcap -r / 2>/dev/null > "${d}/capabilities.txt" && ok "capabilities.txt"
        {
            echo "file,capabilities"
            getcap -r / 2>/dev/null | while read -r f cap; do
                safe_csv "$f" "$cap"
            done
        } > "${d}/capabilities.csv"
        ok "capabilities.csv"
    fi

    # ── sudoers ───────────────────────────────────────────────────────────────
    collect_file /etc/sudoers "${d}/sudoers"
    if [[ -d /etc/sudoers.d ]]; then
        mkdir -p "${d}/sudoers.d"
        cp /etc/sudoers.d/* "${d}/sudoers.d/" 2>/dev/null || true
        ok "sudoers.d"
    fi

    # ── PAM ───────────────────────────────────────────────────────────────────
    mkdir -p "${d}/pam_config"
    cp /etc/pam.d/* "${d}/pam_config/" 2>/dev/null || warn "PAM config copy failed"
    ok "pam_config"
    collect_file /etc/pam.conf "${d}/pam.conf"

    # ── SSH config ────────────────────────────────────────────────────────────
    collect_file /etc/ssh/sshd_config "${d}/sshd_config"
    collect_file /etc/ssh/ssh_config "${d}/ssh_client_config"
    if [[ -d /etc/ssh ]]; then
        ls -la /etc/ssh/ > "${d}/ssh_dir_listing.txt" && ok "ssh_dir_listing.txt"
    fi

    # Hosts allow/deny
    collect_file /etc/hosts.allow "${d}/hosts_allow"
    collect_file /etc/hosts.deny "${d}/hosts_deny"

    # ── LD_PRELOAD / dynamic linker hijacking ─────────────────────────────────
    {
        echo "source,value"
        [[ -f /etc/ld.so.preload ]] && safe_csv "/etc/ld.so.preload" "$(cat /etc/ld.so.preload 2>/dev/null)"
        [[ -f /etc/ld.so.conf ]] && safe_csv "/etc/ld.so.conf" "$(cat /etc/ld.so.conf 2>/dev/null)"
        for conf in /etc/ld.so.conf.d/*.conf; do
            [[ -f "$conf" ]] && safe_csv "$conf" "$(cat "$conf" 2>/dev/null)"
        done
    } > "${d}/ld_preload_config.csv"
    ok "ld_preload_config.csv"

    # ── /etc/profile.d scripts (code injection point) ─────────────────────────
    if [[ -d /etc/profile.d ]]; then
        cp -r /etc/profile.d "${d}/profile_d" 2>/dev/null && ok "profile_d"
    fi

    # ── Docker/container activity ─────────────────────────────────────────────
    if cmd_exists docker; then
        docker ps -a --format "table {{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}\t{{.CreatedAt}}" \
            2>/dev/null > "${d}/docker_containers.txt" && ok "docker_containers.txt"
        docker images --format "table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.CreatedAt}}\t{{.Size}}" \
            2>/dev/null > "${d}/docker_images.txt" && ok "docker_images.txt"
        docker network ls 2>/dev/null > "${d}/docker_networks.txt" && ok "docker_networks.txt"
        docker volume ls 2>/dev/null > "${d}/docker_volumes.txt" && ok "docker_volumes.txt"
    fi

    # ── Kubernetes ────────────────────────────────────────────────────────────
    if cmd_exists kubectl; then
        kubectl get pods --all-namespaces 2>/dev/null > "${d}/k8s_pods.txt" && ok "k8s_pods.txt"
    fi

    # ── Rootkit indicators ────────────────────────────────────────────────────
    if cmd_exists chkrootkit; then
        chkrootkit 2>/dev/null > "${d}/chkrootkit_output.txt" && ok "chkrootkit_output.txt"
    fi
    if cmd_exists rkhunter; then
        rkhunter --check --skip-keypress --quiet 2>/dev/null \
            > "${d}/rkhunter_output.txt" && ok "rkhunter_output.txt"
    fi
}

# =============================================================================
# SECTION 5 — USERS & AUTHENTICATION
# =============================================================================
collect_users() {
    log "=== [5/9] USERS & AUTHENTICATION ==="
    local d="${OUTPUT_DIR}/05_users"
    mkdir -p "$d"

    # /etc/passwd, shadow, group
    collect_file /etc/passwd "${d}/passwd"
    collect_file /etc/shadow "${d}/shadow"
    collect_file /etc/group  "${d}/group"
    collect_file /etc/gshadow "${d}/gshadow"

    # Users with shell (real users)
    {
        echo "username,uid,gid,home,shell,last_login"
        grep -v "nologin\|false\|sync\|shutdown\|halt" /etc/passwd 2>/dev/null | while IFS=: read -r user _ uid gid _ home shell; do
            local last
            last=$(lastlog -u "$user" 2>/dev/null | tail -1 | awk '{print $4,$5,$6,$7,$8}' || echo "N/A")
            safe_csv "$user" "$uid" "$gid" "$home" "$shell" "$last"
        done
    } > "${d}/users_with_shell.csv"
    ok "users_with_shell.csv"

    # Users with UID 0 (root equivalents)
    {
        echo "username,uid,gid,home,shell"
        awk -F: '$3==0 {print}' /etc/passwd 2>/dev/null | while IFS=: read -r user _ uid gid _ home shell; do
            safe_csv "$user" "$uid" "$gid" "$home" "$shell"
        done
    } > "${d}/uid0_users.csv"
    ok "uid0_users.csv"

    # Login history (successful)
    last -w -F 2>/dev/null > "${d}/login_history_success.txt" && ok "login_history_success.txt"

    # Login history (failed)
    lastb -w -F 2>/dev/null > "${d}/login_history_failed.txt" && ok "login_history_failed.txt" || \
        warn "lastb failed (btmp might not exist or permission denied)"

    # lastlog
    lastlog 2>/dev/null > "${d}/lastlog.txt" && ok "lastlog.txt"

    # /var/log/wtmp and btmp (raw copy for parser)
    collect_file /var/log/wtmp  "${d}/wtmp"
    collect_file /var/log/btmp  "${d}/btmp"
    collect_file /var/log/lastlog "${d}/lastlog_raw"

    # Currently logged in users
    {
        echo "user,tty,from,login_time,idle,what"
        w -h 2>/dev/null | while read -r user tty from login idle jcpu pcpu what; do
            safe_csv "$user" "$tty" "$from" "$login" "$idle" "$what"
        done
    } > "${d}/active_sessions.csv"
    ok "active_sessions.csv"

    # Shell histories per user
    mkdir -p "${d}/shell_histories"
    while IFS=: read -r user _ uid gid _ home _; do
        [[ -d "$home" ]] || continue
        for hist in .bash_history .zsh_history .fish_history .sh_history .python_history .mysql_history; do
            if [[ -f "${home}/${hist}" ]]; then
                cp "${home}/${hist}" "${d}/shell_histories/${user}_${hist}" 2>/dev/null \
                    && ok "Shell history: ${user}/${hist}"
            fi
        done
    done < /etc/passwd 2>/dev/null
    ok "shell_histories (directory)"

    # SSH authorized_keys and known_hosts per user
    mkdir -p "${d}/ssh_keys"
    while IFS=: read -r user _ uid gid _ home _; do
        [[ -d "${home}/.ssh" ]] || continue
        for keyfile in authorized_keys authorized_keys2 known_hosts id_rsa id_rsa.pub id_ed25519 id_ed25519.pub; do
            if [[ -f "${home}/.ssh/${keyfile}" ]]; then
                cp "${home}/.ssh/${keyfile}" "${d}/ssh_keys/${user}_${keyfile}" 2>/dev/null \
                    && ok "SSH key: ${user}/${keyfile}"
            fi
        done
    done < /etc/passwd 2>/dev/null
    ok "ssh_keys (directory)"

    # Global SSH authorized_keys (check for unexpected entries)
    {
        echo "user,home,authorized_key_entry"
        while IFS=: read -r user _ uid gid _ home _; do
            local akfile="${home}/.ssh/authorized_keys"
            [[ -f "$akfile" ]] || continue
            grep -v "^#" "$akfile" 2>/dev/null | grep -v "^$" | while read -r key; do
                safe_csv "$user" "$home" "$key"
            done
        done < /etc/passwd 2>/dev/null
    } > "${d}/all_authorized_keys.csv"
    ok "all_authorized_keys.csv"

    # Sudo group members
    {
        echo "group,members"
        for grp in sudo wheel admin; do
            members=$(getent group "$grp" 2>/dev/null | cut -d: -f4)
            [[ -n "$members" ]] && safe_csv "$grp" "$members"
        done
    } > "${d}/sudo_group_members.csv"
    ok "sudo_group_members.csv"

    # Recent privilege escalation (sudo logs)
    if [[ -f /var/log/auth.log ]]; then
        grep "sudo" /var/log/auth.log 2>/dev/null | tail -500 > "${d}/sudo_log_tail.txt" && ok "sudo_log_tail.txt"
    elif [[ -f /var/log/secure ]]; then
        grep "sudo" /var/log/secure 2>/dev/null | tail -500 > "${d}/sudo_log_tail.txt" && ok "sudo_log_tail.txt"
    fi
}

# =============================================================================
# SECTION 6 — FILE SYSTEM FORENSICS
# =============================================================================
collect_filesystem() {
    log "=== [6/9] FILE SYSTEM FORENSICS ==="
    local d="${OUTPUT_DIR}/06_filesystem"
    mkdir -p "$d"

    # Recently modified files in sensitive directories (last 7 days)
    {
        echo "path,size_bytes,owner,permissions,modified_time,sha256"
        find /etc /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /lib /lib64 \
            -xdev -newer /proc/1 -type f 2>/dev/null | head -200 | while read -r f; do
            local size owner perm mtime hash
            size=$(stat -c '%s' "$f" 2>/dev/null || echo "N/A")
            owner=$(stat -c '%U' "$f" 2>/dev/null || echo "N/A")
            perm=$(stat -c '%a' "$f" 2>/dev/null || echo "N/A")
            mtime=$(stat -c '%y' "$f" 2>/dev/null || echo "N/A")
            hash=$(sha256_file "$f")
            safe_csv "$f" "$size" "$owner" "$perm" "$mtime" "$hash"
        done
    } > "${d}/recently_modified_system_files.csv"
    ok "recently_modified_system_files.csv"

    # /tmp contents
    {
        echo "path,type,size_bytes,owner,permissions,modified,sha256"
        find /tmp /var/tmp /dev/shm -maxdepth 3 2>/dev/null | while read -r f; do
            local ftype size owner perm mtime hash
            ftype=$(stat -c '%F' "$f" 2>/dev/null || echo "N/A")
            size=$(stat -c '%s' "$f" 2>/dev/null || echo "N/A")
            owner=$(stat -c '%U' "$f" 2>/dev/null || echo "N/A")
            perm=$(stat -c '%a' "$f" 2>/dev/null || echo "N/A")
            mtime=$(stat -c '%y' "$f" 2>/dev/null || echo "N/A")
            hash=$(sha256_file "$f")
            safe_csv "$f" "$ftype" "$size" "$owner" "$perm" "$mtime" "$hash"
        done
    } > "${d}/tmp_contents.csv"
    ok "tmp_contents.csv"

    # World-writable files/dirs (outside /tmp)
    {
        echo "path,type,owner,permissions"
        find / -xdev -not -path "/tmp/*" -not -path "/proc/*" -not -path "/sys/*" \
            \( -perm -o+w \) 2>/dev/null | head -200 | while read -r f; do
            local ftype owner perm
            ftype=$(stat -c '%F' "$f" 2>/dev/null || echo "N/A")
            owner=$(stat -c '%U' "$f" 2>/dev/null || echo "N/A")
            perm=$(stat -c '%a' "$f" 2>/dev/null || echo "N/A")
            safe_csv "$f" "$ftype" "$owner" "$perm"
        done
    } > "${d}/world_writable.csv"
    ok "world_writable.csv"

    # Hidden files in home directories
    {
        echo "path,owner,size_bytes,modified"
        find /home /root -maxdepth 3 -name ".*" -not -name ".." 2>/dev/null | while read -r f; do
            local owner size mtime
            owner=$(stat -c '%U' "$f" 2>/dev/null || echo "N/A")
            size=$(stat -c '%s' "$f" 2>/dev/null || echo "N/A")
            mtime=$(stat -c '%y' "$f" 2>/dev/null || echo "N/A")
            safe_csv "$f" "$owner" "$size" "$mtime"
        done
    } > "${d}/hidden_home_files.csv"
    ok "hidden_home_files.csv"

    # Git repositories (potential data exfil or malicious code)
    {
        echo "path,remote_url,last_commit"
        find / -xdev -name ".git" -type d 2>/dev/null | head -50 | while read -r gitdir; do
            local repodir remote commit
            repodir=$(dirname "$gitdir")
            remote=$(git -C "$repodir" remote get-url origin 2>/dev/null || echo "N/A")
            commit=$(git -C "$repodir" log -1 --format="%H %ai %s" 2>/dev/null || echo "N/A")
            safe_csv "$repodir" "$remote" "$commit"
        done
    } > "${d}/git_repositories.csv"
    ok "git_repositories.csv"

    # ~/.gitconfig per user
    mkdir -p "${d}/git_configs"
    while IFS=: read -r user _ _ _ _ home _; do
        [[ -f "${home}/.gitconfig" ]] && \
            cp "${home}/.gitconfig" "${d}/git_configs/${user}_gitconfig" 2>/dev/null
    done < /etc/passwd 2>/dev/null
    ok "git_configs (directory)"

    # Package manager history (install/remove timeline)
    for pkglog in /var/log/dpkg.log /var/log/apt/history.log /var/log/yum.log \
                  /var/log/dnf.log /var/log/pacman.log; do
        [[ -f "$pkglog" ]] && \
            cp "$pkglog" "${d}/$(basename "$pkglog")" 2>/dev/null && ok "$(basename "$pkglog")"
    done
}

# =============================================================================
# SECTION 7 — HASHES & BINARY INTEGRITY
# =============================================================================
collect_hashes() {
    log "=== [7/9] BINARY HASHES ==="
    local d="${OUTPUT_DIR}/07_hashes"
    mkdir -p "$d"

    # System binary integrity
    {
        echo "binary,path,sha256,md5,size_bytes,owner,permissions,modified"
        for bin in ls ps ss netstat ss cat bash sh zsh find grep awk sed cut sort \
                   curl wget nc ncat socat python3 python perl ruby php \
                   sudo su passwd chpasswd useradd usermod userdel groupadd \
                   crontab at cron sshd ssh scp sftp rsync \
                   dd tar gzip zip openssl base64 \
                   iptables ip nft route ifconfig tcpdump strace ltrace \
                   systemctl service journalctl; do
            local bpath
            bpath=$(command -v "$bin" 2>/dev/null) || continue
            [[ -f "$bpath" ]] || continue
            local sha md5 size owner perm mtime
            sha=$(sha256sum "$bpath" 2>/dev/null | awk '{print $1}' || echo "N/A")
            md5=$(md5sum "$bpath" 2>/dev/null | awk '{print $1}' || echo "N/A")
            size=$(stat -c '%s' "$bpath" 2>/dev/null || echo "N/A")
            owner=$(stat -c '%U' "$bpath" 2>/dev/null || echo "N/A")
            perm=$(stat -c '%a' "$bpath" 2>/dev/null || echo "N/A")
            mtime=$(stat -c '%y' "$bpath" 2>/dev/null || echo "N/A")
            safe_csv "$bin" "$bpath" "$sha" "$md5" "$size" "$owner" "$perm" "$mtime"
        done
    } > "${d}/system_binaries.csv"
    ok "system_binaries.csv"

    # Executables in /tmp, /dev/shm, /var/tmp
    {
        echo "path,sha256,md5,size_bytes,owner,permissions,modified"
        find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null | while read -r f; do
            local sha md5 size owner perm mtime
            sha=$(sha256sum "$f" 2>/dev/null | awk '{print $1}' || echo "N/A")
            md5=$(md5sum "$f" 2>/dev/null | awk '{print $1}' || echo "N/A")
            size=$(stat -c '%s' "$f" 2>/dev/null || echo "N/A")
            owner=$(stat -c '%U' "$f" 2>/dev/null || echo "N/A")
            perm=$(stat -c '%a' "$f" 2>/dev/null || echo "N/A")
            mtime=$(stat -c '%y' "$f" 2>/dev/null || echo "N/A")
            safe_csv "$f" "$sha" "$md5" "$size" "$owner" "$perm" "$mtime"
        done
    } > "${d}/temp_executables.csv"
    ok "temp_executables.csv"

    # Recently installed/modified executables in user home
    {
        echo "path,sha256,owner,permissions,modified"
        find /home /root -type f -executable -newer /proc/1 2>/dev/null | head -100 | while read -r f; do
            local sha owner perm mtime
            sha=$(sha256sum "$f" 2>/dev/null | awk '{print $1}' || echo "N/A")
            owner=$(stat -c '%U' "$f" 2>/dev/null || echo "N/A")
            perm=$(stat -c '%a' "$f" 2>/dev/null || echo "N/A")
            mtime=$(stat -c '%y' "$f" 2>/dev/null || echo "N/A")
            safe_csv "$f" "$sha" "$owner" "$perm" "$mtime"
        done
    } > "${d}/recent_user_executables.csv"
    ok "recent_user_executables.csv"

    # Verify package integrity (debsums/rpm -V)
    if cmd_exists debsums; then
        debsums -c 2>/dev/null > "${d}/debsums_modified.txt" && ok "debsums_modified.txt"
    fi
    if cmd_exists rpm; then
        rpm -Va 2>/dev/null > "${d}/rpm_verify.txt" && ok "rpm_verify.txt"
    fi
}

# =============================================================================
# SECTION 8 — LOGS
# =============================================================================
collect_logs() {
    log "=== [8/9] LOGS ==="
    local d="${OUTPUT_DIR}/08_logs"
    mkdir -p "$d"

    # Auth logs (SSH, sudo, su, PAM)
    for f in /var/log/auth.log /var/log/auth.log.1 /var/log/secure /var/log/secure.1; do
        [[ -f "$f" ]] && cp "$f" "${d}/$(basename "$f")" 2>/dev/null && ok "$(basename "$f")"
    done

    # System logs
    for f in /var/log/syslog /var/log/syslog.1 /var/log/messages /var/log/messages.1 \
              /var/log/kern.log /var/log/kern.log.1 /var/log/dmesg; do
        [[ -f "$f" ]] && cp "$f" "${d}/$(basename "$f")" 2>/dev/null && ok "$(basename "$f")"
    done

    # Cron logs
    for f in /var/log/cron /var/log/cron.log; do
        [[ -f "$f" ]] && cp "$f" "${d}/$(basename "$f")" 2>/dev/null && ok "$(basename "$f")"
    done

    # Audit log
    for f in /var/log/audit/audit.log /var/log/audit/audit.log.1; do
        [[ -f "$f" ]] && cp "$f" "${d}/$(basename "$f")" 2>/dev/null && ok "$(basename "$f")"
    done

    # App/web server logs
    for f in /var/log/apache2/access.log /var/log/apache2/error.log \
              /var/log/nginx/access.log /var/log/nginx/error.log; do
        [[ -f "$f" ]] && cp "$f" "${d}/$(basename "$f")" 2>/dev/null && ok "$(basename "$f")"
    done

    # journald exports (last 7 days)
    if cmd_exists journalctl; then
        journalctl --since "7 days ago" --no-pager -o short-precise 2>/dev/null \
            > "${d}/journalctl_7d.txt" && ok "journalctl_7d.txt"
        journalctl -p err --since "7 days ago" --no-pager 2>/dev/null \
            > "${d}/journalctl_errors.txt" && ok "journalctl_errors.txt"
        journalctl _COMM=sshd --since "7 days ago" --no-pager 2>/dev/null \
            > "${d}/journalctl_sshd.txt" && ok "journalctl_sshd.txt"
        journalctl _COMM=sudo --since "7 days ago" --no-pager 2>/dev/null \
            > "${d}/journalctl_sudo.txt" && ok "journalctl_sudo.txt"
    fi

    # Extract key security events
    {
        echo "timestamp,type,user,source_ip,detail"
        # SSH accepted
        grep -hE "Accepted (password|publickey)" "${d}/auth.log" "${d}/secure" "${d}/journalctl_sshd.txt" 2>/dev/null | \
            while read -r line; do safe_csv "" "SSH_LOGIN_SUCCESS" "" "" "$line"; done
        # SSH failed
        grep -hE "Failed (password|publickey)|Invalid user" "${d}/auth.log" "${d}/secure" "${d}/journalctl_sshd.txt" 2>/dev/null | \
            while read -r line; do safe_csv "" "SSH_LOGIN_FAILED" "" "" "$line"; done
        # sudo
        grep -hE "sudo.*COMMAND" "${d}/auth.log" "${d}/secure" "${d}/sudo_log_tail.txt" 2>/dev/null | \
            while read -r line; do safe_csv "" "SUDO_COMMAND" "" "" "$line"; done
        # su
        grep -hE "su\[|su:" "${d}/auth.log" "${d}/secure" 2>/dev/null | \
            while read -r line; do safe_csv "" "SU_COMMAND" "" "" "$line"; done
    } > "${d}/security_critical_events.csv"
    ok "security_critical_events.csv"

    # Bruteforce detection (IPs with >10 failed SSH)
    {
        echo "ip_address,failed_count"
        grep -hE "Failed|Invalid user" "${d}/auth.log" "${d}/secure" 2>/dev/null | \
            grep -oE "[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}" | \
            sort | uniq -c | sort -rn | awk '$1>10 {print $2","$1}' | \
            while IFS=, read -r ip cnt; do safe_csv "$ip" "$cnt"; done
    } > "${d}/brute_force_ips.csv"
    ok "brute_force_ips.csv"
}

# =============================================================================
# SECTION 9 — INSTALLED SOFTWARE
# =============================================================================
collect_software() {
    log "=== [9/9] INSTALLED SOFTWARE ==="
    local d="${OUTPUT_DIR}/09_software"
    mkdir -p "$d"

    # Distro packages
    case "$DISTRO_FAMILY" in
        debian)
            {
                echo "package,version,architecture,description"
                dpkg-query -W -f='${Package},${Version},${Architecture},${Description}\n' 2>/dev/null | \
                    while IFS=, read -r pkg ver arch desc; do safe_csv "$pkg" "$ver" "$arch" "$desc"; done
            } > "${d}/installed_packages.csv"
            ok "installed_packages.csv (dpkg)"
            ;;
        rhel)
            {
                echo "package,version,release,arch,summary"
                rpm -qa --queryformat '%{NAME},%{VERSION},%{RELEASE},%{ARCH},%{SUMMARY}\n' 2>/dev/null | \
                    while IFS=, read -r pkg ver rel arch sum; do safe_csv "$pkg" "$ver" "$rel" "$arch" "$sum"; done
            } > "${d}/installed_packages.csv"
            ok "installed_packages.csv (rpm)"
            ;;
        arch)
            pacman -Q 2>/dev/null > "${d}/installed_packages.txt" && ok "installed_packages.txt (pacman)"
            ;;
        *)
            try_cmd dpkg -l > "${d}/installed_packages.txt" 2>/dev/null
            try_cmd rpm -qa  >> "${d}/installed_packages.txt" 2>/dev/null
            ok "installed_packages.txt (generic)"
            ;;
    esac

    # pip packages (global and per-user)
    {
        echo "package,version,location"
        for pycmd in pip pip3 pip2; do
            cmd_exists "$pycmd" || continue
            "$pycmd" list --format=columns 2>/dev/null | tail -n +3 | while read -r pkg ver; do
                safe_csv "$pkg" "$ver" "$pycmd"
            done
        done
    } > "${d}/python_packages.csv"
    ok "python_packages.csv"

    # npm global packages
    if cmd_exists npm; then
        npm list -g --depth=0 2>/dev/null > "${d}/npm_global.txt" && ok "npm_global.txt"
    fi

    # snap packages
    if cmd_exists snap; then
        snap list 2>/dev/null > "${d}/snap_packages.txt" && ok "snap_packages.txt"
    fi

    # flatpak
    if cmd_exists flatpak; then
        flatpak list 2>/dev/null > "${d}/flatpak_packages.txt" && ok "flatpak_packages.txt"
    fi

    # gem (Ruby)
    if cmd_exists gem; then
        gem list 2>/dev/null > "${d}/ruby_gems.txt" && ok "ruby_gems.txt"
    fi

    # Go binaries
    if cmd_exists go; then
        go version 2>/dev/null > "${d}/go_version.txt"
        [[ -d "${HOME}/go/bin" ]] && ls -la "${HOME}/go/bin" >> "${d}/go_version.txt"
        ok "go_version.txt"
    fi
}

# =============================================================================
# ACQUISITION SUMMARY (for TITAN viewer)
# =============================================================================
write_summary() {
    log "=== Writing acquisition summary ==="
    local end_ts
    end_ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    cat > "${OUTPUT_DIR}/acquisition_summary.json" << EOF
{
  "titan_version": "${SCRIPT_VERSION}",
  "platform": "linux",
  "hostname": "${HOSTNAME_}",
  "fqdn": "$(hostname -f 2>/dev/null || echo N/A)",
  "os_name": "${DISTRO_NAME}",
  "os_version": "${DISTRO_VERSION}",
  "os_family": "${DISTRO_FAMILY}",
  "kernel": "$(uname -r)",
  "architecture": "$(uname -m)",
  "collection_start": "${START_TS}",
  "collection_end": "${end_ts}",
  "analyst": "${SUDO_USER:-$(whoami)}",
  "collection_uid": "${EUID}",
  "errors": ${ERRORS},
  "artifacts_collected": ${COLLECTED},
  "output_directory": "${OUTPUT_DIR}",
  "sections": [
    "01_system",
    "02_network",
    "03_processes",
    "04_persistence",
    "05_users",
    "06_filesystem",
    "07_hashes",
    "08_logs",
    "09_software"
  ]
}
EOF
    ok "acquisition_summary.json"
}

# =============================================================================
# MAIN
# =============================================================================
main() {
    # Setup
    mkdir -p "${OUTPUT_DIR}"
    touch "$LOG_FILE"
    detect_distro
    print_banner
    need_root

    # Run all sections
    collect_system
    collect_network
    collect_processes
    collect_persistence
    collect_users
    collect_filesystem
    collect_hashes
    collect_logs
    collect_software
    write_summary

    # ── Archive ───────────────────────────────────────────────────────────────
    log "=== Compressing evidence archive ==="
    ARCHIVE_NAME="TITAN_NIX_${HOSTNAME_}_${TIMESTAMP}.tar.gz"
    ARCHIVE_PATH="/tmp/${ARCHIVE_NAME}"

    tar -czf "${ARCHIVE_PATH}" -C /tmp "$(basename "${OUTPUT_DIR}")" 2>/dev/null
    ok "Archive created: ${ARCHIVE_PATH}"

    # SHA256 chain of custody
    SHA256=$(sha256sum "${ARCHIVE_PATH}" | awk '{print $1}')
    echo "${SHA256}  ${ARCHIVE_NAME}" > "${ARCHIVE_PATH}.sha256"
    ok "SHA256: ${SHA256}"

    # ── Final report ──────────────────────────────────────────────────────────
    echo ""
    echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${GREEN}║          TITAN NIX V2 — Collection Complete          ║${NC}"
    echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  Archive  : ${BOLD}${ARCHIVE_PATH}${NC}"
    echo -e "  SHA256   : ${BOLD}${SHA256}${NC}"
    echo -e "  Artifacts: ${BOLD}${COLLECTED}${NC} collected"
    echo -e "  Errors   : ${BOLD}${ERRORS}${NC}"
    echo -e "  Duration : ${BOLD}$(( $(date +%s) - $(date -d "$START_TS" +%s 2>/dev/null || echo 0) ))s${NC}"
    echo ""
    echo -e "  ${YELLOW}Upload the .tar.gz + .sha256 to TITAN Hub for analysis${NC}"
    echo ""
    tee -a "$LOG_FILE" <<< "Collection finished. Archive: ${ARCHIVE_PATH} | SHA256: ${SHA256}"
}

main "$@"
