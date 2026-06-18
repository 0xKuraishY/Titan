#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# TITAN Linux Collector V3 — Collecteur forensique étendu
# Collecte 50+ catégories d'artefacts Linux/macOS pour analyse DFIR.
# V3 ajoute : eBPF programs, container namespaces, sched_debug,
#             PAM backdoors, rootkit indicators, filesystem magic numbers,
#             cgroup analysis, kernel symbols check (kallsyms)
# Usage: sudo bash titan_nix_V3.sh [--output-dir /path] [--titan-url URL]
# ─────────────────────────────────────────────────────────────────────────────

VERSION="3.0"
HOSTNAME_VAL="$(hostname -f 2>/dev/null || hostname)"
START_TIME="$(date '+%Y-%m-%d %H:%M:%S')"
OUTPUT_DIR="${1:-/tmp/titan_collect_$(date +%Y%m%d_%H%M%S)}"
OUTPUT_FILE="${OUTPUT_DIR}/titan_nix_v3_${HOSTNAME_VAL}_$(date +%Y%m%d%H%M%S).csv"
LOG_LINES=0

mkdir -p "$OUTPUT_DIR"

# ── HELPERS ──────────────────────────────────────────────────────────────────
section() { printf "\n%s\n=== %s ===\n%s\n" "$(printf '=%.0s' {1..60})" "$1" "$(printf '=%.0s' {1..60})"; }
safe()     { eval "$@" 2>/dev/null || echo "# N/A: $*"; }
cmd_exists(){ command -v "$1" &>/dev/null; }

out() { echo "$*" >> "$OUTPUT_FILE"; LOG_LINES=$((LOG_LINES + 1)); }
section_out() { section "$1" >> "$OUTPUT_FILE"; }

echo "[TITAN V3] Démarrage collecte Linux — $HOSTNAME_VAL"
echo "[TITAN V3] Sortie: $OUTPUT_FILE"
[ "$(id -u)" != "0" ] && echo "[WARN] Non-root: certaines données seront incomplètes"

# ── ACQUISITION METADATA ──────────────────────────────────────────────────────
section_out "ACQUISITION_SUMMARY"
out "hostname,${HOSTNAME_VAL}"
out "os_name,$(cat /etc/os-release 2>/dev/null | grep ^PRETTY_NAME | cut -d= -f2 | tr -d '"')"
out "kernel,$(uname -r)"
out "arch,$(uname -m)"
out "collect_time,${START_TIME}"
out "collector_version,${VERSION}"
out "username,$(whoami)"
out "platform,nix"
out "uptime,$(uptime -p 2>/dev/null || uptime)"
out "timezone,$(timedatectl show --property=Timezone --value 2>/dev/null || date +%Z)"

# ── RUNNING PROCESSES ─────────────────────────────────────────────────────────
section_out "PROCESSES"
out "pid,ppid,user,name,cmdline,exe_path,hash_sha256,start_time"
safe ps auxww --no-header 2>/dev/null | awk '{
    pid=$2; ppid=$3; user=$1; cmd=$0;
    printf "%s,%s,%s,%s\n", pid, ppid, user, cmd
}' | head -500 >> "$OUTPUT_FILE"

# Exécutables dans /tmp, /dev/shm, /var/tmp
section_out "SUSPICIOUS_EXECUTABLES"
out "path,size_bytes,permissions,hash_sha256"
for dir in /tmp /dev/shm /var/tmp /run/shm; do
    [ -d "$dir" ] && find "$dir" -maxdepth 3 -type f -executable 2>/dev/null | while read -r f; do
        hash=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
        size=$(stat -c %s "$f" 2>/dev/null)
        perm=$(stat -c %a "$f" 2>/dev/null)
        out "\"$f\",$size,$perm,$hash"
    done
done

# ── NETWORK ───────────────────────────────────────────────────────────────────
section_out "TCP_CONNECTIONS"
out "proto,local_addr,local_port,remote_addr,remote_port,state,pid,program"
if cmd_exists ss; then
    ss -tnup 2>/dev/null | tail -n +2 | while read -r line; do out "$line"; done
elif cmd_exists netstat; then
    netstat -tnup 2>/dev/null | tail -n +3 | while read -r line; do out "$line"; done
fi

section_out "LISTENING_PORTS"
safe ss -tlnp 2>/dev/null | tail -n +2 >> "$OUTPUT_FILE"

section_out "ARP_TABLE"
safe arp -n 2>/dev/null >> "$OUTPUT_FILE"
safe ip neigh 2>/dev/null >> "$OUTPUT_FILE"

section_out "ROUTING_TABLE"
safe ip route 2>/dev/null >> "$OUTPUT_FILE"
safe route -n 2>/dev/null >> "$OUTPUT_FILE"

section_out "NETWORK_INTERFACES"
safe ip addr 2>/dev/null >> "$OUTPUT_FILE"
safe ifconfig -a 2>/dev/null >> "$OUTPUT_FILE"

section_out "DNS_CONFIG"
safe cat /etc/resolv.conf 2>/dev/null >> "$OUTPUT_FILE"
safe cat /etc/hosts 2>/dev/null >> "$OUTPUT_FILE"

section_out "IPTABLES_RULES"
safe iptables -L -n -v 2>/dev/null >> "$OUTPUT_FILE"
safe ip6tables -L -n -v 2>/dev/null >> "$OUTPUT_FILE"
safe nft list ruleset 2>/dev/null >> "$OUTPUT_FILE"

# V3: Comparaison /proc/net/tcp vs ss (rootkit indicator)
section_out "ROOTKIT_NET_COMPARISON"
out "# Comparaison /proc/net/tcp vs ss — discordance = rootkit potentiel"
out "proc_net_tcp_count,$(wc -l < /proc/net/tcp 2>/dev/null)"
out "ss_count,$(ss -tn 2>/dev/null | wc -l)"
out "proc_net_tcp6_count,$(wc -l < /proc/net/tcp6 2>/dev/null)"
safe cat /proc/net/tcp 2>/dev/null | head -50 >> "$OUTPUT_FILE"

# ── PERSISTENCE ────────────────────────────────────────────────────────────────
section_out "CRON_JOBS"
for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
    [ -f "$f" ] && { out "# File: $f"; cat "$f" 2>/dev/null >> "$OUTPUT_FILE"; }
done

section_out "SYSTEMD_SERVICES"
out "unit,state,enabled,description"
safe systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null | while read -r line; do out "$line"; done
safe systemctl list-unit-files --type=service --no-pager --no-legend 2>/dev/null | while read -r line; do out "$line"; done

section_out "SYSTEMD_TIMERS"
safe systemctl list-timers --all --no-pager --no-legend 2>/dev/null | while read -r line; do out "$line"; done

section_out "INIT_D_SCRIPTS"
ls -la /etc/init.d/ 2>/dev/null >> "$OUTPUT_FILE"

section_out "RC_LOCAL"
safe cat /etc/rc.local 2>/dev/null >> "$OUTPUT_FILE"
safe cat /etc/rc.d/rc.local 2>/dev/null >> "$OUTPUT_FILE"

section_out "PROFILE_SCRIPTS"
for f in /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/environment; do
    [ -f "$f" ] && { out "# $f"; cat "$f" 2>/dev/null >> "$OUTPUT_FILE"; }
done

section_out "USER_PROFILES"
for u in $(ls /home 2>/dev/null); do
    for f in .bashrc .bash_profile .profile .zshrc .bash_history; do
        fp="/home/$u/$f"
        [ -f "$fp" ] && { out "# User: $u File: $f"; cat "$fp" 2>/dev/null | tail -100 >> "$OUTPUT_FILE"; }
    done
done

# ── USERS & GROUPS ─────────────────────────────────────────────────────────────
section_out "LOCAL_USERS"
out "username,uid,gid,home,shell,last_login"
while IFS=: read -r user _ uid gid _ home shell; do
    last=$(last -1 "$user" 2>/dev/null | head -1)
    out "$user,$uid,$gid,$home,$shell,\"$last\""
done < /etc/passwd

section_out "SUDOERS"
safe cat /etc/sudoers 2>/dev/null >> "$OUTPUT_FILE"
safe ls -la /etc/sudoers.d/ 2>/dev/null >> "$OUTPUT_FILE"
find /etc/sudoers.d/ -type f 2>/dev/null | while read -r f; do cat "$f" 2>/dev/null >> "$OUTPUT_FILE"; done

section_out "LOGGED_IN_USERS"
safe w 2>/dev/null >> "$OUTPUT_FILE"
safe last -50 2>/dev/null >> "$OUTPUT_FILE"
safe lastb -20 2>/dev/null >> "$OUTPUT_FILE"

section_out "SSH_AUTHORIZED_KEYS"
out "user,path,key_count,content"
for dir in /root /home/*; do
    akf="$dir/.ssh/authorized_keys"
    [ -f "$akf" ] && {
        cnt=$(wc -l < "$akf" 2>/dev/null)
        user=$(basename "$dir")
        out "$user,$akf,$cnt"
        cat "$akf" 2>/dev/null | head -20 >> "$OUTPUT_FILE"
    }
done

# ── SSH CONFIG ────────────────────────────────────────────────────────────────
section_out "SSH_CONFIG"
safe cat /etc/ssh/sshd_config 2>/dev/null >> "$OUTPUT_FILE"

# ── KERNEL MODULES ────────────────────────────────────────────────────────────
section_out "KERNEL_MODULES"
out "name,size,used_by,state"
safe lsmod 2>/dev/null | tail -n +2 | while read -r line; do out "$line"; done

section_out "MODULE_DETAILS"
safe modinfo $(lsmod 2>/dev/null | awk 'NR>1{print $1}' | head -30) 2>/dev/null >> "$OUTPUT_FILE"

# V3: Kernel symbols — détecter hooks
section_out "KERNEL_SYMBOLS_HOOKS"
out "# Recherche de symboles kernel suspects (hooks potentiels)"
if [ -r /proc/kallsyms ]; then
    grep -E "\b(sys_call_table|idt_table|nf_hook|inet_hook)\b" /proc/kallsyms 2>/dev/null | head -50 >> "$OUTPUT_FILE"
    out "kallsyms_total,$(wc -l < /proc/kallsyms 2>/dev/null)"
    # Chercher adresses 0x0 (hook suspect)
    grep " 0000000000000000 " /proc/kallsyms 2>/dev/null | head -20 >> "$OUTPUT_FILE"
else
    out "# /proc/kallsyms non accessible (CONFIG_KALLSYMS non activé)"
fi

# ── eBPF PROGRAMS (V3) ────────────────────────────────────────────────────────
section_out "EBPF_PROGRAMS"
out "# Programmes eBPF chargés — potentiellement utilisés pour rootkits"
if cmd_exists bpftool; then
    safe bpftool prog list 2>/dev/null >> "$OUTPUT_FILE"
    safe bpftool map list 2>/dev/null >> "$OUTPUT_FILE"
else
    out "# bpftool non disponible"
    safe ls -la /sys/fs/bpf/ 2>/dev/null >> "$OUTPUT_FILE"
fi
safe cat /proc/*/maps 2>/dev/null | grep -i ebpf | head -20 >> "$OUTPUT_FILE"

# ── CONTAINER NAMESPACES (V3) ──────────────────────────────────────────────────
section_out "CONTAINER_NAMESPACES"
out "# Namespaces par processus — détecter containers cachés"
safe ls -la /proc/1/ns/ 2>/dev/null >> "$OUTPUT_FILE"
out "# PIDs avec namespaces différents de PID 1 (containers potentiels)"
for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$' | head -100); do
    [ -d "/proc/$pid/ns" ] || continue
    mnt_ns=$(readlink "/proc/$pid/ns/mnt" 2>/dev/null)
    pid1_ns=$(readlink "/proc/1/ns/mnt" 2>/dev/null)
    [ "$mnt_ns" != "$pid1_ns" ] && [ -n "$mnt_ns" ] && {
        cmd=$(cat "/proc/$pid/cmdline" 2>/dev/null | tr '\0' ' ')
        out "container_pid,$pid,mnt_ns=$mnt_ns,cmd=$cmd"
    }
done

section_out "DOCKER_INFO"
if cmd_exists docker; then
    safe docker ps -a 2>/dev/null >> "$OUTPUT_FILE"
    safe docker images 2>/dev/null >> "$OUTPUT_FILE"
    safe docker network ls 2>/dev/null >> "$OUTPUT_FILE"
else
    out "# docker non disponible"
fi

# ── SCHEDULER DEBUG (V3) ──────────────────────────────────────────────────────
section_out "SCHED_DEBUG"
out "# /proc/sched_debug — détecter threads cachés (discordance avec ps)"
if [ -r /proc/sched_debug ]; then
    head -200 /proc/sched_debug 2>/dev/null >> "$OUTPUT_FILE"
    out "sched_debug_pids,$(grep -c '^S\|^R\|^D' /proc/sched_debug 2>/dev/null)"
else
    out "# /proc/sched_debug non accessible"
fi

# ── PAM BACKDOORS (V3) ────────────────────────────────────────────────────────
section_out "PAM_BACKDOOR_CHECK"
out "# Comparaison MD5 des libs PAM avec le gestionnaire de paquets"
PAM_LIBS=$(find /lib*/security /usr/lib*/security -name "*.so" 2>/dev/null)
for lib in $PAM_LIBS; do
    disk_hash=$(md5sum "$lib" 2>/dev/null | awk '{print $1}')
    # Vérifier avec dpkg ou rpm
    if cmd_exists dpkg; then
        pkg_info=$(dpkg -S "$lib" 2>/dev/null | head -1)
        pkg_hash=$(dpkg --verify "$lib" 2>/dev/null)
        out "PAM,$lib,$disk_hash,dpkg_pkg=$pkg_info,verify=$pkg_hash"
    elif cmd_exists rpm; then
        pkg_hash=$(rpm -V $(rpm -qf "$lib" 2>/dev/null) 2>/dev/null | grep "$lib")
        out "PAM,$lib,$disk_hash,rpm_verify=$pkg_hash"
    else
        out "PAM,$lib,$disk_hash,pkg_manager=unknown"
    fi
done

# ── CGROUP ANALYSIS (V3) ──────────────────────────────────────────────────────
section_out "CGROUP_ANALYSIS"
out "# Cgroups — détecter processus dans cgroups suspects"
safe ls -la /sys/fs/cgroup/ 2>/dev/null >> "$OUTPUT_FILE"
find /sys/fs/cgroup -name "cgroup.procs" -maxdepth 5 2>/dev/null | while read -r f; do
    procs=$(cat "$f" 2>/dev/null | wc -l)
    [ "$procs" -gt 0 ] && out "cgroup,$f,pids=$procs"
done | head -50

# ── FILESYSTEM MAGIC NUMBERS (V3) ─────────────────────────────────────────────
section_out "FILESYSTEM_MAGIC_NUMBERS"
out "# Exécutables sans extension identifiés par magic bytes"
find /tmp /var/tmp /dev/shm /run 2>/dev/null -maxdepth 3 -type f 2>/dev/null | while read -r f; do
    magic=$(file -b "$f" 2>/dev/null | head -1)
    case "$magic" in
        ELF*|PE32*|MZ*|"Mach-O"*|"Python script"*)
            hash=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
            size=$(stat -c %s "$f" 2>/dev/null)
            out "\"$f\",$size,\"$magic\",$hash"
        ;;
    esac
done

# ── SUID / SGID / WORLD-WRITABLE ──────────────────────────────────────────────
section_out "SUID_SGID_FILES"
out "path,permissions,owner,group,hash_sha256"
find / -maxdepth 8 -perm /6000 -type f 2>/dev/null | head -100 | while read -r f; do
    perms=$(stat -c "%a %U %G" "$f" 2>/dev/null)
    hash=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
    out "\"$f\",$perms,$hash"
done

section_out "WORLD_WRITABLE_DIRS"
find / -maxdepth 6 -type d -perm -o+w 2>/dev/null | grep -v "/proc\|/sys\|/dev" | head -50 >> "$OUTPUT_FILE"

# ── CAPABILITIES ───────────────────────────────────────────────────────────────
section_out "FILE_CAPABILITIES"
out "path,capabilities"
if cmd_exists getcap; then
    safe getcap -r / 2>/dev/null | head -100 >> "$OUTPUT_FILE"
fi

# ── FILE HASHES ────────────────────────────────────────────────────────────────
section_out "FILE_HASHES"
out "path,hash_sha256,size_bytes,modified,permissions"
HASH_DIRS="/tmp /var/tmp /dev/shm /home /root /etc/init.d /etc/cron.d /usr/local/bin /usr/local/sbin"
for dir in $HASH_DIRS; do
    [ -d "$dir" ] && find "$dir" -maxdepth 3 -type f -size -50M 2>/dev/null | head -100 | while read -r f; do
        hash=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
        size=$(stat -c %s "$f" 2>/dev/null)
        mtime=$(stat -c %y "$f" 2>/dev/null | cut -d. -f1)
        perm=$(stat -c %a "$f" 2>/dev/null)
        out "\"$f\",$hash,$size,\"$mtime\",$perm"
    done
done

# ── INSTALLED PACKAGES ─────────────────────────────────────────────────────────
section_out "INSTALLED_PACKAGES"
if cmd_exists dpkg; then
    safe dpkg -l 2>/dev/null | tail -n +6 | while read -r line; do out "$line"; done
elif cmd_exists rpm; then
    safe rpm -qa --queryformat "%{NAME},%{VERSION},%{RELEASE},%{INSTALLTIME:date}\n" 2>/dev/null | while read -r line; do out "$line"; done
elif cmd_exists pacman; then
    safe pacman -Q 2>/dev/null | while read -r line; do out "$line"; done
fi

# ── RECENTLY MODIFIED SYSTEM FILES ─────────────────────────────────────────────
section_out "RECENTLY_MODIFIED_SYSTEM"
out "path,mtime,size,permissions"
find /etc /usr/bin /usr/sbin /bin /sbin -newer /tmp -maxdepth 3 2>/dev/null | head -100 | while read -r f; do
    [ -f "$f" ] && out "\"$f\",$(stat -c '%y %s %a' "$f" 2>/dev/null | tr ' ' ',')"
done

# ── LOG FILES ──────────────────────────────────────────────────────────────────
section_out "AUTH_LOG"
safe tail -500 /var/log/auth.log 2>/dev/null >> "$OUTPUT_FILE"
safe tail -500 /var/log/secure 2>/dev/null >> "$OUTPUT_FILE"

section_out "SYSLOG"
safe tail -200 /var/log/syslog 2>/dev/null >> "$OUTPUT_FILE"
safe tail -200 /var/log/messages 2>/dev/null >> "$OUTPUT_FILE"

section_out "JOURNALCTL_ERRORS"
safe journalctl -p err -n 200 --no-pager 2>/dev/null >> "$OUTPUT_FILE"

section_out "AUDIT_LOG"
safe tail -200 /var/log/audit/audit.log 2>/dev/null >> "$OUTPUT_FILE"

# ── ENVIRONMENT ─────────────────────────────────────────────────────────────────
section_out "ENVIRONMENT_VARIABLES"
env 2>/dev/null | while read -r line; do out "$line"; done

section_out "PROC_ENVIRON_ROOT"
out "# Variables d'env du processus init"
safe tr '\0' '\n' < /proc/1/environ 2>/dev/null >> "$OUTPUT_FILE"

# ── MEMORY ─────────────────────────────────────────────────────────────────────
section_out "MEMORY_INFO"
safe cat /proc/meminfo 2>/dev/null >> "$OUTPUT_FILE"
safe free -h 2>/dev/null >> "$OUTPUT_FILE"

section_out "PROCESS_MEMORY_MAPS"
out "# Memory maps des processus — détecter injections"
for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$' | head -30); do
    [ -r "/proc/$pid/maps" ] && {
        out "# PID $pid: $(cat /proc/$pid/cmdline 2>/dev/null | tr '\0' ' ' | head -c 80)"
        grep -E "(rwxp|[stack]|deleted)" "/proc/$pid/maps" 2>/dev/null | head -10 >> "$OUTPUT_FILE"
    }
done

# ── HARDWARE & SYSTEM ──────────────────────────────────────────────────────────
section_out "HARDWARE_INFO"
safe lscpu 2>/dev/null >> "$OUTPUT_FILE"
safe lspci 2>/dev/null >> "$OUTPUT_FILE"
safe lsusb 2>/dev/null >> "$OUTPUT_FILE"
safe dmidecode -t system 2>/dev/null >> "$OUTPUT_FILE"

section_out "DISK_INFO"
safe lsblk 2>/dev/null >> "$OUTPUT_FILE"
safe df -h 2>/dev/null >> "$OUTPUT_FILE"
safe mount | sort 2>/dev/null >> "$OUTPUT_FILE"

# ── OPEN FILES ─────────────────────────────────────────────────────────────────
section_out "OPEN_FILES_LSOF"
out "command,pid,user,fd,type,device,size,node,name"
safe lsof -n 2>/dev/null | head -300 >> "$OUTPUT_FILE"

# ── BROWSER ARTIFACTS ──────────────────────────────────────────────────────────
section_out "BROWSER_ARTIFACTS"
out "user,browser,artifact_type,path,size,modified"
for user_home in /root /home/*; do
    user=$(basename "$user_home")
    # Chrome/Chromium
    for chrome_dir in "$user_home/.config/google-chrome" "$user_home/.config/chromium" "$user_home/snap/chromium/common/chromium"; do
        [ -d "$chrome_dir" ] && find "$chrome_dir" -name "History" -o -name "Cookies" -o -name "Login Data" 2>/dev/null | while read -r f; do
            size=$(stat -c %s "$f" 2>/dev/null)
            mtime=$(stat -c %y "$f" 2>/dev/null | cut -d. -f1)
            out "$user,Chrome,$(basename $f),\"$f\",$size,\"$mtime\""
        done
    done
    # Firefox
    [ -d "$user_home/.mozilla/firefox" ] && find "$user_home/.mozilla/firefox" -name "*.sqlite" 2>/dev/null | while read -r f; do
        size=$(stat -c %s "$f" 2>/dev/null)
        mtime=$(stat -c %y "$f" 2>/dev/null | cut -d. -f1)
        out "$user,Firefox,sqlite,\"$f\",$size,\"$mtime\""
    done
done

# ── TEMP & HIDDEN FILES ────────────────────────────────────────────────────────
section_out "HIDDEN_FILES"
out "path,size,permissions,owner"
find /tmp /var/tmp /dev/shm /home /root -maxdepth 4 -name ".*" -not -name ".." -not -name "." 2>/dev/null | head -100 | while read -r f; do
    out "\"$f\",$(stat -c '%s %a %U' "$f" 2>/dev/null | tr ' ' ',')"
done

# ── CRYPTO & KEYS ─────────────────────────────────────────────────────────────
section_out "SSH_KEYS"
out "path,type,permissions,owner"
find / -maxdepth 8 -name "*.pem" -o -name "id_rsa" -o -name "id_ed25519" -o -name "*.key" 2>/dev/null | grep -v proc | head -50 | while read -r f; do
    ftype=$(file -b "$f" 2>/dev/null | head -1)
    out "\"$f\",\"$ftype\",$(stat -c '%a %U' "$f" 2>/dev/null | tr ' ' ',')"
done

# ── COLLECTION END ─────────────────────────────────────────────────────────────
section_out "COLLECTION_END"
END_TIME="$(date '+%Y-%m-%d %H:%M:%S')"
out "end_time,${END_TIME}"
out "start_time,${START_TIME}"
out "total_lines,${LOG_LINES}"

# Créer archive
ARCHIVE="${OUTPUT_DIR}.tar.gz"
tar -czf "$ARCHIVE" -C "$(dirname $OUTPUT_DIR)" "$(basename $OUTPUT_DIR)" 2>/dev/null

echo "[TITAN V3] Collecte terminée — ${LOG_LINES} lignes"
echo "[TITAN V3] Archive: $ARCHIVE"
echo "[TITAN V3] Uploader sur TITAN: $ARCHIVE"
