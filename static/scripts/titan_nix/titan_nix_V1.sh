#!/bin/bash

# TITAN AGENT V1 [LINUX]
# Usage: sudo ./TITAN_Linux.sh

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit
fi

HOSTNAME=$(hostname)
DATE=$(date +"%Y%m%d_%H%M%S")
BASE_DIR="./TITAN_EVIDENCE_${HOSTNAME}_${DATE}"
LOG_FILE="$BASE_DIR/acquisition.log"

mkdir -p "$BASE_DIR"
echo "[*] TITAN LINUX AGENT STARTED ON $HOSTNAME"

log() {
    echo "[$(date)] $1"
    echo "[$(date)] $1" >> "$LOG_FILE"
}

# --- CSV HELPER ---
# Fonction pour transformer une sortie commande en CSV propre pour le site
to_csv() {
    # Ajoute un header si fourni, convertit les espaces en virgules
    echo "$1" > "$2"
}

# 1. SYSTEM
log "Collecting System Info..."
mkdir -p "$BASE_DIR/1_System"
uname -a > "$BASE_DIR/1_System/kernel.txt"
lscpu > "$BASE_DIR/1_System/cpu_info.txt"
# Création d'un CSV 'OS' compatible
echo "CsName,OsName,OsVersion" > "$BASE_DIR/1_System/os_full.csv"
echo "$HOSTNAME,$(uname -s),$(uname -r)" >> "$BASE_DIR/1_System/os_full.csv"

# 2. NETWORK
log "Collecting Network..."
mkdir -p "$BASE_DIR/2_Network"
# CSV des connexions TCP actives (Parsing ss)
echo "LocalAddress,RemoteAddress,State,Process" > "$BASE_DIR/2_Network/tcp_connections.csv"
ss -tulpn | awk 'NR>1 {print $4","$5","$2","$7}' >> "$BASE_DIR/2_Network/tcp_connections.csv"
# Interfaces
ip addr > "$BASE_DIR/2_Network/interfaces.txt"

# 3. PROCESSES
log "Collecting Processes..."
mkdir -p "$BASE_DIR/3_Procs"
# CSV Processus
echo "ProcessId,User,Command,CPU_Usage" > "$BASE_DIR/3_Procs/processes.csv"
ps aux | awk 'NR>1 {print $2","$1","$11","$3}' | head -n 500 >> "$BASE_DIR/3_Procs/processes.csv"

# 4. SECURITY & PERSISTENCE
log "Collecting Persistence..."
mkdir -p "$BASE_DIR/4_Sec"
# Cron Jobs
ls -la /etc/cron* > "$BASE_DIR/4_Sec/cron_list.txt"
cat /etc/crontab > "$BASE_DIR/4_Sec/crontab_content.txt"
# Binaires SUID (Danger !)
echo "Permissions,Owner,Path" > "$BASE_DIR/4_Sec/suid_binaries.csv"
find / -perm -4000 -type f -exec ls -ld {} \; 2>/dev/null | awk '{print $1","$3","$9}' >> "$BASE_DIR/4_Sec/suid_binaries.csv"

# 5. USERS & HISTORY
log "Collecting Users & History..."
mkdir -p "$BASE_DIR/5_UserActivity"
cat /etc/passwd > "$BASE_DIR/5_UserActivity/passwd_copy"
cat /etc/shadow > "$BASE_DIR/5_UserActivity/shadow_copy" # HASHES !
last > "$BASE_DIR/5_UserActivity/last_logins.txt"

# Récupération des .bash_history de tout le monde
mkdir -p "$BASE_DIR/5_UserActivity/Histories"
for user_dir in /home/* /root; do
    if [ -f "$user_dir/.bash_history" ]; then
        user=$(basename "$user_dir")
        cp "$user_dir/.bash_history" "$BASE_DIR/5_UserActivity/Histories/${user}_history.txt"
    fi
done

# 6. VAULT HARVESTER
log "Harvesting Logs & Configs..."
mkdir -p "$BASE_DIR/9_Vault"
cp -r /var/log/*.log "$BASE_DIR/9_Vault/" 2>/dev/null
cp /var/log/syslog "$BASE_DIR/9_Vault/" 2>/dev/null
cp /var/log/auth.log "$BASE_DIR/9_Vault/" 2>/dev/null

# 7. COMPRESSION
log "Compressing Evidence..."
tar -czf "${BASE_DIR}.tar.gz" "$BASE_DIR"

log "DONE. Evidence file: ${BASE_DIR}.tar.gz"
echo "------------------------------------------------"
echo " [SUCCESS] Archive created: ${BASE_DIR}.tar.gz"
echo "------------------------------------------------"