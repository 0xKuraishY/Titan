<#
.SYNOPSIS
    TITAN AGENT V2.0 [WINDOWS] - "Omniscient Collector"
.DESCRIPTION
    Collection DFIR avancée et complète pour réponse à incident.
    Artefacts : Système, Réseau, Processus, Persistance, Forensic Gold, Logs, Hives.
    Compatible TITAN Platform V2.
.NOTES
    Requis     : Droits Administrateur
    Compatible : Windows 10/11, Server 2016/2019/2022
    Version    : 2.0 - Omniscient Edition
#>

$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference    = "SilentlyContinue"
$WarningPreference     = "SilentlyContinue"

# ════════════════════════════════════════════════════════════════════
# 0. VÉRIFICATION ADMIN + INITIALISATION
# ════════════════════════════════════════════════════════════════════
$AdminSID  = [Security.Principal.SecurityIdentifier]"S-1-5-32-544"
$CurrentID = [Security.Principal.WindowsIdentity]::GetCurrent()
$IsAdmin   = $CurrentID.Groups -contains $AdminSID

if (-not $IsAdmin) {
    Write-Host "`n  [!] ERREUR CRITIQUE: DROITS ADMINISTRATEUR REQUIS" -ForegroundColor Red
    Write-Host "  [!] Clic droit sur le script -> Executer en tant qu'administrateur`n" -ForegroundColor Yellow
    Start-Sleep 5; Exit 1
}

$Hostname  = $env:COMPUTERNAME
$DateStamp = Get-Date -Format "yyyyMMdd_HHmmss"
$BaseDir   = "C:\TITAN_EVIDENCE_${Hostname}_${DateStamp}"
$LogFile   = "$BaseDir\acquisition.log"
$StartTime = Get-Date

New-Item -ItemType Directory -Path $BaseDir -Force | Out-Null

# --- FONCTIONS HELPER ---
function Log {
    param($Txt, [string]$Type = "INFO")
    $color = switch ($Type) { "OK" {"Green"} "WARN" {"Yellow"} "ERR" {"Red"} "SECT" {"Magenta"} default {"Cyan"} }
    Write-Host "  [$Type] $Txt" -ForegroundColor $color
    Add-Content $LogFile "[$(Get-Date -f 'HH:mm:ss')] [$Type] $Txt"
}

function New-Dir { param($P); New-Item -ItemType Directory -Path $P -Force | Out-Null }

# Export CSV universel avec typage datetime et arrays
function Export-CSV2 {
    param([string]$Path)
    $Data = @($Input)
    if ($Data.Count -eq 0) { Log "VIDE: $(Split-Path $Path -Leaf)" "WARN"; return }
    $Rows = $Data | ForEach-Object {
        $obj = $_; $new = [ordered]@{}
        $obj | Get-Member -MemberType NoteProperty, Property -EA SilentlyContinue | ForEach-Object {
            try {
                $v = $obj.($_.Name)
                $new[$_.Name] = if ($v -is [DateTime]) { $v.ToString("yyyy-MM-dd HH:mm:ss") }
                                elseif ($v -is [Array]) { $v -join " | " }
                                elseif ($null -eq $v) { "" }
                                else { [string]$v }
            } catch { $new[$_.Name] = "ERROR" }
        }
        [PSCustomObject]$new
    }
    $Rows | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8 -Delimiter "," -Force
    Log "EXPORT: $(Split-Path $Path -Leaf) [$($Rows.Count) entr.]" "OK"
}

# Extraction d'URLs depuis fichiers binaires (SQLite history browsers)
function Extract-Urls {
    param($In, $Out)
    if (Test-Path $In) {
        $urls = Select-String -Path $In -Pattern "https?://[\w\-\._~:/?#\[\]@!\$&'\(\)\*\+,;=%]+" -AllMatches |
            ForEach-Object { $_.Matches } |
            Select-Object @{N='URL';E={$_.Value}} -Unique |
            Where-Object { $_.URL.Length -lt 500 -and $_.URL -notmatch "^https://cdn\." }
        if ($urls) { $urls | Export-CSV2 $Out }
    }
}

# ROT13 decode pour UserAssist
function Decode-Rot13 {
    param([string]$str)
    -join ($str.ToCharArray() | ForEach-Object {
        if ($_ -match '[A-Za-z]') {
            $b = if ($_ -cmatch '[A-Z]') { 65 } else { 97 }
            [char]((([int][char]$_) - $b + 13) % 26 + $b)
        } else { $_ }
    })
}

# Lookup processus PID -> Nom
$global:ProcCache = @{}
Get-Process | ForEach-Object { $global:ProcCache[$_.Id] = $_.ProcessName }

Write-Host ""
Write-Host "  ╔══════════════════════════════════════════════════════════╗" -ForegroundColor Blue
Write-Host "  ║     TITAN AGENT V2.0 - WINDOWS OMNISCIENT COLLECTOR     ║" -ForegroundColor Blue
Write-Host "  ║           Incident Response & DFIR Collection           ║" -ForegroundColor Blue
Write-Host "  ╚══════════════════════════════════════════════════════════╝" -ForegroundColor Blue
Write-Host ""
Log "DÉMARRAGE sur [$Hostname] - $DateStamp" "SECT"
Log "Répertoire : $BaseDir"
Write-Host ""

# ════════════════════════════════════════════════════════════════════
# 1. SYSTÈME & HARDWARE
# ════════════════════════════════════════════════════════════════════
Write-Host "  [1/12] SYSTÈME & HARDWARE" -ForegroundColor White
$SysDir = "$BaseDir\1_System"; New-Dir $SysDir

Get-ComputerInfo | Export-CSV2 "$SysDir\os_full.csv"
Get-WmiObject Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, LoadPercentage, SocketDesignation | Export-CSV2 "$SysDir\cpu.csv"
Get-WmiObject Win32_PhysicalMemory | Select-Object Capacity, Speed, Manufacturer, PartNumber, BankLabel, FormFactor | Export-CSV2 "$SysDir\ram.csv"
Get-WmiObject Win32_VideoController | Select-Object Name, DriverVersion, VideoModeDescription, AdapterRAM | Export-CSV2 "$SysDir\gpu.csv"
Get-WmiObject Win32_LogicalDisk | Select-Object DeviceID, VolumeName, Size, FreeSpace, FileSystem, VolumeSerialNumber, DriveType | Export-CSV2 "$SysDir\disks.csv"
Get-WmiObject Win32_BIOS | Select-Object Manufacturer, Name, SerialNumber, SMBIOSBIOSVersion, ReleaseDate | Export-CSV2 "$SysDir\bios.csv"
Get-HotFix | Select-Object HotFixID, Description, InstalledOn, InstalledBy | Sort-Object InstalledOn -Descending | Export-CSV2 "$SysDir\hotfixes.csv"
Get-WmiObject Win32_SystemDriver | Select-Object Name, State, Status, PathName, StartMode, AcceptStop | Export-CSV2 "$SysDir\drivers_loaded.csv"
[System.Environment]::GetEnvironmentVariables('Machine').GetEnumerator() | Select-Object @{N='Variable';E={$_.Key}}, @{N='Value';E={$_.Value}} | Sort-Object Variable | Export-CSV2 "$SysDir\env_system.csv"

# BitLocker (CRITIQUE pour savoir si données chiffrées)
Get-BitLockerVolume | Select-Object MountPoint, EncryptionMethod, VolumeStatus, ProtectionStatus, LockStatus, @{N='KeyProtector';E={$_.KeyProtector.KeyProtectorType -join ', '}} | Export-CSV2 "$SysDir\bitlocker.csv"

# Timezone (important pour corrélation logs)
Get-TimeZone | Select-Object Id, DisplayName, BaseUtcOffset | Export-CSV2 "$SysDir\timezone.csv"

# ════════════════════════════════════════════════════════════════════
# 2. RÉSEAU
# ════════════════════════════════════════════════════════════════════
Write-Host "  [2/12] RÉSEAU" -ForegroundColor White
$NetDir = "$BaseDir\2_Network"; New-Dir $NetDir

# TCP avec noms de processus enrichis (forensiquement essentiel)
Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State,
    @{N='ProcessName';E={$global:ProcCache[$_.OwningProcess]}},
    OwningProcess, CreationTime | Export-CSV2 "$NetDir\tcp_connections.csv"

# UDP (backdoors C2 souvent UDP)
Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort,
    @{N='ProcessName';E={$global:ProcCache[$_.OwningProcess]}},
    OwningProcess | Export-CSV2 "$NetDir\udp_listeners.csv"

Get-DnsClientCache | Select-Object Entry, Name, Type, Data, Status, TimeToLive | Export-CSV2 "$NetDir\dns_cache.csv"

# ARP Cache (détection d'attaques ARP Poisoning, pivot réseau)
Get-NetNeighbor | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State, AddressFamily | Export-CSV2 "$NetDir\arp_cache.csv"

# Table de routage (détection de tunnels, routes malveillantes)
Get-NetRoute | Select-Object DestinationPrefix, NextHop, InterfaceAlias, RouteMetric, TypeOfRoute, Protocol | Export-CSV2 "$NetDir\routes.csv"

Get-NetAdapter | Select-Object Name, InterfaceDescription, MacAddress, Status, LinkSpeed, MediaType, PhysicalMediaType | Export-CSV2 "$NetDir\interfaces.csv"
Get-NetIPAddress | Select-Object InterfaceAlias, IPAddress, PrefixLength, AddressFamily, Type, PrefixOrigin | Export-CSV2 "$NetDir\ip_addresses.csv"

# Partages SMB (exfiltration, mouvement latéral)
Get-SmbShare | Select-Object Name, Path, Description, ShareState, CurrentUsers, FolderEnumerationMode, EncryptData | Export-CSV2 "$NetDir\smb_shares.csv"

# Named Pipes (IPC, communication inter-processus - souvent utilisé par Cobalt Strike)
[System.IO.Directory]::GetFiles("\\.\pipe\") | ForEach-Object {
    [PSCustomObject]@{ PipeName = $_ -replace "^\\\\.\\pipe\\", "" }
} | Export-CSV2 "$NetDir\named_pipes.csv"

# Profils WiFi + mots de passe en clair
$WifiList = @()
netsh wlan show profiles 2>$null | Select-String "(All User Profile|Profil utilisateur|Profil)" | ForEach-Object {
    $PName = ($_.ToString() -split ":\s*", 2)[1].Trim()
    if ($PName) {
        $Details = netsh wlan show profile name="$PName" key=clear 2>$null
        $Pass    = ($Details | Select-String "(Key Content|Contenu de la clé)") -replace ".*:\s*", "" | Select-Object -First 1
        $Auth    = ($Details | Select-String "(Authentication|Authentification)") -replace ".*:\s*", "" | Select-Object -First 1
        $WifiList += [PSCustomObject]@{ Profile=$PName; Password=if($Pass){"$Pass"}else{"N/A"}; Authentication="$Auth" }
    }
}
$WifiList | Export-CSV2 "$NetDir\wifi_profiles.csv"

# Hosts file
Copy-Item "C:\Windows\System32\drivers\etc\hosts" "$NetDir\hosts_file.txt" -Force

# ════════════════════════════════════════════════════════════════════
# 3. PROCESSUS & SERVICES
# ════════════════════════════════════════════════════════════════════
Write-Host "  [3/12] PROCESSUS & SERVICES" -ForegroundColor White
$ProcDir = "$BaseDir\3_Procs"; New-Dir $ProcDir

# Processus enrichis : nom du parent inclus (clé pour process injection detection)
$allWmiProcs = Get-CimInstance Win32_Process
$pidToName = @{}; $allWmiProcs | ForEach-Object { $pidToName[$_.ProcessId] = $_.Name }
$allWmiProcs | Select-Object ProcessId, Name,
    @{N='ParentName';E={$pidToName[$_.ParentProcessId]}},
    ParentProcessId, CommandLine, ExecutablePath,
    @{N='CreationDate';E={$_.CreationDate}},
    @{N='WorkingSetMB';E={[math]::Round($_.WorkingSetSize/1MB, 2)}} | Export-CSV2 "$ProcDir\processes.csv"

Get-Service | Select-Object Name, DisplayName, Status, StartType, ServiceType,
    @{N='BinaryPath';E={$_.BinaryPathName}},
    @{N='StartName';E={$_.StartName}} | Export-CSV2 "$ProcDir\services.csv"

Get-ScheduledTask | Select-Object TaskName, TaskPath, State,
    @{N='Execute';E={$_.Actions.Execute -join ' | '}},
    @{N='Arguments';E={$_.Actions.Arguments -join ' | '}},
    @{N='WorkingDir';E={$_.Actions.WorkingDirectory -join ' | '}},
    @{N='TriggerType';E={($_.Triggers | ForEach-Object {$_.GetType().Name}) -join ' | '}},
    @{N='RunAsUser';E={$_.Principal.UserId}},
    @{N='LastRunTime';E={$_.LastRunTime}},
    @{N='NextRunTime';E={$_.NextRunTime}} | Export-CSV2 "$ProcDir\scheduled_tasks.csv"

# ════════════════════════════════════════════════════════════════════
# 4. SÉCURITÉ & PERSISTANCE
# ════════════════════════════════════════════════════════════════════
Write-Host "  [4/12] SÉCURITÉ & PERSISTANCE" -ForegroundColor White
$SecDir = "$BaseDir\4_Sec"; New-Dir $SecDir

# Clés Run / RunOnce (persistance classique)
foreach ($hive in @("HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
                    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
                    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run")) {
    $fname = ($hive -replace "HKLM:\\|HKCU:\\","" -replace "\\","_") + ".csv"
    if (Test-Path $hive) { Get-ItemProperty $hive | Export-CSV2 "$SecDir\$fname" }
}

# Startup Folders (persistance simple mais efficace)
$startupItems = @()
@("$env:ALLUSERSPROFILE\Microsoft\Windows\Start Menu\Programs\Startup",
  "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup") | ForEach-Object {
    Get-ChildItem $_ -File -EA SilentlyContinue | ForEach-Object {
        $h = Get-FileHash $_.FullName -Algorithm SHA256 -EA SilentlyContinue
        $startupItems += [PSCustomObject]@{
            File=$_.Name; Path=$_.FullName; Size=$_.Length
            Created=$_.CreationTime; Modified=$_.LastWriteTime; SHA256=$h.Hash
        }
    }
}
$startupItems | Export-CSV2 "$SecDir\startup_folders.csv"

# === WMI EVENT SUBSCRIPTIONS (mécanisme de persistance #1 des APT) ===
Log "WMI Event Subscriptions (persistance APT)..."
Get-WmiObject -Namespace root\subscription -Class __EventConsumer -EA SilentlyContinue |
    Select-Object Name, CommandLineTemplate, ScriptFileName, ScriptText, @{N='Class';E={$_.__CLASS}} | Export-CSV2 "$SecDir\wmi_event_consumers.csv"
Get-WmiObject -Namespace root\subscription -Class __EventFilter -EA SilentlyContinue |
    Select-Object Name, Query, QueryLanguage, EventNamespace | Export-CSV2 "$SecDir\wmi_event_filters.csv"
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding -EA SilentlyContinue |
    Select-Object @{N='Filter';E={$_.Filter}}, @{N='Consumer';E={$_.Consumer}} | Export-CSV2 "$SecDir\wmi_bindings.csv"

# BITS Jobs (souvent utilisé pour C2 callback ou download de payload)
bitsadmin /list /alljobs 2>$null | Out-File "$SecDir\bits_jobs.txt"
Get-BitsTransfer -AllUsers -EA SilentlyContinue | Select-Object DisplayName, JobState, TransferType,
    CreationTime, ModificationTime, BytesTotal, BytesTransferred,
    @{N='FileList';E={($_.FileList | ForEach-Object {"$($_.LocalName) <- $($_.RemoteName)"}) -join " | "}} | Export-CSV2 "$SecDir\bits_transfers.csv"

# Firewall Rules
Get-NetFirewallRule | Where-Object { $_.Enabled -eq 'True' } |
    Select-Object DisplayName, Direction, Action, Enabled, Protocol, Profile | Export-CSV2 "$SecDir\firewall_rules_enabled.csv"

# Règles firewall permissives entrantes (haute valeur)
Get-NetFirewallRule | Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' } |
    Select-Object DisplayName, Protocol, Profile,
    @{N='LocalPort';E={try{($_ | Get-NetFirewallPortFilter).LocalPort}catch{"*"}}},
    @{N='RemoteAddress';E={try{($_ | Get-NetFirewallAddressFilter).RemoteAddress}catch{"*"}}} | Export-CSV2 "$SecDir\firewall_inbound_allow.csv"

# Windows Defender
Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension, ExclusionIpAddress,
    DisableRealtimeMonitoring, DisableBehaviorMonitoring, DisableIOAVProtection,
    DisableAntiSpyware, SignatureDisableUpdateOnStartupWithoutEngine | Export-CSV2 "$SecDir\defender_config.csv"
Get-MpThreatDetection -EA SilentlyContinue | Select-Object ThreatID, DomainUser, ProcessName, Resources,
    ActionSuccess, InitialDetectionTime, LastThreatStatusChangeTime | Export-CSV2 "$SecDir\defender_threats.csv"

# Shadow Copies (souvent supprimées par ransomware = signe d'infection)
vssadmin list shadows 2>$null | Out-File "$SecDir\shadow_copies.txt"

# Politique d'audit (nécessaire pour savoir quels événements sont loggés)
auditpol /get /category:* 2>$null | Out-File "$SecDir\audit_policy.txt"

# Credential Manager (liste sans les mots de passe)
cmdkey /list 2>$null | Out-File "$SecDir\credential_manager.txt"

# UAC Settings
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" |
    Select-Object EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, PromptOnSecureDesktop | Export-CSV2 "$SecDir\uac_settings.csv"

# AppLocker Policy (si configuré)
Get-AppLockerPolicy -Effective -EA SilentlyContinue | Select-Object * | Out-File "$SecDir\applocker_policy.txt"

# Clés COM Handler (COM Hijacking - technique T1546.015)
$comKeys = @()
foreach ($hive in @("HKCU:\Software\Classes\CLSID", "HKCU:\Software\Classes\*")) {
    if (Test-Path $hive) {
        Get-ChildItem $hive -EA SilentlyContinue | ForEach-Object {
            $ih = Get-ItemProperty "$($_.PSPath)\InprocServer32" -EA SilentlyContinue
            if ($ih) { $comKeys += [PSCustomObject]@{ CLSID=$_.PSChildName; DLL=$ih.'(Default)'; Hive="HKCU" } }
        }
    }
}
$comKeys | Export-CSV2 "$SecDir\com_hijacking.csv"

# ════════════════════════════════════════════════════════════════════
# 5. UTILISATEURS & GROUPES
# ════════════════════════════════════════════════════════════════════
Write-Host "  [5/12] UTILISATEURS & GROUPES" -ForegroundColor White
$UsrDir = "$BaseDir\5_Users"; New-Dir $UsrDir

Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordExpires,
    PasswordRequired, UserMayChangePassword, AccountExpires, Description,
    @{N='SID';E={$_.SID.Value}} | Export-CSV2 "$UsrDir\local_users.csv"

Get-LocalGroup | Select-Object Name, Description, @{N='SID';E={$_.SID.Value}} | Export-CSV2 "$UsrDir\local_groups.csv"

# Membres de tous les groupes (qui est dans Administrators, Remote Desktop Users ?)
$groupMembers = @()
Get-LocalGroup | ForEach-Object {
    $grpName = $_.Name
    Get-LocalGroupMember -Group $grpName -EA SilentlyContinue | ForEach-Object {
        $groupMembers += [PSCustomObject]@{
            Group=$grpName; Member=$_.Name
            PrincipalSource=$_.PrincipalSource; ObjectClass=$_.ObjectClass
        }
    }
}
$groupMembers | Export-CSV2 "$UsrDir\group_members.csv"

# Sessions actives
query session 2>$null | Out-File "$UsrDir\active_sessions.txt"

# Historique connexions RDP sortantes
Get-ItemProperty "HKCU:\Software\Microsoft\Terminal Server Client\Servers\*" -EA SilentlyContinue |
    Select-Object @{N='Server';E={$_.PSChildName}}, UsernameHint | Export-CSV2 "$UsrDir\rdp_history_outbound.csv"

# Variables d'env utilisateur
[System.Environment]::GetEnvironmentVariables('User').GetEnumerator() |
    Select-Object @{N='Variable';E={$_.Key}}, @{N='Value';E={$_.Value}} | Export-CSV2 "$UsrDir\env_user.csv"

# Profils utilisateurs sur le système
Get-WmiObject Win32_UserProfile | Select-Object LocalPath, SID, LastUseTime, Loaded, Special | Export-CSV2 "$UsrDir\user_profiles.csv"

# ════════════════════════════════════════════════════════════════════
# 6. LOGICIELS & PILOTES
# ════════════════════════════════════════════════════════════════════
Write-Host "  [6/12] LOGICIELS & PILOTES" -ForegroundColor White
$SoftDir = "$BaseDir\6_Software"; New-Dir $SoftDir

Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" |
    Where-Object {$_.DisplayName} | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation | Export-CSV2 "$SoftDir\apps_x64.csv"
Get-ItemProperty "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" |
    Where-Object {$_.DisplayName} | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation | Export-CSV2 "$SoftDir\apps_x86.csv"
Get-Package -EA SilentlyContinue | Select-Object Name, Version, Source, ProviderName | Export-CSV2 "$SoftDir\packages.csv"

# Drivers signés / non-signés (détection de rootkits kernel)
Get-WmiObject Win32_PnPSignedDriver -EA SilentlyContinue |
    Select-Object DeviceName, DriverProviderName, DriverVersion, IsSigned, DriverDate, InfName | Export-CSV2 "$SoftDir\pnp_drivers.csv"

# ════════════════════════════════════════════════════════════════════
# 7. NAVIGATEURS (Data Stealer Forensic)
# ════════════════════════════════════════════════════════════════════
Write-Host "  [7/12] NAVIGATEURS" -ForegroundColor White
$BrwDir = "$BaseDir\7_Browsers"; New-Dir $BrwDir

Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | ForEach-Object {
    $UserName = $_.Name; $UserBase = $_.FullName
    $UserBrw  = "$BrwDir\$UserName"; New-Dir $UserBrw

    # Chrome
    $Ch = "$UserBase\AppData\Local\Google\Chrome\User Data\Default\History"
    if (Test-Path $Ch) {
        Copy-Item $Ch "$UserBrw\Chrome_History.db" -Force
        Extract-Urls $Ch "$UserBrw\Chrome_Urls.csv"
        Log "Chrome history: $UserName" "OK"
    }
    # Chrome Extensions
    Get-ChildItem "$UserBase\AppData\Local\Google\Chrome\User Data\Default\Extensions" -Directory -EA SilentlyContinue | ForEach-Object {
        $manifest = Get-ChildItem $_.FullName -Recurse -Filter "manifest.json" -EA SilentlyContinue | Select-Object -First 1
        if ($manifest) {
            $m = Get-Content $manifest.FullName -Raw | ConvertFrom-Json -EA SilentlyContinue
            [PSCustomObject]@{ User=$UserName; ExtID=$_.Name; Name=$m.name; Version=$m.version; Description=$m.description }
        }
    } | Export-CSV2 "$UserBrw\Chrome_Extensions.csv"

    # Edge
    $Ed = "$UserBase\AppData\Local\Microsoft\Edge\User Data\Default\History"
    if (Test-Path $Ed) { Copy-Item $Ed "$UserBrw\Edge_History.db" -Force; Extract-Urls $Ed "$UserBrw\Edge_Urls.csv" }

    # Firefox
    $FFProf = Get-ChildItem "$UserBase\AppData\Roaming\Mozilla\Firefox\Profiles" -Directory -EA SilentlyContinue | Select-Object -First 1
    if ($FFProf) {
        $FFDb = "$($FFProf.FullName)\places.sqlite"
        if (Test-Path $FFDb) { Copy-Item $FFDb "$UserBrw\Firefox_History.db" -Force; Extract-Urls $FFDb "$UserBrw\Firefox_Urls.csv" }
    }

    # Brave
    $Br = "$UserBase\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\History"
    if (Test-Path $Br) { Copy-Item $Br "$UserBrw\Brave_History.db" -Force; Extract-Urls $Br "$UserBrw\Brave_Urls.csv" }

    # PowerShell History (GOLD - commandes attaquant)
    $PSH = "$UserBase\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    if (Test-Path $PSH) { Copy-Item $PSH "$UserBrw\PS_History_${UserName}.txt" -Force; Log "PS History: $UserName" "OK" }
}

# ════════════════════════════════════════════════════════════════════
# 8. HASH HUNTER (Threat Hunting & Intégrité)
# ════════════════════════════════════════════════════════════════════
Write-Host "  [8/12] HASH HUNTER" -ForegroundColor White
$HashDir = "$BaseDir\8_Hashes"; New-Dir $HashDir

# Exécutables utilisateurs
Log "Scan exécutables utilisateurs (SHA256)..."
$Exts = @("*.exe","*.dll","*.ps1","*.bat","*.vbs","*.py","*.js","*.hta","*.jar","*.cmd","*.wsh")
Get-ChildItem "C:\Users" -Recurse -Include $Exts -EA SilentlyContinue |
    Where-Object { $_.Length -lt 50MB -and $_.Length -gt 0 } | ForEach-Object {
        $h = Get-FileHash $_.FullName -Algorithm SHA256 -EA SilentlyContinue
        [PSCustomObject]@{ File=$_.Name; Path=$_.FullName; SizeMB=[math]::Round($_.Length/1MB,3)
            Created=$_.CreationTime; Modified=$_.LastWriteTime; SHA256=$h.Hash }
    } | Export-CSV2 "$HashDir\user_executables.csv"

# Répertoires temp (HAUTE PRIORITÉ - malwares s'y posent souvent)
Log "Scan répertoires temporaires..."
@("$env:TEMP", "$env:WINDIR\Temp", "$env:WINDIR\Tasks", "$env:APPDATA") | ForEach-Object {
    Get-ChildItem $_ -Recurse -Include "*.exe","*.dll","*.ps1","*.bat","*.vbs" -EA SilentlyContinue |
        Where-Object { $_.Length -lt 20MB } | ForEach-Object {
            $h = Get-FileHash $_.FullName -Algorithm SHA256 -EA SilentlyContinue
            [PSCustomObject]@{ File=$_.Name; Path=$_.FullName; SizeMB=[math]::Round($_.Length/1MB,3)
                Created=$_.CreationTime; Modified=$_.LastWriteTime; SHA256=$h.Hash }
        }
} | Export-CSV2 "$HashDir\temp_executables.csv"

# Binaires système (tamper detection - détection de remplacement)
Log "Hash binaires système critiques..."
@("cmd","powershell","powershell_ise","wscript","cscript","regsvr32","mshta","certutil",
  "bitsadmin","schtasks","net","net1","sc","wmic","msiexec","rundll32","whoami","taskkill",
  "reg","regedit","bcdedit","vssadmin","wevtutil","attrib","icacls","takeown") | ForEach-Object {
    $p = "C:\Windows\System32\$_.exe"
    if (Test-Path $p) {
        $h = Get-FileHash $p -Algorithm SHA256 -EA SilentlyContinue
        [PSCustomObject]@{ Binary=$_; Path=$p; SHA256=$h.Hash
            SizeKB=[math]::Round((Get-Item $p).Length/1KB,1)
            Modified=(Get-Item $p).LastWriteTime }
    }
} | Export-CSV2 "$HashDir\system_binaries.csv"

# ════════════════════════════════════════════════════════════════════
# 9. ARTEFACTS FORENSIQUES (GOLD)
# ════════════════════════════════════════════════════════════════════
Write-Host "  [9/12] ARTEFACTS FORENSIQUES GOLD" -ForegroundColor White
$FrnDir = "$BaseDir\9_Forensic"; New-Dir $FrnDir

# UserAssist (ROT13) - quels programmes l'utilisateur a lancé via Explorer
Log "UserAssist (activité utilisateur, ROT13 décodé)..."
$ua = @()
Get-ChildItem "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist" -EA SilentlyContinue | ForEach-Object {
    $guid = $_.PSChildName
    $countKey = Join-Path $_.PSPath "Count"
    if (Test-Path $countKey) {
        Get-ItemProperty $countKey -EA SilentlyContinue | Get-Member -MemberType NoteProperty |
            Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
                $ua += [PSCustomObject]@{ GUID=$guid; RawName=$_.Name; DecodedPath=(Decode-Rot13 $_.Name) }
            }
    }
}
$ua | Export-CSV2 "$FrnDir\userassist.csv"

# LNK Files - fichiers récemment accédés (preuve d'accès fichier)
Log "Fichiers LNK (accès récents)..."
Get-ChildItem "C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent\*.lnk" -EA SilentlyContinue |
    Select-Object Name, DirectoryName, LastWriteTime, LastAccessTime, CreationTime, Length | Export-CSV2 "$FrnDir\lnk_recent.csv"
Get-ChildItem "C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms" -EA SilentlyContinue |
    Select-Object Name, LastWriteTime, Length | Export-CSV2 "$FrnDir\jumplists.csv"

# USB Device History (qui a branché quoi ?)
Log "Historique périphériques USB..."
$usbItems = @()
Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR" -EA SilentlyContinue | ForEach-Object {
    $class = $_.PSChildName
    Get-ChildItem $_.PSPath -EA SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty $_.PSPath -EA SilentlyContinue
        $usbItems += [PSCustomObject]@{ DeviceClass=$class; InstanceID=$_.PSChildName
            FriendlyName=$props.FriendlyName; Manufacturer=$props.Mfg; SerialNumber=($_.PSChildName -split "&" | Select-Object -Last 1) }
    }
}
$usbItems | Export-CSV2 "$FrnDir\usb_history.csv"

# USB par le log système aussi
Get-WinEvent -LogName System -EA SilentlyContinue | Where-Object { $_.Id -in @(20001, 20003) } |
    Select-Object TimeCreated, Id, Message | Export-CSV2 "$FrnDir\usb_events.csv"

# MRU Lists (Run box, Open With, Recent Docs)
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" -EA SilentlyContinue |
    Get-Member -MemberType NoteProperty | Where-Object { $_.Name -notlike 'PS*' -and $_.Name -ne 'MRUList' } | ForEach-Object {
        $v = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" -EA SilentlyContinue).($_.Name)
        [PSCustomObject]@{ MRUList=$_.Name; Command="$v" }
    } | Export-CSV2 "$FrnDir\mru_run.csv"

# Shimcache (AppCompatCache) - preuves de présence de fichiers sur le système
Log "Shimcache (export clé registre)..."
reg export "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache" "$FrnDir\shimcache.reg" /y 2>$null

# Prefetch - preuves d'exécution de programmes
Log "Prefetch files..."
Get-ChildItem "C:\Windows\Prefetch\*.pf" -EA SilentlyContinue |
    Select-Object Name, LastWriteTime, LastAccessTime, CreationTime, Length | Sort-Object LastWriteTime -Descending | Export-CSV2 "$FrnDir\prefetch_list.csv"
New-Dir "$FrnDir\Prefetch_Copy"
Get-ChildItem "C:\Windows\Prefetch\*.pf" -EA SilentlyContinue | Copy-Item -Destination "$FrnDir\Prefetch_Copy\" -Force

# Alternate Data Streams (ADS) - malwares cachés dans des streams
Log "Alternate Data Streams (ADS) scan..."
@("C:\Users\$env:USERNAME\Desktop", "C:\Users\$env:USERNAME\Downloads",
  "C:\Windows\Temp", "$env:TEMP") | ForEach-Object {
    if (Test-Path $_) {
        Get-Item "$_\*" -Stream * -EA SilentlyContinue |
            Where-Object { $_.Stream -ne ':$Data' -and $_.Length -gt 0 } |
            Select-Object @{N='File';E={$_.FileName}}, Stream, Length
    }
} | Export-CSV2 "$FrnDir\ads_detected.csv"

# Recycle Bin - qu'est-ce qui a été supprimé ?
Get-ChildItem "C:\`$Recycle.Bin" -Recurse -Force -EA SilentlyContinue |
    Select-Object Name, FullName, Length, CreationTime, LastWriteTime | Export-CSV2 "$FrnDir\recyclebin.csv"

# AppCompatFlags (programmes qui ont eu des problèmes de compatibilité = souvent des outils offensifs)
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers" -EA SilentlyContinue |
    Get-Member -MemberType NoteProperty | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
        [PSCustomObject]@{ Program=$_.Name; Flag=(Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers").($_.Name) }
    } | Export-CSV2 "$FrnDir\appcompat_flags.csv"

# Artefacts binaires rares (copie pour analyse approfondie)
Log "Copie artefacts binaires (Amcache, SRUM, Timeline)..."
New-Dir "$FrnDir\Binary_Artifacts"
@(
    @{Src="C:\Windows\appcompat\Programs\Amcache.hve";         Dst="Amcache.hve"},
    @{Src="C:\Windows\System32\sru\SRUDB.dat";                 Dst="SRUDB.dat"},
    @{Src="C:\Windows\System32\sru\SRUDB.dat-wal";             Dst="SRUDB.dat-wal"},
    @{Src="C:\Windows\System32\LogFiles\WMI\WmiApRes.log";     Dst="WMI_WmiApRes.log"}
) | ForEach-Object {
    if (Test-Path $_.Src) { Copy-Item $_.Src "$FrnDir\Binary_Artifacts\$($_.Dst)" -Force; Log "Copié: $($_.Dst)" "OK" }
}

# Windows Timeline (ActivitiesCache.db) - activité utilisateur complète
Get-ChildItem "C:\Users\*\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db" -EA SilentlyContinue | ForEach-Object {
    $user = $_.FullName.Split('\')[2]
    Copy-Item $_ "$FrnDir\Binary_Artifacts\ActivitiesCache_${user}.db" -Force
    Log "Windows Timeline: $user" "OK"
}

# ════════════════════════════════════════════════════════════════════
# 10. LOGS ÉVÉNEMENTS WINDOWS
# ════════════════════════════════════════════════════════════════════
Write-Host "  [10/12] LOGS ÉVÉNEMENTS" -ForegroundColor White
$EvtDir = "$BaseDir\10_EventLogs"; New-Dir $EvtDir

$EventChannels = @(
    @{Name="Security";                                                          File="Security.evtx"},
    @{Name="System";                                                            File="System.evtx"},
    @{Name="Application";                                                       File="Application.evtx"},
    @{Name="Microsoft-Windows-PowerShell/Operational";                          File="PowerShell_Operational.evtx"},
    @{Name="Microsoft-Windows-Sysmon/Operational";                              File="Sysmon.evtx"},
    @{Name="Microsoft-Windows-Windows Defender/Operational";                    File="Defender.evtx"},
    @{Name="Microsoft-Windows-TaskScheduler/Operational";                       File="TaskScheduler.evtx"},
    @{Name="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";File="RDP_LocalSessions.evtx"},
    @{Name="Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational";File="RDP_Remote.evtx"},
    @{Name="Microsoft-Windows-WMI-Activity/Operational";                        File="WMI_Activity.evtx"},
    @{Name="Microsoft-Windows-AppLocker/EXE and DLL";                          File="AppLocker_ExeDll.evtx"},
    @{Name="Microsoft-Windows-Bits-Client/Operational";                         File="BITS.evtx"},
    @{Name="Microsoft-Windows-NTLM/Operational";                                File="NTLM.evtx"},
    @{Name="Microsoft-Windows-CodeIntegrity/Operational";                       File="CodeIntegrity.evtx"}
)

foreach ($ch in $EventChannels) {
    $outFile = "$EvtDir\$($ch.File)"
    & wevtutil epl "$($ch.Name)" "$outFile" 2>$null
    if ($LASTEXITCODE -eq 0 -and (Test-Path $outFile)) { Log "EVTX: $($ch.File)" "OK" }
    else { Log "EVTX: $($ch.Name) - Canal indisponible" "WARN" }
}

# Export CSV des événements Security critiques (logon/logoff, escalade, comptes, services)
Log "Export événements Security critiques en CSV..."
$critIDs = @(
    4624,  # Logon Success
    4625,  # Logon Failure
    4648,  # Logon with explicit credentials
    4672,  # Special privileges assigned
    4697,  # Service installed
    4698,  # Scheduled task created
    4699,  # Scheduled task deleted
    4700,  # Scheduled task enabled
    4720,  # User account created
    4722,  # User account enabled
    4723,  # Password change attempt
    4724,  # Password reset attempt
    4732,  # Member added to privileged group
    4740,  # Account locked out
    4756,  # Member added to universal group
    7045,  # New service installed
    1102   # Audit log cleared (TRÈS SUSPECT)
)
Get-WinEvent -LogName Security -MaxEvents 10000 -EA SilentlyContinue |
    Where-Object { $_.Id -in $critIDs } |
    Select-Object TimeCreated, Id, LevelDisplayName,
        @{N='Summary';E={$_.Message.Substring(0, [Math]::Min(400, $_.Message.Length)) -replace "`r|`n", " "}} |
    Export-CSV2 "$EvtDir\security_critical_events.csv"

# ════════════════════════════════════════════════════════════════════
# 11. RUCHES DE REGISTRE
# ════════════════════════════════════════════════════════════════════
Write-Host "  [11/12] RUCHES DE REGISTRE" -ForegroundColor White
$HiveDir = "$BaseDir\11_Hives"; New-Dir $HiveDir

@(
    @{Cmd="HKLM\SAM";      File="SAM.hive"},
    @{Cmd="HKLM\SYSTEM";   File="SYSTEM.hive"},
    @{Cmd="HKLM\SECURITY"; File="SECURITY.hive"},
    @{Cmd="HKLM\SOFTWARE"; File="SOFTWARE.hive"}
) | ForEach-Object {
    reg save $_.Cmd "$HiveDir\$($_.File)" /y 2>$null
    Log "Hive $($_.File): " $(if ($LASTEXITCODE -eq 0) {"OK"} else {"WARN (Volume Shadow Copy requis ?)"}); $_
}

# ════════════════════════════════════════════════════════════════════
# 12. FINALISATION : SUMMARY + COMPRESSION + INTÉGRITÉ
# ════════════════════════════════════════════════════════════════════
Write-Host "  [12/12] COMPRESSION & INTÉGRITÉ" -ForegroundColor White

# Hosts file (au root pour accès rapide dans le viewer)
Copy-Item "C:\Windows\System32\drivers\etc\hosts" "$BaseDir\hosts_file.txt" -Force

# Métadonnées de collecte (parsées par le viewer TITAN V2)
$ElapsedTime = [int]((Get-Date) - $StartTime).TotalSeconds
$FileCount   = (Get-ChildItem $BaseDir -Recurse -File -EA SilentlyContinue).Count
$OsName      = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").ProductName
$OsBuild     = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").CurrentBuild

$Summary = [ordered]@{
    hostname           = $Hostname
    collection_time    = $DateStamp
    collector_version  = "2.0-Windows"
    os                 = $OsName
    build              = $OsBuild
    arch               = $env:PROCESSOR_ARCHITECTURE
    total_files        = $FileCount
    duration_seconds   = $ElapsedTime
    sections           = @("System","Network","Processes","Security","Users","Software","Browsers","Hashes","Forensic","EventLogs","Hives")
}
($Summary | ConvertTo-Json -Depth 3) | Out-File "$BaseDir\acquisition_summary.json" -Encoding UTF8

# Compression
Log "Compression de l'archive..."
$ZipPath = "C:\EVIDENCE_${Hostname}_${DateStamp}.zip"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($BaseDir, $ZipPath)

# SHA256 de l'archive (chaîne de preuve / chain of custody)
$ZipHash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash
"SHA256($ZipPath)= $ZipHash`nCollected: $DateStamp`nSystem: $Hostname ($OsName)" | Out-File "${ZipPath}.sha256"

Log "Archive créée: $ZipPath" "OK"
Log "SHA256 (chain of custody): $ZipHash" "OK"

Write-Host ""
Write-Host "  ╔══════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "  ║                   COLLECTE TERMINÉE                     ║" -ForegroundColor Green
Write-Host "  ╚══════════════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""
Write-Host "  Archive  : $ZipPath" -ForegroundColor White
Write-Host "  SHA256   : $ZipHash" -ForegroundColor Yellow
Write-Host "  Fichiers : $FileCount artefacts collectés" -ForegroundColor Cyan
Write-Host "  Durée    : ${ElapsedTime}s" -ForegroundColor Cyan
Write-Host ""
Write-Host "  -> Uploadez l'archive sur TITAN Platform pour analyse." -ForegroundColor Blue
Write-Host ""
Start-Sleep 10
