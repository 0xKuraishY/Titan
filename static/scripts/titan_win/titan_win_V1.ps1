<#
.SYNOPSIS
    TITAN AGENT V16 [WINDOWS]
    "Omniscient Collector"
#>

$ErrorActionPreference = "SilentlyContinue"

# --- 0. CHECK ADMIN ---
if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole("Administrator")) {
    Write-Host " [!] ERREUR : LANCEZ EN TANT QU'ADMINISTRATEUR !" -ForegroundColor Red
    Start-Sleep 5; Exit
}

$Hostname = $env:COMPUTERNAME
$DateStamp = Get-Date -Format "yyyyMMdd_HHmmss"
$BaseDir = "C:\TITAN_EVIDENCE_${Hostname}_${DateStamp}"
$LogFile = "$BaseDir\acquisition.log"

# --- 1. TOOLKIT ---
function Log-Msg { param($Txt); Write-Host "[TITAN] $Txt" -F Cyan; Add-Content $LogFile "[$(Get-Date)] $Txt" }
function Create-Dir { param($P); New-Item -ItemType Directory -Path $P -Force | Out-Null }

# Le fameux convertisseur CSV Universel
function Export-ToCsv {
    param([string]$Path)
    $Data = $Input | ForEach-Object {
        $obj = $_
        $new = [ordered]@{}
        $obj | Get-Member -MemberType NoteProperty,Properties | ForEach-Object {
            $v = $obj.($_.Name)
            if ($v -is [Array]) { $new[$_.Name] = $v -join "; " } else { $new[$_.Name] = $v }
        }
        [PSCustomObject]$new
    }
    if ($Data) { $Data | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8 -Delimiter "," -Force; Log-Msg "EXPORT OK: $(Split-Path $Path -Leaf)" }
}

# Extracteur d'URLs dans les fichiers binaires (Chrome/Edge DB)
function Extract-Urls {
    param($In, $Out)
    if (Test-Path $In) {
        Select-String -Path $In -Pattern "https?://[\w\-\._~:/?#[\]@!\$&'\(\)\*\+,;=%]+" -AllMatches |
        Select-Object -ExpandProperty Matches | Select-Object @{N='URL';E={$_.Value}} | Export-ToCsv $Out
    }
}

# --- 2. EXECUTION ---
Create-Dir $BaseDir
Log-Msg "INITIALISATION TITAN V16 SUR $Hostname"

# A. SYSTEME & HARDWARE
Create-Dir "$BaseDir\1_System"
Get-ComputerInfo | Export-ToCsv "$BaseDir\1_System\os_full.csv"
Get-WmiObject Win32_Processor | Select-Object Name, NumberOfCores, ThreadCount, MaxClockSpeed | Export-ToCsv "$BaseDir\1_System\cpu.csv"
Get-WmiObject Win32_PhysicalMemory | Select-Object Capacity, Speed, Manufacturer, PartNumber | Export-ToCsv "$BaseDir\1_System\ram.csv"
Get-WmiObject Win32_VideoController | Select-Object Name, DriverVersion | Export-ToCsv "$BaseDir\1_System\gpu.csv"
Get-WmiObject Win32_LogicalDisk | Select-Object DeviceID, VolumeName, Size, FreeSpace, FileSystem | Export-ToCsv "$BaseDir\1_System\disks.csv"

# B. RESEAU (Avec Wifi Passwords)
Create-Dir "$BaseDir\2_Network"
Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, CreationTime | Export-ToCsv "$BaseDir\2_Network\tcp_connections.csv"
Get-DnsClientCache | Select-Object Entry, Name, Type, Data, Status | Export-ToCsv "$BaseDir\2_Network\dns_cache.csv"
Get-NetAdapter | Select-Object Name, InterfaceDescription, MacAddress, Status | Export-ToCsv "$BaseDir\2_Network\interfaces.csv"

# Extraction Wifi + Mots de passe clairs
$WifiList = @()
netsh wlan show profiles | Select-String "Profil" | ForEach-Object {
    $PName = $_.ToString().Split(":")[1].Trim()
    $Pass = (netsh wlan show profile name="$PName" key=clear | Select-String "Contenu de la clé")
    if ($Pass) { $Pass = $Pass.ToString().Split(":")[1].Trim() } else { $Pass = "N/A" }
    $WifiList += [PSCustomObject]@{ Profile=$PName; Password=$Pass }
}
$WifiList | Export-ToCsv "$BaseDir\2_Network\wifi_profiles.csv"

# C. PROCESSUS & SERVICES
Create-Dir "$BaseDir\3_Procs"
Get-CimInstance Win32_Process | Select-Object ProcessId, Name, ParentProcessId, CommandLine, ExecutablePath, CreationDate | Export-ToCsv "$BaseDir\3_Procs\processes.csv"
Get-Service | Select-Object Name, DisplayName, Status, StartType, ServiceName | Export-ToCsv "$BaseDir\3_Procs\services.csv"
Get-ScheduledTask | Select-Object TaskName, State, @{N='Action';E={$_.Actions.Execute -join '; '}} | Export-ToCsv "$BaseDir\3_Procs\tasks.csv"

# D. SECURITE & PERSISTANCE
Create-Dir "$BaseDir\4_Sec"
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Run | Export-ToCsv "$BaseDir\4_Sec\autoruns_hklm.csv"
Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run | Export-ToCsv "$BaseDir\4_Sec\autoruns_hkcu.csv"
Get-NetFirewallRule | Select-Object DisplayName, Direction, Action, Enabled | Export-ToCsv "$BaseDir\4_Sec\firewall.csv"
Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, DisableRealtimeMonitoring | Export-ToCsv "$BaseDir\4_Sec\defender.csv"

# E. LOGICIELS INSTALLES
Create-Dir "$BaseDir\5_Software"
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | Where-Object {$_.DisplayName} | Export-ToCsv "$BaseDir\5_Software\apps.csv"

# F. NAVIGATEURS (Data Stealer Light)
Create-Dir "$BaseDir\6_Browsers"
Get-ChildItem "C:\Users" -Directory | ForEach-Object {
    $U = $_.Name; $T = "$BaseDir\6_Browsers\$U"; Create-Dir $T
    # Chrome
    $C = "$($_.FullName)\AppData\Local\Google\Chrome\User Data\Default\History"
    if (Test-Path $C) { Copy-Item $C "$T\Chrome.db" -Force; Extract-Urls $C "$T\Chrome_Urls.csv" }
    # Edge
    $E = "$($_.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\History"
    if (Test-Path $E) { Copy-Item $E "$T\Edge.db" -Force; Extract-Urls $E "$T\Edge_Urls.csv" }
}

# G. HASH HUNTER (Scan des exécutables utilisateurs)
Create-Dir "$BaseDir\7_Hashes"
Log-Msg "SCANNING USER BINARIES (SHA256)..."
$Exts = @("*.exe", "*.dll", "*.ps1", "*.bat", "*.vbs", "*.py")
$Bins = Get-ChildItem "C:\Users" -Recurse -Include $Exts -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 50MB }
$Report = @()
foreach ($b in $Bins) {
    $Hash = Get-FileHash $b.FullName -Algorithm SHA256
    $Report += [PSCustomObject]@{ File=$b.Name; Path=$b.FullName; Size=$b.Length; Hash=$Hash.Hash }
}
$Report | Export-ToCsv "$BaseDir\7_Hashes\user_binaries_hashes.csv"

# H. VAULT HARVESTER & ARTEFACTS FORENSIC
Create-Dir "$BaseDir\9_Vault"
Log-Msg "HARVESTING RAW ARTEFACTS..."
# 1. Logs & Configs
Get-ChildItem "$env:USERPROFILE\Desktop" -Include *.txt,*.log,*.ini,*.conf,*.ovpn -Recurse | Copy-Item -Dest "$BaseDir\9_Vault" -Force
Copy-Item "C:\Windows\System32\drivers\etc\hosts" "$BaseDir\9_Vault\hosts.txt" -Force
# 2. Prefetch (Preuve d'exécution)
Create-Dir "$BaseDir\9_Vault\Prefetch"
Get-ChildItem "C:\Windows\Prefetch\*.pf" | Copy-Item -Dest "$BaseDir\9_Vault\Prefetch" -Force
# 3. Event Logs
Create-Dir "$BaseDir\9_Vault\EVTX"
$Evts = @("Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Windows Defender/Operational")
foreach ($L in $Evts) { $S=$L -replace "/","_"; cmd /c "wevtutil epl ""$L"" ""$BaseDir\9_Vault\EVTX\$S.evtx""" }
# 4. Registry Hives (SAM/SYSTEM)
Create-Dir "$BaseDir\9_Vault\Hives"
cmd /c "reg save HKLM\SAM $BaseDir\9_Vault\Hives\SAM.hive /y"
cmd /c "reg save HKLM\SYSTEM $BaseDir\9_Vault\Hives\SYSTEM.hive /y"
cmd /c "reg save HKLM\SECURITY $BaseDir\9_Vault\Hives\SECURITY.hive /y"

# --- 3. COMPRESSION ---
Log-Msg "COMPRESSION DE L'ARCHIVE..."
$Zip = "C:\EVIDENCE_${Hostname}_${DateStamp}.zip"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($BaseDir, $Zip)

Log-Msg "TERMINÉ ! Preuve disponible : $Zip"
Start-Sleep 5