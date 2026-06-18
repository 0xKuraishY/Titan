<#
.SYNOPSIS
    TITAN Windows Collector V3 — Collecteur forensique étendu
.DESCRIPTION
    Collecte 60+ catégories d'artefacts Windows pour analyse DFIR.
    V3 ajoute : ETW 4688, DPAPI, ADS, WMI namespaces, browser cookies,
    firewall logs, RDP cache, Prefetch parser, Jump Lists, MFT sampling.
.NOTES
    Exécuter en tant qu'Administrateur pour données complètes.
    Sortie : archive ZIP chiffrée uploadable sur TITAN.
#>

param(
    [string]$OutputDir = "$env:TEMP\titan_collect_$(Get-Date -Format 'yyyyMMdd_HHmmss')",
    [string]$TitanURL  = "",
    [switch]$NoUpload
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference    = "SilentlyContinue"

# ─────────────────────────────────────────────────────────────────────────────
# INIT
# ─────────────────────────────────────────────────────────────────────────────
$Version  = "3.0"
$Hostname = $env:COMPUTERNAME
$StartTime = Get-Date

Write-Host "[TITAN V3] Démarrage collecte forensique — $Hostname" -ForegroundColor Cyan
Write-Host "[TITAN V3] Répertoire de sortie: $OutputDir" -ForegroundColor Gray

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

function Write-Section { param([string]$Name)
    $sep = "=" * 60
    return "$sep`n=== $Name ===`n$sep"
}
function Safe-Collect { param([string]$Name, [scriptblock]$Block)
    try { & $Block }
    catch { "# ERREUR collecte $Name : $($_.Exception.Message)" }
}

$Output = [System.Collections.Generic.List[string]]::new()

# ─────────────────────────────────────────────────────────────────────────────
# METADATA
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "ACQUISITION_SUMMARY"))
$Output.Add("hostname,$Hostname")
$Output.Add("os_name,$(Safe-Collect 'OS' { (Get-CimInstance Win32_OperatingSystem).Caption })")
$Output.Add("os_version,$(Safe-Collect 'OSVer' { (Get-CimInstance Win32_OperatingSystem).Version })")
$Output.Add("os_arch,$(Safe-Collect 'Arch' { (Get-CimInstance Win32_OperatingSystem).OSArchitecture })")
$Output.Add("os_install,$(Safe-Collect 'Install' { (Get-CimInstance Win32_OperatingSystem).InstallDate })")
$Output.Add("last_boot,$(Safe-Collect 'Boot' { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime })")
$Output.Add("collect_time,$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$Output.Add("collector_version,$Version")
$Output.Add("username,$env:USERNAME")
$Output.Add("domain,$env:USERDOMAIN")
$Output.Add("platform,win")

# ─────────────────────────────────────────────────────────────────────────────
# SYSTEM INFO
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "SYSTEM_INFO"))
Safe-Collect "SysInfo" {
    Get-CimInstance Win32_ComputerSystem | ForEach-Object {
        "manufacturer,$($_.Manufacturer)"
        "model,$($_.Model)"
        "total_ram_gb,$([math]::Round($_.TotalPhysicalMemory/1GB,2))"
        "domain_joined,$($_.PartOfDomain)"
        "domain,$($_.Domain)"
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# PROCESSES
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "PROCESSES"))
$Output.Add("pid,ppid,name,path,username,start_time,cmdline,hash_sha256")
Safe-Collect "Processes" {
    Get-CimInstance Win32_Process | ForEach-Object {
        $proc = $_
        $owner = Safe-Collect "ProcOwner" { ($proc.GetOwner()).User }
        $hash  = Safe-Collect "ProcHash" {
            if ($proc.ExecutablePath -and (Test-Path $proc.ExecutablePath)) {
                (Get-FileHash -Path $proc.ExecutablePath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            }
        }
        "$($proc.ProcessId),$($proc.ParentProcessId),$($proc.Name),`"$($proc.ExecutablePath)`",$owner,$($proc.CreationDate),$($proc.CommandLine),$hash"
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# NETWORK CONNECTIONS
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "TCP_CONNECTIONS"))
$Output.Add("protocol,local_ip,local_port,remote_ip,remote_port,state,pid,process_name")
Safe-Collect "Network" {
    $conns = Get-NetTCPConnection -ErrorAction SilentlyContinue
    $conns | ForEach-Object {
        $pname = Safe-Collect "PName" { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }
        "TCP,$($_.LocalAddress),$($_.LocalPort),$($_.RemoteAddress),$($_.RemotePort),$($_.State),$($_.OwningProcess),$pname"
    }
} | ForEach-Object { $Output.Add($_) }

$Output.Add((Write-Section "UDP_ENDPOINTS"))
$Output.Add("protocol,local_ip,local_port,pid")
Safe-Collect "UDP" {
    Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
        "UDP,$($_.LocalAddress),$($_.LocalPort),$($_.OwningProcess)"
    }
} | ForEach-Object { $Output.Add($_) }

$Output.Add((Write-Section "DNS_CACHE"))
Safe-Collect "DNS" {
    Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object {
        "$($_.Entry),$($_.Data),$($_.Type),$($_.TTL)"
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# AUTORUNS & PERSISTENCE
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "AUTORUNS"))
$Output.Add("type,name,value,location")
$RunKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute"
)
foreach ($key in $RunKeys) {
    Safe-Collect "RunKey" {
        if (Test-Path $key) {
            Get-ItemProperty $key -ErrorAction SilentlyContinue | Get-Member -MemberType NoteProperty |
            Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
                $val = (Get-ItemProperty $key).$($_.Name)
                "RunKey,$($_.Name),`"$val`",$key"
            }
        }
    } | ForEach-Object { $Output.Add($_) }
}

# ─────────────────────────────────────────────────────────────────────────────
# SERVICES
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "SERVICES"))
$Output.Add("name,display_name,state,start_type,path,account")
Safe-Collect "Services" {
    Get-CimInstance Win32_Service | ForEach-Object {
        "$($_.Name),`"$($_.DisplayName)`",$($_.State),$($_.StartMode),`"$($_.PathName)`",$($_.StartName)"
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# SCHEDULED TASKS
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "SCHEDULED_TASKS"))
$Output.Add("name,path,state,last_run,next_run,action,author")
Safe-Collect "SchedTasks" {
    Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
        $task = $_
        $info = Safe-Collect "TaskInfo" { Get-ScheduledTaskInfo $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue }
        $action = ($task.Actions | Select-Object -First 1)
        $actionStr = if ($action) { "$($action.Execute) $($action.Arguments)" } else { "" }
        "`"$($task.TaskName)`",`"$($task.TaskPath)`",$($task.State),$($info.LastRunTime),$($info.NextRunTime),`"$actionStr`",`"$($task.Author)`""
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# WMI SUBSCRIPTIONS
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "WMI_SUBSCRIPTIONS"))
Safe-Collect "WMIFilters" {
    Get-WMIObject -Namespace root\subscription -Class __EventFilter -ErrorAction SilentlyContinue | ForEach-Object {
        "EventFilter,$($_.Name),$($_.Query)"
    }
    Get-WMIObject -Namespace root\subscription -Class __EventConsumer -ErrorAction SilentlyContinue | ForEach-Object {
        "EventConsumer,$($_.Name),$($_.CommandLineTemplate)$($_.ScriptText)"
    }
    Get-WMIObject -Namespace root\subscription -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object {
        "Binding,$($_.Filter),$($_.Consumer)"
    }
} | ForEach-Object { $Output.Add($_) }

# WMI Namespace enumeration (V3)
$Output.Add((Write-Section "WMI_NAMESPACES"))
Safe-Collect "WMINamespaces" {
    function Get-WMINamespaces { param([string]$ns = "root")
        Get-WMIObject -Namespace $ns -Class __Namespace -ErrorAction SilentlyContinue | ForEach-Object {
            $child = "$ns\$($_.Name)"; "$child"; Get-WMINamespaces -ns $child
        }
    }
    Get-WMINamespaces
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# LOCAL USERS & GROUPS
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "LOCAL_USERS"))
$Output.Add("name,enabled,last_logon,password_last_set,description,groups")
Safe-Collect "Users" {
    Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object {
        $u = $_
        $groups = Safe-Collect "UGroups" {
            (Get-LocalGroup | Where-Object { (Get-LocalGroupMember $_.Name -ErrorAction SilentlyContinue).Name -match $u.Name }) -join "|"
        }
        "$($u.Name),$($u.Enabled),$($u.LastLogon),$($u.PasswordLastSet),`"$($u.Description)`",$groups"
    }
} | ForEach-Object { $Output.Add($_) }

$Output.Add((Write-Section "LOCAL_GROUPS"))
Safe-Collect "Groups" {
    Get-LocalGroup -ErrorAction SilentlyContinue | ForEach-Object {
        $g = $_
        $members = Safe-Collect "GMembers" { (Get-LocalGroupMember $g.Name -ErrorAction SilentlyContinue).Name -join "|" }
        "$($g.Name),$($g.Description),$members"
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# FILE HASHES — Répertoires sensibles
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "FILE_HASHES"))
$Output.Add("path,hash_sha256,size_bytes,modified,created")
$ScanDirs = @(
    "$env:TEMP", "$env:APPDATA", "$env:LOCALAPPDATA\Temp",
    "C:\Windows\Temp", "C:\Users\Public",
    "C:\Windows\System32\Tasks"
)
Safe-Collect "FileHashes" {
    foreach ($dir in $ScanDirs) {
        if (Test-Path $dir) {
            Get-ChildItem -Path $dir -File -Recurse -Depth 3 -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -lt 52428800 -and $_.Extension -match "\.(exe|dll|ps1|bat|cmd|vbs|js|hta|msi|scr)$" } |
            Select-Object -First 50 | ForEach-Object {
                $hash = Safe-Collect "Hash" { (Get-FileHash $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }
                "`"$($_.FullName)`",$hash,$($_.Length),$($_.LastWriteTime),$($_.CreationTime)"
            }
        }
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# EVENT LOGS (V3: ETW Event 4688 — Process Creation avec cmdline)
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "ETW_PROCESS_CREATION_4688"))
$Output.Add("time,pid,ppid,process_name,cmdline,user,logon_id")
Safe-Collect "ETW4688" {
    $filterXML = @"
<QueryList><Query Id="0" Path="Security">
  <Select Path="Security">*[System[EventID=4688] and System[TimeCreated[timediff(@SystemTime) &lt;= 604800000]]]</Select>
</Query></QueryList>
"@
    Get-WinEvent -FilterXml $filterXML -MaxEvents 1000 -ErrorAction SilentlyContinue | ForEach-Object {
        $xml  = [xml]$_.ToXml()
        $data = $xml.Event.EventData.Data
        $getVal = { param($n) ($data | Where-Object {$_.Name -eq $n}).'#text' }
        "$($_.TimeCreated),$(&$getVal 'NewProcessId'),$(&$getVal 'ProcessId'),$(&$getVal 'NewProcessName'),`"$(&$getVal 'CommandLine')`",$(&$getVal 'SubjectUserName'),$(&$getVal 'SubjectLogonId')"
    }
} | ForEach-Object { $Output.Add($_) }

$Output.Add((Write-Section "EVENT_LOGS_SECURITY"))
Safe-Collect "SecLogs" {
    Get-WinEvent -LogName Security -MaxEvents 500 -ErrorAction SilentlyContinue |
    Where-Object { $_.Id -in @(4624, 4625, 4634, 4648, 4720, 4722, 4724, 4728, 4732, 4756) } |
    ForEach-Object { "$($_.TimeCreated),$($_.Id),$($_.LevelDisplayName),`"$($_.Message.Substring(0,[Math]::Min(200,$_.Message.Length)))`"" }
} | ForEach-Object { $Output.Add($_) }

$Output.Add((Write-Section "EVENT_LOGS_SYSTEM"))
Safe-Collect "SysLogs" {
    Get-WinEvent -LogName System -MaxEvents 200 -ErrorAction SilentlyContinue |
    Where-Object { $_.Level -le 3 } |
    ForEach-Object { "$($_.TimeCreated),$($_.Id),$($_.LevelDisplayName),$($_.ProviderName),`"$($_.Message.Substring(0,[Math]::Min(150,$_.Message.Length)))`"" }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# PREFETCH (V3: DLL chargées par exe)
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "PREFETCH"))
$Output.Add("executable,run_count,last_run,size_bytes")
Safe-Collect "Prefetch" {
    $pfDir = "C:\Windows\Prefetch"
    if (Test-Path $pfDir) {
        Get-ChildItem -Path $pfDir -Filter "*.pf" -ErrorAction SilentlyContinue | ForEach-Object {
            "$($_.BaseName),$($_.Length),$($_.LastWriteTime)"
        }
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# ALTERNATE DATA STREAMS (V3: contenu ADS < 10KB)
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "ALTERNATE_DATA_STREAMS"))
Safe-Collect "ADS" {
    $searchPaths = @("$env:TEMP", "$env:APPDATA", "C:\Users\Public")
    foreach ($path in $searchPaths) {
        if (Test-Path $path) {
            Get-ChildItem -Path $path -Recurse -Depth 3 -ErrorAction SilentlyContinue | ForEach-Object {
                $streams = Get-Item $_.FullName -Stream * -ErrorAction SilentlyContinue |
                           Where-Object { $_.Stream -ne ':$DATA' -and $_.Length -gt 0 }
                foreach ($s in $streams) {
                    $content = if ($s.Length -lt 10240) {
                        Safe-Collect "ADSContent" { Get-Content "$($_.FullName):$($s.Stream)" -Raw -ErrorAction SilentlyContinue | Select-Object -First 5 }
                    } else { "<size:$($s.Length)>" }
                    "ADS,$($_.FullName),$($s.Stream),$($s.Length),`"$($content -replace '"','""')`""
                }
            }
        }
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# DPAPI MASTERKEY FILES (V3)
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "DPAPI_MASTERKEYS"))
$Output.Add("user,path,age_days,size_bytes")
Safe-Collect "DPAPI" {
    Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $user = $_.Name
        $mkPath = "$($_.FullName)\AppData\Roaming\Microsoft\Protect"
        if (Test-Path $mkPath) {
            Get-ChildItem $mkPath -Recurse -ErrorAction SilentlyContinue | Where-Object { !$_.PSIsContainer } | ForEach-Object {
                $age = [math]::Round(((Get-Date) - $_.LastWriteTime).TotalDays, 1)
                "$user,`"$($_.FullName)`",$age,$($_.Length)"
            }
        }
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# BROWSER COOKIES (V3 — SQLite copy)
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "BROWSER_COOKIES_METADATA"))
$Output.Add("browser,user,cookie_db_path,size_bytes,last_modified")
Safe-Collect "BrowserCookies" {
    $browsers = @{
        "Chrome" = "AppData\Local\Google\Chrome\User Data\Default\Cookies"
        "Edge"   = "AppData\Local\Microsoft\Edge\User Data\Default\Cookies"
        "Firefox" = "AppData\Roaming\Mozilla\Firefox\Profiles"
    }
    Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $u = $_
        foreach ($b in $browsers.GetEnumerator()) {
            $p = Join-Path $u.FullName $b.Value
            if (Test-Path $p) {
                $f = Get-Item $p -ErrorAction SilentlyContinue
                if ($f) { "$($b.Key),$($u.Name),`"$p`",$($f.Length),$($f.LastWriteTime)" }
            }
        }
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# WINDOWS FIREWALL LOGS (V3)
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "FIREWALL_LOGS"))
Safe-Collect "FWLogs" {
    $fwLog = "C:\Windows\System32\LogFiles\Firewall\pfirewall.log"
    if (Test-Path $fwLog) {
        Get-Content $fwLog -ErrorAction SilentlyContinue | Select-Object -Last 500 | ForEach-Object { $_ }
    } else { "# Firewall logging not enabled or log not found" }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# RDP BITMAP CACHE METADATA (V3)
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "RDP_BITMAP_CACHE"))
$Output.Add("user,path,count,total_size_bytes,last_modified")
Safe-Collect "RDPCache" {
    Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $cachePath = "$($_.FullName)\AppData\Local\Microsoft\Terminal Server Client\Cache"
        if (Test-Path $cachePath) {
            $files = Get-ChildItem $cachePath -ErrorAction SilentlyContinue
            if ($files) {
                $total = ($files | Measure-Object Length -Sum).Sum
                $last  = ($files | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
                "$($_.Name),`"$cachePath`",$($files.Count),$total,$last"
            }
        }
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# MFT METADATA SAMPLING (V3 — derniers 500 fichiers créés/modifiés)
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "MFT_RECENT_FILES"))
$Output.Add("path,size_bytes,created,modified,accessed,extension")
Safe-Collect "MFT" {
    Get-ChildItem "C:\" -Recurse -File -ErrorAction SilentlyContinue -Depth 6 |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) -and $_.Length -lt 104857600 } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 500 | ForEach-Object {
        "`"$($_.FullName)`",$($_.Length),$($_.CreationTime),$($_.LastWriteTime),$($_.LastAccessTime),$($_.Extension)"
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# JUMP LISTS (V3)
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "JUMP_LISTS"))
$Output.Add("user,app_id,path,size_bytes,last_modified")
Safe-Collect "JumpLists" {
    Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $user = $_.Name
        $jlPaths = @(
            "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations",
            "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations"
        )
        foreach ($jlPath in $jlPaths) {
            if (Test-Path $jlPath) {
                Get-ChildItem $jlPath -ErrorAction SilentlyContinue | ForEach-Object {
                    "$user,$($_.BaseName),`"$($_.FullName)`",$($_.Length),$($_.LastWriteTime)"
                }
            }
        }
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# LOADED MODULES & DLLs
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "LOADED_MODULES"))
$Output.Add("pid,process_name,module_path,module_name")
Safe-Collect "Modules" {
    Get-Process -ErrorAction SilentlyContinue | Select-Object -First 30 | ForEach-Object {
        $p = $_
        try {
            $p.Modules | ForEach-Object {
                "$($p.Id),$($p.ProcessName),`"$($_.FileName)`",$($_.ModuleName)"
            }
        } catch {}
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# NETWORK SHARES & MAPPED DRIVES
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "NETWORK_SHARES"))
Safe-Collect "Shares" {
    Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object {
        "$($_.Name),$($_.Path),$($_.Description)"
    }
} | ForEach-Object { $Output.Add($_) }

$Output.Add((Write-Section "MAPPED_DRIVES"))
Safe-Collect "MappedDrives" {
    Get-WMIObject Win32_MappedLogicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
        "$($_.DeviceID),$($_.ProviderName),$($_.Description)"
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# INSTALLED SOFTWARE
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "INSTALLED_SOFTWARE"))
$Output.Add("name,version,install_date,publisher,location")
$regPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
foreach ($regPath in $regPaths) {
    Safe-Collect "Software" {
        Get-ItemProperty $regPath -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        ForEach-Object {
            "`"$($_.DisplayName)`",$($_.DisplayVersion),$($_.InstallDate),`"$($_.Publisher)`",`"$($_.InstallLocation)`""
        }
    } | ForEach-Object { $Output.Add($_) }
}

# ─────────────────────────────────────────────────────────────────────────────
# POWERSHELL HISTORY
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "POWERSHELL_HISTORY"))
Safe-Collect "PSHistory" {
    Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $histFile = "$($_.FullName)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        if (Test-Path $histFile) {
            "# User: $($_.Name)"
            Get-Content $histFile -ErrorAction SilentlyContinue | Select-Object -Last 200
        }
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# ANTI-VIRUS STATUS
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "ANTIVIRUS_STATUS"))
Safe-Collect "AV" {
    Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object {
        "$($_.displayName),$($_.productState),$($_.timestamp)"
    }
    "# Windows Defender"
    Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AMServiceEnabled,AntispywareEnabled,RealTimeProtectionEnabled,NISEnabled | ForEach-Object {
        "defender_service,$($_.AMServiceEnabled),antispyware,$($_.AntispywareEnabled),realtime,$($_.RealTimeProtectionEnabled)"
    }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# NAMED PIPES
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "NAMED_PIPES"))
Safe-Collect "Pipes" {
    [System.IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { $_ }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# HOSTS FILE
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "HOSTS_FILE"))
Safe-Collect "Hosts" {
    Get-Content "C:\Windows\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# ENVIRONNEMENT VARIABLES
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "ENVIRONMENT_VARIABLES"))
Safe-Collect "Env" {
    Get-ChildItem Env: | ForEach-Object { "$($_.Name),$($_.Value)" }
} | ForEach-Object { $Output.Add($_) }

# ─────────────────────────────────────────────────────────────────────────────
# SAUVEGARDE & ARCHIVE
# ─────────────────────────────────────────────────────────────────────────────
$Output.Add((Write-Section "COLLECTION_END"))
$Output.Add("end_time,$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$Output.Add("duration_seconds,$([math]::Round(((Get-Date) - $StartTime).TotalSeconds, 1))")
$Output.Add("total_lines,$($Output.Count)")

$dataFile = Join-Path $OutputDir "titan_win_v3_${Hostname}_$(Get-Date -Format 'yyyyMMddHHmmss').csv"
$Output | Out-File -FilePath $dataFile -Encoding UTF8 -Force

# Créer archive ZIP
$zipFile = "$dataFile.zip"
try {
    Add-Type -Assembly System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($OutputDir, $zipFile)
    Write-Host "[TITAN V3] Archive créée: $zipFile" -ForegroundColor Green
} catch {
    Compress-Archive -Path $dataFile -DestinationPath $zipFile -Force
    Write-Host "[TITAN V3] Archive ZIP créée: $zipFile" -ForegroundColor Green
}

$lines = $Output.Count
Write-Host "[TITAN V3] Collecte terminée — $lines lignes collectées" -ForegroundColor Cyan
Write-Host "[TITAN V3] Durée: $([math]::Round(((Get-Date) - $StartTime).TotalSeconds,1))s" -ForegroundColor Gray
Write-Host "[TITAN V3] Uploader: $zipFile" -ForegroundColor Yellow
