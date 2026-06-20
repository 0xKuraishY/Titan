"""
TITAN V3 — YARA Engine
Scanner de fichiers avec yara-python (fallback regex si absent).
30 règles pré-installées : Mimikatz, CobaltStrike, webshells, ransomware, etc.
"""

import re
import os
import json
import logging
import urllib.request
import urllib.error
from datetime import datetime

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# 30 RÈGLES YARA PRÉ-INSTALLÉES
# ─────────────────────────────────────────────────────────────────────────────

BUILTIN_RULES = [
    {
        "name": "Mimikatz_Strings",
        "description": "Détecte des chaînes caractéristiques de Mimikatz (credential dumping)",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["credential-dumping", "T1003.001", "windows"],
        "content": """rule Mimikatz_Strings {
    meta:
        description = "Detects Mimikatz credential dumping tool"
        severity = "critical"
        author = "TITAN Team"
    strings:
        $s1 = "mimikatz" nocase
        $s2 = "sekurlsa" nocase
        $s3 = "lsadump" nocase
        $s4 = "kerberos::golden" nocase
        $s5 = "privilege::debug" nocase
        $s6 = "crypto::certificates" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)mimikatz", r"(?i)sekurlsa", r"(?i)lsadump",
                           r"(?i)kerberos::golden", r"(?i)privilege::debug"]
    },
    {
        "name": "CobaltStrike_Beacon",
        "description": "Détecte la configuration ou les marqueurs de CobaltStrike Beacon",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["c2", "T1059", "windows", "linux"],
        "content": """rule CobaltStrike_Beacon {
    meta:
        description = "Detects CobaltStrike Beacon indicators"
        severity = "critical"
    strings:
        $s1 = "cobalt strike" nocase
        $s2 = "beacon.dll" nocase
        $s3 = "%s (admin)" nocase
        $s4 = "ReflectiveDLLInjection" nocase
        $s5 = "cobaltstrike" nocase
        $cs_cfg = { 69 68 69 68 69 6B }
    condition:
        any of ($s*) or $cs_cfg
}""",
        "regex_fallback": [r"(?i)cobalt.?strike", r"(?i)beacon\.dll",
                           r"(?i)ReflectiveDLL", r"(?i)cobaltstrike"]
    },
    {
        "name": "Meterpreter_Payload",
        "description": "Détecte Meterpreter (payload Metasploit Framework)",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["c2", "T1059", "metasploit"],
        "content": """rule Meterpreter_Payload {
    meta:
        description = "Detects Meterpreter payload strings"
        severity = "critical"
    strings:
        $s1 = "meterpreter" nocase
        $s2 = "stdapi_" nocase
        $s3 = "priv_elevate" nocase
        $s4 = "msfvenom" nocase
        $s5 = "metepreter" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)meterpreter", r"(?i)stdapi_",
                           r"(?i)priv_elevate", r"(?i)msfvenom"]
    },
    {
        "name": "Webshell_ChinaChopper",
        "description": "Détecte le webshell China Chopper",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["webshell", "T1505.003", "web"],
        "content": """rule Webshell_ChinaChopper {
    meta:
        description = "Detects China Chopper webshell"
        severity = "critical"
    strings:
        $s1 = "eval(Request" nocase
        $s2 = "eval(base64_decode" nocase
        $s3 = "@eval(" nocase
        $s4 = "System.Reflection.Assembly.Load" nocase
        $s5 = "Response.Write(eval(" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)eval\(Request", r"(?i)eval\(base64_decode",
                           r"@eval\(", r"(?i)Response\.Write\(eval\("]
    },
    {
        "name": "Webshell_WSO",
        "description": "Détecte le webshell WSO (Web Shell by oRb)",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["webshell", "T1505.003", "web"],
        "content": """rule Webshell_WSO {
    meta:
        description = "Detects WSO webshell"
        severity = "critical"
    strings:
        $s1 = "wso_version" nocase
        $s2 = "FilesMan" nocase
        $s3 = "WSO Shell" nocase
        $s4 = "gzinflate(base64_decode" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)wso_version", r"(?i)FilesMan",
                           r"(?i)WSO Shell", r"(?i)gzinflate\(base64_decode"]
    },
    {
        "name": "Ransomware_ShadowDelete",
        "description": "Détecte la suppression de shadow copies (comportement ransomware)",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["ransomware", "T1490", "windows"],
        "content": """rule Ransomware_ShadowDelete {
    meta:
        description = "Detects shadow copy deletion commands"
        severity = "critical"
    strings:
        $s1 = "vssadmin delete shadows" nocase
        $s2 = "wmic shadowcopy delete" nocase
        $s3 = "bcdedit /set {default} recoveryenabled No" nocase
        $s4 = "wbadmin DELETE CATALOG" nocase
        $s5 = "Get-WmiObject Win32_ShadowCopy" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)vssadmin.{0,5}delete.{0,5}shadows",
                           r"(?i)wmic.{0,5}shadowcopy.{0,5}delete",
                           r"(?i)bcdedit.*recoveryenabled",
                           r"(?i)wbadmin.{0,5}DELETE.{0,5}CATALOG"]
    },
    {
        "name": "PowerShell_Obfuscation",
        "description": "Détecte des patterns d'obfuscation PowerShell",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["obfuscation", "T1027", "powershell", "T1059.001"],
        "content": """rule PowerShell_Obfuscation {
    meta:
        description = "Detects PowerShell obfuscation patterns"
        severity = "high"
    strings:
        $s1 = "EncodedCommand" nocase
        $s2 = "FromBase64String" nocase
        $s3 = "IEX(" nocase
        $s4 = "Invoke-Expression" nocase
        $s5 = "-enc " nocase
        $s6 = "downloadstring" nocase
        $s7 = "bypass" nocase
        $s8 = "-nop -w hidden" nocase
    condition:
        3 of them
}""",
        "regex_fallback": [r"(?i)EncodedCommand", r"(?i)FromBase64String",
                           r"(?i)IEX\(", r"(?i)Invoke-Expression",
                           r"(?i)downloadstring"]
    },
    {
        "name": "UPX_Packer",
        "description": "Détecte des binaires packés avec UPX",
        "severity": "medium",
        "author": "TITAN Team",
        "tags": ["packer", "T1027.002"],
        "content": """rule UPX_Packer {
    meta:
        description = "Detects UPX packed binary"
        severity = "medium"
    strings:
        $s1 = "UPX0" nocase
        $s2 = "UPX1" nocase
        $s3 = "This file is packed with the UPX executable packer"
    condition:
        any of them
}""",
        "regex_fallback": [r"UPX0", r"UPX1",
                           r"packed with the UPX"]
    },
    {
        "name": "MPRESS_Packer",
        "description": "Détecte des binaires packés avec MPRESS",
        "severity": "medium",
        "author": "TITAN Team",
        "tags": ["packer", "T1027.002"],
        "content": """rule MPRESS_Packer {
    meta:
        description = "Detects MPRESS packed binary"
        severity = "medium"
    strings:
        $s1 = ".MPRESS1"
        $s2 = ".MPRESS2"
        $s3 = "MPRESS" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"\.MPRESS1", r"\.MPRESS2"]
    },
    {
        "name": "Dropper_Patterns",
        "description": "Détecte des patterns de dropper malveillant",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["dropper", "T1105", "T1027"],
        "content": """rule Dropper_Patterns {
    meta:
        description = "Detects common dropper patterns"
        severity = "high"
    strings:
        $s1 = "CreateDropper" nocase
        $s2 = "WriteDropper" nocase
        $s3 = "DropPayload" nocase
        $s4 = "CreateProcessA" nocase
        $s5 = "VirtualAlloc" nocase
        $s6 = "WinExec" nocase
    condition:
        3 of them
}""",
        "regex_fallback": [r"(?i)CreateDropper", r"(?i)WriteDropper",
                           r"(?i)DropPayload", r"(?i)VirtualAlloc"]
    },
    {
        "name": "LOLBas_Abuse",
        "description": "Détecte l'abus de binaires légitimes Windows (LOLBas)",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["lolbas", "T1218", "windows"],
        "content": """rule LOLBas_Abuse {
    meta:
        description = "Detects LOLBas abuse patterns"
        severity = "high"
    strings:
        $s1 = "certutil -decode" nocase
        $s2 = "certutil -urlcache" nocase
        $s3 = "mshta vbscript" nocase
        $s4 = "regsvr32 /s /n /u" nocase
        $s5 = "wscript.shell" nocase
        $s6 = "bitsadmin /transfer" nocase
        $s7 = "rundll32.exe javascript:" nocase
        $s8 = "msiexec /q /i http" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)certutil.{0,5}-decode",
                           r"(?i)certutil.{0,5}-urlcache",
                           r"(?i)mshta.{0,5}vbscript",
                           r"(?i)bitsadmin.{0,5}/transfer"]
    },
    {
        "name": "Ransomware_WannaCry",
        "description": "Détecte des indicateurs de WannaCry ransomware",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["ransomware", "T1486", "wannacry"],
        "content": """rule Ransomware_WannaCry {
    meta:
        description = "Detects WannaCry ransomware"
        severity = "critical"
    strings:
        $s1 = "WANACRY!" wide ascii
        $s2 = "WannaCrypt" wide ascii nocase
        $s3 = ".wncry" wide ascii nocase
        $s4 = "@WanaDecryptor@.exe" wide ascii
        $s5 = "tasksche.exe" wide ascii nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"WANACRY!", r"(?i)WannaCrypt",
                           r"(?i)\.wncry", r"(?i)@WanaDecryptor@\.exe"]
    },
    {
        "name": "Ransomware_Ryuk",
        "description": "Détecte des indicateurs de Ryuk/Conti ransomware",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["ransomware", "T1486", "ryuk", "conti"],
        "content": """rule Ransomware_Ryuk {
    meta:
        description = "Detects Ryuk/Conti ransomware"
        severity = "critical"
    strings:
        $s1 = "RyukReadMe.txt" nocase
        $s2 = "RYUK" nocase
        $s3 = "readme.conti.txt" nocase
        $s4 = "CONTI" nocase
        $s5 = "No system is safe" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)RyukReadMe", r"(?i)\bRYUK\b",
                           r"(?i)readme\.conti", r"(?i)\bCONTI\b"]
    },
    {
        "name": "Credential_Access_LSASS",
        "description": "Détecte des accès ou dumps de LSASS",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["credential-dumping", "T1003.001", "windows"],
        "content": """rule Credential_Access_LSASS {
    meta:
        description = "Detects LSASS memory access/dump"
        severity = "critical"
    strings:
        $s1 = "lsass.exe" nocase
        $s2 = "MiniDumpWriteDump" nocase
        $s3 = "procdump" nocase
        $s4 = "dumpert" nocase
        $s5 = "nanodump" nocase
        $s6 = "HandleToLsass" nocase
    condition:
        2 of them
}""",
        "regex_fallback": [r"(?i)MiniDumpWriteDump", r"(?i)procdump",
                           r"(?i)dumpert", r"(?i)nanodump"]
    },
    {
        "name": "Persistence_Registry_Run",
        "description": "Détecte des modifications de clés Run pour persistance",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["persistence", "T1547.001", "windows"],
        "content": """rule Persistence_Registry_Run {
    meta:
        description = "Detects suspicious registry Run key modifications"
        severity = "high"
    strings:
        $s1 = "CurrentVersion\\Run" nocase
        $s2 = "CurrentVersion\\RunOnce" nocase
        $s3 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" nocase
        $s4 = "AppInit_DLLs" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)CurrentVersion\\Run",
                           r"(?i)AppInit_DLLs",
                           r"(?i)Winlogon.*Shell"]
    },
    {
        "name": "Network_TOR_Traffic",
        "description": "Détecte des indicateurs de trafic TOR ou proxy",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["network", "T1090.003", "exfiltration"],
        "content": """rule Network_TOR_Traffic {
    meta:
        description = "Detects TOR network indicators"
        severity = "high"
    strings:
        $s1 = ".onion" nocase
        $s2 = "tor2web" nocase
        $s3 = "Tor Browser" nocase
        $s4 = "torrc" nocase
        $s5 = "9050" nocase
        $s6 = "9150" nocase
    condition:
        2 of them
}""",
        "regex_fallback": [r"(?i)\.onion\b", r"(?i)tor2web",
                           r"(?i)Tor Browser", r"(?i)torrc"]
    },
    {
        "name": "Keylogger_Indicators",
        "description": "Détecte des fonctions de keylogging",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["keylogger", "T1056.001", "windows"],
        "content": """rule Keylogger_Indicators {
    meta:
        description = "Detects keylogger API usage"
        severity = "high"
    strings:
        $s1 = "SetWindowsHookEx" nocase
        $s2 = "GetAsyncKeyState" nocase
        $s3 = "GetKeyState" nocase
        $s4 = "keystrokes" nocase
        $s5 = "keystroke" nocase
    condition:
        2 of them
}""",
        "regex_fallback": [r"(?i)SetWindowsHookEx",
                           r"(?i)GetAsyncKeyState", r"(?i)GetKeyState"]
    },
    {
        "name": "Process_Injection",
        "description": "Détecte des techniques d'injection de processus",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["injection", "T1055", "windows"],
        "content": """rule Process_Injection {
    meta:
        description = "Detects process injection techniques"
        severity = "high"
    strings:
        $s1 = "VirtualAllocEx" nocase
        $s2 = "WriteProcessMemory" nocase
        $s3 = "CreateRemoteThread" nocase
        $s4 = "NtUnmapViewOfSection" nocase
        $s5 = "QueueUserAPC" nocase
        $s6 = "SetThreadContext" nocase
    condition:
        3 of them
}""",
        "regex_fallback": [r"(?i)VirtualAllocEx", r"(?i)WriteProcessMemory",
                           r"(?i)CreateRemoteThread", r"(?i)NtUnmapViewOfSection"]
    },
    {
        "name": "AMSI_Bypass",
        "description": "Détecte des techniques de bypass AMSI",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["defense-evasion", "T1562.001", "powershell"],
        "content": """rule AMSI_Bypass {
    meta:
        description = "Detects AMSI bypass techniques"
        severity = "high"
    strings:
        $s1 = "amsiInitFailed" nocase
        $s2 = "AmsiScanBuffer" nocase
        $s3 = "AmsiUtils" nocase
        $s4 = "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')" nocase
        $s5 = "amsi.dll" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)amsiInitFailed", r"(?i)AmsiScanBuffer",
                           r"(?i)AmsiUtils", r"(?i)amsi\.dll"]
    },
    {
        "name": "Scheduled_Task_Persistence",
        "description": "Détecte la création de tâches planifiées malveillantes",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["persistence", "T1053.005", "windows"],
        "content": """rule Scheduled_Task_Persistence {
    meta:
        description = "Detects malicious scheduled task creation"
        severity = "high"
    strings:
        $s1 = "schtasks /create" nocase
        $s2 = "at \\\\localhost" nocase
        $s3 = "Register-ScheduledTask" nocase
        $s4 = "New-ScheduledTask" nocase
        $s5 = "ITaskService" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)schtasks.{0,5}/create",
                           r"(?i)Register-ScheduledTask",
                           r"(?i)New-ScheduledTask"]
    },
    {
        "name": "SSH_Backdoor_Linux",
        "description": "Détecte des backdoors SSH sur Linux",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["backdoor", "T1098.004", "linux"],
        "content": """rule SSH_Backdoor_Linux {
    meta:
        description = "Detects SSH backdoor indicators on Linux"
        severity = "critical"
    strings:
        $s1 = "authorized_keys" nocase
        $s2 = "ssh-rsa AAAA" nocase
        $s3 = "PermitRootLogin yes" nocase
        $s4 = "PasswordAuthentication yes" nocase
        $s5 = "GatewayPorts yes" nocase
    condition:
        2 of them
}""",
        "regex_fallback": [r"(?i)authorized_keys",
                           r"(?i)PermitRootLogin yes",
                           r"(?i)GatewayPorts yes"]
    },
    {
        "name": "Rootkit_Linux_Indicators",
        "description": "Détecte des indicateurs de rootkit Linux",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["rootkit", "T1014", "linux"],
        "content": """rule Rootkit_Linux_Indicators {
    meta:
        description = "Detects Linux rootkit indicators"
        severity = "critical"
    strings:
        $s1 = "/proc/net/tcp" nocase
        $s2 = "sys_call_table" nocase
        $s3 = "hide_pid" nocase
        $s4 = "diamorphine" nocase
        $s5 = "reptile" nocase
        $s6 = "libprocesshider" nocase
    condition:
        any of ($s2, $s3, $s4, $s5, $s6)
}""",
        "regex_fallback": [r"(?i)sys_call_table", r"(?i)hide_pid",
                           r"(?i)diamorphine", r"(?i)reptile",
                           r"(?i)libprocesshider"]
    },
    {
        "name": "Data_Exfil_Archive",
        "description": "Détecte des patterns d'exfiltration par archivage",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["exfiltration", "T1560.001"],
        "content": """rule Data_Exfil_Archive {
    meta:
        description = "Detects data exfiltration via archive"
        severity = "high"
    strings:
        $s1 = "7z.exe a" nocase
        $s2 = "winrar.exe a" nocase
        $s3 = "rclone" nocase
        $s4 = "mega.nz" nocase
        $s5 = "gofile.io" nocase
        $s6 = "anonfiles" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)7z\.exe.{0,5}a\b", r"(?i)rclone",
                           r"(?i)mega\.nz", r"(?i)anonfiles"]
    },
    {
        "name": "Lateral_Movement_PSExec",
        "description": "Détecte des outils de mouvement latéral (PsExec, WMI)",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["lateral-movement", "T1021.002", "T1047"],
        "content": """rule Lateral_Movement_PSExec {
    meta:
        description = "Detects PSExec and WMI lateral movement"
        severity = "high"
    strings:
        $s1 = "psexec" nocase
        $s2 = "\\\\ADMIN$" nocase
        $s3 = "wmiexec" nocase
        $s4 = "impacket" nocase
        $s5 = "invoke-psexec" nocase
        $s6 = "SharpExec" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)psexec", r"(?i)wmiexec",
                           r"(?i)impacket", r"(?i)SharpExec"]
    },
    {
        "name": "Defense_Evasion_Timestomp",
        "description": "Détecte des modifications de timestamps (timestomping)",
        "severity": "medium",
        "author": "TITAN Team",
        "tags": ["defense-evasion", "T1070.006"],
        "content": """rule Defense_Evasion_Timestomp {
    meta:
        description = "Detects timestomping"
        severity = "medium"
    strings:
        $s1 = "timestomp" nocase
        $s2 = "SetFileTime" nocase
        $s3 = "NtSetInformationFile" nocase
        $s4 = "Invoke-TimeStomp" nocase
        $s5 = "touch -t" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)timestomp", r"(?i)SetFileTime",
                           r"(?i)NtSetInformationFile"]
    },
    {
        "name": "Recon_ADFind",
        "description": "Détecte l'utilisation d'AdFind pour la reconnaissance AD",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["discovery", "T1018", "T1069.002", "active-directory"],
        "content": """rule Recon_ADFind {
    meta:
        description = "Detects AdFind or BloodHound for AD recon"
        severity = "high"
    strings:
        $s1 = "adfind" nocase
        $s2 = "bloodhound" nocase
        $s3 = "sharphound" nocase
        $s4 = "ldap://RootDSE" nocase
        $s5 = "-f objectClass=computer" nocase
        $s6 = "Invoke-BloodHound" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)adfind", r"(?i)bloodhound",
                           r"(?i)sharphound", r"(?i)Invoke-BloodHound"]
    },
    {
        "name": "Cryptocurrency_Miner",
        "description": "Détecte des mineurs de cryptomonnaie",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["cryptominer", "T1496"],
        "content": """rule Cryptocurrency_Miner {
    meta:
        description = "Detects cryptocurrency miner"
        severity = "high"
    strings:
        $s1 = "xmrig" nocase
        $s2 = "monero" nocase
        $s3 = "stratum+tcp://" nocase
        $s4 = "mining pool" nocase
        $s5 = "cryptonight" nocase
        $s6 = "pool.minexmr.com" nocase
    condition:
        2 of them
}""",
        "regex_fallback": [r"(?i)xmrig", r"(?i)stratum\+tcp://",
                           r"(?i)cryptonight", r"(?i)mining.pool"]
    },
    {
        "name": "Stealer_Generic",
        "description": "Détecte des stealers génériques (Vidar, Raccoon, RedLine)",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["stealer", "T1539", "T1555"],
        "content": """rule Stealer_Generic {
    meta:
        description = "Detects generic stealer malware"
        severity = "critical"
    strings:
        $s1 = "vidar" nocase
        $s2 = "raccoon" nocase
        $s3 = "redline" nocase
        $s4 = "azorult" nocase
        $s5 = "formbook" nocase
        $s6 = "grab_cookies" nocase
        $s7 = "steal_passwords" nocase
    condition:
        any of them
}""",
        "regex_fallback": [r"(?i)\bvidar\b", r"(?i)raccoon.stealer",
                           r"(?i)redline.stealer", r"(?i)azorult",
                           r"(?i)grab_cookies", r"(?i)steal_passwords"]
    },
    {
        "name": "Reverse_Shell",
        "description": "Détecte des one-liners de reverse shell",
        "severity": "critical",
        "author": "TITAN Team",
        "tags": ["c2", "T1059", "reverse-shell"],
        "content": """rule Reverse_Shell {
    meta:
        description = "Detects common reverse shell patterns"
        severity = "critical"
    strings:
        $s1 = "bash -i >& /dev/tcp/" nocase
        $s2 = "nc -e /bin/bash" nocase
        $s3 = "ncat -e /bin/bash" nocase
        $s4 = "/bin/sh -i" nocase
        $s5 = "socket.connect" nocase
        $s6 = "os.dup2(s.fileno(),0)" nocase
    condition:
        any of ($s1, $s2, $s3, $s6)
}""",
        "regex_fallback": [r"bash -i >&.{0,5}/dev/tcp/",
                           r"(?i)nc -e /bin/bash",
                           r"(?i)os\.dup2\(s\.fileno"]
    },
    {
        "name": "WMI_Persistence",
        "description": "Détecte la persistance via WMI subscriptions",
        "severity": "high",
        "author": "TITAN Team",
        "tags": ["persistence", "T1546.003", "wmi", "windows"],
        "content": """rule WMI_Persistence {
    meta:
        description = "Detects WMI event subscription persistence"
        severity = "high"
    strings:
        $s1 = "__EventFilter" nocase
        $s2 = "__EventConsumer" nocase
        $s3 = "ActiveScriptEventConsumer" nocase
        $s4 = "CommandLineEventConsumer" nocase
        $s5 = "Set-WmiInstance" nocase
    condition:
        2 of them
}""",
        "regex_fallback": [r"(?i)__EventFilter", r"(?i)__EventConsumer",
                           r"(?i)ActiveScriptEventConsumer",
                           r"(?i)CommandLineEventConsumer"]
    },
]


# ─────────────────────────────────────────────────────────────────────────────
# MOTEUR DE SCAN
# ─────────────────────────────────────────────────────────────────────────────

def _try_import_yara():
    try:
        import yara
        return yara
    except ImportError:
        return None


def compile_rule(rule_content: str):
    """Compile une règle YARA. Retourne (compiled, error_msg)."""
    yara = _try_import_yara()
    if not yara:
        return None, "yara-python non installé (mode regex)"
    try:
        compiled = yara.compile(source=rule_content)
        return compiled, None
    except Exception as e:
        return None, str(e)


def scan_text_content(content: str, rules_db: list) -> list:
    """
    Scanne du contenu textuel contre toutes les règles actives.
    rules_db : liste de dicts {name, content, regex_fallback, ...}
    Retourne [{rule_name, matched_strings, offset}, ...]
    """
    hits = []
    yara = _try_import_yara()

    for rule in rules_db:
        if not rule.get("is_active", True):
            continue

        matched_strings = []

        if yara and rule.get("content"):
            try:
                compiled = yara.compile(source=rule["content"])
                matches  = compiled.match(data=content.encode("utf-8", errors="replace"))
                for match in matches:
                    for string_match in match.strings:
                        matched_strings.append({
                            "offset":  string_match.instances[0].offset if string_match.instances else 0,
                            "value":   str(string_match.instances[0].matched_data
                                          if string_match.instances else ""),
                        })
            except Exception as e:
                logger.debug(f"YARA scan error for rule {rule['name']}: {e}")
        else:
            # Fallback regex
            for pattern in rule.get("regex_fallback", []):
                try:
                    for m in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
                        matched_strings.append({
                            "offset": m.start(),
                            "value":  m.group(0)[:80],
                        })
                except re.error:
                    pass

        if matched_strings:
            hits.append({
                "rule_name":      rule["name"],
                "severity":       rule.get("severity", "medium"),
                "matched_strings": matched_strings[:5],
                "count":          len(matched_strings),
            })

    return hits


def seed_yara_rules(db, YaraRule):
    """Insère les règles YARA builtin en DB si absentes."""
    if YaraRule.query.count() > 0:
        return
    for r in BUILTIN_RULES:
        rule = YaraRule(
            name         = r["name"],
            content      = r["content"],
            description  = r["description"],
            severity     = r["severity"],
            author       = r["author"],
            tags         = json.dumps(r["tags"]),
            regex_fallback = json.dumps(r.get("regex_fallback", [])),
            is_active    = True,
            hit_count    = 0,
        )
        db.session.add(rule)
    db.session.commit()
    logger.info(f"YARA: {len(BUILTIN_RULES)} règles pré-installées")


# ─────────────────────────────────────────────────────────────────────────────
# IMPORT EN MASSE DE RÈGLES YARA DEPUIS GITHUB (sources réputées)
# ─────────────────────────────────────────────────────────────────────────────
# Chaque entrée : (url_raw, auteur). Les fichiers Elastic contiennent souvent
# plusieurs règles auto-contenues → excellent rapport volume/fiabilité.
# Un 404 sur une source est ignoré silencieusement (les autres sont importées).
_EL = "https://raw.githubusercontent.com/elastic/protections-artifacts/main/yara/rules/"
YARA_GITHUB_SOURCES = [
    (_EL + "Windows_Trojan_CobaltStrike.yar",  "Elastic"),
    (_EL + "Windows_Trojan_Metasploit.yar",    "Elastic"),
    (_EL + "Windows_Trojan_AsyncRAT.yar",       "Elastic"),
    (_EL + "Windows_Trojan_Emotet.yar",         "Elastic"),
    (_EL + "Windows_Trojan_Qbot.yar",           "Elastic"),
    (_EL + "Windows_Trojan_IcedID.yar",         "Elastic"),
    (_EL + "Windows_Trojan_RedLineStealer.yar", "Elastic"),
    (_EL + "Windows_Ransomware_Lockbit.yar",    "Elastic"),
    (_EL + "Windows_Ransomware_Conti.yar",      "Elastic"),
    (_EL + "Windows_Ransomware_Blackcat.yar",   "Elastic"),
    (_EL + "Windows_Hacktool_Mimikatz.yar",     "Elastic"),
    (_EL + "Windows_Hacktool_Rubeus.yar",       "Elastic"),
    (_EL + "Linux_Trojan_Mirai.yar",            "Elastic"),
    (_EL + "Linux_Trojan_Gafgyt.yar",           "Elastic"),
    (_EL + "Multi_Generic_Threat.yar",          "Elastic"),
    ("https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/thor-hacktools.yar", "Florian Roth"),
    ("https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_webshells.yar",  "Florian Roth"),
    ("https://raw.githubusercontent.com/Yara-Rules/rules/master/malware/MALW_AZORULT.yar",       "Yara-Rules"),
    ("https://raw.githubusercontent.com/Yara-Rules/rules/master/email/EXPLOIT_CVE.yar",          "Yara-Rules"),
]


def _parse_yara_text(text: str, author: str):
    """Découpe un fichier .yar en règles individuelles (équilibrage d'accolades).
    Extrait nom, tags et description (meta). Tolérant aux fichiers à modules."""
    rules = []
    for m in re.finditer(r'(?:^|\n)[ \t]*(?:private\s+|global\s+)*rule\s+([A-Za-z_]\w*)', text):
        name = m.group(1)
        brace = text.find('{', m.end())
        if brace == -1:
            continue
        depth, i, end = 0, brace, None
        while i < len(text):
            c = text[i]
            if c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
            i += 1
        if end is None:
            continue
        content = text[m.start():end].strip()
        dm = re.search(r'description\s*=\s*"([^"]{0,300})"', content)
        desc = dm.group(1) if dm else f"Imported from {author}"
        tm = re.search(r'rule\s+\w+\s*:\s*([^\{\n]+)\{?', content)
        tags = tm.group(1).split() if tm else []
        rules.append({"name": name, "content": content, "description": desc, "tags": tags})
    return rules


def import_rules_from_github(db, YaraRule, sources=None, max_total=2000):
    """Importe en masse des règles YARA depuis des dépôts GitHub réputés.
    Idempotent : ignore les règles dont le nom existe déjà. Retourne (ajoutées, sources_ok)."""
    sources = sources or YARA_GITHUB_SOURCES
    existing = {r.name for r in YaraRule.query.with_entities(YaraRule.name).all()}
    added, ok_sources = 0, 0
    for url, author in sources:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "TITAN-DFIR/3.0"})
            with urllib.request.urlopen(req, timeout=25) as resp:
                text = resp.read().decode("utf-8", errors="replace")
            parsed = _parse_yara_text(text, author)
            if parsed:
                ok_sources += 1
            for r in parsed:
                if r["name"] in existing or added >= max_total:
                    continue
                existing.add(r["name"])
                db.session.add(YaraRule(
                    name=r["name"], content=r["content"], description=r["description"][:300],
                    severity="high", author=author, tags=json.dumps(r["tags"]),
                    regex_fallback=json.dumps([]), is_active=True, hit_count=0,
                ))
                added += 1
            db.session.commit()
            logger.info(f"YARA import {url.split('/')[-1]}: {len(parsed)} règles ({author})")
        except Exception as e:
            logger.warning(f"YARA import skip {url}: {e}")
            db.session.rollback()
    logger.info(f"YARA import GitHub terminé: +{added} règles depuis {ok_sources} sources")
    return added, ok_sources


def scan_machine_data(machine_text: str, db, YaraRule, YaraHit, machine_id: int):
    """
    Scanne les données d'une machine et stocke les hits en DB.
    machine_text : tout le texte CSV/JSON des données collectées
    """
    rules = YaraRule.query.filter_by(is_active=True).all()
    rules_data = []
    for r in rules:
        rules_data.append({
            "id":              r.id,
            "name":            r.name,
            "content":         r.content,
            "regex_fallback":  json.loads(r.regex_fallback) if r.regex_fallback else [],
            "severity":        r.severity,
            "is_active":       r.is_active,
        })

    hits = scan_text_content(machine_text, rules_data)

    new_hits = 0
    for hit in hits:
        rule = YaraRule.query.filter_by(name=hit["rule_name"]).first()
        if rule:
            rule.hit_count = (rule.hit_count or 0) + 1
            for ms in hit["matched_strings"][:3]:
                yh = YaraHit(
                    rule_id        = rule.id,
                    machine_id     = machine_id,
                    filename       = "machine_data",
                    matched_string = ms.get("value", "")[:200],
                    offset         = ms.get("offset", 0),
                    created_at     = datetime.utcnow(),
                )
                db.session.add(yh)
                new_hits += 1

    db.session.commit()
    logger.info(f"YARA: {new_hits} hits pour machine {machine_id}")
    return hits
