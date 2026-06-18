"""
TITAN V3 — APT Attribution Database
30 groupes APT avec TTPs MITRE, IOC patterns, secteurs cibles.
Scoring engine : compare IOC machine vs signatures → confidence 0-100%.
"""

import json
import re

# ─────────────────────────────────────────────────────────────────────────────
# BASE DE DONNÉES APT (30 groupes)
# ─────────────────────────────────────────────────────────────────────────────

APT_DATABASE = [
    {
        "name": "Lazarus Group",
        "aliases": ["HIDDEN COBRA", "Guardians of Peace", "APT-C-26", "Zinc"],
        "origin": "NK",
        "flag": "🇰🇵",
        "description": "Groupe étatique nord-coréen actif depuis 2009. Ciblage financier, espionnage, sabotage. Responsable de WannaCry.",
        "sectors": ["financial", "crypto", "government", "defense", "media"],
        "ttps": [
            "T1566.001", "T1055.001", "T1059.001", "T1059.003", "T1078",
            "T1140", "T1070.001", "T1003.001", "T1021.002", "T1105",
            "T1041", "T1486", "T1489", "T1490", "T1018"
        ],
        "tools": ["mimikatz", "wannacry", "destover", "fastcash", "hoplight", "blindingcan"],
        "c2_patterns": [r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:443\b", r"(?:hxxp|http)://[a-z0-9]{8,12}\.(?:com|net)"],
        "mutex": ["\\BaseNamedObjects\\TelemetryObject", "Global\\MsWinZonesCacheCounterMutexA"],
        "registry_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsDefender"],
        "file_patterns": [r"(?i)\.dll\.mui$", r"(?i)update\.exe$", r"(?i)svhost\.exe$"],
        "weight_hash": 30, "weight_string": 25, "weight_network": 20, "weight_behavior": 25
    },
    {
        "name": "APT28 (Fancy Bear)",
        "aliases": ["Sofacy", "STRONTIUM", "Sednit", "Pawn Storm", "Tsar Team"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "GRU russe (Unité 26165). Espionnage politique et militaire mondial. Intervention élections US 2016.",
        "sectors": ["government", "defense", "aerospace", "media", "ngo", "think_tank"],
        "ttps": [
            "T1566.002", "T1059.001", "T1078", "T1110.003", "T1003.001",
            "T1056.001", "T1071.001", "T1090", "T1573.001", "T1583.001",
            "T1588.002", "T1547.001", "T1053.005", "T1021.001", "T1136.001"
        ],
        "tools": ["x-agent", "x-tunnel", "sofacy", "seduploader", "zebrocy", "komplex"],
        "c2_patterns": [r"(?i)office365?\.(?:com|net|org)", r"(?i)microsoft-update\.(?:org|net)"],
        "mutex": ["Global\\Mutex_XAgent", "{D6D4F90D-4E4B-4F56-9A37-9D2D3E07DE4C}"],
        "registry_keys": ["HKCU\\Software\\Microsoft\\Office\\Outlook\\Addins"],
        "file_patterns": [r"(?i)winword\.exe\.lnk$", r"(?i)\.xll$", r"(?i)mso\.dll$"],
        "weight_hash": 20, "weight_string": 30, "weight_network": 30, "weight_behavior": 20
    },
    {
        "name": "APT29 (Cozy Bear)",
        "aliases": ["Dukes", "NOBELIUM", "The Dukes", "Dark Halo", "SolarStorm"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "SVR russe. Opérations d'espionnage très ciblées, longue persistance. Responsable de SolarWinds/SUNBURST.",
        "sectors": ["government", "defense", "healthcare", "research", "ngo"],
        "ttps": [
            "T1195.002", "T1059.001", "T1055.001", "T1078.004", "T1027",
            "T1070.003", "T1140", "T1071.001", "T1573.002", "T1550.001",
            "T1560.001", "T1082", "T1083", "T1016", "T1057"
        ],
        "tools": ["sunburst", "teardrop", "raindrop", "mimikatz", "cobalt strike", "wmi ghostrat"],
        "c2_patterns": [r"(?i)avsvmcloud\.com", r"(?i)[a-z]{8,16}\.(?:azurewebsites|cloudfront)\.net"],
        "mutex": ["Global\\{AFDD3F79-DA29-4E21-BBAB-44FD34000000}"],
        "registry_keys": ["HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit"],
        "file_patterns": [r"(?i)solarwinds.*\.dll$", r"(?i)avsvmcloud"],
        "weight_hash": 25, "weight_string": 25, "weight_network": 30, "weight_behavior": 20
    },
    {
        "name": "APT41",
        "aliases": ["Double Dragon", "Winnti", "Barium", "Axiom", "Bronze Atlas"],
        "origin": "CN",
        "flag": "🇨🇳",
        "description": "Groupe APT chinois double-mandat : espionnage étatique + cybercriminalité. Très polyvalent.",
        "sectors": ["healthcare", "telecom", "technology", "gaming", "financial", "government"],
        "ttps": [
            "T1190", "T1059.001", "T1059.003", "T1027", "T1055",
            "T1078", "T1003.002", "T1021.006", "T1105", "T1071.001",
            "T1574.002", "T1547.001", "T1543.003", "T1053.005", "T1070"
        ],
        "tools": ["winnti", "dustpan", "speculoos", "keyplug", "shadowpad", "crosswalk"],
        "c2_patterns": [r"(?i)[a-z]{4,8}\.microsoftupdate\.(?:online|net)", r"(?i)update\.microsoft-security\.(?:com|net)"],
        "mutex": ["Global\\WinSta0\\Default"],
        "registry_keys": ["HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinHvr"],
        "file_patterns": [r"(?i)winnti", r"(?i)shadowpad", r"(?i)\.nls$"],
        "weight_hash": 25, "weight_string": 25, "weight_network": 25, "weight_behavior": 25
    },
    {
        "name": "Equation Group",
        "aliases": ["EQGRP", "Tilded Team", "NSA/TAO"],
        "origin": "US",
        "flag": "🇺🇸",
        "description": "NSA/TAO. Arsenal le plus sophistiqué jamais observé. GrayFish, Regin, CANDYGRAM, firmwares HDD.",
        "sectors": ["government", "telecom", "nuclear", "energy", "financial"],
        "ttps": [
            "T1542.001", "T1542.003", "T1014", "T1205", "T1090.003",
            "T1027.002", "T1055.001", "T1106", "T1070", "T1036"
        ],
        "tools": ["doublepulsar", "eternalblue", "eternalromance", "grayfish", "regin"],
        "c2_patterns": [r"(?i)tor2web", r"(?i)\.onion\b"],
        "mutex": [],
        "registry_keys": ["HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\BootExecute"],
        "file_patterns": [r"(?i)nls_.*\.nls$", r"(?i)mssecmgr\.ocx$"],
        "weight_hash": 35, "weight_string": 20, "weight_network": 25, "weight_behavior": 20
    },
    {
        "name": "Carbanak / FIN7",
        "aliases": ["Anunak", "Cobalt Group", "Sangria Tempest"],
        "origin": "UA",
        "flag": "🇺🇦",
        "description": "Gang cybercriminel spécialisé fraude bancaire et POS. Milliards de dollars volés.",
        "sectors": ["financial", "retail", "hospitality", "restaurant"],
        "ttps": [
            "T1566.001", "T1059.001", "T1059.005", "T1055.012", "T1003.001",
            "T1021.001", "T1105", "T1056.001", "T1113", "T1125",
            "T1048.003", "T1071.001", "T1547.001", "T1543.003", "T1070.004"
        ],
        "tools": ["carbanak", "cobalt strike", "fin7 backdoor", "tirion", "boostwrite"],
        "c2_patterns": [r"(?i)(?:updates?|cdn|static)\.[a-z0-9-]{5,20}\.(?:com|net|biz)"],
        "mutex": ["Global\\PowerShellRunAs"],
        "registry_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\CarbonSteal"],
        "file_patterns": [r"(?i)carbanak", r"(?i)\.macro\.", r"(?i)pos.*\.exe$"],
        "weight_hash": 20, "weight_string": 30, "weight_network": 25, "weight_behavior": 25
    },
    {
        "name": "LockBit",
        "aliases": ["LockBit 2.0", "LockBit 3.0", "LockBit Black", "ABCD"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "RaaS (Ransomware-as-a-Service) le plus actif 2022-2024. Double extorsion, vol + chiffrement.",
        "sectors": ["all"],
        "ttps": [
            "T1486", "T1490", "T1489", "T1070.001", "T1562.001",
            "T1003.001", "T1059.001", "T1059.003", "T1021.002", "T1021.001",
            "T1078", "T1136.001", "T1018", "T1016", "T1083"
        ],
        "tools": ["lockbit", "mimikatz", "cobalt strike", "anydesk", "rclone"],
        "c2_patterns": [r"(?i)lockbit", r"(?i)rclone"],
        "mutex": ["Global\\{6B8A9D17-49C7-4D3F-989F-8DC4E5E1A54E}"],
        "registry_keys": ["HKCU\\Software\\LockBit"],
        "file_patterns": [r"(?i)\.lockbit$", r"(?i)lockbit.*\.exe$", r"(?i)restore-.*files.*\.txt$"],
        "weight_hash": 20, "weight_string": 30, "weight_network": 20, "weight_behavior": 30
    },
    {
        "name": "BlackCat / ALPHV",
        "aliases": ["ALPHV", "Noberus", "BlackCat"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "RaaS sophistiqué écrit en Rust. Triple extorsion. DDoS + vol + chiffrement. Cible les MSP.",
        "sectors": ["all", "healthcare", "financial", "technology"],
        "ttps": [
            "T1486", "T1490", "T1489", "T1003.001", "T1059.001",
            "T1027", "T1140", "T1078", "T1021.002", "T1562.001",
            "T1070", "T1083", "T1018", "T1016", "T1105"
        ],
        "tools": ["blackcat", "alphv", "exmatter", "mimikatz", "cobalt strike"],
        "c2_patterns": [r"(?i)alphv", r"(?i)\.onion/"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)\.[a-z0-9]{6,8}$", r"(?i)recover.*files.*\.txt$"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 20, "weight_behavior": 35
    },
    {
        "name": "Cl0p",
        "aliases": ["TA505", "CLOP", "FIN11"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "Groupe cybercriminel spécialisé exploitation mass zero-days (GoAnywhere, MOVEit Transfer).",
        "sectors": ["financial", "healthcare", "education", "manufacturing"],
        "ttps": [
            "T1190", "T1059.001", "T1486", "T1490", "T1489",
            "T1078", "T1021.002", "T1105", "T1041", "T1003.001",
            "T1055", "T1070", "T1083", "T1560", "T1074"
        ],
        "tools": ["clop", "flawedammyy", "sdbot", "more_eggs", "grace"],
        "c2_patterns": [r"(?i)clop", r"(?i)moveit"],
        "mutex": ["Global\\Clop_Mutex"],
        "registry_keys": [],
        "file_patterns": [r"(?i)\.clop$", r"(?i)clop.*ransom.*\.exe$"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 25, "weight_behavior": 30
    },
    {
        "name": "Conti",
        "aliases": ["Wizard Spider", "UNC1878", "TEMP.MixMaster", "Ryuk Team"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "Successeur de Ryuk. RaaS avec structure organisationnelle, support 24/7. Groupe dissoute 2022.",
        "sectors": ["all", "healthcare", "government", "manufacturing"],
        "ttps": [
            "T1486", "T1490", "T1489", "T1003.001", "T1059.001",
            "T1059.003", "T1021.002", "T1021.001", "T1078", "T1105",
            "T1055", "T1547.001", "T1543.003", "T1070.001", "T1562.001"
        ],
        "tools": ["conti", "ryuk", "trickbot", "cobalt strike", "mimikatz", "adfind"],
        "c2_patterns": [r"(?i)trickbot", r"(?i)conti"],
        "mutex": ["Global\\TrickBot_Mutex", "{8B9E0CE4-4FC4-11D0-A549-00405A22CE5B}"],
        "registry_keys": [],
        "file_patterns": [r"(?i)\.conti$", r"(?i)readme\.conti\.txt$", r"(?i)trickbot"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 25, "weight_behavior": 30
    },
    {
        "name": "REvil / Sodinokibi",
        "aliases": ["GOLD SOUTHFIELD", "Sodinokibi", "REvil"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "RaaS derrière l'attaque Kaseya/VSA. Première enchère publique de données volées.",
        "sectors": ["all", "law_firms", "technology", "manufacturing"],
        "ttps": [
            "T1190", "T1059.001", "T1486", "T1490", "T1489",
            "T1078", "T1021.002", "T1105", "T1003.001", "T1562.001",
            "T1070.001", "T1083", "T1018", "T1016", "T1012"
        ],
        "tools": ["revil", "sodinokibi", "mimikatz", "cobalt strike", "adfind"],
        "c2_patterns": [r"(?i)sodinokibi", r"(?i)revil", r"(?i)\.onion/"],
        "mutex": ["Global\\{00000000-0000-0000-0000-00000000DECB}"],
        "registry_keys": ["HKCU\\SOFTWARE\\BlackLivesMatter"],
        "file_patterns": [r"(?i)\.[a-z0-9]{8}$", r"(?i)\{[A-F0-9-]{36}\}-readme\.txt$"],
        "weight_hash": 25, "weight_string": 25, "weight_network": 25, "weight_behavior": 25
    },
    {
        "name": "Kimsuky",
        "aliases": ["Thallium", "Velvet Chollima", "Black Banshee", "APT-Q-2"],
        "origin": "NK",
        "flag": "🇰🇵",
        "description": "Renseignement nord-coréen. Spear-phishing ciblé think-tanks, universités, chercheurs nucléaires.",
        "sectors": ["government", "research", "think_tank", "ngo", "nuclear"],
        "ttps": [
            "T1566.001", "T1566.002", "T1059.001", "T1059.005", "T1056.001",
            "T1113", "T1005", "T1041", "T1071.001", "T1132",
            "T1547.001", "T1053.005", "T1082", "T1083", "T1057"
        ],
        "tools": ["babyshark", "gh0st rat", "appleseed", "golddragon", "pebbledash"],
        "c2_patterns": [r"(?i)[a-z0-9]{6,12}\.(?:herokuapp|firebaseapp)\.com"],
        "mutex": [],
        "registry_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\BabyShark"],
        "file_patterns": [r"(?i)babyshark", r"(?i)appleseed"],
        "weight_hash": 20, "weight_string": 30, "weight_network": 25, "weight_behavior": 25
    },
    {
        "name": "TA505",
        "aliases": ["Hive0065", "Shrink Locker Gang"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "Prolifique groupe cybercriminel. Distribue Dridex, FlawedAmmyy, Locky. Volume massif de spam.",
        "sectors": ["financial", "retail", "healthcare", "manufacturing"],
        "ttps": [
            "T1566.001", "T1059.005", "T1059.001", "T1204.002", "T1105",
            "T1071.001", "T1547.001", "T1021.002", "T1003.001", "T1486"
        ],
        "tools": ["dridex", "flawedammyy", "flawedgrace", "sendgrid", "silent trinity"],
        "c2_patterns": [r"(?i)dridex", r"(?i)flawed"],
        "mutex": ["Global\\DridexMutex"],
        "registry_keys": [],
        "file_patterns": [r"(?i)\.doc\.js$", r"(?i)invoice.*\d{4,8}\.xls$"],
        "weight_hash": 15, "weight_string": 30, "weight_network": 30, "weight_behavior": 25
    },
    {
        "name": "Scattered Spider",
        "aliases": ["UNC3944", "Muddled Libra", "Starfraud", "0ktapus", "Octo Tempest"],
        "origin": "EN",
        "flag": "🇬🇧",
        "description": "Groupe anglophone jeune (18-22 ans). Social engineering, SIM swap, MFA fatigue. MGM, Caesars.",
        "sectors": ["telecom", "financial", "gaming", "technology", "hospitality"],
        "ttps": [
            "T1078", "T1566.004", "T1621", "T1656", "T1098",
            "T1059.001", "T1021.007", "T1530", "T1537", "T1567.002",
            "T1110.001", "T1190", "T1199", "T1550.001", "T1003.006"
        ],
        "tools": ["anydesk", "atera", "cobalt strike", "vidar stealer", "raccoon"],
        "c2_patterns": [r"(?i)anydesk", r"(?i)atera"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)anydesk.*\.exe$"],
        "weight_hash": 10, "weight_string": 20, "weight_network": 35, "weight_behavior": 35
    },
    {
        "name": "Turla",
        "aliases": ["Snake", "Venomous Bear", "Waterbug", "WRAITH", "Krypton"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "FSB russe. Espionnage long terme, rootkits noyau, hijacking de canaux satellite.",
        "sectors": ["government", "defense", "diplomatic", "education"],
        "ttps": [
            "T1014", "T1055.001", "T1059.006", "T1071.003", "T1573",
            "T1090.003", "T1070", "T1027.002", "T1078", "T1082",
            "T1003.001", "T1021.002", "T1083", "T1016", "T1547.006"
        ],
        "tools": ["snake", "uroburos", "carbon", "kazuar", "gazer", "lightneuron"],
        "c2_patterns": [r"(?i)satellite", r"(?i)\.edu.*:(\d{4,5})"],
        "mutex": ["Global\\{B7C3B31F-A52D-4B7A-B8CA-F59E73AEE63C}"],
        "registry_keys": ["HKLM\\SYSTEM\\CurrentControlSet\\Services\\WerSvc"],
        "file_patterns": [r"(?i)uroburos", r"(?i)carbon.*\d+\.dll$"],
        "weight_hash": 25, "weight_string": 25, "weight_network": 25, "weight_behavior": 25
    },
    {
        "name": "Sandworm",
        "aliases": ["Voodoo Bear", "BlackEnergy", "Quedagh", "Iron Viking", "GRU Unité 74455"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "GRU russe Unité 74455. Cyberattaques destructrices : NotPetya, BlackEnergy Ukraine, Olympic Destroyer.",
        "sectors": ["energy", "government", "media", "financial", "transportation"],
        "ttps": [
            "T1486", "T1561", "T1059.001", "T1059.003", "T1078",
            "T1190", "T1566.001", "T1105", "T1070.001", "T1562.001",
            "T1021.002", "T1003.001", "T1543.003", "T1489", "T1490"
        ],
        "tools": ["notpetya", "industroyer", "blackenergy", "killdisk", "olympic destroyer"],
        "c2_patterns": [r"(?i)notpetya", r"(?i)industroyer"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)perfc\.dat$", r"(?i)rundll32.*perfc"],
        "weight_hash": 25, "weight_string": 20, "weight_network": 20, "weight_behavior": 35
    },
    {
        "name": "APT10 (Stone Panda)",
        "aliases": ["MenuPass", "Red Apollo", "CVNX", "Potassium", "Cloud Hopper"],
        "origin": "CN",
        "flag": "🇨🇳",
        "description": "MSS chinois. Opération Cloud Hopper : ciblage MSP pour accéder aux clients finaux.",
        "sectors": ["managed_service_provider", "government", "defense", "aerospace", "pharmaceutical"],
        "ttps": [
            "T1078", "T1021.001", "T1059.001", "T1086", "T1105",
            "T1071.001", "T1090", "T1003.001", "T1560.001", "T1083",
            "T1016", "T1082", "T1057", "T1018", "T1547.001"
        ],
        "tools": ["plugx", "redleaves", "quasarrat", "anel", "python stealer"],
        "c2_patterns": [r"(?i)plugx", r"(?i)[a-z]{4,8}\.(?:net|com|org):(?:443|8080|80)"],
        "mutex": ["Global\\PlugX_Mutex"],
        "registry_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\PlugX"],
        "file_patterns": [r"(?i)plugx", r"(?i)redleaves", r"(?i)svchost32\.exe$"],
        "weight_hash": 25, "weight_string": 25, "weight_network": 30, "weight_behavior": 20
    },
    {
        "name": "OilRig / APT34",
        "aliases": ["Helix Kitten", "COBALT GYPSY", "IRN2", "Crambus", "APT34"],
        "origin": "IR",
        "flag": "🇮🇷",
        "description": "MOIS iranien. Espionnage Moyen-Orient : énergie, gouvernement, finance, télécoms.",
        "sectors": ["energy", "government", "financial", "telecom", "chemical"],
        "ttps": [
            "T1566.001", "T1059.003", "T1059.006", "T1071.001", "T1090",
            "T1027", "T1105", "T1003.001", "T1078", "T1547.001",
            "T1021.002", "T1083", "T1016", "T1082", "T1560"
        ],
        "tools": ["twoface", "poisonfrog", "rampanthitten", "longwatch", "pickpocket"],
        "c2_patterns": [r"(?i)(?:oil|energy|petroleum).*\.(?:com|net|org)"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)twoface", r"(?i)poisonfrog", r"(?i)\.aspx\.vbs$"],
        "weight_hash": 20, "weight_string": 30, "weight_network": 30, "weight_behavior": 20
    },
    {
        "name": "APT3 (Gothic Panda)",
        "aliases": ["UPS Team", "TG-0110", "BUCKEYE", "Double Tap"],
        "origin": "CN",
        "flag": "🇨🇳",
        "description": "MSS chinois (Unité 12). Exploit 0-day Adobe Flash, IE. Ciblage aérospatial, défense, télécom.",
        "sectors": ["aerospace", "defense", "telecom", "technology", "government"],
        "ttps": [
            "T1190", "T1059.001", "T1055.001", "T1105", "T1071.001",
            "T1027", "T1003.001", "T1078", "T1021.002", "T1083",
            "T1016", "T1082", "T1057", "T1018", "T1547.001"
        ],
        "tools": ["doubletap", "riptide", "pirpi", "plug x", "gh0st rat"],
        "c2_patterns": [r"(?i)update.*\.(?:com|net|biz):\d{4,5}"],
        "mutex": ["Global\\DoubleTap"],
        "registry_keys": [],
        "file_patterns": [r"(?i)pirpi", r"(?i)doubletap"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 30, "weight_behavior": 25
    },
    {
        "name": "Charming Kitten / APT35",
        "aliases": ["Ajax Security", "TA453", "Phosphorus", "ITG18", "Mint Sandstorm"],
        "origin": "IR",
        "flag": "🇮🇷",
        "description": "IRGC iranien. Phishing très ciblé chercheurs, journalistes, dissidents, diplomates.",
        "sectors": ["government", "research", "media", "ngo", "academic"],
        "ttps": [
            "T1566.001", "T1566.002", "T1078", "T1113", "T1056.001",
            "T1071.001", "T1059.001", "T1105", "T1547.001", "T1082",
            "T1083", "T1016", "T1057", "T1018", "T1003"
        ],
        "tools": ["powerstar", "gramdoor", "chaplin", "hyperscrape", "nativezone"],
        "c2_patterns": [r"(?i)(?:news|media|academic|research).*\.(?:com|ir|net)"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)powerstar", r"(?i)hyperscrape", r"(?i)gramdoor"],
        "weight_hash": 20, "weight_string": 30, "weight_network": 25, "weight_behavior": 25
    },
    {
        "name": "FIN8",
        "aliases": ["Graceful Spider", "SYSSPHINX"],
        "origin": "Unknown",
        "flag": "🌐",
        "description": "Groupe eCrime ciblant hôtellerie, distribution, POS. Utilise Badhatch et White Rabbit ransomware.",
        "sectors": ["retail", "hospitality", "restaurant", "financial"],
        "ttps": [
            "T1566.001", "T1059.001", "T1059.003", "T1204.002", "T1105",
            "T1071.001", "T1003.001", "T1021.002", "T1543.003", "T1486",
            "T1547.001", "T1078", "T1070.001", "T1027", "T1055"
        ],
        "tools": ["badhatch", "sardonic", "white rabbit", "powersniff", "punchbuggy"],
        "c2_patterns": [r"(?i)badhatch", r"(?i)sardonic"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)badhatch", r"(?i)\.white_rabbit$"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 25, "weight_behavior": 30
    },
    {
        "name": "Darkside / BlackMatter",
        "aliases": ["Carbon Spider", "BlackMatter"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "RaaS derrière Colonial Pipeline (2021). Double extorsion. Successeur BlackMatter.",
        "sectors": ["energy", "manufacturing", "financial", "legal"],
        "ttps": [
            "T1486", "T1490", "T1489", "T1078", "T1021.002",
            "T1003.001", "T1059.001", "T1105", "T1070.001", "T1562.001",
            "T1083", "T1018", "T1016", "T1560", "T1041"
        ],
        "tools": ["darkside", "blackmatter", "cobalt strike", "mimikatz", "rclone"],
        "c2_patterns": [r"(?i)darkside", r"(?i)blackmatter"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)\.darkside$", r"(?i)readme\.darkside\.txt$"],
        "weight_hash": 20, "weight_string": 30, "weight_network": 20, "weight_behavior": 30
    },
    {
        "name": "MuddyWater / MERCURY",
        "aliases": ["Static Kitten", "TEMP.Zagros", "Seedworm", "MERCURY"],
        "origin": "IR",
        "flag": "🇮🇷",
        "description": "MOIS iranien. Opérations espionnage Moyen-Orient, Turquie. Utilise PowerShell et outils légitimes.",
        "sectors": ["government", "telecom", "military", "academic"],
        "ttps": [
            "T1566.001", "T1059.001", "T1059.003", "T1105", "T1071.001",
            "T1547.001", "T1078", "T1003.001", "T1082", "T1016",
            "T1027", "T1140", "T1055", "T1021.002", "T1053.005"
        ],
        "tools": ["powerstats", "moriagent", "smallsieve", "ligolo", "reverse tunnel"],
        "c2_patterns": [r"(?i)powerstats", r"(?i)moriagent"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)powerstats", r"(?i)moriagent", r"(?i)smallsieve"],
        "weight_hash": 15, "weight_string": 30, "weight_network": 30, "weight_behavior": 25
    },
    {
        "name": "Hafnium / APT40",
        "aliases": ["TEMP.Jumper", "Bronze Mohawk", "GADOLINIUM", "Periscope"],
        "origin": "CN",
        "flag": "🇨🇳",
        "description": "MSS chinois. Exploitation Exchange (ProxyLogon). Ciblage maritime, défense, recherche.",
        "sectors": ["defense", "maritime", "research", "technology", "government"],
        "ttps": [
            "T1190", "T1059.001", "T1105", "T1071.001", "T1078",
            "T1003.002", "T1021.002", "T1560.001", "T1083", "T1016",
            "T1082", "T1057", "T1018", "T1547.001", "T1136.002"
        ],
        "tools": ["chopper", "cobalt strike", "mimikatz", "procdump", "powercmd"],
        "c2_patterns": [r"(?i)proxylogon", r"(?i)exchange.*\.aspx"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)proxylogon", r"(?i)web\.aspx$", r"(?i)chopper"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 30, "weight_behavior": 25
    },
    {
        "name": "Silence Group",
        "aliases": ["WHISPER SPIDER", "Silence"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "Cybercriminels ciblant institutions financières. Vol via Swift, ATM jackpotting.",
        "sectors": ["financial", "banking"],
        "ttps": [
            "T1566.001", "T1059.001", "T1059.003", "T1055.012", "T1003.001",
            "T1021.001", "T1021.002", "T1105", "T1056.001", "T1113",
            "T1125", "T1548.002", "T1070", "T1486", "T1547.001"
        ],
        "tools": ["silence", "cmd5", "truebot", "freezer", "atmosphere"],
        "c2_patterns": [r"(?i)truebot", r"(?i)atmosphere"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)silence.*\.exe$", r"(?i)truebot"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 25, "weight_behavior": 30
    },
    {
        "name": "TA416 / RedDelta",
        "aliases": ["RedDelta", "Bronze President", "Nomad Panda"],
        "origin": "CN",
        "flag": "🇨🇳",
        "description": "Acteur MSS ciblant ONG Tibet/Ouïghours, Vatican, nations européennes.",
        "sectors": ["ngo", "religious", "government", "diplomatic"],
        "ttps": [
            "T1566.001", "T1059.001", "T1105", "T1071.001", "T1078",
            "T1547.001", "T1082", "T1016", "T1083", "T1057"
        ],
        "tools": ["plugx", "cobalt strike", "sepulcher", "rms"],
        "c2_patterns": [r"(?i)plugx"],
        "mutex": ["Global\\PlugX"],
        "registry_keys": [],
        "file_patterns": [r"(?i)plugx", r"(?i)sepulcher"],
        "weight_hash": 20, "weight_string": 30, "weight_network": 30, "weight_behavior": 20
    },
    {
        "name": "Hive Ransomware",
        "aliases": ["Hive"],
        "origin": "Unknown",
        "flag": "🌐",
        "description": "RaaS démantelé par FBI 2023. Ciblage hôpitaux, infrastructure critique. Golang+Rust.",
        "sectors": ["healthcare", "education", "government", "manufacturing"],
        "ttps": [
            "T1486", "T1490", "T1489", "T1078", "T1021.002",
            "T1003.001", "T1059.001", "T1105", "T1070.001", "T1562.001"
        ],
        "tools": ["hive", "cobalt strike", "anydesk", "mimikatz"],
        "c2_patterns": [r"(?i)hive", r"(?i)\.onion/"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)\.hive$", r"(?i)how_to_decrypt.*\.txt$"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 20, "weight_behavior": 35
    },
    {
        "name": "Gamaredon / Primitive Bear",
        "aliases": ["ACTINIUM", "Shuckworm", "UAC-0010"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "FSB (Crimée). Cible Ukraine exclusivement. Volume élevé, outils basiques, DPR très actif.",
        "sectors": ["government", "military", "law_enforcement"],
        "ttps": [
            "T1566.001", "T1059.001", "T1059.005", "T1105", "T1071.001",
            "T1547.001", "T1053.005", "T1082", "T1016", "T1057",
            "T1083", "T1027", "T1140", "T1204.002", "T1113"
        ],
        "tools": ["pteranodon", "giddome", "infernojet", "littledine", "diceloader"],
        "c2_patterns": [r"(?i)pteranodon", r"(?i)\.ru\b", r"(?i)gamaredon"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)pteranodon", r"(?i)\.lnk\.vbs$"],
        "weight_hash": 15, "weight_string": 30, "weight_network": 30, "weight_behavior": 25
    },
    {
        "name": "Akira Ransomware",
        "aliases": ["Akira"],
        "origin": "RU",
        "flag": "🇷🇺",
        "description": "RaaS actif depuis 2023. Lien avec Conti. Ciblage PME, secteur éducation et santé.",
        "sectors": ["education", "healthcare", "manufacturing", "financial"],
        "ttps": [
            "T1486", "T1490", "T1489", "T1078", "T1021.002",
            "T1021.001", "T1003.001", "T1059.001", "T1105", "T1562.001",
            "T1070.001", "T1083", "T1016", "T1018", "T1560"
        ],
        "tools": ["akira", "atera", "anydesk", "cobalt strike", "mimikatz"],
        "c2_patterns": [r"(?i)akira", r"(?i)\.onion/"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)\.akira$", r"(?i)akira.*readme.*\.txt$"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 20, "weight_behavior": 35
    },
    {
        "name": "Play Ransomware",
        "aliases": ["PlayCrypt"],
        "origin": "Unknown",
        "flag": "🌐",
        "description": "RaaS sophistiqué exploitant ProxyNotShell, FortiOS. Double extorsion.",
        "sectors": ["government", "manufacturing", "financial", "technology"],
        "ttps": [
            "T1190", "T1486", "T1490", "T1489", "T1078",
            "T1021.002", "T1003.001", "T1059.001", "T1105", "T1562.001",
            "T1070.001", "T1083", "T1016", "T1018", "T1560"
        ],
        "tools": ["play", "cobalt strike", "adfind", "psexec", "wevtutil"],
        "c2_patterns": [r"(?i)playcrypt"],
        "mutex": [],
        "registry_keys": [],
        "file_patterns": [r"(?i)\.play$", r"(?i)readinstructions\.txt$"],
        "weight_hash": 20, "weight_string": 25, "weight_network": 25, "weight_behavior": 30
    },
]


# ─────────────────────────────────────────────────────────────────────────────
# MOTEUR DE SCORING
# ─────────────────────────────────────────────────────────────────────────────

def _normalize(score: float) -> float:
    return min(100.0, max(0.0, score))


def score_machine_against_apt(machine_iocs: list, machine_ttps: list,
                               machine_strings: list, machine_files: list,
                               machine_network: list) -> list:
    """
    Compare les données de la machine avec la base APT.
    Retourne liste triée [{name, confidence, matched_ttps, matched_tools, ...}]
    
    machine_iocs      : [{type, value, severity}, ...]
    machine_ttps      : ['T1059.001', ...]
    machine_strings   : ['mimikatz', 'cobalt strike', ...]  (strings brutes)
    machine_files     : ['svchost32.exe', ...]
    machine_network   : ['192.168.1.1:443', 'evil.com', ...]
    """
    results = []
    
    strings_lower = [s.lower() for s in machine_strings]
    files_lower   = [f.lower() for f in machine_files]
    network_lower = [n.lower() for n in machine_network]
    ttps_set      = set(machine_ttps)
    
    for apt in APT_DATABASE:
        score        = 0.0
        matched_ttps  = []
        matched_tools = []
        matched_net   = []
        matched_files = []
        
        # 1. Score TTPs MITRE
        if apt["ttps"] and ttps_set:
            apt_ttps  = set(apt["ttps"])
            common    = ttps_set & apt_ttps
            ttp_score = (len(common) / len(apt_ttps)) * 40.0 if apt_ttps else 0
            matched_ttps = list(common)
            score += ttp_score
        
        # 2. Score tools/strings
        for tool in apt.get("tools", []):
            if any(tool.lower() in s for s in strings_lower):
                score += 8.0
                matched_tools.append(tool)
        
        # 3. Score file patterns
        for pat in apt.get("file_patterns", []):
            for f in files_lower:
                try:
                    if re.search(pat, f, re.IGNORECASE):
                        score += 5.0
                        matched_files.append(f)
                        break
                except re.error:
                    pass
        
        # 4. Score network C2 patterns
        for pat in apt.get("c2_patterns", []):
            for net in network_lower:
                try:
                    if re.search(pat, net, re.IGNORECASE):
                        score += 6.0
                        matched_net.append(net)
                        break
                except re.error:
                    pass
        
        # 5. Score mutex
        for mutex in apt.get("mutex", []):
            if any(mutex.lower() in s for s in strings_lower):
                score += 10.0
                matched_tools.append(f"MUTEX:{mutex}")
        
        # 6. Score registry keys
        for regkey in apt.get("registry_keys", []):
            if any(regkey.lower() in s for s in strings_lower):
                score += 8.0
        
        confidence = _normalize(score)
        
        if confidence > 0:
            results.append({
                "name":          apt["name"],
                "aliases":       apt["aliases"],
                "origin":        apt["origin"],
                "flag":          apt["flag"],
                "description":   apt["description"],
                "sectors":       apt["sectors"],
                "confidence":    round(confidence, 1),
                "matched_ttps":  matched_ttps[:10],
                "matched_tools": list(set(matched_tools))[:8],
                "matched_net":   list(set(matched_net))[:5],
                "matched_files": list(set(matched_files))[:5],
                "total_ttps":    len(apt["ttps"]),
            })
    
    results.sort(key=lambda x: x["confidence"], reverse=True)
    return results[:10]


def get_apt_by_name(name: str) -> dict:
    """Retourne un groupe APT par son nom exact ou partiel."""
    name_lower = name.lower()
    for apt in APT_DATABASE:
        if name_lower in apt["name"].lower():
            return apt
        if any(name_lower in alias.lower() for alias in apt["aliases"]):
            return apt
    return {}


def seed_threat_actors(db, ThreatActor):
    """Insère les 30 groupes APT en DB si absents."""
    if ThreatActor.query.count() > 0:
        return
    for apt in APT_DATABASE:
        ta = ThreatActor(
            name            = apt["name"],
            aliases         = json.dumps(apt["aliases"]),
            origin          = apt["origin"],
            ttps_json       = json.dumps(apt["ttps"]),
            ioc_patterns_json = json.dumps({
                "tools":    apt.get("tools", []),
                "c2":       apt.get("c2_patterns", []),
                "mutex":    apt.get("mutex", []),
                "files":    apt.get("file_patterns", []),
            }),
            sectors         = json.dumps(apt["sectors"]),
            description     = apt["description"],
        )
        db.session.add(ta)
    db.session.commit()
