"""
TITAN V3 — Threat Intel Live Feeds
Pull automatique toutes 6h depuis abuse.ch MalwareBazaar, URLhaus, Feodo Tracker.
"""

import json
import logging
import urllib.request
import urllib.error
from datetime import datetime

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# FEEDS CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────

# Sources de threat intelligence gratuites et réputées (sans clé API).
# La majorité sont de simples listes texte (1 indicateur par ligne) → parsées
# par `pull_plaintext_list`. abuse.ch (JSON/CSV) et ThreatFox ont des parseurs
# dédiés. Le champ `type` sert d'IOC type par défaut pour les listes texte.
DEFAULT_FEEDS = [
    # ── abuse.ch (références du secteur) ──
    {"name": "MalwareBazaar Recent",   "url": "https://mb-api.abuse.ch/api/v1/",                                  "type": "hash"},
    {"name": "URLhaus Recent URLs",    "url": "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/",           "type": "url"},
    {"name": "URLhaus Online (txt)",   "url": "https://urlhaus.abuse.ch/downloads/text_online/",                  "type": "url"},
    {"name": "Feodo Tracker C2 IPs",   "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",         "type": "ip"},
    {"name": "Feodo Aggressive IPs",   "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.txt","type": "ip"},
    {"name": "SSLBL Botnet C2 IPs",    "url": "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",              "type": "ip"},
    {"name": "ThreatFox IOCs (CSV)",   "url": "https://threatfox.abuse.ch/export/csv/recent/",                    "type": "threatfox"},
    # ── Phishing / URLs malveillantes ──
    {"name": "OpenPhish Feed",         "url": "https://openphish.com/feed.txt",                                   "type": "url"},
    {"name": "Phishing.Database URLs", "url": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt", "type": "url"},
    {"name": "VXVault URLs",           "url": "https://vxvault.net/URL_List.php",                                 "type": "url"},
    # ── IP réputation / blocklists ──
    {"name": "Blocklist.de All",       "url": "https://lists.blocklist.de/lists/all.txt",                         "type": "ip"},
    {"name": "CINS Army List",         "url": "https://cinsscore.com/list/ci-badguys.txt",                        "type": "ip"},
    {"name": "ET Compromised IPs",     "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "type": "ip"},
    {"name": "GreenSnow Blocklist",    "url": "https://blocklist.greensnow.co/greensnow.txt",                     "type": "ip"},
    {"name": "Tor Exit Nodes",         "url": "https://check.torproject.org/torbulkexitlist",                     "type": "ip"},
    # ── DigitalSide OSINT (multi-type) ──
    {"name": "DigitalSide IPs",        "url": "https://osint.digitalside.it/Threat-Intel/lists/latestips.txt",     "type": "ip"},
    {"name": "DigitalSide Domains",    "url": "https://osint.digitalside.it/Threat-Intel/lists/latestdomains.txt", "type": "domain"},
    {"name": "DigitalSide URLs",       "url": "https://osint.digitalside.it/Threat-Intel/lists/latesturls.txt",    "type": "url"},
    # ── Botvrij.eu ──
    {"name": "Botvrij Domains",        "url": "https://www.botvrij.eu/data/ioclist.domain.raw",                   "type": "domain"},
    {"name": "Botvrij IPs",            "url": "https://www.botvrij.eu/data/ioclist.ip-dst.raw",                   "type": "ip"},
]
# Normalisation : tous les feeds reçoivent les clés attendues par le reste du code.
for _f in DEFAULT_FEEDS:
    _f.setdefault("is_active", True)


def seed_feeds(db, ThreatFeed):
    """Insère les feeds par défaut manquants (idempotent : ajoute les nouveaux
    même sur une base existante, sans dupliquer)."""
    existing = {f.name for f in ThreatFeed.query.all()}
    added = 0
    for f in DEFAULT_FEEDS:
        if f["name"] in existing:
            continue
        db.session.add(ThreatFeed(
            name=f["name"], url=f["url"], type=f["type"],
            is_active=f.get("is_active", True), ioc_count=0,
        ))
        added += 1
    if added:
        db.session.commit()
        logger.info(f"ThreatFeeds: +{added} feeds ajoutés")


def _http_get(url: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "TITAN-DFIR/3.0 ThreatIntel"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _http_post(url: str, data: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(
        url,
        data=data.encode("utf-8"),
        headers={
            "User-Agent":   "TITAN-DFIR/3.0 ThreatIntel",
            "Content-Type": "application/json",
        }
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def pull_malwarebazaar(url: str) -> list:
    """
    Pull MalwareBazaar recent hashes.
    Retourne [{type:'hash', value, description}, ...]
    """
    iocs = []
    try:
        raw  = _http_post(url, '{"query": "get_recent", "selector": "time"}')
        data = json.loads(raw)
        if data.get("query_status") == "ok":
            for item in data.get("data", [])[:200]:
                sha256 = item.get("sha256_hash", "")
                family = item.get("tags", ["unknown"])
                if isinstance(family, list):
                    family = family[0] if family else "unknown"
                if sha256:
                    iocs.append({
                        "type":        "hash",
                        "value":       sha256,
                        "description": f"MalwareBazaar: {family}",
                        "severity":    "high",
                        "source":      "MalwareBazaar",
                    })
    except Exception as e:
        logger.warning(f"MalwareBazaar pull error: {e}")
    return iocs


def pull_urlhaus(url: str) -> list:
    """
    Pull URLhaus recent malicious URLs.
    Retourne [{type:'url', value, description}, ...]
    """
    iocs = []
    try:
        raw  = _http_get(url)
        data = json.loads(raw)
        for item in data.get("urls", [])[:200]:
            u = item.get("url", "")
            tags = item.get("tags") or []
            if isinstance(tags, str):
                tags = [tags]
            if u:
                iocs.append({
                    "type":        "url",
                    "value":       u[:500],
                    "description": f"URLhaus: {', '.join(tags) if tags else 'malicious'}",
                    "severity":    "high",
                    "source":      "URLhaus",
                })
    except Exception as e:
        logger.warning(f"URLhaus pull error: {e}")
    return iocs


def pull_feodo(url: str) -> list:
    """
    Pull Feodo Tracker C2 IP blocklist.
    Retourne [{type:'ip', value, description}, ...]
    """
    iocs = []
    try:
        raw  = _http_get(url)
        data = json.loads(raw)
        for item in data:
            ip = item.get("ip_address", "")
            if ip:
                iocs.append({
                    "type":        "ip",
                    "value":       ip,
                    "description": f"Feodo Tracker C2: {item.get('malware', 'botnet')}",
                    "severity":    "critical",
                    "source":      "Feodo",
                })
    except Exception as e:
        logger.warning(f"Feodo pull error: {e}")
    return iocs


def pull_plaintext_list(url: str, ioc_type: str, source: str, limit: int = 3000) -> list:
    """Parse une blocklist texte : 1 indicateur par ligne. Ignore les
    commentaires (#, ;) et ne garde que le 1er token (certaines listes ont
    des colonnes date/score). `ioc_type` ∈ {ip, domain, url, hash}."""
    iocs = []
    try:
        raw = _http_get(url, timeout=25).decode("utf-8", errors="replace")
        for line in raw.splitlines():
            line = line.strip()
            if not line or line[0] in "#;/":
                continue
            val = line.split()[0].split(",")[0].strip().strip('"')
            if not val or val[0] in "#;":
                continue
            iocs.append({
                "type": ioc_type, "value": val[:500],
                "description": f"{source} blocklist", "severity": "high", "source": source,
            })
            if len(iocs) >= limit:
                break
    except Exception as e:
        logger.warning(f"Plaintext feed '{source}' error: {e}")
    return iocs


def pull_threatfox(url: str, limit: int = 3000) -> list:
    """Parse l'export CSV ThreatFox (abuse.ch). Colonnes (entre guillemets) :
    first_seen, ioc_id, ioc_value, ioc_type, threat_type, malware, ..."""
    import csv as _csv, io as _io
    iocs = []
    type_map = {"ip:port": "ip", "domain": "domain", "url": "url",
                "md5_hash": "hash", "sha256_hash": "hash"}
    try:
        raw = _http_get(url, timeout=25).decode("utf-8", errors="replace")
        # Les lignes de commentaire commencent par '#'
        rows = [r for r in raw.splitlines() if r and not r.startswith("#")]
        for row in _csv.reader(rows, skipinitialspace=True):
            if len(row) < 6:
                continue
            val = row[2].strip()
            tf_type = row[3].strip()
            malware = row[5].strip()
            ioc_type = type_map.get(tf_type, "domain")
            if ioc_type == "ip" and ":" in val:
                val = val.split(":")[0]   # retirer le port
            if val:
                iocs.append({
                    "type": ioc_type, "value": val[:500],
                    "description": f"ThreatFox: {malware or tf_type}",
                    "severity": "critical", "source": "ThreatFox",
                })
            if len(iocs) >= limit:
                break
    except Exception as e:
        logger.warning(f"ThreatFox pull error: {e}")
    return iocs


def pull_feed(feed_config: dict) -> list:
    """Pull un feed selon son URL/type (dispatch vers le bon parseur)."""
    url   = feed_config.get("url", "")
    name  = feed_config.get("name", "")
    ftype = feed_config.get("type", "ip")
    low   = url.lower()

    if "mb-api" in low or "malwarebazaar" in low:
        return pull_malwarebazaar(url)
    if "urlhaus-api" in low:
        return pull_urlhaus(url)
    if "threatfox" in low or ftype == "threatfox":
        return pull_threatfox(url)
    if "feodotracker" in low and low.endswith(".json"):
        return pull_feodo(url)
    # Tout le reste = liste texte (1 IOC par ligne), typée par feed.type
    return pull_plaintext_list(url, ftype if ftype in ("ip", "domain", "url", "hash") else "ip", name)


def run_pull_all(app, db, ThreatFeed, IOC, current_user_id: int = None):
    """
    Pull tous les feeds actifs et met à jour la DB IOC.
    À appeler depuis le scheduler APScheduler ou manuellement.
    """
    with app.app_context():
        feeds = ThreatFeed.query.filter_by(is_active=True).all()
        total_new = 0

        for feed in feeds:
            feed_dict = {
                "name":  feed.name,
                "url":   feed.url,
                "type":  feed.type,
            }
            try:
                iocs = pull_feed(feed_dict)
                new_count = 0

                for ioc_data in iocs:
                    # Vérifier si déjà en DB (déduplification)
                    exists = IOC.query.filter_by(
                        type  = ioc_data["type"],
                        value = ioc_data["value"][:500],
                    ).first()

                    if not exists:
                        new_ioc = IOC(
                            type        = ioc_data["type"],
                            value       = ioc_data["value"][:500],
                            description = ioc_data.get("description", "")[:300],
                            severity    = ioc_data.get("severity", "high"),
                            source      = ioc_data.get("source", feed.name),
                            is_active   = True,
                        )
                        db.session.add(new_ioc)
                        new_count += 1

                feed.last_pull = datetime.utcnow()
                feed.ioc_count = (feed.ioc_count or 0) + new_count
                db.session.commit()
                total_new += new_count
                logger.info(f"Feed '{feed.name}': +{new_count} IOCs")

            except Exception as e:
                logger.error(f"Feed pull error '{feed.name}': {e}")
                db.session.rollback()

        logger.info(f"Threat Feeds pull complet: +{total_new} IOCs total")
        return total_new


def check_ioc_match(value: str, ioc_type: str, db, IOC) -> dict | None:
    """
    Vérifie si une valeur matche un IOC en DB (threat intel).
    Retourne le dict IOC si match, None sinon.
    """
    try:
        value_lower = value.lower().strip()
        ioc = IOC.query.filter(
            IOC.is_active == True,
            IOC.type == ioc_type,
            IOC.value.ilike(value_lower),
        ).first()
        if ioc:
            return {
                "matched": True,
                "ioc_id":  ioc.id,
                "type":    ioc.type,
                "value":   ioc.value,
                "severity": ioc.severity,
                "description": ioc.description,
                "source":  getattr(ioc, "source", "manual"),
            }
    except Exception as e:
        logger.debug(f"IOC check error: {e}")
    return None


def init_scheduler(app, db, ThreatFeed, IOC, yara_job=None):
    """
    Initialise APScheduler : pull des threat feeds **1×/jour** et, si fourni,
    mise à jour quotidienne des règles YARA (`yara_job`, callable sans argument).
    """
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
        scheduler = BackgroundScheduler(daemon=True)
        # Threat feeds : tous les jours à 03:00
        scheduler.add_job(
            func=run_pull_all, trigger="cron", hour=3, minute=0,
            args=[app, db, ThreatFeed, IOC],
            id="threat_feeds_pull", replace_existing=True,
        )
        # Règles YARA : tous les jours à 04:00
        if yara_job is not None:
            scheduler.add_job(
                func=yara_job, trigger="cron", hour=4, minute=0,
                id="yara_rules_update", replace_existing=True,
            )
        scheduler.start()
        app.logger.info("APScheduler: feeds (03:00) + YARA (04:00) quotidiens")
        return scheduler
    except ImportError:
        app.logger.warning("APScheduler non installé — pull manuel uniquement")
        return None
    except Exception as e:
        app.logger.error(f"Scheduler init error: {e}")
        return None
