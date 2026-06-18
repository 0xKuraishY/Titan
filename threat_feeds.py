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

DEFAULT_FEEDS = [
    {
        "name":     "MalwareBazaar Recent",
        "url":      "https://mb-api.abuse.ch/api/v1/",
        "type":     "hash",
        "method":   "POST",
        "post_data": '{"query": "get_recent", "selector": "time"}',
        "is_active": True,
    },
    {
        "name":     "URLhaus Recent URLs",
        "url":      "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/",
        "type":     "url",
        "method":   "GET",
        "post_data": None,
        "is_active": True,
    },
    {
        "name":     "Feodo Tracker C2 IPs",
        "url":      "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "type":     "ip",
        "method":   "GET",
        "post_data": None,
        "is_active": True,
    },
]


def seed_feeds(db, ThreatFeed):
    """Insère les feeds par défaut en DB si absents."""
    if ThreatFeed.query.count() > 0:
        return
    for f in DEFAULT_FEEDS:
        feed = ThreatFeed(
            name       = f["name"],
            url        = f["url"],
            type       = f["type"],
            is_active  = f["is_active"],
            ioc_count  = 0,
        )
        db.session.add(feed)
    db.session.commit()
    logger.info(f"ThreatFeeds: {len(DEFAULT_FEEDS)} feeds initialisés")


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


def pull_feed(feed_config: dict) -> list:
    """Pull un feed selon son type/méthode."""
    url  = feed_config.get("url", "")
    name = feed_config.get("name", "")

    if "malwarebazaar" in url.lower() or "mb-api" in url.lower():
        return pull_malwarebazaar(url)
    elif "urlhaus" in url.lower():
        return pull_urlhaus(url)
    elif "feodo" in url.lower():
        return pull_feodo(url)
    else:
        # Generic GET JSON
        try:
            raw  = _http_get(url)
            data = json.loads(raw)
            logger.info(f"Feed '{name}' pulled OK ({len(str(data))} bytes)")
            return []
        except Exception as e:
            logger.warning(f"Generic feed pull error for '{name}': {e}")
            return []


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


def init_scheduler(app, db, ThreatFeed, IOC):
    """
    Initialise APScheduler pour pull automatique toutes les 6h.
    """
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
        scheduler = BackgroundScheduler(daemon=True)
        scheduler.add_job(
            func     = run_pull_all,
            trigger  = "interval",
            hours    = 6,
            args     = [app, db, ThreatFeed, IOC],
            id       = "threat_feeds_pull",
            replace_existing = True,
        )
        scheduler.start()
        app.logger.info("APScheduler: threat feeds toutes les 6h")
        return scheduler
    except ImportError:
        app.logger.warning("APScheduler non installé — pull manuel uniquement")
        return None
    except Exception as e:
        app.logger.error(f"Scheduler init error: {e}")
        return None
