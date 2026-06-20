"""
TITAN SUITE V3 — Application Flask
=================================
Plateforme SOC / DFIR d'analyse de preuves forensiques.

Vue d'ensemble
--------------
Un collecteur (PowerShell/Bash, dossier ``collectors/``) produit une archive ZIP
structurée d'artefacts d'un poste. Cette archive est :
  1. uploadée via ``/forensic/upload`` (ou l'alias agent ``/api/upload_evidence``) ;
  2. chiffrée au repos avec Fernet, puis stockée dans ``instance/storage`` ;
  3. analysée automatiquement : scan YARA, score IOC et score comportemental ;
  4. consultée dans le viewer forensique, avec attribution APT et assistant IA.

Organisation du fichier (repérez les bandeaux ``────`` ci-dessous)
  - CONFIGURATION    : chemins, clés, base, logging, sécurité globale
  - RATE LIMITING    : protection anti-bruteforce du login
  - CSRF / HEADERS   : protections transverses appliquées à chaque requête
  - MODELS           : modèles SQLAlchemy (User, Machine, IOC, YaraRule, ...)
  - HELPERS          : extraction ZIP, scoring, contrôle d'accès, anti-SSRF
  - ROUTES           : auth, dashboard, forensic, API JSON, admin, settings
  - BOOTSTRAP        : données par défaut seedées au premier lancement

Sécurité (voir aussi le README)
  - Auth + RBAC (admin/analyst), 2FA TOTP, rate-limiting login.
  - CSRF : jeton sur les formulaires HTML + contrôle same-origin sur les API JSON.
  - Anti-SSRF sur les webhooks sortants, échappement anti-XSS côté viewer.
  - Preuves chiffrées au repos (Fernet) ; en-têtes de sécurité HTTP.

NB : ``app.py`` se lance en développement (serveur Flask). En production, utiliser
``wsgi.py`` derrière un serveur WSGI (waitress/gunicorn). Voir le README.
"""

import os, json, re, uuid, ast, hashlib, logging, secrets
from logging.handlers import RotatingFileHandler
from io import BytesIO
from base64 import b64encode, b64decode
from datetime import datetime, timedelta, timezone
from zipfile import ZipFile
from cryptography.fernet import Fernet
from functools import wraps

import pyotp, qrcode
import urllib.request
import urllib.error

from flask import (Flask, render_template, redirect, url_for, request,
                   flash, session, abort, jsonify, send_file, Response)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user, login_required,
                         logout_user, current_user)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from apt_db import score_machine_against_apt, seed_threat_actors
from yara_engine import seed_yara_rules, scan_machine_data, import_rules_from_github
from threat_feeds import seed_feeds, run_pull_all, init_scheduler

# ─────────────────────────────────────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
app = Flask(__name__)

# ── Absolute base directory (so the app works from any working directory) ──
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def _p(*parts):
    """Build an absolute path relative to BASE_DIR."""
    return os.path.join(BASE_DIR, *parts)

# Secret key: always from environment, generate strong key if missing
_secret_key_file = _p('instance', 'app_secret.key')
def _load_secret_key():
    env_key = os.environ.get('TITAN_SECRET')
    if env_key and len(env_key) >= 32:
        return env_key
    if os.path.exists(_secret_key_file):
        with open(_secret_key_file, 'r') as f:
            return f.read().strip()
    key = secrets.token_hex(64)
    with open(_secret_key_file, 'w') as f:
        f.write(key)
    return key

for d in [
    _p('instance'),
    _p('static', 'img', 'avatars'),
    _p('static', 'scripts'),
    _p('instance', 'storage'),
    _p('instance', 'canary'),
]:
    os.makedirs(d, exist_ok=True)

app.config['SECRET_KEY'] = _load_secret_key()
app.config['UPLOAD_FOLDER']       = _p('static', 'img', 'avatars')
app.config['SCRIPTS_FOLDER']      = _p('static', 'scripts')
app.config['STORAGE_FOLDER']      = _p('instance', 'storage')
app.config['CANARY_FOLDER']       = _p('instance', 'canary')
app.config['MAX_CONTENT_LENGTH']  = 512 * 1024 * 1024
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# Secure cookie only when served over HTTPS (set TITAN_HTTPS=1 in production).
# Leaving it off by default keeps local HTTP development working.
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('TITAN_HTTPS', '') in ('1', 'true', 'True')

log_fmt = logging.Formatter('[%(asctime)s] %(levelname)s %(name)s: %(message)s')
handler = RotatingFileHandler(_p('instance', 'titan.log'), maxBytes=5_000_000, backupCount=5)
handler.setFormatter(log_fmt)
app.logger.addHandler(handler)
app.logger.setLevel(logging.INFO)

CONFIG_FILE = _p('instance', 'config.json')
DEFAULT_DB  = 'sqlite:///' + _p('instance', 'titan.db').replace('\\', '/')

def get_db_uri():
    """Résout l'URI de la base.
    Pour SQLite, on recalcule TOUJOURS le chemin relatif à BASE_DIR afin que
    le projet reste portable même s'il est déplacé/renommé (un db_uri SQLite
    absolu stocké dans config.json devient sinon invalide). Les bases externes
    (postgresql://, mysql://...) sont conservées telles quelles."""
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE) as f:
                cfg = json.load(f)
            uri = cfg.get('db_uri', DEFAULT_DB)
            if uri.startswith('sqlite:'):
                return DEFAULT_DB
            return uri
        except Exception:
            pass
    return DEFAULT_DB

app.config['SQLALCHEMY_DATABASE_URI']        = get_db_uri()
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

KEY_FILE = _p('instance', 'secret.key')
if not os.path.exists(KEY_FILE):
    with open(KEY_FILE, 'wb') as kf:
        kf.write(Fernet.generate_key())
with open(KEY_FILE, 'rb') as kf:
    cipher_suite = Fernet(kf.read())

db            = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# ─────────────────────────────────────────────────────────────────────────────
# RATE LIMITING (login protection)
# ─────────────────────────────────────────────────────────────────────────────
_login_attempts: dict = {}
LOGIN_MAX = 10
LOGIN_WINDOW = 300  # 5 minutes

def _check_rate_limit(ip: str) -> bool:
    now = datetime.now(timezone.utc).timestamp()
    if ip in _login_attempts:
        count, first = _login_attempts[ip]
        if now - first > LOGIN_WINDOW:
            _login_attempts[ip] = (1, now)
            return True
        if count >= LOGIN_MAX:
            return False
        _login_attempts[ip] = (count + 1, first)
    else:
        _login_attempts[ip] = (1, now)
    return True

# ─────────────────────────────────────────────────────────────────────────────
# CSRF PROTECTION
# ─────────────────────────────────────────────────────────────────────────────
def _generate_csrf():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def _validate_csrf(token):
    return token and secrets.compare_digest(
        str(token), str(session.get('csrf_token', ''))
    )

def _is_safe_external_url(url: str) -> bool:
    """Anti-SSRF : autorise seulement http/https vers une IP publique.
    Bloque loopback, IP privées, link-local et réservées."""
    import socket, ipaddress
    from urllib.parse import urlparse
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname:
            return False
        # Résoudre tous les enregistrements et vérifier chaque IP
        infos = socket.getaddrinfo(parsed.hostname, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
                return False
        return True
    except Exception:
        return False

# Endpoints exempt from CSRF (JSON APIs protected by login_required, canary is public)
# upload_evidence_alias is exempt: multipart/form-data from PS1 agent + JS fetch (protected by login_required)
_CSRF_EXEMPT = {'canary_trigger', 'static', 'login', 'setup', 'logout', 'upload_evidence_alias'}

def _same_origin() -> bool:
    """Vérifie que la requête provient du même hôte (anti-CSRF pour les API JSON)."""
    origin = request.headers.get('Origin')
    if origin:
        from urllib.parse import urlparse
        return urlparse(origin).netloc == request.host
    # Pas d'Origin (ex. requête same-origin ancienne) : on retombe sur le Referer
    referer = request.headers.get('Referer')
    if referer:
        from urllib.parse import urlparse
        return urlparse(referer).netloc == request.host
    # Ni Origin ni Referer : refuser pour une requête mutante JSON
    return False

@app.before_request
def csrf_protect():
    if request.method in ('POST', 'PUT', 'DELETE', 'PATCH') and request.endpoint not in _CSRF_EXEMPT:
        # JSON/API: protégées par login_required + vérification d'origine same-site
        if request.is_json or request.path.startswith('/api/'):
            if not _same_origin():
                abort(403)
            return
        token = request.form.get('csrf_token')
        if not _validate_csrf(token):
            abort(403)

@app.after_request
def set_security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options']        = 'DENY'
    resp.headers['Referrer-Policy']        = 'strict-origin-when-cross-origin'
    resp.headers['X-XSS-Protection']       = '1; mode=block'
    return resp

# ─────────────────────────────────────────────────────────────────────────────
# MODELS — schéma SQLAlchemy
# ─────────────────────────────────────────────────────────────────────────────
# Panorama des entités :
#   User          : comptes analystes/admins (auth, 2FA, rôle, accès machines)
#   Tenant        : organisation/client cloisonnant les machines (multi-tenant)
#   Machine       : un poste analysé (archive chiffrée + scores + attribution)
#   AnalystNote   : notes libres d'un analyste sur une machine
#   IOC           : indicateurs de compromission (manuels ou issus des feeds)
#   Script/Version: collecteurs téléchargeables et leurs versions
#   Settings      : clés/valeurs de configuration (ex. clés API) persistées
#   ThreatActor   : base d'acteurs APT pour l'attribution
#   YaraRule/Hit  : règles YARA et leurs correspondances par machine
#   ThreatFeed    : sources de threat intel pullées périodiquement
#   SandboxResult : verdicts de sandbox (VirusTotal...) par hash
#   HuntQuery     : requêtes de threat hunting réutilisables
#   CanaryToken   : honeytokens et leur état de déclenchement
#   ContactMessage: messages du formulaire de contact public
#
# Tables d'association (relations N-N) :
#   machine_access : quelles machines un utilisateur (non-admin) peut consulter
#   user_tenants   : rattachement explicite utilisateur ↔ tenant
machine_access = db.Table(
    'machine_access',
    db.Column('user_id',    db.Integer, db.ForeignKey('user.id'),    primary_key=True),
    db.Column('machine_id', db.Integer, db.ForeignKey('machine.id'), primary_key=True),
)

user_tenants = db.Table(
    'user_tenants',
    db.Column('user_id',   db.Integer, db.ForeignKey('user.id'),   primary_key=True),
    db.Column('tenant_id', db.Integer, db.ForeignKey('tenant.id'), primary_key=True),
)

# Appartenance utilisateur ↔ groupe (RBAC à base de groupes).
user_groups = db.Table(
    'user_groups',
    db.Column('user_id',  db.Integer, db.ForeignKey('user.id'),  primary_key=True),
    db.Column('group_id', db.Integer, db.ForeignKey('group.id'), primary_key=True),
)

# Catalogue des permissions assignables à un groupe (capabilities).
PERMISSIONS = [
    ('view_forensic',    "Voir les analyses forensiques"),
    ('upload_evidence',  "Uploader des preuves"),
    ('delete_machine',   "Supprimer des machines"),
    ('manage_yara',      "Gérer les règles YARA"),
    ('manage_hunt',      "Gérer les requêtes de hunting"),
    ('manage_feeds',     "Gérer les threat feeds"),
    ('manage_canary',    "Gérer les canary tokens"),
    ('manage_cve',       "Gérer la veille CVE / Sekoia"),
    ('view_audit',       "Consulter le journal d'audit"),
    ('manage_api_tokens',"Gérer les jetons API"),
    ('manage_users',     "Gérer les utilisateurs"),
    ('manage_tenants',   "Gérer les tenants"),
]
PERMISSION_KEYS = {p[0] for p in PERMISSIONS}

class User(UserMixin, db.Model):
    id                   = db.Column(db.Integer, primary_key=True)
    username             = db.Column(db.String(150), unique=True, nullable=False)
    password             = db.Column(db.String(256), nullable=False)
    role                 = db.Column(db.String(50), default='analyst')
    profile_pic          = db.Column(db.String(150), default='default.png')
    must_change_password = db.Column(db.Boolean, default=False)
    last_login           = db.Column(db.DateTime)
    totp_secret          = db.Column(db.String(32))
    is_2fa_enabled       = db.Column(db.Boolean, default=False)
    accessible_machines  = db.relationship('Machine', secondary=machine_access,
                               backref=db.backref('authorized_users', lazy='dynamic'))
    tenants              = db.relationship('Tenant', secondary=user_tenants,
                               backref=db.backref('users', lazy='dynamic'))
    groups               = db.relationship('Group', secondary=user_groups,
                               backref=db.backref('members', lazy='dynamic'))
    notes                = db.relationship('AnalystNote', backref='author_obj', lazy=True)

    def has_perm(self, perm):
        """L'admin a tous les droits ; sinon un droit provient d'un de ses groupes."""
        if self.role == 'admin':
            return True
        return any(perm in g.perm_list() for g in self.groups)

class Tenant(db.Model):
    id       = db.Column(db.Integer, primary_key=True)
    name     = db.Column(db.String(100), unique=True, nullable=False)
    machines = db.relationship('Machine', backref='tenant', lazy=True)

class Group(db.Model):
    """Groupe RBAC : un ensemble nommé de permissions, partagé par ses membres."""
    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(80), unique=True, nullable=False)
    description = db.Column(db.String(200))
    permissions = db.Column(db.Text, default='[]')   # liste JSON de clés de PERMISSIONS
    created_at  = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def perm_list(self):
        try:
            return json.loads(self.permissions or '[]')
        except Exception:
            return []

class Machine(db.Model):
    id               = db.Column(db.Integer, primary_key=True)
    uuid             = db.Column(db.String(36), unique=True, default=lambda: str(uuid.uuid4()))
    hostname         = db.Column(db.String(200), nullable=False)
    platform         = db.Column(db.String(20), default='unknown')
    ticket_id        = db.Column(db.String(50))
    upload_date      = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id        = db.Column(db.Integer, db.ForeignKey('tenant.id'), nullable=False)
    data_file_path   = db.Column(db.String(200))
    os_name          = db.Column(db.String(200))
    sha256_archive   = db.Column(db.String(64))
    threat_score     = db.Column(db.Integer, default=0)
    behavioral_score = db.Column(db.Integer, default=0)
    apt_attribution  = db.Column(db.Text)
    analyzed_by      = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    notes            = db.relationship('AnalystNote', backref='machine', lazy=True,
                                       cascade='all, delete-orphan')

class AnalystNote(db.Model):
    id         = db.Column(db.Integer, primary_key=True)
    machine_id = db.Column(db.Integer, db.ForeignKey('machine.id'), nullable=False)
    author_id  = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    content    = db.Column(db.Text, nullable=False)
    tag        = db.Column(db.String(50), default='observation')
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class IOC(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    type        = db.Column(db.String(50), nullable=False)
    value       = db.Column(db.Text, nullable=False)
    description = db.Column(db.Text)
    severity    = db.Column(db.String(20), default='medium')
    source      = db.Column(db.String(100), default='manual')
    added_by    = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_at  = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    is_active   = db.Column(db.Boolean, default=True)

class Script(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(100), nullable=False)
    slug        = db.Column(db.String(50), unique=True)
    description = db.Column(db.Text, nullable=False)
    icon        = db.Column(db.String(50))
    color       = db.Column(db.String(20))
    versions    = db.relationship('ScriptVersion', backref='script', lazy=True,
                                  order_by='desc(ScriptVersion.id)')

class ScriptVersion(db.Model):
    id               = db.Column(db.Integer, primary_key=True)
    version_number   = db.Column(db.String(20), nullable=False)
    file_path        = db.Column(db.String(200), nullable=False)
    admin_note       = db.Column(db.Text)
    tutorial_content = db.Column(db.Text)
    is_locked        = db.Column(db.Boolean, default=False)
    upload_date      = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    script_id        = db.Column(db.Integer, db.ForeignKey('script.id'), nullable=False)

class Settings(db.Model):
    key   = db.Column(db.String(100), primary_key=True)
    value = db.Column(db.Text)

    @staticmethod
    def get(key, default=None):
        s = db.session.get(Settings, key)
        return s.value if s else (os.environ.get(key, default))

    @staticmethod
    def set(key, value):
        s = db.session.get(Settings, key)
        if s:
            s.value = value
        else:
            db.session.add(Settings(key=key, value=value))
        db.session.commit()

class ThreatActor(db.Model):
    id                = db.Column(db.Integer, primary_key=True)
    name              = db.Column(db.String(100), nullable=False)
    aliases           = db.Column(db.Text)
    origin            = db.Column(db.String(10))
    ttps_json         = db.Column(db.Text)
    ioc_patterns_json = db.Column(db.Text)
    sectors           = db.Column(db.Text)
    description       = db.Column(db.Text)

class YaraRule(db.Model):
    id             = db.Column(db.Integer, primary_key=True)
    name           = db.Column(db.String(100), nullable=False)
    content        = db.Column(db.Text, nullable=False)
    description    = db.Column(db.Text)
    severity       = db.Column(db.String(20), default='medium')
    author         = db.Column(db.String(100))
    tags           = db.Column(db.Text)
    regex_fallback = db.Column(db.Text)
    hit_count      = db.Column(db.Integer, default=0)
    is_active      = db.Column(db.Boolean, default=True)
    created_at     = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    hits           = db.relationship('YaraHit', backref='rule', lazy=True,
                                     cascade='all, delete-orphan')

class YaraHit(db.Model):
    id             = db.Column(db.Integer, primary_key=True)
    rule_id        = db.Column(db.Integer, db.ForeignKey('yara_rule.id'), nullable=False)
    machine_id     = db.Column(db.Integer, db.ForeignKey('machine.id'), nullable=False)
    filename       = db.Column(db.String(200))
    matched_string = db.Column(db.Text)
    offset         = db.Column(db.Integer, default=0)
    created_at     = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class ThreatFeed(db.Model):
    id        = db.Column(db.Integer, primary_key=True)
    name      = db.Column(db.String(100), nullable=False)
    url       = db.Column(db.String(500), nullable=False)
    type      = db.Column(db.String(30))
    last_pull = db.Column(db.DateTime)
    ioc_count = db.Column(db.Integer, default=0)
    is_active = db.Column(db.Boolean, default=True)

class SandboxResult(db.Model):
    id         = db.Column(db.Integer, primary_key=True)
    hash_value = db.Column(db.String(64), nullable=False)
    sandbox    = db.Column(db.String(30))
    verdict    = db.Column(db.String(20))
    family     = db.Column(db.String(100))
    report_url = db.Column(db.String(500))
    raw_json   = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class HuntQuery(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text)
    tactic      = db.Column(db.String(50))
    platform    = db.Column(db.String(20))
    pattern     = db.Column(db.Text)
    query_type  = db.Column(db.String(30), default='string')
    author_id   = db.Column(db.Integer, db.ForeignKey('user.id'))
    is_public   = db.Column(db.Boolean, default=True)
    created_at  = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class CanaryToken(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    token_uuid   = db.Column(db.String(36), unique=True, default=lambda: str(uuid.uuid4()))
    name         = db.Column(db.String(100), nullable=False)
    token_type   = db.Column(db.String(30))
    description  = db.Column(db.Text)
    file_path    = db.Column(db.String(200))
    webhook_url  = db.Column(db.String(500))
    triggered    = db.Column(db.Boolean, default=False)
    triggered_at = db.Column(db.DateTime)
    triggered_ip = db.Column(db.String(50))
    created_by   = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_at   = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class ContactMessage(db.Model):
    id         = db.Column(db.Integer, primary_key=True)
    name       = db.Column(db.String(100), nullable=False)
    email      = db.Column(db.String(200), nullable=False)
    company    = db.Column(db.String(100))
    subject    = db.Column(db.String(200))
    message    = db.Column(db.Text, nullable=False)
    is_read    = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class AuditLog(db.Model):
    """Journal d'audit : trace horodatée de qui a fait quoi (traçabilité,
    conformité, investigation interne). Le username est dénormalisé pour
    survivre à la suppression d'un compte."""
    id        = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    user_id   = db.Column(db.Integer, db.ForeignKey('user.id'))
    username  = db.Column(db.String(80))
    action    = db.Column(db.String(60), index=True)   # ex. 'auth.login', 'machine.upload'
    target    = db.Column(db.String(200))              # objet concerné
    ip        = db.Column(db.String(50))
    status    = db.Column(db.String(20), default='ok') # ok / fail / warning
    details   = db.Column(db.Text)

class ApiToken(db.Model):
    """Jeton d'API pour intégrations machine-à-machine (SIEM/SOAR/scripts).
    Seul le hash SHA-256 est stocké ; le jeton en clair n'est montré qu'une fois."""
    id         = db.Column(db.Integer, primary_key=True)
    name       = db.Column(db.String(100), nullable=False)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    prefix     = db.Column(db.String(16))              # ex. 'titan_a1b2c3' (affichage)
    created_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    last_used  = db.Column(db.DateTime)
    is_active  = db.Column(db.Boolean, default=True)

class CVE(db.Model):
    """Vulnérabilité importante collectée (CISA KEV / NVD). Les CVE jugées
    importantes peuvent être transférées vers une intake Sekoia."""
    id               = db.Column(db.Integer, primary_key=True)
    cve_id           = db.Column(db.String(30), unique=True, nullable=False, index=True)
    description      = db.Column(db.Text)
    cvss             = db.Column(db.Float, default=0)
    severity         = db.Column(db.String(20))        # critical / high / medium / low
    vendor           = db.Column(db.String(120))
    product          = db.Column(db.String(120))
    published        = db.Column(db.DateTime)
    source           = db.Column(db.String(40))        # 'CISA-KEV' / 'NVD'
    known_exploited  = db.Column(db.Boolean, default=False)
    forwarded_sekoia = db.Column(db.Boolean, default=False)
    created_at       = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

# ─────────────────────────────────────────────────────────────────────────────
# CONTEXT PROCESSOR & HELPERS
# ─────────────────────────────────────────────────────────────────────────────
@app.context_processor
def inject_globals():
    csrf_token = _generate_csrf()
    lang = session.get('lang', 'fr')
    user_tenants_list = []
    active_tenant = None
    if current_user.is_authenticated:
        user_tenants_list = accessible_tenants(current_user)
        active_tid = session.get('active_tenant_id')
        if active_tid:
            active_tenant = next((t for t in user_tenants_list if t.id == active_tid), None)
    unread = 0
    if current_user.is_authenticated and current_user.role == 'admin':
        try:
            unread = ContactMessage.query.filter_by(is_read=False).count()
        except Exception:
            unread = 0
    return dict(
        csrf_token=csrf_token,
        lang=lang,
        user_tenants=user_tenants_list,
        active_tenant=active_tenant,
        unread_contacts=unread,
    )

@login_manager.user_loader
def load_user(uid):
    return db.session.get(User, int(uid))

@login_manager.request_loader
def load_user_from_token(req):
    """Authentification machine-à-machine : un en-tête
    ``Authorization: Bearer titan_xxx`` authentifie via un ApiToken actif.
    Permet aux intégrations SIEM/SOAR/scripts d'appeler l'API sans session."""
    auth = req.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        return None
    raw = auth[7:].strip()
    if not raw:
        return None
    token_hash = hashlib.sha256(raw.encode()).hexdigest()
    tok = ApiToken.query.filter_by(token_hash=token_hash, is_active=True).first()
    if not tok:
        return None
    tok.last_used = datetime.now(timezone.utc)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
    return db.session.get(User, tok.created_by)

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if current_user.role != 'admin':
            abort(403)
        return f(*args, **kwargs)
    return decorated

def require_perm(perm):
    """Décorateur : exige une permission (l'admin passe toujours)."""
    def deco(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated or not current_user.has_perm(perm):
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return deco

def accessible_tenants(user):
    """Tenants visibles par l'utilisateur : tous pour l'admin, sinon ceux qui lui
    sont explicitement assignés (table user_tenants)."""
    if user.role == 'admin':
        return Tenant.query.order_by(Tenant.name).all()
    return sorted(user.tenants, key=lambda t: t.name)

def can_access_machine(machine):
    if current_user.role == 'admin':
        return True
    if machine.tenant_id in {t.id for t in current_user.tenants}:
        return True
    return current_user in machine.authorized_users

def audit(action, target=None, details=None, status='ok'):
    """Enregistre une entrée dans le journal d'audit. Tolérant aux erreurs :
    une défaillance de log ne doit jamais casser l'action métier."""
    try:
        uname = getattr(current_user, 'username', None) if current_user else None
        uid   = getattr(current_user, 'id', None) if (current_user and current_user.is_authenticated) else None
        entry = AuditLog(
            user_id=uid, username=uname or '-', action=action,
            target=(str(target)[:200] if target else None),
            ip=request.remote_addr if request else None,
            status=status, details=(str(details)[:1000] if details else None),
        )
        db.session.add(entry)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        app.logger.warning(f"audit() failed: {e}")

def _extract_zip_as_text(raw: bytes) -> str:
    """
    Extrait les fichiers CSV d'un ZIP d'évidence structuré et les retourne
    en texte avec des délimiteurs de section lisibles par le parser frontend.
    Format attendu dans le ZIP :
      1_System/, 2_Network/, 3_Procs/, 4_Sec/, 5_Users/, 8_Hashes/, 10_EventLogs/
    """
    try:
        zf   = ZipFile(BytesIO(raw))
        names_lower = {n.replace('\\', '/').lower(): n for n in zf.namelist()}

        def read_csv(path_fragment: str) -> str:
            for k, orig in names_lower.items():
                if path_fragment.lower() in k:
                    try:
                        return zf.read(orig).decode('utf-8-sig', errors='replace')
                    except Exception:
                        pass
            return ''

        def csv_reorder(csv_text: str, src_cols: list, dst_order: list) -> str:
            """Réordonne les colonnes d'un CSV selon dst_order."""
            lines = [l.rstrip('\r') for l in csv_text.splitlines() if l.strip()]
            if not lines:
                return ''
            import csv as _csv, io as _io
            reader = _csv.DictReader(_io.StringIO('\n'.join(lines)))
            out = []
            for row in reader:
                parts = [str(row.get(c, '') or '') for c in dst_order]
                out.append(','.join(f'"{p}"' for p in parts))
            return '\n'.join(out)

        parts = []

        # ── METADATA ──────────────────────────────────────────────────────
        summary_raw = read_csv('acquisition_summary.json')
        if summary_raw:
            parts.append(f'=== METADATA ===\n{summary_raw}\n')

        # ── PROCESSES ─────────────────────────────────────────────────────
        # Src cols: CommandLine,CreationDate,ExecutablePath,Name,ParentName,ParentProcessId,ProcessId,WorkingSetMB
        # Dst: ProcessId,ParentProcessId,Name,ExecutablePath,ParentName,CreationDate
        proc = csv_reorder(
            read_csv('3_procs/processes.csv'),
            [],
            ['ProcessId','ParentProcessId','Name','ExecutablePath','ParentName','CreationDate']
        )
        if proc:
            parts.append(f'=== PROCESSES ===\n{proc}\n')

        # ── TCP CONNECTIONS ───────────────────────────────────────────────
        # Src: CreationTime,LocalAddress,LocalPort,OwningProcess,ProcessName,RemoteAddress,RemotePort,State
        # Dst: Protocol,LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess,ProcessName
        tcp = csv_reorder(
            read_csv('2_network/tcp_connections.csv'),
            [],
            ['State','LocalAddress','LocalPort','RemoteAddress','RemotePort','State','OwningProcess','ProcessName']
        )
        if tcp:
            parts.append(f'=== TCP_CONNECTIONS ===\n{tcp}\n')

        # ── AUTORUNS ──────────────────────────────────────────────────────
        for frag in ['4_sec/software_microsoft_windows_currentversion_run.csv',
                     '4_sec/software_microsoft_windows_currentversion_runonce.csv',
                     '4_sec/startup_folders.csv']:
            raw_csv = read_csv(frag)
            if raw_csv:
                parts.append(f'=== AUTORUNS ===\n{raw_csv}\n')

        # ── SERVICES ─────────────────────────────────────────────────────
        svc = read_csv('3_procs/services.csv')
        if svc:
            parts.append(f'=== SERVICES ===\n{svc}\n')

        # ── SCHEDULED TASKS ───────────────────────────────────────────────
        tasks = read_csv('3_procs/scheduled_tasks.csv')
        if tasks:
            parts.append(f'=== SCHEDULED_TASKS ===\n{tasks}\n')

        # ── USERS ─────────────────────────────────────────────────────────
        # Src: AccountExpires,Description,Enabled,LastLogon,Name,...,SID
        # Dst: Name,SID,LastLogon,Description,Enabled
        users = csv_reorder(
            read_csv('5_users/local_users.csv'),
            [],
            ['Name','SID','LastLogon','Description','Enabled']
        )
        grps = read_csv('5_users/group_members.csv')
        parts.append(f'=== USERS ===\n{users}\n{grps}\n')

        # ── FILE HASHES ───────────────────────────────────────────────────
        # Src: Created,File,Modified,Path,SHA256,SizeMB
        # Dst: File,SHA256,SizeMB,Path (compatible viewer)
        for frag in ['8_hashes/user_executables.csv',
                     '8_hashes/temp_executables.csv',
                     '8_hashes/system_binaries.csv']:
            h = csv_reorder(
                read_csv(frag),
                [],
                ['File','SHA256','SizeMB','Path']
            )
            if h:
                parts.append(f'=== FILE_HASHES ===\n{h}\n')

        # ── NETWORK extras ────────────────────────────────────────────────
        for frag in ['2_network/dns_cache.csv', '2_network/arp_cache.csv',
                     '2_network/named_pipes.csv']:
            c = read_csv(frag)
            if c:
                parts.append(f'=== NETWORK ===\n{c}\n')

        # ── SECURITY EVENTS ───────────────────────────────────────────────
        evts = read_csv('10_eventlogs/security_critical_events.csv')
        if evts:
            parts.append(f'=== EVENTS ===\n{evts}\n')

        # ── FORENSIC ──────────────────────────────────────────────────────
        for frag in ['9_forensic/prefetch_list.csv', '9_forensic/lnk_recent.csv',
                     '9_forensic/usb_events.csv', '9_forensic/userassist.csv']:
            c = read_csv(frag)
            if c:
                parts.append(f'=== FORENSIC ===\n{c}\n')

        # ── WMI / COM ────────────────────────────────────────────────────
        for frag in ['4_sec/wmi_event_consumers.csv', '4_sec/wmi_bindings.csv',
                     '4_sec/com_hijacking.csv']:
            c = read_csv(frag)
            if c:
                parts.append(f'=== AUTORUNS ===\n{c}\n')

        # ── ACQUISITION LOG ───────────────────────────────────────────────
        acq_log = read_csv('acquisition.log')
        if acq_log:
            parts.append(f'=== ACQUISITION_LOG ===\n{acq_log}\n')

        return '\n'.join(parts)[:500_000]
    except Exception as e:
        app.logger.error(f"_extract_zip_as_text error: {e}")
        return raw.decode('utf-8', errors='replace')[:500_000]


def _get_machine_text(machine) -> str:
    if not machine.data_file_path:
        return ""
    safe_name = os.path.basename(machine.data_file_path)
    path = os.path.join(app.config['STORAGE_FOLDER'], safe_name)
    if not os.path.exists(path):
        return ""
    try:
        with open(path, 'rb') as f:
            raw = f.read()
        if path.endswith('.enc'):
            raw = cipher_suite.decrypt(raw)
        # Detect ZIP and extract structured text
        if raw[:2] == b'PK':
            return _extract_zip_as_text(raw)
        return raw.decode('utf-8', errors='replace')[:500_000]
    except Exception as e:
        app.logger.error(f"_get_machine_text error: {e}")
        return ""

def _compute_behavioral_score(machine_text: str) -> tuple[int, list]:
    score   = 0
    reasons = []
    if re.search(r'\b0[3-5]:[0-5]\d:[0-5]\d\b', machine_text):
        score += 15
        reasons.append(("Activité processus entre 3h-5h du matin", 15))
    ports = re.findall(r':(\d{5})\b', machine_text)
    high_ports = [p for p in ports if int(p) > 40000]
    if high_ports:
        score += min(20, len(high_ports) * 5)
        reasons.append((f"Connexions vers ports non-standards >40000 ({len(high_ports)} détectés)", min(20, len(high_ports)*5)))
    if re.search(r'(?i)(?:appdata|/tmp)/.*\.exe\b', machine_text):
        score += 20
        reasons.append(("Exécutables dans répertoires temporaires (AppData/tmp)", 20))
    if re.search(r'(?i)BinaryPath.*(?:temp|tmp|appdata|public|downloads)', machine_text):
        score += 20
        reasons.append(("Services avec BinaryPath dans répertoire non-standard", 20))
    if re.search(r'(?i)unsigned.*module|module.*unsigned|taints.*kernel', machine_text):
        score += 25
        reasons.append(("Modules kernel non signés détectés", 25))
    if re.search(r'(?i)(?:tmp|temp|appdata).*\d{1,4}\s*(?:KB|bytes)', machine_text):
        score += 10
        reasons.append(("Petits exécutables (<50KB) dans répertoires suspects", 10))
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', machine_text)
    unique_ips = len(set(ips))
    if unique_ips > 100:
        score += 15
        reasons.append((f"Volume connexions élevé ({unique_ips} IPs distinctes)", 15))
    if re.search(r'(?i)(?:root|SYSTEM).*(?:wget|curl|python|perl|ruby|php)', machine_text):
        score += 20
        reasons.append(("Interpréteurs scriptés lancés par root/SYSTEM", 20))
    return min(100, score), reasons

def _compute_threat_score(machine_text: str, machine_id: int) -> int:
    """Score IOC (0-100) basé sur les IOC actifs présents dans les données
    et les hits YARA déjà enregistrés pour la machine."""
    if not machine_text:
        return 0
    score      = 0
    haystack   = machine_text.lower()
    sev_points = {'critical': 30, 'high': 20, 'medium': 10, 'low': 5}
    for ioc in IOC.query.filter_by(is_active=True).all():
        val = (ioc.value or '').strip().lower()
        if val and val in haystack:
            score += sev_points.get((ioc.severity or 'medium').lower(), 10)
    for h in YaraHit.query.filter_by(machine_id=machine_id).all():
        sev = (h.rule.severity if h.rule else 'medium').lower()
        score += sev_points.get(sev, 10)
    return min(100, score)

# ─────────────────────────────────────────────────────────────────────────────
# HOOKS
# ─────────────────────────────────────────────────────────────────────────────
@app.before_request
def check_must_change_password():
    if (current_user.is_authenticated
            and current_user.must_change_password
            and request.endpoint not in ['change_password', 'logout', 'static']):
        return redirect(url_for('change_password'))

# ─────────────────────────────────────────────────────────────────────────────
# LANGUAGE & TENANT SWITCHER
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/switch_lang/<lang>')
@login_required
def switch_lang(lang):
    if lang in ('fr', 'en'):
        session['lang'] = lang
    return redirect(request.referrer or url_for('dashboard'))

@app.route('/switch_tenant/<int:tenant_id>', methods=['POST'])
@login_required
def switch_tenant(tenant_id):
    # tenant_id == 0 → réinitialise (voir tous les tenants accessibles)
    if tenant_id == 0:
        session.pop('active_tenant_id', None)
        return jsonify({'ok': True, 'tenant_name': None})
    tenant = db.session.get(Tenant, tenant_id)
    if not tenant:
        return jsonify({'error': 'Tenant introuvable'}), 404
    if tenant_id not in {t.id for t in accessible_tenants(current_user)}:
        abort(403)
    session['active_tenant_id'] = tenant_id
    return jsonify({'ok': True, 'tenant_name': tenant.name})

# ─────────────────────────────────────────────────────────────────────────────
# AUTH
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    if not os.path.exists(CONFIG_FILE):
        return redirect(url_for('setup'))
    try:
        if not User.query.first():
            return redirect(url_for('setup'))
    except Exception:
        return redirect(url_for('setup'))
    return redirect(url_for('login'))

@app.route('/setup', methods=['GET', 'POST'])
def setup():
    """Assistant de première installation : crée le compte admin + la config.
    Accessible uniquement tant qu'aucun utilisateur n'existe ; redirige ensuite
    vers le login."""
    if os.path.exists(CONFIG_FILE):
        try:
            if User.query.first():
                return redirect(url_for('login'))
        except Exception:
            pass
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        uri = DEFAULT_DB
        with open(CONFIG_FILE, 'w') as f:
            json.dump({'db_uri': uri, 'db_type': 'sqlite'}, f)
        app.config['SQLALCHEMY_DATABASE_URI'] = uri
        try:
            db.create_all()
            admin = User(username=username,
                         password=generate_password_hash(password, method='pbkdf2:sha256'),
                         role='admin')
            db.session.add(admin)
            _create_defaults()
            db.session.commit()
            return redirect(url_for('login'))
        except Exception as e:
            if os.path.exists(CONFIG_FILE):
                os.remove(CONFIG_FILE)
            flash(f"Erreur : {e}", 'error')
    return render_template('auth/setup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Authentification en deux étapes : identifiants, puis code TOTP si la 2FA
    est activée. Protégé par rate-limiting (voir ``_check_rate_limit``)."""
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        # Rate limiting
        ip = request.remote_addr
        if not _check_rate_limit(ip):
            flash('Trop de tentatives. Réessayez dans 5 minutes.', 'error')
            return render_template('auth/login.html', ask_2fa=False)

        step = request.form.get('step', 'credentials')

        if step == 'totp':
            pending_username = session.pop('pending_2fa_user', None)
            if not pending_username:
                flash('Session expirée, reconnectez-vous.', 'error')
                return redirect(url_for('login'))
            u = User.query.filter_by(username=pending_username).first()
            if not u:
                return redirect(url_for('login'))
            code = request.form.get('totp_code', '').strip()
            if not code or not pyotp.TOTP(u.totp_secret).verify(code, valid_window=1):
                flash('Code 2FA invalide', 'error')
                session['pending_2fa_user'] = pending_username
                return render_template('auth/login.html', ask_2fa=True)
            u.last_login = datetime.now(timezone.utc)
            db.session.commit()
            _login_attempts.pop(ip, None)
            login_user(u)
            app.logger.info(f"LOGIN 2FA OK: {u.username} from {ip}")
            audit('auth.login', u.username, details='2FA')
            return redirect(url_for('dashboard'))

        # First step: credentials
        u = User.query.filter_by(username=request.form.get('username')).first()
        if u and check_password_hash(u.password, request.form.get('password')):
            if u.is_2fa_enabled:
                session['pending_2fa_user'] = u.username
                return render_template('auth/login.html', ask_2fa=True)
            u.last_login = datetime.now(timezone.utc)
            db.session.commit()
            _login_attempts.pop(ip, None)
            login_user(u)
            app.logger.info(f"LOGIN OK: {u.username} from {ip}")
            audit('auth.login', u.username)
            return redirect(url_for('dashboard'))
        app.logger.warning(f"LOGIN FAILED: {request.form.get('username')} from {ip}")
        audit('auth.login_failed', request.form.get('username'), status='fail')
        flash('Identifiants incorrects', 'error')
    return render_template('auth/login.html', ask_2fa=False)

@app.route('/logout')
@login_required
def logout():
    audit('auth.logout', current_user.username)
    logout_user()
    session.clear()
    return redirect(url_for('login'))

@app.route('/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        new_pw = request.form.get('new_password', '')
        if len(new_pw) < 8:
            flash('Mot de passe trop court (min 8 caractères)', 'error')
            return redirect(url_for('change_password'))
        current_user.password = generate_password_hash(new_pw, method='pbkdf2:sha256')
        current_user.must_change_password = False
        db.session.commit()
        flash('Mot de passe modifié avec succès', 'success')
        return redirect(url_for('dashboard'))
    return render_template('auth/change_password.html')

# ─────────────────────────────────────────────────────────────────────────────
# DASHBOARD
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    """Tableau de bord : compteurs globaux, machines récentes, machines à haut
    risque et répartition des scores de menace."""
    nb_mach   = Machine.query.count()
    nb_ten    = Tenant.query.count()
    nb_iocs   = IOC.query.filter_by(is_active=True).count()
    nb_yara   = YaraHit.query.count()
    nb_feeds  = ThreatFeed.query.filter_by(is_active=True).count()
    nb_rules  = YaraRule.query.filter_by(is_active=True).count()
    nb_canary = CanaryToken.query.filter_by(triggered=True).count()
    nb_hunt   = HuntQuery.query.count()
    recent    = Machine.query.order_by(Machine.upload_date.desc()).limit(8).all()
    high_risk = Machine.query.filter(Machine.threat_score >= 70)\
                       .order_by(Machine.threat_score.desc()).limit(5).all()
    # Score distribution
    critical_count = Machine.query.filter(Machine.threat_score >= 70).count()
    medium_count   = Machine.query.filter(Machine.threat_score >= 30, Machine.threat_score < 70).count()
    low_count      = Machine.query.filter(Machine.threat_score < 30).count()
    # Recent yara hits
    recent_hits = YaraHit.query.order_by(YaraHit.created_at.desc()).limit(5).all()
    # Unread contacts
    unread_contacts = ContactMessage.query.filter_by(is_read=False).count() if current_user.role == 'admin' else 0
    return render_template('dashboard.html', user=current_user,
                           nb_machines=nb_mach, nb_tenants=nb_ten,
                           nb_iocs=nb_iocs, nb_yara=nb_yara,
                           nb_feeds=nb_feeds, nb_rules=nb_rules,
                           nb_canary=nb_canary, nb_hunt=nb_hunt,
                           recent_machines=recent, high_risk=high_risk,
                           critical_count=critical_count, medium_count=medium_count,
                           low_count=low_count, recent_hits=recent_hits,
                           unread_contacts=unread_contacts)

# ─────────────────────────────────────────────────────────────────────────────
# FORENSIC
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/forensic')
@login_required
def forensic_hub():
    tenants = accessible_tenants(current_user)
    # Filtrage par le tenant actif sélectionné dans la barre du haut
    active_id = session.get('active_tenant_id')
    if active_id:
        tenants = [t for t in tenants if t.id == active_id]
    users = User.query.all() if current_user.role == 'admin' else []
    return render_template('forensic/hub.html', tenants=tenants, users=users)

@app.route('/forensic/view/<machine_uuid>')
@login_required
def forensic_view(machine_uuid):
    m = Machine.query.filter_by(uuid=machine_uuid).first_or_404()
    if not can_access_machine(m):
        abort(403)
    return render_template('forensic/viewer.html', machine=m)

@app.route('/forensic/delete/<machine_uuid>', methods=['POST'])
@login_required
@admin_required
def forensic_delete(machine_uuid):
    m = Machine.query.filter_by(uuid=machine_uuid).first_or_404()
    if m.data_file_path:
        safe_name = os.path.basename(m.data_file_path)
        path = os.path.join(app.config['STORAGE_FOLDER'], safe_name)
        if os.path.exists(path):
            os.remove(path)
    hostname = m.hostname
    db.session.delete(m)
    db.session.commit()
    audit('machine.delete', hostname, status='warning')
    flash(f'{hostname} supprimée', 'success')
    return redirect(url_for('forensic_hub'))

# ─────────────────────────────────────────────────────────────────────────────
# UPLOAD
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/forensic/upload', methods=['POST'])
@login_required
@require_perm('upload_evidence')
def forensic_upload():
    """Réception d'une archive de preuves : résout/crée le tenant, chiffre et
    stocke l'archive, extrait les métadonnées (hostname/OS/plateforme) depuis le
    ZIP, crée la machine puis lance l'analyse automatique."""
    try:
        # Support both field naming conventions
        tenant_id   = request.form.get('tenant_id')
        tenant_name = request.form.get('tenant', '').strip()
        ticket_id   = request.form.get('ticket_id') or request.form.get('ticket', '')
        hostname    = request.form.get('hostname', 'unknown')
        # Support both 'archive' (legacy) and 'file' (new form)
        f = request.files.get('archive') or request.files.get('file')

        if not f:
            return jsonify({'error': 'Fichier requis'}), 400

        # Resolve tenant: by ID first, then by name (create if needed)
        tenant = None
        if tenant_id:
            tenant = db.session.get(Tenant, int(tenant_id))
        elif tenant_name:
            tenant = Tenant.query.filter_by(name=tenant_name).first()
            if not tenant:
                tenant = Tenant(name=tenant_name)
                db.session.add(tenant)
                db.session.flush()

        if not tenant:
            return jsonify({'error': 'Tenant requis (nom ou ID)'}), 400

        raw = f.read()
        h   = hashlib.sha256(raw).hexdigest()
        enc = cipher_suite.encrypt(raw)
        fn  = f"{h[:12]}.enc"
        # Safe path construction
        path = os.path.join(app.config['STORAGE_FOLDER'], fn)
        with open(path, 'wb') as out:
            out.write(enc)
        platform = 'unknown'
        os_name  = ''
        try:
            zf    = ZipFile(BytesIO(raw))
            names = zf.namelist()
            names_lower = {n.replace('\\', '/').lower(): n for n in names}

            # 1. Lire acquisition_summary.json en priorite
            summary_key = next((k for k in names_lower if 'acquisition_summary.json' in k), None)
            if summary_key:
                try:
                    summary = json.loads(
                        zf.read(names_lower[summary_key]).decode('utf-8-sig', errors='replace')
                    )
                    hostname = summary.get('hostname') or hostname
                    os_raw   = summary.get('os', '')
                    os_name  = os_raw[:100]
                    ver      = summary.get('collector_version', '')
                    if 'win' in os_raw.lower() or 'win' in ver.lower():
                        platform = 'win'
                    elif 'linux' in os_raw.lower() or 'nix' in ver.lower():
                        platform = 'nix'
                    elif 'mac' in os_raw.lower() or 'darwin' in os_raw.lower():
                        platform = 'mac'
                except Exception as e:
                    app.logger.warning(f"acquisition_summary parse error: {e}")

            # 2. Fallback: detecter via l'arborescence du ZIP
            if platform == 'unknown':
                if any('1_system' in k or '3_procs' in k or '.ps1' in k for k in names_lower):
                    platform = 'win'
                elif any('.sh' in k or 'nix' in k or 'linux' in k for k in names_lower):
                    platform = 'nix'

            # 3. Fallback hostname: acquisition.log
            if hostname in ('unknown', '', None):
                log_key = next((k for k in names_lower if 'acquisition.log' in k), None)
                if log_key:
                    try:
                        log_content = zf.read(names_lower[log_key]).decode('utf-8', errors='replace')[:2000]
                        m = re.search(r'(?i)hostname[:\s=]+([a-zA-Z0-9._-]{3,50})', log_content)
                        if m:
                            hostname = m.group(1)
                    except Exception:
                        pass

        except Exception as e:
            app.logger.warning(f"ZIP metadata extraction error: {e}")

        machine = Machine(
            hostname       = hostname,
            platform       = platform,
            ticket_id      = ticket_id,
            tenant_id      = tenant.id,
            data_file_path = fn,
            sha256_archive = h,
            os_name        = os_name,
            analyzed_by    = current_user.id,
        )
        db.session.add(machine)
        db.session.flush()

        if current_user.role != 'admin':
            machine.authorized_users.append(current_user)

        db.session.commit()
        _analyze_machine(machine)

        app.logger.info(f"UPLOAD: machine {machine.uuid} by {current_user.username}")
        audit('machine.upload', machine.hostname, details=f'score={machine.threat_score}')
        return jsonify({'ok': True, 'uuid': machine.uuid, 'hostname': machine.hostname})

    except Exception as e:
        app.logger.error(f"Upload error: {e}")
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

def _analyze_machine(machine):
    """Pipeline d'analyse post-upload : scan YARA, score comportemental et score
    IOC. Chaque étape est isolée pour qu'une erreur n'interrompe pas les autres."""
    try:
        text = _get_machine_text(machine)
        if not text:
            return
        try:
            scan_machine_data(text, db, YaraRule, YaraHit, machine.id)
        except Exception as e:
            app.logger.error(f"YARA scan error: {e}")
        try:
            bscore, _ = _compute_behavioral_score(text)
            machine.behavioral_score = bscore
        except Exception as e:
            app.logger.error(f"Behavioral score error: {e}")
        try:
            machine.threat_score = _compute_threat_score(text, machine.id)
        except Exception as e:
            app.logger.error(f"Threat score error: {e}")
        db.session.commit()
    except Exception as e:
        app.logger.error(f"_analyze_machine error: {e}")

# ─────────────────────────────────────────────────────────────────────────────
# CONTACT PAGE
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/contact', methods=['GET', 'POST'])
def contact():
    if request.method == 'POST':
        name    = request.form.get('name', '').strip()[:100]
        email   = request.form.get('email', '').strip()[:200]
        company = request.form.get('company', '').strip()[:100]
        subject = request.form.get('subject', '').strip()[:200]
        message = request.form.get('message', '').strip()[:5000]
        if not name or not email or not message:
            flash('Nom, email et message sont requis.', 'error')
            return redirect(url_for('contact'))
        # Basic email validation
        if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
            flash('Adresse email invalide.', 'error')
            return redirect(url_for('contact'))
        msg = ContactMessage(name=name, email=email, company=company,
                             subject=subject, message=message)
        db.session.add(msg)
        db.session.commit()
        app.logger.info(f"CONTACT: {name} <{email}>")
        flash('Message envoyé ! Nous vous répondrons rapidement.', 'success')
        return redirect(url_for('contact'))
    return render_template('contact.html')

@app.route('/admin/contacts')
@login_required
@admin_required
def admin_contacts():
    msgs = ContactMessage.query.order_by(ContactMessage.created_at.desc()).all()
    # Mark all as read
    ContactMessage.query.filter_by(is_read=False).update({'is_read': True})
    db.session.commit()
    return render_template('admin_contacts.html', messages=msgs)

# ─────────────────────────────────────────────────────────────────────────────
# API — DONNÉES MACHINE
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/api/get_machine_data/<machine_uuid>')
@login_required
def get_machine_data(machine_uuid):
    try:
        m = Machine.query.filter_by(uuid=machine_uuid).first_or_404()
        if not can_access_machine(m):
            abort(403)
        text = _get_machine_text(m)
        return jsonify({'ok': True, 'data': text[:200_000], 'platform': m.platform})
    except Exception as e:
        app.logger.error(f"get_machine_data: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/note', methods=['POST'])
@login_required
def api_note():
    try:
        data       = request.get_json()
        machine_id = data.get('machine_id')
        content    = data.get('content', '').strip()
        tag        = data.get('tag', 'observation')
        if not machine_id or not content:
            return jsonify({'error': 'machine_id et content requis'}), 400
        m = db.session.get(Machine, machine_id)
        if not m or not can_access_machine(m):
            abort(403)
        note = AnalystNote(machine_id=machine_id, author_id=current_user.id,
                           content=content, tag=tag)
        db.session.add(note)
        db.session.commit()
        return jsonify({'ok': True, 'id': note.id,
                       'author': current_user.username,
                       'created_at': note.created_at.isoformat()})
    except Exception as e:
        app.logger.error(f"api_note: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/iocs')
@login_required
def api_iocs():
    try:
        iocs = IOC.query.filter_by(is_active=True).all()
        return jsonify({'ok': True, 'iocs': [
            {'id': i.id, 'type': i.type, 'value': i.value,
             'severity': i.severity, 'description': i.description or ''}
            for i in iocs
        ]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─────────────────────────────────────────────────────────────────────────────
# API — AI ANALYST
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/api/ai/<machine_uuid>', methods=['POST'])
@login_required
def api_ai_analyst(machine_uuid):
    try:
        m = Machine.query.filter_by(uuid=machine_uuid).first_or_404()
        if not can_access_machine(m):
            abort(403)

        data     = request.get_json() or {}
        mode     = data.get('mode', 'triage')
        question = data.get('question', '')
        context  = data.get('context', '')

        api_key = Settings.get('ANTHROPIC_API_KEY') or os.environ.get('ANTHROPIC_API_KEY', '')
        if not api_key:
            return jsonify({'error': 'ANTHROPIC_API_KEY non configurée. Allez dans Paramètres.'}), 400

        machine_text = _get_machine_text(m)
        text_sample  = machine_text[:8000] if machine_text else "(pas de données)"

        if mode == 'triage':
            yara_hits = YaraHit.query.filter_by(machine_id=m.id).all()
            yara_summary = "\n".join([
                f"- {h.rule.name if h.rule else 'N/A'} → {h.matched_string[:60]}"
                for h in yara_hits[:20]
            ]) or "Aucun hit YARA"
            prompt = f"""Tu es un expert DFIR/SOC analysant une machine compromise.

MACHINE : {m.hostname} | OS : {m.os_name or 'inconnu'} | Plateforme : {m.platform}
Ticket : {m.ticket_id or 'N/A'} | Score IOC : {m.threat_score}/100 | Score comportemental : {m.behavioral_score}/100

HITS YARA :
{yara_summary}

DONNÉES (extrait) :
{text_sample[:5000]}

Analyse en mode TRIAGE AUTO. Fournis EXACTEMENT :
1. **NIVEAU DE MENACE** : [CRITIQUE/ÉLEVÉ/MOYEN/FAIBLE] avec justification en 2 lignes
2. **HYPOTHÈSE D'ATTAQUE PRINCIPALE** : scénario le plus probable en 3-4 lignes
3. **5 ACTIONS IMMÉDIATES** : liste numérotée, actions concrètes et prioritisées
4. **TTPs MITRE PROBABLES** : liste avec codes T1xxx et explication courte
5. **SCORE DE CRITICITÉ GLOBAL** : X/10 avec justification

Réponds en français, sois précis et actionnable."""

        elif mode == 'chat':
            prompt = f"""Tu es TITAN AI, assistant DFIR expert intégré dans une plateforme d'analyse forensique.

Machine : {m.hostname} ({m.platform}) — Ticket : {m.ticket_id or 'N/A'}
Score menace : {m.threat_score}/100

Contexte :
{context[:3000]}

Question : {question}

Réponds en français, de façon concise, précise et technique."""

        elif mode == 'rapport':
            yara_hits = YaraHit.query.filter_by(machine_id=m.id).all()
            notes     = AnalystNote.query.filter_by(machine_id=m.id).all()
            yara_summary = "\n".join([f"- {h.rule.name if h.rule else 'N/A'}: {h.matched_string[:80]}" for h in yara_hits[:30]]) or "Aucun"
            notes_summary = "\n".join([f"[{n.tag}] {n.content[:200]}" for n in notes[:20]]) or "Aucune note"
            prompt = f"""Génère un rapport d'incident complet en MARKDOWN pour :

MACHINE : {m.hostname} | OS : {m.os_name or 'inconnu'} | Plateforme : {m.platform}
Ticket : {m.ticket_id or 'N/A'} | Score IOC : {m.threat_score}/100 | Score comportemental : {m.behavioral_score}/100

HITS YARA :
{yara_summary}

NOTES ANALYSTES :
{notes_summary}

DONNÉES :
{text_sample[:3000]}

Génère un rapport avec ces sections :
# RAPPORT D'INCIDENT — {m.hostname}
## 1. Résumé Exécutif
## 2. Chronologie Reconstituée
## 3. Indicateurs de Compromission (IOC)
## 4. Techniques ATT&CK Identifiées
## 5. Impact et Périmètre
## 6. Recommandations
## 7. Score de Criticité : X/10

Réponds en français."""
        else:
            return jsonify({'error': f'Mode inconnu: {mode}'}), 400

        req_body = json.dumps({
            "model":      "claude-sonnet-4-20250514",
            "max_tokens": 2000,
            "messages":   [{"role": "user", "content": prompt}]
        }).encode('utf-8')

        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data    = req_body,
            headers = {
                "Content-Type":      "application/json",
                "x-api-key":         api_key,
                "anthropic-version": "2023-06-01",
            },
            method = "POST"
        )

        with urllib.request.urlopen(req, timeout=60) as resp:
            result = json.loads(resp.read())

        ai_text = result.get('content', [{}])[0].get('text', 'Réponse vide.')
        app.logger.info(f"AI analyst: mode={mode} machine={machine_uuid} by {current_user.username}")
        return jsonify({'ok': True, 'response': ai_text, 'mode': mode})

    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', errors='replace')
        app.logger.error(f"AI API HTTP error {e.code}: {body[:200]}")
        return jsonify({'error': f'Erreur API Anthropic ({e.code}). Vérifiez votre clé API.'}), 500
    except Exception as e:
        app.logger.error(f"api_ai_analyst: {e}")
        return jsonify({'error': str(e)}), 500

# ─────────────────────────────────────────────────────────────────────────────
# API — APT ATTRIBUTION
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/api/attribution/<machine_uuid>')
@login_required
def api_attribution(machine_uuid):
    try:
        m = Machine.query.filter_by(uuid=machine_uuid).first_or_404()
        if not can_access_machine(m):
            abort(403)
        text    = _get_machine_text(m)
        ttps    = re.findall(r'\bT\d{4}(?:\.\d{3})?\b', text)
        strings = re.findall(r'"([^"]{3,80})"', text[:50000])[:500]
        files   = re.findall(r'([a-zA-Z0-9_.-]+\.(?:exe|dll|bat|ps1|sh|py|vbs))\b', text[:50000])[:200]
        network = re.findall(r'(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?', text[:50000])[:200]
        network += re.findall(r'(?:https?://|\\\\)[^\s"<>]{5,100}', text[:50000])[:100]
        results = score_machine_against_apt(
            machine_iocs=[], machine_ttps=list(set(ttps)),
            machine_strings=strings, machine_files=files, machine_network=network,
        )
        if results:
            m.apt_attribution = json.dumps(results[:3])
            db.session.commit()
        return jsonify({'ok': True, 'results': results[:10]})
    except Exception as e:
        app.logger.error(f"api_attribution: {e}")
        return jsonify({'error': str(e)}), 500

# ─────────────────────────────────────────────────────────────────────────────
# API — YARA
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/api/yara/hits/<machine_uuid>')
@login_required
def api_yara_hits(machine_uuid):
    try:
        m = Machine.query.filter_by(uuid=machine_uuid).first_or_404()
        if not can_access_machine(m):
            abort(403)
        hits   = YaraHit.query.filter_by(machine_id=m.id).order_by(YaraHit.created_at.desc()).all()
        result = {}
        for h in hits:
            key = h.rule.name if h.rule else "unknown"
            if key not in result:
                result[key] = {
                    'rule_name':   key,
                    'severity':    h.rule.severity if h.rule else 'medium',
                    'description': h.rule.description if h.rule else '',
                    'tags':        json.loads(h.rule.tags) if h.rule and h.rule.tags else [],
                    'matches':     [],
                }
            result[key]['matches'].append({
                'filename': h.filename,
                'matched':  h.matched_string[:80] if h.matched_string else '',
                'offset':   h.offset,
            })
        return jsonify({'ok': True, 'hits': list(result.values())})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/yara/scan/<machine_uuid>', methods=['POST'])
@login_required
def api_yara_scan(machine_uuid):
    try:
        m = Machine.query.filter_by(uuid=machine_uuid).first_or_404()
        if not can_access_machine(m):
            abort(403)
        YaraHit.query.filter_by(machine_id=m.id).delete()
        db.session.commit()
        text = _get_machine_text(m)
        hits = scan_machine_data(text, db, YaraRule, YaraHit, m.id)
        m.threat_score = _compute_threat_score(text, m.id)
        db.session.commit()
        return jsonify({'ok': True, 'hit_count': len(hits), 'hits': [
            {'rule': h['rule_name'], 'severity': h['severity'], 'count': h['count']} for h in hits
        ]})
    except Exception as e:
        app.logger.error(f"yara_scan: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/behavioral/<machine_uuid>')
@login_required
def api_behavioral(machine_uuid):
    try:
        m = Machine.query.filter_by(uuid=machine_uuid).first_or_404()
        if not can_access_machine(m):
            abort(403)
        text   = _get_machine_text(m)
        score, reasons = _compute_behavioral_score(text)
        m.behavioral_score = score
        db.session.commit()
        return jsonify({'ok': True, 'score': score, 'reasons': [
            {'description': r[0], 'points': r[1]} for r in reasons
        ]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/lateral_graph/<int:tenant_id>')
@login_required
@admin_required
def api_lateral_graph(tenant_id):
    try:
        tenant = db.session.get(Tenant, tenant_id)
        if not tenant:
            return jsonify({'error': 'Tenant inconnu'}), 404
        machines    = Machine.query.filter_by(tenant_id=tenant_id).all()
        nodes       = []
        links       = []
        machine_ips = {}
        for mach in machines:
            text = _get_machine_text(mach)
            ips  = set(re.findall(r'(?:\d{1,3}\.){3}\d{1,3}', text[:30000]))
            external = {ip for ip in ips if not ip.startswith(('10.', '192.168.', '127.', '172.'))}
            machine_ips[mach.id] = external
            score_color = '#22c55e' if mach.threat_score < 30 else \
                         '#f59e0b' if mach.threat_score < 70 else '#ef4444'
            nodes.append({'id': mach.id, 'name': mach.hostname, 'uuid': mach.uuid,
                         'platform': mach.platform, 'score': mach.threat_score,
                         'color': score_color, 'top_ioc': []})
        machine_list = list(machine_ips.keys())
        for i in range(len(machine_list)):
            for j in range(i+1, len(machine_list)):
                common = machine_ips[machine_list[i]] & machine_ips[machine_list[j]]
                if common:
                    links.append({'source': machine_list[i], 'target': machine_list[j],
                                 'weight': len(common), 'ips': list(common)[:5]})
        return jsonify({'ok': True, 'nodes': nodes, 'links': links})
    except Exception as e:
        app.logger.error(f"lateral_graph: {e}")
        return jsonify({'error': str(e)}), 500

# ─────────────────────────────────────────────────────────────────────────────
# SANDBOX
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/api/sandbox/submit', methods=['POST'])
@login_required
def api_sandbox_submit():
    try:
        data    = request.get_json() or {}
        hash_v  = data.get('hash', '').strip().lower()
        sandbox = data.get('sandbox', 'virustotal')
        if not hash_v or len(hash_v) not in (32, 40, 64):
            return jsonify({'error': 'Hash MD5/SHA1/SHA256 requis'}), 400
        # Validate hash format
        if not re.match(r'^[0-9a-f]+$', hash_v):
            return jsonify({'error': 'Format de hash invalide'}), 400
        api_key = Settings.get(f'{sandbox.upper()}_API_KEY', '')
        if not api_key:
            return jsonify({'error': f'Clé API {sandbox} non configurée'}), 400
        if sandbox == 'virustotal':
            vt_url = f"https://www.virustotal.com/api/v3/files/{hash_v}"
            req    = urllib.request.Request(vt_url,
                        headers={"x-apikey": api_key, "User-Agent": "TITAN/3.0"})
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    vt_data = json.loads(resp.read())
                attrs     = vt_data.get('data', {}).get('attributes', {})
                stats     = attrs.get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                total     = sum(stats.values()) or 1
                verdict   = 'malicious' if malicious > 3 else \
                           'suspicious' if malicious > 0 else 'clean'
                family    = list(attrs.get('popular_threat_name', {}).keys())
                family    = family[0] if family else ''
                result    = SandboxResult(hash_value=hash_v, sandbox='virustotal',
                                         verdict=verdict, family=family,
                                         report_url=f"https://www.virustotal.com/gui/file/{hash_v}",
                                         raw_json=json.dumps({'malicious': malicious, 'total': total}))
                db.session.add(result)
                db.session.commit()
                return jsonify({'ok': True, 'verdict': verdict, 'family': family,
                               'malicious': malicious, 'total': total, 'report_url': result.report_url})
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return jsonify({'ok': True, 'verdict': 'not_found', 'message': 'Hash inconnu de VirusTotal'})
                raise
        return jsonify({'error': f'Sandbox {sandbox} non supporté'}), 400
    except Exception as e:
        app.logger.error(f"sandbox_submit: {e}")
        return jsonify({'error': str(e)}), 500

# ─────────────────────────────────────────────────────────────────────────────
# THREAT FEEDS
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/feeds')
@login_required
@admin_required
def feeds_page():
    feeds = ThreatFeed.query.all()
    return render_template('feeds.html', feeds=feeds)

# État du pull en arrière-plan (le pull des 20 feeds peut durer plusieurs minutes,
# donc on l'exécute dans un thread et la page suit l'avancement par polling).
_feed_pull_state = {'running': False, 'new': 0, 'started_at': None, 'error': None}

def _bg_feeds_pull():
    _feed_pull_state.update(running=True, new=0, error=None,
                            started_at=datetime.now(timezone.utc).isoformat())
    try:
        _feed_pull_state['new'] = run_pull_all(app, db, ThreatFeed, IOC)
    except Exception as e:
        _feed_pull_state['error'] = str(e)
        app.logger.error(f"bg feeds pull: {e}")
    finally:
        _feed_pull_state['running'] = False

@app.route('/api/feeds/pull', methods=['POST'])
@login_required
@admin_required
def api_feeds_pull():
    if _feed_pull_state['running']:
        return jsonify({'ok': True, 'running': True, 'already': True})
    import threading
    threading.Thread(target=_bg_feeds_pull, daemon=True).start()
    audit('feeds.pull', 'threat feeds')
    return jsonify({'ok': True, 'started': True})

@app.route('/api/feeds/status')
@login_required
@admin_required
def api_feeds_status():
    """État live des feeds (pour rafraîchir la page sans rechargement)."""
    feeds = ThreatFeed.query.all()
    return jsonify({
        'ok': True,
        'running': _feed_pull_state['running'],
        'new': _feed_pull_state['new'],
        'error': _feed_pull_state['error'],
        'total_iocs': IOC.query.count(),
        'feeds': [{
            'id': f.id, 'ioc_count': f.ioc_count or 0, 'is_active': f.is_active,
            'last_pull': f.last_pull.strftime('%Y-%m-%d %H:%M') if f.last_pull else '-',
        } for f in feeds],
    })

@app.route('/api/feeds/toggle/<int:feed_id>', methods=['POST'])
@login_required
@admin_required
def api_feeds_toggle(feed_id):
    try:
        feed = db.session.get(ThreatFeed, feed_id)
        if not feed:
            return jsonify({'error': 'Feed introuvable'}), 404
        feed.is_active = not feed.is_active
        db.session.commit()
        return jsonify({'ok': True, 'is_active': feed.is_active})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─────────────────────────────────────────────────────────────────────────────
# YARA PAGE
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/yara')
@login_required
def yara_page():
    rules = YaraRule.query.order_by(YaraRule.severity.desc(), YaraRule.hit_count.desc()).all()
    return render_template('yara_page.html', rules=rules)

@app.route('/api/yara/rules', methods=['GET'])
@login_required
def api_yara_rules():
    try:
        rules = YaraRule.query.all()
        return jsonify({'ok': True, 'rules': [
            {'id': r.id, 'name': r.name, 'description': r.description,
             'severity': r.severity, 'author': r.author,
             'tags': json.loads(r.tags) if r.tags else [],
             'hit_count': r.hit_count, 'is_active': r.is_active, 'content': r.content}
            for r in rules
        ]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/yara/rules', methods=['POST'])
@login_required
def api_yara_add():
    try:
        data = request.get_json() or {}
        name = data.get('name', '').strip()
        if not name:
            return jsonify({'error': 'Nom requis'}), 400
        rule = YaraRule(
            name        = name,
            content     = data.get('content', ''),
            description = data.get('description', ''),
            severity    = data.get('severity', 'medium'),
            author      = data.get('author', current_user.username),
            tags        = json.dumps(data.get('tags', [])),
            is_active   = True,
            hit_count   = 0,
        )
        db.session.add(rule)
        db.session.commit()
        return jsonify({'ok': True, 'id': rule.id})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/yara/import', methods=['POST'])
@login_required
@admin_required
def api_yara_import():
    """Import en masse de règles YARA depuis des dépôts GitHub réputés."""
    try:
        added, sources = import_rules_from_github(db, YaraRule)
        audit('yara.import_github', f'{added} règles', details=f'{sources} sources')
        return jsonify({'ok': True, 'added': added, 'sources': sources})
    except Exception as e:
        app.logger.error(f"yara_import: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/yara/rules/<int:rule_id>', methods=['DELETE'])
@login_required
@admin_required
def api_yara_delete(rule_id):
    try:
        rule = db.session.get(YaraRule, rule_id)
        if not rule:
            return jsonify({'error': 'Règle introuvable'}), 404
        db.session.delete(rule)
        db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/yara/rules/<int:rule_id>/toggle', methods=['POST'])
@login_required
def api_yara_toggle(rule_id):
    try:
        rule = db.session.get(YaraRule, rule_id)
        if not rule:
            return jsonify({'error': 'Règle introuvable'}), 404
        rule.is_active = not rule.is_active
        db.session.commit()
        return jsonify({'ok': True, 'is_active': rule.is_active})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─────────────────────────────────────────────────────────────────────────────
# HUNT QUERIES
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/hunt')
@login_required
def hunt_page():
    queries = HuntQuery.query.filter(
        (HuntQuery.is_public == True) | (HuntQuery.author_id == current_user.id)
    ).order_by(HuntQuery.tactic).all()
    return render_template('hunt_page.html', queries=queries)

@app.route('/api/hunt/queries')
@login_required
def api_hunt_queries():
    try:
        queries = HuntQuery.query.filter(
            (HuntQuery.is_public == True) | (HuntQuery.author_id == current_user.id)
        ).all()
        return jsonify({'ok': True, 'queries': [
            {'id': q.id, 'name': q.name, 'description': q.description,
             'tactic': q.tactic, 'platform': q.platform,
             'pattern': q.pattern, 'query_type': q.query_type, 'is_public': q.is_public}
            for q in queries
        ]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/hunt/queries', methods=['POST'])
@login_required
def api_hunt_add():
    try:
        data = request.get_json() or {}
        q    = HuntQuery(
            name        = data.get('name', '').strip(),
            description = data.get('description', ''),
            tactic      = data.get('tactic', 'discovery'),
            platform    = data.get('platform', 'all'),
            pattern     = data.get('pattern', ''),
            query_type  = data.get('query_type', 'string'),
            author_id   = current_user.id,
            is_public   = data.get('is_public', False),
        )
        if not q.name:
            return jsonify({'error': 'Nom requis'}), 400
        db.session.add(q)
        db.session.commit()
        return jsonify({'ok': True, 'id': q.id})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─────────────────────────────────────────────────────────────────────────────
# CANARY TOKENS
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/canary')
@login_required
def canary_page():
    if current_user.role == 'admin':
        tokens = CanaryToken.query.order_by(CanaryToken.created_at.desc()).all()
    else:
        tokens = CanaryToken.query.filter_by(created_by=current_user.id)\
                            .order_by(CanaryToken.created_at.desc()).all()
    return render_template('canary_page.html', tokens=tokens)

@app.route('/api/canary/create', methods=['POST'])
@login_required
def api_canary_create():
    try:
        data        = request.get_json() or {}
        name        = data.get('name', '').strip()
        token_type  = data.get('type', 'url')
        description = data.get('description', '')
        if not name:
            return jsonify({'error': 'Nom requis'}), 400
        webhook_url = (data.get('webhook_url', '') or '').strip()
        if webhook_url and not _is_safe_external_url(webhook_url):
            return jsonify({'error': 'Webhook URL invalide ou non autorisée (interne/SSRF)'}), 400
        token_uuid = str(uuid.uuid4())
        canary     = CanaryToken(
            token_uuid  = token_uuid, name=name, token_type=token_type,
            description = description, webhook_url=webhook_url,
            created_by  = current_user.id,
        )
        # Génère un fichier-leurre (honeytoken). Son contenu est volontairement
        # factice : il n'a de valeur que pour piéger un attaquant qui l'ouvrirait.
        # Personnalisez ces gabarits selon votre scénario de détection.
        if token_type == 'word':
            content = f"[CANARY DOCUMENT]\nToken: {token_uuid}\nFichier: {name}.docx\n"
            fname   = secure_filename(f"confidentiel_{name.replace(' ','_')}.txt")
            fpath   = os.path.join(app.config['CANARY_FOLDER'], fname)
            with open(fpath, 'w') as f_out:
                f_out.write(content)
            canary.file_path = fname
        elif token_type == 'passwords':
            # Identifiant-leurre neutre (placeholder, à adapter avant déploiement réel).
            content = (f"# Identifiants - CONFIDENTIEL\n# Token: {token_uuid}\n\n"
                       f"service_account: <decoy-credential-replace-me>\n")
            fname   = secure_filename(f"passwords_{name.replace(' ','_')}.txt")
            fpath   = os.path.join(app.config['CANARY_FOLDER'], fname)
            with open(fpath, 'w') as f_out:
                f_out.write(content)
            canary.file_path = fname
        db.session.add(canary)
        db.session.commit()
        trigger_url = url_for('canary_trigger', token_uuid=token_uuid, _external=True)
        audit('canary.create', name, details=token_type)
        # `success` + `token_value` : contrat attendu par le frontend canary_page.js
        return jsonify({'ok': True, 'success': True, 'token_uuid': token_uuid,
                       'token_value': trigger_url, 'trigger_url': trigger_url,
                       'file_path': canary.file_path})
    except Exception as e:
        app.logger.error(f"canary_create: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/canary/trigger/<token_uuid>')
def canary_trigger(token_uuid):
    try:
        # Validate UUID format
        uuid.UUID(token_uuid)
        token = CanaryToken.query.filter_by(token_uuid=token_uuid).first()
        if token and not token.triggered:
            token.triggered    = True
            token.triggered_at = datetime.now(timezone.utc)
            token.triggered_ip = request.remote_addr
            db.session.commit()
            app.logger.warning(f"CANARY TRIGGERED: {token.name} ({token_uuid}) from {request.remote_addr}")
            if token.webhook_url:
                try:
                    # Validate webhook URL (anti-SSRF: public http/https only)
                    if not _is_safe_external_url(token.webhook_url):
                        raise ValueError("Webhook URL refusée (SSRF/scheme)")
                    payload = json.dumps({
                        'event': 'canary_triggered', 'name': token.name,
                        'uuid': token_uuid, 'ip': request.remote_addr,
                        'time': token.triggered_at.isoformat(),
                    }).encode()
                    wh_req = urllib.request.Request(
                        token.webhook_url, data=payload,
                        headers={'Content-Type': 'application/json'}, method='POST'
                    )
                    urllib.request.urlopen(wh_req, timeout=5)
                except Exception as wh_err:
                    app.logger.error(f"Canary webhook error: {wh_err}")
    except (ValueError, Exception) as e:
        app.logger.error(f"canary_trigger: {e}")
    return Response("OK", status=200, mimetype='text/plain')

@app.route('/api/canary/list')
@login_required
def api_canary_list():
    try:
        if current_user.role == 'admin':
            tokens = CanaryToken.query.order_by(CanaryToken.created_at.desc()).all()
        else:
            tokens = CanaryToken.query.filter_by(created_by=current_user.id).all()
        return jsonify({'ok': True, 'tokens': [
            {'id': t.id, 'token_uuid': t.token_uuid, 'name': t.name,
             'type': t.token_type, 'description': t.description,
             'triggered': t.triggered,
             'triggered_count': 1 if t.triggered else 0,
             'token_value': url_for('canary_trigger', token_uuid=t.token_uuid, _external=True),
             'triggered_at': t.triggered_at.isoformat() if t.triggered_at else None,
             'triggered_ip': t.triggered_ip,
             'created_at': t.created_at.isoformat() if t.created_at else None}
            for t in tokens
        ]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/canary/delete/<int:token_id>', methods=['DELETE'])
@login_required
def api_canary_delete(token_id):
    try:
        token = db.session.get(CanaryToken, token_id)
        if not token:
            return jsonify({'error': 'Token introuvable'}), 404
        if current_user.role != 'admin' and token.created_by != current_user.id:
            abort(403)
        # Supprimer le fichier associé si présent
        if token.file_path:
            fpath = os.path.join(app.config['CANARY_FOLDER'], os.path.basename(token.file_path))
            if os.path.exists(fpath):
                os.remove(fpath)
        cname = token.name
        db.session.delete(token)
        db.session.commit()
        audit('canary.delete', cname, status='warning')
        return jsonify({'ok': True})
    except Exception as e:
        app.logger.error(f"canary_delete: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/overview')
@login_required
@admin_required
def overview_page():
    tenants = Tenant.query.all()
    return render_template('overview.html', tenants=tenants)

@app.route('/api/overview/stats')
@login_required
@admin_required
def api_overview_stats():
    try:
        tenants = Tenant.query.all()
        result  = []
        for t in tenants:
            machines  = Machine.query.filter_by(tenant_id=t.id).all()
            scores    = [m.threat_score or 0 for m in machines]
            avg_score = sum(scores) // max(len(scores), 1)
            critical  = sum(1 for s in scores if s >= 70)
            last_act  = max((m.upload_date for m in machines if m.upload_date), default=None)
            result.append({
                'id': t.id, 'name': t.name, 'machines': len(machines),
                'avg_score': avg_score, 'critical': critical, 'urgent': critical > 0,
                'last_activity': last_act.isoformat() if last_act else None,
            })
        return jsonify({'ok': True, 'tenants': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─────────────────────────────────────────────────────────────────────────────
# SETTINGS
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/settings', methods=['GET', 'POST'])
@login_required
@admin_required
def settings_page():
    if request.method == 'POST':
        for key in ['ANTHROPIC_API_KEY', 'VT_API_KEY', 'ANYRUN_API_KEY']:
            val = request.form.get(key, '').strip()
            if val:
                Settings.set(key, val)
        flash('Paramètres sauvegardés', 'success')
        return redirect(url_for('settings_page'))
    configured = {
        'ANTHROPIC_API_KEY': bool(Settings.get('ANTHROPIC_API_KEY')),
        'VT_API_KEY':        bool(Settings.get('VT_API_KEY')),
        'ANYRUN_API_KEY':    bool(Settings.get('ANYRUN_API_KEY')),
    }
    return render_template('settings.html', configured=configured)

# ─────────────────────────────────────────────────────────────────────────────
# ADMIN
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/admin')
@login_required
@admin_required
def admin_panel():
    return render_template('admin.html', users=User.query.all())

@app.route('/docs')
@login_required
def docs_page():
    """Documentation intégrée au site (guide d'utilisation + référence API)."""
    return render_template('docs.html', permissions=PERMISSIONS)

@app.route('/admin/audit')
@login_required
@admin_required
def audit_log_page():
    """Journal d'audit filtrable (action, statut, recherche texte)."""
    q       = AuditLog.query
    f_action = request.args.get('action', '').strip()
    f_status = request.args.get('status', '').strip()
    f_search = request.args.get('q', '').strip()
    if f_action:
        q = q.filter(AuditLog.action == f_action)
    if f_status:
        q = q.filter(AuditLog.status == f_status)
    if f_search:
        like = f"%{f_search}%"
        q = q.filter(db.or_(AuditLog.username.ilike(like),
                            AuditLog.target.ilike(like),
                            AuditLog.details.ilike(like)))
    logs = q.order_by(AuditLog.timestamp.desc()).limit(500).all()
    # Liste distincte des actions pour le filtre déroulant
    actions = [a[0] for a in db.session.query(AuditLog.action).distinct().all()]
    return render_template('admin_audit.html', logs=logs, actions=sorted(actions),
                           f_action=f_action, f_status=f_status, f_search=f_search)

# ─────────────────────────────────────────────────────────────────────────────
# CVE WATCH  →  forward vers Sekoia
#   Source : catalogue CISA KEV (Known Exploited Vulnerabilities) = vulnérabilités
#   activement exploitées (le meilleur signal « important » et public/gratuit).
#   Les CVE importantes peuvent être transférées vers une intake Sekoia
#   (URL + clé configurées par l'admin ; l'intake côté Sekoia se fait plus tard).
# ─────────────────────────────────────────────────────────────────────────────
KEV_FEED_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

def _pull_kev_cves(limit=150):
    """Récupère les CVE activement exploitées (CISA KEV) les plus récentes et
    les insère en base (déduplication par cve_id). Retourne le nombre de
    nouvelles CVE."""
    req = urllib.request.Request(KEV_FEED_URL, headers={'User-Agent': 'TITAN-CVE-Watch'})
    with urllib.request.urlopen(req, timeout=25) as resp:
        data = json.loads(resp.read().decode('utf-8', errors='replace'))
    vulns = data.get('vulnerabilities', [])
    # Trier par date d'ajout décroissante, garder les `limit` plus récentes
    vulns.sort(key=lambda v: v.get('dateAdded', ''), reverse=True)
    new = 0
    for v in vulns[:limit]:
        cid = v.get('cveID')
        if not cid or CVE.query.filter_by(cve_id=cid).first():
            continue
        pub = None
        try:
            pub = datetime.strptime(v.get('dateAdded', ''), '%Y-%m-%d')
        except Exception:
            pass
        db.session.add(CVE(
            cve_id=cid, description=v.get('shortDescription', ''),
            severity='critical', known_exploited=True, cvss=0,
            vendor=v.get('vendorProject', ''), product=v.get('product', ''),
            published=pub, source='CISA-KEV',
        ))
        new += 1
    db.session.commit()
    return new

def _forward_cve_to_sekoia(cve):
    """Transfère une CVE vers l'intake Sekoia configurée. No-op (False) si la
    configuration est absente. Retourne True si l'envoi a réussi (HTTP 2xx)."""
    url = Settings.get('SEKOIA_INTAKE_URL', '')
    key = Settings.get('SEKOIA_INTAKE_KEY', '')
    if not url or not key:
        return False
    if not _is_safe_external_url(url):
        app.logger.warning("Sekoia intake URL refusée (SSRF)")
        return False
    payload = {
        'intake_key': key,
        'event': {
            'type': 'vulnerability', 'source': cve.source, 'cve': cve.cve_id,
            'severity': cve.severity, 'known_exploited': cve.known_exploited,
            'vendor': cve.vendor, 'product': cve.product,
            'description': cve.description,
            'published': cve.published.isoformat() if cve.published else None,
            'forwarded_by': 'TITAN',
        }
    }
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, method='POST', headers={
        'Content-Type': 'application/json', 'User-Agent': 'TITAN-CVE-Watch',
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return 200 <= resp.status < 300
    except Exception as e:
        app.logger.warning(f"Sekoia forward {cve.cve_id} échec: {e}")
        return False

@app.route('/cve')
@login_required
@admin_required
def cve_page():
    """Veille CVE (CISA KEV) + configuration et état du transfert Sekoia."""
    cves = CVE.query.order_by(CVE.published.desc().nullslast(), CVE.created_at.desc()).limit(300).all()
    sekoia_ready = bool(Settings.get('SEKOIA_INTAKE_URL', '') and Settings.get('SEKOIA_INTAKE_KEY', ''))
    return render_template('cve.html', cves=cves,
                           sekoia_url=Settings.get('SEKOIA_INTAKE_URL', ''),
                           sekoia_ready=sekoia_ready,
                           pending=CVE.query.filter_by(forwarded_sekoia=False).count())

@app.route('/api/cve/pull', methods=['POST'])
@login_required
@admin_required
def api_cve_pull():
    try:
        n = _pull_kev_cves()
        audit('cve.pull', 'CISA-KEV', details=f'+{n} CVE')
        return jsonify({'ok': True, 'new': n})
    except Exception as e:
        app.logger.error(f"cve_pull: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/cve/forward', methods=['POST'])
@login_required
@admin_required
def api_cve_forward():
    """Transfère vers Sekoia toutes les CVE importantes pas encore envoyées."""
    if not (Settings.get('SEKOIA_INTAKE_URL', '') and Settings.get('SEKOIA_INTAKE_KEY', '')):
        return jsonify({'error': 'Intake Sekoia non configurée'}), 400
    sent, failed = 0, 0
    for cve in CVE.query.filter_by(forwarded_sekoia=False).all():
        if _forward_cve_to_sekoia(cve):
            cve.forwarded_sekoia = True; sent += 1
        else:
            failed += 1
    db.session.commit()
    audit('cve.forward_sekoia', 'Sekoia', details=f'{sent} envoyées, {failed} échecs',
          status='ok' if not failed else 'warning')
    return jsonify({'ok': True, 'sent': sent, 'failed': failed})

@app.route('/admin/sekoia/config', methods=['POST'])
@login_required
@admin_required
def sekoia_config():
    url = (request.form.get('sekoia_url', '') or '').strip()
    key = (request.form.get('sekoia_key', '') or '').strip()
    Settings.set('SEKOIA_INTAKE_URL', url)
    if key:  # ne pas écraser la clé existante si le champ est laissé vide
        Settings.set('SEKOIA_INTAKE_KEY', key)
    audit('cve.sekoia_config', url or '(vide)')
    flash('Configuration Sekoia enregistrée', 'success')
    return redirect(url_for('cve_page'))

# ─────────────────────────────────────────────────────────────────────────────
# JETONS API (intégration machine-à-machine)
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/admin/api-tokens')
@login_required
@admin_required
def api_tokens_page():
    tokens = ApiToken.query.order_by(ApiToken.created_at.desc()).all()
    # Un jeton fraîchement créé est transmis une seule fois via la session.
    new_token = session.pop('_new_api_token', None)
    return render_template('api_tokens.html', tokens=tokens, new_token=new_token)

@app.route('/admin/api-tokens/create', methods=['POST'])
@login_required
@admin_required
def api_token_create():
    name = (request.form.get('name', '') or '').strip() or 'token'
    # Format : titan_<prefix8>_<secret32>. Seul le hash est stocké.
    prefix = secrets.token_hex(4)
    secret = secrets.token_urlsafe(32)
    full   = f"titan_{prefix}_{secret}"
    db.session.add(ApiToken(
        name=name, token_hash=hashlib.sha256(full.encode()).hexdigest(),
        prefix=f"titan_{prefix}", created_by=current_user.id,
    ))
    db.session.commit()
    session['_new_api_token'] = full           # affiché une seule fois
    audit('apitoken.create', name)
    flash('Jeton créé — copiez-le maintenant, il ne sera plus affiché.', 'success')
    return redirect(url_for('api_tokens_page'))

@app.route('/admin/api-tokens/revoke/<int:token_id>', methods=['POST'])
@login_required
@admin_required
def api_token_revoke(token_id):
    tok = db.session.get(ApiToken, token_id)
    if tok:
        tok.is_active = False
        db.session.commit()
        audit('apitoken.revoke', tok.name, status='warning')
        flash('Jeton révoqué', 'success')
    return redirect(url_for('api_tokens_page'))

# ─────────────────────────────────────────────────────────────────────────────
# GESTION DES TENANTS (CRUD + qui voit quel tenant)
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/admin/tenants')
@login_required
@admin_required
def tenants_page():
    tenants = Tenant.query.order_by(Tenant.name).all()
    users   = User.query.order_by(User.username).all()
    return render_template('tenants.html', tenants=tenants, users=users)

@app.route('/admin/tenants/create', methods=['POST'])
@login_required
@admin_required
def tenant_create():
    name = (request.form.get('name', '') or '').strip()
    if not name:
        flash('Nom requis', 'error')
    elif Tenant.query.filter_by(name=name).first():
        flash(f'Tenant "{name}" déjà existant', 'error')
    else:
        db.session.add(Tenant(name=name))
        db.session.commit()
        audit('tenant.create', name)
        flash(f'Tenant "{name}" créé', 'success')
    return redirect(url_for('tenants_page'))

@app.route('/admin/tenants/delete/<int:tenant_id>', methods=['POST'])
@login_required
@admin_required
def tenant_delete(tenant_id):
    t = db.session.get(Tenant, tenant_id)
    if not t:
        flash('Tenant introuvable', 'error')
    elif t.machines:
        flash(f'Impossible : {len(t.machines)} machine(s) rattachée(s). Supprimez-les d\'abord.', 'error')
    else:
        name = t.name
        db.session.delete(t)
        db.session.commit()
        audit('tenant.delete', name, status='warning')
        flash(f'Tenant "{name}" supprimé', 'success')
    return redirect(url_for('tenants_page'))

@app.route('/admin/tenants/<int:tenant_id>/access', methods=['POST'])
@login_required
@admin_required
def tenant_access(tenant_id):
    """Définit la liste des utilisateurs (non-admin) autorisés à voir ce tenant."""
    t = db.session.get(Tenant, tenant_id)
    if not t:
        flash('Tenant introuvable', 'error')
        return redirect(url_for('tenants_page'))
    selected = set(request.form.getlist('user_ids'))
    for u in User.query.filter_by(role='analyst').all():
        has = u in t.users
        want = str(u.id) in selected
        if want and not has:
            t.users.append(u)
        elif not want and has:
            t.users.remove(u)
    db.session.commit()
    audit('tenant.access', t.name, details=f'{len(selected)} analystes')
    flash(f'Accès au tenant "{t.name}" mis à jour', 'success')
    return redirect(url_for('tenants_page'))

# ─────────────────────────────────────────────────────────────────────────────
# GESTION DES GROUPES & DROITS (RBAC)
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/admin/groups')
@login_required
@admin_required
def groups_page():
    groups = Group.query.order_by(Group.name).all()
    users  = User.query.order_by(User.username).all()
    return render_template('groups.html', groups=groups, users=users, permissions=PERMISSIONS)

@app.route('/admin/groups/create', methods=['POST'])
@login_required
@admin_required
def group_create():
    name = (request.form.get('name', '') or '').strip()
    if not name:
        flash('Nom requis', 'error')
    elif Group.query.filter_by(name=name).first():
        flash(f'Groupe "{name}" déjà existant', 'error')
    else:
        g = Group(name=name, description=request.form.get('description', ''), permissions='[]')
        db.session.add(g)
        db.session.commit()
        audit('group.create', name)
        flash(f'Groupe "{name}" créé', 'success')
    return redirect(url_for('groups_page'))

@app.route('/admin/groups/delete/<int:group_id>', methods=['POST'])
@login_required
@admin_required
def group_delete(group_id):
    g = db.session.get(Group, group_id)
    if g:
        name = g.name
        db.session.delete(g)
        db.session.commit()
        audit('group.delete', name, status='warning')
        flash(f'Groupe "{name}" supprimé', 'success')
    return redirect(url_for('groups_page'))

@app.route('/admin/groups/<int:group_id>/update', methods=['POST'])
@login_required
@admin_required
def group_update(group_id):
    """Met à jour les permissions ET les membres d'un groupe."""
    g = db.session.get(Group, group_id)
    if not g:
        flash('Groupe introuvable', 'error')
        return redirect(url_for('groups_page'))
    perms = [p for p in request.form.getlist('permissions') if p in PERMISSION_KEYS]
    g.permissions = json.dumps(perms)
    # Membres
    selected = set(request.form.getlist('member_ids'))
    for u in User.query.all():
        has = g in u.groups
        want = str(u.id) in selected
        if want and not has:
            u.groups.append(g)
        elif not want and has:
            u.groups.remove(g)
    db.session.commit()
    audit('group.update', g.name, details=f'{len(perms)} droits, {len(selected)} membres')
    flash(f'Groupe "{g.name}" mis à jour', 'success')
    return redirect(url_for('groups_page'))

@app.route('/admin/create_user', methods=['POST'])
@login_required
@admin_required
def create_user():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    role     = request.form.get('role', 'analyst')
    if not username or len(password) < 6:
        flash('Nom requis et MDP ≥ 6 caractères', 'error')
        return redirect(url_for('admin_panel'))
    if User.query.filter_by(username=username).first():
        flash(f'Utilisateur "{username}" déjà existant', 'error')
    else:
        u = User(username=username,
                 password=generate_password_hash(password, method='pbkdf2:sha256'),
                 role=role, must_change_password=True)
        db.session.add(u)
        db.session.commit()
        audit('user.create', username, details=f'role={role}')
        flash(f'Utilisateur "{username}" créé', 'success')
    return redirect(url_for('admin_panel'))

@app.route('/admin/tenant/create', methods=['POST'])
@login_required
@admin_required
def create_tenant():
    name = request.form.get('name', '').strip()
    if not name:
        flash('Nom tenant requis', 'error')
        return redirect(url_for('forensic_hub'))
    if Tenant.query.filter_by(name=name).first():
        flash(f'Tenant "{name}" déjà existant', 'error')
    else:
        db.session.add(Tenant(name=name))
        db.session.commit()
        flash(f'Tenant "{name}" créé', 'success')
    return redirect(url_for('forensic_hub'))

# FIXED: admin_action now requires POST + CSRF (handled by before_request)
@app.route('/admin/action/<int:user_id>/<action>', methods=['POST'])
@login_required
@admin_required
def admin_action(user_id, action):
    try:
        u = db.session.get(User, user_id)
        if not u:
            flash("Utilisateur introuvable", "error")
            return redirect(url_for('admin_panel'))
        if action == 'promote':
            u.role = 'admin'
            flash(f"{u.username} promu administrateur", "success")
        elif action == 'demote':
            if u.id == current_user.id:
                flash("Impossible de se rétrograder soi-même", "error")
            else:
                u.role = 'analyst'
                flash(f"{u.username} rétrogradé analyste", "success")
        elif action == 'reset_pass':
            new_pass = "Titan-" + secrets.token_urlsafe(9)
            u.password = generate_password_hash(new_pass, method='pbkdf2:sha256')
            u.must_change_password = True
            flash(f"MDP reset → {new_pass} (chgt requis)", "success")
        elif action == 'delete':
            if u.id == current_user.id:
                flash("Impossible de supprimer son propre compte", "error")
            else:
                db.session.delete(u)
                flash(f"Compte {u.username} supprimé", "success")
        db.session.commit()
        audit(f'user.{action}', u.username if u else user_id,
              status='warning' if action in ('delete', 'reset_pass') else 'ok')
    except Exception as e:
        app.logger.error(f"admin_action: {e}")
        db.session.rollback()
        flash(str(e), "error")
    return redirect(url_for('admin_panel'))

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if not current_user.totp_secret:
        current_user.totp_secret = pyotp.random_base32()
        db.session.commit()
    totp = pyotp.TOTP(current_user.totp_secret)
    img  = qrcode.make(totp.provisioning_uri(name=current_user.username, issuer_name='TITAN'))
    buf  = BytesIO()
    img.save(buf)
    qr_code = b64encode(buf.getvalue()).decode()
    if request.method == 'POST':
        # Upload d'avatar
        avatar = request.files.get('avatar')
        if avatar and avatar.filename:
            ext = os.path.splitext(avatar.filename)[1].lower()
            if ext not in ('.png', '.jpg', '.jpeg', '.gif', '.webp'):
                flash('Format image non supporté (png/jpg/gif/webp)', 'error')
                return redirect(url_for('profile'))
            fname = secure_filename(f"user_{current_user.id}{ext}")
            avatar.save(os.path.join(app.config['UPLOAD_FOLDER'], fname))
            current_user.profile_pic = fname
            db.session.commit()
            flash('Photo de profil mise à jour', 'success')
            return redirect(url_for('profile'))
        if 'activate_2fa' in request.form:
            if totp.verify(request.form.get('otp_code', '')):
                current_user.is_2fa_enabled = True
                db.session.commit()
                flash('2FA activé', 'success')
            else:
                flash('Code OTP incorrect', 'error')
        if 'deactivate_2fa' in request.form and current_user.is_2fa_enabled:
            current_user.is_2fa_enabled = False
            db.session.commit()
            flash('2FA désactivé', 'warning')
    return render_template('profile.html', user=current_user, qr_code=qr_code)

@app.route('/api/search')
@login_required
def global_search():
    q = request.args.get('q', '').strip().lower()
    if not q or len(q) > 100:
        return jsonify({'results': []})
    machines = Machine.query.filter(
        (Machine.hostname.ilike(f'%{q}%')) |
        (Machine.ticket_id.ilike(f'%{q}%')) |
        (Machine.os_name.ilike(f'%{q}%'))
    ).limit(10).all()
    if current_user.role != 'admin':
        machines = [m for m in machines if can_access_machine(m)]
    return jsonify({'results': [{'uuid': m.uuid, 'hostname': m.hostname,
        'ticket': m.ticket_id, 'platform': m.platform,
        'tenant': m.tenant.name if m.tenant else 'N/A',
        'url': url_for('forensic_view', machine_uuid=m.uuid)} for m in machines]})

@app.route('/downloads')
@login_required
def downloads():
    scripts = Script.query.all()
    return render_template('downloads.html', scripts=scripts)

@app.route('/downloads/update/<int:script_id>', methods=['POST'])
@login_required
@admin_required
def update_script_desc(script_id):
    try:
        script = db.session.get(Script, script_id)
        if not script:
            return jsonify({'error': 'Script introuvable'}), 404
        script.description = request.form.get('description', script.description)
        admin_note = request.form.get('admin_note', '')
        tutorial   = request.form.get('tutorial_content', '')
        if script.versions:
            v = script.versions[0]
            if admin_note: v.admin_note = admin_note
            if tutorial:   v.tutorial_content = tutorial
        db.session.commit()
        flash("Script mis à jour", "success")
    except Exception as e:
        app.logger.error(f"update_script_desc: {e}")
        db.session.rollback()
        flash(str(e), "error")
    return redirect(url_for('downloads'))

@app.route('/api/get_code/<int:version_id>')
@login_required
def api_get_code(version_id):
    """Renvoie le code source d'une version de script (lecture seule)."""
    try:
        v = db.session.get(ScriptVersion, version_id)
        if not v:
            return jsonify({'error': 'Version introuvable'}), 404
        safe_rel = os.path.normpath(v.file_path).replace('\\', '/')
        # Empêcher la traversée de répertoire
        if safe_rel.startswith('..') or os.path.isabs(safe_rel):
            return jsonify({'error': 'Chemin invalide'}), 400
        path = _p('static', *safe_rel.split('/'))
        if not os.path.exists(path):
            return jsonify({'error': 'Fichier introuvable'}), 404
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return jsonify({'ok': True, 'code': f.read()[:500_000]})
    except Exception as e:
        app.logger.error(f"api_get_code: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/admin/script/upload_version/<int:script_id>', methods=['POST'])
@login_required
@admin_required
def upload_script_version(script_id):
    """Déploie une nouvelle version de script (fichier uploadé ou éditeur de code)."""
    try:
        script = db.session.get(Script, script_id)
        if not script:
            flash('Script introuvable', 'error')
            return redirect(url_for('downloads'))
        version  = request.form.get('version', '').strip() or '1.0'
        note     = request.form.get('note', '')
        tutorial = request.form.get('tutorial', '')
        up_type  = request.form.get('upload_type', 'file')
        ext      = '.sh' if 'nix' in (script.slug or '') else '.ps1'

        subdir = os.path.join(app.config['SCRIPTS_FOLDER'], script.slug)
        os.makedirs(subdir, exist_ok=True)
        base_name = secure_filename(f"{script.slug}_{version}{ext}")

        if up_type == 'editor':
            code = request.form.get('code_content', '')
            if not code.strip():
                flash('Code vide', 'error')
                return redirect(url_for('downloads'))
            with open(os.path.join(subdir, base_name), 'w', encoding='utf-8') as f:
                f.write(code)
        else:
            f = request.files.get('file')
            if not f or not f.filename:
                flash('Fichier requis', 'error')
                return redirect(url_for('downloads'))
            if not f.filename.lower().endswith(('.ps1', '.sh')):
                flash('Extension non autorisée (.ps1 / .sh)', 'error')
                return redirect(url_for('downloads'))
            f.save(os.path.join(subdir, base_name))

        ver = ScriptVersion(
            version_number   = version,
            file_path        = f"scripts/{script.slug}/{base_name}",
            admin_note       = note,
            tutorial_content = tutorial,
            script_id        = script.id,
        )
        db.session.add(ver)
        db.session.commit()
        flash(f'Version {version} déployée', 'success')
    except Exception as e:
        app.logger.error(f"upload_script_version: {e}")
        db.session.rollback()
        flash(str(e), 'error')
    return redirect(url_for('downloads'))

@app.route('/admin/script/delete_version/<int:version_id>', methods=['POST'])
@login_required
@admin_required
def delete_script_version(version_id):
    try:
        v = db.session.get(ScriptVersion, version_id)
        if not v:
            flash('Version introuvable', 'error')
            return redirect(url_for('downloads'))
        # Supprimer le fichier physique (sécurisé contre la traversée)
        safe_rel = os.path.normpath(v.file_path).replace('\\', '/')
        if not safe_rel.startswith('..') and not os.path.isabs(safe_rel):
            path = _p('static', *safe_rel.split('/'))
            if os.path.exists(path):
                os.remove(path)
        db.session.delete(v)
        db.session.commit()
        flash('Version supprimée', 'success')
    except Exception as e:
        app.logger.error(f"delete_script_version: {e}")
        db.session.rollback()
        flash(str(e), 'error')
    return redirect(url_for('downloads'))

@app.route('/admin/script/toggle_lock/<int:version_id>', methods=['POST'])
@login_required
@admin_required
def toggle_script_lock(version_id):
    try:
        v = db.session.get(ScriptVersion, version_id)
        if not v:
            flash('Version introuvable', 'error')
            return redirect(url_for('downloads'))
        v.is_locked = not v.is_locked
        db.session.commit()
        flash(('Version verrouillée' if v.is_locked else 'Version déverrouillée'), 'success')
    except Exception as e:
        app.logger.error(f"toggle_script_lock: {e}")
        flash(str(e), 'error')
    return redirect(url_for('downloads'))

@app.route('/api/upload_evidence', methods=['POST'])
@login_required
def upload_evidence_alias():
    return forensic_upload()

# ─────────────────────────────────────────────────────────────────────────────
# ERROR HANDLERS
# ─────────────────────────────────────────────────────────────────────────────
@app.errorhandler(403)
def forbidden(e):
    if request.is_json:
        return jsonify({'error': 'Accès refusé'}), 403
    return render_template('errors/403.html'), 403

@app.errorhandler(404)
def not_found(e):
    if request.is_json:
        return jsonify({'error': 'Ressource introuvable'}), 404
    return render_template('errors/404.html'), 404

@app.errorhandler(413)
def too_large(e):
    return jsonify({'error': 'Fichier trop volumineux (max 512MB)'}), 413

# ─────────────────────────────────────────────────────────────────────────────
# BOOTSTRAP DEFAULTS
# ─────────────────────────────────────────────────────────────────────────────
def _create_defaults():
    if not Script.query.first():
        for s_data in [
            ('TITAN Windows V3', 'titan_win', 'fa-windows', 'blue',
             'Collecteur forensique Windows V3. ETW 4688, DPAPI, ADS, WMI namespaces, browser cookies, firewall logs, RDP cache, Prefetch, Jump Lists, MFT.'),
            ('TITAN Linux V3', 'titan_nix', 'fa-linux', 'orange',
             'Collecteur forensique Linux V3. eBPF programs, container namespaces, PAM backdoors, rootkit indicators, filesystem magic numbers, cgroups, kallsyms.'),
        ]:
            db.session.add(Script(name=s_data[0], slug=s_data[1], icon=s_data[2],
                                  color=s_data[3], description=s_data[4]))
        db.session.flush()
    # Associer les versions aux fichiers présents (idempotent : fonctionne aussi
    # sur une DB existante qui aurait des Scripts sans aucune version).
    version_seed = {
        'titan_win': [('V3', 'scripts/titan_win/titan_win_V3.ps1'),
                      ('V1', 'scripts/titan_win/titan_win_V1.ps1')],
        'titan_nix': [('V3', 'scripts/titan_nix/titan_nix_V3.sh'),
                      ('V1', 'scripts/titan_nix/titan_nix_V1.sh')],
    }
    for slug, versions in version_seed.items():
        sc = Script.query.filter_by(slug=slug).first()
        if not sc:
            continue
        for vnum, rel in versions:
            exists = ScriptVersion.query.filter_by(script_id=sc.id, file_path=rel).first()
            if not exists and os.path.exists(_p('static', *rel.split('/'))):
                db.session.add(ScriptVersion(
                    version_number=vnum, file_path=rel,
                    admin_note=f'Collecteur {slug} {vnum}', script_id=sc.id))
    if not IOC.query.first():
        for ioc_data in [
            ('string', 'mimikatz', 'Credential dumping tool', 'critical'),
            ('string', 'cobalt strike', 'C2 framework', 'critical'),
            ('string', 'meterpreter', 'Metasploit payload', 'critical'),
            ('string', 'invoke-mimikatz', 'PowerShell credential dump', 'critical'),
            ('string', 'vssadmin delete shadows', 'Shadow copy deletion', 'critical'),
            ('string', 'encodedcommand', 'PowerShell encoded command', 'high'),
            ('string', 'downloadstring', 'PowerShell download cradle', 'high'),
            ('string', 'amsiInitFailed', 'AMSI bypass attempt', 'high'),
            ('string', 'bloodhound', 'AD recon tool', 'high'),
            ('string', 'xmrig', 'Cryptominer', 'high'),
            ('ip', '45.153.243.142', 'Known C2 Cobalt Strike', 'critical'),
        ]:
            db.session.add(IOC(type=ioc_data[0], value=ioc_data[1],
                               description=ioc_data[2], severity=ioc_data[3]))
    if not Tenant.query.first():
        db.session.add(Tenant(name='Default Organization'))
    seed_yara_rules(db, YaraRule)
    seed_threat_actors(db, ThreatActor)
    seed_feeds(db, ThreatFeed)
    _seed_hunt_queries()

def _daily_yara_update():
    """Job planifié : importe quotidiennement les nouvelles règles YARA GitHub."""
    with app.app_context():
        try:
            added, sources = import_rules_from_github(db, YaraRule)
            app.logger.info(f"[cron] YARA daily update: +{added} règles")
        except Exception as e:
            app.logger.error(f"[cron] YARA update error: {e}")

def _seed_hunt_queries():
    if HuntQuery.query.count() == 0:
        _hunt_seed_insert(_HUNT_QUERIES_BASE)
    else:
        # Idempotent : ajoute les requêtes manquantes (par nom) à une base existante
        existing = {h.name for h in HuntQuery.query.with_entities(HuntQuery.name).all()}
        missing = [q for q in (_HUNT_QUERIES_BASE + _HUNT_QUERIES_EXTRA) if q[0] not in existing]
        if missing:
            _hunt_seed_insert(missing)

def _hunt_seed_insert(queries):
    for q_data in queries:
        db.session.add(HuntQuery(
            name=q_data[0], tactic=q_data[1], platform=q_data[2],
            pattern=q_data[3], query_type=q_data[4], description=q_data[5],
            is_public=True,
        ))
    db.session.commit()

_HUNT_QUERIES_BASE = [
        ("Processus sans parent légitime", "discovery", "win",
         r"(?i)(?:cmd|powershell|wscript|cscript)\.exe.*PPID.*(?:explorer|svchost)", "string",
         "Détecte des shells lancés depuis des parents inhabituels"),
        ("Connexions vers TOR exit nodes", "exfiltration", "all",
         r"(?i)\.onion|9050|9150|tor2web", "string", "Connexions vers le réseau TOR"),
        ("Services installés dans les 24h", "persistence", "win",
         r"(?i)sc\s+create|New-Service|CreateService", "string", "Services Windows créés récemment"),
        ("Encodage base64 PowerShell", "defense-evasion", "win",
         r"(?i)-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/]{20,}", "regex", "Commandes PowerShell obfusquées"),
        ("Exécution depuis %TEMP%", "execution", "win",
         r"(?i)(?:temp|tmp)\\[a-zA-Z0-9]{6,20}\.exe", "string", "Binaires depuis répertoires temporaires"),
        ("Dumps LSASS", "credential-access", "win",
         r"(?i)(?:procdump|mimikatz|dumpert|nanodump|MiniDumpWriteDump).*lsass", "string", "Tentatives de dump LSASS"),
        ("Mouvements latéraux PSExec/WMI", "lateral-movement", "win",
         r"(?i)(?:psexec|wmiexec|impacket|sharpsploit).*\\\\.+\\ADMIN\$", "string", "Outils de mouvement latéral"),
        ("Désactivation antivirus", "defense-evasion", "win",
         r"(?i)(?:Set-MpPreference|Add-MpPreference).*DisableRealtimeMonitoring|sc\s+stop\s+WinDefend", "regex", "Désactivation Windows Defender"),
        ("Crontab modifiée", "persistence", "nix",
         r"(?i)/etc/cron\.|crontab -[el]|/var/spool/cron", "string", "Modifications de tâches cron"),
        ("Clés SSH ajoutées", "persistence", "nix",
         r"(?i)authorized_keys|ssh-rsa AAAA|ssh-ed25519", "string", "Nouvelles clés SSH"),
        ("Modules kernel chargés", "defense-evasion", "nix",
         r"(?i)insmod|modprobe|rmmod|/sys/module/", "string", "Modules kernel chargés dynamiquement"),
        ("Exfiltration par DNS", "exfiltration", "all",
         r"(?i)(?:iodine|dnscat|dns2tcp)|TXT.*(?:[A-Za-z0-9+/]{30,})", "string", "Tunneling DNS potentiel"),
        ("DPAPI Masterkeys", "credential-access", "win",
         r"(?i)dpapi|Masterkey|dpapi::masterkey|dpapi::cred", "string", "Accès DPAPI"),
        ("WMI Subscriptions suspectes", "persistence", "win",
         r"(?i)__EventFilter|ActiveScriptEventConsumer|CommandLineEventConsumer", "string", "Persistance WMI"),
        ("Compression Rclone", "exfiltration", "all",
         r"(?i)rclone.{0,20}copy|rclone.{0,20}sync|mega\.nz|gofile", "string", "Exfiltration cloud rclone"),
        ("Pass-the-Hash", "lateral-movement", "win",
         r"(?i)sekurlsa::pth|sekurlsa::logonpasswords|NtLm|passthehash", "string", "Techniques Pass-the-Hash"),
        ("LOLBins Windows", "execution", "win",
         r"(?i)certutil.*-(?:decode|urlcache)|mshta.*vbscript|regsvr32.*/s.*/u", "regex", "Abus de binaires légitimes"),
        ("Reverse shells Linux", "execution", "nix",
         r"bash -i >&.{0,10}/dev/tcp/|nc -e /bin/|python.*socket.*connect", "regex", "One-liners reverse shell"),
        ("Shadow Copies supprimées", "impact", "win",
         r"(?i)vssadmin.{0,5}delete|wmic.{0,5}shadowcopy.{0,5}delete|wbadmin.{0,5}DELETE", "regex", "Comportement ransomware"),
        ("Scheduled Tasks suspects", "persistence", "win",
         r"(?i)<Command>.*(?:powershell|cmd|wscript|cscript).*</Command>", "regex", "Tâches planifiées suspectes"),
]

# Lot étendu de requêtes de chasse mappées MITRE ATT&CK (sources : Sigma, LOLBAS,
# GTFOBins, Atomic Red Team, retours d'incidents). Volume conséquent et réutilisable.
_HUNT_QUERIES_EXTRA = [
    ("AMSI bypass", "defense-evasion", "win",
     r"(?i)amsiInitFailed|AmsiScanBuffer|System\.Management\.Automation\.AmsiUtils", "regex", "Contournement de l'AMSI"),
    ("ETW patching", "defense-evasion", "win",
     r"(?i)EtwEventWrite|ntdll.*Etw|EtwpEventWriteFull", "regex", "Désactivation du logging ETW"),
    ("Mshta remote payload", "execution", "win",
     r"(?i)mshta\s+(?:https?://|javascript:|vbscript:)", "regex", "Mshta exécutant un payload distant"),
    ("Regsvr32 Squiblydoo", "defense-evasion", "win",
     r"(?i)regsvr32.*/i:https?://.*scrobj\.dll", "regex", "Technique Squiblydoo via regsvr32"),
    ("Certutil download/decode", "command-and-control", "win",
     r"(?i)certutil(?:\.exe)?\s+.*(?:-urlcache|-decode|-encode|split)", "regex", "Abus de certutil (download/decode)"),
    ("Bitsadmin transfer", "command-and-control", "win",
     r"(?i)bitsadmin\s+/transfer|Start-BitsTransfer", "string", "Téléchargement via BITS"),
    ("Rundll32 JS/VBS", "defense-evasion", "win",
     r"(?i)rundll32.*(?:javascript:|RunHTMLApplication|mshtml)", "regex", "Rundll32 abusé pour exécuter du script"),
    ("WMIC process call create", "execution", "win",
     r"(?i)wmic\s+process\s+call\s+create", "string", "Création de process via WMIC"),
    ("Net user add", "persistence", "win",
     r"(?i)net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators.*/add", "regex", "Création de compte / élévation"),
    ("Disable firewall", "defense-evasion", "win",
     r"(?i)netsh\s+advfirewall\s+set\s+.*state\s+off|Set-NetFirewallProfile.*-Enabled\s+False", "regex", "Désactivation du pare-feu"),
    ("Clear event logs", "defense-evasion", "win",
     r"(?i)wevtutil\s+cl|Clear-EventLog|Remove-EventLog", "regex", "Effacement des journaux d'événements"),
    ("BCDEdit recovery tamper", "impact", "win",
     r"(?i)bcdedit.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", "regex", "Sabotage de la récupération (ransomware)"),
    ("Suspicious RDP enable", "lateral-movement", "win",
     r"(?i)fDenyTSConnections.*0|reg\s+add.*Terminal\s+Server.*/d\s+0", "regex", "Activation furtive du RDP"),
    ("LSASS access handle", "credential-access", "win",
     r"(?i)OpenProcess.*lsass|sekurlsa|comsvcs\.dll.*MiniDump", "regex", "Accès mémoire LSASS"),
    ("Kerberoasting", "credential-access", "win",
     r"(?i)Add-Type.*KerberosRequestorSecurityToken|Rubeus.*kerberoast|GetUserSPNs", "regex", "Kerberoasting"),
    ("DCSync", "credential-access", "win",
     r"(?i)lsadump::dcsync|DCSync|drsuapi|GetNCChanges", "regex", "Réplication AD malveillante (DCSync)"),
    ("Golden/Silver ticket", "credential-access", "win",
     r"(?i)kerberos::golden|kerberos::ptt|krbtgt", "regex", "Forge de tickets Kerberos"),
    ("Shadow copy via WMI", "credential-access", "win",
     r"(?i)Win32_ShadowCopy|vssadmin\s+create\s+shadow", "regex", "Copie de NTDS via shadow copy"),
    ("NTDS.dit extraction", "credential-access", "win",
     r"(?i)ntds\.dit|ntdsutil.*ifm|create\s+full", "regex", "Extraction de la base AD NTDS.dit"),
    ("Scheduled task via schtasks", "persistence", "win",
     r"(?i)schtasks\s+/create.*/tr\s+", "regex", "Persistance par tâche planifiée"),
    ("Registry Run key", "persistence", "win",
     r"(?i)(?:CurrentVersion\\Run|RunOnce)\b.*reg\s+add|Set-ItemProperty.*\\Run", "regex", "Persistance par clé Run"),
    ("Startup folder drop", "persistence", "win",
     r"(?i)Start Menu\\Programs\\Startup\\.*\.(?:exe|lnk|vbs|js|bat)", "regex", "Fichier déposé dans le démarrage"),
    ("Image File Execution Options", "persistence", "win",
     r"(?i)Image File Execution Options\\.*Debugger", "regex", "Détournement IFEO"),
    ("AppInit DLLs", "persistence", "win",
     r"(?i)AppInit_DLLs|AppCertDLLs", "string", "Injection via AppInit DLLs"),
    ("COM hijacking", "persistence", "win",
     r"(?i)HKCU.*CLSID.*InprocServer32", "regex", "Détournement COM"),
    ("Token impersonation", "privilege-escalation", "win",
     r"(?i)SeDebugPrivilege|SeImpersonatePrivilege|Invoke-TokenManipulation|JuicyPotato|PrintSpoofer", "regex", "Manipulation/usurpation de jetons"),
    ("UAC bypass fodhelper", "privilege-escalation", "win",
     r"(?i)fodhelper|computerdefaults|sdclt.*DelegateExecute|eventvwr.*ms-settings", "regex", "Contournement UAC connu"),
    ("Living-off-the-land download", "command-and-control", "win",
     r"(?i)(?:Invoke-WebRequest|iwr|curl|wget|DownloadString|DownloadFile)\b", "regex", "Téléchargement via outils intégrés"),
    ("Base64 long blob", "defense-evasion", "all",
     r"[A-Za-z0-9+/]{120,}={0,2}", "regex", "Long blob base64 (payload encodé)"),
    ("PowerShell hidden window", "execution", "win",
     r"(?i)-w(?:indowstyle)?\s+hidden|-nop\b|-noni|- exec\s+bypass|-ep\s+bypass", "regex", "PowerShell furtif"),
    ("Suspicious parent: Office", "execution", "win",
     r"(?i)(?:winword|excel|powerpnt|outlook)\.exe.*(?:cmd|powershell|wscript|mshta)", "regex", "Macro Office lançant un shell"),
    ("Webshell patterns", "persistence", "all",
     r"(?i)(?:eval|assert|system|passthru|shell_exec)\s*\(\s*\$_(?:GET|POST|REQUEST)|<%@\s*Page.*eval", "regex", "Webshell PHP/ASPX"),
    ("Linux SUID abuse", "privilege-escalation", "nix",
     r"(?i)chmod\s+[u]?\+s|find\s+/\s+-perm\s+-4000", "regex", "Abus de binaires SUID"),
    ("Linux LD_PRELOAD", "persistence", "nix",
     r"(?i)LD_PRELOAD|/etc/ld\.so\.preload", "string", "Persistance/hijack via LD_PRELOAD"),
    ("Linux systemd persistence", "persistence", "nix",
     r"(?i)systemctl\s+enable|/etc/systemd/system/.*\.service|systemd-run", "regex", "Persistance via systemd"),
    ("Linux history tamper", "defense-evasion", "nix",
     r"(?i)unset\s+HISTFILE|export\s+HISTSIZE=0|>\s*~/\.bash_history|history\s+-c", "regex", "Effacement de l'historique shell"),
    ("Linux reverse shell tools", "command-and-control", "nix",
     r"(?i)/dev/tcp/|socat\s+.*exec|ncat?\s+-e|mkfifo.*\|.*sh", "regex", "Reverse shell Linux"),
    ("Cloud metadata access", "discovery", "all",
     r"(?i)169\.254\.169\.254|metadata\.google\.internal|/latest/meta-data/", "regex", "Accès aux métadonnées cloud (SSRF/creds)"),
    ("Container escape", "privilege-escalation", "nix",
     r"(?i)/var/run/docker\.sock|nsenter\s+--target|--privileged|cap_sys_admin", "regex", "Tentative d'évasion de conteneur"),
    ("Ransomware note", "impact", "all",
     r"(?i)(?:README|HOW_?TO_?DECRYPT|RECOVER.*FILES|YOUR FILES.*ENCRYPTED)\.(?:txt|hta|html)", "regex", "Note de rançon"),
    ("Anydesk/TeamViewer C2", "command-and-control", "all",
     r"(?i)anydesk|teamviewer|atera|screenconnect|splashtop|ngrok", "string", "Outils d'accès distant détournés"),
    ("Data staging archive", "collection", "all",
     r"(?i)(?:7z|rar|zip)\s+a\s+-p|Compress-Archive.*-Password|makecab", "regex", "Archivage protégé avant exfiltration"),
]

# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        _create_defaults()
        db.session.commit()
        try:
            with open(__file__) as f:
                ast.parse(f.read())
            app.logger.info("app.py: syntax OK")
        except SyntaxError as e:
            app.logger.error(f"SYNTAX ERROR: {e}")
        init_scheduler(app, db, ThreatFeed, IOC, yara_job=_daily_yara_update)
        app.logger.info("TITAN V3 started")
    app.run(host='0.0.0.0', port=5000, debug=False)
