<div align="center">

# 🛡️ TITAN Suite V3

**Plateforme SOC / DFIR d'analyse de preuves forensiques**

Collecte d'artefacts · Upload chiffré · Scan YARA · Scoring de menace · Attribution APT · Threat Intel · Canary Tokens · Assistant IA

![Python](https://img.shields.io/badge/python-3.10+-blue)
![Flask](https://img.shields.io/badge/flask-3.x-black)
![License](https://img.shields.io/badge/license-À_définir-lightgrey)

</div>

---

## 📑 Sommaire

1. [Présentation](#-présentation)
2. [Fonctionnalités](#-fonctionnalités)
3. [Architecture & flux de données](#-architecture--flux-de-données)
4. [Stack technique](#-stack-technique)
5. [Structure du projet](#-structure-du-projet)
6. [Démarrage rapide (développement)](#-démarrage-rapide-développement)
7. [Mise en production](#-mise-en-production)
8. [Configuration](#-configuration)
9. [Guide d'utilisation par module](#-guide-dutilisation-par-module)
10. [Les collecteurs](#-les-collecteurs)
11. [Modèle de données](#-modèle-de-données)
12. [Référence de l'API](#-référence-de-lapi)
13. [Modèle de sécurité](#-modèle-de-sécurité)
14. [Contenu pré-installé (seed)](#-contenu-pré-installé-seed)
15. [Sauvegarde & maintenance](#-sauvegarde--maintenance)
16. [Préparer la publication open source](#-préparer-la-publication-open-source)
17. [Dépannage (FAQ)](#-dépannage-faq)
18. [Feuille de route](#-feuille-de-route)
19. [Licence & avertissement](#-licence--avertissement)

---

## 🎯 Présentation

**TITAN** est une application web auto-hébergée destinée aux analystes **SOC**
(Security Operations Center) et **DFIR** (Digital Forensics & Incident Response).

Le principe : un **collecteur** léger (PowerShell sous Windows, Bash sous Linux)
est exécuté sur une machine suspecte. Il produit une **archive ZIP structurée**
d'artefacts (processus, connexions réseau, persistance, utilisateurs, hashs,
journaux d'événements, artefacts forensiques…). Cette archive est ensuite
**uploadée dans TITAN**, qui la **chiffre**, l'**analyse automatiquement**
(YARA, IOC, heuristiques comportementales), tente une **attribution APT**, et
offre un **viewer interactif** ainsi qu'un **assistant IA** pour accélérer le
triage et la rédaction de rapport d'incident.

> 🔒 **Tout est auto-hébergé.** Aucune donnée ne quitte votre infrastructure,
> sauf les appels externes que **vous** activez explicitement (API Claude,
> VirusTotal, et le pull des feeds publics abuse.ch).

**Cas d'usage typiques :** triage rapide post-alerte, investigation d'incident,
chasse aux menaces (threat hunting), corrélation multi-machines, déception
(canary tokens), centralisation multi-clients (multi-tenant).

---

## ✨ Fonctionnalités

| Domaine | Détails |
|--------|---------|
| **Collecte forensique** | Scripts PowerShell & Bash autonomes → archive ZIP normalisée (processus, réseau, persistance, users, hashs, eventlogs, prefetch, WMI…). |
| **Upload chiffré** | Archives chiffrées au repos (Fernet/AES) dans `instance/storage`. Détection auto du hostname / OS / plateforme depuis le ZIP. |
| **Scan YARA** | Moteur `yara-python` avec **fallback regex** intégré si la lib n'est pas installée. 30 règles pré-chargées, éditables dans l'UI. |
| **Scoring de menace** | **Score IOC** (présence d'indicateurs + sévérité YARA) et **score comportemental** (heuristiques : exécution nocturne, ports exotiques, binaires en `%TEMP%`, interpréteurs lancés par SYSTEM…). |
| **Attribution APT** | Corrélation des TTPs MITRE / IOC / chaînes / fichiers / réseau contre une base de **30 groupes APT** → indice de confiance. |
| **Threat Intelligence** | Pull automatique (toutes les 6 h) depuis **abuse.ch** (MalwareBazaar, URLhaus, Feodo Tracker). Déduplication automatique des IOC. |
| **Threat Hunting** | 20 requêtes de chasse réutilisables (regex/strings) classées par tactique MITRE, exécutables sur les données machine. |
| **Canary Tokens** | Honeytokens (URL, document, fichier de mots de passe) avec alerte au déclenchement + **webhook** (protégé anti-SSRF). |
| **Sandbox** | Soumission de hash à **VirusTotal** (verdict, famille, détections). |
| **Assistant IA** | Intégration **Claude** : triage automatique, chat contextuel, génération de rapport d'incident Markdown. |
| **Multi-tenant & RBAC** | Cloisonnement par organisation/client. Rôles `admin` / `analyst`, accès machine par utilisateur. |
| **Sécurité** | 2FA TOTP, rate-limiting login, CSRF, anti-SSRF, anti-XSS, en-têtes de sécurité, chiffrement au repos. |
| **Vue d'ensemble** | Tableau multi-tenant (scores moyens, machines critiques) et **graphe de mouvement latéral** (IP partagées entre machines). |
| **Bilingue** | Interface FR / EN, thème clair/sombre. |

---

## 🏗️ Architecture & flux de données

```
   ┌──────────────┐      exécution        ┌─────────────────────────────┐
   │  Analyste /  │  ───────────────────► │   Machine suspecte (cible)  │
   │   Agent SOC  │                       │  collectors/titan.ps1 | .sh │
   └──────────────┘                       └──────────────┬──────────────┘
                                                         │ produit
                                                         ▼
                                           ┌─────────────────────────────┐
                                           │   Archive ZIP structurée    │
                                           │ (CSV/JSON d'artefacts)      │
                                           └──────────────┬──────────────┘
                                                          │ upload (HTTPS)
                                                          ▼
 ┌──────────────────────────────────────────────────────────────────────────┐
 │                         TITAN (Flask · app.py)                            │
 │                                                                            │
 │  /forensic/upload ──► chiffrement Fernet ──► instance/storage/*.enc       │
 │         │                                                                  │
 │         ▼  _analyze_machine()                                             │
 │   ┌───────────────┬────────────────────┬───────────────────────┐         │
 │   │  YARA scan    │  Score IOC          │  Score comportemental │         │
 │   │ (yara_engine) │ (IOC + sévérité)    │ (heuristiques regex)  │         │
 │   └───────────────┴────────────────────┴───────────────────────┘         │
 │         │                                                                  │
 │         ▼                                                                  │
 │   Viewer forensique  ──►  Attribution APT (apt_db)  ──►  Assistant IA      │
 │                                                            (API Claude)    │
 │                                                                            │
 │   Threat Feeds (threat_feeds) ──► IOC DB  ◄── Scheduler (toutes les 6h)    │
 └──────────────────────────────────────────────────────────────────────────┘
          │ persistance
          ▼
   instance/titan.db (SQLite par défaut)   ·   clés : instance/*.key
```

**Pipeline d'analyse (`_analyze_machine`)** — chaque étape est isolée afin
qu'une erreur n'interrompe pas les suivantes :
1. Déchiffrement + extraction texte de l'archive (`_get_machine_text`, `_extract_zip_as_text`).
2. Scan YARA → enregistrement des `YaraHit`.
3. Score comportemental (`_compute_behavioral_score`).
4. Score IOC (`_compute_threat_score`) = indicateurs présents × sévérité + hits YARA.

---

## 🧰 Stack technique

- **Backend :** Python 3.10+ · Flask 3 · Flask-Login · Flask-SQLAlchemy · SQLAlchemy 2
- **Base de données :** SQLite par défaut (chemin portable, recalculé relativement au projet) — compatible PostgreSQL/MySQL via `instance/config.json`
- **Sécurité / crypto :** Werkzeug (hash PBKDF2), `cryptography` (Fernet), `pyotp` + `qrcode` (2FA TOTP)
- **Threat intel :** `urllib` (pull HTTP) · APScheduler (planification, optionnel)
- **Frontend :** Jinja2 · CSS custom (thème clair/sombre) · JavaScript vanilla · Ace Editor · Prism.js · Font Awesome
- **Intégrations externes :** API Claude (Anthropic), VirusTotal, abuse.ch
- **Production :** WSGI via `wsgi.py` (waitress sous Windows, gunicorn sous Linux)

---

## 📁 Structure du projet

```
Titan/
├── app.py                  # Cœur de l'application : config, modèles, routes, vues (≈2000 l.)
├── wsgi.py                 # Point d'entrée WSGI pour la production
├── apt_db.py               # Base de 30 acteurs APT + moteur de scoring d'attribution
├── yara_engine.py          # Moteur YARA (+ fallback regex) + 30 règles seedées
├── threat_feeds.py         # Pull des threat-intel feeds (abuse.ch) + scheduler
│
├── collectors/             # Scripts de collecte (sources maîtres, non importés)
│   ├── titan.ps1           #   Collecteur Windows (PowerShell)
│   └── titan.sh            #   Collecteur Linux (Bash)
│
├── templates/              # Vues Jinja2
│   ├── base.html           #   Layout (navigation, recherche, switch tenant/langue/thème)
│   ├── dashboard.html      #   Tableau de bord
│   ├── auth/               #   setup, login, change_password
│   ├── forensic/           #   hub (liste machines) + viewer (analyse détaillée)
│   ├── yara_page.html  hunt_page.html  canary_page.html  feeds.html  overview.html
│   ├── downloads.html      #   « Arsenal » : versions des collecteurs
│   ├── settings.html  profile.html  admin.html  admin_contacts.html  contact.html
│   └── errors/             #   403, 404
│
├── static/                 # Assets
│   ├── js/main.js          #   Modales, messages flash
│   ├── img/                #   Logos, avatars
│   └── scripts/            #   Versions déployées des collecteurs (téléchargeables)
│
├── instance/               # ⚠️ Données runtime — NON versionné (.gitignore)
│   ├── titan.db            #   Base SQLite
│   ├── secret.key          #   Clé Fernet (chiffrement des preuves)
│   ├── app_secret.key      #   Clé secrète Flask (sessions)
│   ├── config.json         #   Config DB
│   ├── storage/            #   Archives de preuves chiffrées (*.enc)
│   └── canary/             #   Fichiers-leurres générés
│
├── requirements.txt        # Dépendances Python
├── .gitignore
└── README.md
```

---

## 🚀 Démarrage rapide (développement)

**Prérequis :** Python 3.10 ou supérieur.

```bash
# 1. Cloner puis créer l'environnement virtuel
python -m venv venv
venv\Scripts\activate            # Windows
# source venv/bin/activate       # Linux / macOS

# 2. Installer les dépendances
pip install -r requirements.txt

# 3. Lancer le serveur de développement
python app.py
```

Ouvrez **http://localhost:5000**. Au **premier lancement**, vous êtes redirigé
vers `/setup` : créez le **compte administrateur** (identifiant + mot de passe de
votre choix). Vous arrivez ensuite sur le tableau de bord.

> ⚠️ `python app.py` lance le **serveur de développement** Flask (sur le port
> 5000, `debug=False`). Ne l'utilisez **pas** en production.

---

## 🏭 Mise en production

En production, on sert l'application via un **serveur WSGI** (jamais `app.py`),
de préférence **derrière un reverse-proxy HTTPS** (nginx, Caddy, IIS…).

```bash
# 1. Variables d'environnement (voir section Configuration)
set TITAN_SECRET=<clé_aléatoire_≥32_caractères>     # Windows
set TITAN_HTTPS=1
#   export TITAN_SECRET=...  ;  export TITAN_HTTPS=1   (Linux / macOS)

# 2a. Windows — waitress
waitress-serve --listen=0.0.0.0:8000 wsgi:application

# 2b. Linux — gunicorn
gunicorn --bind 0.0.0.0:8000 --workers 4 wsgi:application
```

**Checklist de mise en production :**

- [ ] `TITAN_SECRET` défini (clé forte, hors du dépôt) — sinon une clé est générée et stockée dans `instance/`.
- [ ] `TITAN_HTTPS=1` pour forcer le cookie de session `Secure` (uniquement si servi en HTTPS).
- [ ] Reverse-proxy **HTTPS** devant l'application (terminaison TLS).
- [ ] **Sauvegarde** régulière du dossier `instance/` (base + clés + preuves), stocké **hors dépôt** et chiffré.
- [ ] Clés API (Claude, VirusTotal) renseignées via `/settings` ou variables d'environnement.
- [ ] Pare-feu : n'exposez que le port du reverse-proxy.

---

## ⚙️ Configuration

### Variables d'environnement

| Variable             | Rôle                                                                 | Défaut |
|----------------------|----------------------------------------------------------------------|--------|
| `TITAN_SECRET`       | Clé secrète Flask (sessions). ≥ 32 caractères.                       | Générée dans `instance/app_secret.key` |
| `TITAN_HTTPS`        | `1` → cookie de session `Secure` (prod HTTPS).                       | désactivé |
| `ANTHROPIC_API_KEY`  | Clé API Claude pour l'assistant IA.                                  | — (ou via `/settings`) |
| `VT_API_KEY`         | Clé VirusTotal (sandbox de hash).                                    | — (ou via `/settings`) |

> Les clés API peuvent aussi être saisies **dans l'interface** (`/settings`,
> admin) ; elles sont alors persistées dans la table `Settings`.

### Base de données

Par défaut SQLite (`instance/titan.db`). Le chemin SQLite est **toujours
recalculé relativement au projet** → le dossier reste **portable** (déplaçable/
renommable). Pour utiliser une base externe, renseignez une URI non-SQLite dans
`instance/config.json` :

```json
{ "db_uri": "postgresql://user:pass@host:5432/titan", "db_type": "postgresql" }
```

### Limites & réglages (dans `app.py`)

- Taille max d'upload : **512 Mo** (`MAX_CONTENT_LENGTH`).
- Rate-limiting login : **10 tentatives / 5 min** par IP.
- Pull des feeds : **toutes les 6 h** (APScheduler).

---

## 🧭 Guide d'utilisation par module

| Page | Route | Rôle |
|------|-------|------|
| **Dashboard** | `/dashboard` | Compteurs globaux, machines récentes, top risques, répartition des scores. |
| **Forensic Hub** | `/forensic` | Liste/filtre des machines analysées ; upload d'archive ; création de tenant. |
| **Viewer** | `/forensic/view/<uuid>` | Analyse détaillée d'une machine : processus, réseau, persistance, users, hashs, timeline, IOC, YARA, attribution APT, notes, IA. |
| **YARA** | `/yara` | Gestion des règles (ajout, activation, suppression admin). |
| **Hunt** | `/hunt` | Bibliothèque de requêtes de chasse par tactique MITRE. |
| **Canary** | `/canary` | Création/suivi des honeytokens et de leurs déclenchements. |
| **Feeds** | `/feeds` *(admin)* | Sources de threat intel, pull manuel, activation. |
| **Overview** | `/overview` *(admin)* | Synthèse multi-tenant + graphe de mouvement latéral. |
| **Downloads** | `/downloads` | « Arsenal » : téléchargement des collecteurs, gestion des versions (admin). |
| **Settings** | `/settings` *(admin)* | Clés API (Claude, VirusTotal). |
| **Admin** | `/admin` *(admin)* | Gestion des utilisateurs (créer, promouvoir, reset MDP, supprimer). |
| **Profile** | `/profile` | Avatar, changement de mot de passe, activation 2FA (QR code TOTP). |

**Parcours type d'une investigation :**
1. Exécuter le collecteur sur la machine cible (`/downloads`).
2. Uploader l'archive dans le **Forensic Hub** (en choisissant le tenant + ticket).
3. Ouvrir le **Viewer** : consulter les onglets, lancer un **scan YARA** et l'**attribution APT**.
4. Annoter, soumettre des hashs à **VirusTotal**, demander un **triage IA**.
5. Générer le **rapport d'incident** via l'assistant IA.

---

## 🛰️ Les collecteurs

Les collecteurs sont des scripts **autonomes** (aucune dépendance à installer sur
la cible) qui rassemblent les artefacts dans une arborescence normalisée puis la
compressent en ZIP. TITAN sait parser cette structure :

```
1_System/        métadonnées système          5_Users/      comptes & groupes
2_Network/        TCP, DNS, ARP, named pipes   8_Hashes/     hashs d'exécutables
3_Procs/          processus, services, tâches  9_Forensic/   prefetch, LNK, USB, userassist
4_Sec/            autoruns, WMI, COM hijack     10_EventLogs/ événements de sécurité
acquisition_summary.json   ·   acquisition.log
```

- **Windows :** `collectors/titan.ps1` (PowerShell) — ETW 4688, DPAPI, ADS, WMI, cookies navigateur, RDP cache, Prefetch, Jump Lists, MFT…
- **Linux :** `collectors/titan.sh` (Bash) — eBPF, namespaces conteneurs, backdoors PAM, indicateurs de rootkit, cgroups, kallsyms…

Les versions **déployées et téléchargeables** se trouvent dans
`static/scripts/` et sont gérées via la page **Downloads** (upload de nouvelles
versions, verrouillage, note, tutoriel).

---

## 🗃️ Modèle de données

| Entité | Rôle |
|--------|------|
| `User` | Comptes (auth, rôle `admin`/`analyst`, 2FA, avatar, accès machines). |
| `Tenant` | Organisation/client cloisonnant les machines (multi-tenant). |
| `Machine` | Poste analysé : archive chiffrée, scores, attribution APT, UUID. |
| `AnalystNote` | Notes libres d'un analyste sur une machine (taggées). |
| `IOC` | Indicateurs de compromission (manuels ou issus des feeds). |
| `Script` / `ScriptVersion` | Collecteurs téléchargeables et leurs versions (verrou, note, tuto). |
| `Settings` | Paires clé/valeur de config persistées (ex. clés API). |
| `ThreatActor` | Acteurs APT : alias, origine, TTPs, patterns IOC, secteurs. |
| `YaraRule` / `YaraHit` | Règles YARA et correspondances par machine. |
| `ThreatFeed` | Sources de threat intel + état de pull. |
| `SandboxResult` | Verdicts de sandbox (VirusTotal) par hash. |
| `HuntQuery` | Requêtes de chasse réutilisables. |
| `CanaryToken` | Honeytokens et état de déclenchement (IP, date). |
| `ContactMessage` | Messages du formulaire de contact public. |

**Relations N-N :** `machine_access` (machines visibles par un analyste),
`user_tenants` (rattachement utilisateur ↔ tenant).

---

## 🔌 Référence de l'API

> Toutes les routes (hors `login`, `setup`, `canary/trigger`, `contact`)
> exigent une session authentifiée. Les routes mutantes sont protégées (CSRF
> jeton de formulaire **ou** contrôle same-origin pour les API JSON).

### Pages (HTML)
`/` · `/setup` · `/login` · `/logout` · `/change_password` · `/dashboard`
`/forensic` · `/forensic/view/<uuid>` · `/yara` · `/hunt` · `/canary` · `/feeds`
`/overview` · `/downloads` · `/settings` · `/admin` · `/admin/contacts` · `/profile` · `/contact`

### API JSON & actions

| Méthode | Route | Description |
|--------|-------|-------------|
| `POST` | `/forensic/upload` · `/api/upload_evidence` | Upload d'une archive de preuves (alias agent). |
| `POST` | `/forensic/delete/<uuid>` | Suppression d'une machine *(admin)*. |
| `GET`  | `/api/get_machine_data/<uuid>` | Données texte extraites de l'archive. |
| `POST` | `/api/note` | Ajout d'une note d'analyste. |
| `GET`  | `/api/iocs` | Liste des IOC actifs. |
| `POST` | `/api/ai/<uuid>` | Assistant IA (modes `triage` / `chat` / `rapport`). |
| `GET`  | `/api/attribution/<uuid>` | Attribution APT. |
| `GET`  | `/api/behavioral/<uuid>` | (Re)calcul du score comportemental. |
| `GET`/`POST` | `/api/yara/hits/<uuid>` · `/api/yara/scan/<uuid>` | Hits YARA / relancer un scan. |
| `GET`/`POST`/`DELETE` | `/api/yara/rules` · `/api/yara/rules/<id>` · `…/toggle` | CRUD règles YARA. |
| `GET`/`POST` | `/api/hunt/queries` | Liste / création de requêtes de chasse. |
| `POST`/`GET`/`DELETE` | `/api/canary/create` · `/api/canary/list` · `/api/canary/delete/<id>` | Canary tokens. |
| `GET`  | `/canary/trigger/<uuid>` | **Public** — déclenche un canary (webhook anti-SSRF). |
| `POST` | `/api/sandbox/submit` | Soumission d'un hash à VirusTotal. |
| `POST` | `/api/feeds/pull` · `/api/feeds/toggle/<id>` | Pull / activation des feeds *(admin)*. |
| `GET`  | `/api/lateral_graph/<tenant_id>` | Graphe de mouvement latéral *(admin)*. |
| `GET`  | `/api/overview/stats` | Statistiques multi-tenant *(admin)*. |
| `GET`  | `/api/search?q=` | Recherche globale (machines). |
| `POST` | `/admin/create_user` · `/admin/action/<id>/<action>` · `/admin/tenant/create` | Administration *(admin)*. |
| `GET`  | `/api/get_code/<version_id>` | Code source d'une version de collecteur. |
| `POST` | `/admin/script/upload_version/<id>` · `…/delete_version/<id>` · `…/toggle_lock/<id>` | Gestion des versions *(admin)*. |
| `GET`/`POST` | `/switch_lang/<lang>` · `/switch_tenant/<id>` | Bascule langue / tenant. |

*(56 routes au total.)*

---

## 🔐 Modèle de sécurité

| Mécanisme | Mise en œuvre |
|-----------|---------------|
| **Authentification** | Flask-Login ; mots de passe hachés **PBKDF2-SHA256** (Werkzeug). |
| **2FA** | TOTP (`pyotp`) avec provisioning par QR code ; vérifié au login. |
| **RBAC** | Rôles `admin` / `analyst` ; décorateur `@admin_required` ; accès machine par `machine_access`. |
| **Rate-limiting** | 10 tentatives de login / 5 min par IP ; compteur purgé au succès. |
| **CSRF** | Jeton sur les formulaires HTML **+** contrôle **same-origin** (Origin/Referer) sur les requêtes mutantes JSON `/api/`. |
| **Anti-SSRF** | Les webhooks sortants (canary) sont validés : seul `http(s)` vers IP **publique** ; loopback/privé/link-local/réservé rejetés. |
| **Anti-XSS** | Échappement HTML (`esc()`) de toutes les données d'évidence affichées dans le viewer (potentiellement contrôlées par l'attaquant). |
| **Chiffrement au repos** | Archives de preuves chiffrées via **Fernet** (clé `instance/secret.key`). |
| **En-têtes HTTP** | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `X-XSS-Protection`. |
| **Cookies** | `HttpOnly`, `SameSite=Lax`, `Secure` activable via `TITAN_HTTPS=1`. |
| **Anti-traversée** | Les téléchargements/lectures de fichiers normalisent et valident les chemins. |

---

## 🌱 Contenu pré-installé (seed)

Au premier lancement, TITAN amorce automatiquement :

- **30 acteurs APT** (TTPs MITRE, patterns IOC, secteurs cibles) — `apt_db.py`.
- **30 règles YARA** (Mimikatz, Cobalt Strike, webshells, ransomware…) — `yara_engine.py`.
- **16 IOC** d'exemple (outils offensifs connus, C2…).
- **3 threat feeds** abuse.ch (MalwareBazaar, URLhaus, Feodo Tracker).
- **20 requêtes de hunting** classées par tactique MITRE.
- **2 collecteurs** (Windows, Linux) avec leurs **4 versions** déployées.
- **1 tenant** par défaut (« Default Organization »).

---

## 💾 Sauvegarde & maintenance

- **À sauvegarder :** l'intégralité du dossier `instance/` (base, clés, preuves,
  canary). **⚠️ Sans `instance/secret.key`, les preuves chiffrées sont
  irrécupérables.**
- **Logs :** `instance/titan.log` (rotation automatique, 5 Mo × 5 fichiers).
- **Réinitialisation complète :** arrêter l'app, supprimer `instance/titan.db`
  (⚠️ efface comptes/machines) puis relancer — le seed se réexécute.
- **Mises à jour de collecteur :** via la page **Downloads** (nouvelle version,
  verrouillage de version, note de déploiement, tutoriel).

---

## 📦 Préparer la publication open source

Le dépôt est déjà nettoyé : `instance/` (clés, base, preuves) est **exclu** via
`.gitignore` et retiré du suivi git. Avant de publier :

1. Vérifier qu'aucun secret ne subsiste dans l'historique : `git log --stat`.
2. Si le dépôt a déjà contenu des secrets, **régénérer les clés**
   (`instance/secret.key`, `instance/app_secret.key`) et **purger l'historique**
   (`git filter-repo`).
3. Adapter les **fichiers-leurres** des canary tokens (identifiants factices) à
   votre scénario.
4. Choisir et ajouter une **licence** (MIT recommandé).

---

## ❓ Dépannage (FAQ)

| Symptôme | Cause probable / solution |
|----------|---------------------------|
| Redirection permanente vers `/setup` | Aucun utilisateur en base — créez l'admin. |
| « unable to open database file » | Chemin DB invalide ; le chemin SQLite est désormais portable — vérifiez `instance/config.json`. |
| L'IA renvoie une erreur | `ANTHROPIC_API_KEY` non configurée (`/settings`). |
| Le pull des feeds ne se planifie pas | `APScheduler` non installé — le pull **manuel** reste disponible. |
| Login bloqué « trop de tentatives » | Rate-limit (10/5 min) — attendez ou redémarrez l'app. |
| 2FA impossible à valider | Vérifiez l'horloge du serveur/téléphone (TOTP sensible au temps). |

---

## 🗺️ Feuille de route

- [ ] Refactorisation optionnelle en **blueprints** Flask (séparation modèles/routes/services).
- [ ] Couverture de **tests automatisés** (pytest).
- [ ] Export de rapports **PDF**.
- [ ] Connecteurs sandbox supplémentaires (ANY.RUN, Hybrid Analysis).

---

## 📄 Licence & avertissement

**Licence :** à définir par le mainteneur (MIT recommandé).

**Avertissement :** TITAN est un outil défensif d'analyse forensique et de
réponse à incident. Les collecteurs doivent être exécutés **uniquement** sur des
systèmes que vous êtes **autorisé** à analyser. L'utilisation de cet outil
relève de la seule responsabilité de l'opérateur.
