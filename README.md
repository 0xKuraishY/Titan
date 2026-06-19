# TITAN Suite V3

Plateforme **SOC / DFIR** d'analyse de preuves forensiques. Collecte d'artefacts
(Windows / Linux), upload chiffré, scan YARA, scoring de menace, attribution APT,
threat-intel feeds, canary tokens et assistant IA (Claude).

> Projet auto-hébergé. Aucune donnée n'est envoyée à des tiers, hormis les appels
> que vous configurez explicitement (Claude, VirusTotal, feeds abuse.ch).

---

## 🚀 Démarrage rapide (développement)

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

Ouvrez **http://localhost:5000**. Au premier lancement, allez sur `/setup`
pour créer le compte administrateur (choisissez vous-même identifiant + mot de passe).

> ⚠️ `python app.py` démarre le serveur de développement Flask (`debug=False`).
> Ne l'utilisez **pas** en production — voir la section ci-dessous.

---

## 🏭 Mise en production

En production, on sert l'application via un serveur WSGI (jamais `app.py`),
de préférence derrière un reverse-proxy HTTPS (nginx, Caddy, IIS...).

```bash
# 1. Définir les variables d'environnement (voir tableau plus bas)
set TITAN_SECRET=<clé_aléatoire_de_64_caractères>     # Windows
set TITAN_HTTPS=1
#   export TITAN_SECRET=...   /   export TITAN_HTTPS=1   (Linux)

# 2a. Windows — waitress
waitress-serve --listen=0.0.0.0:8000 wsgi:application

# 2b. Linux — gunicorn
gunicorn --bind 0.0.0.0:8000 --workers 4 wsgi:application
```

Checklist production :

- [ ] `TITAN_SECRET` défini (clé forte, hors du dépôt) — sinon une clé est générée dans `instance/`.
- [ ] `TITAN_HTTPS=1` pour forcer le cookie de session `Secure` (uniquement derrière HTTPS).
- [ ] Reverse-proxy HTTPS devant l'application.
- [ ] Sauvegarde régulière du dossier `instance/` (base + clés + preuves), **hors dépôt**.
- [ ] Clés API (Claude, VirusTotal) renseignées via `/settings` ou variables d'environnement.

---

## ⚙️ Variables d'environnement

| Variable             | Rôle                                                              |
|----------------------|------------------------------------------------------------------|
| `TITAN_SECRET`       | Clé secrète Flask (≥ 32 car.). Sinon générée dans `instance/`.    |
| `TITAN_HTTPS`        | `1` → cookie de session `Secure` (à activer en prod HTTPS).       |
| `ANTHROPIC_API_KEY`  | Clé API Claude pour l'assistant IA (ou via `/settings`).          |
| `VT_API_KEY`         | Clé VirusTotal (sandbox de hash, ou via `/settings`).            |

---

## 🧱 Structure du projet

```
Titan/
├── app.py              # Application Flask : config, modèles, routes, vues
├── wsgi.py             # Point d'entrée WSGI pour la production
├── apt_db.py           # Base d'acteurs APT + scoring d'attribution
├── yara_engine.py      # Moteur YARA (+ regex fallback) et règles seedées
├── threat_feeds.py     # Pull des threat-intel feeds (abuse.ch...)
├── collectors/         # Scripts de collecte (sources maîtres)
│   ├── titan.ps1       #   Windows (PowerShell)
│   └── titan.sh        #   Linux (Bash)
├── static/             # JS, images, versions déployées des collecteurs
├── templates/          # Vues Jinja2
├── instance/           # Données runtime (DB, clés, preuves) — NON versionné
├── requirements.txt
└── README.md
```

---

## 🔐 Sécurité

Mécanismes intégrés : authentification + RBAC (`admin` / `analyst`), 2FA TOTP,
rate-limiting du login, protection CSRF (jeton sur formulaires + contrôle
same-origin sur les API JSON), anti-SSRF sur les webhooks, échappement HTML
anti-XSS du viewer, chiffrement des preuves au repos (Fernet), en-têtes de
sécurité HTTP.

**Avant de publier ce dépôt en open source :**

- Le dossier `instance/` (clés de chiffrement, base, preuves) est exclu via
  `.gitignore`. Vérifiez qu'aucun secret ne traîne dans l'historique git
  (`git log --stat`). Si le dépôt a déjà été poussé avec des secrets,
  **régénérez les clés** (`instance/secret.key`, `instance/app_secret.key`)
  et purgez l'historique (`git filter-repo`).
- Les fichiers-leurres des canary tokens contiennent des identifiants factices
  volontaires : adaptez-les à votre scénario.

---

## 📄 Licence

À définir par le mainteneur (MIT recommandé pour un projet open source).
