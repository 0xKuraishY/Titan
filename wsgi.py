"""
Point d'entrée WSGI pour la mise en production.

Ce module expose l'objet ``application`` attendu par les serveurs WSGI
(waitress, gunicorn, uWSGI...). Il initialise la base et les données par
défaut au démarrage, puis laisse le serveur WSGI gérer les requêtes — on
n'utilise JAMAIS ``app.run()`` (serveur de développement) en production.

Exemples :
    # Windows
    waitress-serve --listen=0.0.0.0:8000 wsgi:application

    # Linux
    gunicorn --bind 0.0.0.0:8000 --workers 4 wsgi:application
"""

from app import (app as application, db, _create_defaults, init_scheduler,
                 ThreatFeed, IOC, _daily_yara_update)

# Initialisation unique au chargement du module par le serveur WSGI.
with application.app_context():
    db.create_all()
    _create_defaults()
    db.session.commit()
    # Planificateur de pull des threat feeds (no-op si APScheduler absent).
    init_scheduler(application, db, ThreatFeed, IOC, yara_job=_daily_yara_update)
    application.logger.info("TITAN V3 prêt (WSGI)")


if __name__ == '__main__':
    # Permet de lancer la prod directement : `python wsgi.py`
    # (nécessite waitress ; sinon utilisez la commande waitress-serve ci-dessus).
    try:
        from waitress import serve
        serve(application, host='0.0.0.0', port=8000)
    except ImportError:
        raise SystemExit(
            "waitress n'est pas installé. Lancez : pip install waitress\n"
            "ou utilisez le serveur de développement : python app.py"
        )
