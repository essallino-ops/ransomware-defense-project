"""
WSGI entry point for production servers.

    Linux/cloud : gunicorn -c deploy/gunicorn.conf.py wsgi:app
    Windows     : python serve.py           (waitress)
    Migrations  : flask --app wsgi db upgrade
"""

from backend import create_app

app = create_app()
