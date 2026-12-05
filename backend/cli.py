"""
backend/cli.py - administrative commands (run on the server, never over HTTP).

    flask --app wsgi create-admin --email admin@example.com --name "Admin"
        Secure initial setup: creates the FIRST admin. The password is typed
        interactively (hidden) and is never shown or logged. Refuses to run
        if an admin already exists (use the dashboard to invite more).

    flask --app wsgi seed-demo
        Development only: creates a demo user + devices + sample events.
"""

import click
from flask import current_app

from backend.audit import audit
from backend.extensions import db
from backend.models import User


def register_cli(app):
    @app.cli.command("create-admin")
    @click.option("--email", prompt=True)
    @click.option("--name", "full_name", prompt="Full name")
    @click.password_option("--password", prompt="Password (hidden)", confirmation_prompt=True)
    def create_admin(email, full_name, password):
        from backend.security import hash_password, password_problems
        from backend.services import normalise_email
        if db.session.scalar(db.select(User).where(User.role == "admin")):
            raise click.ClickException("An admin already exists. Invite additional admins from the dashboard.")
        email = normalise_email(email)
        problems = password_problems(password, email)
        if problems:
            raise click.ClickException(" ".join(problems))
        user = User(email=email, full_name=full_name.strip()[:120] or "Administrator",
                    password_hash=hash_password(password), role="admin")
        db.session.add(user)
        db.session.flush()
        audit("setup.first_admin_created", "user", user.id, actor=user)
        db.session.commit()
        click.echo(f"Admin created: {email}")

    @app.cli.command("seed-demo")
    def seed_demo():
        """Development data. Refuses to run in production."""
        if current_app.config["ENV_NAME"] == "production":
            raise click.ClickException("seed-demo is disabled in production")
        from backend.seed import seed_demo_data
        click.echo(seed_demo_data())
