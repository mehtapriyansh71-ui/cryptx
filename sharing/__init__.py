"""CryptX Secure Share package initialization for Stage 7B (Database & Identity)."""

from __future__ import annotations

import os
from typing import Callable

from flask import Flask, g

from sharing.auth import AuthService, resolve_secret_key
from sharing.db import DatabaseManager
from sharing.email_service import EmailTransport, build_email_transport
from sharing.models import IdentityRepository
from sharing.routes import sharing_bp
from sharing.validators import now_epoch


def init_sharing_identity(
    app: Flask,
    *,
    clock: Callable[[], float] = now_epoch,
    transport_override: EmailTransport | None = None,
) -> DatabaseManager:
    """Wire database manager, identity repository, email transport, and auth routes into Flask."""
    os.makedirs(app.instance_path, exist_ok=True)
    configured_db = str(app.config.get("DATABASE_PATH", "")).strip()
    db_path = configured_db or os.path.join(app.instance_path, "cryptx.db")
    app.config["DATABASE_PATH"] = db_path

    db = DatabaseManager(db_path=db_path, clock=clock)
    repo = IdentityRepository(db=db, clock=clock)
    secret_key = resolve_secret_key(app)
    transport = transport_override or build_email_transport(
        app.config,
        instance_path=app.instance_path,
        clock=clock,
    )
    auth_service = AuthService(
        app=app,
        repo=repo,
        transport=transport,
        secret_key=secret_key,
        clock=clock,
    )

    app.extensions["cryptx_db"] = db
    app.extensions["cryptx_identity_repo"] = repo
    app.extensions["cryptx_transport"] = transport
    app.extensions["cryptx_auth"] = auth_service

    if "sharing" not in app.blueprints:
        app.register_blueprint(sharing_bp)

    @app.context_processor
    def _inject_sharing_context():
        user = getattr(g, "current_user", None)
        session = getattr(g, "current_session", None)
        csrf_val, _cookie = auth_service.get_active_csrf_token()
        return {
            "current_user": user,
            "current_session": session,
            "csrf_token": csrf_val,
        }

    return db
