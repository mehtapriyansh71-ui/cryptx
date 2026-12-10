"""CryptX Secure Share package initialization for Stage 7B (Database & Identity)."""

from __future__ import annotations

import os
from typing import Callable

from flask import Flask, g

from sharing.auth import AuthService, resolve_secret_key
from sharing.db import DatabaseManager
from sharing.email_service import EmailTransport, build_email_transport
from sharing.models import IdentityRepository, StoredFileRepository
from sharing.routes import sharing_bp
from sharing.storage import LocalPrivateStorage, PrivateFileStoreService, StorageBackend
from sharing.validators import now_epoch


def resolve_forbidden_storage_dirs(app: Flask) -> tuple[str, ...]:
    """Return directories that must never contain private encrypted storage."""
    candidates: list[str] = []
    if app.static_folder:
        candidates.append(app.static_folder)
    if app.template_folder:
        candidates.append(app.template_folder)
    for rel in ("crypto", "sharing", "tests", "docs"):
        candidates.append(os.path.join(app.root_path, rel))
    return tuple(candidates)


def init_sharing_identity(
    app: Flask,
    *,
    clock: Callable[[], float] = now_epoch,
    transport_override: EmailTransport | None = None,
    storage_override: StorageBackend | None = None,
) -> DatabaseManager:
    """Wire database, identity, email transport, and private storage into Flask."""
    os.makedirs(app.instance_path, exist_ok=True)
    configured_db = str(app.config.get("DATABASE_PATH", "")).strip()
    db_path = configured_db or os.path.join(app.instance_path, "cryptx.db")
    app.config["DATABASE_PATH"] = db_path

    configured_storage = str(app.config.get("STORAGE_PATH", "")).strip()
    storage_root = configured_storage or os.path.join(app.instance_path, "storage")
    app.config["STORAGE_PATH"] = storage_root

    db = DatabaseManager(db_path=db_path, clock=clock)
    repo = IdentityRepository(db=db, clock=clock)
    stored_files_repo = StoredFileRepository(db=db, clock=clock)
    secret_key = resolve_secret_key(app)
    transport = transport_override or build_email_transport(
        app.config,
        instance_path=app.instance_path,
        clock=clock,
    )
    storage = storage_override or LocalPrivateStorage(
        storage_root,
        forbidden_dirs=resolve_forbidden_storage_dirs(app),
        create_root=False,
        clock=clock,
    )
    file_service = PrivateFileStoreService(
        repo=stored_files_repo,
        storage=storage,
        max_plaintext_bytes=int(app.config["MAX_PLAINTEXT_BYTES"]),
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
    app.extensions["cryptx_stored_files_repo"] = stored_files_repo
    app.extensions["cryptx_transport"] = transport
    app.extensions["cryptx_storage"] = storage
    app.extensions["cryptx_file_service"] = file_service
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
