"""CryptX Secure Share package initialization for Stage 7B (Database & Identity)."""

from __future__ import annotations

import logging
import os
import re
from typing import Callable

from flask import Flask, g

from sharing.access_control import ShareService
from sharing.auth import AuthService, resolve_secret_key
from sharing.db import DatabaseManager
from sharing.email_service import EmailTransport, build_email_transport
from sharing.models import IdentityRepository, ShareRepository, StoredFileRepository
from sharing.routes import sharing_bp
from sharing.storage import LocalPrivateStorage, PrivateFileStoreService, StorageBackend
from sharing.validators import now_epoch


_SHARE_PATH_RE = re.compile(
    r"(?<!/api)(/share/)(?!view\b|access\b|verify-challenge\b)[A-Za-z0-9._~-]{12,}"
)
_QUERY_SECRET_RE = re.compile(r"([?&](?:token|code|password)=)[^&\s\"']+", re.IGNORECASE)
_JSON_SECRET_RE = re.compile(
    r'("(?:password|token|raw_token|invitation_url)"\s*:\s*")[^"]+(")',
    re.IGNORECASE,
)


def redact_sensitive_text(value: str) -> str:
    """Scrub share bearer tokens, challenge query tokens, and passwords from log strings."""
    cleaned = _SHARE_PATH_RE.sub(r"\1[REDACTED]", value)
    cleaned = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _JSON_SECRET_RE.sub(r"\1[REDACTED]\2", cleaned)
    return cleaned


class SensitivePathRedactionFilter(logging.Filter):
    """Logging filter that redacts token-bearing URLs and secrets from formatted log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            formatted = record.getMessage()
        except Exception:
            formatted = str(record.msg)
        record.msg = redact_sensitive_text(formatted)
        record.args = ()
        return True


def install_log_redaction(app: Flask) -> None:
    """Attach idempotent token-path redaction filter to Flask and Werkzeug loggers."""
    for logger in (app.logger, logging.getLogger("werkzeug")):
        if not any(isinstance(flt, SensitivePathRedactionFilter) for flt in logger.filters):
            logger.addFilter(SensitivePathRedactionFilter())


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
    share_repo = ShareRepository(db=db, clock=clock)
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
    share_service = ShareService(
        app=app,
        identity_repo=repo,
        share_repo=share_repo,
        file_service=file_service,
        storage=storage,
        transport=transport,
        secret_key=secret_key,
        clock=clock,
    )

    install_log_redaction(app)

    app.extensions["cryptx_db"] = db
    app.extensions["cryptx_identity_repo"] = repo
    app.extensions["cryptx_stored_files_repo"] = stored_files_repo
    app.extensions["cryptx_share_repo"] = share_repo
    app.extensions["cryptx_transport"] = transport
    app.extensions["cryptx_storage"] = storage
    app.extensions["cryptx_file_service"] = file_service
    app.extensions["cryptx_auth"] = auth_service
    app.extensions["cryptx_share_service"] = share_service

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
