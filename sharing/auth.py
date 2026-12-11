"""Passwordless email authentication, DB-backed sessions, and session-bound CSRF."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
import secrets
from typing import Callable

from flask import Flask, Response, g, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from sharing.email_service import EmailTransport, OutboxDispatchOutcome, TransactionalEmailDispatcher
from sharing.models import IdentityRepository, User, UserSession
from sharing.validators import (
    AuthenticationRequiredError,
    CsrfValidationError,
    SharingValidationError,
    normalize_email,
    normalize_verification_code,
    now_epoch,
    validate_opaque_token_input,
    validate_public_base_url,
)


PREAUTH_CSRF_COOKIE = "cryptx_preauth_csrf"
PREAUTH_CSRF_MAX_AGE_SECONDS = 3600


@dataclass(frozen=True)
class AuthVerificationResult:
    """Result produced after verifying an email challenge and minting a new session."""

    user: User
    session: UserSession
    raw_session_token: str
    csrf_token: str


def resolve_secret_key(app: Flask) -> bytes:
    """Resolve SECRET_KEY strictly for production or persist a local-dev random key."""
    env_mode = str(app.config.get("CRYPTX_ENV", "development")).strip().lower()
    raw_secret = app.config.get("SECRET_KEY")

    if isinstance(raw_secret, bytes) and raw_secret:
        if env_mode == "production" and len(raw_secret) < 32:
            raise RuntimeError("CRYPTX_SECRET_KEY must be at least 32 bytes in production.")
        return raw_secret

    if isinstance(raw_secret, str) and raw_secret.strip():
        encoded = raw_secret.strip().encode("utf-8")
        if env_mode == "production" and len(encoded) < 32:
            raise RuntimeError("CRYPTX_SECRET_KEY must be at least 32 characters in production.")
        app.config["SECRET_KEY"] = raw_secret.strip()
        return encoded

    if env_mode == "production":
        raise RuntimeError("CRYPTX_SECRET_KEY environment variable is required in production.")

    if app.config.get("TESTING"):
        generated = secrets.token_hex(32)
        app.config["SECRET_KEY"] = generated
        return generated.encode("utf-8")

    os.makedirs(app.instance_path, exist_ok=True)
    key_file = os.path.join(app.instance_path, ".local_secret_key")
    if os.path.isfile(key_file):
        with open(key_file, "r", encoding="utf-8") as handle:
            stored = handle.read().strip()
        if len(stored) >= 32:
            app.config["SECRET_KEY"] = stored
            return stored.encode("utf-8")

    generated = secrets.token_hex(32)
    with open(key_file, "w", encoding="utf-8") as handle:
        handle.write(generated)
    app.config["SECRET_KEY"] = generated
    return generated.encode("utf-8")


def compute_session_csrf_token(session: UserSession) -> str:
    """Derive a CSRF token deterministically bound to both session ID and session csrf_secret."""
    payload = f"csrf:{session.id}".encode("utf-8")
    return hmac.new(session.csrf_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def is_cookie_secure(app: Flask) -> bool:
    """Return True if cookies should carry the Secure attribute on this request/deployment."""
    return bool(app.config.get("SESSION_COOKIE_SECURE", False)) or bool(request.is_secure)


def set_session_cookie(app: Flask, response: Response, raw_session_token: str) -> None:
    """Attach the hardened HttpOnly opaque session cookie to response."""
    response.set_cookie(
        key=str(app.config.get("SESSION_COOKIE_NAME", "cryptx_session")),
        value=raw_session_token,
        max_age=int(app.config.get("SESSION_ABSOLUTE_LIFETIME_SECONDS", 86400)),
        httponly=True,
        samesite=str(app.config.get("SESSION_COOKIE_SAMESITE", "Lax")),
        secure=is_cookie_secure(app),
        path="/",
    )


def clear_session_cookie(app: Flask, response: Response) -> None:
    """Clear the session cookie cleanly on logout or invalidation."""
    response.delete_cookie(
        key=str(app.config.get("SESSION_COOKIE_NAME", "cryptx_session")),
        path="/",
        httponly=True,
        samesite=str(app.config.get("SESSION_COOKIE_SAMESITE", "Lax")),
        secure=is_cookie_secure(app),
    )


class AuthService:
    """Coordinator for passwordless auth challenges, DB sessions, and CSRF protection."""

    def __init__(
        self,
        *,
        app: Flask,
        repo: IdentityRepository,
        transport: EmailTransport,
        secret_key: bytes,
        clock: Callable[[], float] = now_epoch,
    ) -> None:
        self.app = app
        self.repo = repo
        self.transport = transport
        self.dispatcher = TransactionalEmailDispatcher(repo=repo, transport=transport)
        self.secret_key = secret_key
        self.clock = clock
        self._preauth_serializer = URLSafeTimedSerializer(
            secret_key,
            salt="cryptx-preauth-csrf-v1",
        )

    def _client_ip_scope(self) -> str:
        raw_ip = request.remote_addr or "unknown"
        return f"auth_ip:{raw_ip.strip()[:64]}"

    def issue_preauth_csrf(self) -> tuple[str, str]:
        """Return (raw_csrf_token, signed_cookie_value) for unauthenticated auth forms."""
        raw_token = secrets.token_urlsafe(32)
        signed = self._preauth_serializer.dumps({"t": raw_token})
        return raw_token, signed

    def attach_preauth_csrf_cookie(self, response: Response, signed_value: str) -> None:
        """Persist the HttpOnly signed pre-auth CSRF token cookie."""
        response.set_cookie(
            key=PREAUTH_CSRF_COOKIE,
            value=signed_value,
            max_age=PREAUTH_CSRF_MAX_AGE_SECONDS,
            httponly=True,
            samesite="Lax",
            secure=is_cookie_secure(self.app),
            path="/",
        )

    def get_active_csrf_token(self) -> tuple[str, str | None]:
        """Return active CSRF token plus optional pre-auth cookie value to set on HTML/CSRF endpoints."""
        current_session: UserSession | None = getattr(g, "current_session", None)
        if current_session is not None:
            return compute_session_csrf_token(current_session), None

        cached = getattr(g, "_cached_preauth_csrf_pair", None)
        if cached is not None:
            return cached

        existing_cookie = request.cookies.get(PREAUTH_CSRF_COOKIE, "")
        if existing_cookie:
            try:
                data = self._preauth_serializer.loads(
                    existing_cookie,
                    max_age=PREAUTH_CSRF_MAX_AGE_SECONDS,
                )
                raw_token = data.get("t") if isinstance(data, dict) else None
                if isinstance(raw_token, str) and raw_token:
                    result = (raw_token, None)
                    g._cached_preauth_csrf_pair = result
                    return result
            except (BadSignature, SignatureExpired):
                pass

        raw_token, signed = self.issue_preauth_csrf()
        g._pending_preauth_csrf_cookie = signed
        result = (raw_token, signed)
        g._cached_preauth_csrf_pair = result
        return result

    def _extract_submitted_csrf(self) -> str:
        header_token = request.headers.get("X-CSRF-Token", "").strip()
        if header_token:
            return header_token
        form_token = request.form.get("csrf_token", "").strip()
        return form_token

    def require_csrf(self) -> None:
        """Enforce session-bound CSRF for logged-in sessions or signed pre-auth CSRF otherwise."""
        submitted = self._extract_submitted_csrf()
        if not submitted:
            raise CsrfValidationError()

        current_session: UserSession | None = getattr(g, "current_session", None)
        if current_session is not None:
            expected = compute_session_csrf_token(current_session)
            if not hmac.compare_digest(submitted, expected):
                raise CsrfValidationError()
            return

        cookie_val = request.cookies.get(PREAUTH_CSRF_COOKIE, "")
        if not cookie_val:
            raise CsrfValidationError()
        try:
            data = self._preauth_serializer.loads(
                cookie_val,
                max_age=PREAUTH_CSRF_MAX_AGE_SECONDS,
            )
        except (BadSignature, SignatureExpired) as exc:
            raise CsrfValidationError() from exc

        expected_preauth = data.get("t") if isinstance(data, dict) else None
        if not isinstance(expected_preauth, str) or not hmac.compare_digest(
            submitted, expected_preauth
        ):
            raise CsrfValidationError()

    def load_current_session(self) -> tuple[User, UserSession] | None:
        """Resolve and slide idle expiry for the current request's cryptx_session cookie."""
        cached_loaded = getattr(g, "_session_loaded", False)
        if cached_loaded:
            user = getattr(g, "current_user", None)
            sess = getattr(g, "current_session", None)
            return (user, sess) if user is not None and sess is not None else None

        g._session_loaded = True
        g.current_user = None
        g.current_session = None
        g.clear_invalid_session_cookie = False

        cookie_name = str(self.app.config.get("SESSION_COOKIE_NAME", "cryptx_session"))
        raw_token = request.cookies.get(cookie_name, "").strip()
        if not raw_token:
            return None

        resolved = self.repo.resolve_and_touch_session(
            raw_token,
            idle_timeout_seconds=int(self.app.config.get("SESSION_IDLE_TIMEOUT_SECONDS", 1800)),
        )
        if resolved is None:
            g.clear_invalid_session_cookie = True
            return None

        user, session = resolved
        g.current_user = user
        g.current_session = session
        return user, session

    def request_login_challenge(self, raw_email: str | None) -> OutboxDispatchOutcome:
        """Create and send a passwordless verification link/code using rate-limited outbox flow."""
        email = normalize_email(raw_email)
        window_seconds = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        email_limit = int(self.app.config.get("AUTH_RATE_LIMIT_MAX", 5))
        ip_limit = int(self.app.config.get("AUTH_IP_RATE_LIMIT_MAX", 20))
        ttl_seconds = int(self.app.config.get("CHALLENGE_TTL_SECONDS", 900))
        max_attempts = int(self.app.config.get("CHALLENGE_MAX_ATTEMPTS", 5))
        base_url = validate_public_base_url(
            str(self.app.config.get("PUBLIC_BASE_URL", "http://127.0.0.1:5000"))
        )

        scopes = (
            (f"auth_email:{email}", email_limit, window_seconds),
            (self._client_ip_scope(), ip_limit, window_seconds),
        )
        return self.dispatcher.send_auth_verification(
            email,
            public_base_url=base_url,
            ttl_seconds=ttl_seconds,
            max_attempts=max_attempts,
            hmac_secret=self.secret_key,
            rate_limit_scopes=scopes,
        )

    def verify_and_sign_in(
        self,
        *,
        raw_token: str | None = None,
        raw_email: str | None = None,
        raw_code: str | None = None,
    ) -> AuthVerificationResult:
        """Verify either a magic link token or an email-bound code and issue a rotated session."""
        window_seconds = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        ip_limit = int(self.app.config.get("AUTH_IP_RATE_LIMIT_MAX", 20))
        raw_ip = request.remote_addr or "unknown"
        self.repo.check_and_record_rate_limit(
            ((f"auth_verify_ip:{raw_ip.strip()[:64]}", ip_limit, window_seconds),)
        )

        if raw_token is not None and raw_token.strip():
            token = validate_opaque_token_input(raw_token)
            challenge = self.repo.consume_challenge_by_token(
                purpose="account_auth",
                raw_token=token,
            )
        elif raw_email is not None and raw_code is not None:
            email = normalize_email(raw_email)
            code = normalize_verification_code(raw_code)
            challenge = self.repo.consume_challenge_by_code(
                purpose="account_auth",
                target_email=email,
                raw_code=code,
                hmac_secret=self.secret_key,
            )
        else:
            raise SharingValidationError(
                "Provide either a verification token or an email address and verification code."
            )

        user = self.repo.upsert_verified_user(challenge.target_email)
        previous_session: UserSession | None = getattr(g, "current_session", None)
        session, raw_session_token = self.repo.create_session(
            user.id,
            idle_timeout_seconds=int(self.app.config.get("SESSION_IDLE_TIMEOUT_SECONDS", 1800)),
            absolute_lifetime_seconds=int(
                self.app.config.get("SESSION_ABSOLUTE_LIFETIME_SECONDS", 86400)
            ),
            previous_session_id=previous_session.id if previous_session is not None else None,
        )
        csrf_token = compute_session_csrf_token(session)
        g.current_user = user
        g.current_session = session
        g.clear_invalid_session_cookie = False
        return AuthVerificationResult(
            user=user,
            session=session,
            raw_session_token=raw_session_token,
            csrf_token=csrf_token,
        )

    def rotate_current_session(self) -> tuple[UserSession, str, str]:
        """Rotate an active user session token and CSRF secret server-side."""
        loaded = self.load_current_session()
        if loaded is None:
            raise AuthenticationRequiredError()
        _user, session = loaded
        rotated = self.repo.rotate_session(
            session.id,
            idle_timeout_seconds=int(self.app.config.get("SESSION_IDLE_TIMEOUT_SECONDS", 1800)),
        )
        if rotated is None:
            g.clear_invalid_session_cookie = True
            raise AuthenticationRequiredError()
        new_session, raw_token = rotated
        g.current_session = new_session
        return new_session, raw_token, compute_session_csrf_token(new_session)

    def rotate_if_due(self) -> None:
        """Rotate session automatically when SESSION_ROTATE_INTERVAL_SECONDS has elapsed."""
        current_session: UserSession | None = getattr(g, "current_session", None)
        if current_session is None:
            return
        rotate_interval = int(self.app.config.get("SESSION_ROTATE_INTERVAL_SECONDS", 900))
        if rotate_interval <= 0:
            return

        from sharing.validators import utc_iso_to_epoch

        last_rotated = utc_iso_to_epoch(current_session.last_rotated_at)
        if self.clock() < last_rotated + float(rotate_interval):
            return

        rotated = self.repo.rotate_session(
            current_session.id,
            idle_timeout_seconds=int(self.app.config.get("SESSION_IDLE_TIMEOUT_SECONDS", 1800)),
        )
        if rotated is None:
            g.current_user = None
            g.current_session = None
            g.clear_invalid_session_cookie = True
            return

        new_session, raw_token = rotated
        g.current_session = new_session
        g._pending_rotated_session_token = raw_token

    def logout_current_session(self) -> bool:
        """Revoke the current session server-side."""
        loaded = self.load_current_session()
        g.current_user = None
        g.current_session = None
        g.clear_invalid_session_cookie = True
        if loaded is None:
            return False
        _user, session = loaded
        return self.repo.revoke_session(session.id)
