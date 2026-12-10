"""Flask routes and API endpoints for Stage 7B identity and authentication."""

from __future__ import annotations

from typing import Any

from flask import (
    Blueprint,
    Response,
    current_app,
    g,
    jsonify,
    make_response,
    render_template,
    request,
)

from crypto.validators import CryptXError
from sharing.auth import (
    AuthService,
    clear_session_cookie,
    set_session_cookie,
)
from sharing.validators import AuthenticationRequiredError


sharing_bp = Blueprint("sharing", __name__)


def _auth_service() -> AuthService:
    return current_app.extensions["cryptx_auth"]


def _json_success(payload: dict[str, Any], status_code: int = 200) -> Response:
    response = make_response(jsonify({"success": True, **payload}), status_code)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def _json_error(code: str, message: str, status_code: int) -> Response:
    response = make_response(
        jsonify(
            {
                "success": False,
                "error": {
                    "code": code,
                    "message": message,
                },
            }
        ),
        status_code,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def _extract_payload() -> dict[str, Any]:
    if request.is_json:
        parsed = request.get_json(silent=True)
        return parsed if isinstance(parsed, dict) else {}
    return {key: value for key, value in request.form.items()}


@sharing_bp.before_app_request
def _load_identity_before_request() -> None:
    """Resolve active session cookie (if present) cleanly for every request."""
    auth_service = current_app.extensions.get("cryptx_auth")
    if auth_service is None:
        return
    # Skip DB work when there is no session cookie on anonymous non-auth static/tool requests.
    cookie_name = str(current_app.config.get("SESSION_COOKIE_NAME", "cryptx_session"))
    if cookie_name in request.cookies:
        auth_service.load_current_session()
    else:
        g._session_loaded = True
        g.current_user = None
        g.current_session = None
        g.clear_invalid_session_cookie = False


@sharing_bp.after_app_request
def _cleanup_invalid_session_cookie(response: Response) -> Response:
    """Clear invalid cookies, set rotated cookies, and persist pending pre-auth CSRF."""
    auth_service = current_app.extensions.get("cryptx_auth")
    if getattr(g, "clear_invalid_session_cookie", False):
        clear_session_cookie(current_app, response)
    rotated_token = getattr(g, "_pending_rotated_session_token", None)
    if rotated_token:
        set_session_cookie(current_app, response, rotated_token)
    pending_preauth = getattr(g, "_pending_preauth_csrf_cookie", None)
    if pending_preauth and auth_service is not None:
        auth_service.attach_preauth_csrf_cookie(response, pending_preauth)
    if request.path.startswith("/auth") or request.path.startswith("/api/auth/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers.add("Vary", "Cookie")
    return response


@sharing_bp.errorhandler(CryptXError)
def _handle_sharing_error(exc: CryptXError):
    if request.path.startswith("/api/"):
        return _json_error(exc.code, exc.user_message, exc.status_code)
    return (
        render_template(
            "auth.html",
            active_page="auth",
            page_error=exc.user_message,
        ),
        exc.status_code,
    )


@sharing_bp.get("/auth")
def auth_page() -> Response:
    """Render the passwordless Email Sign-In / Registration and Session page."""
    auth_service = _auth_service()
    auth_service.rotate_if_due()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    current_user = getattr(g, "current_user", None)
    current_session = getattr(g, "current_session", None)
    mail_mode = current_app.extensions["cryptx_transport"].mode_name

    html = render_template(
        "auth.html",
        active_page="auth",
        csrf_token=csrf_token,
        current_user=current_user,
        current_session=current_session,
        mail_mode=mail_mode,
        public_base_url=current_app.config.get("PUBLIC_BASE_URL", "http://127.0.0.1:5000"),
    )
    response = make_response(html, 200)
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.get("/auth/verify")
def auth_verify_page() -> Response:
    """Render confirmation page for email magic links without consuming on bare GET."""
    auth_service = _auth_service()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    raw_token = request.args.get("token", "").strip()
    html = render_template(
        "auth_verify.html",
        active_page="auth",
        csrf_token=csrf_token,
        candidate_token=raw_token,
    )
    response = make_response(html, 200)
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.get("/api/auth/csrf")
def api_auth_csrf() -> Response:
    """Issue or return the active CSRF token for the current session or pre-auth client."""
    auth_service = _auth_service()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    response = _json_success({"csrf_token": csrf_token})
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.get("/api/auth/session")
def api_auth_session() -> Response:
    """Return authenticated user status and active CSRF token."""
    auth_service = _auth_service()
    auth_service.rotate_if_due()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    current_user = getattr(g, "current_user", None)
    current_session = getattr(g, "current_session", None)
    response = _json_success(
        {
            "authenticated": current_user is not None and current_session is not None,
            "user": (
                {
                    "id": current_user.id,
                    "email": current_user.email,
                    "email_verified": current_user.email_verified,
                    "last_login_at": current_user.last_login_at,
                }
                if current_user is not None and current_session is not None
                else None
            ),
            "session": (
                {
                    "id": current_session.id,
                    "idle_expires_at": current_session.idle_expires_at,
                    "absolute_expires_at": current_session.absolute_expires_at,
                    "last_rotated_at": current_session.last_rotated_at,
                }
                if current_session is not None
                else None
            ),
            "csrf_token": csrf_token,
        }
    )
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.post("/api/auth/request-link")
def api_auth_request_link() -> Response:
    """Start passwordless email verification using persistent rate limiting and outbox."""
    auth_service = _auth_service()
    auth_service.require_csrf()
    payload = _extract_payload()
    raw_email = payload.get("email")

    outcome = auth_service.request_login_challenge(
        raw_email if isinstance(raw_email, str) else None
    )

    if outcome.is_dev_mailbox:
        return _json_success(
            {
                "delivery_mode": "dev_outbox",
                "message": (
                    "SMTP is not configured; a verification preview was written to the "
                    "local development mailbox only (no real email was sent)."
                ),
            }
        )

    return _json_success(
        {
            "delivery_mode": "email",
            "message": (
                "If your email address can receive messages, a one-time verification "
                "link and code have been sent."
            ),
        }
    )


@sharing_bp.post("/api/auth/verify")
def api_auth_verify() -> Response:
    """Consume a single-use verification link token or email-bound code and mint a session."""
    auth_service = _auth_service()
    auth_service.require_csrf()
    payload = _extract_payload()

    raw_token = payload.get("token")
    raw_email = payload.get("email")
    raw_code = payload.get("code")

    result = auth_service.verify_and_sign_in(
        raw_token=raw_token if isinstance(raw_token, str) else None,
        raw_email=raw_email if isinstance(raw_email, str) else None,
        raw_code=raw_code if isinstance(raw_code, str) else None,
    )

    response = _json_success(
        {
            "authenticated": True,
            "user": {
                "id": result.user.id,
                "email": result.user.email,
                "email_verified": result.user.email_verified,
            },
            "csrf_token": result.csrf_token,
        }
    )
    set_session_cookie(current_app, response, result.raw_session_token)
    return response


@sharing_bp.post("/api/auth/rotate-session")
def api_auth_rotate_session() -> Response:
    """Rotate the current session token and session-bound CSRF secret."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError()
    auth_service.require_csrf()

    new_session, raw_token, new_csrf = auth_service.rotate_current_session()
    response = _json_success(
        {
            "authenticated": True,
            "csrf_token": new_csrf,
            "session": {
                "id": new_session.id,
                "idle_expires_at": new_session.idle_expires_at,
                "absolute_expires_at": new_session.absolute_expires_at,
                "last_rotated_at": new_session.last_rotated_at,
            },
        }
    )
    set_session_cookie(current_app, response, raw_token)
    return response


@sharing_bp.post("/api/auth/logout")
def api_auth_logout() -> Response:
    """Revoke the active session server-side and clear the session cookie."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError()
    auth_service.require_csrf()

    auth_service.logout_current_session()
    fresh_csrf, signed_cookie = auth_service.issue_preauth_csrf()
    response = _json_success(
        {
            "authenticated": False,
            "csrf_token": fresh_csrf,
            "message": "Signed out and session revoked.",
        }
    )
    clear_session_cookie(current_app, response)
    auth_service.attach_preauth_csrf_cookie(response, signed_cookie)
    return response
