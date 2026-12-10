"""Flask routes and API endpoints for Stage 7B identity and authentication."""

from __future__ import annotations

import io
from typing import Any

from flask import (
    Blueprint,
    Response,
    current_app,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from crypto.validators import CryptXError
from sharing.access_control import ShareService
from sharing.auth import (
    AuthService,
    clear_session_cookie,
    set_session_cookie,
)
from sharing.validators import (
    AuthenticationRequiredError,
    InvitationUnavailableError,
    SharingValidationError,
    is_pdf_filename,
    parse_pagination_params,
)


RECIPIENT_CHAL_COOKIE = "cryptx_recv_chal"


class _MissingShareFileError(CryptXError):
    """Raised when POST /api/shares does not include an uploaded file."""

    code = "NO_FILE"
    status_code = 400
    default_message = "No file was uploaded. Please select a file and try again."


sharing_bp = Blueprint("sharing", __name__)


def _auth_service() -> AuthService:
    return current_app.extensions["cryptx_auth"]


def _share_service() -> ShareService:
    return current_app.extensions["cryptx_share_service"]


def _recv_chal_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_auth_service().secret_key, salt="cryptx-recv-chal-v1")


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
    """Clear invalid cookies, set rotated cookies, and harden auth/sharing response headers."""
    auth_service = current_app.extensions.get("cryptx_auth")
    if getattr(g, "clear_invalid_session_cookie", False):
        clear_session_cookie(current_app, response)
    rotated_token = getattr(g, "_pending_rotated_session_token", None)
    if rotated_token:
        set_session_cookie(current_app, response, rotated_token)
    pending_preauth = getattr(g, "_pending_preauth_csrf_cookie", None)
    if pending_preauth and auth_service is not None:
        auth_service.attach_preauth_csrf_cookie(response, pending_preauth)
    if request.path.startswith(
        ("/auth", "/api/auth/", "/share", "/api/share", "/invitations", "/api/invitations")
    ):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers.add("Vary", "Cookie")
        if not request.path.startswith("/api/") and response.mimetype == "text/html":
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self'; frame-src 'self'; object-src 'none'; frame-ancestors 'none'; "
                "base-uri 'self'; form-action 'self'"
            )
    return response


@sharing_bp.errorhandler(CryptXError)
def _handle_sharing_error(exc: CryptXError):
    if request.path.startswith("/api/"):
        return _json_error(exc.code, exc.user_message, exc.status_code)
    if request.path == "/share/view" or request.path.startswith("/share/view/"):
        return (
            render_template(
                "share_view.html",
                active_page="share_access",
                page_error=exc.user_message,
                view_state=None,
                csrf_token="",
            ),
            exc.status_code,
        )
    if request.path.startswith("/share"):
        return (
            render_template(
                "share_access.html",
                active_page="share_access",
                page_error=exc.user_message,
                access_state=None,
            ),
            exc.status_code,
        )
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


# ---------------------------------------------------------------------------
# Stage 7D — Share Creation, Invitations & Recipient Access
# ---------------------------------------------------------------------------


def _serialize_invitation_outcome(outcome) -> dict[str, Any]:
    inv = outcome.invitation
    if outcome.delivered:
        delivery_status = "dev_outbox" if outcome.is_dev_mailbox else "delivered"
    else:
        delivery_status = "failed"
    return {
        "id": inv.id,
        "recipient_email": inv.recipient_email,
        "invitation_status": inv.invitation_status,
        "delivery_status": delivery_status,
        "error_code": outcome.error_code,
        "allow_view": inv.allow_view,
        "allow_download": inv.allow_download,
        "expires_at": inv.expires_at,
        "revoked_at": inv.revoked_at,
        "verified_at": inv.verified_at,
        "invitation_url": outcome.invitation_url,
    }


def _serialize_invitation_record(inv) -> dict[str, Any]:
    return {
        "id": inv.id,
        "recipient_email": inv.recipient_email,
        "invitation_status": inv.invitation_status,
        "allow_view": inv.allow_view,
        "allow_download": inv.allow_download,
        "created_at": inv.created_at,
        "expires_at": inv.expires_at,
        "revoked_at": inv.revoked_at,
        "verified_at": inv.verified_at,
    }


def _batch_response(batch, *, success_status: int) -> Response:
    invitations_payload = [_serialize_invitation_outcome(item) for item in batch.outcomes]
    file_payload = {
        "id": batch.stored_file.id,
        "original_filename": batch.stored_file.original_filename,
        "original_file_size": batch.stored_file.original_file_size,
        "encrypted_file_size": batch.stored_file.encrypted_file_size,
        "created_at": batch.stored_file.created_at,
    }
    if batch.all_delivered:
        return _json_success(
            {
                "file": file_payload,
                "invitations": invitations_payload,
            },
            status_code=success_status,
        )

    err_code = batch.first_error_code or "EMAIL_DELIVERY_FAILED"
    message = (
        "Email delivery is not configured on this server. Invitations were recorded as delivery_failed and can be reissued once email is configured."
        if err_code == "MAIL_NOT_CONFIGURED"
        else "One or more invitation emails could not be confirmed delivered. Failed recipients are marked delivery_failed and can be safely reissued."
    )
    response = make_response(
        jsonify(
            {
                "success": False,
                "error": {
                    "code": err_code,
                    "message": message,
                },
                "file": file_payload,
                "invitations": invitations_payload,
            }
        ),
        503,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


@sharing_bp.get("/share-file")
def share_file_page() -> Response:
    """Render the Stage 7D Secure Share creation & recipient invitation UI."""
    auth_service = _auth_service()
    auth_service.rotate_if_due()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    html = render_template(
        "share_file.html",
        active_page="share_file",
        csrf_token=csrf_token,
        public_base_url=current_app.config.get("PUBLIC_BASE_URL", "http://127.0.0.1:5000"),
        max_expiry_days=int(current_app.config.get("MAX_SHARE_EXPIRY_DAYS", 90)),
        mail_mode=current_app.extensions["cryptx_transport"].mode_name,
    )
    response = make_response(html, 200)
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.post("/api/shares")
def api_shares_create() -> Response:
    """Encrypt an uploaded file privately and send per-recipient Secure Share invitations."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError("Sign in with a verified email address to share files.")
    auth_service.require_csrf()

    uploaded = request.files.get("file")
    if uploaded is None or not isinstance(uploaded.filename, str) or uploaded.filename == "":
        if uploaded is not None:
            uploaded.close()
        raise _MissingShareFileError()

    try:
        password = request.form.get("password")
        if not isinstance(password, str) or not password:
            raise SharingValidationError("A file encryption password (at least 12 characters) is required.")

        raw_recipients: Any = request.form.getlist("recipients")
        if len(raw_recipients) <= 1:
            raw_recipients = request.form.get("recipients")

        batch = _share_service().create_share_from_upload(
            stream=uploaded.stream,
            filename=uploaded.filename,
            media_type=uploaded.mimetype,
            password=password,
            raw_recipients=raw_recipients,
            expiry_option=request.form.get("expiry_option", "7d"),
            custom_expires_at=request.form.get("custom_expires_at"),
            allow_view=request.form.get("allow_view", "true"),
            allow_download=request.form.get("allow_download", "false"),
            close_stream=False,
        )
    finally:
        uploaded.close()

    return _batch_response(batch, success_status=201)


@sharing_bp.get("/api/shares/<file_id>/recipients")
def api_share_list_recipients(file_id: str) -> Response:
    """List recipient invitations for an owned file."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError()
    owner = getattr(g, "current_user", None)
    assert owner is not None
    records = _share_service().share_repo.list_file_invitations(file_id=file_id, owner_id=owner.id)
    return _json_success({"invitations": [_serialize_invitation_record(r) for r in records]})


@sharing_bp.post("/api/shares/<file_id>/recipients")
def api_share_add_recipients(file_id: str) -> Response:
    """Invite additional recipient(s) to an existing owned encrypted file."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError()
    auth_service.require_csrf()

    payload = _extract_payload()
    batch = _share_service().add_recipients_to_owned_file(
        file_id=file_id,
        raw_recipients=payload.get("recipients"),
        expiry_option=payload.get("expiry_option", "7d"),
        custom_expires_at=payload.get("custom_expires_at"),
        allow_view=payload.get("allow_view", True),
        allow_download=payload.get("allow_download", False),
    )
    return _batch_response(batch, success_status=201)


@sharing_bp.post("/api/shares/<file_id>/recipients/<invitation_id>/reissue")
def api_share_reissue_recipient(file_id: str, invitation_id: str) -> Response:
    """Rotate invitation token and resend invitation email for one recipient."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError()
    auth_service.require_csrf()

    outcome = _share_service().reissue_recipient_invitation(
        file_id=file_id,
        invitation_id=invitation_id,
    )
    serialized = _serialize_invitation_outcome(outcome)
    if outcome.delivered:
        return _json_success({"invitation": serialized}, status_code=200)

    err_code = outcome.error_code or "EMAIL_DELIVERY_FAILED"
    response = make_response(
        jsonify(
            {
                "success": False,
                "error": {
                    "code": err_code,
                    "message": "Unable to confirm delivery of reissued invitation email.",
                },
                "invitation": serialized,
            }
        ),
        503,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@sharing_bp.route(
    "/api/shares/<file_id>/recipients/<invitation_id>/revoke",
    methods=["POST"],
)
@sharing_bp.route(
    "/api/shares/<file_id>/recipients/<invitation_id>",
    methods=["DELETE"],
)
def api_share_revoke_recipient(file_id: str, invitation_id: str) -> Response:
    """Revoke one recipient's invitation and grants without impacting other recipients."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError()
    auth_service.require_csrf()

    revoked = _share_service().revoke_recipient_invitation(
        file_id=file_id,
        invitation_id=invitation_id,
    )
    return _json_success({"invitation": _serialize_invitation_record(revoked)})


@sharing_bp.get("/share/<raw_token>")
def share_token_landing(raw_token: str) -> Response:
    """
    Exchange a raw invitation URL token for an HttpOnly context cookie and redirect
    immediately to /share/access so the bearer secret leaves browser history and URL bar.
    """
    share_service = _share_service()
    response = make_response(redirect("/share/access", code=302))
    try:
        inv = share_service.resolve_invitation_from_raw_token(raw_token)
        share_service.set_share_context_cookie(response, inv.id)
    except InvitationUnavailableError:
        share_service.clear_share_context_cookie(response)
        share_service.clear_recipient_grant_cookie(response)
    response.delete_cookie(RECIPIENT_CHAL_COOKIE, path="/")
    return response


@sharing_bp.get("/share/verify-challenge")
def share_verify_challenge_landing() -> Response:
    """
    Exchange recipient_verify URL token into a short-lived HttpOnly cookie and strip token
    from the visible browser URL via fixed internal redirect.
    """
    raw_token = request.args.get("token", "").strip()
    share_service = _share_service()
    response = make_response(redirect("/share/access", code=302))
    if raw_token and share_service.read_share_context_id() is not None:
        signed_chal = _recv_chal_serializer().dumps({"t": raw_token})
        response.set_cookie(
            key=RECIPIENT_CHAL_COOKIE,
            value=signed_chal,
            max_age=300,
            httponly=True,
            samesite="Lax",
            secure=share_service._cookie_secure(),
            path="/",
        )
    return response


def _build_recipient_access_state() -> tuple[dict[str, Any] | None, str | None]:
    share_service = _share_service()
    has_pending_chal = bool(request.cookies.get(RECIPIENT_CHAL_COOKIE, "").strip())
    current_user = getattr(g, "current_user", None)
    try:
        ctx = share_service.evaluate_share_access(require_verified_grant=False)
    except InvitationUnavailableError as exc:
        return None, exc.user_message

    account_matches_recipient = (
        current_user is not None
        and current_user.email_verified
        and current_user.email == ctx.invitation.recipient_email
    )
    state = {
        "available": True,
        "filename": ctx.stored_file.original_filename,
        "file_size": ctx.stored_file.original_file_size if ctx.email_verified else None,
        "sender_email": ctx.owner.email if ctx.email_verified else None,
        "expires_at": ctx.invitation.expires_at,
        "allow_view": ctx.invitation.allow_view,
        "allow_download": ctx.invitation.allow_download,
        "is_pdf_previewable": is_pdf_filename(ctx.stored_file.original_filename),
        "email_verified": ctx.email_verified,
        "password_unlocked": ctx.password_unlocked,
        "unlock_expires_at": (
            ctx.grant.password_unlock_expires_at if ctx.grant is not None else None
        ),
        "signed_in_email": current_user.email if current_user is not None else None,
        "account_matches_recipient": account_matches_recipient,
        "has_pending_challenge_token": has_pending_chal,
    }
    return state, None


@sharing_bp.get("/share/access")
def share_access_page() -> Response:
    """Render tokenless recipient verification and file-password verification page."""
    auth_service = _auth_service()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    access_state, page_error = _build_recipient_access_state()
    html = render_template(
        "share_access.html",
        active_page="share_access",
        csrf_token=csrf_token,
        access_state=access_state,
        page_error=page_error,
        mail_mode=current_app.extensions["cryptx_transport"].mode_name,
    )
    response = make_response(html, 200 if access_state is not None else 404)
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.get("/api/share/access")
def api_share_access_status() -> Response:
    """Revalidate share context & grant server-side and return safe step status."""
    auth_service = _auth_service()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    access_state, err_msg = _build_recipient_access_state()
    if access_state is None:
        return _json_error("INVITATION_UNAVAILABLE", err_msg or "Invitation unavailable.", 404)
    response = _json_success({"share": access_state, "csrf_token": csrf_token})
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.post("/api/share/request-verification")
def api_share_request_verification() -> Response:
    """Request recipient_verify challenge without revealing invited recipient address."""
    auth_service = _auth_service()
    auth_service.require_csrf()
    payload = _extract_payload()
    raw_email = payload.get("email")

    is_dev_mailbox, _matched = _share_service().request_recipient_verification(
        raw_email=raw_email if isinstance(raw_email, str) else None
    )
    if is_dev_mailbox:
        return _json_success(
            {
                "delivery_mode": "dev_outbox",
                "message": (
                    "If that matches the invited email address, a verification preview "
                    "was written to the local development mailbox only."
                ),
            }
        )
    return _json_success(
        {
            "delivery_mode": "email",
            "message": (
                "If that matches the invited email address, a one-time verification "
                "code and link have been sent."
            ),
        }
    )


@sharing_bp.post("/api/share/verify-email")
def api_share_verify_email() -> Response:
    """Confirm recipient_verify challenge token/code and bind recipient_access_grants cookie."""
    auth_service = _auth_service()
    auth_service.require_csrf()
    payload = _extract_payload()

    raw_token = payload.get("token")
    if not (isinstance(raw_token, str) and raw_token.strip()):
        cookie_chal = request.cookies.get(RECIPIENT_CHAL_COOKIE, "").strip()
        if cookie_chal:
            try:
                loaded = _recv_chal_serializer().loads(cookie_chal, max_age=300)
                if isinstance(loaded, dict) and isinstance(loaded.get("t"), str):
                    raw_token = loaded["t"]
            except (BadSignature, SignatureExpired):
                raw_token = None

    raw_email = payload.get("email")
    raw_code = payload.get("code")

    share_service = _share_service()
    ctx, raw_grant_token = share_service.verify_recipient_challenge(
        raw_token=raw_token if isinstance(raw_token, str) else None,
        raw_email=raw_email if isinstance(raw_email, str) else None,
        raw_code=raw_code if isinstance(raw_code, str) else None,
    )

    grant_ttl = int(current_app.config.get("RECIPIENT_GRANT_TTL_SECONDS", 3600))
    response = _json_success(
        {
            "email_verified": True,
            "filename": ctx.stored_file.original_filename,
            "allow_view": ctx.invitation.allow_view,
            "allow_download": ctx.invitation.allow_download,
        }
    )
    share_service.set_recipient_grant_cookie(
        response,
        raw_grant_token,
        max_age_seconds=grant_ttl,
    )
    response.delete_cookie(RECIPIENT_CHAL_COOKIE, path="/")
    return response


@sharing_bp.post("/api/share/verify-account")
def api_share_verify_account() -> Response:
    """Verify signed-in user identity matches invited recipient and bind grant cookie."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError()
    auth_service.require_csrf()

    share_service = _share_service()
    ctx, raw_grant_token = share_service.verify_with_signed_in_account()
    grant_ttl = int(current_app.config.get("RECIPIENT_GRANT_TTL_SECONDS", 3600))
    response = _json_success(
        {
            "email_verified": True,
            "filename": ctx.stored_file.original_filename,
            "allow_view": ctx.invitation.allow_view,
            "allow_download": ctx.invitation.allow_download,
        }
    )
    share_service.set_recipient_grant_cookie(
        response,
        raw_grant_token,
        max_age_seconds=grant_ttl,
    )
    return response


@sharing_bp.post("/api/share/verify-password")
def api_share_verify_password() -> Response:
    """Authenticate original file password via decrypt_package() without returning plaintext."""
    auth_service = _auth_service()
    auth_service.require_csrf()
    payload = _extract_payload()
    raw_password = payload.get("password")

    ctx = _share_service().verify_file_password(
        password=raw_password if isinstance(raw_password, str) else None
    )
    assert ctx.grant is not None
    return _json_success(
        {
            "password_verified": True,
            "unlock_expires_at": ctx.grant.password_unlock_expires_at,
            "filename": ctx.stored_file.original_filename,
            "file_size": ctx.stored_file.original_file_size,
            "sender_email": ctx.owner.email,
            "allow_view": ctx.invitation.allow_view,
            "allow_download": ctx.invitation.allow_download,
            "is_pdf_previewable": is_pdf_filename(ctx.stored_file.original_filename),
            "message": "File password verified via AES-256-GCM authentication. Access unlocked.",
        }
    )


def _extract_password_input() -> str | None:
    if request.is_json:
        parsed = request.get_json(silent=True)
        val = parsed.get("password") if isinstance(parsed, dict) else None
        return val if isinstance(val, str) else None
    val = request.form.get("password")
    return val if isinstance(val, str) else None


@sharing_bp.get("/share/<raw_token>/view")
def share_view_token_landing(raw_token: str) -> Response:
    """Exchange raw share URL token for context cookie and redirect to tokenless /share/view."""
    share_service = _share_service()
    response = make_response(redirect("/share/view", code=302))
    try:
        inv = share_service.resolve_invitation_from_raw_token(raw_token)
        share_service.set_share_context_cookie(response, inv.id)
    except InvitationUnavailableError:
        share_service.clear_share_context_cookie(response)
        share_service.clear_recipient_grant_cookie(response)
    response.delete_cookie(RECIPIENT_CHAL_COOKIE, path="/")
    return response


@sharing_bp.get("/share/view")
def share_view_page() -> Response:
    """Render protected same-origin document viewing shell after server-side 8-point checks."""
    auth_service = _auth_service()
    auth_service.rotate_if_due()
    ctx = _share_service().verify_view_page_access()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    assert ctx.grant is not None

    view_state = {
        "filename": ctx.stored_file.original_filename,
        "file_size": ctx.stored_file.original_file_size,
        "sender_email": ctx.owner.email,
        "expires_at": ctx.invitation.expires_at,
        "unlock_expires_at": ctx.grant.password_unlock_expires_at,
        "allow_view": ctx.invitation.allow_view,
        "allow_download": ctx.invitation.allow_download,
        "is_pdf_previewable": is_pdf_filename(ctx.stored_file.original_filename),
    }
    html = render_template(
        "share_view.html",
        active_page="share_access",
        csrf_token=csrf_token,
        view_state=view_state,
        page_error=None,
    )
    response = make_response(html, 200)
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.post("/api/share/view")
def api_share_view() -> Response:
    """Decrypt and serve verified PDF inline with narrowly scoped SAMEORIGIN framing headers."""
    _auth_service().require_csrf()
    raw_password = _extract_password_input()
    _ctx, pdf_bytes, safe_pdf_name = _share_service().open_protected_view(password=raw_password)

    response = send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=False,
        download_name=safe_pdf_name,
        conditional=False,
        etag=False,
    )
    response.headers["Content-Type"] = "application/pdf"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'none'; object-src 'self'; "
        "frame-ancestors 'self'; base-uri 'none'; form-action 'none'"
    )
    return response


@sharing_bp.post("/api/share/download")
def api_share_download() -> Response:
    """Decrypt and serve a permitted document strictly as a non-inline attachment download."""
    _auth_service().require_csrf()
    raw_password = _extract_password_input()
    _ctx, plaintext, safe_download_name = _share_service().open_protected_download(
        password=raw_password
    )

    response = send_file(
        io.BytesIO(plaintext),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=safe_download_name,
        conditional=False,
        etag=False,
    )
    response.headers["Content-Type"] = "application/octet-stream"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# ---------------------------------------------------------------------------
# Stage 7F — Shared File Management (/shared) & Received Invitations (/invitations)
# ---------------------------------------------------------------------------


def _serialize_stored_file_summary(summary) -> dict[str, Any]:
    f = summary.file
    return {
        "id": f.id,
        "original_filename": f.original_filename,
        "original_file_size": f.original_file_size,
        "encrypted_file_size": f.encrypted_file_size,
        "storage_status": f.storage_status,
        "effective_state": summary.effective_state,
        "created_at": f.created_at,
        "updated_at": f.updated_at,
        "deleted_at": f.deleted_at,
        "recipient_count": summary.recipient_count,
        "active_recipient_count": summary.active_recipient_count,
        "verified_recipient_count": summary.verified_recipient_count,
        "expired_recipient_count": summary.expired_recipient_count,
        "revoked_recipient_count": summary.revoked_recipient_count,
        "delivery_failed_count": summary.delivery_failed_count,
        "delivery_summary": summary.delivery_summary,
        "any_view": summary.any_view,
        "any_download": summary.any_download,
        "earliest_expiry_at": summary.earliest_expiry_at,
        "latest_expiry_at": summary.latest_expiry_at,
        "last_activity_at": summary.last_activity_at,
        "last_event_type": summary.last_event_type,
    }


def _serialize_owner_recipient(detail) -> dict[str, Any]:
    inv = detail.invitation
    return {
        "id": inv.id,
        "recipient_email": inv.recipient_email,
        "invitation_status": inv.invitation_status,
        "effective_status": detail.effective_status,
        "delivery_status": detail.delivery_status,
        "delivery_transport": detail.delivery_transport,
        "delivery_attempts": detail.delivery_attempts,
        "delivery_error": detail.delivery_error,
        "allow_view": inv.allow_view,
        "allow_download": inv.allow_download,
        "created_at": inv.created_at,
        "expires_at": inv.expires_at,
        "revoked_at": inv.revoked_at,
        "verified_at": inv.verified_at,
        "has_active_grant": detail.has_active_grant,
        "has_password_unlock": detail.has_password_unlock,
        "last_access_at": detail.last_access_at,
    }


def _serialize_access_event(ev) -> dict[str, Any]:
    return {
        "id": ev.id,
        "share_id": ev.share_id,
        "file_id": ev.file_id,
        "actor_email": ev.actor_email,
        "event_type": ev.event_type,
        "outcome": ev.outcome,
        "reason_code": ev.reason_code,
        "created_at": ev.created_at,
    }


def _serialize_received_invitation(item) -> dict[str, Any]:
    inv = item.invitation
    return {
        "id": inv.id,
        "original_filename": item.original_filename,
        "file_storage_status": item.file_storage_status,
        "original_file_size": item.original_file_size,
        "sender_email": item.sender_email,
        "invitation_status": inv.invitation_status,
        "effective_status": item.effective_status,
        "verification_status": item.verification_status,
        "allow_view": inv.allow_view,
        "allow_download": inv.allow_download,
        "created_at": inv.created_at,
        "expires_at": inv.expires_at,
        "verified_at": inv.verified_at,
        "revoked_at": inv.revoked_at,
        "last_access_at": item.last_access_at,
    }


def _serialize_pagination(paged) -> dict[str, Any]:
    return {
        "page": paged.page,
        "per_page": paged.per_page,
        "total": paged.total,
        "total_pages": paged.total_pages,
    }


@sharing_bp.get("/shared")
def shared_dashboard_page() -> Response:
    """Render the owner Shared Files management dashboard."""
    auth_service = _auth_service()
    auth_service.rotate_if_due()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    html = render_template(
        "shared.html",
        active_page="shared",
        csrf_token=csrf_token,
        max_expiry_days=int(current_app.config.get("MAX_SHARE_EXPIRY_DAYS", 90)),
        public_base_url=current_app.config.get("PUBLIC_BASE_URL", "http://127.0.0.1:5000"),
    )
    response = make_response(html, 200)
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.get("/api/shared/files")
def api_shared_files_list() -> Response:
    """Return bounded, paginated shared-file summaries belonging strictly to signed-in owner."""
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError("Sign in with a verified email address to view shared files.")
    page, per_page = parse_pagination_params(
        request.args.get("page"),
        request.args.get("per_page"),
        default_per_page=10,
        max_per_page=50,
    )
    paged = _share_service().list_owned_shares(page=page, per_page=per_page)
    return _json_success(
        {
            "files": [_serialize_stored_file_summary(item) for item in paged.items],
            "pagination": _serialize_pagination(paged),
        }
    )


@sharing_bp.get("/api/shared/files/<file_id>")
def api_shared_file_detail(file_id: str) -> Response:
    """Return owner-verified file summary alongside paginated recipients and audit history."""
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError("Sign in with a verified email address to inspect file shares.")
    r_page, r_per_page = parse_pagination_params(
        request.args.get("recipients_page"),
        request.args.get("recipients_per_page"),
        default_per_page=20,
        max_per_page=50,
    )
    e_page, e_per_page = parse_pagination_params(
        request.args.get("events_page"),
        request.args.get("events_per_page"),
        default_per_page=20,
        max_per_page=50,
    )
    summary, recipients_paged, events_paged = _share_service().get_owned_share_detail(
        file_id=file_id,
        recipients_page=r_page,
        recipients_per_page=r_per_page,
        events_page=e_page,
        events_per_page=e_per_page,
    )
    return _json_success(
        {
            "file": _serialize_stored_file_summary(summary),
            "recipients": [_serialize_owner_recipient(r) for r in recipients_paged.items],
            "recipients_pagination": _serialize_pagination(recipients_paged),
            "events": [_serialize_access_event(ev) for ev in events_paged.items],
            "events_pagination": _serialize_pagination(events_paged),
        }
    )


@sharing_bp.get("/api/shared/files/<file_id>/events")
def api_shared_file_events(file_id: str) -> Response:
    """Return paginated sanitized audit events for an owner's shared file."""
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError("Sign in with a verified email address to view access history.")
    page, per_page = parse_pagination_params(
        request.args.get("page"),
        request.args.get("per_page"),
        default_per_page=20,
        max_per_page=50,
    )
    paged = _share_service().list_owned_file_events(file_id=file_id, page=page, per_page=per_page)
    return _json_success(
        {
            "events": [_serialize_access_event(ev) for ev in paged.items],
            "pagination": _serialize_pagination(paged),
        }
    )


@sharing_bp.post("/api/shares/<file_id>/recipients/<invitation_id>/extend-expiry")
def api_share_extend_expiry(file_id: str, invitation_id: str) -> Response:
    """Extend expiry of an active eligible recipient invitation within policy bounds."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError()
    auth_service.require_csrf()

    payload = _extract_payload()
    updated = _share_service().extend_recipient_invitation_expiry(
        file_id=file_id,
        invitation_id=invitation_id,
        expiry_option=payload.get("expiry_option"),
        custom_expires_at=payload.get("custom_expires_at"),
    )
    return _json_success({"invitation": _serialize_invitation_record(updated)})


@sharing_bp.route("/api/shares/<file_id>/delete", methods=["POST"])
@sharing_bp.route("/api/shares/<file_id>", methods=["DELETE"])
def api_shared_file_delete(file_id: str) -> Response:
    """Safely and idempotently delete an owned shared file and invalidate all access."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError()
    auth_service.require_csrf()

    deleted_file, already_deleted = _share_service().delete_shared_file(file_id=file_id)
    return _json_success(
        {
            "deleted": True,
            "already_deleted": already_deleted,
            "file": {
                "id": deleted_file.id,
                "original_filename": deleted_file.original_filename,
                "storage_status": deleted_file.storage_status,
                "deleted_at": deleted_file.deleted_at,
            },
        }
    )


@sharing_bp.get("/invitations")
def received_invitations_page() -> Response:
    """Render the authenticated recipient's Received Invitations dashboard."""
    auth_service = _auth_service()
    auth_service.rotate_if_due()
    csrf_token, preauth_cookie = auth_service.get_active_csrf_token()
    html = render_template(
        "invitations.html",
        active_page="invitations",
        csrf_token=csrf_token,
    )
    response = make_response(html, 200)
    if preauth_cookie is not None:
        auth_service.attach_preauth_csrf_cookie(response, preauth_cookie)
    return response


@sharing_bp.get("/api/invitations")
def api_received_invitations_list() -> Response:
    """Return bounded, paginated invitations strictly addressed to the signed-in email."""
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError("Sign in with a verified email address to view received invitations.")
    page, per_page = parse_pagination_params(
        request.args.get("page"),
        request.args.get("per_page"),
        default_per_page=10,
        max_per_page=50,
    )
    paged = _share_service().list_received_invitations(page=page, per_page=per_page)
    return _json_success(
        {
            "invitations": [_serialize_received_invitation(item) for item in paged.items],
            "pagination": _serialize_pagination(paged),
        }
    )


@sharing_bp.post("/api/invitations/<share_id>/open")
def api_received_invitation_open(share_id: str) -> Response:
    """Open an authenticated received invitation into /share/access without exposing raw tokens."""
    auth_service = _auth_service()
    if getattr(g, "current_session", None) is None:
        raise AuthenticationRequiredError("Sign in with a verified email address to open this invitation.")
    auth_service.require_csrf()

    share_service = _share_service()
    ctx, raw_grant_token = share_service.open_invitation_for_signed_in_recipient(share_id=share_id)
    grant_ttl = int(current_app.config.get("RECIPIENT_GRANT_TTL_SECONDS", 3600))
    response = _json_success(
        {
            "redirect_url": "/share/access",
            "filename": ctx.stored_file.original_filename,
            "allow_view": ctx.invitation.allow_view,
            "allow_download": ctx.invitation.allow_download,
        }
    )
    share_service.set_share_context_cookie(response, ctx.invitation.id)
    share_service.set_recipient_grant_cookie(response, raw_grant_token, max_age_seconds=grant_ttl)
    response.delete_cookie(RECIPIENT_CHAL_COOKIE, path="/")
    return response
