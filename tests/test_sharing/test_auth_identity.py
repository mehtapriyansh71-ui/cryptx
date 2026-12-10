"""Stage 7B tests for passwordless auth, challenges, rate limits, sessions, and CSRF."""

from __future__ import annotations

import smtplib

import pytest

from app import create_app
from sharing.db import DatabaseManager
from sharing.email_service import MockEmailTransport
from sharing.models import IdentityRepository
from sharing.validators import ChallengeError


def _extract_token_and_code(email_body: str) -> tuple[str, str]:
    token_line = [line for line in email_body.splitlines() if "token=" in line][0]
    raw_token = token_line.split("token=", 1)[1].strip()
    raw_code = (
        email_body.split("One-Time Verification Code:\n", 1)[1].splitlines()[0].strip()
    )
    return raw_token, raw_code


def _extract_cookie_value(response_headers: list[tuple[str, str]], cookie_name: str) -> str | None:
    for header_name, header_value in response_headers:
        if header_name.lower() == "set-cookie" and header_value.startswith(f"{cookie_name}="):
            return header_value.split("=", 1)[1].split(";", 1)[0]
    return None


def test_passwordless_registration_and_sign_in_flow(sharing_app, sharing_client, mock_transport):
    """Full registration/sign-in flow via email link and /auth confirmation page."""
    # Pre-auth /auth page loads cleanly and sets CSRF cookie + headers
    auth_page = sharing_client.get("/auth")
    assert auth_page.status_code == 200
    assert auth_page.headers.get("Cache-Control") == "no-store"
    assert "Cookie" in auth_page.headers.get("Vary", "")

    csrf_res = sharing_client.get("/api/auth/csrf")
    preauth_csrf = csrf_res.get_json()["csrf_token"]

    req_res = sharing_client.post(
        "/api/auth/request-link",
        json={"email": "  Alice.Student@University.EDU  "},
        headers={"X-CSRF-Token": preauth_csrf},
    )
    assert req_res.status_code == 200
    assert len(mock_transport.sent_messages) == 1
    assert mock_transport.sent_messages[0].to_email == "alice.student@university.edu"

    raw_token, _raw_code = _extract_token_and_code(mock_transport.sent_messages[0].text_body)

    # Bare GET on /auth/verify?token=... must NOT consume single-use token (prefetch-safe)
    landing = sharing_client.get(f"/auth/verify?token={raw_token}")
    assert landing.status_code == 200
    assert "Confirm Email Verification" in landing.get_data(as_text=True)

    still_unauth = sharing_client.get("/api/auth/session").get_json()
    assert still_unauth["authenticated"] is False

    # POST confirmation consumes token, sets HttpOnly SameSite=Lax cookie, and signs in
    verify_res = sharing_client.post(
        "/api/auth/verify",
        json={"token": raw_token},
        headers={"X-CSRF-Token": preauth_csrf},
    )
    assert verify_res.status_code == 200
    verify_json = verify_res.get_json()
    assert verify_json["authenticated"] is True
    assert verify_json["user"]["email"] == "alice.student@university.edu"
    assert verify_json["user"]["email_verified"] is True

    set_cookies = [
        val for name, val in verify_res.headers.items() if name.lower() == "set-cookie"
    ]
    session_cookie_hdr = [c for c in set_cookies if c.startswith("cryptx_session=")][0]
    assert "HttpOnly" in session_cookie_hdr
    assert "SameSite=Lax" in session_cookie_hdr

    raw_session_cookie = _extract_cookie_value(list(verify_res.headers.items()), "cryptx_session")
    assert raw_session_cookie is not None
    db_bytes = sharing_app.extensions["cryptx_db"].db_path
    with open(db_bytes, "rb") as handle:
        raw_db_content = handle.read()
    assert raw_session_cookie.encode("utf-8") not in raw_db_content

    # Replay of the consumed token must fail
    replay_res = sharing_client.post(
        "/api/auth/verify",
        json={"token": raw_token},
        headers={"X-CSRF-Token": verify_json["csrf_token"]},
    )
    assert replay_res.status_code == 400
    assert replay_res.get_json()["error"]["code"] == "VERIFICATION_FAILED"


def test_account_enumeration_resistance_for_new_and_existing_users(sharing_client, mock_transport):
    """Unregistered and existing verified accounts return identical responses on request-link."""
    csrf = sharing_client.get("/api/auth/csrf").get_json()["csrf_token"]
    new_res = sharing_client.post(
        "/api/auth/request-link",
        json={"email": "newperson@example.com"},
        headers={"X-CSRF-Token": csrf},
    )
    raw_token, _ = _extract_token_and_code(mock_transport.sent_messages[-1].text_body)
    assert (
        sharing_client.post(
            "/api/auth/verify",
            json={"token": raw_token},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 200
    )

    sharing_client.post(
        "/api/auth/logout",
        headers={
            "X-CSRF-Token": sharing_client.get("/api/auth/session").get_json()["csrf_token"]
        },
    )

    csrf2 = sharing_client.get("/api/auth/csrf").get_json()["csrf_token"]
    existing_res = sharing_client.post(
        "/api/auth/request-link",
        json={"email": "newperson@example.com"},
        headers={"X-CSRF-Token": csrf2},
    )
    unseen_res = sharing_client.post(
        "/api/auth/request-link",
        json={"email": "never.registered@example.com"},
        headers={"X-CSRF-Token": csrf2},
    )

    assert new_res.status_code == existing_res.status_code == unseen_res.status_code == 200
    assert existing_res.get_json() == unseen_res.get_json()


def test_challenge_expiry_purpose_email_binding_and_attempt_lockout(
    sharing_app, sharing_client, mock_transport, fake_clock
):
    """Verify TTL expiry, purpose binding, email binding, and 5-attempt lockout."""
    csrf = sharing_client.get("/api/auth/csrf").get_json()["csrf_token"]
    assert (
        sharing_client.post(
            "/api/auth/request-link",
            json={"email": "bob@example.com"},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 200
    )
    raw_token, raw_code = _extract_token_and_code(mock_transport.sent_messages[-1].text_body)

    # Wrong email with Bob's code must fail (email-bound HMAC verification)
    wrong_email = sharing_client.post(
        "/api/auth/verify",
        json={"email": "eve@example.com", "code": raw_code},
        headers={"X-CSRF-Token": csrf},
    )
    assert wrong_email.status_code == 400

    # Purpose binding: a recipient_verify challenge cannot authenticate account_auth
    repo: IdentityRepository = sharing_app.extensions["cryptx_identity_repo"]
    _chal, _out, r_token, _r_code = repo.create_challenge_with_outbox(
        purpose="recipient_verify",
        target_email="bob@example.com",
        email_type="recipient_verification",
        subject="Verify Recipient",
        ttl_seconds=900,
        max_attempts=5,
        hmac_secret=sharing_app.extensions["cryptx_auth"].secret_key,
    )
    wrong_purpose = sharing_client.post(
        "/api/auth/verify",
        json={"token": r_token},
        headers={"X-CSRF-Token": csrf},
    )
    assert wrong_purpose.status_code == 400

    # 5 wrong OTP guesses lock Bob's challenge even if the 6th guess uses the right code
    for _ in range(5):
        bad = sharing_client.post(
            "/api/auth/verify",
            json={"email": "bob@example.com", "code": "ZZZZ9999"},
            headers={"X-CSRF-Token": csrf},
        )
        assert bad.status_code == 400

    locked_res = sharing_client.post(
        "/api/auth/verify",
        json={"email": "bob@example.com", "code": raw_code},
        headers={"X-CSRF-Token": csrf},
    )
    assert locked_res.status_code == 400
    assert (
        sharing_client.post(
            "/api/auth/verify",
            json={"token": raw_token},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 400
    )

    # Challenge TTL expiry test
    assert (
        sharing_client.post(
            "/api/auth/request-link",
            json={"email": "carol@example.com"},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 200
    )
    expired_token, expired_code = _extract_token_and_code(
        mock_transport.sent_messages[-1].text_body
    )
    fake_clock.advance(901)
    assert (
        sharing_client.post(
            "/api/auth/verify",
            json={"token": expired_token},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 400
    )
    assert (
        sharing_client.post(
            "/api/auth/verify",
            json={"email": "carol@example.com", "code": expired_code},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 400
    )


def test_persistent_rate_limiting_survives_app_restart(tmp_path, fake_clock):
    """Per-email rate limits persist across separate app instances using the same SQLite DB."""
    db_path = tmp_path / "ratelimit.db"
    cfg = {
        "TESTING": True,
        "DATABASE_PATH": str(db_path),
        "SECRET_KEY": "stage7b-rate-limit-secret-key-thirty-two-chars",
        "AUTH_RATE_LIMIT_MAX": 3,
        "AUTH_RATE_LIMIT_WINDOW_SECONDS": 900,
    }
    transport1 = MockEmailTransport(clock=fake_clock)
    app1 = create_app(test_config=cfg, sharing_clock=fake_clock, transport_override=transport1)
    client1 = app1.test_client()
    csrf1 = client1.get("/api/auth/csrf").get_json()["csrf_token"]

    for _ in range(3):
        res = client1.post(
            "/api/auth/request-link",
            json={"email": "limited@example.com"},
            headers={"X-CSRF-Token": csrf1},
        )
        assert res.status_code == 200

    # Simulate fresh Flask instance restart pointing to same SQLite DB
    transport2 = MockEmailTransport(clock=fake_clock)
    app2 = create_app(test_config=cfg, sharing_clock=fake_clock, transport_override=transport2)
    client2 = app2.test_client()
    csrf2 = client2.get("/api/auth/csrf").get_json()["csrf_token"]

    blocked = client2.post(
        "/api/auth/request-link",
        json={"email": "limited@example.com"},
        headers={"X-CSRF-Token": csrf2},
    )
    assert blocked.status_code == 429
    assert blocked.get_json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    assert len(transport2.sent_messages) == 0

    # Advancing clock past sliding window restores allowance
    fake_clock.advance(901)
    allowed_again = client2.post(
        "/api/auth/request-link",
        json={"email": "limited@example.com"},
        headers={"X-CSRF-Token": csrf2},
    )
    assert allowed_again.status_code == 200
    assert len(transport2.sent_messages) == 1


def test_session_rotation_revocation_idle_and_absolute_expiry(
    sharing_app, sharing_client, mock_transport, fake_clock
):
    """Test rotation, server-side revocation, sliding idle expiry, and hard absolute ceiling."""
    csrf = sharing_client.get("/api/auth/csrf").get_json()["csrf_token"]
    sharing_client.post(
        "/api/auth/request-link",
        json={"email": "session@example.com"},
        headers={"X-CSRF-Token": csrf},
    )
    _tok, code = _extract_token_and_code(mock_transport.sent_messages[-1].text_body)
    login_res = sharing_client.post(
        "/api/auth/verify",
        json={"email": "session@example.com", "code": code},
        headers={"X-CSRF-Token": csrf},
    )
    assert login_res.status_code == 200
    session_csrf_1 = login_res.get_json()["csrf_token"]
    cookie_1 = _extract_cookie_value(list(login_res.headers.items()), "cryptx_session")
    abs_deadline_initial = sharing_client.get("/api/auth/session").get_json()["session"][
        "absolute_expires_at"
    ]

    # Explicit rotation revokes old cookie & old CSRF secret without extending absolute ceiling
    rot_res = sharing_client.post(
        "/api/auth/rotate-session",
        headers={"X-CSRF-Token": session_csrf_1},
    )
    assert rot_res.status_code == 200
    rot_json = rot_res.get_json()
    session_csrf_2 = rot_json["csrf_token"]
    cookie_2 = _extract_cookie_value(list(rot_res.headers.items()), "cryptx_session")
    assert cookie_2 != cookie_1
    assert session_csrf_2 != session_csrf_1
    assert rot_json["session"]["absolute_expires_at"] == abs_deadline_initial

    # Presenting stale pre-rotation cookie must fail immediately
    stale_client = sharing_app.test_client()
    stale_client.set_cookie("cryptx_session", cookie_1)
    assert stale_client.get("/api/auth/session").get_json()["authenticated"] is False

    # Sliding idle timeout keeps active user alive within idle=1800s window
    fake_clock.advance(1000)
    assert sharing_client.get("/api/auth/session").get_json()["authenticated"] is True
    fake_clock.advance(1000)
    assert sharing_client.get("/api/auth/session").get_json()["authenticated"] is True

    # Exceeding idle=1800s without activity invalidates session
    fake_clock.advance(1801)
    expired_idle = sharing_client.get("/api/auth/session")
    assert expired_idle.get_json()["authenticated"] is False

    # Re-authenticate and test absolute lifetime limit (86400s) even with continuous touches
    csrf_new = sharing_client.get("/api/auth/csrf").get_json()["csrf_token"]
    sharing_client.post(
        "/api/auth/request-link",
        json={"email": "session@example.com"},
        headers={"X-CSRF-Token": csrf_new},
    )
    tok2, _ = _extract_token_and_code(mock_transport.sent_messages[-1].text_body)
    login2 = sharing_client.post(
        "/api/auth/verify",
        json={"token": tok2},
        headers={"X-CSRF-Token": csrf_new},
    )
    csrf_s2 = login2.get_json()["csrf_token"]
    saved_cookie = _extract_cookie_value(list(login2.headers.items()), "cryptx_session")

    for _ in range(47):
        fake_clock.advance(1700)
        assert sharing_client.get("/api/auth/session").get_json()["authenticated"] is True

    # Total elapsed ~ 47 * 1700 = 79900s; advancing 7000s reaches 86900s (> 86400s abs)
    # Use small steps so idle stays fresh and absolute ceiling triggers specifically
    for _ in range(5):
        fake_clock.advance(1500)
        res = sharing_client.get("/api/auth/session")
    assert res.get_json()["authenticated"] is False
    assert (
        sharing_client.post(
            "/api/auth/rotate-session",
            headers={"X-CSRF-Token": csrf_s2},
        ).status_code
        == 401
    )

    # Fresh login followed by logout revokes session server-side even if cookie was copied
    csrf_3 = sharing_client.get("/api/auth/csrf").get_json()["csrf_token"]
    sharing_client.post(
        "/api/auth/request-link",
        json={"email": "session@example.com"},
        headers={"X-CSRF-Token": csrf_3},
    )
    tok3, _ = _extract_token_and_code(mock_transport.sent_messages[-1].text_body)
    login3 = sharing_client.post(
        "/api/auth/verify",
        json={"token": tok3},
        headers={"X-CSRF-Token": csrf_3},
    )
    copied_cookie = _extract_cookie_value(list(login3.headers.items()), "cryptx_session")
    csrf_3_session = login3.get_json()["csrf_token"]

    logout_res = sharing_client.post(
        "/api/auth/logout",
        headers={"X-CSRF-Token": csrf_3_session},
    )
    assert logout_res.status_code == 200
    assert logout_res.get_json()["authenticated"] is False

    thief_client = sharing_app.test_client()
    thief_client.set_cookie("cryptx_session", copied_cookie)
    assert thief_client.get("/api/auth/session").get_json()["authenticated"] is False


def test_session_bound_csrf_rejects_missing_bad_or_cross_session_tokens(
    sharing_app, mock_transport
):
    """CSRF validation enforces per-session token binding on all auth mutations."""
    client_a = sharing_app.test_client()
    client_b = sharing_app.test_client()

    # Missing CSRF rejected on request-link & verify
    assert client_a.post("/api/auth/request-link", json={"email": "a@example.com"}).status_code == 403
    csrf_a_pre = client_a.get("/api/auth/csrf").get_json()["csrf_token"]
    csrf_b_pre = client_b.get("/api/auth/csrf").get_json()["csrf_token"]

    client_a.post(
        "/api/auth/request-link",
        json={"email": "a@example.com"},
        headers={"X-CSRF-Token": csrf_a_pre},
    )
    tok_a, _ = _extract_token_and_code(mock_transport.sent_messages[-1].text_body)
    login_a = client_a.post(
        "/api/auth/verify",
        json={"token": tok_a},
        headers={"X-CSRF-Token": csrf_a_pre},
    )
    csrf_a = login_a.get_json()["csrf_token"]

    client_b.post(
        "/api/auth/request-link",
        json={"email": "b@example.com"},
        headers={"X-CSRF-Token": csrf_b_pre},
    )
    tok_b, _ = _extract_token_and_code(mock_transport.sent_messages[-1].text_body)
    login_b = client_b.post(
        "/api/auth/verify",
        json={"token": tok_b},
        headers={"X-CSRF-Token": csrf_b_pre},
    )
    csrf_b = login_b.get_json()["csrf_token"]

    assert csrf_a != csrf_b

    # Missing CSRF on logout returns 403 and keeps session A active
    assert client_a.post("/api/auth/logout").status_code == 403
    assert client_a.get("/api/auth/session").get_json()["authenticated"] is True

    # Cross-session CSRF (using B's CSRF token on A's session) is rejected
    assert (
        client_a.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_b}).status_code == 403
    )
    assert client_a.get("/api/auth/session").get_json()["authenticated"] is True

    # Pre-auth CSRF token no longer works after authenticating
    assert (
        client_a.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_a_pre}).status_code
        == 403
    )

    # Matching session-bound CSRF succeeds
    assert (
        client_a.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_a}).status_code == 200
    )


def test_email_validation_and_production_secret_guard(sharing_client, tmp_path):
    """Email header-injection/malformed addresses fail, and production requires strong secret."""
    csrf = sharing_client.get("/api/auth/csrf").get_json()["csrf_token"]
    for bad_email in [
        "",
        "not-an-email",
        "bad@localhost",
        "user\r\n@example.com",
        "user with spaces@example.com",
        "user@bad_domain.com",
    ]:
        res = sharing_client.post(
            "/api/auth/request-link",
            json={"email": bad_email},
            headers={"X-CSRF-Token": csrf},
        )
        assert res.status_code == 400
        assert res.get_json()["error"]["code"] == "VALIDATION_ERROR"

    with pytest.raises(RuntimeError):
        create_app(
            test_config={
                "CRYPTX_ENV": "production",
                "DATABASE_PATH": str(tmp_path / "prod_fail.db"),
                "SECRET_KEY": "",
            }
        )

    with pytest.raises(RuntimeError):
        create_app(
            test_config={
                "CRYPTX_ENV": "production",
                "DATABASE_PATH": str(tmp_path / "prod_fail_short.db"),
                "SECRET_KEY": "too-short-secret",
            }
        )


def test_production_secure_cookie_flag_enabled(tmp_path, fake_clock, mock_transport):
    """HTTPS / production deployment sets Secure flag on session cookies."""
    app = create_app(
        test_config={
            "TESTING": True,
            "CRYPTX_ENV": "production",
            "PUBLIC_BASE_URL": "https://cryptx.example.com",
            "DATABASE_PATH": str(tmp_path / "prod_cookies.db"),
            "SECRET_KEY": "prod-secret-key-with-more-than-thirty-two-chars",
            "SESSION_COOKIE_SECURE": True,
        },
        sharing_clock=fake_clock,
        transport_override=mock_transport,
    )
    client = app.test_client()
    csrf = client.get("/api/auth/csrf").get_json()["csrf_token"]
    client.post(
        "/api/auth/request-link",
        json={"email": "prod@example.com"},
        headers={"X-CSRF-Token": csrf},
    )
    tok, _ = _extract_token_and_code(mock_transport.sent_messages[-1].text_body)
    res = client.post(
        "/api/auth/verify",
        json={"token": tok},
        headers={"X-CSRF-Token": csrf},
    )
    set_cookies = [v for k, v in res.headers.items() if k.lower() == "set-cookie"]
    sess_cookie = [c for c in set_cookies if c.startswith("cryptx_session=")][0]
    assert "HttpOnly" in sess_cookie
    assert "SameSite=Lax" in sess_cookie
    assert "Secure" in sess_cookie


def test_periodic_interval_triggers_automatic_session_rotation(
    sharing_client, mock_transport, fake_clock
):
    """SESSION_ROTATE_INTERVAL_SECONDS triggers automatic session ID/cookie rotation."""
    csrf = sharing_client.get("/api/auth/csrf").get_json()["csrf_token"]
    sharing_client.post(
        "/api/auth/request-link",
        json={"email": "periodic@example.com"},
        headers={"X-CSRF-Token": csrf},
    )
    tok, _ = _extract_token_and_code(mock_transport.sent_messages[-1].text_body)
    login_res = sharing_client.post(
        "/api/auth/verify",
        json={"token": tok},
        headers={"X-CSRF-Token": csrf},
    )
    cookie_before = _extract_cookie_value(list(login_res.headers.items()), "cryptx_session")
    initial_state = sharing_client.get("/api/auth/session").get_json()
    session_id_1 = initial_state["session"]["id"]

    # Advance past default 900s rotation interval (still well under 1800s idle limit)
    fake_clock.advance(905)
    after_res = sharing_client.get("/api/auth/session")
    after_state = after_res.get_json()
    cookie_after = _extract_cookie_value(list(after_res.headers.items()), "cryptx_session")

    assert after_state["authenticated"] is True
    assert after_state["session"]["id"] != session_id_1
    assert cookie_after is not None and cookie_after != cookie_before
    assert after_state["csrf_token"] != initial_state["csrf_token"]

