"""Stage 7B tests for separated email transports, TLS enforcement, and outbox handling."""

from __future__ import annotations

import json
import os
import smtplib
import ssl

import pytest

from app import create_app
from sharing.db import DatabaseManager
from sharing.email_service import (
    DevOutboxEmailTransport,
    MockEmailTransport,
    OutgoingEmail,
    SmtpEmailTransport,
    TransactionalEmailDispatcher,
    UnconfiguredEmailTransport,
    build_email_transport,
)
from sharing.models import IdentityRepository
from sharing.validators import MailConfigurationError, MailDeliveryError


def test_transport_separation_defaults_to_unconfigured(tmp_path, fake_clock):
    """Blank SMTP settings select UnconfiguredEmailTransport and refuse false success."""
    transport = build_email_transport({}, instance_path=str(tmp_path), clock=fake_clock)
    assert isinstance(transport, UnconfiguredEmailTransport)

    db = DatabaseManager(str(tmp_path / "unconf.db"), clock=fake_clock)
    db.initialize()
    repo = IdentityRepository(db, clock=fake_clock)
    dispatcher = TransactionalEmailDispatcher(repo, transport)

    with pytest.raises(MailConfigurationError):
        dispatcher.send_auth_verification(
            "user@example.com",
            public_base_url="http://127.0.0.1:5000",
            ttl_seconds=900,
            max_attempts=5,
            hmac_secret=b"a" * 32,
        )

    with db.connection() as conn:
        outbox = conn.execute("SELECT * FROM email_outbox").fetchone()
        challenge = conn.execute("SELECT * FROM email_verification_challenges").fetchone()
    assert outbox["status"] == "failed"
    assert "MAIL_NOT_CONFIGURED" in outbox["last_error"]
    assert challenge["invalidated_reason"] == "delivery_failed"


def test_smtp_transport_requires_verified_tls_and_blocks_header_injection(monkeypatch):
    """SmtpEmailTransport requires TLS, uses ssl.create_default_context, and rejects CR/LF."""
    with pytest.raises(MailConfigurationError):
        SmtpEmailTransport(
            host="smtp.example.com",
            port=25,
            from_email="noreply@example.com",
            use_tls=False,
            use_ssl=False,
        )

    events: list[tuple[str, object]] = []

    class FakeSmtpServer:
        def __init__(self, host, port, timeout=10):
            events.append(("connect", (host, port, timeout)))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            events.append(("ehlo", None))

        def starttls(self, context=None):
            events.append(("starttls", context))

        def login(self, username, password):
            events.append(("login", (username, len(password))))

        def send_message(self, msg):
            events.append(("send_message", msg["To"]))

    monkeypatch.setattr(smtplib, "SMTP", FakeSmtpServer)

    smtp = SmtpEmailTransport(
        host="smtp.example.com",
        port=587,
        from_email="noreply@example.com",
        username="mailer",
        password="secret-password",
        use_tls=True,
    )
    res = smtp.send(
        OutgoingEmail(
            to_email="recipient@example.com",
            subject="CryptX Test",
            text_body="Hello",
        )
    )
    assert res.transport_name == "smtp"
    starttls_ctx = [val for name, val in events if name == "starttls"][0]
    assert isinstance(starttls_ctx, ssl.SSLContext)
    assert starttls_ctx.check_hostname is True
    assert starttls_ctx.verify_mode == ssl.CERT_REQUIRED
    assert ("send_message", "recipient@example.com") in events

    with pytest.raises(Exception):
        smtp.send(
            OutgoingEmail(
                to_email="victim@example.com",
                subject="Bad\r\nBcc: attacker@evil.test",
                text_body="Test",
            )
        )


def test_dev_outbox_strictly_prohibited_outside_local_dev(tmp_path, fake_clock):
    """DevOutboxEmailTransport rejects production, non-localhost hosts, or external URLs."""
    with pytest.raises(MailConfigurationError):
        DevOutboxEmailTransport.assert_permitted(
            {
                "CRYPTX_ENV": "production",
                "HOST": "127.0.0.1",
                "PUBLIC_BASE_URL": "http://127.0.0.1:5000",
            }
        )

    with pytest.raises(MailConfigurationError):
        DevOutboxEmailTransport.assert_permitted(
            {
                "CRYPTX_ENV": "development",
                "HOST": "0.0.0.0",
                "PUBLIC_BASE_URL": "http://127.0.0.1:5000",
            }
        )

    with pytest.raises(MailConfigurationError):
        DevOutboxEmailTransport.assert_permitted(
            {
                "CRYPTX_ENV": "development",
                "HOST": "127.0.0.1",
                "PUBLIC_BASE_URL": "https://cryptx.example.com",
            }
        )

    app = create_app(
        test_config={
            "TESTING": True,
            "CRYPTX_ENV": "development",
            "HOST": "127.0.0.1",
            "PUBLIC_BASE_URL": "http://127.0.0.1:5000",
            "DATABASE_PATH": str(tmp_path / "dev_box.db"),
            "DEV_LOCAL_MAILBOX": True,
            "DEV_MAILBOX_DIR": str(tmp_path / "dev_outbox"),
        },
        sharing_clock=fake_clock,
    )
    client = app.test_client()
    csrf = client.get("/api/auth/csrf").get_json()["csrf_token"]
    resp = client.post(
        "/api/auth/request-link",
        json={"email": "devuser@example.com"},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["delivery_mode"] == "dev_outbox"
    assert "no real email was sent" in body["message"].lower()

    files = os.listdir(tmp_path / "dev_outbox")
    assert len(files) == 1
    saved = json.loads((tmp_path / "dev_outbox" / files[0]).read_text(encoding="utf-8"))
    assert saved["to"] == "devuser@example.com"


def test_transactional_outbox_pending_failed_retry_and_delivered_states(tmp_path, fake_clock):
    """Outbox persists failed sends cleanly and retries by safely rotating challenge secrets."""
    db = DatabaseManager(str(tmp_path / "outbox_retry.db"), clock=fake_clock)
    db.initialize()
    repo = IdentityRepository(db, clock=fake_clock)
    transport = MockEmailTransport(clock=fake_clock)
    dispatcher = TransactionalEmailDispatcher(repo, transport)
    hmac_secret = b"secret-hmac-key-for-testing-outbox"

    # Simulated transient SMTP outage
    transport.queue_failure(smtplib.SMTPServerDisconnected("Temporary relay outage"))
    with pytest.raises(MailDeliveryError):
        dispatcher.send_auth_verification(
            "retryme@example.com",
            public_base_url="https://share.cryptx.test",
            ttl_seconds=900,
            max_attempts=5,
            hmac_secret=hmac_secret,
        )

    with db.connection() as conn:
        row = conn.execute("SELECT * FROM email_outbox").fetchone()
        assert row["status"] == "failed"
        assert row["attempts"] == 1
        assert row["next_retry_at"] is not None
        outbox_id = row["id"]
        first_challenge_id = row["challenge_id"]

    # Too early to retry before backoff elapsed
    assert (
        dispatcher.retry_outbox_entry(
            outbox_id,
            public_base_url="https://share.cryptx.test",
            ttl_seconds=900,
            max_attempts=5,
            hmac_secret=hmac_secret,
        )
        is None
    )

    # Advance past 60s retry backoff -> retry succeeds with a freshly rotated challenge hash
    fake_clock.advance(65)
    outcome = dispatcher.retry_outbox_entry(
        outbox_id,
        public_base_url="https://share.cryptx.test",
        ttl_seconds=900,
        max_attempts=5,
        hmac_secret=hmac_secret,
    )
    assert outcome is not None
    assert outcome.delivered is True
    assert outcome.outbox.status == "delivered"
    assert outcome.outbox.attempts == 2
    assert outcome.outbox.challenge_id != first_challenge_id
    assert len(transport.sent_messages) == 1

    # Verify DB contains hashes only — neither raw link token nor code appears anywhere in SQLite
    sent_body = transport.sent_messages[0].text_body
    token_line = [ln for ln in sent_body.splitlines() if "token=" in ln][0]
    raw_token = token_line.split("token=", 1)[1].strip()
    raw_code = sent_body.split("One-Time Verification Code:\n", 1)[1].splitlines()[0].strip()

    raw_db_bytes = (tmp_path / "outbox_retry.db").read_bytes()
    assert raw_token.encode("utf-8") not in raw_db_bytes
    assert raw_code.encode("utf-8") not in raw_db_bytes

    consumed = repo.consume_challenge_by_token(purpose="account_auth", raw_token=raw_token)
    assert consumed.target_email == "retryme@example.com"


def test_outbox_cancels_when_challenge_already_consumed_and_stops_at_max_attempts(
    tmp_path, fake_clock
):
    """Outbox retry cancels cleanly on consumed challenge and stops cleanly at max_attempts."""
    db = DatabaseManager(str(tmp_path / "outbox_limits.db"), clock=fake_clock)
    db.initialize()
    repo = IdentityRepository(db, clock=fake_clock)
    transport = MockEmailTransport(clock=fake_clock)
    dispatcher = TransactionalEmailDispatcher(repo, transport)
    hmac_secret = b"secret-hmac-key-for-testing-limits"

    # Simulate initial failure without invalidating so we can verify consumed-before-retry cancel
    challenge, outbox, raw_token, _ = repo.create_challenge_with_outbox(
        purpose="account_auth",
        target_email="cancel@example.com",
        email_type="auth_verification",
        subject="Verify",
        ttl_seconds=900,
        max_attempts=5,
        hmac_secret=hmac_secret,
        outbox_max_attempts=2,
    )
    repo.mark_outbox_failed(
        outbox.id,
        transport_name="mock",
        error_summary="Transient error",
        retry_backoff_seconds=30,
        invalidate_challenge=False,
    )
    repo.consume_challenge_by_token(purpose="account_auth", raw_token=raw_token)
    fake_clock.advance(40)
    assert (
        dispatcher.retry_outbox_entry(
            outbox.id,
            public_base_url="https://share.cryptx.test",
            ttl_seconds=900,
            max_attempts=5,
            hmac_secret=hmac_secret,
        )
        is None
    )
    assert repo.get_outbox_entry(outbox.id).status == "cancelled"

    # Now verify hard stop at max_attempts=2
    transport.queue_failure(smtplib.SMTPException("Attempt 1 failed"))
    transport.queue_failure(smtplib.SMTPException("Attempt 2 failed"))
    with pytest.raises(MailDeliveryError):
        dispatcher.send_auth_verification(
            "exhaust@example.com",
            public_base_url="https://share.cryptx.test",
            ttl_seconds=900,
            max_attempts=5,
            hmac_secret=hmac_secret,
        )
    with db.connection() as conn:
        out_id = conn.execute(
            "SELECT id FROM email_outbox WHERE recipient_email = 'exhaust@example.com'"
        ).fetchone()["id"]
    fake_clock.advance(70)
    with pytest.raises(MailDeliveryError):
        dispatcher.retry_outbox_entry(
            out_id,
            public_base_url="https://share.cryptx.test",
            ttl_seconds=900,
            max_attempts=5,
            hmac_secret=hmac_secret,
        )
    # 3rd attempt succeeds or exhausted? Default outbox max_attempts=3 allows 1 final try;
    # run 3rd try failing and verify 4th attempt is refused cleanly.
    transport.queue_failure(smtplib.SMTPException("Attempt 3 failed"))
    fake_clock.advance(70)
    with pytest.raises(MailDeliveryError):
        dispatcher.retry_outbox_entry(
            out_id,
            public_base_url="https://share.cryptx.test",
            ttl_seconds=900,
            max_attempts=5,
            hmac_secret=hmac_secret,
        )
    entry_after_3 = repo.get_outbox_entry(out_id)
    assert entry_after_3.attempts == 3
    assert entry_after_3.next_retry_at is None
    fake_clock.advance(70)
    assert (
        dispatcher.retry_outbox_entry(
            out_id,
            public_base_url="https://share.cryptx.test",
            ttl_seconds=900,
            max_attempts=5,
            hmac_secret=hmac_secret,
        )
        is None
    )

