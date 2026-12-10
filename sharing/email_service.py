"""Separated email transports and transactional outbox dispatcher for CryptX."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from email.message import EmailMessage
import json
import os
import smtplib
import ssl
from typing import Any, Callable, Sequence
from urllib.parse import urlparse
import uuid

from sharing.models import EmailOutboxEntry, IdentityRepository, ShareInvitation, ShareRepository
from sharing.validators import (
    MailConfigurationError,
    MailDeliveryError,
    assert_no_header_injection,
    epoch_to_utc_iso,
    normalize_email,
    now_epoch,
)


@dataclass(frozen=True)
class OutgoingEmail:
    """In-memory outbound email payload (never persisted with raw secrets in SQLite)."""

    to_email: str
    subject: str
    text_body: str


@dataclass(frozen=True)
class DeliveryResult:
    """Result returned by a transport after accepting a message."""

    transport_name: str
    message_id: str | None = None
    is_dev_mailbox: bool = False


@dataclass(frozen=True)
class SentMockEmail:
    """Captured in-memory message stored by MockEmailTransport for tests."""

    to_email: str
    subject: str
    text_body: str
    sent_at: str
    message_id: str


@dataclass(frozen=True)
class OutboxDispatchOutcome:
    """Outcome summary returned after transactional enqueue and delivery attempt."""

    outbox: EmailOutboxEntry
    delivered: bool
    is_dev_mailbox: bool


class EmailTransport(ABC):
    """Abstract transport interface isolating delivery mechanism from outbox logic."""

    mode_name: str

    @abstractmethod
    def send(self, message: OutgoingEmail) -> DeliveryResult:
        """Send or reject an outbound email message."""


class UnconfiguredEmailTransport(EmailTransport):
    """Default transport when neither SMTP nor opt-in dev mailbox is configured."""

    mode_name = "unconfigured"

    def send(self, message: OutgoingEmail) -> DeliveryResult:
        raise MailConfigurationError(
            "Email delivery is not configured on this server. Configure SMTP_* environment "
            "variables, or explicitly opt into local development mailbox mode where allowed."
        )


class MockEmailTransport(EmailTransport):
    """In-memory mock transport for deterministic unit and integration testing."""

    mode_name = "mock"

    def __init__(self, clock: Callable[[], float] = now_epoch) -> None:
        self.clock = clock
        self.sent_messages: list[SentMockEmail] = []
        self._failure_queue: list[Exception] = []

    def queue_failure(self, exc: Exception) -> None:
        """Schedule an exception to be raised on the next send() call."""
        self._failure_queue.append(exc)

    def send(self, message: OutgoingEmail) -> DeliveryResult:
        normalize_email(message.to_email)
        assert_no_header_injection(message.subject, "subject")

        if self._failure_queue:
            raise self._failure_queue.pop(0)

        msg_id = f"mock-{uuid.uuid4().hex}"
        self.sent_messages.append(
            SentMockEmail(
                to_email=message.to_email,
                subject=message.subject,
                text_body=message.text_body,
                sent_at=epoch_to_utc_iso(self.clock()),
                message_id=msg_id,
            )
        )
        return DeliveryResult(transport_name=self.mode_name, message_id=msg_id)


class DevOutboxEmailTransport(EmailTransport):
    """Explicitly opt-in local development file preview mailbox (prohibited in production)."""

    mode_name = "dev_outbox"

    def __init__(self, mailbox_dir: str, clock: Callable[[], float] = now_epoch) -> None:
        self.mailbox_dir = os.path.abspath(mailbox_dir)
        self.clock = clock

    @staticmethod
    def assert_permitted(config: dict[str, Any]) -> None:
        """Refuse local dev mailbox anywhere outside permitted local development."""
        cryptx_env = str(config.get("CRYPTX_ENV", "development")).strip().lower()
        host = str(config.get("HOST", "127.0.0.1")).strip().lower()
        base_url = str(config.get("PUBLIC_BASE_URL", "http://127.0.0.1:5000")).strip().lower()
        parsed = urlparse(base_url)
        allowed_hosts = {"127.0.0.1", "localhost"}

        if cryptx_env != "development":
            raise MailConfigurationError(
                "CRYPTX_DEV_LOCAL_MAILBOX is prohibited when CRYPTX_ENV is not development."
            )
        if host not in allowed_hosts:
            raise MailConfigurationError(
                "CRYPTX_DEV_LOCAL_MAILBOX is permitted only when bound to localhost."
            )
        if parsed.scheme != "http" or (parsed.hostname or "").lower() not in allowed_hosts:
            raise MailConfigurationError(
                "CRYPTX_DEV_LOCAL_MAILBOX is prohibited with external or HTTPS public URLs."
            )

    def send(self, message: OutgoingEmail) -> DeliveryResult:
        to_email = normalize_email(message.to_email)
        subject = assert_no_header_injection(message.subject, "subject")
        os.makedirs(self.mailbox_dir, exist_ok=True)

        msg_id = f"dev-{uuid.uuid4().hex}"
        now_iso = epoch_to_utc_iso(self.clock())
        filename = f"{now_iso.replace(':', '').replace('.', '')}_{msg_id}.json"
        target_path = os.path.join(self.mailbox_dir, filename)
        payload = {
            "message_id": msg_id,
            "notice": "LOCAL DEVELOPMENT MAILBOX ONLY - NO REAL EMAIL WAS SENT",
            "created_at": now_iso,
            "to": to_email,
            "subject": subject,
            "body": message.text_body,
        }
        with open(target_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)

        return DeliveryResult(
            transport_name=self.mode_name,
            message_id=msg_id,
            is_dev_mailbox=True,
        )


class SmtpEmailTransport(EmailTransport):
    """SMTP email transport enforcing verified TLS certificate and hostname checks."""

    mode_name = "smtp"

    def __init__(
        self,
        *,
        host: str,
        port: int,
        from_email: str,
        username: str = "",
        password: str = "",
        use_tls: bool = True,
        use_ssl: bool = False,
        timeout_seconds: int = 10,
    ) -> None:
        self.host = assert_no_header_injection(host.strip(), "SMTP_HOST")
        self.port = int(port)
        self.from_email = normalize_email(from_email)
        self.username = assert_no_header_injection(username, "SMTP_USERNAME") if username else ""
        self.password = password
        self.use_tls = bool(use_tls)
        self.use_ssl = bool(use_ssl or self.port == 465)
        self.timeout_seconds = max(1, int(timeout_seconds))

        if not self.host:
            raise MailConfigurationError("SMTP_HOST must be configured for SMTP delivery.")
        if not self.use_tls and not self.use_ssl:
            raise MailConfigurationError(
                "SMTP transport requires verified TLS (enable SMTP_USE_TLS or SMTP_USE_SSL)."
            )

    def send(self, message: OutgoingEmail) -> DeliveryResult:
        to_email = normalize_email(message.to_email)
        subject = assert_no_header_injection(message.subject, "subject")

        mime_msg = EmailMessage()
        mime_msg["From"] = self.from_email
        mime_msg["To"] = to_email
        mime_msg["Subject"] = subject
        msg_id = f"<{uuid.uuid4().hex}@cryptx.local>"
        mime_msg["Message-ID"] = msg_id
        mime_msg.set_content(message.text_body)

        tls_context = ssl.create_default_context()
        tls_context.check_hostname = True
        tls_context.verify_mode = ssl.CERT_REQUIRED

        try:
            if self.use_ssl:
                with smtplib.SMTP_SSL(
                    self.host,
                    self.port,
                    timeout=self.timeout_seconds,
                    context=tls_context,
                ) as server:
                    server.ehlo()
                    if self.username and self.password:
                        server.login(self.username, self.password)
                    server.send_message(mime_msg)
            else:
                with smtplib.SMTP(
                    self.host,
                    self.port,
                    timeout=self.timeout_seconds,
                ) as server:
                    server.ehlo()
                    server.starttls(context=tls_context)
                    server.ehlo()
                    if self.username and self.password:
                        server.login(self.username, self.password)
                    server.send_message(mime_msg)
        except (smtplib.SMTPException, ssl.SSLError, OSError, TimeoutError) as exc:
            raise MailDeliveryError(
                "Unable to deliver email through the configured SMTP server."
            ) from exc

        return DeliveryResult(transport_name=self.mode_name, message_id=msg_id)


def build_email_transport(
    config: dict[str, Any],
    *,
    instance_path: str,
    clock: Callable[[], float] = now_epoch,
) -> EmailTransport:
    """Select the configured email transport without conflating SMTP, mock, and dev outbox."""
    mode = str(config.get("MAIL_TRANSPORT", "")).strip().lower()
    smtp_host = str(config.get("SMTP_HOST", "")).strip()
    dev_mailbox_opt_in = bool(config.get("DEV_LOCAL_MAILBOX", False))

    if mode == "mock":
        return MockEmailTransport(clock=clock)

    if mode == "unconfigured":
        return UnconfiguredEmailTransport()

    if mode == "smtp" or (not mode and smtp_host):
        if not smtp_host:
            raise MailConfigurationError("SMTP_HOST is required when MAIL_TRANSPORT is smtp.")
        from_email = str(config.get("SMTP_FROM_EMAIL") or config.get("SMTP_USERNAME") or "").strip()
        if not from_email:
            raise MailConfigurationError("SMTP_FROM_EMAIL must be configured for SMTP delivery.")
        return SmtpEmailTransport(
            host=smtp_host,
            port=int(config.get("SMTP_PORT", 587)),
            from_email=from_email,
            username=str(config.get("SMTP_USERNAME", "")),
            password=str(config.get("SMTP_PASSWORD", "")),
            use_tls=bool(config.get("SMTP_USE_TLS", True)),
            use_ssl=bool(config.get("SMTP_USE_SSL", False)),
            timeout_seconds=int(config.get("SMTP_TIMEOUT_SECONDS", 10)),
        )

    if mode == "dev_outbox" or (not mode and dev_mailbox_opt_in):
        if not dev_mailbox_opt_in:
            raise MailConfigurationError(
                "CRYPTX_DEV_LOCAL_MAILBOX=1 must be set explicitly to enable dev outbox mode."
            )
        DevOutboxEmailTransport.assert_permitted(config)
        mailbox_dir = str(config.get("DEV_MAILBOX_DIR", "")).strip() or os.path.join(
            instance_path, "dev_outbox"
        )
        return DevOutboxEmailTransport(mailbox_dir=mailbox_dir, clock=clock)

    return UnconfiguredEmailTransport()


class TransactionalEmailDispatcher:
    """Coordinate durable outbox state transitions around challenge email delivery."""

    def __init__(self, repo: IdentityRepository, transport: EmailTransport) -> None:
        self.repo = repo
        self.transport = transport

    @staticmethod
    def _build_auth_email(
        *,
        recipient_email: str,
        public_base_url: str,
        raw_token: str,
        raw_code: str,
        ttl_seconds: int,
    ) -> OutgoingEmail:
        ttl_minutes = max(1, ttl_seconds // 60)
        verify_url = f"{public_base_url.rstrip('/')}/auth/verify?token={raw_token}"
        body = (
            "CryptX Account Verification\n"
            "===========================\n\n"
            "A request was made to verify this email address and sign in to CryptX.\n\n"
            f"Verification Link:\n{verify_url}\n\n"
            f"One-Time Verification Code:\n{raw_code}\n\n"
            f"This link and code expire in {ttl_minutes} minutes and can only be used once.\n"
            "If you did not request this verification, you can safely ignore this message.\n"
        )
        return OutgoingEmail(
            to_email=recipient_email,
            subject="CryptX — Verify your email address to sign in",
            text_body=body,
        )

    @staticmethod
    def build_recipient_verify_email(
        *,
        recipient_email: str,
        safe_filename: str,
        public_base_url: str,
        raw_token: str,
        raw_code: str,
        ttl_seconds: int,
    ) -> OutgoingEmail:
        """Build a recipient_verify email bound strictly to a shared document invitation."""
        ttl_minutes = max(1, ttl_seconds // 60)
        safe_name = assert_no_header_injection(safe_filename, "filename")
        verify_url = f"{public_base_url.rstrip('/')}/share/verify-challenge?token={raw_token}"
        body = (
            "CryptX Recipient Email Verification\n"
            "===================================\n\n"
            f"Confirm your email address to verify access to the shared document: {safe_name}\n\n"
            f"Verification Link:\n{verify_url}\n\n"
            f"One-Time Verification Code:\n{raw_code}\n\n"
            f"This challenge expires in {ttl_minutes} minutes, is bound strictly to this invitation, "
            "and can only be used once.\n"
            "You will also need the separate file password provided out-of-band by the sender.\n"
        )
        return OutgoingEmail(
            to_email=recipient_email,
            subject=f"CryptX — Confirm your email to access {safe_name}",
            text_body=body,
        )

    @staticmethod
    def build_share_invitation_email(
        *,
        recipient_email: str,
        sender_email: str,
        safe_filename: str,
        expires_at: str,
        allow_view: bool,
        allow_download: bool,
        public_base_url: str,
        raw_token: str,
    ) -> OutgoingEmail:
        """Build a Secure Share invitation email containing no file password."""
        safe_sender = normalize_email(sender_email)
        safe_name = assert_no_header_injection(safe_filename, "filename")
        share_url = f"{public_base_url.rstrip('/')}/share/{raw_token}"
        perms = []
        if allow_view:
            perms.append("View")
        if allow_download:
            perms.append("Download")
        perm_summary = ", ".join(perms) if perms else "None"

        body = (
            "CryptX Secure Share Invitation\n"
            "==============================\n\n"
            f"Sender: {safe_sender}\n"
            f"Document: {safe_name}\n"
            f"Permissions Granted: {perm_summary}\n"
            f"Expires (UTC): {expires_at}\n\n"
            f"Private Invitation Link:\n{share_url}\n\n"
            "Required Steps:\n"
            "1. Open the private CryptX link above.\n"
            "2. Verify your invited email address.\n"
            "3. Obtain the separate file password directly from the sender over another channel.\n\n"
            "SECURITY NOTICE: Treat this link as confidential and do not forward it to others.\n"
        )
        return OutgoingEmail(
            to_email=recipient_email,
            subject=f"CryptX Secure Share — {safe_sender} shared {safe_name}",
            text_body=body,
        )

    def send_recipient_verification(
        self,
        *,
        share_id: str,
        target_email: str,
        safe_filename: str,
        public_base_url: str,
        ttl_seconds: int,
        max_attempts: int,
        hmac_secret: bytes,
        rate_limit_scopes: Sequence[tuple[str, int, int]] = (),
    ) -> OutboxDispatchOutcome:
        """Persist a recipient_verify challenge + pending outbox row, then send verification email."""
        safe_name = assert_no_header_injection(safe_filename, "filename")
        subject = f"CryptX — Confirm your email to access {safe_name}"
        challenge, outbox, raw_token, raw_code = self.repo.create_challenge_with_outbox(
            purpose="recipient_verify",
            target_email=target_email,
            email_type="recipient_verification",
            subject=subject,
            ttl_seconds=ttl_seconds,
            max_attempts=max_attempts,
            hmac_secret=hmac_secret,
            rate_limit_scopes=rate_limit_scopes,
            share_id=share_id,
        )
        email_msg = self.build_recipient_verify_email(
            recipient_email=challenge.target_email,
            safe_filename=safe_name,
            public_base_url=public_base_url,
            raw_token=raw_token,
            raw_code=raw_code,
            ttl_seconds=ttl_seconds,
        )
        return self._deliver_outbox_message(
            outbox_id=outbox.id,
            challenge_id=challenge.id,
            email_msg=email_msg,
        )

    def dispatch_share_invitation(
        self,
        share_repo: ShareRepository,
        *,
        invitation: ShareInvitation,
        outbox: EmailOutboxEntry,
        sender_email: str,
        safe_filename: str,
        public_base_url: str,
        raw_token: str,
    ) -> tuple[ShareInvitation, bool, str | None, bool]:
        """Deliver an already-committed invitation outbox item and record honest state."""
        email_msg = self.build_share_invitation_email(
            recipient_email=invitation.recipient_email,
            sender_email=sender_email,
            safe_filename=safe_filename,
            expires_at=invitation.expires_at,
            allow_view=invitation.allow_view,
            allow_download=invitation.allow_download,
            public_base_url=public_base_url,
            raw_token=raw_token,
        )
        try:
            result = self.transport.send(email_msg)
        except MailConfigurationError as exc:
            updated = share_repo.mark_invitation_delivery_failed(
                invitation_id=invitation.id,
                outbox_id=outbox.id,
                file_id=invitation.file_id,
                recipient_email=invitation.recipient_email,
                transport_name=self.transport.mode_name,
                error_summary=f"{exc.code}: transport not configured",
            )
            return updated, False, exc.code, False
        except MailDeliveryError as exc:
            updated = share_repo.mark_invitation_delivery_failed(
                invitation_id=invitation.id,
                outbox_id=outbox.id,
                file_id=invitation.file_id,
                recipient_email=invitation.recipient_email,
                transport_name=self.transport.mode_name,
                error_summary=exc.user_message,
            )
            return updated, False, exc.code, False
        except Exception as exc:
            updated = share_repo.mark_invitation_delivery_failed(
                invitation_id=invitation.id,
                outbox_id=outbox.id,
                file_id=invitation.file_id,
                recipient_email=invitation.recipient_email,
                transport_name=self.transport.mode_name,
                error_summary=type(exc).__name__,
            )
            return updated, False, "EMAIL_DELIVERY_FAILED", False

        updated = share_repo.mark_invitation_delivery_succeeded(
            invitation_id=invitation.id,
            outbox_id=outbox.id,
            transport_name=result.transport_name,
            message_id=result.message_id,
        )
        return updated, True, None, result.is_dev_mailbox

    def send_auth_verification(
        self,
        target_email: str,
        *,
        public_base_url: str,
        ttl_seconds: int,
        max_attempts: int,
        hmac_secret: bytes,
        rate_limit_scopes: Sequence[tuple[str, int, int]] = (),
    ) -> OutboxDispatchOutcome:
        """Persist challenge/outbox pending state cleanly, then attempt delivery once."""
        subject = "CryptX — Verify your email address to sign in"
        challenge, outbox, raw_token, raw_code = self.repo.create_challenge_with_outbox(
            purpose="account_auth",
            target_email=target_email,
            email_type="auth_verification",
            subject=subject,
            ttl_seconds=ttl_seconds,
            max_attempts=max_attempts,
            hmac_secret=hmac_secret,
            rate_limit_scopes=rate_limit_scopes,
        )
        email_msg = self._build_auth_email(
            recipient_email=challenge.target_email,
            public_base_url=public_base_url,
            raw_token=raw_token,
            raw_code=raw_code,
            ttl_seconds=ttl_seconds,
        )
        return self._deliver_outbox_message(
            outbox_id=outbox.id,
            challenge_id=challenge.id,
            email_msg=email_msg,
        )

    def retry_outbox_entry(
        self,
        outbox_id: str,
        *,
        public_base_url: str,
        ttl_seconds: int,
        max_attempts: int,
        hmac_secret: bytes,
    ) -> OutboxDispatchOutcome | None:
        """Retry failed outbox delivery by minting a fresh challenge secret atomically."""
        prepared = self.repo.prepare_outbox_retry(
            outbox_id,
            ttl_seconds=ttl_seconds,
            max_attempts=max_attempts,
            hmac_secret=hmac_secret,
        )
        if prepared is None:
            return None

        outbox, challenge, raw_token, raw_code = prepared
        email_msg = self._build_auth_email(
            recipient_email=challenge.target_email,
            public_base_url=public_base_url,
            raw_token=raw_token,
            raw_code=raw_code,
            ttl_seconds=ttl_seconds,
        )
        return self._deliver_outbox_message(
            outbox_id=outbox.id,
            challenge_id=challenge.id,
            email_msg=email_msg,
        )

    def _deliver_outbox_message(
        self,
        *,
        outbox_id: str,
        challenge_id: str,
        email_msg: OutgoingEmail,
    ) -> OutboxDispatchOutcome:
        try:
            result = self.transport.send(email_msg)
        except MailConfigurationError as exc:
            self.repo.mark_outbox_failed(
                outbox_id,
                transport_name=self.transport.mode_name,
                error_summary=f"{exc.code}: transport not configured",
                invalidate_challenge=True,
            )
            raise
        except MailDeliveryError as exc:
            self.repo.mark_outbox_failed(
                outbox_id,
                transport_name=self.transport.mode_name,
                error_summary=exc.user_message,
                invalidate_challenge=True,
            )
            raise
        except Exception as exc:
            self.repo.mark_outbox_failed(
                outbox_id,
                transport_name=self.transport.mode_name,
                error_summary=type(exc).__name__,
                invalidate_challenge=True,
            )
            raise MailDeliveryError(
                "Unable to deliver verification email at this time. Please try again later."
            ) from exc

        updated = self.repo.mark_outbox_delivered(
            outbox_id,
            transport_name=result.transport_name,
            message_id=result.message_id,
        )
        return OutboxDispatchOutcome(
            outbox=updated,
            delivered=True,
            is_dev_mailbox=result.is_dev_mailbox,
        )
