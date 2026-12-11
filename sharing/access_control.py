"""Authoritative access control, invitation orchestration, and Stage 7D password gate."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, BinaryIO, Callable, Sequence

from flask import Flask, Response, g, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from crypto import MAX_PACKAGE_BYTES, MAX_PLAINTEXT_BYTES, decrypt_package, sanitize_filename
from crypto.validators import CryptXError, DecryptionFailedError, FileTooLargeError
from sharing.email_service import EmailTransport, TransactionalEmailDispatcher
from sharing.models import (
    IdentityRepository,
    OwnerFileSummary,
    PaginatedResult,
    RecipientAccessGrant,
    ShareInvitation,
    ShareRepository,
    StoredFile,
    User,
    UserSession,
)
from sharing.storage import PrivateFileStoreService, StorageBackend
from sharing.validators import (
    AccessDeniedError,
    AuthenticationRequiredError,
    InlinePreviewUnsupportedError,
    InvitationUnavailableError,
    MailConfigurationError,
    PasswordVerificationRequiredError,
    SharingValidationError,
    StorageError,
    epoch_to_utc_iso,
    has_pdf_signature,
    is_pdf_filename,
    normalize_email,
    normalize_verification_code,
    now_epoch,
    parse_recipient_emails,
    resolve_expiry_timestamp,
    utc_iso_to_epoch,
    validate_opaque_token_input,
    normalize_boolean_flag,
)


SHARE_CONTEXT_COOKIE = "cryptx_share_ctx"
RECIPIENT_GRANT_COOKIE = "cryptx_recipient_grant"
SHARE_CONTEXT_MAX_AGE_SECONDS = 3600


@dataclass(frozen=True)
class EvaluatedShareContext:
    """Revalidated server-side authorization bundle for a single recipient invitation."""

    invitation: ShareInvitation
    stored_file: StoredFile
    owner: User
    grant: RecipientAccessGrant | None
    email_verified: bool
    password_unlocked: bool


@dataclass(frozen=True)
class RecipientDeliveryOutcome:
    """Honest per-recipient outcome from invitation dispatch."""

    invitation: ShareInvitation
    delivered: bool
    error_code: str | None
    is_dev_mailbox: bool
    invitation_url: str | None


@dataclass(frozen=True)
class ShareBatchResult:
    """Result returned when creating shares or adding recipients."""

    stored_file: StoredFile
    outcomes: list[RecipientDeliveryOutcome]
    all_delivered: bool
    first_error_code: str | None


class ShareService:
    """Server-side coordinator for share creation, recipient verification, and access guards."""

    def __init__(
        self,
        *,
        app: Flask,
        identity_repo: IdentityRepository,
        share_repo: ShareRepository,
        file_service: PrivateFileStoreService,
        storage: StorageBackend,
        transport: EmailTransport,
        secret_key: bytes,
        clock: Callable[[], float] = now_epoch,
    ) -> None:
        self.app = app
        self.identity_repo = identity_repo
        self.share_repo = share_repo
        self.file_service = file_service
        self.storage = storage
        self.transport = transport
        self.dispatcher = TransactionalEmailDispatcher(identity_repo, transport)
        self.secret_key = secret_key
        self.clock = clock
        self._ctx_serializer = URLSafeTimedSerializer(
            secret_key,
            salt="cryptx-share-context-v1",
        )

    def _cookie_secure(self) -> bool:
        return bool(self.app.config.get("SESSION_COOKIE_SECURE", False)) or bool(
            request.is_secure
        )

    def _public_base_url(self) -> str:
        return str(self.app.config.get("PUBLIC_BASE_URL", "http://127.0.0.1:5000")).rstrip("/")

    def sign_share_context(self, share_id: str) -> str:
        """Create an integrity-protected cookie token holding only an opaque share UUID."""
        return self._ctx_serializer.dumps({"sid": share_id})

    def read_share_context_id(self) -> str | None:
        """Extract opaque share_id from cryptx_share_ctx cookie if valid and unexpired."""
        raw = request.cookies.get(SHARE_CONTEXT_COOKIE, "").strip()
        if not raw:
            return None
        try:
            payload = self._ctx_serializer.loads(raw, max_age=SHARE_CONTEXT_MAX_AGE_SECONDS)
        except (BadSignature, SignatureExpired):
            return None
        if not isinstance(payload, dict):
            return None
        share_id = payload.get("sid")
        return share_id if isinstance(share_id, str) and share_id else None

    def set_share_context_cookie(self, response: Response, share_id: str) -> None:
        """Bind visitor browser cleanly to resolved invitation context without raw token."""
        response.set_cookie(
            key=SHARE_CONTEXT_COOKIE,
            value=self.sign_share_context(share_id),
            max_age=SHARE_CONTEXT_MAX_AGE_SECONDS,
            httponly=True,
            samesite="Lax",
            secure=self._cookie_secure(),
            path="/",
        )

    def clear_share_context_cookie(self, response: Response) -> None:
        """Remove share context cookie cleanly."""
        response.delete_cookie(
            key=SHARE_CONTEXT_COOKIE,
            path="/",
            httponly=True,
            samesite="Lax",
            secure=self._cookie_secure(),
        )

    def set_recipient_grant_cookie(
        self,
        response: Response,
        raw_grant_token: str,
        *,
        max_age_seconds: int,
    ) -> None:
        """Store random grant secret in HttpOnly cookie while DB keeps SHA-256 hash only."""
        response.set_cookie(
            key=RECIPIENT_GRANT_COOKIE,
            value=raw_grant_token,
            max_age=max(60, int(max_age_seconds)),
            httponly=True,
            samesite="Lax",
            secure=self._cookie_secure(),
            path="/",
        )

    def clear_recipient_grant_cookie(self, response: Response) -> None:
        """Remove recipient access grant cookie cleanly."""
        response.delete_cookie(
            key=RECIPIENT_GRANT_COOKIE,
            path="/",
            httponly=True,
            samesite="Lax",
            secure=self._cookie_secure(),
        )

    def _require_verified_owner(self) -> tuple[User, UserSession]:
        user: User | None = getattr(g, "current_user", None)
        session: UserSession | None = getattr(g, "current_session", None)
        if (
            user is None
            or session is None
            or user.account_status != "active"
            or not user.email_verified
        ):
            raise AuthenticationRequiredError(
                "Sign in with a verified email address to share files."
            )
        return user, session

    def _validate_share_policy_inputs(
        self,
        *,
        raw_recipients: str | Sequence[str] | None,
        expiry_option: str | None,
        custom_expires_at: str | None,
        raw_allow_view: object,
        raw_allow_download: object,
    ) -> tuple[list[str], str, bool, bool]:
        recipients = parse_recipient_emails(
            raw_recipients,
            max_recipients=int(self.app.config.get("MAX_RECIPIENTS_PER_SHARE", 20)),
        )
        expires_at = resolve_expiry_timestamp(
            expiry_option,
            custom_expires_at=custom_expires_at,
            max_expiry_days=int(self.app.config.get("MAX_SHARE_EXPIRY_DAYS", 90)),
            clock=self.clock,
        )
        allow_view = normalize_boolean_flag(raw_allow_view, field_name="allow_view", default=True)
        allow_download = normalize_boolean_flag(
            raw_allow_download, field_name="allow_download", default=False
        )
        if not allow_view and not allow_download:
            raise SharingValidationError(
                "Grant at least View or Download permission for invited recipients."
            )
        return recipients, expires_at, allow_view, allow_download

    def _dispatch_batch(
        self,
        *,
        owner_email: str,
        stored_file: StoredFile,
        created_bundles,
    ) -> ShareBatchResult:
        base_url = self._public_base_url()
        outcomes: list[RecipientDeliveryOutcome] = []
        all_delivered = True
        first_error: str | None = None

        for bundle in created_bundles:
            updated_inv, ok, err_code, is_dev = self.dispatcher.dispatch_share_invitation(
                self.share_repo,
                invitation=bundle.invitation,
                outbox=bundle.outbox,
                sender_email=owner_email,
                safe_filename=stored_file.original_filename,
                public_base_url=base_url,
                raw_token=bundle.raw_token,
            )
            if not ok:
                all_delivered = False
                if first_error is None:
                    first_error = err_code or "EMAIL_DELIVERY_FAILED"
            outcomes.append(
                RecipientDeliveryOutcome(
                    invitation=updated_inv,
                    delivered=ok,
                    error_code=err_code,
                    is_dev_mailbox=is_dev,
                    invitation_url=f"{base_url}/share/{bundle.raw_token}" if ok else None,
                )
            )

        return ShareBatchResult(
            stored_file=stored_file,
            outcomes=outcomes,
            all_delivered=all_delivered,
            first_error_code=first_error,
        )

    def create_share_from_upload(
        self,
        *,
        stream: BinaryIO,
        filename: str,
        media_type: str | None,
        password: str,
        raw_recipients: str | Sequence[str] | None,
        expiry_option: str | None,
        custom_expires_at: str | None,
        allow_view: object,
        allow_download: object,
        close_stream: bool = True,
    ) -> ShareBatchResult:
        """Encrypt uploaded file privately, persist invitations, and dispatch emails honestly."""
        owner, _session = self._require_verified_owner()
        try:
            recipients, expires_at, can_view, can_download = self._validate_share_policy_inputs(
                raw_recipients=raw_recipients,
                expiry_option=expiry_option,
                custom_expires_at=custom_expires_at,
                raw_allow_view=allow_view,
                raw_allow_download=allow_download,
            )

            window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
            limit = int(self.app.config.get("SHARE_RATE_LIMIT_MAX", 20))
            self.identity_repo.check_and_record_rate_limit(
                ((f"share_create:{owner.id}", limit, window),)
            )
        except Exception:
            if close_stream and hasattr(stream, "close"):
                stream.close()
            raise

        stored_file = self.file_service.store_encrypted_upload(
            owner_id=owner.id,
            stream=stream,
            filename=filename,
            password=password,
            media_type=media_type,
            close_stream=close_stream,
        )

        try:
            created = self.share_repo.create_invitations_with_outbox(
                file_id=stored_file.id,
                owner_id=owner.id,
                recipient_emails=recipients,
                allow_view=can_view,
                allow_download=can_download,
                expires_at=expires_at,
                subject=f"CryptX Secure Share — {owner.email} shared {stored_file.original_filename}",
            )
        except Exception:
            try:
                self.file_service.delete_owned_file(file_id=stored_file.id, owner_id=owner.id)
            except Exception:
                pass
            raise

        return self._dispatch_batch(
            owner_email=owner.email,
            stored_file=stored_file,
            created_bundles=created,
        )

    def add_recipients_to_owned_file(
        self,
        *,
        file_id: str,
        raw_recipients: str | Sequence[str] | None,
        expiry_option: str | None,
        custom_expires_at: str | None,
        allow_view: object,
        allow_download: object,
    ) -> ShareBatchResult:
        """Add recipient invitations to an existing owned active stored file."""
        owner, _session = self._require_verified_owner()
        stored_file = self.file_service.repo.require_owned_active_file(
            file_id=file_id,
            owner_id=owner.id,
        )
        recipients, expires_at, can_view, can_download = self._validate_share_policy_inputs(
            raw_recipients=raw_recipients,
            expiry_option=expiry_option,
            custom_expires_at=custom_expires_at,
            raw_allow_view=allow_view,
            raw_allow_download=allow_download,
        )

        window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        limit = int(self.app.config.get("SHARE_RATE_LIMIT_MAX", 20))
        self.identity_repo.check_and_record_rate_limit(
            ((f"share_add:{owner.id}", limit, window),)
        )

        created = self.share_repo.create_invitations_with_outbox(
            file_id=stored_file.id,
            owner_id=owner.id,
            recipient_emails=recipients,
            allow_view=can_view,
            allow_download=can_download,
            expires_at=expires_at,
            subject=f"CryptX Secure Share — {owner.email} shared {stored_file.original_filename}",
        )
        return self._dispatch_batch(
            owner_email=owner.email,
            stored_file=stored_file,
            created_bundles=created,
        )

    def reissue_recipient_invitation(
        self,
        *,
        file_id: str,
        invitation_id: str,
    ) -> RecipientDeliveryOutcome:
        """Rotate invitation token hash, invalidate obsolete grants/tokens, and resend email."""
        owner, _session = self._require_verified_owner()
        stored_file = self.file_service.repo.require_owned_active_file(
            file_id=file_id,
            owner_id=owner.id,
        )
        window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        limit = int(self.app.config.get("SHARE_RATE_LIMIT_MAX", 20))
        self.identity_repo.check_and_record_rate_limit(
            ((f"share_reissue:{owner.id}", limit, window),)
        )

        reissued = self.share_repo.reissue_invitation_with_outbox(
            invitation_id=invitation_id,
            file_id=file_id,
            owner_id=owner.id,
            subject=f"CryptX Secure Share — {owner.email} shared {stored_file.original_filename}",
        )
        batch = self._dispatch_batch(
            owner_email=owner.email,
            stored_file=stored_file,
            created_bundles=(reissued,),
        )
        return batch.outcomes[0]

    def revoke_recipient_invitation(
        self,
        *,
        file_id: str,
        invitation_id: str,
    ) -> ShareInvitation:
        """Revoke one recipient's invitation and active grants independently."""
        owner, _session = self._require_verified_owner()
        return self.share_repo.revoke_recipient_invitation(
            file_id=file_id,
            invitation_id=invitation_id,
            owner_id=owner.id,
        )

    def resolve_invitation_from_raw_token(self, raw_token: str) -> ShareInvitation:
        """Exchange raw URL token cleanly for active unrevoked invitation metadata or fail generically."""
        try:
            cleaned = validate_opaque_token_input(raw_token)
        except CryptXError as exc:
            raise InvitationUnavailableError() from exc

        inv = self.share_repo.get_invitation_by_token(cleaned)
        if inv is None:
            raise InvitationUnavailableError()

        ctx = self.evaluate_share_access(share_id=inv.id, require_verified_grant=False)
        return ctx.invitation

    def evaluate_share_access(
        self,
        *,
        share_id: str | None = None,
        require_verified_grant: bool = False,
        require_password_unlocked: bool = False,
        require_permission: str | None = None,
    ) -> EvaluatedShareContext:
        """
        Enforce all 8 server-side authorization invariants on every request:
        1. Valid invitation reference (context cookie or explicit share_id).
        2. Not revoked and not failed-delivery.
        3. Server UTC time < invitation expiry.
        4. Current browser session (if presented/bound) is valid and active.
        5. Recipient email verified grant exists and is unexpired (if required).
        6. Stored file exists, is active, and encrypted package object exists on disk.
        7. Short-lived file password verification unlock is active (if required).
        8. Requested capability permission ('view' or 'download') is enabled.
        """
        target_share_id = share_id or self.read_share_context_id()
        if not target_share_id:
            raise InvitationUnavailableError()

        bundle = self.share_repo.get_invitation_bundle(target_share_id)
        if bundle is None:
            raise InvitationUnavailableError()
        inv, stored_file, owner = bundle

        now_ts = self.clock()
        inv_expired = now_ts >= utc_iso_to_epoch(inv.expires_at)
        is_inv_revoked = inv.revoked_at is not None or inv.invitation_status == "revoked"
        is_inv_dead = (
            inv_expired
            or is_inv_revoked
            or inv.invitation_status in {"expired", "delivery_failed"}
        )
        object_exists = self.storage.exists(stored_file.encrypted_storage_key)
        is_file_dead = (
            stored_file.storage_status != "active"
            or stored_file.deleted_at is not None
            or not object_exists
        )
        current_user: User | None = getattr(g, "current_user", None)
        current_session: UserSession | None = getattr(g, "current_session", None)
        actor_email = current_user.email if current_user is not None else inv.recipient_email

        if is_inv_dead or is_file_dead:
            if require_verified_grant or require_password_unlocked or require_permission is not None:
                if is_inv_revoked:
                    reason_code = "INVITATION_REVOKED"
                elif inv_expired or inv.invitation_status == "expired":
                    reason_code = "INVITATION_EXPIRED"
                elif not object_exists:
                    reason_code = "STORAGE_OBJECT_MISSING"
                elif stored_file.storage_status != "active" or stored_file.deleted_at is not None:
                    reason_code = "FILE_INACTIVE"
                else:
                    reason_code = "INVITATION_UNAVAILABLE"
                self.share_repo.record_access_event(
                    share_id=inv.id,
                    file_id=stored_file.id,
                    actor_email=actor_email,
                    event_type="ACCESS_DENIED",
                    outcome="failure",
                    reason_code=reason_code,
                )
            raise InvitationUnavailableError()

        has_invalid_session = bool(getattr(g, "clear_invalid_session_cookie", False))
        raw_grant_token = request.cookies.get(RECIPIENT_GRANT_COOKIE, "").strip()
        grant = (
            self.share_repo.resolve_recipient_grant(
                raw_grant_token,
                expected_share_id=inv.id,
            )
            if (raw_grant_token and not has_invalid_session)
            else None
        )

        if has_invalid_session and require_verified_grant:
            self.share_repo.record_access_event(
                share_id=inv.id,
                file_id=stored_file.id,
                actor_email=None,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="INVALID_OR_REVOKED_SESSION",
            )
            raise AccessDeniedError(
                "Your session is invalid or has been revoked. Please sign in and verify access again."
            )

        if grant is not None:
            if grant.file_id != stored_file.id or grant.recipient_email != inv.recipient_email:
                grant = None
            elif grant.auth_session_id is not None:
                if (
                    current_session is None
                    or current_user is None
                    or current_session.id != grant.auth_session_id
                    or current_user.email != inv.recipient_email
                    or current_user.account_status != "active"
                    or not current_user.email_verified
                ):
                    grant = None
            elif current_user is not None and (
                current_user.email != inv.recipient_email or current_user.account_status != "active"
            ):
                # Never let a different signed-in browser user use another recipient's grant cookie.
                grant = None

        if require_verified_grant and grant is None:
            self.share_repo.record_access_event(
                share_id=inv.id,
                file_id=stored_file.id,
                actor_email=current_user.email if current_user is not None else None,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="RECIPIENT_VERIFICATION_REQUIRED",
            )
            raise AccessDeniedError("Verify the invited recipient email address before proceeding.")

        pw_unlocked = False
        if grant is not None and grant.password_unlock_expires_at is not None:
            pw_unlocked = now_ts < utc_iso_to_epoch(grant.password_unlock_expires_at)

        if require_password_unlocked and not pw_unlocked:
            self.share_repo.record_access_event(
                share_id=inv.id,
                file_id=stored_file.id,
                actor_email=grant.recipient_email if grant is not None else actor_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="PASSWORD_VERIFICATION_REQUIRED",
            )
            raise PasswordVerificationRequiredError()

        if require_permission == "view" and not inv.allow_view:
            self.share_repo.record_access_event(
                share_id=inv.id,
                file_id=stored_file.id,
                actor_email=grant.recipient_email if grant is not None else actor_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="VIEW_DISABLED",
            )
            raise AccessDeniedError("Viewing is disabled for this shared document.")

        if require_permission == "download" and not inv.allow_download:
            self.share_repo.record_access_event(
                share_id=inv.id,
                file_id=stored_file.id,
                actor_email=grant.recipient_email if grant is not None else actor_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="DOWNLOAD_DISABLED",
            )
            raise AccessDeniedError("Downloading is disabled for this shared document.")

        return EvaluatedShareContext(
            invitation=inv,
            stored_file=stored_file,
            owner=owner,
            grant=grant,
            email_verified=grant is not None,
            password_unlocked=pw_unlocked,
        )

    def request_recipient_verification(
        self,
        *,
        raw_email: str | None,
        share_id: str | None = None,
    ) -> tuple[bool, bool]:
        """
        Validate active invitation and rate limits, then send recipient_verify challenge ONLY if email matches.

        Returns (sent_via_dev_mailbox, email_matched) — callers must return an enumeration-resistant
        generic response regardless of email_matched.
        """
        ctx = self.evaluate_share_access(share_id=share_id, require_verified_grant=False)
        candidate_email = normalize_email(raw_email)

        window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        email_limit = int(self.app.config.get("AUTH_RATE_LIMIT_MAX", 5))
        ip_limit = int(self.app.config.get("AUTH_IP_RATE_LIMIT_MAX", 20))
        client_ip = (request.remote_addr or "unknown").strip()[:64]
        self.identity_repo.check_and_record_rate_limit(
            (
                (f"recv_verify_share:{ctx.invitation.id}", email_limit, window),
                (f"recv_verify_ip:{client_ip}", ip_limit, window),
            )
        )

        # Enforce transport availability BEFORE email-match branching to prevent probing via 503 vs 200.
        if self.transport.mode_name == "unconfigured":
            raise MailConfigurationError()

        if candidate_email != ctx.invitation.recipient_email:
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=None,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="RECIPIENT_EMAIL_MISMATCH",
            )
            return False, False

        outcome = self.dispatcher.send_recipient_verification(
            share_id=ctx.invitation.id,
            target_email=ctx.invitation.recipient_email,
            safe_filename=ctx.stored_file.original_filename,
            public_base_url=self._public_base_url(),
            ttl_seconds=int(self.app.config.get("CHALLENGE_TTL_SECONDS", 900)),
            max_attempts=int(self.app.config.get("CHALLENGE_MAX_ATTEMPTS", 5)),
            hmac_secret=self.secret_key,
        )
        return outcome.is_dev_mailbox, True

    def verify_recipient_challenge(
        self,
        *,
        raw_token: str | None = None,
        raw_email: str | None = None,
        raw_code: str | None = None,
        share_id: str | None = None,
    ) -> tuple[EvaluatedShareContext, str]:
        """Verify recipient_verify token or code strictly bound to share_id and recipient email."""
        ctx = self.evaluate_share_access(share_id=share_id, require_verified_grant=False)
        current_user: User | None = getattr(g, "current_user", None)
        current_session: UserSession | None = getattr(g, "current_session", None)
        if current_user is not None and current_user.email != ctx.invitation.recipient_email:
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=current_user.email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="SIGNED_IN_ACCOUNT_MISMATCH",
            )
            raise AccessDeniedError(
                "Signed-in account does not match the invited recipient for this link."
            )

        if raw_token is not None and raw_token.strip():
            window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
            ip_limit = int(self.app.config.get("AUTH_IP_RATE_LIMIT_MAX", 20))
            client_ip = (request.remote_addr or "unknown").strip()[:64]
            self.identity_repo.check_and_record_rate_limit(
                ((f"recv_verify_submit_ip:{client_ip}", ip_limit, window),)
            )
            token = validate_opaque_token_input(raw_token)
            challenge = self.identity_repo.consume_challenge_by_token(
                purpose="recipient_verify",
                raw_token=token,
                share_id=ctx.invitation.id,
                expected_email=ctx.invitation.recipient_email,
            )
        elif raw_email is not None and raw_code is not None:
            window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
            ip_limit = int(self.app.config.get("AUTH_IP_RATE_LIMIT_MAX", 20))
            client_ip = (request.remote_addr or "unknown").strip()[:64]
            self.identity_repo.check_and_record_rate_limit(
                ((f"recv_verify_submit_ip:{client_ip}", ip_limit, window),)
            )
            email = normalize_email(raw_email)
            if email != ctx.invitation.recipient_email:
                raise AccessDeniedError("Invalid or expired verification credentials.")
            code = normalize_verification_code(raw_code)
            challenge = self.identity_repo.consume_challenge_by_code(
                purpose="recipient_verify",
                target_email=email,
                raw_code=code,
                hmac_secret=self.secret_key,
                share_id=ctx.invitation.id,
            )
        else:
            raise SharingValidationError(
                "Provide either a verification token or your invited email and confirmation code."
            )

        session_id = (
            current_session.id
            if (current_session is not None and current_user is not None and current_user.email == challenge.target_email)
            else None
        )
        inv, grant, raw_grant_token = self.share_repo.mark_verified_and_create_grant(
            share_id=ctx.invitation.id,
            file_id=ctx.stored_file.id,
            recipient_email=ctx.invitation.recipient_email,
            auth_session_id=session_id,
            grant_ttl_seconds=int(self.app.config.get("RECIPIENT_GRANT_TTL_SECONDS", 3600)),
        )
        updated_ctx = EvaluatedShareContext(
            invitation=inv,
            stored_file=ctx.stored_file,
            owner=ctx.owner,
            grant=grant,
            email_verified=True,
            password_unlocked=False,
        )
        return updated_ctx, raw_grant_token

    def verify_with_signed_in_account(
        self,
        *,
        share_id: str | None = None,
    ) -> tuple[EvaluatedShareContext, str]:
        """Allow an active verified signed-in user to accept ONLY an invitation matching their email."""
        current_user, current_session = self._require_verified_owner()
        ctx = self.evaluate_share_access(share_id=share_id, require_verified_grant=False)

        if current_user.email != ctx.invitation.recipient_email:
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=current_user.email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="SIGNED_IN_ACCOUNT_MISMATCH",
            )
            raise AccessDeniedError(
                "Your signed-in email does not match the recipient invited to this document."
            )

        inv, grant, raw_grant_token = self.share_repo.mark_verified_and_create_grant(
            share_id=ctx.invitation.id,
            file_id=ctx.stored_file.id,
            recipient_email=ctx.invitation.recipient_email,
            auth_session_id=current_session.id,
            grant_ttl_seconds=int(self.app.config.get("RECIPIENT_GRANT_TTL_SECONDS", 3600)),
        )
        updated_ctx = EvaluatedShareContext(
            invitation=inv,
            stored_file=ctx.stored_file,
            owner=ctx.owner,
            grant=grant,
            email_verified=True,
            password_unlocked=False,
        )
        return updated_ctx, raw_grant_token

    def verify_file_password(
        self,
        *,
        password: str | None,
        share_id: str | None = None,
    ) -> EvaluatedShareContext:
        """
        Verify original file password using crypto.decrypt_package() without storing
        password/keys/plaintext or returning decrypted bytes (Stage 7D gate only).
        """
        ctx = self.evaluate_share_access(share_id=share_id, require_verified_grant=True)
        assert ctx.grant is not None

        if not isinstance(password, str) or not password:
            raise DecryptionFailedError()

        window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        self.identity_repo.check_and_record_rate_limit(
            ((f"share_pw_attempt:{ctx.invitation.id}", 10, window),)
        )

        package_bytes = self.storage.get_object(
            ctx.stored_file.encrypted_storage_key,
            max_bytes=MAX_PACKAGE_BYTES,
        )

        try:
            result = decrypt_package(package_bytes=package_bytes, password_bytes=password)
        except CryptXError as exc:
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=ctx.grant.recipient_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code=exc.code,
            )
            raise DecryptionFailedError() from exc

        # Discard plaintext immediately; Stage 7D returns no decrypted file contents.
        del result
        del password

        updated_grant = self.share_repo.mark_grant_password_verified(
            grant_id=ctx.grant.id,
            share_id=ctx.invitation.id,
            file_id=ctx.stored_file.id,
            recipient_email=ctx.grant.recipient_email,
            unlock_ttl_seconds=int(self.app.config.get("SHARE_UNLOCK_TTL_SECONDS", 900)),
        )
        return EvaluatedShareContext(
            invitation=ctx.invitation,
            stored_file=ctx.stored_file,
            owner=ctx.owner,
            grant=updated_grant,
            email_verified=True,
            password_unlocked=True,
        )

    def verify_view_page_access(self, *, share_id: str | None = None) -> EvaluatedShareContext:
        """Revalidate all authorization invariants before rendering the viewer page shell."""
        return self.evaluate_share_access(
            share_id=share_id,
            require_verified_grant=True,
            require_password_unlocked=True,
            require_permission="view",
        )

    def _decrypt_authorized_payload(
        self,
        ctx: EvaluatedShareContext,
        password: str | None,
    ) -> tuple[bytes, str]:
        """Decrypt bounded .cryptx package strictly on demand without persisting secrets."""
        assert ctx.grant is not None
        if not isinstance(password, str) or not password:
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=ctx.grant.recipient_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="INVALID_PASSWORD",
            )
            raise DecryptionFailedError()

        window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        self.identity_repo.check_and_record_rate_limit(
            ((f"share_access_pw:{ctx.invitation.id}", 30, window),)
        )

        try:
            package_bytes = self.storage.get_object(
                ctx.stored_file.encrypted_storage_key,
                max_bytes=MAX_PACKAGE_BYTES,
            )
        except CryptXError as exc:
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=ctx.grant.recipient_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code=exc.code,
            )
            raise InvitationUnavailableError() from exc

        try:
            result = decrypt_package(package_bytes=package_bytes, password_bytes=password)
        except CryptXError as exc:
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=ctx.grant.recipient_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code=exc.code,
            )
            raise DecryptionFailedError() from exc

        plaintext = result.plaintext
        safe_dec_name = sanitize_filename(result.filename)
        del result
        del password

        if len(plaintext) > MAX_PLAINTEXT_BYTES:
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=ctx.grant.recipient_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="FILE_TOO_LARGE",
            )
            raise FileTooLargeError("Decrypted file exceeds the maximum allowed 20 MiB limit.")

        return plaintext, safe_dec_name

    def open_protected_view(
        self,
        *,
        password: str | None,
        share_id: str | None = None,
    ) -> tuple[EvaluatedShareContext, bytes, str]:
        """Authorize inline view, enforce PDF-only extension + %PDF- signature, and log access."""
        ctx = self.evaluate_share_access(
            share_id=share_id,
            require_verified_grant=True,
            require_password_unlocked=True,
            require_permission="view",
        )
        assert ctx.grant is not None

        safe_stored_name = sanitize_filename(ctx.stored_file.original_filename)
        if not is_pdf_filename(safe_stored_name):
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=ctx.grant.recipient_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="INLINE_PREVIEW_NON_PDF",
            )
            raise InlinePreviewUnsupportedError()

        plaintext, safe_dec_name = self._decrypt_authorized_payload(ctx, password)
        if not is_pdf_filename(safe_dec_name) or not has_pdf_signature(plaintext):
            del plaintext
            self.share_repo.record_access_event(
                share_id=ctx.invitation.id,
                file_id=ctx.stored_file.id,
                actor_email=ctx.grant.recipient_email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="INVALID_PDF_SIGNATURE",
            )
            raise InlinePreviewUnsupportedError(
                "Inline browser viewing rejected: decrypted content does not carry a valid %PDF- signature."
            )

        # Post-KDF authorization re-check eliminates TOCTOU window if revoked/deleted during Argon2id.
        try:
            ctx = self.evaluate_share_access(
                share_id=ctx.invitation.id,
                require_verified_grant=True,
                require_password_unlocked=True,
                require_permission="view",
            )
        except Exception:
            del plaintext
            raise

        assert ctx.grant is not None
        self.share_repo.record_access_event(
            share_id=ctx.invitation.id,
            file_id=ctx.stored_file.id,
            actor_email=ctx.grant.recipient_email,
            event_type="VIEW_GRANTED",
            outcome="success",
            reason_code=None,
        )
        return ctx, plaintext, safe_dec_name

    def open_protected_download(
        self,
        *,
        password: str | None,
        share_id: str | None = None,
    ) -> tuple[EvaluatedShareContext, bytes, str]:
        """Authorize permitted download, decrypt package bounded, and record audit event."""
        ctx = self.evaluate_share_access(
            share_id=share_id,
            require_verified_grant=True,
            require_password_unlocked=True,
            require_permission="download",
        )
        assert ctx.grant is not None

        plaintext, safe_dec_name = self._decrypt_authorized_payload(ctx, password)
        safe_stored_name = sanitize_filename(ctx.stored_file.original_filename)
        download_name = safe_dec_name or safe_stored_name

        # Post-KDF authorization re-check eliminates TOCTOU window if revoked/deleted during Argon2id.
        try:
            ctx = self.evaluate_share_access(
                share_id=ctx.invitation.id,
                require_verified_grant=True,
                require_password_unlocked=True,
                require_permission="download",
            )
        except Exception:
            del plaintext
            raise

        assert ctx.grant is not None
        self.share_repo.record_access_event(
            share_id=ctx.invitation.id,
            file_id=ctx.stored_file.id,
            actor_email=ctx.grant.recipient_email,
            event_type="DOWNLOAD_INITIATED",
            outcome="success",
            reason_code=None,
        )
        return ctx, plaintext, download_name

    # -----------------------------------------------------------------------
    # Stage 7F — Owner & Recipient Dashboard Services
    # -----------------------------------------------------------------------

    def list_owned_shares(
        self,
        *,
        page: int = 1,
        per_page: int = 10,
    ) -> PaginatedResult:
        """Return paginated shared-file summaries belonging strictly to the signed-in owner."""
        owner, _session = self._require_verified_owner()
        return self.share_repo.list_owner_shared_files(
            owner_id=owner.id,
            page=page,
            per_page=per_page,
        )

    def get_owned_share_detail(
        self,
        *,
        file_id: str,
        recipients_page: int = 1,
        recipients_per_page: int = 20,
        events_page: int = 1,
        events_per_page: int = 20,
    ) -> tuple[OwnerFileSummary, PaginatedResult, PaginatedResult]:
        """Return owner-verified file summary, recipient details, and paginated audit history."""
        owner, _session = self._require_verified_owner()
        return self.share_repo.get_owner_file_detail(
            file_id=file_id,
            owner_id=owner.id,
            recipients_page=recipients_page,
            recipients_per_page=recipients_per_page,
            events_page=events_page,
            events_per_page=events_per_page,
        )

    def list_owned_file_events(
        self,
        *,
        file_id: str,
        page: int = 1,
        per_page: int = 20,
    ) -> PaginatedResult:
        """Return paginated audit events for an owner's file."""
        owner, _session = self._require_verified_owner()
        return self.share_repo.list_owner_file_events(
            file_id=file_id,
            owner_id=owner.id,
            page=page,
            per_page=per_page,
        )

    def extend_recipient_invitation_expiry(
        self,
        *,
        file_id: str,
        invitation_id: str,
        expiry_option: str | None,
        custom_expires_at: str | None = None,
    ) -> ShareInvitation:
        """Extend an active eligible invitation's expiry without reviving revoked/expired items."""
        owner, _session = self._require_verified_owner()
        max_days = int(self.app.config.get("MAX_SHARE_EXPIRY_DAYS", 90))
        new_expires_at = resolve_expiry_timestamp(
            expiry_option,
            custom_expires_at=custom_expires_at,
            max_expiry_days=max_days,
            clock=self.clock,
        )
        window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        limit = int(self.app.config.get("SHARE_RATE_LIMIT_MAX", 20))
        self.identity_repo.check_and_record_rate_limit(
            ((f"share_expiry:{owner.id}", limit, window),)
        )
        return self.share_repo.extend_invitation_expiry(
            file_id=file_id,
            invitation_id=invitation_id,
            owner_id=owner.id,
            owner_email=owner.email,
            new_expires_at=new_expires_at,
            max_expiry_days=max_days,
        )

    def delete_shared_file(self, *, file_id: str) -> tuple[StoredFile, bool]:
        """
        Two-phase idempotent deletion:
        1. Verify owner and mark DB record 'deleting' + immediately revoke all invitations/grants/unlocks.
        2. Remove encrypted package from private storage; if removal fails, keep 'deleting' (never active!) for safe retry.
        3. Finalize DB record 'deleted' and log audit event.
        """
        owner, _session = self._require_verified_owner()
        window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        limit = int(self.app.config.get("SHARE_RATE_LIMIT_MAX", 20))
        self.identity_repo.check_and_record_rate_limit(
            ((f"share_delete:{owner.id}", limit, window),)
        )

        record, was_deleted = self.share_repo.prepare_shared_file_deletion(
            file_id=file_id,
            owner_id=owner.id,
        )
        if was_deleted:
            try:
                self.storage.delete_object(record.encrypted_storage_key)
            except Exception as exc:
                self.share_repo.record_access_event(
                    share_id=None,
                    file_id=record.id,
                    actor_email=owner.email,
                    event_type="SHARED_FILE_DELETE_FAILED",
                    outcome="failure",
                    reason_code="STORAGE_DELETE_FAILED",
                )
                if isinstance(exc, CryptXError):
                    raise
                raise StorageError("Unable to delete encrypted file from storage.") from exc
            return record, True

        try:
            self.storage.delete_object(record.encrypted_storage_key)
        except Exception as exc:
            self.share_repo.record_access_event(
                share_id=None,
                file_id=record.id,
                actor_email=owner.email,
                event_type="SHARED_FILE_DELETE_FAILED",
                outcome="failure",
                reason_code="STORAGE_DELETE_FAILED",
            )
            if isinstance(exc, CryptXError):
                raise
            raise StorageError("Unable to delete encrypted file from storage. Retry deletion safely.") from exc

        deleted_record = self.share_repo.finalize_shared_file_deletion(
            file_id=record.id,
            owner_id=owner.id,
            actor_email=owner.email,
        )
        return deleted_record, False

    def list_received_invitations(
        self,
        *,
        page: int = 1,
        per_page: int = 10,
    ) -> PaginatedResult:
        """List paginated invitations addressed strictly to the current verified user's email."""
        user, _session = self._require_verified_owner()
        return self.share_repo.list_recipient_invitations(
            recipient_email=user.email,
            page=page,
            per_page=per_page,
        )

    def open_invitation_for_signed_in_recipient(
        self,
        *,
        share_id: str,
    ) -> tuple[EvaluatedShareContext, str]:
        """
        Bind signed-in verified recipient to their matching invitation using its authenticated
        reference (without requiring raw URL tokens), ready for the Stage 7D/7E file password gate.
        """
        user, session = self._require_verified_owner()
        window = int(self.app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 900))
        limit = int(self.app.config.get("SHARE_RATE_LIMIT_MAX", 20))
        self.identity_repo.check_and_record_rate_limit(
            ((f"recv_open:{user.id}", limit, window),)
        )

        bundle = self.share_repo.get_invitation_bundle(share_id)
        if bundle is None:
            raise InvitationUnavailableError()
        inv, stored_file, _owner = bundle
        if inv.recipient_email != user.email:
            self.share_repo.record_access_event(
                share_id=inv.id,
                file_id=stored_file.id,
                actor_email=user.email,
                event_type="ACCESS_DENIED",
                outcome="failure",
                reason_code="CROSS_RECIPIENT_INVITATION_OPEN",
            )
            raise InvitationUnavailableError()

        ctx = self.evaluate_share_access(share_id=inv.id, require_verified_grant=False)
        grant_ttl = int(self.app.config.get("RECIPIENT_GRANT_TTL_SECONDS", 3600))
        updated_inv, grant, raw_grant_token = self.share_repo.mark_verified_and_create_grant(
            share_id=ctx.invitation.id,
            file_id=ctx.stored_file.id,
            recipient_email=ctx.invitation.recipient_email,
            auth_session_id=session.id,
            grant_ttl_seconds=grant_ttl,
        )
        updated_ctx = EvaluatedShareContext(
            invitation=updated_inv,
            stored_file=ctx.stored_file,
            owner=ctx.owner,
            grant=grant,
            email_verified=True,
            password_unlocked=False,
        )
        return updated_ctx, raw_grant_token
