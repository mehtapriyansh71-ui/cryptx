"""Authoritative access control, invitation orchestration, and Stage 7D password gate."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, BinaryIO, Callable, Sequence

from flask import Flask, Response, g, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from crypto import MAX_PACKAGE_BYTES, decrypt_package
from crypto.validators import CryptXError, DecryptionFailedError
from sharing.email_service import EmailTransport, TransactionalEmailDispatcher
from sharing.models import (
    IdentityRepository,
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
    InvitationUnavailableError,
    MailConfigurationError,
    SharingValidationError,
    epoch_to_utc_iso,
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
    ) -> EvaluatedShareContext:
        """
        Enforce all 8 server-side authorization invariants on every request:
        1. Valid invitation reference (context cookie or explicit share_id).
        2. Not revoked and not failed-delivery.
        3. Server UTC time < invitation expiry.
        4. Stored file exists, is active, and private object exists on disk.
        5. Recipient email verified grant exists (if required).
        6. Signed-in account identity matches invited email / grant session (never allowing hijacking).
        7. Short-lived file password check active (if required).
        8. Caller checks session/CSRF separately at route boundary.
        """
        target_share_id = share_id or self.read_share_context_id()
        if not target_share_id:
            raise InvitationUnavailableError()

        bundle = self.share_repo.get_invitation_bundle(target_share_id)
        if bundle is None:
            raise InvitationUnavailableError()
        inv, stored_file, owner = bundle

        now_ts = self.clock()
        is_inv_dead = (
            inv.revoked_at is not None
            or inv.invitation_status in {"revoked", "expired", "delivery_failed"}
            or now_ts >= utc_iso_to_epoch(inv.expires_at)
        )
        is_file_dead = (
            stored_file.storage_status != "active"
            or stored_file.deleted_at is not None
            or not self.storage.exists(stored_file.encrypted_storage_key)
        )
        if is_inv_dead or is_file_dead:
            raise InvitationUnavailableError()

        raw_grant_token = request.cookies.get(RECIPIENT_GRANT_COOKIE, "").strip()
        grant = (
            self.share_repo.resolve_recipient_grant(
                raw_grant_token,
                expected_share_id=inv.id,
            )
            if raw_grant_token
            else None
        )

        current_user: User | None = getattr(g, "current_user", None)
        current_session: UserSession | None = getattr(g, "current_session", None)

        if grant is not None:
            if grant.file_id != stored_file.id or grant.recipient_email != inv.recipient_email:
                grant = None
            elif grant.auth_session_id is not None:
                if (
                    current_session is None
                    or current_user is None
                    or current_session.id != grant.auth_session_id
                    or current_user.email != inv.recipient_email
                    or not current_user.email_verified
                ):
                    grant = None
            elif current_user is not None and current_user.email != inv.recipient_email:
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
            from sharing.validators import PasswordVerificationRequiredError

            raise PasswordVerificationRequiredError()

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
            token = validate_opaque_token_input(raw_token)
            challenge = self.identity_repo.consume_challenge_by_token(
                purpose="recipient_verify",
                raw_token=token,
                share_id=ctx.invitation.id,
                expected_email=ctx.invitation.recipient_email,
            )
        elif raw_email is not None and raw_code is not None:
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
