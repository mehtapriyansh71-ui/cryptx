"""Compensating storage orphan cleanup and interrupted email-outbox recovery."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from sharing.db import DatabaseManager
from sharing.email_service import (
    EmailTransport,
    TransactionalEmailDispatcher,
)
from sharing.models import IdentityRepository, ShareRepository, StoredFileRepository
from sharing.storage import StorageBackend
from sharing.validators import MailConfigurationError, MailDeliveryError, now_epoch


@dataclass(frozen=True)
class CleanupReport:
    """Summary of an idempotent private-storage orphan and temp-file sweep."""

    scanned_objects: int = 0
    scanned_temp_files: int = 0
    deleted_orphans: list[str] = field(default_factory=list)
    deleted_temp_files: list[str] = field(default_factory=list)
    skipped_recent: list[str] = field(default_factory=list)
    protected_active: int = 0
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class OutboxRecoveryReport:
    """Summary of recovery attempts for interrupted 'pending' outbox records."""

    superseded_outbox_ids: list[str] = field(default_factory=list)
    superseded_challenge_ids: list[str] = field(default_factory=list)
    queued_new_outbox_ids: list[str] = field(default_factory=list)
    delivered_new_outbox_ids: list[str] = field(default_factory=list)
    failed_new_outbox_ids: list[str] = field(default_factory=list)
    cancelled_already_consumed_ids: list[str] = field(default_factory=list)


def cleanup_orphaned_storage(
    db: DatabaseManager,
    storage: StorageBackend,
    *,
    grace_period_seconds: int = 300,
    clock: Callable[[], float] = now_epoch,
) -> CleanupReport:
    """
    Identify and safely delete unreferenced encrypted objects and stale `.part` temp files.

    Never deletes objects referenced by 'active' or 'deleting' database rows, nor objects
    newer than grace_period_seconds to avoid racing in-flight commits.
    """
    db.ensure_initialized()
    file_repo = StoredFileRepository(db, clock=clock)
    now_ts = clock()

    deleted_orphans: list[str] = []
    deleted_temps: list[str] = []
    skipped_recent: list[str] = []
    errors: list[str] = []
    protected_active = 0

    try:
        objects = storage.list_objects()
    except Exception as exc:
        return CleanupReport(errors=[type(exc).__name__])

    for obj in objects:
        age = now_ts - obj.mtime_epoch
        if age < float(grace_period_seconds):
            skipped_recent.append(obj.key)
            continue

        try:
            # Verify database reference immediately before removing any storage object.
            if file_repo.is_storage_key_referenced(obj.key):
                protected_active += 1
                continue
            if storage.delete_object(obj.key):
                deleted_orphans.append(obj.key)
        except Exception as exc:
            errors.append(f"{obj.key}:{type(exc).__name__}")

    try:
        temp_files = storage.list_temp_files()
    except Exception as exc:
        errors.append(type(exc).__name__)
        temp_files = []

    for tmp in temp_files:
        age = now_ts - tmp.mtime_epoch
        if age < float(grace_period_seconds):
            skipped_recent.append(tmp.filename)
            continue
        try:
            if storage.delete_temp_file(tmp.filename):
                deleted_temps.append(tmp.filename)
        except Exception as exc:
            errors.append(f"{tmp.filename}:{type(exc).__name__}")

    return CleanupReport(
        scanned_objects=len(objects),
        scanned_temp_files=len(temp_files),
        deleted_orphans=deleted_orphans,
        deleted_temp_files=deleted_temps,
        skipped_recent=skipped_recent,
        protected_active=protected_active,
        errors=errors,
    )


def recover_interrupted_outbox(
    db: DatabaseManager,
    transport: EmailTransport,
    *,
    public_base_url: str,
    hmac_secret: bytes,
    pending_grace_seconds: int = 120,
    ttl_seconds: int = 900,
    max_attempts: int = 5,
    clock: Callable[[], float] = now_epoch,
) -> OutboxRecoveryReport:
    """
    Recover stale 'pending' email_outbox entries after an interrupted send without stored secrets.

    For each unconsumed interrupted entry older than pending_grace_seconds:
    1. Invalidate the obsolete challenge ('interrupted_superseded').
    2. Mark the interrupted pending outbox row 'cancelled'.
    3. Mint a fresh challenge hash and queue a new 'pending' outbox message.
    4. Dispatch the newly constructed in-memory email cleanly through transport.
    """
    repo = IdentityRepository(db, clock=clock)
    share_repo = ShareRepository(db, clock=clock)
    dispatcher = TransactionalEmailDispatcher(repo, transport)

    prepared_items, cancelled_consumed = repo.prepare_interrupted_pending_recoveries(
        pending_grace_seconds=pending_grace_seconds,
        ttl_seconds=ttl_seconds,
        max_attempts=max_attempts,
        hmac_secret=hmac_secret,
    )

    superseded_outbox_ids: list[str] = []
    superseded_challenge_ids: list[str] = []
    queued_new_ids: list[str] = []
    delivered_new_ids: list[str] = []
    failed_new_ids: list[str] = []

    for item in prepared_items:
        superseded_outbox_ids.append(item.superseded_outbox_id)
        if item.superseded_challenge_id is not None:
            superseded_challenge_ids.append(item.superseded_challenge_id)
        queued_new_ids.append(item.new_outbox.id)

        if item.email_type == "share_invitation" and item.share_id is not None:
            bundle = share_repo.get_invitation_bundle(item.share_id)
            if bundle is None:
                continue
            inv, stored_file, owner = bundle
            _updated, ok, _err, _dev = dispatcher.dispatch_share_invitation(
                share_repo,
                invitation=inv,
                outbox=item.new_outbox,
                sender_email=owner.email,
                safe_filename=stored_file.original_filename,
                public_base_url=public_base_url,
                raw_token=item.raw_token,
            )
            if ok:
                delivered_new_ids.append(item.new_outbox.id)
            else:
                failed_new_ids.append(item.new_outbox.id)
            continue

        assert item.new_challenge is not None
        assert item.raw_code is not None
        if item.email_type == "recipient_verification" and item.share_id is not None:
            bundle = share_repo.get_invitation_bundle(item.share_id)
            safe_filename = bundle[1].original_filename if bundle is not None else "Shared document"
            email_msg = dispatcher.build_recipient_verify_email(
                recipient_email=item.new_challenge.target_email,
                safe_filename=safe_filename,
                public_base_url=public_base_url,
                raw_token=item.raw_token,
                raw_code=item.raw_code,
                ttl_seconds=ttl_seconds,
            )
        else:
            email_msg = dispatcher._build_auth_email(
                recipient_email=item.new_challenge.target_email,
                public_base_url=public_base_url,
                raw_token=item.raw_token,
                raw_code=item.raw_code,
                ttl_seconds=ttl_seconds,
            )
        try:
            dispatcher._deliver_outbox_message(
                outbox_id=item.new_outbox.id,
                challenge_id=item.new_challenge.id,
                email_msg=email_msg,
            )
            delivered_new_ids.append(item.new_outbox.id)
        except (MailConfigurationError, MailDeliveryError):
            failed_new_ids.append(item.new_outbox.id)

    return OutboxRecoveryReport(
        superseded_outbox_ids=superseded_outbox_ids,
        superseded_challenge_ids=superseded_challenge_ids,
        queued_new_outbox_ids=queued_new_ids,
        delivered_new_outbox_ids=delivered_new_ids,
        failed_new_outbox_ids=failed_new_ids,
        cancelled_already_consumed_ids=cancelled_consumed,
    )
