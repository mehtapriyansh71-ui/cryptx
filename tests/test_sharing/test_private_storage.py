"""Stage 7C tests for private encrypted storage, cleanup, and interrupted outbox recovery."""

from __future__ import annotations

import io
import os
import sqlite3
import tempfile
import time

import pytest

from crypto import MAX_PLAINTEXT_BYTES, decrypt_package, encrypt_bytes
from crypto.validators import FileTooLargeError, InvalidPackageError
from sharing import cleanup as cleanup_module
from sharing.cleanup import cleanup_orphaned_storage, recover_interrupted_outbox
from sharing.db import DatabaseManager
from sharing.email_service import MockEmailTransport
from sharing.models import IdentityRepository, StoredFileRepository
from sharing.storage import (
    LocalPrivateStorage,
    PrivateFileStoreService,
    generate_storage_key,
    read_bounded_stream,
)
from sharing.validators import (
    InvalidStorageKeyError,
    OwnershipError,
    StorageConfigurationError,
    StorageError,
    StoredObjectNotFoundError,
    epoch_to_utc_iso,
)
from tests.test_sharing.conftest import FakeClock


class _BoundedSpyStream:
    """Custom readable stream that counts total bytes requested and close invocations."""

    def __init__(self, chunk_data: bytes, total_available: int) -> None:
        self._chunk = chunk_data
        self._remaining = total_available
        self.total_bytes_read = 0
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        if self.closed or self._remaining <= 0 or size == 0:
            return b""
        to_give = self._remaining if size < 0 else min(size, self._remaining)
        self._remaining -= to_give
        self.total_bytes_read += to_give
        repeats, rem = divmod(to_give, len(self._chunk))
        return (self._chunk * repeats) + self._chunk[:rem]

    def close(self) -> None:
        self.closed = True


def _seed_user(app, email: str) -> str:
    repo: IdentityRepository = app.extensions["cryptx_identity_repo"]
    return repo.upsert_verified_user(email).id


def test_store_and_retrieve_encrypted_package_only_no_plaintext(sharing_app, sharing_client):
    """Encrypted upload stores only opaque `.cryptx` bytes privately and recovers exact bytes."""
    owner_id = _seed_user(sharing_app, "sender@example.com")
    file_service: PrivateFileStoreService = sharing_app.extensions["cryptx_file_service"]
    storage: LocalPrivateStorage = sharing_app.extensions["cryptx_storage"]

    sample_bytes = b"%PDF-1.4\nConfidential quarterly report\nSecretPhraseOnlyPlaintext\n%%EOF"
    password = "correct-horse-battery-staple"

    record = file_service.store_encrypted_upload(
        owner_id=owner_id,
        stream=io.BytesIO(sample_bytes),
        filename="../../evil\\path/report.pdf",
        password=password,
        media_type="application/pdf",
    )

    assert record.original_filename == "report.pdf"
    assert record.original_file_size == len(sample_bytes)
    assert record.encrypted_file_size > len(sample_bytes)
    assert record.storage_status == "active"

    # Stored disk file uses opaque UUID key, contains no plaintext or password, and is non-public
    assert storage.exists(record.encrypted_storage_key)
    on_disk_path = os.path.join(storage.real_root, f"{record.encrypted_storage_key}.cryptx")
    assert os.path.isfile(on_disk_path)
    disk_bytes = open(on_disk_path, "rb").read()
    assert b"Confidential quarterly report" not in disk_bytes
    assert password.encode("utf-8") not in disk_bytes

    db_bytes = open(sharing_app.extensions["cryptx_db"].db_path, "rb").read()
    assert b"Confidential quarterly report" not in db_bytes
    assert password.encode("utf-8") not in db_bytes

    # Never reachable through Flask static/public routes
    assert sharing_client.get(f"/static/{record.encrypted_storage_key}.cryptx").status_code == 404
    assert sharing_client.get(f"/instance/storage/{record.encrypted_storage_key}.cryptx").status_code == 404
    assert sharing_client.get(f"/storage/{record.encrypted_storage_key}.cryptx").status_code == 404

    fetched_meta, fetched_package = file_service.retrieve_owned_package(
        file_id=record.id,
        owner_id=owner_id,
    )
    assert fetched_meta.id == record.id
    decrypted = decrypt_package(fetched_package, password)
    assert decrypted.plaintext == sample_bytes
    assert decrypted.filename == "report.pdf"


def test_oversized_upload_rejected_pre_encryption_with_bounded_reads(sharing_app, monkeypatch):
    """Streams exceeding 20 MiB stop at MAX_PLAINTEXT_BYTES + 1 before Argon2id runs."""
    owner_id = _seed_user(sharing_app, "bounded@example.com")
    file_service: PrivateFileStoreService = sharing_app.extensions["cryptx_file_service"]
    storage: LocalPrivateStorage = sharing_app.extensions["cryptx_storage"]

    kdf_called = False

    def _forbid_kdf(*args, **kwargs):
        nonlocal kdf_called
        kdf_called = True
        raise AssertionError("Argon2id should never execute on oversized input")

    monkeypatch.setattr("crypto.encryption.derive_key", _forbid_kdf)

    # Simulate an infinite/huge 50 MiB stream
    huge_stream = _BoundedSpyStream(b"A" * 4096, total_available=50 * 1024 * 1024)
    with pytest.raises(FileTooLargeError):
        file_service.store_encrypted_upload(
            owner_id=owner_id,
            stream=huge_stream,
            filename="huge.bin",
            password="valid-strong-password-123",
        )

    assert kdf_called is False
    assert huge_stream.closed is True
    assert huge_stream.total_bytes_read == MAX_PLAINTEXT_BYTES + 1
    assert storage.list_objects() == []

    # Direct helper check at exact max boundary vs max + 1
    ok_stream = io.BytesIO(b"X" * 100)
    assert len(read_bounded_stream(ok_stream, 100, "too big")) == 100
    over_stream = _BoundedSpyStream(b"Y" * 16, total_available=1024)
    with pytest.raises(FileTooLargeError):
        read_bounded_stream(over_stream, 100, "too big")
    assert over_stream.total_bytes_read == 101


def test_storage_key_validation_traversal_and_containment_guards(tmp_path):
    """Invalid storage keys, traversal payloads, public folders, and symlinks are rejected."""
    app_root = tmp_path / "fake_app"
    static_dir = app_root / "static"
    templates_dir = app_root / "templates"
    static_dir.mkdir(parents=True)
    templates_dir.mkdir(parents=True)

    with pytest.raises(StorageConfigurationError):
        LocalPrivateStorage(str(static_dir / "private"), forbidden_dirs=[str(static_dir)])
    with pytest.raises(StorageConfigurationError):
        LocalPrivateStorage(str(templates_dir), forbidden_dirs=[str(templates_dir)])

    file_target = tmp_path / "regular_file.txt"
    file_target.write_text("not a dir", encoding="utf-8")
    with pytest.raises(StorageConfigurationError):
        LocalPrivateStorage(str(file_target))

    store = LocalPrivateStorage(str(tmp_path / "private_store"), create_root=True)
    valid_pkg = encrypt_bytes(b"secret", "strong-password-123", "doc.txt")

    for bad_key in [
        "",
        "../escape",
        "..\\escape",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "con",
        "0" * 31,
        "0" * 33,
        "G" * 32,
        ("a" * 32) + ".cryptx",
        ("a" * 32) + "\x00",
        "ABCD" + ("0" * 28),
    ]:
        with pytest.raises(InvalidStorageKeyError):
            store.validate_key(bad_key)
        with pytest.raises(InvalidStorageKeyError):
            store.put_object(bad_key, valid_pkg)
        with pytest.raises(InvalidStorageKeyError):
            store.get_object(bad_key)
        with pytest.raises(InvalidStorageKeyError):
            store.delete_object(bad_key)

    # Plaintext bytes cannot be stored inside private encrypted storage directly
    plaintext_key = generate_storage_key()
    with pytest.raises(StorageError):
        store.put_object(plaintext_key, b"THIS IS UNENCRYPTED PLAINTEXT DOCUMENT DATA")
    assert not store.exists(plaintext_key)


def test_symlink_escape_refused_on_read_and_delete(tmp_path, monkeypatch):
    """Planted symlinks pointing outside storage root are never followed or deleted."""
    outside_secret = tmp_path / "outside_host_secret.txt"
    outside_secret.write_text("DO NOT LEAK OR DELETE", encoding="utf-8")

    store = LocalPrivateStorage(str(tmp_path / "store"), create_root=True)
    symlink_key = generate_storage_key()
    link_path = os.path.join(store.real_root, f"{symlink_key}.cryptx")

    created_real_symlink = False
    try:
        os.symlink(str(outside_secret), link_path)
        created_real_symlink = True
    except OSError:
        # Unprivileged Windows accounts may lack SeCreateSymbolicLinkPrivilege; simulate detection cleanly.
        open(link_path, "wb").write(encrypt_bytes(b"placeholder", "strong-password-123", "x.txt"))
        monkeypatch.setattr(
            os.path,
            "islink",
            lambda p: os.path.normcase(os.path.abspath(p)) == os.path.normcase(link_path),
        )

    assert store.exists(symlink_key) is False
    assert store.list_objects() == []
    with pytest.raises(StorageError):
        store.get_object(symlink_key)
    with pytest.raises(StorageError):
        store.delete_object(symlink_key)

    assert outside_secret.read_text(encoding="utf-8") == "DO NOT LEAK OR DELETE"
    if created_real_symlink and os.path.lexists(link_path):
        os.unlink(link_path)

    # Also test canonical realpath escape defense directly (even if islink check bypassed)
    escape_key = generate_storage_key()
    escape_pkg = encrypt_bytes(b"safe", "strong-password-123", "ok.txt")
    store.put_object(escape_key, escape_pkg)
    orig_realpath = os.path.realpath
    with monkeypatch.context() as m:
        m.setattr(
            os.path,
            "realpath",
            lambda p: str(tmp_path / "escaped_outside.cryptx")
            if p.endswith(f"{escape_key}.cryptx")
            else orig_realpath(p),
        )
        with pytest.raises(StorageError):
            store.get_object(escape_key)
        with pytest.raises(StorageError):
            store.delete_object(escape_key)


def test_owner_isolation_blocks_cross_user_read_and_delete(sharing_app):
    """Another user cannot read or delete an owner's stored encrypted file."""
    alice_id = _seed_user(sharing_app, "alice@example.com")
    bob_id = _seed_user(sharing_app, "bob@example.com")
    file_service: PrivateFileStoreService = sharing_app.extensions["cryptx_file_service"]

    record = file_service.store_encrypted_upload(
        owner_id=alice_id,
        stream=io.BytesIO(b"Alice confidential file"),
        filename="alice.txt",
        password="alice-password-1234",
    )

    with pytest.raises(OwnershipError):
        file_service.retrieve_owned_package(file_id=record.id, owner_id=bob_id)

    with pytest.raises(OwnershipError):
        file_service.delete_owned_file(file_id=record.id, owner_id=bob_id)

    # Alice still owns and can retrieve her file untouched
    still_there, _pkg = file_service.retrieve_owned_package(file_id=record.id, owner_id=alice_id)
    assert still_there.id == record.id

    # Alice deletes her own file cleanly
    deleted = file_service.delete_owned_file(file_id=record.id, owner_id=alice_id)
    assert deleted.storage_status == "deleted"
    with pytest.raises(StoredObjectNotFoundError):
        file_service.retrieve_owned_package(file_id=record.id, owner_id=alice_id)


def test_atomic_write_and_db_commit_failures_leave_zero_orphans(sharing_app, monkeypatch):
    """Failures during atomic replace or DB commit leave zero partial files or orphaned objects."""
    owner_id = _seed_user(sharing_app, "rollback@example.com")
    file_service: PrivateFileStoreService = sharing_app.extensions["cryptx_file_service"]
    storage: LocalPrivateStorage = sharing_app.extensions["cryptx_storage"]
    repo: StoredFileRepository = sharing_app.extensions["cryptx_stored_files_repo"]

    # 1. Partial write / os.replace failure cleans temp artifacts & leaves zero objects
    def _fail_replace(src, dst):
        raise OSError("Simulated I/O replacement failure")

    with monkeypatch.context() as m:
        m.setattr(os, "replace", _fail_replace)
        with pytest.raises(StorageError):
            file_service.store_encrypted_upload(
                owner_id=owner_id,
                stream=io.BytesIO(b"Important file"),
                filename="failreplace.txt",
                password="strong-password-1234",
            )
    assert storage.list_objects() == []
    assert storage.list_temp_files() == []
    assert repo.list_owned_files(owner_id) == []

    # 2. Storage succeeds, then DB insert/commit fails -> compensating unlink deletes new object
    def _fail_insert(**kwargs):
        raise sqlite3.OperationalError("Simulated SQLite commit outage")

    with monkeypatch.context() as m:
        m.setattr(repo, "insert_stored_file", _fail_insert)
        with pytest.raises(sqlite3.OperationalError):
            file_service.store_encrypted_upload(
                owner_id=owner_id,
                stream=io.BytesIO(b"Important file 2"),
                filename="faildb.txt",
                password="strong-password-1234",
            )
    assert storage.list_objects() == []
    assert storage.list_temp_files() == []
    assert repo.list_owned_files(owner_id) == []


def test_orphan_cleanup_grace_period_protection_and_idempotency(tmp_path, monkeypatch):
    """Cleanup protects referenced and recent objects, removes old orphans/temps idempotently."""
    base_now = time.time()
    clock = FakeClock(initial=base_now)
    db = DatabaseManager(str(tmp_path / "cleanup.db"), clock=clock)
    db.initialize()

    # Running cleanup when storage dir doesn't even exist yet is safe & idempotent
    storage = LocalPrivateStorage(str(tmp_path / "storage"), create_root=False, clock=clock)
    empty_report = cleanup_orphaned_storage(db, storage, grace_period_seconds=300, clock=clock)
    assert empty_report.deleted_orphans == []
    assert empty_report.errors == []

    # Now create valid active object, recent orphan, aged orphan, and aged partial temp file
    storage.ensure_root_dir()
    id_repo = IdentityRepository(db, clock=clock)
    user = id_repo.upsert_verified_user("owner@example.com")
    file_repo = StoredFileRepository(db, clock=clock)
    service = PrivateFileStoreService(repo=file_repo, storage=storage)

    active_record = service.store_encrypted_upload(
        owner_id=user.id,
        stream=io.BytesIO(b"Active protected content"),
        filename="protected.txt",
        password="strong-password-1234",
    )

    orphan_key_old = generate_storage_key()
    orphan_pkg = encrypt_bytes(b"Crashed before DB commit", "strong-password-1234", "crash.txt")
    storage.put_object(orphan_key_old, orphan_pkg)
    orphan_path = os.path.join(storage.real_root, f"{orphan_key_old}.cryptx")
    old_mtime = base_now - 600
    os.utime(orphan_path, (old_mtime, old_mtime))

    recent_orphan_key = generate_storage_key()
    storage.put_object(recent_orphan_key, orphan_pkg)

    stale_temp = os.path.join(storage.real_root, f".tmp_{orphan_key_old}_partial.part")
    with open(stale_temp, "wb") as handle:
        handle.write(b"partial interrupted upload bytes")
    os.utime(stale_temp, (old_mtime, old_mtime))

    # Active referenced file aged 600s too -> still strictly protected!
    active_path = os.path.join(storage.real_root, f"{active_record.encrypted_storage_key}.cryptx")
    os.utime(active_path, (old_mtime, old_mtime))

    unrelated = os.path.join(storage.real_root, "unrelated_note.txt")
    with open(unrelated, "w", encoding="utf-8") as handle:
        handle.write("do not delete unrelated files")
    os.utime(unrelated, (old_mtime, old_mtime))

    report1 = cleanup_orphaned_storage(db, storage, grace_period_seconds=300, clock=clock)
    assert report1.deleted_orphans == [orphan_key_old]
    assert report1.deleted_temp_files == [f".tmp_{orphan_key_old}_partial.part"]
    assert recent_orphan_key in report1.skipped_recent
    assert report1.protected_active == 1
    assert report1.errors == []
    assert os.path.isfile(unrelated)

    assert not storage.exists(orphan_key_old)
    assert storage.exists(recent_orphan_key)
    assert storage.exists(active_record.encrypted_storage_key)

    # Idempotent second run deletes nothing else and preserves active object
    report2 = cleanup_orphaned_storage(db, storage, grace_period_seconds=300, clock=clock)
    assert report2.deleted_orphans == []
    assert report2.deleted_temp_files == []
    assert report2.protected_active == 1
    assert storage.exists(active_record.encrypted_storage_key)

    # Once clock advances past grace period, inaccessible orphan logs sanitized error without deleting active data
    clock.advance(400)
    with monkeypatch.context() as m:
        m.setattr(storage, "delete_object", lambda _k: (_ for _ in ()).throw(StorageError("Denied")))
        err_report = cleanup_orphaned_storage(db, storage, grace_period_seconds=300, clock=clock)
    assert len(err_report.errors) == 1
    assert recent_orphan_key in err_report.errors[0]
    assert err_report.protected_active == 1

    # Normal cleanup removes remaining aged orphan cleanly
    report3 = cleanup_orphaned_storage(db, storage, grace_period_seconds=300, clock=clock)
    assert report3.deleted_orphans == [recent_orphan_key]
    assert report3.protected_active == 1
    assert os.path.isfile(unrelated)
    assert storage.exists(active_record.encrypted_storage_key)


def test_stage7b_outbox_interruption_recovery_rotates_secrets_without_stored_raw_tokens(
    tmp_path, fake_clock
):
    """
    Interrupted pending email_outbox recovery must never resend obsolete unstored secrets:
    it invalidates the old challenge, cancels the stale outbox row, and dispatches a fresh challenge.
    """
    db = DatabaseManager(str(tmp_path / "interrupted_outbox.db"), clock=fake_clock)
    db.initialize()
    repo = IdentityRepository(db, clock=fake_clock)
    transport = MockEmailTransport(clock=fake_clock)
    hmac_secret = b"interrupted-outbox-recovery-secret-32b"

    # Simulate process crash right after committing 'pending' before network send executes
    c1, o1, raw_token_1, raw_code_1 = repo.create_challenge_with_outbox(
        purpose="account_auth",
        target_email="crashvictim@example.com",
        email_type="auth_verification",
        subject="Verify",
        ttl_seconds=900,
        max_attempts=5,
        hmac_secret=hmac_secret,
    )
    assert o1.status == "pending"
    assert len(transport.sent_messages) == 0

    # Recovery before pending grace window skips active in-flight sends
    early = recover_interrupted_outbox(
        db,
        transport,
        public_base_url="https://share.cryptx.test",
        hmac_secret=hmac_secret,
        pending_grace_seconds=120,
        clock=fake_clock,
    )
    assert early.queued_new_outbox_ids == []

    # Advance past crash-recovery grace period -> recover safely
    fake_clock.advance(130)
    recovery = recover_interrupted_outbox(
        db,
        transport,
        public_base_url="https://share.cryptx.test",
        hmac_secret=hmac_secret,
        pending_grace_seconds=120,
        clock=fake_clock,
    )

    assert recovery.superseded_outbox_ids == [o1.id]
    assert recovery.superseded_challenge_ids == [c1.id]
    assert len(recovery.queued_new_outbox_ids) == 1
    assert recovery.delivered_new_outbox_ids == recovery.queued_new_outbox_ids

    # Old outbox cancelled, old challenge invalidated
    old_outbox = repo.get_outbox_entry(o1.id)
    assert old_outbox is not None and old_outbox.status == "cancelled"
    with db.connection() as conn:
        old_chal = conn.execute(
            "SELECT * FROM email_verification_challenges WHERE id = ?",
            (c1.id,),
        ).fetchone()
    assert old_chal["invalidated_reason"] == "interrupted_superseded"

    # Freshly sent message uses a DIFFERENT token & code, and DB holds zero raw secrets
    assert len(transport.sent_messages) == 1
    body = transport.sent_messages[0].text_body
    new_token = [ln for ln in body.splitlines() if "token=" in ln][0].split("token=", 1)[1].strip()
    new_code = body.split("One-Time Verification Code:\n", 1)[1].splitlines()[0].strip()
    assert new_token != raw_token_1
    assert new_code != raw_code_1

    db_raw = (tmp_path / "interrupted_outbox.db").read_bytes()
    assert raw_token_1.encode("utf-8") not in db_raw
    assert raw_code_1.encode("utf-8") not in db_raw
    assert new_token.encode("utf-8") not in db_raw
    assert new_code.encode("utf-8") not in db_raw

    # Old interrupted token is rejected; fresh recovery token authenticates cleanly
    from sharing.validators import ChallengeError

    with pytest.raises(ChallengeError):
        repo.consume_challenge_by_token(purpose="account_auth", raw_token=raw_token_1)
    consumed = repo.consume_challenge_by_token(purpose="account_auth", raw_token=new_token)
    assert consumed.target_email == "crashvictim@example.com"

    # Recovery of an already-consumed stale pending entry cancels cleanly without sending email
    c2, o2, tok2, _ = repo.create_challenge_with_outbox(
        purpose="account_auth",
        target_email="consumedfirst@example.com",
        email_type="auth_verification",
        subject="Verify",
        ttl_seconds=900,
        max_attempts=5,
        hmac_secret=hmac_secret,
    )
    repo.consume_challenge_by_token(purpose="account_auth", raw_token=tok2)
    fake_clock.advance(130)
    recovery2 = recover_interrupted_outbox(
        db,
        transport,
        public_base_url="https://share.cryptx.test",
        hmac_secret=hmac_secret,
        pending_grace_seconds=120,
        clock=fake_clock,
    )
    assert recovery2.cancelled_already_consumed_ids == [o2.id]
    assert len(transport.sent_messages) == 1
