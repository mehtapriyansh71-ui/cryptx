"""Private encrypted package storage abstraction and compensating upload workflow."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import os
import re
import stat
import tempfile
from typing import BinaryIO, Callable, Sequence
import uuid

from crypto import (
    MAX_PACKAGE_BYTES,
    MAX_PLAINTEXT_BYTES,
    encrypt_bytes,
    sanitize_filename,
)
from crypto.file_format import parse_package
from crypto.validators import CryptXError, FileTooLargeError, sanitize_media_type
from sharing.models import StoredFile, StoredFileRepository
from sharing.validators import (
    InvalidStorageKeyError,
    StorageConfigurationError,
    StorageError,
    StoredObjectNotFoundError,
    contains_control_chars,
    now_epoch,
)


SAFE_STORAGE_KEY_RE = re.compile(r"^[0-9a-f]{32}$")
SAFE_TEMP_NAME_RE = re.compile(r"^\.tmp_[0-9a-f]{32}_[A-Za-z0-9_.-]+\.part$")
WRITE_CHUNK_BYTES = 65536


def generate_storage_key() -> str:
    """Return a cryptographically generated opaque 32-char lowercase hex identifier."""
    return uuid.uuid4().hex


def read_bounded_stream(
    stream: BinaryIO,
    max_bytes: int,
    too_large_message: str,
) -> bytes:
    """
    Read binary stream chunks up to max_bytes without trusting declared content lengths.

    Reads at most max_bytes + 1 total bytes so oversized streams fail fast cleanly.
    """
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative.")

    chunks: list[bytes] = []
    total = 0
    while True:
        remaining_plus_one = (max_bytes - total) + 1
        chunk_limit = min(WRITE_CHUNK_BYTES, remaining_plus_one)
        chunk = stream.read(chunk_limit)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise FileTooLargeError(too_large_message)
        chunks.append(chunk)
    return b"".join(chunks)


@dataclass(frozen=True)
class StoredObjectInfo:
    """Metadata describing an encrypted package object on disk."""

    key: str
    size_bytes: int
    mtime_epoch: float


@dataclass(frozen=True)
class TempArtifactInfo:
    """Metadata describing a leftover staging temp file inside private storage."""

    filename: str
    size_bytes: int
    mtime_epoch: float


class StorageBackend(ABC):
    """Abstract interface for private encrypted `.cryptx` object storage."""

    @abstractmethod
    def validate_key(self, key: str) -> str:
        """Validate and return canonical storage object identifier."""

    @abstractmethod
    def put_object(self, key: str, data: bytes) -> int:
        """Persist validated `.cryptx` package bytes atomically under key."""

    @abstractmethod
    def get_object(self, key: str, max_bytes: int | None = None) -> bytes:
        """Read bounded encrypted package bytes for key."""

    @abstractmethod
    def delete_object(self, key: str) -> bool:
        """Delete stored object for key if present; return True if removed."""

    @abstractmethod
    def exists(self, key: str) -> bool:
        """Return True if a stored regular object exists for key."""

    @abstractmethod
    def list_objects(self) -> list[StoredObjectInfo]:
        """List completed stored package objects without traversing symlinks."""

    @abstractmethod
    def list_temp_files(self) -> list[TempArtifactInfo]:
        """List temporary partial-write artifacts inside storage root."""

    @abstractmethod
    def delete_temp_file(self, filename: str) -> bool:
        """Safely remove a validated staging temp artifact inside storage root."""


class LocalPrivateStorage(StorageBackend):
    """Local filesystem storage enforcing containment, symlink refusal, and atomic writes."""

    def __init__(
        self,
        root_dir: str,
        *,
        forbidden_dirs: Sequence[str] = (),
        max_object_bytes: int = MAX_PACKAGE_BYTES,
        create_root: bool = False,
        clock: Callable[[], float] = now_epoch,
    ) -> None:
        if not isinstance(root_dir, str) or not root_dir.strip() or contains_control_chars(root_dir):
            raise StorageConfigurationError("CRYPTX_STORAGE_PATH must be a non-empty filesystem path.")

        self.max_object_bytes = int(max_object_bytes)
        self.clock = clock
        self.abs_root = os.path.abspath(root_dir.strip())

        if os.path.islink(self.abs_root):
            raise StorageConfigurationError("Private storage root cannot itself be a symbolic link.")
        if os.path.exists(self.abs_root) and not os.path.isdir(self.abs_root):
            raise StorageConfigurationError("Private storage root path points to a non-directory file.")

        self.real_root = os.path.realpath(self.abs_root)
        self._assert_not_in_forbidden_dirs(forbidden_dirs)

        if create_root:
            self.ensure_root_dir()

    def _assert_not_in_forbidden_dirs(self, forbidden_dirs: Sequence[str]) -> None:
        norm_candidates = (
            os.path.normcase(self.abs_root),
            os.path.normcase(self.real_root),
        )
        for forbidden in forbidden_dirs:
            if not forbidden:
                continue
            for norm_forbidden in (
                os.path.normcase(os.path.abspath(forbidden)),
                os.path.normcase(os.path.realpath(forbidden)),
            ):
                for norm_root in norm_candidates:
                    try:
                        if os.path.commonpath([norm_forbidden, norm_root]) == norm_forbidden:
                            raise StorageConfigurationError(
                                "Private storage root cannot be placed inside public or application code directories."
                            )
                    except ValueError:
                        # Different Windows drive letters (e.g., C: vs D:) cannot overlap.
                        continue

    def ensure_root_dir(self) -> None:
        """Create and re-validate private storage directory before filesystem operations."""
        if os.path.islink(self.abs_root):
            raise StorageConfigurationError("Private storage root cannot be a symbolic link.")
        if os.path.exists(self.abs_root) and not os.path.isdir(self.abs_root):
            raise StorageConfigurationError("Private storage root is not a directory.")
        os.makedirs(self.abs_root, exist_ok=True)
        if os.path.islink(self.abs_root) or not os.path.isdir(self.abs_root):
            raise StorageConfigurationError("Private storage root could not be validated as a directory.")
        self.real_root = os.path.realpath(self.abs_root)

    def validate_key(self, key: str) -> str:
        """Allow only strict server-generated 32-hex UUID keys."""
        if not isinstance(key, str) or contains_control_chars(key) or not SAFE_STORAGE_KEY_RE.fullmatch(key):
            raise InvalidStorageKeyError()
        return key

    def _resolve_contained_filename(self, filename: str) -> str:
        if (
            not filename
            or contains_control_chars(filename)
            or "/" in filename
            or "\\" in filename
            or filename in {".", ".."}
        ):
            raise InvalidStorageKeyError()

        candidate = os.path.join(self.real_root, filename)
        if os.path.islink(candidate):
            raise StorageError("Symbolic link detected inside private encrypted storage.")

        real_candidate = os.path.realpath(candidate)
        norm_root = os.path.normcase(self.real_root)
        norm_target = os.path.normcase(real_candidate)
        norm_parent = os.path.normcase(os.path.dirname(real_candidate))

        try:
            contained = os.path.commonpath([norm_root, norm_target]) == norm_root
        except ValueError as exc:
            raise StorageError("Storage path violates root containment.") from exc

        if not contained or norm_parent != norm_root or norm_target == norm_root:
            raise StorageError("Storage path escapes configured private storage root.")

        return real_candidate

    def _object_path(self, key: str) -> str:
        safe_key = self.validate_key(key)
        return self._resolve_contained_filename(f"{safe_key}.cryptx")

    def put_object(self, key: str, data: bytes) -> int:
        """Validate `.cryptx` v1 format, write atomically via temp file in root, and replace target."""
        safe_key = self.validate_key(key)
        if not isinstance(data, (bytes, bytearray)):
            raise StorageError("Encrypted package payload must be binary bytes.")
        payload = bytes(data)

        if len(payload) > self.max_object_bytes:
            raise FileTooLargeError("Encrypted package exceeds private storage size limit.")

        # Ensure only structurally valid .cryptx v1 packages are stored (never plaintext).
        try:
            parse_package(payload)
        except CryptXError as exc:
            if isinstance(exc, FileTooLargeError):
                raise
            raise StorageError("Only valid .cryptx encrypted packages can be stored.") from exc

        self.ensure_root_dir()
        target_path = self._object_path(safe_key)
        tmp_path: str | None = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=self.real_root,
                prefix=f".tmp_{safe_key}_",
                suffix=".part",
                delete=False,
            ) as tmp_handle:
                tmp_path = tmp_handle.name
                view = memoryview(payload)
                offset = 0
                while offset < len(payload):
                    end = min(offset + WRITE_CHUNK_BYTES, len(payload))
                    tmp_handle.write(view[offset:end])
                    offset = end
                tmp_handle.flush()
                os.fsync(tmp_handle.fileno())

            os.replace(tmp_path, target_path)
            tmp_path = None
            return len(payload)
        except Exception as exc:
            if tmp_path and os.path.lexists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            if isinstance(exc, FileTooLargeError):
                raise
            raise StorageError("Failed to store encrypted package safely.") from exc

    def get_object(self, key: str, max_bytes: int | None = None) -> bytes:
        """Verify containment and read bounded encrypted package bytes for key."""
        safe_key = self.validate_key(key)
        if not os.path.isdir(self.real_root):
            raise StoredObjectNotFoundError("Stored encrypted package could not be found.")

        target_path = self._object_path(safe_key)
        effective_max = self.max_object_bytes if max_bytes is None else min(int(max_bytes), self.max_object_bytes)

        try:
            open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(target_path, open_flags)
        except FileNotFoundError as exc:
            raise StoredObjectNotFoundError("Stored encrypted package could not be found.") from exc
        except OSError as exc:
            raise StorageError("Unable to open encrypted storage object safely.") from exc

        try:
            with os.fdopen(fd, "rb") as handle:
                st = os.fstat(handle.fileno())
                if not stat.S_ISREG(st.st_mode):
                    raise StorageError("Stored object is not a regular file.")
                if st.st_size > effective_max:
                    raise FileTooLargeError("Stored encrypted package exceeds maximum size limit.")
                return read_bounded_stream(
                    handle,
                    effective_max,
                    "Stored encrypted package exceeds maximum size limit.",
                )
        except (StoredObjectNotFoundError, FileTooLargeError, StorageError):
            raise
        except OSError as exc:
            raise StorageError("Failed while reading stored encrypted package.") from exc

    def delete_object(self, key: str) -> bool:
        """Delete the regular `.cryptx` object for key; never follow symlinks."""
        safe_key = self.validate_key(key)
        if not os.path.isdir(self.real_root):
            return False

        target_path = self._object_path(safe_key)
        try:
            os.unlink(target_path)
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise StorageError("Failed to delete encrypted package from private storage.") from exc

    def exists(self, key: str) -> bool:
        """Return True when a non-symlink regular file exists for validated key."""
        safe_key = self.validate_key(key)
        if not os.path.isdir(self.real_root):
            return False
        try:
            target_path = self._object_path(safe_key)
        except StorageError:
            return False
        return os.path.isfile(target_path) and not os.path.islink(target_path)

    def list_objects(self) -> list[StoredObjectInfo]:
        """List completed `<32hex>.cryptx` regular files inside private storage root."""
        if not os.path.isdir(self.real_root):
            return []

        items: list[StoredObjectInfo] = []
        with os.scandir(self.real_root) as entries:
            for entry in entries:
                name = entry.name
                if not name.endswith(".cryptx"):
                    continue
                stem = name[:-7]
                if not SAFE_STORAGE_KEY_RE.fullmatch(stem):
                    continue
                if entry.is_symlink() or os.path.islink(entry.path):
                    continue
                st = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    continue
                items.append(
                    StoredObjectInfo(
                        key=stem,
                        size_bytes=int(st.st_size),
                        mtime_epoch=float(st.st_mtime),
                    )
                )
        return items

    def list_temp_files(self) -> list[TempArtifactInfo]:
        """List partial `.tmp_*.part` files inside private storage root without symlinks."""
        if not os.path.isdir(self.real_root):
            return []

        artifacts: list[TempArtifactInfo] = []
        with os.scandir(self.real_root) as entries:
            for entry in entries:
                if not SAFE_TEMP_NAME_RE.fullmatch(entry.name):
                    continue
                if entry.is_symlink() or os.path.islink(entry.path):
                    continue
                st = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    continue
                artifacts.append(
                    TempArtifactInfo(
                        filename=entry.name,
                        size_bytes=int(st.st_size),
                        mtime_epoch=float(st.st_mtime),
                    )
                )
        return artifacts

    def delete_temp_file(self, filename: str) -> bool:
        """Delete a validated `.tmp_*.part` artifact inside storage root safely."""
        if not isinstance(filename, str) or not SAFE_TEMP_NAME_RE.fullmatch(filename):
            raise InvalidStorageKeyError("Invalid staging temp filename.")
        if not os.path.isdir(self.real_root):
            return False
        target_path = self._resolve_contained_filename(filename)
        try:
            os.unlink(target_path)
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise StorageError("Failed to delete temporary storage artifact.") from exc


class PrivateFileStoreService:
    """Coordinate upload encryption, private storage, DB persistence, and compensating cleanup."""

    def __init__(
        self,
        *,
        repo: StoredFileRepository,
        storage: StorageBackend,
        max_plaintext_bytes: int = MAX_PLAINTEXT_BYTES,
    ) -> None:
        self.repo = repo
        self.storage = storage
        self.max_plaintext_bytes = int(max_plaintext_bytes)

    def store_encrypted_upload(
        self,
        *,
        owner_id: str,
        stream: BinaryIO,
        filename: str,
        password: str,
        media_type: str | None = None,
        close_stream: bool = True,
    ) -> StoredFile:
        """
        Validate upload size before encryption, encrypt with crypto.encrypt_bytes(), store
        the `.cryptx` package privately, persist metadata, and clean up if DB persistence fails.
        """
        try:
            self.repo.require_active_owner(owner_id)
            plaintext = read_bounded_stream(
                stream,
                self.max_plaintext_bytes,
                "Input file exceeds the maximum allowed size of 20 MiB.",
            )
        finally:
            if close_stream and hasattr(stream, "close"):
                stream.close()

        safe_filename = sanitize_filename(filename)
        safe_media_type = sanitize_media_type(media_type)
        original_size = len(plaintext)

        package_bytes = encrypt_bytes(
            plaintext=plaintext,
            password_bytes=password,
            filename=safe_filename,
            media_type=safe_media_type,
        )
        # Drop plaintext buffer cleanly after encryption completes.
        del plaintext

        storage_key = generate_storage_key()
        file_id = uuid.uuid4().hex
        self.storage.put_object(storage_key, package_bytes)

        try:
            return self.repo.insert_stored_file(
                file_id=file_id,
                owner_id=owner_id,
                original_filename=safe_filename,
                media_type=safe_media_type,
                encrypted_storage_key=storage_key,
                encrypted_file_size=len(package_bytes),
                original_file_size=original_size,
            )
        except Exception:
            # Compensating rollback: do not leave unreferenced stored object if DB fails.
            try:
                self.storage.delete_object(storage_key)
            except Exception:
                pass
            raise

    def retrieve_owned_package(self, *, file_id: str, owner_id: str) -> tuple[StoredFile, bytes]:
        """Verify ownership and read bounded `.cryptx` package bytes from private storage."""
        record = self.repo.require_owned_active_file(file_id=file_id, owner_id=owner_id)
        package_bytes = self.storage.get_object(
            record.encrypted_storage_key,
            max_bytes=MAX_PACKAGE_BYTES,
        )
        return record, package_bytes

    def delete_owned_file(self, *, file_id: str, owner_id: str) -> StoredFile:
        """Safely transition DB status, remove encrypted package from storage, and mark deleted."""
        self.repo.mark_file_deleting(file_id=file_id, owner_id=owner_id)
        record = self.repo.get_stored_file(file_id)
        assert record is not None
        self.storage.delete_object(record.encrypted_storage_key)
        return self.repo.mark_file_deleted(file_id=file_id, owner_id=owner_id)
