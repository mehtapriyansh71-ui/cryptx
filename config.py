"""Application configuration for CryptX."""

from __future__ import annotations

import os


class Config:
    """Default configuration for the local CryptX Flask application."""

    APP_NAME = "CryptX"
    HOST = os.environ.get("CRYPTX_HOST", "127.0.0.1")
    PORT = int(os.environ.get("CRYPTX_PORT", "5000"))
    DEBUG = os.environ.get("CRYPTX_DEBUG", "0") == "1"

    # File and request size limits (PRD Section 4 FR-02, Section 7.1, Section 8.10)
    MAX_PLAINTEXT_BYTES = 20 * 1024 * 1024  # 20 MiB
    MAX_HEADER_BYTES = 16 * 1024  # 16 KiB
    MAX_PACKAGE_OVERHEAD_BYTES = 8 + 4 + MAX_HEADER_BYTES + 16
    MAX_MULTIPART_OVERHEAD_BYTES = 64 * 1024
    MAX_CONTENT_LENGTH = (
        MAX_PLAINTEXT_BYTES
        + MAX_PACKAGE_OVERHEAD_BYTES
        + MAX_MULTIPART_OVERHEAD_BYTES
    )

    # Password validation boundaries (PRD Section 4 FR-03)
    MIN_ENCRYPT_PASSWORD_CHARS = 12
    MAX_PASSWORD_BYTES = 1024
