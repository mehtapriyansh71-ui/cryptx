"""Flask application entrypoint, page routes, and API endpoints for CryptX."""

from __future__ import annotations

import base64
import io
from typing import Any, BinaryIO, Callable, Mapping

from flask import (
    Flask,
    Response,
    jsonify,
    make_response,
    render_template,
    request,
    send_file,
)
from werkzeug.exceptions import BadRequest, HTTPException, MethodNotAllowed, RequestEntityTooLarge

from config import Config, env_sharing_settings
from sharing import EmailTransport, init_sharing_identity, now_epoch
from sharing.storage import StorageBackend
from crypto import (
    CryptXError,
    FileTooLargeError,
    InvalidPasswordError,
    MAX_PACKAGE_BYTES,
    MAX_PLAINTEXT_BYTES,
    decrypt_package,
    encrypt_bytes,
    encrypted_download_filename,
    sanitize_filename,
)
from visualizer import decrypt_and_visualize, encrypt_and_visualize


class _MissingFileError(CryptXError):
    """Raised when a multipart request does not include a file upload."""

    code = "NO_FILE"
    status_code = 400
    default_message = "No file was uploaded. Please select a file and try again."


def _json_error(code: str, message: str, status_code: int) -> Response:
    """Return a consistent, non-cacheable JSON error response."""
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
    return response


def _read_bounded(stream: BinaryIO, max_bytes: int, too_large_message: str) -> bytes:
    """Read an uploaded stream in chunks up to max_bytes without trusting metadata."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = 65536
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise FileTooLargeError(too_large_message)
        chunks.append(chunk)
    return b"".join(chunks)


def _extract_upload_and_password(
    max_file_bytes: int,
    too_large_message: str,
) -> tuple[bytes, str, str | None, str]:
    """Validate and extract multipart file upload and password safely."""
    uploaded = request.files.get("file")
    if uploaded is None or not isinstance(uploaded.filename, str) or uploaded.filename == "":
        if uploaded is not None:
            uploaded.close()
        raise _MissingFileError()

    try:
        if "password" not in request.form:
            raise InvalidPasswordError("Password is required.")
        password = request.form["password"]
        file_bytes = _read_bounded(uploaded.stream, max_file_bytes, too_large_message)
        return file_bytes, uploaded.filename, uploaded.mimetype, password
    finally:
        uploaded.close()


def _binary_attachment_response(payload: bytes, download_name: str) -> Response:
    """Build an octet-stream attachment response with strict anti-caching headers."""
    response = send_file(
        io.BytesIO(payload),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=download_name,
        conditional=False,
        etag=False,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def create_app(
    config_object: type[Config] = Config,
    test_config: Mapping[str, Any] | None = None,
    *,
    sharing_clock: Callable[[], float] = now_epoch,
    transport_override: EmailTransport | None = None,
    storage_override: StorageBackend | None = None,
) -> Flask:
    """Create and configure the CryptX Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_object)
    if config_object is Config:
        app.config.update(env_sharing_settings())
    if test_config is not None:
        app.config.update(test_config)
    init_sharing_identity(
        app,
        clock=sharing_clock,
        transport_override=transport_override,
        storage_override=storage_override,
    )

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(RequestEntityTooLarge)
    def handle_request_too_large(_exc: RequestEntityTooLarge):
        if request.path.startswith("/api/"):
            return _json_error(
                "FILE_TOO_LARGE",
                "Uploaded file exceeds the maximum allowed size of 20 MiB.",
                413,
            )
        return "Request entity too large.", 413

    @app.errorhandler(BadRequest)
    def handle_bad_request(_exc: BadRequest):
        if request.path.startswith("/api/"):
            return _json_error(
                "INVALID_REQUEST",
                "Malformed upload request.",
                400,
            )
        return "Bad request.", 400

    @app.errorhandler(MethodNotAllowed)
    def handle_method_not_allowed(_exc: MethodNotAllowed):
        if request.path.startswith("/api/"):
            return _json_error(
                "METHOD_NOT_ALLOWED",
                "HTTP method not allowed for this endpoint.",
                405,
            )
        return "Method not allowed.", 405

    @app.errorhandler(500)
    def handle_internal_error(_exc: Exception):
        if request.path.startswith("/api/"):
            return _json_error(
                "INTERNAL_ERROR",
                "An internal error occurred while processing the request.",
                500,
            )
        return "Internal server error.", 500

    @app.get("/")
    def index() -> str:
        """Render the CryptX dashboard."""
        return render_template("index.html", active_page="dashboard")

    @app.get("/encrypt")
    def encrypt_page() -> str:
        """Render the Encrypt File page."""
        return render_template("encrypt.html", active_page="encrypt")

    @app.get("/decrypt")
    def decrypt_page() -> str:
        """Render the Decrypt File page."""
        return render_template("decrypt.html", active_page="decrypt")

    @app.get("/mathlab")
    def mathlab_page() -> str:
        """Render the CS35 Math Lab page."""
        return render_template("mathlab.html", active_page="mathlab")

    app.add_url_rule(
        "/math-lab",
        endpoint="mathlab_alias",
        view_func=mathlab_page,
        methods=["GET"],
    )

    @app.get("/about")
    def about_page() -> str:
        """Render the About page."""
        return render_template("about.html", active_page="about")

    @app.get("/visualizer")
    def visualizer_page() -> str:
        """Render the interactive Encryption & Decryption Process Visualizer page."""
        return render_template("visualizer.html", active_page="visualizer")

    @app.get("/health")
    def health() -> Response:
        """Return local application health status."""
        return jsonify({"status": "ok", "application": app.config["APP_NAME"]})

    @app.post("/api/encrypt")
    def api_encrypt() -> Response:
        """Encrypt an uploaded file into a downloadable .cryptx v1 package."""
        try:
            plaintext, raw_filename, media_type, password = _extract_upload_and_password(
                MAX_PLAINTEXT_BYTES,
                "Input file exceeds the maximum allowed size of 20 MiB.",
            )
            package_bytes = encrypt_bytes(
                plaintext=plaintext,
                password_bytes=password,
                filename=raw_filename,
                media_type=media_type,
            )
            download_name = encrypted_download_filename(raw_filename)
            return _binary_attachment_response(package_bytes, download_name)
        except HTTPException:
            raise
        except CryptXError as exc:
            return _json_error(exc.code, exc.user_message, exc.status_code)
        except Exception as exc:
            app.logger.error(
                "Unexpected error on %s: %s",
                request.path,
                type(exc).__name__,
            )
            return _json_error(
                "INTERNAL_ERROR",
                "An internal error occurred while encrypting the file.",
                500,
            )

    @app.post("/api/decrypt")
    def api_decrypt() -> Response:
        """Verify and decrypt an uploaded .cryptx package, returning plaintext only on auth."""
        try:
            package_bytes, _raw_filename, _media_type, password = _extract_upload_and_password(
                MAX_PACKAGE_BYTES,
                "Uploaded .cryptx package exceeds the maximum allowed size.",
            )
            result = decrypt_package(
                package_bytes=package_bytes,
                password_bytes=password,
            )
            safe_download_name = sanitize_filename(result.filename)
            return _binary_attachment_response(result.plaintext, safe_download_name)
        except HTTPException:
            raise
        except CryptXError as exc:
            return _json_error(exc.code, exc.user_message, exc.status_code)
        except Exception as exc:
            app.logger.error(
                "Unexpected error on %s: %s",
                request.path,
                type(exc).__name__,
            )
            return _json_error(
                "INTERNAL_ERROR",
                "An internal error occurred while decrypting the file.",
                500,
            )

    @app.post("/api/visualizer/encrypt")
    def api_visualizer_encrypt() -> Response:
        """Run real encryption and return safe step metadata plus encrypted package download."""
        try:
            plaintext, raw_filename, media_type, password = _extract_upload_and_password(
                MAX_PLAINTEXT_BYTES,
                "Input file exceeds the maximum allowed size of 20 MiB.",
            )
            outcome = encrypt_and_visualize(
                plaintext=plaintext,
                password=password,
                raw_filename=raw_filename,
                media_type=media_type,
            )
            response = make_response(
                jsonify(
                    {
                        "success": True,
                        "mode": "encrypt",
                        "download_filename": outcome.download_filename,
                        "visualization": outcome.visualization,
                        "package_base64": base64.b64encode(outcome.package_bytes).decode("ascii"),
                    }
                ),
                200,
            )
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            return response
        except HTTPException:
            raise
        except CryptXError as exc:
            return _json_error(exc.code, exc.user_message, exc.status_code)
        except Exception as exc:
            app.logger.error(
                "Unexpected error on %s: %s",
                request.path,
                type(exc).__name__,
            )
            return _json_error(
                "INTERNAL_ERROR",
                "An internal error occurred while running the encryption visualizer.",
                500,
            )

    @app.post("/api/visualizer/decrypt")
    def api_visualizer_decrypt() -> Response:
        """Run real container parsing and authenticated decryption with safe step metadata."""
        try:
            package_bytes, raw_filename, _media_type, password = _extract_upload_and_password(
                MAX_PACKAGE_BYTES,
                "Uploaded .cryptx package exceeds the maximum allowed size.",
            )
            outcome = decrypt_and_visualize(
                package_bytes=package_bytes,
                password=password,
                raw_upload_filename=raw_filename,
            )
            if not outcome.success or outcome.decryption_result is None:
                response = make_response(
                    jsonify(
                        {
                            "success": False,
                            "error": {
                                "code": outcome.error_code or "DECRYPTION_FAILED",
                                "message": outcome.error_message or "Decryption failed.",
                            },
                            "visualization": outcome.visualization,
                        }
                    ),
                    outcome.status_code,
                )
                response.headers["Cache-Control"] = "no-store"
                response.headers["Pragma"] = "no-cache"
                return response

            result = outcome.decryption_result
            response = make_response(
                jsonify(
                    {
                        "success": True,
                        "mode": "decrypt",
                        "download_filename": result.filename,
                        "original_size": result.original_size,
                        "visualization": outcome.visualization,
                        "plaintext_base64": base64.b64encode(result.plaintext).decode("ascii"),
                    }
                ),
                200,
            )
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            return response
        except HTTPException:
            raise
        except CryptXError as exc:
            return _json_error(exc.code, exc.user_message, exc.status_code)
        except Exception as exc:
            app.logger.error(
                "Unexpected error on %s: %s",
                request.path,
                type(exc).__name__,
            )
            return _json_error(
                "INTERNAL_ERROR",
                "An internal error occurred while running the decryption visualizer.",
                500,
            )

    return app


app = create_app()


if __name__ == "__main__":
    app.extensions["cryptx_db"].initialize()
    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=app.config["DEBUG"],
    )
