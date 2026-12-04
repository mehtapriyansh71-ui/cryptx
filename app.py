"""Minimal Flask application entrypoint for CryptX (Phase 1)."""

from __future__ import annotations

from flask import Flask, Response, jsonify, render_template

from config import Config


def create_app(config_object: type[Config] = Config) -> Flask:
    """Create and configure the CryptX Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_object)

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @app.get("/")
    def index() -> str:
        """Render the minimal Phase 1 home route."""
        return render_template("index.html")

    @app.get("/health")
    def health() -> Response:
        """Return local application health status."""
        return jsonify({"status": "ok", "application": app.config["APP_NAME"]})

    return app


app = create_app()


if __name__ == "__main__":
    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=app.config["DEBUG"],
    )
