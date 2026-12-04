"""Flask application entrypoint and page routes for CryptX."""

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
