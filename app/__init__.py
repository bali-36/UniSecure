"""Flask application factory for UniSecure (Phase 3 Hardened Version)."""

from pathlib import Path

from flask import Flask, abort, request

from app.models.db import close_db
from app.services.auth_service import get_csrf_token, validate_csrf_token
from config.settings import Config
from database.init_db import init_db


def create_app(config_override: dict | None = None) -> Flask:
    """Create and configure the hardened UniSecure Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.from_object(Config)
    if config_override:
        app.config.update(config_override)

    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    init_db(app.config["DATABASE_PATH"], app.config["UPLOAD_FOLDER"])

    app.teardown_appcontext(close_db)

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": get_csrf_token}

    @app.before_request
    def enforce_csrf_for_web_forms():
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not request.path.startswith("/api/"):
            submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not validate_csrf_token(submitted):
                abort(403, description="Invalid or missing CSRF token")

    @app.after_request
    def apply_security_headers(response):
        # Strict CORS allowlist (VULN-07 mitigation)
        origin = request.headers.get("Origin")
        allowed = app.config.get("CORS_ALLOWED_ORIGINS", [])
        if origin and origin in allowed:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-CSRF-Token"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"

        # Defense-in-depth security headers (VULN-05 / VULN-08 / clickjacking mitigation)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' https://cdn.jsdelivr.net; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    from app.routes.api import api_bp
    from app.routes.web import web_bp

    app.register_blueprint(web_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    return app
