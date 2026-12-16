"""Hardened application configuration for UniSecure (Phase 3)."""

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


class Config:
    """Security-hardened configuration loaded from environment."""

    BASE_DIR = BASE_DIR
    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    JWT_SECRET = os.getenv("JWT_SECRET") or secrets.token_hex(32)
    DATABASE_PATH = os.getenv(
        "DATABASE_PATH", str(BASE_DIR / "instance" / "unisecure.db")
    )
    UPLOAD_FOLDER = os.getenv(
        "UPLOAD_FOLDER", str(BASE_DIR / "instance" / "uploads")
    )
    # Explicit CORS allowlist (no wildcard reflection with credentials)
    CORS_ALLOWED_ORIGINS = [
        o.strip()
        for o in os.getenv(
            "CORS_ALLOWED_ORIGINS",
            "http://127.0.0.1:5000,http://localhost:5000",
        ).split(",")
        if o.strip()
    ]
    ALLOWED_UPLOAD_EXTENSIONS = {"pdf", "txt", "png", "jpg", "jpeg", "docx", "csv"}
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "0") == "1"
    JWT_EXPIRY_HOURS = 1
    LOGIN_RATE_LIMIT = 10
    LOGIN_RATE_WINDOW_SECONDS = 60
    TESTING = False
