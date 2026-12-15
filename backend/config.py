"""Application configuration with strict production secret validation."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "college_portal.db"
SEED_DATA_PATH = BASE_DIR / "data" / "seed_portal.json"

MIN_PRODUCTION_SECRET_LENGTH = 32
_TEST_DEFAULT_SECRET = "test-env-ephemeral-signing-key-32bytes-min"
_KNOWN_INSECURE_SECRETS = {
    "changeme",
    "secret",
    "default-secret",
    "replace-with-a-32-plus-char-random-secret",
    "supersecret",
}


def validate_jwt_secret(secret: str | None, env: str) -> str:
    """Validate JWT signing secret according to deployment environment.

    In production (or any non-test environment without explicit dev override),
    a secret of at least 32 characters is mandatory. In test mode, a safe
    ephemeral fallback is allowed if no secret is injected.
    """
    normalized_env = (env or "production").strip().lower()
    cleaned = (secret or "").strip()

    if normalized_env == "test":
        if cleaned:
            return cleaned
        return _TEST_DEFAULT_SECRET

    if not cleaned:
        raise RuntimeError(
            "PORTAL_JWT_SECRET environment variable must be set in non-test environments."
        )
    if len(cleaned) < MIN_PRODUCTION_SECRET_LENGTH:
        raise RuntimeError(
            f"PORTAL_JWT_SECRET must be at least {MIN_PRODUCTION_SECRET_LENGTH} characters "
            f"in {normalized_env} mode (got {len(cleaned)})."
        )
    if cleaned.lower() in _KNOWN_INSECURE_SECRETS:
        raise RuntimeError("PORTAL_JWT_SECRET cannot use an insecure placeholder value.")
    return cleaned


@dataclass(frozen=True)
class Settings:
    """Immutable runtime configuration loaded from environment variables."""

    env: str
    jwt_secret: str
    jwt_algorithm: str
    jwt_expiry_minutes: int
    db_path: Path
    pbkdf2_iterations: int
    rate_limit_max_attempts: int
    rate_limit_window_seconds: int
    rate_limit_lockout_seconds: int
    seed_on_startup: bool


def load_settings() -> Settings:
    """Load and validate application settings from process environment."""
    env = os.getenv("PORTAL_ENV", "development").strip().lower()
    raw_secret = os.getenv("PORTAL_JWT_SECRET")

    # Allow smooth local development startup if developer hasn't exported a secret yet,
    # while strictly enforcing >=32 chars in production and whenever a secret is provided.
    if env == "development" and not raw_secret:
        raw_secret = "dev-local-only-secret-change-before-prod-99"

    jwt_secret = validate_jwt_secret(raw_secret, env)

    default_iterations = 50_000 if env == "test" else 310_000
    iterations = int(os.getenv("PORTAL_PBKDF2_ITERATIONS", str(default_iterations)))
    if env == "production" and iterations < 310_000:
        raise RuntimeError("PORTAL_PBKDF2_ITERATIONS must be >= 310000 in production.")

    db_path = Path(os.getenv("PORTAL_DB_PATH", str(DEFAULT_DB_PATH)))

    return Settings(
        env=env,
        jwt_secret=jwt_secret,
        jwt_algorithm="HS256",
        jwt_expiry_minutes=int(os.getenv("PORTAL_JWT_EXPIRY_MINUTES", "60")),
        db_path=db_path,
        pbkdf2_iterations=iterations,
        rate_limit_max_attempts=int(os.getenv("PORTAL_RATE_LIMIT_MAX_ATTEMPTS", "5")),
        rate_limit_window_seconds=int(os.getenv("PORTAL_RATE_LIMIT_WINDOW_SECONDS", "300")),
        rate_limit_lockout_seconds=int(os.getenv("PORTAL_RATE_LIMIT_LOCKOUT_SECONDS", "300")),
        seed_on_startup=os.getenv("PORTAL_SEED_ON_STARTUP", "true").strip().lower() == "true",
    )
