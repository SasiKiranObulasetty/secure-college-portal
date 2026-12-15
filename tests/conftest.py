"""Pytest fixtures providing isolated temporary SQLite databases and TestClients."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJ_DIR = Path(__file__).resolve().parent.parent
if str(PROJ_DIR) not in sys.path:
    sys.path.insert(0, str(PROJ_DIR))

from backend.app import create_app
from backend.config import Settings


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated test settings backed by a temporary SQLite database."""
    return Settings(
        env="test",
        jwt_secret="pytest-isolated-signing-secret-at-least-32-chars",
        jwt_algorithm="HS256",
        jwt_expiry_minutes=30,
        db_path=tmp_path / "test_portal.db",
        pbkdf2_iterations=10_000,
        rate_limit_max_attempts=5,
        rate_limit_window_seconds=300,
        rate_limit_lockout_seconds=300,
        seed_on_startup=True,
    )


@pytest.fixture()
def app(test_settings: Settings):
    """Build a fresh FastAPI application instance per test."""
    application = create_app(custom_settings=test_settings)
    yield application
    application.state.rate_limiter.reset()
    application.state.engine.dispose()


@pytest.fixture()
def client(app) -> TestClient:
    """FastAPI TestClient with lifespan startup/shutdown executed."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def login_as(client: TestClient):
    """Helper fixture to authenticate a seeded user and return token + user payload."""

    def _login(username: str, password: str) -> dict:
        resp = client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )
        assert resp.status_code == 200, f"Seed login failed for {username}: {resp.text}"
        return resp.json()

    return _login
