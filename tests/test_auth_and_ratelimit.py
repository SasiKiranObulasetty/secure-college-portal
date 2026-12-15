"""Integration and unit tests for registration, JWT auth, and brute-force rate limiting."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.services.rate_limiter import SlidingWindowRateLimiter


def test_register_student_enforces_least_privilege_and_login(client: TestClient) -> None:
    """Self-registration provisions 'student' role and supports authenticated login."""
    reg_resp = client.post(
        "/api/auth/register",
        json={
            "username": "jordan_s",
            "email": "Jordan.Smith@northbridge.edu.example",
            "full_name": "Jordan Smith",
            "department": "Computer Science",
            "password": "JordanStrong#2026",
        },
    )
    assert reg_resp.status_code == 201
    created = reg_resp.json()
    assert created["role"] == "student"
    assert created["student_code"].startswith("STU-2026-")
    assert "password_hash" not in created

    login_resp = client.post(
        "/api/auth/login",
        json={"username": "jordan_s", "password": "JordanStrong#2026"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]

    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "jordan_s"


def test_bruteforce_sliding_window_lockout_returns_429_and_alert(
    client: TestClient, login_as
) -> None:
    """Repeated failed logins trigger 429 lockout, block valid password, and create admin alert."""
    for idx in range(4):
        resp = client.post(
            "/api/auth/login",
            json={"username": "student_alice", "password": f"WrongPass#{idx}"},
        )
        assert resp.status_code == 401

    # 5th failed attempt exceeds sliding-window limit and locks out
    lock_resp = client.post(
        "/api/auth/login",
        json={"username": "student_alice", "password": "WrongPass#final"},
    )
    assert lock_resp.status_code == 429
    assert int(lock_resp.headers["Retry-After"]) >= 1

    # Even the correct password is blocked while locked out
    blocked_valid = client.post(
        "/api/auth/login",
        json={"username": "student_alice", "password": "StudentPass#2026!"},
    )
    assert blocked_valid.status_code == 429

    # Admin sees active lockout alert and can unlock
    admin_auth = login_as("admin_sec", "AdminPortal#2026!")
    admin_headers = {"Authorization": f"Bearer {admin_auth['access_token']}"}

    lockouts_resp = client.get("/api/security/lockouts", headers=admin_headers)
    assert lockouts_resp.status_code == 200
    lockouts = lockouts_resp.json()
    assert any(item["username"] == "student_alice" for item in lockouts)

    unlock_resp = client.post(
        "/api/security/unlock",
        headers=admin_headers,
        json={"username": "student_alice"},
    )
    assert unlock_resp.status_code == 200
    assert unlock_resp.json()["cleared"] >= 1

    # Valid login succeeds after admin unlock
    recovered = client.post(
        "/api/auth/login",
        json={"username": "student_alice", "password": "StudentPass#2026!"},
    )
    assert recovered.status_code == 200


def test_sliding_window_expires_old_failures() -> None:
    """Sliding window forgets failures older than window_seconds."""
    limiter = SlidingWindowRateLimiter(max_attempts=3, window_seconds=60, lockout_seconds=120)
    # 2 failures at t=100, t=105
    assert limiter.record_failure("alice", "10.0.0.1", now=100.0)[0] is False
    assert limiter.record_failure("alice", "10.0.0.1", now=105.0)[0] is False

    # 1 failure at t=170 (previous two expired >60s ago) -> should not lock
    locked, _, count, _ = limiter.record_failure("alice", "10.0.0.1", now=170.0)
    assert locked is False
    assert count == 1


def test_missing_or_tampered_bearer_token_returns_401(client: TestClient, login_as) -> None:
    """Missing, malformed, or tampered JWTs must return 401 Unauthorized."""
    assert client.get("/api/auth/me").status_code == 401
    assert (
        client.get("/api/auth/me", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401
    )

    alice = login_as("student_alice", "StudentPass#2026!")
    token = alice["access_token"]
    parts = token.split(".")
    tampered = f"{parts[0]}.{parts[1]}.tamperedsig123"

    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {tampered}"})
    assert resp.status_code == 401
