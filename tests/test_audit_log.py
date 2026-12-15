"""Tests for immutable, hash-chained security audit logs and SQLite trigger enforcement."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError


def test_audit_log_records_logins_lockouts_and_denials(client: TestClient, login_as) -> None:
    """Audit log captures login success, 401 tampered JWT, 403 IDOR, and 429 lockout."""
    alice = login_as("student_alice", "StudentPass#2026!")
    alice_headers = {"Authorization": f"Bearer {alice['access_token']}"}

    # Trigger 401 tampered token
    client.get("/api/auth/me", headers={"Authorization": "Bearer a.b.c"})

    # Trigger 403 IDOR
    client.get("/api/students/999/records", headers=alice_headers)

    # Trigger 429 lockout on student_bob
    for i in range(5):
        client.post(
            "/api/auth/login",
            json={"username": "student_bob", "password": f"BadPass#{i}"},
        )

    admin = login_as("admin_sec", "AdminPortal#2026!")
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}

    logs = client.get("/api/audit-logs?limit=100", headers=admin_headers).json()
    event_types = {entry["event_type"] for entry in logs}

    assert "SYSTEM_INITIALIZED" in event_types
    assert "LOGIN_SUCCESS" in event_types
    assert "TOKEN_TAMPERED" in event_types
    assert "ACCESS_DENIED_403" in event_types
    assert "LOGIN_FAILED" in event_types
    assert "LOCKOUT_TRIGGERED" in event_types

    verify = client.get("/api/audit-logs/verify", headers=admin_headers).json()
    assert verify["valid"] is True
    assert verify["total_entries"] >= 8


def test_audit_log_immutability_enforced_by_sqlite_triggers(app, client: TestClient) -> None:
    """SQLite BEFORE UPDATE and BEFORE DELETE triggers must reject any mutation of audit logs."""
    # Ensure at least one audit log exists (SYSTEM_INITIALIZED from seed)
    assert client.get("/health").status_code == 200

    with app.state.engine.begin() as conn:
        with pytest.raises(DatabaseError, match="immutable"):
            conn.execute(text("UPDATE security_audit_logs SET details = 'tampered' WHERE id = 1"))

    with app.state.engine.begin() as conn:
        with pytest.raises(DatabaseError, match="immutable"):
            conn.execute(text("DELETE FROM security_audit_logs WHERE id = 1"))
