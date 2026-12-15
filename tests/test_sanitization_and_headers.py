"""Tests for HTTP security headers middleware and XSS/SQLi input sanitization."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_security_headers_present_on_frontend_and_api(client: TestClient, login_as) -> None:
    """Every response must include CSP, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy."""
    ui_resp = client.get("/")
    assert ui_resp.status_code == 200
    assert "default-src 'self'" in ui_resp.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in ui_resp.headers["Content-Security-Policy"]
    assert ui_resp.headers["X-Frame-Options"] == "DENY"
    assert ui_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert ui_resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"

    alice = login_as("student_alice", "StudentPass#2026!")
    api_resp = client.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {alice['access_token']}"}
    )
    assert api_resp.status_code == 200
    assert api_resp.headers["X-Frame-Options"] == "DENY"
    assert api_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert api_resp.headers["Cache-Control"] == "no-store"


def test_xss_payload_rejected_and_audited(client: TestClient, login_as) -> None:
    """XSS payloads in registration or faculty notes are rejected with 400 and audited."""
    xss_reg = client.post(
        "/api/auth/register",
        json={
            "username": "xss_tester",
            "email": "xss@northbridge.edu.example",
            "full_name": "<script>alert('xss')</script>",
            "department": "Computer Science",
            "password": "ValidPass#2026",
        },
    )
    assert xss_reg.status_code == 400

    turing = login_as("prof_turing", "FacultySec#2026!")
    turing_headers = {"Authorization": f"Bearer {turing['access_token']}"}
    rec_id = client.get("/api/records", headers=turing_headers).json()[0]["id"]

    for payload in (
        "<img src=x onerror=alert(1)>",
        "javascript:alert(document.cookie)",
        "<svg onload=alert(1)>",
    ):
        bad_note = client.put(
            f"/api/records/{rec_id}",
            headers=turing_headers,
            json={
                "grade": "A",
                "gpa_points": 4.0,
                "attendance_pct": 95.0,
                "academic_standing": "Good Standing",
                "faculty_notes": payload,
            },
        )
        assert bad_note.status_code == 400

    admin = login_as("admin_sec", "AdminPortal#2026!")
    logs = client.get(
        "/api/audit-logs?event_type=INPUT_SANITIZATION_BLOCKED",
        headers={"Authorization": f"Bearer {admin['access_token']}"},
    ).json()
    assert len(logs) >= 4


def test_sqli_probe_rejected_safely(client: TestClient, login_as) -> None:
    """SQL injection probes in text fields are rejected cleanly without affecting DB."""
    sqli_reg = client.post(
        "/api/auth/register",
        json={
            "username": "sqli_user",
            "email": "sqli@northbridge.edu.example",
            "full_name": "Bob'; DROP TABLE users; --",
            "department": "Computer Science",
            "password": "ValidPass#2026",
        },
    )
    assert sqli_reg.status_code == 400

    turing = login_as("prof_turing", "FacultySec#2026!")
    turing_headers = {"Authorization": f"Bearer {turing['access_token']}"}
    rec_id = client.get("/api/records", headers=turing_headers).json()[0]["id"]

    sqli_note = client.put(
        f"/api/records/{rec_id}",
        headers=turing_headers,
        json={
            "grade": "B",
            "gpa_points": 3.0,
            "attendance_pct": 88.0,
            "academic_standing": "Good Standing",
            "faculty_notes": "Notes ' OR 1=1 --",
        },
    )
    assert sqli_note.status_code == 400
