"""RBAC and object-level anti-IDOR authorization tests across student, faculty, and admin."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_idor_blocked_across_student_ids_returns_403(client: TestClient, login_as) -> None:
    """Student Alice can read her own records, but is blocked (403) from Bob's records."""
    alice = login_as("student_alice", "StudentPass#2026!")
    bob = login_as("student_bob", "StudentPass#2026!")

    alice_headers = {"Authorization": f"Bearer {alice['access_token']}"}
    bob_headers = {"Authorization": f"Bearer {bob['access_token']}"}

    alice_id = alice["user"]["id"]
    bob_id = bob["user"]["id"]

    # Self-access allowed
    own_resp = client.get(f"/api/students/{alice_id}/records", headers=alice_headers)
    assert own_resp.status_code == 200
    assert len(own_resp.json()) >= 1
    assert all(r["student_id"] == alice_id for r in own_resp.json())

    # Cross-student IDOR blocked on /api/students/{bob_id}/records
    idor_resp = client.get(f"/api/students/{bob_id}/records", headers=alice_headers)
    assert idor_resp.status_code == 403

    # Cross-student IDOR blocked on individual record ID
    bob_records = client.get(f"/api/students/{bob_id}/records", headers=bob_headers).json()
    bob_record_id = bob_records[0]["id"]

    idor_single = client.get(f"/api/records/{bob_record_id}", headers=alice_headers)
    assert idor_single.status_code == 403


def test_student_blocked_from_faculty_and_admin_endpoints(client: TestClient, login_as) -> None:
    """Students cannot enumerate student lists, alter grades, or read security audit logs."""
    alice = login_as("student_alice", "StudentPass#2026!")
    headers = {"Authorization": f"Bearer {alice['access_token']}"}

    assert client.get("/api/students", headers=headers).status_code == 403
    assert client.get("/api/audit-logs", headers=headers).status_code == 403
    assert client.get("/api/audit-logs/verify", headers=headers).status_code == 403
    assert client.get("/api/security/lockouts", headers=headers).status_code == 403
    assert client.get("/api/users", headers=headers).status_code == 403

    own_records = client.get("/api/records", headers=headers).json()
    assert len(own_records) >= 1
    own_id = own_records[0]["id"]

    grade_tamper = client.put(
        f"/api/records/{own_id}",
        headers=headers,
        json={
            "grade": "A+",
            "gpa_points": 4.0,
            "attendance_pct": 100.0,
            "academic_standing": "Dean's List",
            "faculty_notes": "Self-approved",
        },
    )
    assert grade_tamper.status_code == 403


def test_faculty_scoped_to_assigned_courses_only(client: TestClient, login_as) -> None:
    """Faculty can view/grade their own course records, but get 403 on other instructors' courses."""
    turing = login_as("prof_turing", "FacultySec#2026!")
    lovelace = login_as("prof_lovelace", "FacultySec#2026!")

    turing_headers = {"Authorization": f"Bearer {turing['access_token']}"}
    lovelace_headers = {"Authorization": f"Bearer {lovelace['access_token']}"}

    turing_records = client.get("/api/records", headers=turing_headers).json()
    lovelace_records = client.get("/api/records", headers=lovelace_headers).json()

    assert all(r["course_code"] in {"CS-401", "CS-315"} for r in turing_records)
    assert all(r["course_code"] == "SEC-420" for r in lovelace_records)

    # Turing can update CS-401 record
    cs401_rec = next(r for r in turing_records if r["course_code"] == "CS-401")
    ok_update = client.put(
        f"/api/records/{cs401_rec['id']}",
        headers=turing_headers,
        json={
            "grade": "A",
            "gpa_points": 4.0,
            "attendance_pct": 95.0,
            "academic_standing": "Dean's List",
            "faculty_notes": "Updated after final project defense.",
        },
    )
    assert ok_update.status_code == 200
    assert ok_update.json()["grade"] == "A"

    # Turing cannot read or update Lovelace's SEC-420 record
    sec420_id = lovelace_records[0]["id"]
    assert client.get(f"/api/records/{sec420_id}", headers=turing_headers).status_code == 403
    assert (
        client.put(
            f"/api/records/{sec420_id}",
            headers=turing_headers,
            json={
                "grade": "F",
                "gpa_points": 0.0,
                "attendance_pct": 10.0,
                "academic_standing": "Probation",
                "faculty_notes": "Unauthorized cross-course edit",
            },
        ).status_code
        == 403
    )

    # Faculty cannot access admin audit logs
    assert client.get("/api/audit-logs", headers=turing_headers).status_code == 403


def test_admin_can_access_all_directory_records_and_audit_endpoints(
    client: TestClient, login_as
) -> None:
    """Admin role can view all users, records, and security audit endpoints."""
    admin = login_as("admin_sec", "AdminPortal#2026!")
    headers = {"Authorization": f"Bearer {admin['access_token']}"}

    assert client.get("/api/users", headers=headers).status_code == 200
    assert len(client.get("/api/records", headers=headers).json()) == 4
    assert client.get("/api/audit-logs", headers=headers).status_code == 200
    verify_resp = client.get("/api/audit-logs/verify", headers=headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
