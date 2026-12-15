"""Database engine, session management, SQLite immutability triggers, and seed loader."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Iterator

from sqlalchemy import Engine, create_engine, event, select, text
from sqlalchemy.orm import Session, sessionmaker

from backend.config import SEED_DATA_PATH, Settings
from backend.models import AcademicRecord, Base, Course, User
from backend.services.audit_service import record_audit_event
from backend.services.security import hash_password


def create_db_engine(db_path: Path) -> Engine:
    """Create a SQLite SQLAlchemy engine with foreign keys and WAL mode enabled."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a configured SQLAlchemy Session factory."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def install_audit_immutability_triggers(engine: Engine) -> None:
    """Enforce append-only immutability on security_audit_logs at the SQLite level."""
    statements = [
        """
        CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
        BEFORE UPDATE ON security_audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'Security audit logs are immutable and cannot be updated.');
        END;
        """,
        """
        CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
        BEFORE DELETE ON security_audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'Security audit logs are immutable and cannot be deleted.');
        END;
        """,
    ]
    with engine.begin() as conn:
        for stmt in statements:
            conn.execute(text(stmt))


def init_db(engine: Engine, session_factory: sessionmaker[Session], settings: Settings) -> None:
    """Initialize schema, immutability triggers, and idempotent seed data."""
    Base.metadata.create_all(bind=engine)
    install_audit_immutability_triggers(engine)
    if settings.seed_on_startup:
        with session_factory() as db:
            seed_database(db, settings)


def _resolve_seed_password(user_spec: dict, settings: Settings) -> str:
    """Resolve seed user password from env, or safe fallback only in non-production."""
    env_var = user_spec.get("demo_password_env")
    if env_var:
        env_val = os.getenv(env_var)
        if env_val:
            return env_val
    if settings.env == "production":
        return secrets.token_urlsafe(24)
    return str(user_spec["demo_password_fallback"])


def seed_database(db: Session, settings: Settings) -> None:
    """Populate realistic synthetic college portal records if database is empty."""
    existing_user = db.execute(select(User.id).limit(1)).scalar_one_or_none()
    if existing_user is not None:
        return

    if not SEED_DATA_PATH.exists():
        return

    payload = json.loads(SEED_DATA_PATH.read_text(encoding="utf-8"))

    users_by_username: dict[str, User] = {}
    for u in payload.get("users", []):
        raw_pw = _resolve_seed_password(u, settings)
        user = User(
            username=u["username"],
            email=u["email"],
            full_name=u["full_name"],
            role=u["role"],
            department=u["department"],
            student_code=u.get("student_code"),
            password_hash=hash_password(raw_pw, iterations=settings.pbkdf2_iterations),
            is_active=True,
        )
        db.add(user)
        db.flush()
        users_by_username[user.username] = user

    courses_by_code: dict[str, Course] = {}
    for c in payload.get("courses", []):
        faculty = users_by_username[c["faculty_username"]]
        course = Course(
            course_code=c["course_code"],
            title=c["title"],
            department=c["department"],
            credits=int(c["credits"]),
            semester=c["semester"],
            faculty_id=faculty.id,
        )
        db.add(course)
        db.flush()
        courses_by_code[course.course_code] = course

    for r in payload.get("academic_records", []):
        student = users_by_username[r["student_username"]]
        course = courses_by_code[r["course_code"]]
        record = AcademicRecord(
            student_id=student.id,
            course_id=course.id,
            grade=r["grade"],
            gpa_points=float(r["gpa_points"]),
            attendance_pct=float(r["attendance_pct"]),
            academic_standing=r["academic_standing"],
            faculty_notes=r["faculty_notes"],
            updated_by=course.faculty_id,
        )
        db.add(record)

    db.commit()

    record_audit_event(
        db=db,
        event_type="SYSTEM_INITIALIZED",
        severity="INFO",
        actor_user_id=None,
        actor_username="system",
        actor_role="system",
        target_resource="database/seed",
        client_ip="127.0.0.1",
        status_code=200,
        details="Database initialized with synthetic non-PII academic dataset.",
    )


def get_db_session(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """Yield a SQLAlchemy session and guarantee closure."""
    db = session_factory()
    try:
        yield db
    finally:
        db.close()
