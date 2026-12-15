"""SQLAlchemy ORM models for users, courses, academic records, and immutable audit logs."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


class User(Base):
    """Portal user account supporting student, faculty, and admin roles."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(100), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="student", index=True)
    department: Mapped[str] = mapped_column(String(80), nullable=False, default="General Studies")
    student_code: Mapped[Optional[str]] = mapped_column(String(30), unique=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    taught_courses: Mapped[list["Course"]] = relationship(
        "Course", back_populates="faculty", foreign_keys="Course.faculty_id"
    )
    academic_records: Mapped[list["AcademicRecord"]] = relationship(
        "AcademicRecord", back_populates="student", foreign_keys="AcademicRecord.student_id"
    )


class Course(Base):
    """Academic course taught by an assigned faculty member."""

    __tablename__ = "courses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    course_code: Mapped[str] = mapped_column(String(20), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(140), nullable=False)
    department: Mapped[str] = mapped_column(String(80), nullable=False)
    credits: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    semester: Mapped[str] = mapped_column(String(40), nullable=False)
    faculty_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)

    faculty: Mapped["User"] = relationship("User", back_populates="taught_courses", foreign_keys=[faculty_id])
    records: Mapped[list["AcademicRecord"]] = relationship("AcademicRecord", back_populates="course")


class AcademicRecord(Base):
    """Student course grade and standing record protected by object-level ownership checks."""

    __tablename__ = "academic_records"
    __table_args__ = (UniqueConstraint("student_id", "course_id", name="uq_student_course"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    course_id: Mapped[int] = mapped_column(ForeignKey("courses.id"), nullable=False, index=True)
    grade: Mapped[str] = mapped_column(String(8), nullable=False)
    gpa_points: Mapped[float] = mapped_column(Float, nullable=False)
    attendance_pct: Mapped[float] = mapped_column(Float, nullable=False)
    academic_standing: Mapped[str] = mapped_column(String(60), nullable=False, default="Good Standing")
    faculty_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    student: Mapped["User"] = relationship(
        "User", back_populates="academic_records", foreign_keys=[student_id]
    )
    course: Mapped["Course"] = relationship("Course", back_populates="records")


class SecurityAuditLog(Base):
    """Append-only, hash-chained security audit trail."""

    __tablename__ = "security_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    actor_username: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
    actor_role: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    target_resource: Mapped[str] = mapped_column(String(160), nullable=False)
    client_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
