"""Pydantic v2 request and response schemas with strict field constraints."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

RoleType = Literal["student", "faculty", "admin"]
GradeType = Literal["A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D", "F", "P", "IP"]


class RegisterRequest(BaseModel):
    """Self-registration schema (always provisions least-privilege 'student' role)."""

    username: str = Field(min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(min_length=5, max_length=120)
    full_name: str = Field(min_length=2, max_length=100)
    department: str = Field(default="Computer Science", min_length=2, max_length=80)
    password: str = Field(min_length=10, max_length=128)


class LoginRequest(BaseModel):
    """Authentication credential payload."""

    username: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=1, max_length=128)


class UserSummary(BaseModel):
    """Public/authorized user representation (never exposes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    full_name: str
    role: str
    department: str
    student_code: Optional[str] = None
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    """Authentication response carrying signed JWT and sanitized user profile."""

    access_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    user: UserSummary


class CourseResponse(BaseModel):
    """Course metadata with assigned instructor name."""

    id: int
    course_code: str
    title: str
    department: str
    credits: int
    semester: str
    faculty_id: int
    faculty_name: str


class AcademicRecordResponse(BaseModel):
    """Academic record DTO scoped by role and ownership guards."""

    id: int
    student_id: int
    student_username: str
    student_name: str
    student_code: Optional[str]
    course_id: int
    course_code: str
    course_title: str
    faculty_id: int
    faculty_name: str
    grade: str
    gpa_points: float
    attendance_pct: float
    academic_standing: str
    faculty_notes: str
    updated_at: datetime


class AcademicRecordUpdateRequest(BaseModel):
    """Faculty/Admin update payload for an existing academic record."""

    grade: GradeType
    gpa_points: float = Field(ge=0.0, le=4.0)
    attendance_pct: float = Field(ge=0.0, le=100.0)
    academic_standing: str = Field(min_length=2, max_length=60)
    faculty_notes: str = Field(default="", max_length=500)


class AuditLogResponse(BaseModel):
    """Immutable security audit log entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    severity: str
    actor_user_id: Optional[int]
    actor_username: Optional[str]
    actor_role: Optional[str]
    target_resource: str
    client_ip: str
    status_code: int
    details: str
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditVerifyResponse(BaseModel):
    """Result of verifying the SHA-256 hash chain across all audit logs."""

    valid: bool
    total_entries: int
    broken_at_id: Optional[int] = None
    message: str


class LockoutStatusResponse(BaseModel):
    """Active rate-limit lockout metadata for admin monitoring."""

    key: str
    username: str
    client_ip: str
    failed_attempts: int
    locked_until_epoch: float
    remaining_seconds: int


class UnlockRequest(BaseModel):
    """Admin request to clear a rate-limit lockout."""

    username: str = Field(min_length=1, max_length=60)
    client_ip: Optional[str] = Field(default=None, max_length=64)
