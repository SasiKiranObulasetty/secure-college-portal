"""Role-based and object-level ownership access control for college portal resources."""

from __future__ import annotations

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from backend.models import AcademicRecord, Course, User
from backend.schemas import (
    AcademicRecordResponse,
    AcademicRecordUpdateRequest,
    CourseResponse,
    UserSummary,
)
from backend.services.audit_service import record_audit_event
from backend.services.sanitizer import UnsafeInputError, sanitize_plain_text


def _deny_403(
    db: Session,
    *,
    actor: User,
    target_resource: str,
    client_ip: str,
    details: str,
    message: str,
) -> None:
    record_audit_event(
        db,
        event_type="ACCESS_DENIED_403",
        severity="HIGH",
        actor_user_id=actor.id,
        actor_username=actor.username,
        actor_role=actor.role,
        target_resource=target_resource,
        client_ip=client_ip,
        status_code=status.HTTP_403_FORBIDDEN,
        details=details,
    )
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=message)


def _to_record_dto(record: AcademicRecord) -> AcademicRecordResponse:
    return AcademicRecordResponse(
        id=record.id,
        student_id=record.student_id,
        student_username=record.student.username,
        student_name=record.student.full_name,
        student_code=record.student.student_code,
        course_id=record.course_id,
        course_code=record.course.course_code,
        course_title=record.course.title,
        faculty_id=record.course.faculty_id,
        faculty_name=record.course.faculty.full_name,
        grade=record.grade,
        gpa_points=record.gpa_points,
        attendance_pct=record.attendance_pct,
        academic_standing=record.academic_standing,
        faculty_notes=record.faculty_notes,
        updated_at=record.updated_at,
    )


def list_students_for_actor(db: Session, actor: User, client_ip: str) -> list[UserSummary]:
    """List students visible to the actor's role (denied for students)."""
    if actor.role == "student":
        _deny_403(
            db,
            actor=actor,
            target_resource="GET /api/students",
            client_ip=client_ip,
            details="Student attempted to enumerate student directory.",
            message="Access denied: students cannot list other student accounts.",
        )

    if actor.role == "faculty":
        stmt = (
            select(User)
            .join(AcademicRecord, AcademicRecord.student_id == User.id)
            .join(Course, Course.id == AcademicRecord.course_id)
            .where(User.role == "student", Course.faculty_id == actor.id)
            .distinct()
            .order_by(User.id.asc())
        )
    else:
        stmt = select(User).where(User.role == "student").order_by(User.id.asc())

    users = list(db.execute(stmt).scalars().all())
    return [UserSummary.model_validate(u) for u in users]


def list_courses_for_actor(db: Session, actor: User) -> list[CourseResponse]:
    """List courses scoped to the actor's role."""
    base = select(Course).options(joinedload(Course.faculty))
    if actor.role == "student":
        stmt = (
            base.join(AcademicRecord, AcademicRecord.course_id == Course.id)
            .where(AcademicRecord.student_id == actor.id)
            .distinct()
            .order_by(Course.course_code.asc())
        )
    elif actor.role == "faculty":
        stmt = base.where(Course.faculty_id == actor.id).order_by(Course.course_code.asc())
    else:
        stmt = base.order_by(Course.course_code.asc())

    courses = list(db.execute(stmt).scalars().all())
    return [
        CourseResponse(
            id=c.id,
            course_code=c.course_code,
            title=c.title,
            department=c.department,
            credits=c.credits,
            semester=c.semester,
            faculty_id=c.faculty_id,
            faculty_name=c.faculty.full_name,
        )
        for c in courses
    ]


def list_accessible_records(db: Session, actor: User) -> list[AcademicRecordResponse]:
    """List academic records authorized for the current user's role and ownership."""
    stmt = select(AcademicRecord).options(
        joinedload(AcademicRecord.student),
        joinedload(AcademicRecord.course).joinedload(Course.faculty),
    )
    if actor.role == "student":
        stmt = stmt.where(AcademicRecord.student_id == actor.id)
    elif actor.role == "faculty":
        stmt = stmt.join(Course, Course.id == AcademicRecord.course_id).where(
            Course.faculty_id == actor.id
        )

    stmt = stmt.order_by(AcademicRecord.id.asc())
    records = list(db.execute(stmt).scalars().all())
    return [_to_record_dto(r) for r in records]


def get_student_records(
    db: Session,
    *,
    target_student_id: int,
    actor: User,
    client_ip: str,
) -> list[AcademicRecordResponse]:
    """Fetch academic records for a target student with strict IDOR prevention."""
    target_resource = f"GET /api/students/{target_student_id}/records"

    if actor.role == "student" and target_student_id != actor.id:
        _deny_403(
            db,
            actor=actor,
            target_resource=target_resource,
            client_ip=client_ip,
            details=(
                f"Blocked IDOR attempt: student {actor.username} (id={actor.id}) "
                f"requested records for student_id={target_student_id}."
            ),
            message="Access denied: you may only view your own academic records.",
        )

    target_user = db.execute(
        select(User).where(User.id == target_student_id, User.role == "student")
    ).scalar_one_or_none()
    if target_user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found.")

    stmt = (
        select(AcademicRecord)
        .options(
            joinedload(AcademicRecord.student),
            joinedload(AcademicRecord.course).joinedload(Course.faculty),
        )
        .where(AcademicRecord.student_id == target_student_id)
    )

    if actor.role == "faculty":
        stmt = stmt.join(Course, Course.id == AcademicRecord.course_id).where(
            Course.faculty_id == actor.id
        )

    records = list(db.execute(stmt.order_by(AcademicRecord.id.asc())).scalars().all())
    if actor.role == "faculty" and not records:
        _deny_403(
            db,
            actor=actor,
            target_resource=target_resource,
            client_ip=client_ip,
            details=(
                f"Faculty {actor.username} requested records for student_id={target_student_id} "
                "outside their assigned courses."
            ),
            message="Access denied: student is not enrolled in any of your courses.",
        )

    return [_to_record_dto(r) for r in records]


def get_record_by_id(
    db: Session,
    *,
    record_id: int,
    actor: User,
    client_ip: str,
) -> AcademicRecordResponse:
    """Fetch a single academic record enforcing object-level ownership checks."""
    target_resource = f"GET /api/records/{record_id}"
    record = db.execute(
        select(AcademicRecord)
        .options(
            joinedload(AcademicRecord.student),
            joinedload(AcademicRecord.course).joinedload(Course.faculty),
        )
        .where(AcademicRecord.id == record_id)
    ).scalar_one_or_none()

    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Academic record not found.")

    if actor.role == "student" and record.student_id != actor.id:
        _deny_403(
            db,
            actor=actor,
            target_resource=target_resource,
            client_ip=client_ip,
            details=(
                f"Blocked IDOR attempt: student {actor.username} (id={actor.id}) "
                f"requested record_id={record_id} owned by student_id={record.student_id}."
            ),
            message="Access denied: you do not own this academic record.",
        )

    if actor.role == "faculty" and record.course.faculty_id != actor.id:
        _deny_403(
            db,
            actor=actor,
            target_resource=target_resource,
            client_ip=client_ip,
            details=(
                f"Faculty {actor.username} attempted read on record_id={record_id} "
                f"in unassigned course {record.course.course_code}."
            ),
            message="Access denied: you are not the assigned instructor for this course.",
        )

    return _to_record_dto(record)


def update_academic_record(
    db: Session,
    *,
    record_id: int,
    payload: AcademicRecordUpdateRequest,
    actor: User,
    client_ip: str,
) -> AcademicRecordResponse:
    """Update grade/notes on an academic record with RBAC, ownership, and XSS sanitization."""
    target_resource = f"PUT /api/records/{record_id}"

    if actor.role == "student":
        _deny_403(
            db,
            actor=actor,
            target_resource=target_resource,
            client_ip=client_ip,
            details=f"Student {actor.username} attempted to modify academic record_id={record_id}.",
            message="Access denied: students cannot modify academic records.",
        )

    record = db.execute(
        select(AcademicRecord)
        .options(
            joinedload(AcademicRecord.student),
            joinedload(AcademicRecord.course).joinedload(Course.faculty),
        )
        .where(AcademicRecord.id == record_id)
    ).scalar_one_or_none()
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Academic record not found.")

    if actor.role == "faculty" and record.course.faculty_id != actor.id:
        _deny_403(
            db,
            actor=actor,
            target_resource=target_resource,
            client_ip=client_ip,
            details=(
                f"Faculty {actor.username} attempted write on unassigned course "
                f"{record.course.course_code} (record_id={record_id})."
            ),
            message="Access denied: you may only grade courses you instruct.",
        )

    try:
        clean_standing = sanitize_plain_text(
            payload.academic_standing, "academic_standing", check_sqli=True
        )
        clean_notes = sanitize_plain_text(payload.faculty_notes, "faculty_notes", check_sqli=True)
    except UnsafeInputError as exc:
        record_audit_event(
            db,
            event_type="INPUT_SANITIZATION_BLOCKED",
            severity="HIGH",
            actor_user_id=actor.id,
            actor_username=actor.username,
            actor_role=actor.role,
            target_resource=target_resource,
            client_ip=client_ip,
            status_code=status.HTTP_400_BAD_REQUEST,
            details=str(exc),
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    old_grade = record.grade
    record.grade = payload.grade
    record.gpa_points = payload.gpa_points
    record.attendance_pct = payload.attendance_pct
    record.academic_standing = clean_standing
    record.faculty_notes = clean_notes
    record.updated_by = actor.id
    db.commit()
    db.refresh(record)

    record_audit_event(
        db,
        event_type="RECORD_UPDATED",
        severity="INFO",
        actor_user_id=actor.id,
        actor_username=actor.username,
        actor_role=actor.role,
        target_resource=f"records/{record.id}",
        client_ip=client_ip,
        status_code=status.HTTP_200_OK,
        details=(
            f"Updated {record.student.username} / {record.course.course_code}: "
            f"grade {old_grade} -> {record.grade}."
        ),
    )
    return _to_record_dto(record)
