"""Authentication, registration, and lockout-aware login service."""

from __future__ import annotations

import secrets
from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.config import Settings
from backend.models import User
from backend.schemas import LoginRequest, RegisterRequest, TokenResponse, UserSummary
from backend.services.audit_service import record_audit_event
from backend.services.rate_limiter import SlidingWindowRateLimiter
from backend.services.sanitizer import (
    UnsafeInputError,
    sanitize_plain_text,
    validate_email,
    validate_password_policy,
)
from backend.services.security import create_access_token, hash_password, verify_password

# Precomputed dummy hash so unknown-username logins still pay PBKDF2 cost.
_DUMMY_HASH = hash_password("DummyTimingConstantPass#2026", iterations=50_000)


def register_student(
    db: Session,
    req: RegisterRequest,
    settings: Settings,
    client_ip: str,
) -> UserSummary:
    """Register a new least-privilege student account after strict input sanitization."""
    try:
        username = sanitize_plain_text(req.username, "username", check_sqli=True)
        full_name = sanitize_plain_text(req.full_name, "full_name", check_sqli=True)
        department = sanitize_plain_text(req.department, "department", check_sqli=True)
        email = validate_email(req.email)
        validate_password_policy(req.password)
    except UnsafeInputError as exc:
        record_audit_event(
            db,
            event_type="INPUT_SANITIZATION_BLOCKED",
            severity="HIGH",
            actor_user_id=None,
            actor_username=req.username[:40],
            actor_role="anonymous",
            target_resource="POST /api/auth/register",
            client_ip=client_ip,
            status_code=status.HTTP_400_BAD_REQUEST,
            details=str(exc),
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    existing = db.execute(
        select(User).where((User.username == username) | (User.email == email))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email is already registered.",
        )

    total_users = db.execute(select(func.count(User.id))).scalar_one()
    student_code = f"STU-2026-{101 + int(total_users) + secrets.randbelow(900)}"

    user = User(
        username=username,
        email=email,
        full_name=full_name,
        role="student",  # Self-registration always enforces least privilege.
        department=department,
        student_code=student_code,
        password_hash=hash_password(req.password, iterations=settings.pbkdf2_iterations),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        event_type="USER_REGISTERED",
        severity="INFO",
        actor_user_id=user.id,
        actor_username=user.username,
        actor_role=user.role,
        target_resource=f"users/{user.id}",
        client_ip=client_ip,
        status_code=status.HTTP_201_CREATED,
        details=f"Registered student account {user.username} ({user.student_code}).",
    )
    return UserSummary.model_validate(user)


def authenticate_user(
    db: Session,
    req: LoginRequest,
    settings: Settings,
    rate_limiter: SlidingWindowRateLimiter,
    client_ip: str,
) -> TokenResponse:
    """Authenticate a user with sliding-window brute-force lockout and audit logging."""
    try:
        username = sanitize_plain_text(req.username, "username", check_sqli=True)
    except UnsafeInputError as exc:
        record_audit_event(
            db,
            event_type="INPUT_SANITIZATION_BLOCKED",
            severity="HIGH",
            actor_user_id=None,
            actor_username=req.username[:40],
            actor_role="anonymous",
            target_resource="POST /api/auth/login",
            client_ip=client_ip,
            status_code=status.HTTP_400_BAD_REQUEST,
            details=str(exc),
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    is_locked, retry_after = rate_limiter.check_locked(username, client_ip)
    if is_locked:
        record_audit_event(
            db,
            event_type="LOCKOUT_BLOCKED",
            severity="HIGH",
            actor_user_id=None,
            actor_username=username,
            actor_role="unknown",
            target_resource="POST /api/auth/login",
            client_ip=client_ip,
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            details=f"Blocked login attempt during active lockout ({retry_after}s remaining).",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Account temporarily locked due to repeated failed attempts. Retry in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    stored_hash = user.password_hash if user is not None else _DUMMY_HASH
    password_ok = verify_password(req.password, stored_hash) and user is not None

    if not password_ok:
        locked_now, newly_triggered, attempts_count, lock_retry = rate_limiter.record_failure(
            username, client_ip
        )
        record_audit_event(
            db,
            event_type="LOGIN_FAILED",
            severity="WARN",
            actor_user_id=user.id if user else None,
            actor_username=username,
            actor_role=user.role if user else "unknown",
            target_resource="POST /api/auth/login",
            client_ip=client_ip,
            status_code=status.HTTP_401_UNAUTHORIZED,
            details=f"Invalid credentials (attempt {attempts_count}/{settings.rate_limit_max_attempts}).",
        )
        if locked_now:
            if newly_triggered:
                record_audit_event(
                    db,
                    event_type="LOCKOUT_TRIGGERED",
                    severity="CRITICAL",
                    actor_user_id=user.id if user else None,
                    actor_username=username,
                    actor_role=user.role if user else "unknown",
                    target_resource="POST /api/auth/login",
                    client_ip=client_ip,
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    details=(
                        f"Brute-force threshold exceeded ({attempts_count} failures); "
                        f"locked for {lock_retry}s."
                    ),
                )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Too many failed login attempts. Account locked for {lock_retry} seconds."
                ),
                headers={"Retry-After": str(lock_retry)},
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        record_audit_event(
            db,
            event_type="ACCESS_DENIED_403",
            severity="HIGH",
            actor_user_id=user.id,
            actor_username=user.username,
            actor_role=user.role,
            target_resource="POST /api/auth/login",
            client_ip=client_ip,
            status_code=status.HTTP_403_FORBIDDEN,
            details="Login attempted on disabled account.",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled.",
        )

    rate_limiter.record_success(username, client_ip)
    token = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        student_code=user.student_code,
        secret=settings.jwt_secret,
        expires_minutes=settings.jwt_expiry_minutes,
    )
    record_audit_event(
        db,
        event_type="LOGIN_SUCCESS",
        severity="INFO",
        actor_user_id=user.id,
        actor_username=user.username,
        actor_role=user.role,
        target_resource="POST /api/auth/login",
        client_ip=client_ip,
        status_code=status.HTTP_200_OK,
        details=f"Authenticated {user.role} session.",
    )
    return TokenResponse(
        access_token=token,
        expires_in_seconds=settings.jwt_expiry_minutes * 60,
        user=UserSummary.model_validate(user),
    )
