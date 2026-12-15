"""FastAPI application entrypoint, dependencies, RBAC routes, and static UI mount."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Iterator, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import BASE_DIR, Settings, load_settings
from backend.db import create_db_engine, create_session_factory, init_db
from backend.middleware import SecurityHeadersMiddleware
from backend.models import User
from backend.schemas import (
    AcademicRecordResponse,
    AcademicRecordUpdateRequest,
    AuditLogResponse,
    AuditVerifyResponse,
    CourseResponse,
    LockoutStatusResponse,
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UnlockRequest,
    UserSummary,
)
from backend.services.audit_service import list_audit_logs, record_audit_event, verify_audit_chain
from backend.services.auth_service import authenticate_user, register_student
from backend.services.portal_service import (
    get_record_by_id,
    get_student_records,
    list_accessible_records,
    list_courses_for_actor,
    list_students_for_actor,
    update_academic_record,
)
from backend.services.rate_limiter import SlidingWindowRateLimiter
from backend.services.sanitizer import UnsafeInputError, sanitize_plain_text
from backend.services.security import TokenValidationError, decode_and_verify_token

FRONTEND_DIR = BASE_DIR / "frontend"


def _ensure_initialized(app: FastAPI) -> None:
    """Idempotently initialize database schema, triggers, and seed data."""
    if getattr(app.state, "initialized", False):
        return
    init_db(app.state.engine, app.state.session_factory, app.state.settings)
    app.state.initialized = True


def create_app(custom_settings: Optional[Settings] = None) -> FastAPI:
    """Construct and configure a Secure College Portal FastAPI instance."""
    settings = custom_settings or load_settings()
    engine = create_db_engine(settings.db_path)
    session_factory = create_session_factory(engine)
    rate_limiter = SlidingWindowRateLimiter(
        max_attempts=settings.rate_limit_max_attempts,
        window_seconds=settings.rate_limit_window_seconds,
        lockout_seconds=settings.rate_limit_lockout_seconds,
    )

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI):
        _ensure_initialized(fastapi_app)
        yield
        fastapi_app.state.engine.dispose()

    fastapi_app = FastAPI(
        title="Secure College Portal",
        description=(
            "AppSec-hardened university portal featuring PBKDF2-HMAC-SHA256 hashing, "
            "HS256 JWT authentication, RBAC + anti-IDOR ownership guards, sliding-window "
            "rate limiting, XSS/SQLi sanitization, and hash-chained immutable audit logging."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    fastapi_app.state.settings = settings
    fastapi_app.state.engine = engine
    fastapi_app.state.session_factory = session_factory
    fastapi_app.state.rate_limiter = rate_limiter
    fastapi_app.state.initialized = False

    fastapi_app.add_middleware(SecurityHeadersMiddleware)

    def get_db(request: Request) -> Iterator[Session]:
        _ensure_initialized(request.app)
        db = request.app.state.session_factory()
        try:
            yield db
        finally:
            db.close()

    def get_client_ip(request: Request) -> str:
        return request.client.host if request.client and request.client.host else "127.0.0.1"

    def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
        client_ip = get_client_ip(request)
        target = f"{request.method} {request.url.path}"
        auth_header = request.headers.get("Authorization", "")

        if not auth_header.startswith("Bearer "):
            record_audit_event(
                db,
                event_type="AUTH_FAILURE_401",
                severity="WARN",
                actor_user_id=None,
                actor_username=None,
                actor_role=None,
                target_resource=target,
                client_ip=client_ip,
                status_code=status.HTTP_401_UNAUTHORIZED,
                details="Missing or malformed Bearer Authorization header.",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        token = auth_header[len("Bearer ") :].strip()
        try:
            payload = decode_and_verify_token(token, request.app.state.settings.jwt_secret)
        except TokenValidationError as exc:
            record_audit_event(
                db,
                event_type="TOKEN_TAMPERED",
                severity="HIGH",
                actor_user_id=None,
                actor_username=None,
                actor_role=None,
                target_resource=target,
                client_ip=client_ip,
                status_code=status.HTTP_401_UNAUTHORIZED,
                details=f"Rejected invalid/tampered JWT: {exc}",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or expired token: {exc}",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        user = db.execute(select(User).where(User.id == payload["user_id"])).scalar_one_or_none()
        if user is None or not user.is_active:
            record_audit_event(
                db,
                event_type="AUTH_FAILURE_401",
                severity="HIGH",
                actor_user_id=payload.get("user_id"),
                actor_username=payload.get("sub"),
                actor_role=payload.get("role"),
                target_resource=target,
                client_ip=client_ip,
                status_code=status.HTTP_401_UNAUTHORIZED,
                details="Token references non-existent or inactive user.",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User session is invalid or inactive.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return user

    def require_admin(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if current_user.role != "admin":
            record_audit_event(
                db,
                event_type="ACCESS_DENIED_403",
                severity="HIGH",
                actor_user_id=current_user.id,
                actor_username=current_user.username,
                actor_role=current_user.role,
                target_resource=f"{request.method} {request.url.path}",
                client_ip=get_client_ip(request),
                status_code=status.HTTP_403_FORBIDDEN,
                details=f"Non-admin role '{current_user.role}' attempted privileged admin action.",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrator privileges required.",
            )
        return current_user

    @fastapi_app.get("/health", tags=["system"])
    def health_check(request: Request) -> dict[str, str]:
        return {
            "status": "ok",
            "service": "Secure_College_Portal",
            "env": request.app.state.settings.env,
        }

    @fastapi_app.post(
        "/api/auth/register",
        response_model=UserSummary,
        status_code=status.HTTP_201_CREATED,
        tags=["auth"],
    )
    def register_endpoint(
        payload: RegisterRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> UserSummary:
        return register_student(
            db=db,
            req=payload,
            settings=request.app.state.settings,
            client_ip=get_client_ip(request),
        )

    @fastapi_app.post("/api/auth/login", response_model=TokenResponse, tags=["auth"])
    def login_endpoint(
        payload: LoginRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> TokenResponse:
        return authenticate_user(
            db=db,
            req=payload,
            settings=request.app.state.settings,
            rate_limiter=request.app.state.rate_limiter,
            client_ip=get_client_ip(request),
        )

    @fastapi_app.get("/api/auth/me", response_model=UserSummary, tags=["auth"])
    def me_endpoint(current_user: User = Depends(get_current_user)) -> UserSummary:
        return UserSummary.model_validate(current_user)

    @fastapi_app.get("/api/students", response_model=list[UserSummary], tags=["portal"])
    def list_students_endpoint(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[UserSummary]:
        return list_students_for_actor(db, current_user, get_client_ip(request))

    @fastapi_app.get(
        "/api/students/{student_id}/records",
        response_model=list[AcademicRecordResponse],
        tags=["portal"],
    )
    def student_records_endpoint(
        student_id: int,
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[AcademicRecordResponse]:
        return get_student_records(
            db,
            target_student_id=student_id,
            actor=current_user,
            client_ip=get_client_ip(request),
        )

    @fastapi_app.get("/api/courses", response_model=list[CourseResponse], tags=["portal"])
    def list_courses_endpoint(
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[CourseResponse]:
        return list_courses_for_actor(db, current_user)

    @fastapi_app.get("/api/records", response_model=list[AcademicRecordResponse], tags=["portal"])
    def list_records_endpoint(
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[AcademicRecordResponse]:
        return list_accessible_records(db, current_user)

    @fastapi_app.get(
        "/api/records/{record_id}",
        response_model=AcademicRecordResponse,
        tags=["portal"],
    )
    def get_record_endpoint(
        record_id: int,
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> AcademicRecordResponse:
        return get_record_by_id(
            db,
            record_id=record_id,
            actor=current_user,
            client_ip=get_client_ip(request),
        )

    @fastapi_app.put(
        "/api/records/{record_id}",
        response_model=AcademicRecordResponse,
        tags=["portal"],
    )
    def update_record_endpoint(
        record_id: int,
        payload: AcademicRecordUpdateRequest,
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> AcademicRecordResponse:
        return update_academic_record(
            db,
            record_id=record_id,
            payload=payload,
            actor=current_user,
            client_ip=get_client_ip(request),
        )

    @fastapi_app.get("/api/users", response_model=list[UserSummary], tags=["admin"])
    def list_all_users_endpoint(
        admin_user: User = Depends(require_admin),
        db: Session = Depends(get_db),
    ) -> list[UserSummary]:
        users = list(db.execute(select(User).order_by(User.id.asc())).scalars().all())
        return [UserSummary.model_validate(u) for u in users]

    @fastapi_app.get("/api/audit-logs", response_model=list[AuditLogResponse], tags=["security"])
    def get_audit_logs_endpoint(
        request: Request,
        event_type: Optional[str] = Query(default=None, max_length=50),
        severity: Optional[str] = Query(default=None, max_length=20),
        limit: int = Query(default=100, ge=1, le=500),
        admin_user: User = Depends(require_admin),
        db: Session = Depends(get_db),
    ) -> list[AuditLogResponse]:
        try:
            clean_event = (
                sanitize_plain_text(event_type, "event_type", check_sqli=True)
                if event_type
                else None
            )
            clean_severity = (
                sanitize_plain_text(severity, "severity", check_sqli=True) if severity else None
            )
        except UnsafeInputError as exc:
            record_audit_event(
                db,
                event_type="INPUT_SANITIZATION_BLOCKED",
                severity="HIGH",
                actor_user_id=admin_user.id,
                actor_username=admin_user.username,
                actor_role=admin_user.role,
                target_resource="GET /api/audit-logs",
                client_ip=get_client_ip(request),
                status_code=status.HTTP_400_BAD_REQUEST,
                details=str(exc),
            )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        rows = list_audit_logs(db, event_type=clean_event, severity=clean_severity, limit=limit)
        return [AuditLogResponse.model_validate(r) for r in rows]

    @fastapi_app.get("/api/audit-logs/verify", response_model=AuditVerifyResponse, tags=["security"])
    def verify_audit_logs_endpoint(
        admin_user: User = Depends(require_admin),
        db: Session = Depends(get_db),
    ) -> AuditVerifyResponse:
        result = verify_audit_chain(db)
        return AuditVerifyResponse(**result)

    @fastapi_app.get(
        "/api/security/lockouts",
        response_model=list[LockoutStatusResponse],
        tags=["security"],
    )
    def list_lockouts_endpoint(
        request: Request,
        admin_user: User = Depends(require_admin),
    ) -> list[LockoutStatusResponse]:
        items = request.app.state.rate_limiter.list_active_lockouts()
        return [LockoutStatusResponse(**item) for item in items]

    @fastapi_app.post("/api/security/unlock", tags=["security"])
    def unlock_account_endpoint(
        payload: UnlockRequest,
        request: Request,
        admin_user: User = Depends(require_admin),
        db: Session = Depends(get_db),
    ) -> dict[str, int | str]:
        try:
            clean_username = sanitize_plain_text(payload.username, "username", check_sqli=True)
        except UnsafeInputError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        cleared = request.app.state.rate_limiter.unlock(clean_username, payload.client_ip)
        record_audit_event(
            db,
            event_type="LOCKOUT_CLEARED",
            severity="INFO",
            actor_user_id=admin_user.id,
            actor_username=admin_user.username,
            actor_role=admin_user.role,
            target_resource=f"lockouts/{clean_username}",
            client_ip=get_client_ip(request),
            status_code=status.HTTP_200_OK,
            details=f"Admin cleared {cleared} active lockout bucket(s) for {clean_username}.",
        )
        return {"status": "unlocked", "username": clean_username, "cleared": cleared}

    if Path(FRONTEND_DIR).exists():
        fastapi_app.mount(
            "/",
            StaticFiles(directory=str(FRONTEND_DIR), html=True),
            name="frontend",
        )

    return fastapi_app


app = create_app()
