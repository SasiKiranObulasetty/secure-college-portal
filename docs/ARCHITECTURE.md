# Architecture & Threat Model — Secure College Portal

## 1. System Architecture

`Secure_College_Portal` is a layered FastAPI + SQLite application designed around defense-in-depth for academic portals.

```mermaid
flowchart LR
    Browser["Browser UI (/frontend)"] -->|"HTTPS / JSON + Bearer JWT"| SecMW["SecurityHeadersMiddleware<br/>(CSP, X-Frame-Options, nosniff)"]
    SecMW --> API["FastAPI Router (/api/*)"]
    API -->|"Auth & Rate Limit"| AuthSvc["auth_service + rate_limiter<br/>(PBKDF2-HMAC-SHA256, HS256 JWT)"]
    API -->|"Input Validation"| Sanitizer["sanitizer<br/>(XSS & SQLi Probe Rejection)"]
    API -->|"RBAC & Anti-IDOR"| PortalSvc["portal_service<br/>(Role + Object Ownership Guards)"]
    AuthSvc --> AuditSvc["audit_service<br/>(SHA-256 Hash Chain)"]
    Sanitizer --> AuditSvc
    PortalSvc --> AuditSvc
    PortalSvc --> DB[("SQLite + SQLAlchemy ORM<br/>+ Immutability Triggers")]
    AuditSvc --> DB
```

## 2. OWASP Top 10 & AppSec Mitigations

| Threat / Weakness | Implemented Control | Module |
|---|---|---|
| **A01 Broken Access Control (IDOR)** | Role checks (`student` / `faculty` / `admin`) combined with object-level ownership (`record.student_id == actor.id` for students; `course.faculty_id == actor.id` for faculty). All denials return `403` and emit `ACCESS_DENIED_403`. | `backend/services/portal_service.py` |
| **A02 Cryptographic Failures** | Per-user 16-byte random salt (`secrets.token_bytes`) + PBKDF2-HMAC-SHA256 (`310,000` default non-test iterations) with constant-time `hmac.compare_digest`. HS256 JWTs enforce `>=32`-character secrets in production. | `backend/services/security.py`, `backend/config.py` |
| **A03 Injection (XSS / SQLi)** | Parameterized SQLAlchemy 2.0 ORM queries everywhere; explicit XSS (`<script>`, `onerror=`, `javascript:`, `<svg>`, `<iframe`) and SQLi probe rejection (`400`) + `INPUT_SANITIZATION_BLOCKED` audit event; strict `textContent` DOM rendering. | `backend/services/sanitizer.py`, `frontend/app.js` |
| **A07 Auth & Brute Force Abuse** | Thread-safe sliding-window login rate limiter keyed on `(username, client_ip)` returning `429 Too Many Requests` + `Retry-After` and generating admin lockout alerts (`LOCKOUT_TRIGGERED`). | `backend/services/rate_limiter.py`, `backend/services/auth_service.py` |
| **A09 Security Logging & Monitoring** | Append-only `security_audit_logs` table protected by SQLite `BEFORE UPDATE` / `BEFORE DELETE` `RAISE(ABORT, ...)` triggers and SHA-256 hash chaining (`prev_hash` -> `entry_hash`). | `backend/services/audit_service.py`, `backend/db.py` |
| **Clickjacking / MIME Sniffing / XSS** | `SecurityHeadersMiddleware` injects strict CSP (`default-src 'self'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Cache-Control: no-store` for `/api/`. | `backend/middleware.py` |

## 3. RBAC & Object-Level Access Matrix

| Endpoint | `student` | `faculty` | `admin` |
|---|---|---|---|
| `GET /api/auth/me` | Own profile | Own profile | Own profile |
| `GET /api/students` | `403 Forbidden` (audited) | Enrolled students in own courses | All students |
| `GET /api/students/{id}/records` | Own `id` only (`403` on other IDs) | Only if student is in faculty's course | All students |
| `GET /api/records/{id}` | Own record only (`403` otherwise) | Own course record only (`403` otherwise) | Any record |
| `PUT /api/records/{id}` | `403 Forbidden` (audited) | Own course record only (`403` otherwise) | Any record |
| `GET /api/audit-logs` & `/verify` | `403 Forbidden` (audited) | `403 Forbidden` (audited) | Full access |
| `GET /api/security/lockouts` & `POST /unlock` | `403 Forbidden` (audited) | `403 Forbidden` (audited) | Full access |

## 4. JWT Lifecycle & Secret Policy

1. `PORTAL_ENV=production` requires `PORTAL_JWT_SECRET` to be set, at least `32` characters long, and distinct from placeholder strings.
2. `PORTAL_ENV=test` allows a safe ephemeral test fallback when no secret is supplied.
3. Token verification inspects `header.alg == "HS256"` and `header.typ == "JWT"` before verifying the HMAC-SHA256 signature with `hmac.compare_digest`, blocking `alg=none` and algorithm confusion attacks.
