# Secure College Portal

An application-security-hardened university academic portal built with **FastAPI**, **SQLAlchemy**, **SQLite**, and a **vanilla HTML/CSS/JS** frontend. It demonstrates defense-in-depth protections against common campus portal vulnerabilities: Insecure Direct Object Reference (IDOR), weak password storage, JWT tampering, brute-force credential stuffing, XSS/SQLi injection, and mutable/missing audit trails.

---

## Overview & Problem

Student and faculty web portals routinely handle sensitive academic transcripts, attendance records, and course evaluations. In real-world assessments, academic portals frequently suffer from:
1. **Broken Object-Level Authorization (IDOR):** Passing another student's numeric ID in `/students/{id}/records` exposes peer grades and standings.
2. **Weak Password Storage & Token Forgery:** Unsalted hashes or unvalidated JWT headers (`alg=none`) enable account takeover.
3. **Brute-Force Credential Abuse:** Missing login throttling allows automated password guessing without alerts.
4. **Injection & Missing Browser Protections:** Unsanitized notes fields and absent CSP / `X-Frame-Options` headers invite stored XSS and clickjacking.
5. **Missing or Tamperable Audit Trails:** Security teams lack verifiable logs of 401/403 denials and account lockouts.

---

## Motivation & Objectives

- Enforce **object-level ownership** alongside **Role-Based Access Control (RBAC)** (`student`, `faculty`, `admin`).
- Implement **cryptographically sound authentication** using per-user salted **PBKDF2-HMAC-SHA256** and **HS256 JWTs** with strict environment secret validation (`>= 32` characters in production, safe test fallback).
- Provide **sliding-window login rate limiting** (`429 Too Many Requests`) with active admin lockout alerts and recovery controls.
- Maintain a **tamper-evident, append-only Security Audit Log** protected by both SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers and a **SHA-256 hash chain**.
- Ship a complete interactive UI served directly at `/` under a strict Content Security Policy with zero inline scripts or styles.

---

## Key Features

- **Per-User Salted PBKDF2-HMAC-SHA256 Hashing:** Unique 16-byte cryptographic salt per account (`secrets.token_bytes(16)`), `310,000` default non-test iterations, and constant-time `hmac.compare_digest` verification.
- **HS256 JWT Authentication & Secret Guard:** Explicit header validation (`alg == "HS256"`, `typ == "JWT"`), HMAC-SHA256 signature verification, expiration enforcement, and startup rejection of missing or `< 32`-character secrets in non-test environments.
- **Strict RBAC + Anti-IDOR Ownership Guards:**
  - `student`: Can view only their own courses and records (`403 Forbidden` on peer student IDs, directory listings, grade edits, or audit logs).
  - `faculty`: Scoped strictly to courses they instruct and students enrolled in those courses (`403 Forbidden` on other instructors' courses or admin endpoints).
  - `admin`: Full directory visibility, active lockout management, and security audit log inspection + hash-chain verification.
- **Sliding-Window Login Rate Limiter:** Tracks failed logins per `(username, client_ip)` in a configurable sliding window, returns HTTP `429` with `Retry-After`, triggers `LOCKOUT_TRIGGERED` alerts, and supports admin unlock (`POST /api/security/unlock`).
- **Input Sanitization & Security Headers Middleware:** Parameterized SQLAlchemy queries, explicit rejection (`400`) and audit logging of XSS/SQLi probes, `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control: no-store` on `/api/*`.
- **Immutable Hash-Chained Audit Log:** Records logins, failures, lockouts, `401` tampered tokens, `403` denials, input sanitization blocks, registrations, and grade updates. Enforces immutability via SQLite triggers and verifies integrity via `GET /api/audit-logs/verify`.
- **Role-Scoped Frontend UI (`/`):** Login/registration tabs, synthetic demo persona quick-fill buttons, role-scoped dashboards, inline grade update form for faculty/admin, security audit log viewer with SHA-256 verification, and an AppSec Guardrail Probe panel.

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Backend Framework** | FastAPI, Starlette Middleware, Uvicorn |
| **Validation & ORM** | Pydantic v2, SQLAlchemy 2.0 |
| **Database** | SQLite (WAL mode, foreign keys, `BEFORE UPDATE`/`DELETE` immutability triggers) |
| **Cryptography** | Python `hashlib.pbkdf2_hmac` (SHA-256), `hmac`, `secrets` (HS256 JWT & SHA-256 audit chain) |
| **Frontend** | Vanilla HTML5, CSS3, ES6 JavaScript (zero inline scripts/styles, `textContent` DOM rendering) |
| **Testing** | Pytest, FastAPI `TestClient` (`httpx`) |

---

## Architecture

```mermaid
flowchart TD
    UI["Web UI (/)<br/>index.html + styles.css + app.js"] -->|"Bearer JWT + JSON"| MW["SecurityHeadersMiddleware<br/>CSP | X-Frame-Options | nosniff | no-store"]
    MW --> API["FastAPI App (/api/* & /health)"]

    API --> Auth["auth_service<br/>PBKDF2-HMAC-SHA256 & HS256 JWT"]
    API --> RL["SlidingWindowRateLimiter<br/>429 Lockouts & Alerts"]
    API --> San["sanitizer<br/>XSS & SQLi Probe Rejection"]
    API --> Portal["portal_service<br/>RBAC & Anti-IDOR Ownership Guards"]

    Auth --> Audit["audit_service<br/>SHA-256 Hash-Chained Logger"]
    San --> Audit
    Portal --> Audit

    Portal --> DB[("SQLite Database<br/>Parameterized ORM + Immutability Triggers")]
    Audit --> DB
```

For full threat modeling, RBAC matrices, and OWASP Top 10 mappings, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Directory Structure

```text
Secure_College_Portal/
├── backend/
│   ├── __init__.py
│   ├── app.py                  # FastAPI factory, lifespan, auth dependencies, API routes, static mount
│   ├── config.py               # Environment config & >=32-char production secret validator
│   ├── db.py                   # SQLite engine, immutability triggers, synthetic seed loader
│   ├── middleware.py           # CSP, X-Frame-Options, nosniff, Referrer-Policy, no-store headers
│   ├── models.py               # SQLAlchemy ORM models (User, Course, AcademicRecord, SecurityAuditLog)
│   ├── schemas.py              # Pydantic v2 request/response schemas
│   └── services/
│       ├── __init__.py
│       ├── audit_service.py    # Append-only SHA-256 hash-chained audit logger & verifier
│       ├── auth_service.py     # Registration, login, lockout & audit integration
│       ├── portal_service.py   # Role-scoped queries & object-level IDOR ownership checks
│       ├── rate_limiter.py     # Thread-safe sliding-window brute-force rate limiter
│       ├── sanitizer.py        # XSS/SQLi probe detection, email & password policy validation
│       └── security.py         # Per-user salted PBKDF2-HMAC-SHA256 & HS256 JWT primitives
├── data/
│   └── seed_portal.json        # Synthetic non-PII university users, courses, and records
├── deploy/
│   ├── .env.example
│   ├── Dockerfile
│   ├── docker-compose.yml
│   └── render.yaml
├── docs/
│   └── ARCHITECTURE.md
├── frontend/
│   ├── app.js
│   ├── index.html
│   └── styles.css
├── tests/
│   ├── conftest.py
│   ├── test_audit_log.py
│   ├── test_auth_and_ratelimit.py
│   ├── test_rbac_and_idor.py
│   ├── test_sanitization_and_headers.py
│   └── test_security_crypto.py
├── .gitignore
├── README.md
└── requirements.txt
```

---

## Prerequisites & Setup

- **Python:** 3.11+ (verified on Python 3.14.0)
- Install dependencies in your virtual environment:

```bash
pip install -r requirements.txt
```

---

## Environment Variables

| Variable | Default (`development`) | Production Requirement | Purpose |
|---|---|---|---|
| `PORTAL_ENV` | `development` | `production` | Controls secret strictness & default PBKDF2 cost (`test` enables safe ephemeral test secret). |
| `PORTAL_JWT_SECRET` | Dev-only fallback | **Required, `>= 32` chars**, non-placeholder | HMAC-SHA256 JWT signing key. |
| `PORTAL_JWT_EXPIRY_MINUTES` | `60` | `15`–`60` recommended | JWT lifetime in minutes. |
| `PORTAL_DB_PATH` | `data/college_portal.db` | Persistent volume path | SQLite database file path. |
| `PORTAL_PBKDF2_ITERATIONS` | `310000` (`50000` in `test`) | `>= 310000` | PBKDF2-HMAC-SHA256 work factor. |
| `PORTAL_RATE_LIMIT_MAX_ATTEMPTS` | `5` | `5` | Max failed attempts in window before lockout (`429`). |
| `PORTAL_RATE_LIMIT_WINDOW_SECONDS` | `300` | `300` | Sliding-window duration in seconds. |
| `PORTAL_RATE_LIMIT_LOCKOUT_SECONDS` | `300` | `300` | Lockout duration in seconds. |
| `PORTAL_SEED_ON_STARTUP` | `true` | `false` (after initial seed) | Loads synthetic dataset when `users` table is empty. |

---

## Verified Run & Test Commands

### Run the Application Locally

```bash
uvicorn backend.app:app --reload --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000/` in a browser (interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs` and health check at `http://127.0.0.1:8000/health`).

### Run the Automated Security Test Suite

Executed from the `Secure_College_Portal` root directory:

```bash
python -m pytest tests -v
```

**Verified Test Result:** **`17 passed, 0 failed`** (`17 passed, 1 warning in 10.60s`), covering:
- **Cryptography & Secret Policy (`tests/test_security_crypto.py`):** Per-user unique PBKDF2-HMAC-SHA256 salts, HS256 JWT verification, payload tampering / `alg=none` downgrade / expired token rejection, and `>= 32`-character production secret enforcement.
- **Auth & Sliding-Window Rate Limiter (`tests/test_auth_and_ratelimit.py`):** Least-privilege student registration, brute-force `429` lockout + `Retry-After` + admin unlock, sliding-window expiration, and `401` on missing/tampered bearer tokens.
- **RBAC & Anti-IDOR (`tests/test_rbac_and_idor.py`):** Cross-student IDOR blocking (`403`) on `/api/students/{id}/records` and `/api/records/{id}`, student restriction from faculty/admin routes, faculty course-ownership scoping, and admin full access.
- **Sanitization & Security Headers (`tests/test_sanitization_and_headers.py`):** CSP (`default-src 'self'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, XSS payload rejection (`400` + audit log), and SQLi probe rejection.
- **Immutable Audit Trail (`tests/test_audit_log.py`):** Verification of login/lockout/401/403 events, SHA-256 hash-chain validation (`/api/audit-logs/verify`), and SQLite trigger enforcement blocking `UPDATE` and `DELETE` on `security_audit_logs`.

---

## Deployment (`deploy/`)

Ready-to-use deployment manifests are included under `deploy/`:
- `deploy/Dockerfile`: Multi-layer `python:3.12-slim` image running as non-root `appuser`.
- `deploy/docker-compose.yml`: Persistent SQLite volume mount and production environment configuration.
- `deploy/render.yaml`: Render Web Service blueprint with auto-generated `PORTAL_JWT_SECRET` and `/health` check.
- `deploy/.env.example`: Production environment variable template.

*(Note: `deploy/Dockerfile` and `deploy/docker-compose.yml` are ready for container environments; because a Docker daemon is not installed on the local Windows host, container image builds were not executed locally.)*

---

## Limitations

- **Single-Process Rate Limiter State:** `SlidingWindowRateLimiter` stores attempt buckets in process memory (`threading.Lock`). For multi-worker or horizontally scaled deployments, back the rate limiter with a shared store such as Redis.
- **SQLite Concurrency:** SQLite WAL mode suits single-node deployments and portfolio verification; high-concurrency production workloads should migrate to PostgreSQL while retaining the SQLAlchemy ORM and trigger-based audit immutability.
- **Browser Session Storage:** The demo UI stores the active JWT in `sessionStorage` for simplicity across page refreshes; high-security production deployments with server-side session gateways should pair short-lived tokens with `HttpOnly; Secure; SameSite=Strict` cookies and CSRF tokens.
