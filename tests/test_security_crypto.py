"""Unit tests for PBKDF2-HMAC-SHA256 password hashing, HS256 JWTs, and secret policy."""

from __future__ import annotations

import base64
import json
import time

import pytest

from backend.config import validate_jwt_secret
from backend.services.security import (
    TokenValidationError,
    create_access_token,
    decode_and_verify_token,
    hash_password,
    verify_password,
)


def _b64u(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_pbkdf2_per_user_unique_salt_and_verification() -> None:
    """Same plaintext password must yield distinct per-user salts and digests."""
    h1 = hash_password("StudentPass#2026!", iterations=10_000)
    h2 = hash_password("StudentPass#2026!", iterations=10_000)

    assert h1 != h2
    assert h1.startswith("pbkdf2_sha256$10000$")
    assert verify_password("StudentPass#2026!", h1) is True
    assert verify_password("StudentPass#2026!", h2) is True
    assert verify_password("WrongPassword#2026!", h1) is False
    assert verify_password("StudentPass#2026!", "malformed-hash") is False


def test_jwt_hs256_roundtrip_and_tampering_rejected() -> None:
    """Valid HS256 JWTs verify cleanly; tampered payloads, signatures, or alg=none fail."""
    secret = "unit-test-hmac-sha256-secret-key-32-plus-chars"
    now = 1_700_000_000
    token = create_access_token(
        user_id=42,
        username="student_alice",
        role="student",
        student_code="STU-2026-101",
        secret=secret,
        expires_minutes=15,
        now_ts=now,
    )

    claims = decode_and_verify_token(token, secret, now_ts=now + 60)
    assert claims["user_id"] == 42
    assert claims["sub"] == "student_alice"
    assert claims["role"] == "student"

    # Tamper role claim in payload without re-signing
    header_b64, payload_b64, sig_b64 = token.split(".")
    tampered_payload = _b64u(
        {
            "sub": "student_alice",
            "user_id": 42,
            "role": "admin",
            "student_code": "STU-2026-101",
            "iat": now,
            "exp": now + 900,
        }
    )
    with pytest.raises(TokenValidationError):
        decode_and_verify_token(f"{header_b64}.{tampered_payload}.{sig_b64}", secret, now_ts=now + 60)

    # Reject alg=none downgrade attack
    none_header = _b64u({"alg": "none", "typ": "JWT"})
    with pytest.raises(TokenValidationError):
        decode_and_verify_token(f"{none_header}.{payload_b64}.", secret, now_ts=now + 60)

    # Reject wrong signing secret
    with pytest.raises(TokenValidationError):
        decode_and_verify_token(token, "wrong-secret-key-of-sufficient-length-1234", now_ts=now + 60)


def test_jwt_expired_token_rejected() -> None:
    """Expired tokens must raise TokenValidationError."""
    secret = "unit-test-hmac-sha256-secret-key-32-plus-chars"
    now = int(time.time())
    token = create_access_token(
        user_id=1,
        username="admin_sec",
        role="admin",
        student_code=None,
        secret=secret,
        expires_minutes=5,
        now_ts=now - 600,
    )
    with pytest.raises(TokenValidationError, match="expired"):
        decode_and_verify_token(token, secret, now_ts=now)


def test_production_secret_requires_minimum_32_chars() -> None:
    """Production enforces >=32-character secret while test env provides safe fallback."""
    with pytest.raises(RuntimeError):
        validate_jwt_secret(None, "production")

    with pytest.raises(RuntimeError):
        validate_jwt_secret("too-short-secret", "production")

    with pytest.raises(RuntimeError):
        validate_jwt_secret("replace-with-a-32-plus-char-random-secret", "production")

    strong = "A9!kP2#mQ7$xL4&zR8*vN3@wT6^yB1+c"
    assert validate_jwt_secret(strong, "production") == strong

    # Safe test env override
    test_fallback = validate_jwt_secret(None, "test")
    assert len(test_fallback) >= 32
