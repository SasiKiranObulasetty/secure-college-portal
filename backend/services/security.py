"""Cryptographic primitives: per-user salted PBKDF2-HMAC-SHA256 and HS256 JWTs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Optional


class TokenValidationError(Exception):
    """Raised when a JWT fails structural, signature, algorithm, or expiry checks."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    if not encoded or not isinstance(encoded, str):
        raise TokenValidationError("Empty or invalid token segment.")
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode(encoded + padding)
    except Exception as exc:
        raise TokenValidationError("Malformed base64url segment.") from exc


def hash_password(password: str, iterations: int = 310_000) -> str:
    """Hash a password using a unique 16-byte cryptographic salt and PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password must not be empty.")
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return (
        f"pbkdf2_sha256${iterations}$"
        f"{_b64url_encode(salt)}${_b64url_encode(derived)}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash in constant time."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        if iterations < 1:
            return False
        salt = _b64url_decode(parts[2])
        expected_dk = _b64url_decode(parts[3])
    except Exception:
        return False

    candidate_dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate_dk, expected_dk)


def create_access_token(
    *,
    user_id: int,
    username: str,
    role: str,
    student_code: Optional[str],
    secret: str,
    expires_minutes: int = 60,
    now_ts: Optional[int] = None,
) -> str:
    """Mint an HMAC-SHA256 signed JWT with explicit HS256 header and expiration."""
    issued_at = int(time.time()) if now_ts is None else int(now_ts)
    expires_at = issued_at + (expires_minutes * 60)

    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": username,
        "user_id": user_id,
        "role": role,
        "student_code": student_code,
        "iat": issued_at,
        "exp": expires_at,
        "jti": secrets.token_hex(12),
    }

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(signature)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def decode_and_verify_token(
    token: str,
    secret: str,
    now_ts: Optional[int] = None,
) -> dict[str, Any]:
    """Verify HS256 signature, header algorithm, required claims, and token expiration."""
    if not token or not isinstance(token, str):
        raise TokenValidationError("Missing bearer token.")

    parts = token.strip().split(".")
    if len(parts) != 3:
        raise TokenValidationError("JWT must contain exactly three segments.")

    header_b64, payload_b64, sig_b64 = parts

    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
    except TokenValidationError:
        raise
    except Exception as exc:
        raise TokenValidationError("Invalid JWT header encoding.") from exc

    if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise TokenValidationError("Unsupported or tampered JWT algorithm header.")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    provided_sig = _b64url_decode(sig_b64)

    if not hmac.compare_digest(expected_sig, provided_sig):
        raise TokenValidationError("Invalid JWT signature.")

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise TokenValidationError("Invalid JWT payload encoding.") from exc

    if not isinstance(payload, dict):
        raise TokenValidationError("JWT payload must be a JSON object.")

    current_time = int(time.time()) if now_ts is None else int(now_ts)
    exp = payload.get("exp")
    if not isinstance(exp, int):
        raise TokenValidationError("JWT missing integer expiration claim.")
    if current_time >= exp:
        raise TokenValidationError("JWT has expired.")

    if not payload.get("sub") or not isinstance(payload.get("user_id"), int) or not payload.get("role"):
        raise TokenValidationError("JWT missing required subject claims.")

    return payload
