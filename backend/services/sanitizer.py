"""Input sanitization, XSS/SQLi detection, and output encoding utilities."""

from __future__ import annotations

import html
import re

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_XSS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("script tag", re.compile(r"<\s*/?\s*script\b", re.IGNORECASE)),
    ("javascript URI", re.compile(r"(?:javascript|vbscript)\s*:", re.IGNORECASE)),
    ("data HTML URI", re.compile(r"data\s*:\s*text/html", re.IGNORECASE)),
    ("inline event handler", re.compile(r"\bon[a-z]{2,20}\s*=", re.IGNORECASE)),
    (
        "dangerous HTML element",
        re.compile(r"<\s*(?:iframe|svg|object|embed|applet|meta|link|base|form|img)\b", re.IGNORECASE),
    ),
    ("DOM script sink", re.compile(r"\b(?:document\.cookie|window\.location|eval\s*\()", re.IGNORECASE)),
    ("generic HTML tag", re.compile(r"<[a-zA-Z!/][^>]*>")),
)

_SQLI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("UNION SELECT probe", re.compile(r"\bunion\b\s+(?:all\s+)?\bselect\b", re.IGNORECASE)),
    ("tautology probe", re.compile(r"(?:'|\"|\b)\s*(?:or|and)\s+1\s*=\s*1\b", re.IGNORECASE)),
    ("stacked SQL command", re.compile(r";\s*(?:drop|delete|insert|update|alter|truncate|exec)\b", re.IGNORECASE)),
    ("SQL comment injection", re.compile(r"(?:'|\")\s*(?:--|#|/\*)")),
)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class UnsafeInputError(ValueError):
    """Raised when user input contains potentially malicious HTML/XSS or SQLi payloads."""

    def __init__(self, field: str, reason: str) -> None:
        self.field = field
        self.reason = reason
        super().__init__(f"Rejected unsafe input in '{field}': {reason}.")


def escape_html(value: str) -> str:
    """Encode HTML special characters for safe rendering."""
    return html.escape(value, quote=True)


def sanitize_plain_text(value: str, field_name: str, *, check_sqli: bool = True) -> str:
    """Validate and normalize plain-text input, rejecting XSS and SQLi payloads."""
    if not isinstance(value, str):
        raise UnsafeInputError(field_name, "expected string input")

    cleaned = _CONTROL_CHARS_RE.sub("", value).strip()

    for label, pattern in _XSS_PATTERNS:
        if pattern.search(cleaned):
            raise UnsafeInputError(field_name, f"disallowed {label} detected")

    if check_sqli:
        for label, pattern in _SQLI_PATTERNS:
            if pattern.search(cleaned):
                raise UnsafeInputError(field_name, f"disallowed {label} detected")

    return cleaned


def validate_email(email: str) -> str:
    """Sanitize and validate an email address."""
    cleaned = sanitize_plain_text(email, "email", check_sqli=True)
    if not _EMAIL_RE.match(cleaned):
        raise UnsafeInputError("email", "invalid email format")
    return cleaned.lower()


def validate_password_policy(password: str) -> None:
    """Enforce baseline password complexity without corrupting special characters."""
    if len(password) < 10:
        raise UnsafeInputError("password", "must be at least 10 characters long")
    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    if not (has_upper and has_lower and has_digit):
        raise UnsafeInputError(
            "password",
            "must include uppercase, lowercase, and numeric characters",
        )
