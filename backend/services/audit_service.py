"""Immutable, hash-chained security audit logging and integrity verification."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.models import SecurityAuditLog

GENESIS_HASH = "0" * 64


def _canonical_timestamp(dt: datetime) -> str:
    """Format timestamp consistently across aware/naive SQLite round-trips."""
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.isoformat(timespec="microseconds")


def compute_entry_hash(
    *,
    prev_hash: str,
    event_type: str,
    severity: str,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    actor_role: Optional[str],
    target_resource: str,
    client_ip: str,
    status_code: int,
    details: str,
    created_at: datetime,
) -> str:
    """Compute SHA-256 digest binding this audit event to the previous log entry."""
    canonical = {
        "prev_hash": prev_hash,
        "event_type": event_type,
        "severity": severity,
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "actor_role": actor_role,
        "target_resource": target_resource,
        "client_ip": client_ip,
        "status_code": status_code,
        "details": details,
        "created_at": _canonical_timestamp(created_at),
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def record_audit_event(
    db: Session,
    *,
    event_type: str,
    severity: str,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    actor_role: Optional[str],
    target_resource: str,
    client_ip: str,
    status_code: int,
    details: str,
) -> SecurityAuditLog:
    """Append an immutable, hash-chained security audit entry."""
    last_hash = db.execute(
        select(SecurityAuditLog.entry_hash).order_by(desc(SecurityAuditLog.id)).limit(1)
    ).scalar_one_or_none()
    prev_hash = last_hash if last_hash else GENESIS_HASH

    created_at = datetime.now(timezone.utc).replace(tzinfo=None)
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        event_type=event_type,
        severity=severity,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_role=actor_role,
        target_resource=target_resource,
        client_ip=client_ip,
        status_code=status_code,
        details=details,
        created_at=created_at,
    )

    entry = SecurityAuditLog(
        event_type=event_type,
        severity=severity,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_role=actor_role,
        target_resource=target_resource,
        client_ip=client_ip,
        status_code=status_code,
        details=details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def list_audit_logs(
    db: Session,
    *,
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 100,
) -> list[SecurityAuditLog]:
    """Query recent security audit events in reverse chronological order."""
    stmt = select(SecurityAuditLog)
    if event_type:
        stmt = stmt.where(SecurityAuditLog.event_type == event_type)
    if severity:
        stmt = stmt.where(SecurityAuditLog.severity == severity)
    stmt = stmt.order_by(desc(SecurityAuditLog.id)).limit(min(max(limit, 1), 500))
    return list(db.execute(stmt).scalars().all())


def verify_audit_chain(db: Session) -> dict:
    """Verify hash-chain continuity and content digests across all audit log entries."""
    entries = list(
        db.execute(select(SecurityAuditLog).order_by(SecurityAuditLog.id.asc())).scalars().all()
    )
    expected_prev = GENESIS_HASH
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_id": entry.id,
                "message": f"Previous hash mismatch at audit entry {entry.id}.",
            }
        expected_digest = compute_entry_hash(
            prev_hash=entry.prev_hash,
            event_type=entry.event_type,
            severity=entry.severity,
            actor_user_id=entry.actor_user_id,
            actor_username=entry.actor_username,
            actor_role=entry.actor_role,
            target_resource=entry.target_resource,
            client_ip=entry.client_ip,
            status_code=entry.status_code,
            details=entry.details,
            created_at=entry.created_at,
        )
        if entry.entry_hash != expected_digest:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_id": entry.id,
                "message": f"Content digest mismatch at audit entry {entry.id}.",
            }
        expected_prev = entry.entry_hash

    return {
        "valid": True,
        "total_entries": len(entries),
        "broken_at_id": None,
        "message": f"All {len(entries)} audit log entries passed SHA-256 chain verification.",
    }
