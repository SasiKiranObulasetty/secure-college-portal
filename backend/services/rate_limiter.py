"""Thread-safe sliding-window login rate limiter and lockout tracker."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Optional


@dataclass
class _AttemptBucket:
    timestamps: deque[float]
    locked_until: float = 0.0
    username: str = ""
    client_ip: str = ""


class SlidingWindowRateLimiter:
    """Tracks failed login attempts within a sliding time window and enforces lockouts."""

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: int = 300,
        lockout_seconds: int = 300,
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, _AttemptBucket] = {}

    @staticmethod
    def _make_key(username: str, client_ip: str) -> str:
        return f"{username.strip().lower()}::{client_ip.strip()}"

    def _prune(self, bucket: _AttemptBucket, now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket.timestamps and bucket.timestamps[0] <= cutoff:
            bucket.timestamps.popleft()
        if bucket.locked_until and now >= bucket.locked_until:
            bucket.locked_until = 0.0

    def check_locked(
        self, username: str, client_ip: str, now: Optional[float] = None
    ) -> tuple[bool, int]:
        """Return (is_locked, retry_after_seconds) for the given username and client IP."""
        current = time.monotonic() if now is None else now
        key = self._make_key(username, client_ip)
        with self._lock:
            bucket = self._buckets.get(key)
            if not bucket:
                return False, 0
            self._prune(bucket, current)
            if bucket.locked_until > current:
                retry_after = max(1, math.ceil(bucket.locked_until - current))
                return True, retry_after
            return False, 0

    def record_failure(
        self, username: str, client_ip: str, now: Optional[float] = None
    ) -> tuple[bool, bool, int, int]:
        """Record a failed attempt.

        Returns (is_locked, newly_triggered, failed_attempts_in_window, retry_after_seconds).
        """
        current = time.monotonic() if now is None else now
        key = self._make_key(username, client_ip)
        with self._lock:
            bucket = self._buckets.get(key)
            if not bucket:
                bucket = _AttemptBucket(
                    timestamps=deque(),
                    username=username.strip().lower(),
                    client_ip=client_ip.strip(),
                )
                self._buckets[key] = bucket

            self._prune(bucket, current)
            if bucket.locked_until > current:
                retry_after = max(1, math.ceil(bucket.locked_until - current))
                return True, False, len(bucket.timestamps), retry_after

            bucket.timestamps.append(current)
            count = len(bucket.timestamps)
            if count >= self.max_attempts:
                bucket.locked_until = current + self.lockout_seconds
                retry_after = max(1, math.ceil(self.lockout_seconds))
                return True, True, count, retry_after

            return False, False, count, 0

    def record_success(self, username: str, client_ip: str) -> None:
        """Clear failed attempts for the subject after a successful authentication."""
        key = self._make_key(username, client_ip)
        with self._lock:
            self._buckets.pop(key, None)

    def list_active_lockouts(self, now: Optional[float] = None) -> list[dict]:
        """Return all active lockouts for administrative alerting."""
        current = time.monotonic() if now is None else now
        wall_now = time.time()
        results: list[dict] = []
        with self._lock:
            for key, bucket in list(self._buckets.items()):
                self._prune(bucket, current)
                if bucket.locked_until > current:
                    remaining = max(1, math.ceil(bucket.locked_until - current))
                    results.append(
                        {
                            "key": key,
                            "username": bucket.username,
                            "client_ip": bucket.client_ip,
                            "failed_attempts": len(bucket.timestamps),
                            "locked_until_epoch": wall_now + remaining,
                            "remaining_seconds": remaining,
                        }
                    )
        return results

    def unlock(self, username: str, client_ip: Optional[str] = None) -> int:
        """Clear lockouts matching username (and optional client_ip). Returns count cleared."""
        target_user = username.strip().lower()
        cleared = 0
        with self._lock:
            if client_ip:
                key = self._make_key(target_user, client_ip)
                if key in self._buckets:
                    self._buckets.pop(key, None)
                    cleared = 1
            else:
                prefix = f"{target_user}::"
                for key in [k for k in self._buckets if k.startswith(prefix)]:
                    self._buckets.pop(key, None)
                    cleared += 1
        return cleared

    def reset(self) -> None:
        """Clear all rate-limiter state (intended for test isolation)."""
        with self._lock:
            self._buckets.clear()
