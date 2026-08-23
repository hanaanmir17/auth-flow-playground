"""A small in-memory sliding-window rate limiter.

This is intentionally simple (a dict of timestamps per key, guarded by a
lock) rather than backed by Redis or similar -- good enough to demonstrate
brute-force-protection awareness on a login endpoint, and easy to reason
about / unit test. In a multi-process production deployment you would want
a shared store (e.g. Redis) instead, since this state lives in one
process's memory only.
"""
from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, max_attempts: int = 5, window_seconds: int = 60):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _prune_locked(self, key: str, now: float) -> None:
        window_start = now - self.window_seconds
        pruned = [t for t in self._attempts.get(key, []) if t > window_start]
        if pruned:
            self._attempts[key] = pruned
        else:
            self._attempts.pop(key, None)

    def is_allowed(self, key: str) -> bool:
        """Check whether `key` currently has capacity, without consuming it."""
        now = time.time()
        with self._lock:
            self._prune_locked(key, now)
            return len(self._attempts.get(key, [])) < self.max_attempts

    def hit(self, key: str) -> bool:
        """Record an attempt for `key`. Returns True if it was allowed
        (and counted), False if `key` is currently rate-limited (in which
        case nothing is recorded).
        """
        now = time.time()
        with self._lock:
            self._prune_locked(key, now)
            attempts = self._attempts.setdefault(key, [])
            if len(attempts) >= self.max_attempts:
                return False
            attempts.append(now)
            return True

    def remaining_seconds(self, key: str) -> int:
        """Seconds until the oldest recorded attempt falls out of the
        window (i.e. roughly how long until `key` regains capacity)."""
        now = time.time()
        with self._lock:
            self._prune_locked(key, now)
            attempts = self._attempts.get(key, [])
            if not attempts:
                return 0
            oldest = min(attempts)
            return max(0, int(self.window_seconds - (now - oldest)) + 1)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._attempts.clear()
            else:
                self._attempts.pop(key, None)
