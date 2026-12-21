"""Replay state: the consumed-ID set of every admitted proof (sections 5 and 6)."""

from __future__ import annotations

import threading
from typing import Dict, Optional

from .config import REPLAY_ENTRY_BYTES


class ReplayStore:
    """IDs of admitted proofs (fresh and stale), kept until challenge expiry.

    ``consume`` is an atomic test-and-set, so of any number of concurrent
    attempts to consume the same id exactly one succeeds.
    """

    def __init__(self, lock: Optional[threading.RLock] = None) -> None:
        self._lock = lock if lock is not None else threading.RLock()
        self._consumed: Dict[bytes, float] = {}

    def is_consumed(self, challenge_id: bytes) -> bool:
        """Peek (step 4). Does not change state."""
        with self._lock:
            return bytes(challenge_id) in self._consumed

    def consume(self, challenge_id: bytes, expiry: float) -> bool:
        """Mark ``challenge_id`` consumed. Returns False if it already was."""
        key = bytes(challenge_id)
        with self._lock:
            if key in self._consumed:
                return False
            self._consumed[key] = float(expiry)
            return True

    def prune(self, now: float) -> int:
        """Remove only ids whose challenge has expired (expiry < now). Returns the count."""
        with self._lock:
            expired = [k for k, exp in self._consumed.items() if exp < now]
            for k in expired:
                del self._consumed[k]
            return len(expired)

    def snapshot(self) -> Dict[bytes, float]:
        with self._lock:
            return dict(self._consumed)

    def __len__(self) -> int:
        with self._lock:
            return len(self._consumed)

    def memory_bytes(self) -> int:
        return len(self) * REPLAY_ENTRY_BYTES
