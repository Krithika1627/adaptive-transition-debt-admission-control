"""Shared global stale-debt budget with lazy replenishment (DESIGN.md section 9).

Amounts are stored as floats in hashes (1 debt unit = 1,024 hashes) and should
be compared with tolerance ``1e-6``. All times are virtual seconds supplied by
the caller.
"""

from __future__ import annotations

import threading
from typing import Dict, Optional

from ..protocol.config import LEDGER_ENTRY_BYTES

BUDGET_TOLERANCE = 1e-6


class GlobalBudget:
    """Lazy-replenishing global debt budget.

    Starts full at ``max_hashes``. Replenishment follows::

        available = min(max_hashes, last_value + rate_hashes_per_s * (now - last_time))

    Nothing in this class knows about difficulty; difficulty changes never
    modify the budget in epoch mode.
    """

    def __init__(
        self,
        max_hashes: float,
        rate_hashes_per_s: float = 0.0,
        start_time: float = 0.0,
        lock: Optional[threading.RLock] = None,
    ) -> None:
        if max_hashes < 0:
            raise ValueError("max_hashes must be non-negative")
        if rate_hashes_per_s < 0:
            raise ValueError("rate_hashes_per_s must be non-negative")
        if start_time < 0:
            raise ValueError("start_time must be non-negative")
        self.max_hashes = float(max_hashes)
        self.rate_hashes_per_s = float(rate_hashes_per_s)
        self._available = float(max_hashes)
        self._last_time = float(start_time)
        self._lock = lock if lock is not None else threading.RLock()

    def _compute_available_locked(self, now: float) -> float:
        now = float(now)
        if now < self._last_time:
            raise ValueError(f"cannot move budget time backwards ({now} < {self._last_time})")
        elapsed = now - self._last_time
        if elapsed == 0.0:
            return self._available
        return min(self.max_hashes, self._available + self.rate_hashes_per_s * elapsed)

    def _replenish_locked(self, now: float) -> float:
        now = float(now)
        avail = self._compute_available_locked(now)
        if now > self._last_time:
            self._available = avail
            self._last_time = now
        return self._available

    @staticmethod
    def _check_amount(amount_hashes: float) -> float:
        if amount_hashes < 0:
            raise ValueError("amount_hashes must be non-negative")
        return float(amount_hashes)

    def available(self, now: float) -> float:
        """Apply lazy replenishment up to ``now`` and return the available hashes."""
        with self._lock:
            return self._replenish_locked(now)

    def can_spend(self, amount_hashes: float, now: float) -> bool:
        """Return True if ``amount_hashes`` fits in the budget at ``now``."""
        amount = self._check_amount(amount_hashes)
        with self._lock:
            return amount <= self._replenish_locked(now)

    def spend(self, amount_hashes: float, now: float) -> bool:
        """Atomically deduct ``amount_hashes`` if available at ``now``.

        All-or-nothing: if there is not enough budget, nothing is mutated
        (neither the balance nor the last-updated timestamp) and False is returned.
        """
        amount = self._check_amount(amount_hashes)
        now = float(now)
        with self._lock:
            avail = self._compute_available_locked(now)
            if amount > avail:
                return False
            self._available = avail - amount
            self._last_time = now
            return True

    def reset_full(self, now: float) -> None:
        """Refill the budget to ``max_hashes``.

        COUNTERFACTUAL ONLY: used solely for the reset-per-transition
        amplification experiment, never by A-TDAC in epoch mode.
        """
        now = float(now)
        with self._lock:
            if now < self._last_time:
                raise ValueError(f"cannot move budget time backwards ({now} < {self._last_time})")
            self._available = self.max_hashes
            self._last_time = now

    def snapshot(self) -> Dict[str, float]:
        """Return a comparable copy of the budget state (for invariant I7)."""
        with self._lock:
            return {
                "available": self._available,
                "last_time": self._last_time,
                "max_hashes": self.max_hashes,
                "rate_hashes_per_s": self.rate_hashes_per_s,
            }

    def memory_bytes(self) -> int:
        """Estimated memory footprint: one ledger entry."""
        return LEDGER_ENTRY_BYTES
