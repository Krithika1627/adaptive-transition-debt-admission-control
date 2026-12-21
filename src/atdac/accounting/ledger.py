"""Per-client epoch ledger for stale admissions (DESIGN.md section 9).

Tracks each client's admitted stale debt (in hashes) and stale admission count
for the current epoch, plus the global stale admission count and the previous
epoch's per-client values (used by P7 adaptive allocation).

Counters reset only via :meth:`ClientLedger.roll_to` at an epoch boundary, or
via :meth:`ClientLedger.reset_all` in the counterfactual reset-per-transition mode.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, Optional, Union

from ..protocol.config import LEDGER_ENTRY_BYTES

HashAmount = Union[int, float]


class ClientLedger:
    """Per-client and global stale-admission counters scoped to an epoch."""

    def __init__(self, lock: Optional[threading.RLock] = None) -> None:
        self._lock = lock if lock is not None else threading.RLock()
        self._epoch: int = 0
        self._spent: Dict[str, HashAmount] = {}
        self._count: Dict[str, int] = {}
        self._total_count: int = 0
        self._prev_spent: Dict[str, HashAmount] = {}
        self._prev_count: Dict[str, int] = {}

    @staticmethod
    def _check_non_negative(name: str, value: float) -> None:
        if value < 0:
            raise ValueError(f"{name} must be non-negative")

    def roll_to(self, epoch_index: int) -> bool:
        """Advance to ``epoch_index``.

        When ``epoch_index`` strictly increases, moves current counters to
        previous and resets current counters, returning True. Returns False if
        ``epoch_index`` equals the current epoch. Raises ValueError if it moves
        backwards.
        """
        if not isinstance(epoch_index, int) or isinstance(epoch_index, bool) or epoch_index < 0:
            raise ValueError("epoch_index must be a non-negative integer")
        with self._lock:
            if epoch_index < self._epoch:
                raise ValueError(f"cannot roll ledger backwards ({epoch_index} < {self._epoch})")
            if epoch_index == self._epoch:
                return False
            self._prev_spent = self._spent
            self._prev_count = self._count
            self._spent = {}
            self._count = {}
            self._total_count = 0
            self._epoch = epoch_index
            return True

    def spent(self, client_id: str) -> HashAmount:
        """Debt hashes admitted to ``client_id`` in the current epoch."""
        with self._lock:
            return self._spent.get(client_id, 0)

    def count(self, client_id: str) -> int:
        """Number of stale admissions for ``client_id`` in the current epoch."""
        with self._lock:
            return self._count.get(client_id, 0)

    def total_count(self) -> int:
        """Total stale admissions across all clients in the current epoch."""
        with self._lock:
            return self._total_count

    def previous_spent(self, client_id: str) -> HashAmount:
        """Debt hashes admitted to ``client_id`` in the previous epoch."""
        with self._lock:
            return self._prev_spent.get(client_id, 0)

    def previous_count(self, client_id: str) -> int:
        """Number of stale admissions for ``client_id`` in the previous epoch."""
        with self._lock:
            return self._prev_count.get(client_id, 0)

    def can_spend(self, client_id: str, amount_hashes: float, cap_hashes: float) -> bool:
        """Return True if ``spent(client_id) + amount_hashes <= cap_hashes``."""
        self._check_non_negative("amount_hashes", amount_hashes)
        self._check_non_negative("cap_hashes", cap_hashes)
        with self._lock:
            return self._spent.get(client_id, 0) + amount_hashes <= cap_hashes

    def add(self, client_id: str, amount_hashes: HashAmount) -> None:
        """Record an admitted stale proof for ``client_id``."""
        self._check_non_negative("amount_hashes", amount_hashes)
        with self._lock:
            self._spent[client_id] = self._spent.get(client_id, 0) + amount_hashes
            self._count[client_id] = self._count.get(client_id, 0) + 1
            self._total_count += 1

    def reset_all(self) -> None:
        """Clear all current and previous counters.

        COUNTERFACTUAL ONLY: used solely for the reset-per-transition
        amplification experiment, never by A-TDAC in epoch mode.
        """
        with self._lock:
            self._spent = {}
            self._count = {}
            self._total_count = 0
            self._prev_spent = {}
            self._prev_count = {}

    def snapshot(self) -> Dict[str, Any]:
        """Return a comparable copy of all ledger counters (for invariant I7)."""
        with self._lock:
            return {
                "epoch": self._epoch,
                "spent": dict(self._spent),
                "count": dict(self._count),
                "total_count": self._total_count,
                "previous_spent": dict(self._prev_spent),
                "previous_count": dict(self._prev_count),
            }

    def memory_bytes(self) -> int:
        """Estimated memory footprint: stored client entries * LEDGER_ENTRY_BYTES."""
        with self._lock:
            return (len(self._spent) + len(self._prev_spent)) * LEDGER_ENTRY_BYTES
