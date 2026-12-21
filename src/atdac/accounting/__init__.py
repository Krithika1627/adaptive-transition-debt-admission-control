"""Accounting layer (Part 2, Chunk A): debt, global budget, client ledger,
epochs, and the atomic combined spend helper (DESIGN.md sections 2, 5 and 9)."""

from __future__ import annotations

from .budget import BUDGET_TOLERANCE, GlobalBudget
from .debt import debt_in_hashes, debt_units, granted_discount_units, is_stale
from .epochs import EpochManager
from .ledger import ClientLedger, HashAmount


def spend_stale(
    budget: GlobalBudget,
    ledger: ClientLedger,
    client_id: str,
    amount_hashes: HashAmount,
    cap_hashes: float,
    now: float,
) -> bool:
    """Atomically charge ``budget`` and ``ledger`` together, or neither.

    Returns True iff both the client cap and the global budget cover
    ``amount_hashes`` at virtual time ``now``. Acquires ``budget._lock`` then
    ``ledger._lock`` so concurrent calls stay atomic whether they share one
    lock (recommended, e.g. ``ServerState.lock``) or hold separate locks.
    """
    with budget._lock:
        with ledger._lock:
            if not ledger.can_spend(client_id, amount_hashes, cap_hashes):
                return False
            if not budget.spend(amount_hashes, now):
                return False
            ledger.add(client_id, amount_hashes)
            return True


__all__ = [
    "BUDGET_TOLERANCE",
    "ClientLedger",
    "EpochManager",
    "GlobalBudget",
    "HashAmount",
    "debt_in_hashes",
    "debt_units",
    "granted_discount_units",
    "is_stale",
    "spend_stale",
]
