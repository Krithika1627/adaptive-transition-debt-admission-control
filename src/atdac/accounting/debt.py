"""Transition-debt helpers (DESIGN.md section 2).

Thin wrappers over :func:`atdac.protocol.difficulty.debt_hashes` and
:func:`atdac.protocol.difficulty.is_stale` so accounting and policies share one
definition of staleness and debt.
"""

from __future__ import annotations

from ..protocol.config import hashes_to_units
from ..protocol.difficulty import debt_hashes, is_stale


def debt_in_hashes(issued_diff: int, peak: int, d_now: int, mode: str = "peak") -> int:
    """Return the stale-proof debt in hashes under ``mode`` ("peak" or "submission")."""
    if mode == "peak" and not is_stale(issued_diff, peak):
        return 0
    return debt_hashes(issued_diff, peak, d_now, mode)


def debt_units(issued_diff: int, peak: int, d_now: int, mode: str = "peak") -> float:
    """Return the stale-proof debt in debt units (1 unit = 1,024 hashes)."""
    return hashes_to_units(debt_in_hashes(issued_diff, peak, d_now, mode))


__all__ = ["debt_in_hashes", "debt_units", "is_stale"]
