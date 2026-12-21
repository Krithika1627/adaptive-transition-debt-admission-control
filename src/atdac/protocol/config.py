"""Configuration, shared constants and reason codes (DESIGN.md sections 2, 5, 6, 11, 12)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from typing import Any, Dict

# 1 debt unit = 1,024 hashes. Internally all amounts are integer hashes.
HASHES_PER_UNIT = 1024

# Estimated entry sizes used for the memory metrics (section 5).
REPLAY_ENTRY_BYTES = 24
LOG_ENTRY_BYTES = 16
LEDGER_ENTRY_BYTES = 24

# Maximum meaningful difficulty for SHA-256.
MAX_DIFFICULTY = 256

RESET_MODES = ("epoch", "transition")
DEBT_MODES = ("peak", "submission")
SOLVE_MODES = ("real", "sampled")


def units_to_hashes(units: float) -> float:
    """Convert debt units to hashes."""
    return units * HASHES_PER_UNIT


def hashes_to_units(hashes: float) -> float:
    """Convert hashes to debt units."""
    return hashes / HASHES_PER_UNIT


class Reason:
    """Reason codes from section 6. ``ACCEPTED`` is used for admitted proofs."""

    ACCEPTED = "accepted"

    # Step 1
    BAD_TAG = "bad_tag"
    # Step 2
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    # Step 3
    UNKNOWN_CLIENT = "unknown_client"
    IDENTITY_MISMATCH = "identity_mismatch"
    BAD_IDENTITY_TAG = "bad_identity_tag"
    # Step 4
    REPLAYED = "replayed"
    # Step 5
    INSUFFICIENT_WORK = "insufficient_work"
    # Step 6 (policy decisions)
    STALE_REJECTED = "stale_rejected"
    GRACE_EXPIRED = "grace_expired"
    COUNT_QUOTA_GLOBAL = "count_quota_global"
    COUNT_QUOTA_CLIENT = "count_quota_client"
    BUDGET_INSUFFICIENT = "budget_insufficient"
    CAP_EXCEEDED = "cap_exceeded"
    # Step 7
    RACE_LOST = "race_lost"

    PIPELINE = (
        BAD_TAG,
        NOT_YET_VALID,
        EXPIRED,
        UNKNOWN_CLIENT,
        IDENTITY_MISMATCH,
        BAD_IDENTITY_TAG,
        REPLAYED,
        INSUFFICIENT_WORK,
    )
    POLICY = (
        STALE_REJECTED,
        GRACE_EXPIRED,
        COUNT_QUOTA_GLOBAL,
        COUNT_QUOTA_CLIENT,
        BUDGET_INSUFFICIENT,
        CAP_EXCEEDED,
    )
    ALL_REJECTIONS = PIPELINE + POLICY + (RACE_LOST,)

    # Rejections that a legitimate client must not retry (section 11).
    SECURITY_FAILURES = frozenset(
        {BAD_TAG, UNKNOWN_CLIENT, IDENTITY_MISMATCH, BAD_IDENTITY_TAG, REPLAYED}
    )


@dataclass(frozen=True)
class Config:
    """All tunable parameters with the defaults of sections 10 to 12.

    Times are virtual seconds. Budget-type values are in debt units, as in the
    design document; use :func:`units_to_hashes` for internal amounts.
    """

    # Protocol
    initial_difficulty: int = 10
    challenge_lifetime: float = 30.0  # L
    grace: float = 3.0  # T (P3 to P5)
    debt_mode: str = "peak"  # "peak" or "submission"
    solve_mode: str = "real"  # "real" or "sampled"

    # Accounting (P4, P5, P7, P8)
    epoch_length: float = 10.0  # E
    budget_units: float = 100.0  # Q
    cap_fraction: float = 0.5  # f
    replenish_rate_units: float = 0.5  # rho, units per second
    count_quota: int = 100  # Qc
    reset_mode: str = "epoch"  # "epoch" or "transition"

    # P7 adaptive allocation (section 10)
    alpha: float = 0.5
    beta: float = 0.5
    s_max: int = 4
    gamma: float = 1.0
    w_min: float = 0.25
    w_max: float = 4.0
    kappa: float = 0.5
    floor_factor: float = 0.25
    ceiling_factor: float = 2.0

    # Simulation (section 11)
    run_length: float = 60.0
    network_delay: float = 0.05
    announcement_delay: float = 0.1

    def __post_init__(self) -> None:
        if not isinstance(self.initial_difficulty, int) or not (
            0 <= self.initial_difficulty <= MAX_DIFFICULTY
        ):
            raise ValueError("initial_difficulty must be an int in [0, 256]")
        if self.challenge_lifetime <= 0:
            raise ValueError("challenge_lifetime must be positive")
        if self.grace < 0:
            raise ValueError("grace must be non-negative")
        if self.epoch_length <= 0:
            raise ValueError("epoch_length must be positive")
        if self.budget_units < 0 or self.replenish_rate_units < 0:
            raise ValueError("budget and replenishment must be non-negative")
        if not (0 < self.cap_fraction <= 1):
            raise ValueError("cap_fraction must be in (0, 1]")
        if self.count_quota < 0:
            raise ValueError("count_quota must be non-negative")
        if self.debt_mode not in DEBT_MODES:
            raise ValueError(f"debt_mode must be one of {DEBT_MODES}")
        if self.solve_mode not in SOLVE_MODES:
            raise ValueError(f"solve_mode must be one of {SOLVE_MODES}")
        if self.reset_mode not in RESET_MODES:
            raise ValueError(f"reset_mode must be one of {RESET_MODES}")

    # Convenience accessors in hashes -------------------------------------
    @property
    def budget_hashes(self) -> float:
        return units_to_hashes(self.budget_units)

    @property
    def replenish_rate_hashes(self) -> float:
        return units_to_hashes(self.replenish_rate_units)

    def with_(self, **changes: Any) -> "Config":
        """Return a copy with some fields changed (validated)."""
        return replace(self, **changes)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Config":
        known = set(cls.__dataclass_fields__)
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown config keys: {sorted(unknown)}")
        return cls(**data)
