"""Simulation layer (Part 3): seeded event engine, legitimate clients, attackers and scenarios."""

from .attackers import Attacker, FlipAttacker, PrecomputationAttacker, solve_within_budget
from .clients import (
    HASH_RATES,
    LegitClient,
    Request,
    assign_profiles,
    expected_solve_time,
    prob_already_qualifies,
    sample_best_zeros,
    sample_solve_time,
)
from .engine import Engine, EventQueue, InvariantTrace, derive_rng
from .scenarios import (
    ALL_POLICIES,
    BUDGET_POLICIES,
    POLICIES,
    RunResult,
    Scenario,
    run_simulation,
)

__all__ = [
    "ALL_POLICIES",
    "Attacker",
    "BUDGET_POLICIES",
    "Engine",
    "EventQueue",
    "FlipAttacker",
    "HASH_RATES",
    "InvariantTrace",
    "LegitClient",
    "POLICIES",
    "PrecomputationAttacker",
    "Request",
    "RunResult",
    "Scenario",
    "assign_profiles",
    "derive_rng",
    "expected_solve_time",
    "prob_already_qualifies",
    "run_simulation",
    "sample_best_zeros",
    "sample_solve_time",
    "solve_within_budget",
]
