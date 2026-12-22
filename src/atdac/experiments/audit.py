"""Post-run audit of invariants I1 to I8 (DESIGN.md section 9) for one simulation run.

The event rows alone cover I6 and I8. The engine's :class:`InvariantTrace`
covers the rest: every admission a budget policy made (with the debt it
charged and the cap in force) for I1, I2 and I4, before/after snapshots
around difficulty changes for I5 and around every rejected submission for I7.
P7's allocations are recomputed for every epoch of the run for I3.

I1 uses the debt that was *charged* (the configured debt mode). It applies
only to the budget policies P7 and P8 (P2 to P5 have no debt budget) and only
in reset mode ``epoch``: the counterfactual reset-per-transition mode refills
the budget at every difficulty change, so it is *expected* to exceed
``Q + rho * T``; the amplification analysis measures by how much.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from ..accounting.budget import BUDGET_TOLERANCE
from ..metrics.reporting import audit_events
from ..protocol.config import HASHES_PER_UNIT
from ..simulation.scenarios import BUDGET_POLICIES, RunResult

INVARIANTS = ("I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "SEC")


def audit_run(result: RunResult) -> List[str]:
    """Return human-readable violations for one run (empty when every check passes)."""
    cfg = result.config
    engine = result.engine
    trace = engine.trace
    rows = result.rows
    violations: List[str] = []
    budget_policy = result.policy in BUDGET_POLICIES
    i1_applies = budget_policy and cfg.reset_mode == "epoch"

    # I6 and I8 (rows), plus I1 on the rows when they carry the charged debt.
    row_bound_check = i1_applies and cfg.debt_mode == "peak"
    for v in audit_events(
        rows,
        cfg.budget_units if row_bound_check else float("inf"),
        cfg.replenish_rate_units,
        result.run_length,
    ):
        violations.append(v)

    if budget_policy:
        # I1: total charged stale debt <= Q + rho * T.
        charged = 0.0
        for a in trace.admissions:
            charged += a.debt_units
        bound = cfg.budget_units + cfg.replenish_rate_units * result.run_length
        if i1_applies and charged > bound + BUDGET_TOLERANCE:
            violations.append(f"I1: charged stale debt {charged:.6f} exceeds Q + rho*T = {bound:.6f}")

        # I2: per client and epoch, spent <= M_k(e).  I4: caps constant inside an epoch.
        spent: Dict[Tuple[str, int], float] = {}
        caps: Dict[Tuple[str, int], float] = {}
        for a in trace.admissions:
            key = (a.client_id, a.epoch)
            spent[key] = spent.get(key, 0.0) + a.debt_units * HASHES_PER_UNIT
            if spent[key] > a.cap_hashes + BUDGET_TOLERANCE:
                violations.append(
                    f"I2: client {a.client_id} spent {spent[key]:.0f} hashes > cap {a.cap_hashes:.0f} in epoch {a.epoch}"
                )
            if key in caps and caps[key] != a.cap_hashes:
                violations.append(f"I4: cap of {a.client_id} changed inside epoch {a.epoch}")
            caps.setdefault(key, a.cap_hashes)

    # I3: P7 only, sum of caps <= B(e) <= B_max and 0 <= M_k <= Q.
    policy = result.verifier.policy
    if hasattr(policy, "allocations"):
        last_epoch = policy.epochs.index(result.run_length)
        q_hashes = cfg.budget_hashes
        for alloc in policy.allocations(last_epoch):
            if alloc.epoch == 0:
                total = alloc.n_clients * cfg.cap_fraction * q_hashes
            else:
                total = float(sum(alloc.caps.values()))
                for k, m in alloc.caps.items():
                    if m < 0 or m > q_hashes + BUDGET_TOLERANCE:
                        violations.append(f"I3: cap of {k} in epoch {alloc.epoch} outside [0, Q]")
            if total > alloc.pool_hashes + BUDGET_TOLERANCE or alloc.pool_hashes > alloc.b_max_hashes + BUDGET_TOLERANCE:
                violations.append(
                    f"I3: epoch {alloc.epoch}: sum caps {total:.0f} <= B {alloc.pool_hashes:.0f} <= B_max {alloc.b_max_hashes:.0f} fails"
                )

    violations.extend(trace.i5_violations)
    violations.extend(trace.i7_violations)

    # Security: deliberate replay and tamper probes must never be accepted.
    for i in engine.probe_rows:
        if rows[i]["accepted"]:
            violations.append(f"SEC: probe submission at t={rows[i]['time']} was accepted")
    return violations
