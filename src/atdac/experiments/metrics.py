"""Per-run metrics (DESIGN.md section 12), one row of ``runs.csv`` per simulation run."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..metrics.collector import (
    attacker_capture,
    budget_utilization,
    jain,
    latency_stats,
    replay_acceptance,
    stale_attacker_admissions,
    total_debt_units,
)
from ..simulation.scenarios import BUDGET_POLICIES, RunResult

# Column order of runs.csv after the identifying columns.
METRICS = (
    "legit_requests",
    "legit_admitted",
    "legit_success",
    "lat_mean",
    "lat_median",
    "lat_p95",
    "legit_stale_admissions",
    "legit_stale_rejected",
    "legit_wasted_hashes",
    "stale_attacker_admissions",
    "attacker_submissions",
    "attacker_proofs",
    "attacker_hashes",
    "work_per_admission",
    "intended_work",
    "total_debt_units",
    "charged_debt_units",
    "budget_utilization",
    "attacker_capture",
    "fairness_success",
    "fairness_caps",
    "replay_accepted",
    "probes_accepted",
    "mean_ops",
    "mem_replay",
    "mem_log",
    "mem_acct",
    "violations",
)


def _cap_fairness(result: RunResult, legit_ids: List[str]) -> Optional[float]:
    """Mean over epochs of Jain's index of the caps M_k(e) allocated to legitimate clients."""
    policy = result.verifier.policy
    if result.policy not in BUDGET_POLICIES:
        return None
    last = policy.epochs.index(result.run_length)
    fq = result.config.cap_fraction * result.config.budget_hashes
    values: List[float] = []
    if hasattr(policy, "allocations"):
        for alloc in policy.allocations(last):
            j = jain([alloc.cap(k, fq) for k in legit_ids])
            if j is not None:
                values.append(j)
    else:
        values = [1.0] * (last + 1)  # P8: every client has M_k = f * Q
    return sum(values) / len(values) if values else None


def run_metrics(result: RunResult, violations: List[str]) -> Dict[str, Any]:
    rows = result.rows
    cfg = result.config
    requests = result.requests
    admitted = sum(1 for r in requests if r.admitted)
    lat = latency_stats(rows)

    per_client: Dict[str, List[int]] = {}
    for r in requests:
        tot = per_client.setdefault(r.client_id, [0, 0])
        tot[0] += 1
        tot[1] += 1 if r.admitted else 0
    legit_ids = [c.client_id for c in result.clients]
    rates = [per_client[c][1] / per_client[c][0] for c in legit_ids if c in per_client]

    att = result.attacker
    stale_att = stale_attacker_admissions(rows)
    attacker_hashes = att.hashes_used if att is not None else 0
    charged: Optional[float] = None
    if result.policy in BUDGET_POLICIES:
        charged = sum(a.debt_units for a in result.engine.trace.admissions)
    basis = "count" if result.policy in ("P4", "P5") else "debt"
    ops = [r["ops_count"] for r in rows]
    mem = result.engine.peak_memory
    return {
        "legit_requests": len(requests),
        "legit_admitted": admitted,
        "legit_success": admitted / len(requests) if requests else None,
        "lat_mean": lat["mean"],
        "lat_median": lat["median"],
        "lat_p95": lat["p95"],
        "legit_stale_admissions": sum(
            1 for r in rows if r["accepted"] and r["stale"] and not r["is_attacker"]
        ),
        "legit_stale_rejected": sum(
            1 for r in rows if r["stale"] and not r["accepted"] and not r["is_attacker"]
        ),
        "legit_wasted_hashes": sum(
            r["hashes_spent"] for r in rows if not r["accepted"] and not r["is_attacker"]
        ),
        "stale_attacker_admissions": stale_att,
        "attacker_submissions": sum(1 for r in rows if r["is_attacker"]),
        "attacker_proofs": att.proofs_found if att is not None else 0,
        "attacker_hashes": attacker_hashes,
        "work_per_admission": (attacker_hashes / stale_att) if stale_att else None,
        "intended_work": 2 ** result.scenario.high,
        "total_debt_units": total_debt_units(rows),
        "charged_debt_units": charged,
        "budget_utilization": budget_utilization(
            rows, cfg.budget_units, cfg.replenish_rate_units, result.run_length
        ),
        "attacker_capture": attacker_capture(rows, basis=basis),
        "fairness_success": jain(rates),
        "fairness_caps": _cap_fairness(result, legit_ids),
        "replay_accepted": replay_acceptance(rows),
        "probes_accepted": sum(1 for i in result.engine.probe_rows if rows[i]["accepted"]),
        "mean_ops": (sum(ops) / len(ops)) if ops else None,
        "mem_replay": mem["mem_replay"],
        "mem_log": mem["mem_log"],
        "mem_acct": mem["mem_acct"],
        "violations": len(violations),
    }
