"""Event row schema and metric calculators (DESIGN.md sections 4 and 12).

All summary statistics use plain loops (standard library only, no numpy or
statistics module). Any metric whose denominator is zero returns ``None``.
"""

from __future__ import annotations

import math
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

EVENT_FIELDS: Tuple[str, ...] = (
    "time",
    "client_id",
    "is_attacker",
    "policy",
    "scenario",
    "seed",
    "challenge_id",
    "issued_diff",
    "d_now",
    "peak",
    "stale",
    "accepted",
    "reason",
    "debt_units",
    "hashes_spent",
    "latency",
    "ops_count",
)

_EVENT_FIELD_SET = frozenset(EVENT_FIELDS)


def _mean(values: Sequence[float]) -> Optional[float]:
    n = len(values)
    if n == 0:
        return None
    total = 0.0
    for v in values:
        total += v
    return total / n


def _median(sorted_values: Sequence[float]) -> Optional[float]:
    n = len(sorted_values)
    if n == 0:
        return None
    mid = n // 2
    if n % 2 == 1:
        return float(sorted_values[mid])
    return (sorted_values[mid - 1] + sorted_values[mid]) / 2.0


def _percentile_nearest_rank(sorted_values: Sequence[float], pct: float) -> Optional[float]:
    n = len(sorted_values)
    if n == 0:
        return None
    rank = int(math.ceil((pct / 100.0) * n))
    idx = max(0, min(n - 1, rank - 1))
    return float(sorted_values[idx])


def make_event_row(**fields: Any) -> Dict[str, Any]:
    """Build an event row dict containing exactly ``EVENT_FIELDS`` in order.

    Raises ``ValueError`` if any field is missing or unknown.
    """
    keys = set(fields.keys())
    missing = _EVENT_FIELD_SET - keys
    unknown = keys - _EVENT_FIELD_SET
    if missing or unknown:
        parts = []
        if missing:
            parts.append(f"missing={sorted(missing)}")
        if unknown:
            parts.append(f"unknown={sorted(unknown)}")
        raise ValueError("invalid event row fields: " + ", ".join(parts))
    return {k: fields[k] for k in EVENT_FIELDS}


def legit_success_rate(
    rows: Sequence[Mapping[str, Any]], total_requests: Optional[int] = None
) -> Optional[float]:
    """Accepted legitimate rows divided by all legitimate rows (or ``total_requests``)."""
    accepted = 0
    legit_total = 0
    for r in rows:
        if not r["is_attacker"]:
            legit_total += 1
            if r["accepted"]:
                accepted += 1
    denom = legit_total if total_requests is None else total_requests
    if denom == 0:
        return None
    return accepted / denom


def latency_stats(rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Mean, median and nearest-rank P95 latency over accepted legitimate rows."""
    vals: List[float] = []
    for r in rows:
        if r["accepted"] and not r["is_attacker"] and r["latency"] is not None:
            vals.append(float(r["latency"]))
    n = len(vals)
    if n == 0:
        return {"mean": None, "median": None, "p95": None, "n": 0}
    vals.sort()
    return {
        "mean": _mean(vals),
        "median": _median(vals),
        "p95": _percentile_nearest_rank(vals, 95.0),
        "n": n,
    }


def stale_attacker_admissions(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count of accepted attacker submissions with ``stale == True``."""
    count = 0
    for r in rows:
        if r["accepted"] and r["is_attacker"] and r["stale"]:
            count += 1
    return count


def total_debt_units(rows: Sequence[Mapping[str, Any]]) -> float:
    """Sum of ``debt_units`` across all accepted stale rows."""
    total = 0.0
    for r in rows:
        if r["accepted"] and r["stale"]:
            total += float(r["debt_units"])
    return total


def budget_utilization(
    rows: Sequence[Mapping[str, Any]],
    budget_units: float,
    rho_units_per_s: float,
    run_length_s: float,
) -> Optional[float]:
    """Total admitted stale debt divided by ``Q + rho * run_length_s``."""
    denom = budget_units + rho_units_per_s * run_length_s
    if denom == 0:
        return None
    return total_debt_units(rows) / denom


def attacker_capture(rows: Sequence[Mapping[str, Any]], basis: str = "debt") -> Optional[float]:
    """Attacker share of admitted stale capacity on a ``"debt"`` or ``"count"`` basis."""
    if basis not in ("debt", "count"):
        raise ValueError(f"basis must be 'debt' or 'count', got {basis!r}")
    att = 0.0
    total = 0.0
    for r in rows:
        if not (r["accepted"] and r["stale"]):
            continue
        amount = float(r["debt_units"]) if basis == "debt" else 1.0
        total += amount
        if r["is_attacker"]:
            att += amount
    if total == 0.0:
        return None
    return att / total


def work_per_admission(
    rows: Sequence[Mapping[str, Any]], total_attacker_hashes: Optional[float] = None
) -> Optional[float]:
    """Attacker hashes spent divided by attacker stale admissions (None if 0 admissions)."""
    admissions = stale_attacker_admissions(rows)
    if admissions == 0:
        return None
    if total_attacker_hashes is None:
        hashes = 0.0
        for r in rows:
            if r["is_attacker"]:
                hashes += float(r["hashes_spent"])
    else:
        hashes = float(total_attacker_hashes)
    return hashes / admissions


def intended_work(d_now: int) -> int:
    """Expected hashes for the current difficulty: ``2 ** d_now``."""
    if not isinstance(d_now, int) or isinstance(d_now, bool) or d_now < 0:
        raise ValueError("d_now must be a non-negative integer")
    return 1 << d_now


def transition_amplification(
    repeated_rows: Sequence[Mapping[str, Any]],
    single_rows: Sequence[Mapping[str, Any]],
) -> Optional[float]:
    """Ratio of attacker stale admissions in repeated vs single transition runs."""
    denom = stale_attacker_admissions(single_rows)
    if denom == 0:
        return None
    return stale_attacker_admissions(repeated_rows) / denom


def jain(values: Iterable[float]) -> Optional[float]:
    """Jain's fairness index ``(sum x)^2 / (n * sum x^2)``; None if empty or all zero."""
    vals = list(values)
    n = len(vals)
    if n == 0:
        return None
    total = 0.0
    sq_total = 0.0
    for v in vals:
        fv = float(v)
        total += fv
        sq_total += fv * fv
    if sq_total == 0.0:
        return None
    return (total * total) / (n * sq_total)


def fairness_success(rows: Sequence[Mapping[str, Any]]) -> Optional[float]:
    """Jain's index over each legitimate client's accepted / total submission share."""
    totals: Dict[str, int] = {}
    accepted: Dict[str, int] = {}
    for r in rows:
        if r["is_attacker"]:
            continue
        cid = r["client_id"]
        totals[cid] = totals.get(cid, 0) + 1
        if r["accepted"]:
            accepted[cid] = accepted.get(cid, 0) + 1
    if not totals:
        return None
    rates = [accepted.get(cid, 0) / total for cid, total in totals.items()]
    return jain(rates)


def replay_acceptance(rows: Sequence[Mapping[str, Any]]) -> int:
    """Accepted rows minus distinct accepted ``challenge_id`` values."""
    accepted_count = 0
    seen = set()
    for r in rows:
        if r["accepted"]:
            accepted_count += 1
            seen.add(r["challenge_id"])
    return accepted_count - len(seen)


def tamper_acceptance(
    rows: Sequence[Mapping[str, Any]], is_tampered: Callable[[Mapping[str, Any]], bool]
) -> int:
    """Count of accepted rows for which ``is_tampered(row)`` is true."""
    count = 0
    for r in rows:
        if r["accepted"] and is_tampered(r):
            count += 1
    return count


def overhead_summary(
    rows: Sequence[Mapping[str, Any]], memory: Mapping[str, int]
) -> Dict[str, Any]:
    """Mean and total ``ops_count`` combined with ``Verifier.memory()`` fields."""
    total_ops = 0
    for r in rows:
        total_ops += int(r["ops_count"])
    n = len(rows)
    return {
        "n": n,
        "total_ops": total_ops,
        "mean_ops": (total_ops / n) if n > 0 else None,
        "mem_replay": memory["mem_replay"],
        "mem_log": memory["mem_log"],
        "mem_acct": memory["mem_acct"],
    }


def metric_difference(
    a: Mapping[str, Optional[float]],
    b: Mapping[str, Optional[float]],
    keys: Iterable[str],
) -> Dict[str, Optional[float]]:
    """Compute ``a[key] - b[key]`` for each key (``None`` if either side is ``None``)."""
    out: Dict[str, Optional[float]] = {}
    for k in keys:
        va = a.get(k)
        vb = b.get(k)
        out[k] = None if (va is None or vb is None) else (va - vb)
    return out
