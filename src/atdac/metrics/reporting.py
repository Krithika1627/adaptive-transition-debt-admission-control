"""CSV event persistence, multi-seed summaries and post-run event auditing
(DESIGN.md sections 4, 9 and 12)."""

from __future__ import annotations

import csv
import math
import os
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from ..accounting.budget import BUDGET_TOLERANCE
from .collector import (
    EVENT_FIELDS,
    _mean,
    _median,
    _percentile_nearest_rank,
    make_event_row,
    total_debt_units,
)

_BOOL_FIELDS = frozenset({"is_attacker", "stale", "accepted"})
_INT_FIELDS = frozenset({"seed", "issued_diff", "d_now", "peak", "ops_count"})
_NUM_FIELDS = frozenset({"time", "debt_units", "hashes_spent", "latency"})


def _encode_value(field: str, value: Any) -> str:
    if value is None:
        return ""
    if field in _BOOL_FIELDS:
        if not isinstance(value, bool):
            raise ValueError(f"field {field!r} must be a bool, got {value!r}")
        return "true" if value else "false"
    return str(value)


def _decode_value(field: str, raw: str) -> Any:
    if raw == "":
        return None
    if field in _BOOL_FIELDS:
        if raw == "true":
            return True
        if raw == "false":
            return False
        raise ValueError(f"invalid boolean for {field!r}: {raw!r}")
    if field in _INT_FIELDS:
        return int(raw)
    if field in _NUM_FIELDS:
        if "." in raw or "e" in raw or "E" in raw:
            return float(raw)
        return int(raw)
    return raw


def write_events(path: str, rows: Sequence[Mapping[str, Any]]) -> None:
    """Write event rows to a CSV file with header exactly ``EVENT_FIELDS``."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(EVENT_FIELDS)
        for r in rows:
            validated = make_event_row(**r)
            writer.writerow([_encode_value(k, validated[k]) for k in EVENT_FIELDS])


def read_events(path: str) -> List[Dict[str, Any]]:
    """Read event rows from a CSV file written by :func:`write_events`."""
    rows: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        header = tuple(reader.fieldnames or ())
        if header != EVENT_FIELDS:
            raise ValueError(f"unexpected CSV header {header!r}; expected {EVENT_FIELDS!r}")
        for raw_row in reader:
            decoded = {k: _decode_value(k, raw_row[k]) for k in EVENT_FIELDS}
            rows.append(decoded)
    return rows


def summarize(values: Iterable[Optional[float]]) -> Dict[str, Any]:
    """Summarize numeric samples ignoring ``None``.

    Returns ``{"n", "mean", "median", "p95", "ci95_low", "ci95_high"}`` where
    the 95% interval is ``mean +/- 1.96 * sd / sqrt(n)`` using the sample
    standard deviation (and collapses to ``mean`` when ``n == 1``).
    """
    clean: List[float] = []
    for v in values:
        if v is not None:
            clean.append(float(v))
    n = len(clean)
    if n == 0:
        return {
            "n": 0,
            "mean": None,
            "median": None,
            "p95": None,
            "ci95_low": None,
            "ci95_high": None,
        }
    clean.sort()
    mean = _mean(clean)
    median = _median(clean)
    p95 = _percentile_nearest_rank(clean, 95.0)
    if n == 1:
        ci_low = mean
        ci_high = mean
    else:
        ss = 0.0
        for x in clean:
            diff = x - mean
            ss += diff * diff
        sd = math.sqrt(ss / (n - 1))
        half = 1.96 * sd / math.sqrt(n)
        ci_low = mean - half
        ci_high = mean + half
    return {
        "n": n,
        "mean": mean,
        "median": median,
        "p95": p95,
        "ci95_low": ci_low,
        "ci95_high": ci_high,
    }


def audit_events(
    rows: Sequence[Mapping[str, Any]],
    budget_units: float,
    rho_units_per_s: float,
    run_length_s: float,
) -> List[str]:
    """Audit event rows for invariants I1, I6 and I8 (lite).

    Returns a list of human-readable violation strings (empty when clean).
    """
    violations: List[str] = []

    # I1: total admitted stale debt <= Q + rho * T (tolerance 1e-6 units).
    debt = total_debt_units(rows)
    bound = budget_units + rho_units_per_s * run_length_s
    if debt > bound + BUDGET_TOLERANCE:
        violations.append(f"I1: total stale debt {debt:.6f} exceeds bound {bound:.6f}")

    # I6: no challenge_id accepted more than once.
    seen = set()
    dup_ids: List[Any] = []
    for r in rows:
        if r["accepted"]:
            cid = r["challenge_id"]
            if cid in seen:
                dup_ids.append(cid)
            else:
                seen.add(cid)
    if dup_ids:
        violations.append(f"I6: {len(dup_ids)} duplicate accepted challenge_id(s), e.g. {dup_ids[0]!r}")

    # I8 (lite): every accepted non-stale row has debt_units == 0.
    bad_fresh = 0
    for r in rows:
        if r["accepted"] and not r["stale"] and float(r["debt_units"]) != 0.0:
            bad_fresh += 1
    if bad_fresh:
        violations.append(f"I8: {bad_fresh} accepted non-stale row(s) had nonzero debt_units")

    return violations
