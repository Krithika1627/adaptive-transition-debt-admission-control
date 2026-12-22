"""P7: transition-debt admission with adaptive per-client caps (DESIGN.md section 10).

P7 differs from P8 only in how the per-client caps ``M_k(e)`` are set at the
start of each epoch. Admission itself (global budget plus per-client cap, no
grace window) is inherited unchanged from :class:`P8StaticCaps`.

Epoch ``e`` uses signals from epoch ``e - 1``; epoch 0 uses the equal split
``M_k = f * Q``. The controller state (``h_k``, ``s_k``) for epoch ``e`` is a
pure function of the observations of earlier epochs, so:

* ``decide`` stays read-only: caps for a new epoch are computed without
  storing them;
* caps are materialized (stored) only when a stale proof is admitted, inside
  ``apply`` under the global lock, so a rejected submission never changes the
  admission state (I7);
* caps are constant inside an epoch (I4), because they depend only on
  observations from earlier epochs, which are final once time has moved on.

The per-epoch observations (submission counts, stale rejections, admitted
debt) are recorded by :meth:`P7Adaptive.observe`, which the verifier calls
after every final decision. They are telemetry for the next epoch's caps and
are reported by :meth:`P7Adaptive.signals_snapshot`, not by ``snapshot``.

P7 never raises the global budget. It only redistributes or restricts.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

from ..protocol.config import LEDGER_ENTRY_BYTES, Config, Reason
from .base import Context, Decision
from .p8_static_caps import P8StaticCaps

# Reasons that count as "rejected for lack of stale capacity" for s_k.
CAPACITY_REASONS = frozenset({Reason.BUDGET_INSUFFICIENT, Reason.CAP_EXCEEDED})


# ---------------------------------------------------------------------------
# Pure allocation functions (section 10), unit-testable on their own
# ---------------------------------------------------------------------------


def clamp(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


def client_weight(
    service_class: int, s_k: int, u_k: float, beta: float, gamma: float, w_min: float, w_max: float
) -> float:
    """w_k = clamp(c_k * (1 + beta * s_k) / (1 + gamma * u_k), w_min, w_max)."""
    return clamp(service_class * (1.0 + beta * s_k) / (1.0 + gamma * u_k), w_min, w_max)


def pressure(stale_submissions: int, submissions: int, stale_debt_units: float, budget_units: float) -> float:
    """pi = max(A, R) with A = stale / all submissions and R = min(1, stale debt / Q)."""
    a = stale_submissions / submissions if submissions > 0 else 0.0
    r = min(1.0, stale_debt_units / budget_units) if budget_units > 0 else 0.0
    return max(a, r)


def pool_size(b_max: float, kappa: float, pi: float) -> float:
    """B(e) = (1 - kappa * pi) * B_max. Pressure can only shrink the pool."""
    pi = clamp(pi, 0.0, 1.0)
    return max(0.0, (1.0 - kappa * pi) * b_max)


def allocate_caps(
    pool_hashes: float,
    weights: Mapping[str, float],
    fq_hashes: float,
    q_hashes: float,
    floor_factor: float,
    ceiling_factor: float,
) -> Dict[str, int]:
    """Steps 1 to 4 of the cap rule. Returns integer hash caps whose sum is <= the pool."""
    total_w = 0.0
    for w in weights.values():
        total_w += w
    caps: Dict[str, float] = {}
    for k, w in weights.items():
        a_k = pool_hashes * w / total_w if total_w > 0 else 0.0
        caps[k] = min(q_hashes, ceiling_factor * fq_hashes, max(floor_factor * fq_hashes, a_k))
    total = 0.0
    for m in caps.values():
        total += m
    if total > pool_hashes and total > 0:
        scale = pool_hashes / total
        for k in caps:
            caps[k] *= scale
    out = {k: max(0, int(math.floor(m))) for k, m in caps.items()}
    # Guard against float rounding pushing the floored sum over the pool.
    limit = int(math.floor(pool_hashes))
    while out and sum(out.values()) > limit:
        k = max(sorted(out), key=lambda c: out[c])
        out[k] -= 1
    return out


# ---------------------------------------------------------------------------
# Controller state and per-epoch observations
# ---------------------------------------------------------------------------


@dataclass
class EpochSignals:
    """What the server observed in one epoch (inputs to the next epoch's caps)."""

    submissions: int = 0
    stale_submissions: int = 0
    stale_debt_units: float = 0.0  # admitted stale debt (charged, configured mode)
    spent_units: Dict[str, float] = field(default_factory=dict)
    admitted: Dict[str, int] = field(default_factory=dict)  # stale admissions per client
    capacity_rejected: Dict[str, int] = field(default_factory=dict)

    def copy(self) -> "EpochSignals":
        return EpochSignals(
            self.submissions,
            self.stale_submissions,
            self.stale_debt_units,
            dict(self.spent_units),
            dict(self.admitted),
            dict(self.capacity_rejected),
        )


@dataclass(frozen=True)
class Allocation:
    """Controller output for one epoch."""

    epoch: int
    caps: Dict[str, int]  # hashes; empty in epoch 0 (equal split f * Q for everyone)
    pool_hashes: float  # B(e)
    b_max_hashes: float  # n * f * Q
    pressure: float
    weights: Dict[str, float]
    h: Dict[str, float]
    s: Dict[str, int]
    n_clients: int

    def cap(self, client_id: str, fq_hashes: float) -> float:
        if self.epoch == 0:
            return fq_hashes
        return self.caps.get(client_id, 0)


class P7Adaptive(P8StaticCaps):
    """Debt admission with adaptive per-client caps recomputed at every epoch start."""

    name = "P7"

    def __init__(self, config: Optional[Config] = None) -> None:
        super().__init__(config)
        self._signals: Dict[int, EpochSignals] = {}
        self._allocs: Dict[int, Allocation] = {}  # materialized allocations
        self._current: Optional[Allocation] = None

    def bind(self, state: Any) -> None:
        super().bind(state)
        self._signals = {}
        self._allocs = {}
        self._current = None

    # -- helpers -----------------------------------------------------------
    @property
    def _fq_hashes(self) -> float:
        return self.config.cap_fraction * self.config.budget_hashes

    def _clients(self) -> List[str]:
        if self.state is None:
            return []
        return sorted(self.state.registry.ids())

    def _service_class(self, client_id: str) -> int:
        rec = self.state.registry.get(client_id) if self.state is not None else None
        return rec.service_class if rec is not None else 1

    def _initial(self) -> Allocation:
        n = len(self._clients())
        b_max = n * self._fq_hashes
        return Allocation(0, {}, b_max, b_max, 0.0, {}, {}, {}, n)

    def _next(self, prev: Allocation, sig: Optional[EpochSignals]) -> Allocation:
        """Allocation for epoch ``prev.epoch + 1`` from the signals of ``prev.epoch``."""
        cfg = self.config
        sig = sig or EpochSignals()
        fq_units = cfg.cap_fraction * cfg.budget_units
        clients = self._clients()
        h: Dict[str, float] = {}
        s: Dict[str, int] = {}
        weights: Dict[str, float] = {}
        for k in clients:
            spent = sig.spent_units.get(k, 0.0)
            h[k] = cfg.alpha * spent + (1.0 - cfg.alpha) * prev.h.get(k, 0.0)
            u_k = min(1.0, h[k] / fq_units) if fq_units > 0 else 0.0
            if sig.capacity_rejected.get(k, 0) > 0 and sig.admitted.get(k, 0) == 0:
                s[k] = min(cfg.s_max, prev.s.get(k, 0) + 1)
            else:
                s[k] = 0
            weights[k] = client_weight(
                self._service_class(k), s[k], u_k, cfg.beta, cfg.gamma, cfg.w_min, cfg.w_max
            )
        pi = pressure(sig.stale_submissions, sig.submissions, sig.stale_debt_units, cfg.budget_units)
        b_max = len(clients) * self._fq_hashes
        pool = pool_size(b_max, cfg.kappa, pi)
        caps = allocate_caps(
            pool, weights, self._fq_hashes, cfg.budget_hashes, cfg.floor_factor, cfg.ceiling_factor
        )
        return Allocation(prev.epoch + 1, caps, pool, b_max, pi, weights, h, s, len(clients))

    def allocation(self, epoch: int) -> Allocation:
        """Allocation for ``epoch``. Pure: never stores anything."""
        if self._current is not None and self._current.epoch == epoch:
            return self._current
        base = None
        for e in sorted(self._allocs, reverse=True):
            if e <= epoch:
                base = self._allocs[e]
                break
        alloc = base or self._initial()
        while alloc.epoch < epoch:
            alloc = self._next(alloc, self._signals.get(alloc.epoch))
        return alloc

    def allocations(self, last_epoch: int) -> List[Allocation]:
        """Allocations for epochs 0..last_epoch (used by the post-run audit for I3)."""
        out = []
        for e in range(last_epoch + 1):
            out.append(self.allocation(e))
        return out

    # -- P8 hook -------------------------------------------------------------
    def cap_hashes(self, client_id: str, ctx: Context) -> float:
        ep = self.epochs.index(ctx.now)
        return self.allocation(ep).cap(client_id, self._fq_hashes)

    def apply(self, decision: Decision, submission: Any, ctx: Context) -> Optional[str]:
        failure = super().apply(decision, submission, ctx)
        if failure is None and decision.stale:
            # Materialize this epoch's caps on the first admission (under the lock).
            ep = self.epochs.index(ctx.now)
            if self._current is None or self._current.epoch != ep:
                self._current = self.allocation(ep)
                self._allocs[ep] = self._current
        return failure

    def observe(self, decision: Decision, submission: Any) -> None:
        if decision.submit_time is None:
            return
        ep = self.epochs.index(decision.submit_time)
        lock = self.state.lock if self.state is not None else None
        if lock is not None:
            lock.acquire()
        try:
            sig = self._signals.setdefault(ep, EpochSignals())
            sig.submissions += 1
            if not decision.stale:
                return
            sig.stale_submissions += 1
            k = submission.submitter_id
            if decision.accepted:
                sig.stale_debt_units += decision.debt_units
                sig.spent_units[k] = sig.spent_units.get(k, 0.0) + decision.debt_units
                sig.admitted[k] = sig.admitted.get(k, 0) + 1
            elif decision.reason in CAPACITY_REASONS:
                sig.capacity_rejected[k] = sig.capacity_rejected.get(k, 0) + 1
        finally:
            if lock is not None:
                lock.release()

    # -- reporting -------------------------------------------------------------
    def memory_bytes(self) -> int:
        ctl = 0
        if self._current is not None:
            ctl = len(self._current.caps) + len(self._current.h) + len(self._current.s)
        sig = 0
        for s in self._signals.values():
            sig += 1 + len(s.spent_units) + len(s.capacity_rejected)
        return super().memory_bytes() + (ctl + sig) * LEDGER_ENTRY_BYTES

    def snapshot(self) -> Dict[str, Any]:
        snap = super().snapshot()
        cur = self._current
        snap["controller"] = (
            None
            if cur is None
            else {"epoch": cur.epoch, "caps": dict(cur.caps), "h": dict(cur.h), "s": dict(cur.s)}
        )
        return snap

    def signals_snapshot(self) -> Dict[int, EpochSignals]:
        return {e: s.copy() for e, s in self._signals.items()}
