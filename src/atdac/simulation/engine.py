"""Seeded discrete-event simulator on the verifier's virtual clock (DESIGN.md section 11).

* Events sit in a heap ordered by ``(time, sequence)``, so ties run in the
  order they were scheduled and every run with the same seed is identical.
* Time only moves by advancing the verifier's :class:`VirtualClock` to the
  next event. Nothing sleeps.
* Every random stream is derived from the run seed by name
  (:meth:`Engine.rng`), so adding a stream never shifts another.
* Every submission produces one event row (section 4) and, when
  ``check_invariants`` is on, the engine records what the post-run audit
  needs for I2, I4, I5 and I7.
"""

from __future__ import annotations

import heapq
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..accounting.debt import granted_discount_units
from ..metrics.collector import make_event_row
from ..metrics.reporting import write_events
from ..policies.base import Decision
from ..protocol.authentication import Challenge, Submission
from ..protocol.verifier import Verifier


class EventQueue:
    """Min-heap of ``(time, seq, fn, args)``; FIFO among equal times."""

    def __init__(self) -> None:
        self._heap: List[Tuple[float, int, Callable[..., Any], tuple]] = []
        self._seq = 0

    def push(self, t: float, fn: Callable[..., Any], *args: Any) -> None:
        heapq.heappush(self._heap, (float(t), self._seq, fn, args))
        self._seq += 1

    def pop(self) -> Tuple[float, Callable[..., Any], tuple]:
        t, _, fn, args = heapq.heappop(self._heap)
        return t, fn, args

    def peek_time(self) -> Optional[float]:
        return self._heap[0][0] if self._heap else None

    def __len__(self) -> int:
        return len(self._heap)


@dataclass
class AdmissionRecord:
    """One admitted stale proof as seen by a budget policy (for I1, I2, I4)."""

    time: float
    client_id: str
    epoch: int
    debt_units: float  # charged under the configured debt mode
    cap_hashes: float  # M_k(e) in force when it was admitted


@dataclass
class InvariantTrace:
    """State observations collected during a run for the post-run audit."""

    admissions: List[AdmissionRecord] = field(default_factory=list)
    i5_violations: List[str] = field(default_factory=list)
    i7_violations: List[str] = field(default_factory=list)
    difficulty_changes: int = 0
    rejected_checked: int = 0


def derive_rng(seed: int, name: str) -> random.Random:
    """An independent, reproducible stream for ``name`` under ``seed``."""
    return random.Random(f"{seed}:{name}")


class Engine:
    """Drives a :class:`Verifier` with scheduled events and records event rows."""

    def __init__(
        self,
        verifier: Verifier,
        *,
        seed: int,
        scenario: str,
        policy_label: Optional[str] = None,
        check_invariants: bool = False,
        prune_interval: float = 1.0,
    ) -> None:
        self.verifier = verifier
        self.clock = verifier.clock
        self.seed = seed
        self.scenario = scenario
        self.policy_label = policy_label or verifier.policy.name
        self.check_invariants = check_invariants
        self.queue = EventQueue()
        self.rows: List[Dict[str, Any]] = []
        self.decisions: List[Decision] = []
        self.probe_rows: List[int] = []  # indices of deliberate replay/tamper probes
        self.trace = InvariantTrace()
        self.events_processed = 0
        self.last_time = 0.0
        self.peak_memory = {"mem_replay": 0, "mem_log": 0, "mem_acct": 0}
        self._prune_interval = prune_interval

    # -- scheduling ----------------------------------------------------------
    def rng(self, name: str) -> random.Random:
        return derive_rng(self.seed, name)

    def now(self) -> float:
        return self.clock.now()

    def schedule(self, t: float, fn: Callable[..., Any], *args: Any) -> None:
        if t < self.clock.now():
            raise ValueError(f"cannot schedule in the past ({t} < {self.clock.now()})")
        self.queue.push(t, fn, *args)

    def schedule_difficulty(self, t: float, d: int) -> None:
        self.schedule(t, self._set_difficulty, d)

    def start_pruning(self, until: float) -> None:
        """Prune replay ids and log entries every ``prune_interval`` seconds up to ``until``."""
        t = self._prune_interval
        while t <= until:
            self.schedule(t, self._prune)
            t += self._prune_interval

    def run(self, until: Optional[float] = None) -> None:
        """Process events in time order (all of them, or those at or before ``until``)."""
        while self.queue:
            t = self.queue.peek_time()
            if until is not None and t is not None and t > until:
                break
            t, fn, args = self.queue.pop()
            self.clock.advance_to(t)
            self.last_time = t
            fn(*args)
            self.events_processed += 1

    # -- server-side actions ---------------------------------------------------
    def _set_difficulty(self, d: int) -> None:
        v = self.verifier
        before = v.snapshot() if self.check_invariants else None
        changed = v.set_difficulty(d, self.clock.now())
        if changed:
            self.trace.difficulty_changes += 1
        if before is not None and changed and v.config.reset_mode == "epoch":
            after = v.snapshot()
            before.pop("log", None)
            after.pop("log", None)
            if before != after:
                self.trace.i5_violations.append(
                    f"I5: difficulty change to {d} at t={self.clock.now():.3f} changed accounting state"
                )

    def _prune(self) -> None:
        self._sample_memory()
        self.verifier.prune(self.clock.now())

    def _sample_memory(self) -> None:
        mem = self.verifier.memory()
        for k, v in mem.items():
            if v > self.peak_memory.get(k, 0):
                self.peak_memory[k] = v

    def announced_difficulty(self) -> int:
        """Difficulty clients see: changes reach them ``announcement_delay`` seconds late."""
        t = max(0.0, self.clock.now() - self.verifier.config.announcement_delay)
        return self.verifier.current_difficulty(t)

    def issue_challenge(self, client_id: str) -> Challenge:
        """Stateless issuance at the announced difficulty."""
        return self.verifier.issue_challenge(client_id, difficulty=self.announced_difficulty())

    def submit(
        self,
        sub: Submission,
        *,
        hashes_spent: int,
        request_start: Optional[float] = None,
        probe: bool = False,
    ) -> Decision:
        """Run the verifier pipeline now and record one event row."""
        v = self.verifier
        before = v.snapshot() if self.check_invariants else None
        d = v.submit(sub)
        ch = sub.challenge
        ctx = d.context
        now = d.submit_time if d.submit_time is not None else self.clock.now()

        if before is not None and not d.accepted:
            self.trace.rejected_checked += 1
            if v.snapshot() != before:
                self.trace.i7_violations.append(
                    f"I7: rejected submission ({d.reason}) at t={now:.3f} changed server state"
                )

        if d.accepted and d.stale and hasattr(v.policy, "cap_hashes") and ctx is not None:
            policy = v.policy
            self.trace.admissions.append(
                AdmissionRecord(
                    time=now,
                    client_id=sub.submitter_id,
                    epoch=policy.epochs.index(now),
                    debt_units=d.debt_units,
                    cap_hashes=policy.cap_hashes(sub.submitter_id, ctx),
                )
            )

        rec = v.registry.get(sub.submitter_id)
        is_attacker = bool(rec is not None and rec.is_attacker)
        row = make_event_row(
            time=now,
            client_id=sub.submitter_id,
            is_attacker=is_attacker,
            policy=self.policy_label,
            scenario=self.scenario,
            seed=self.seed,
            challenge_id=ch.id.hex(),
            issued_diff=ch.issued_diff,
            d_now=ctx.d_now if ctx is not None else v.current_difficulty(now),
            peak=ctx.peak if ctx is not None else ch.issued_diff,
            stale=d.stale,
            accepted=d.accepted,
            reason=d.reason,
            debt_units=(
                granted_discount_units(ch.issued_diff, ctx.peak, d.required_difficulty)
                if (ctx is not None and d.accepted)
                else 0.0
            ),
            hashes_spent=int(hashes_spent),
            latency=(now - request_start) if (d.accepted and request_start is not None) else None,
            ops_count=d.ops_count,
        )
        if probe:
            self.probe_rows.append(len(self.rows))
        self.rows.append(row)
        self.decisions.append(d)
        return d

    # -- output ------------------------------------------------------------------
    def finish(self) -> None:
        self._sample_memory()

    def write_csv(self, path: str) -> None:
        write_events(path, self.rows)
