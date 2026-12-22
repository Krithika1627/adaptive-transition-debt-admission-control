"""Policy interface, verification context and decisions (DESIGN.md sections 4, 6, 8).

Every policy implements:

* ``required_difficulty(ctx)`` -> r (issued_diff for all policies except P6);
* ``decide(submission, ctx)`` -> :class:`Decision`, never changes state;
* ``commit(decision, submission)`` -> final :class:`Decision`. Takes the global
  lock, re-checks everything against the latest state, applies and returns.

Subclasses normally override only :meth:`Policy.decide_stale` and, if they
own accounting state, :meth:`Policy.apply`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from typing import Any, Optional

from ..protocol.config import Config, Reason, hashes_to_units
from ..protocol.difficulty import debt_hashes, is_stale


@dataclass(frozen=True)
class Context:
    """Built by the verifier for one submission (section 4)."""

    now: float  # server-assigned submit_time
    d_now: int
    peak: int
    zeros: int
    first_rise: Optional[float]
    issued_diff: int
    issue_time: float
    expiry: float
    state: Any = field(default=None, repr=False, compare=False)  # handles to state objects

    @property
    def stale(self) -> bool:
        return is_stale(self.issued_diff, self.peak)

    def debt_hashes(self, mode: Optional[str] = None) -> int:
        """Debt in hashes; mode defaults to the configured debt mode."""
        if mode is None:
            mode = self.state.config.debt_mode if self.state is not None else "peak"
        return debt_hashes(self.issued_diff, self.peak, self.d_now, mode)

    def debt_units(self, mode: Optional[str] = None) -> float:
        return hashes_to_units(self.debt_hashes(mode))


@dataclass(frozen=True)
class Decision:
    """Outcome of verification (section 4).

    ``submit_time``, ``ops_count`` and ``context`` are filled in by the
    verifier for event logging and are not part of the policy rule.
    """

    accepted: bool
    reason: str
    stale: bool
    debt_units: float
    required_difficulty: int
    submit_time: Optional[float] = None
    ops_count: int = 0
    context: Optional[Context] = field(default=None, repr=False, compare=False)


def build_context(state: Any, challenge: Any, now: float, zeros: int) -> Context:
    """Compute d_now, peak and first_rise for ``challenge`` at ``now`` from the difficulty log."""
    log = state.log
    with state.lock:
        d_now = log.current(now)
        peak = log.peak(challenge.issue_time, max(now, challenge.issue_time))
        first_rise = log.first_rise_time(challenge.issue_time, challenge.issued_diff)
    return Context(
        now=now,
        d_now=d_now,
        peak=peak,
        zeros=zeros,
        first_rise=first_rise,
        issued_diff=challenge.issued_diff,
        issue_time=challenge.issue_time,
        expiry=challenge.expiry,
        state=state,
    )


class Policy(ABC):
    """Base class for P1 to P8."""

    name: str = "base"

    def __init__(self, config: Optional[Config] = None) -> None:
        self.config = config or Config()
        self.state: Any = None

    # -- wiring ------------------------------------------------------------
    def bind(self, state: Any) -> None:
        """Attach the server state (lock, difficulty log, replay store, ...)."""
        self.state = state

    def on_difficulty_change(self, t: float, d: int) -> None:
        """Called under the global lock after every difficulty change.

        Default: nothing (epoch mode never changes accounting on a transition).
        The counterfactual reset mode 'transition' overrides this.
        """

    def observe(self, decision: Decision, submission: Any) -> None:
        """Called by ``Verifier.submit`` with every final decision, accepted or not.

        Default: nothing. P7 uses it to collect the per-epoch signals of
        section 10 (submission counts, stale rejections). Observations are
        telemetry for the next epoch's caps, not admission state.
        """

    def memory_bytes(self) -> int:
        """Bytes of stale-accounting state held by this policy (mem_acct)."""
        return 0

    # -- decision helpers --------------------------------------------------
    @staticmethod
    def accept(ctx: Context, r: int) -> Decision:
        return Decision(True, Reason.ACCEPTED, ctx.stale, ctx.debt_units() if ctx.stale else 0.0, r)

    @staticmethod
    def reject(ctx: Context, r: int, reason: str) -> Decision:
        return Decision(False, reason, ctx.stale, ctx.debt_units() if ctx.stale else 0.0, r)

    # -- contract ----------------------------------------------------------
    def required_difficulty(self, ctx: Context) -> int:
        """r = issued_diff for every policy except P6."""
        return ctx.issued_diff

    def decide(self, submission: Any, ctx: Context) -> Decision:
        """Read-only decision. Fresh proofs that passed steps 1 to 5 are always accepted."""
        r = self.required_difficulty(ctx)
        if ctx.zeros < r:
            return self.reject(ctx, r, Reason.INSUFFICIENT_WORK)
        if not ctx.stale:
            return self.accept(ctx, r)
        return self.decide_stale(submission, ctx)

    @abstractmethod
    def decide_stale(self, submission: Any, ctx: Context) -> Decision:
        """Rule for a stale proof that passed steps 1 to 5. Must not change state."""
        raise NotImplementedError

    def apply(self, decision: Decision, submission: Any, ctx: Context) -> Optional[str]:
        """Charge accounting for an accepted decision, under the global lock.

        Must be all-or-nothing: either apply every change and return None, or
        change nothing and return a rejection reason. Default: no accounting.
        """
        return None

    def commit(self, decision: Decision, submission: Any) -> Decision:
        """Commit protocol of section 6 (rules 1 to 6)."""
        if not decision.accepted:
            return decision
        if self.state is None:
            raise RuntimeError("policy is not bound to a server state")
        if decision.context is None:
            raise ValueError("decision has no context; use Verifier.check to build it")
        state = self.state
        challenge = submission.challenge
        prev = decision.context
        with state.lock:
            if state.replay.is_consumed(challenge.id):
                return replace(decision, accepted=False, reason=Reason.RACE_LOST)
            # Recompute d_now, peak, stale status and debt from the latest log.
            ctx = build_context(state, challenge, prev.now, prev.zeros)
            final = self.decide(submission, ctx)
            if not final.accepted:
                return replace(final, context=ctx)
            failure = self.apply(final, submission, ctx)
            if failure is not None:
                return replace(final, accepted=False, reason=failure, context=ctx)
            if not state.replay.consume(challenge.id, challenge.expiry):  # pragma: no cover
                raise RuntimeError("replay state changed while holding the global lock")
            return replace(final, context=ctx)
