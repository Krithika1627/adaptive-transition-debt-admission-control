"""P8: transition-debt admission with static per-client caps (DESIGN.md sections 8, 9).

Accepts a stale proof (with no grace window; expiry still applies) iff its debt
fits both the shared global budget and the client's epoch cap ``M_k = f * Q``.
Debt uses ``config.debt_mode`` ("peak" or "submission") via
:func:`atdac.accounting.debt.debt_in_hashes`.

Individual caps may sum to more than ``Q``; the shared global budget enforces
the aggregate bound (invariant I1).

In ``reset_mode="epoch"`` (default), client ledgers reset only at epoch
boundaries, the global budget never resets on epochs, and difficulty changes
never touch accounting (invariant I5). ``reset_mode="transition"`` is a
COUNTERFACTUAL mode used only for the transition-amplification experiment and
refills the budget and clears the ledger on every difficulty change.

Subclasses (e.g. P7 adaptive allocation) need only override :meth:`cap_hashes`.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from ..accounting import ClientLedger, EpochManager, GlobalBudget, spend_stale
from ..accounting.debt import debt_in_hashes
from ..protocol.config import Config, Reason
from .base import Context, Decision, Policy


class P8StaticCaps(Policy):
    """Debt-based admission with static equal per-client caps ``M_k = f * Q``."""

    name = "P8"

    def __init__(self, config: Optional[Config] = None) -> None:
        super().__init__(config)
        self.epochs = EpochManager(self.config.epoch_length)
        self.budget = GlobalBudget(
            self.config.budget_hashes,
            self.config.replenish_rate_hashes,
            start_time=0.0,
        )
        self.ledger = ClientLedger()

    def bind(self, state: Any) -> None:
        super().bind(state)
        self.epochs = EpochManager(self.config.epoch_length, lock=state.lock)
        self.budget = GlobalBudget(
            self.config.budget_hashes,
            self.config.replenish_rate_hashes,
            start_time=state.clock.now(),
            lock=state.lock,
        )
        self.ledger = ClientLedger(lock=state.lock)

    def cap_hashes(self, client_id: str, ctx: Context) -> float:
        """Per-client debt cap ``M_k`` in hashes for the current epoch.

        Override in a subclass (e.g. P7) to supply adaptive per-client caps.
        """
        return self.config.cap_fraction * self.config.budget_hashes

    def _debt_hashes(self, ctx: Context) -> int:
        return debt_in_hashes(ctx.issued_diff, ctx.peak, ctx.d_now, self.config.debt_mode)

    def decide_stale(self, submission: Any, ctx: Context) -> Decision:
        r = self.required_difficulty(ctx)
        debt = self._debt_hashes(ctx)
        ep = self.epochs.index(ctx.now)
        cap = self.cap_hashes(submission.submitter_id, ctx)
        if not self.budget.can_spend(debt, ctx.now):
            return self.reject(ctx, r, Reason.BUDGET_INSUFFICIENT)
        if not self.ledger.can_spend_in(submission.submitter_id, debt, cap, ep):
            return self.reject(ctx, r, Reason.CAP_EXCEEDED)
        return self.accept(ctx, r)

    def apply(self, decision: Decision, submission: Any, ctx: Context) -> Optional[str]:
        if not decision.stale:
            return None  # invariant I8: fresh proofs never touch budget or ledger
        debt = self._debt_hashes(ctx)
        ep = self.epochs.index(ctx.now)
        cap = self.cap_hashes(submission.submitter_id, ctx)
        if not self.budget.can_spend(debt, ctx.now):
            return Reason.BUDGET_INSUFFICIENT
        if not self.ledger.can_spend_in(submission.submitter_id, debt, cap, ep):
            return Reason.CAP_EXCEEDED
        # Roll only after both checks pass so a rejected proof leaves state untouched (I7).
        self.ledger.roll_to(ep)
        if not spend_stale(self.budget, self.ledger, submission.submitter_id, debt, cap, ctx.now):
            return Reason.BUDGET_INSUFFICIENT  # pragma: no cover
        return None

    def on_difficulty_change(self, t: float, d: int) -> None:
        # COUNTERFACTUAL ONLY (reset-per-transition amplification experiment).
        if self.config.reset_mode == "transition":
            self.budget.reset_full(t)
            self.ledger.reset_all()

    def memory_bytes(self) -> int:
        return self.budget.memory_bytes() + self.ledger.memory_bytes()

    def snapshot(self) -> Dict[str, Any]:
        return {
            "budget": self.budget.snapshot(),
            "ledger": self.ledger.snapshot(),
        }
