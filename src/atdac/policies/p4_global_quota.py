"""P4: grace window plus a global per-epoch stale count quota (DESIGN.md section 8).

In ``reset_mode="epoch"`` (default), the stale count quota resets only at
epoch boundaries; difficulty transitions never touch it (invariant I5).
``reset_mode="transition"`` is a COUNTERFACTUAL mode used only for the
transition-amplification experiment and resets the quota on every difficulty
change.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from ..accounting.epochs import EpochManager
from ..accounting.ledger import ClientLedger
from ..protocol.config import Config, Reason
from .base import Context, Decision
from .p3_grace import P3Grace


class P4GlobalQuota(P3Grace):
    """Accept stale proofs within the grace window up to ``count_quota`` (Qc) per epoch."""

    name = "P4"

    def __init__(self, config: Optional[Config] = None) -> None:
        super().__init__(config)
        self.epochs = EpochManager(self.config.epoch_length)
        self.ledger = ClientLedger()

    def bind(self, state: Any) -> None:
        super().bind(state)
        self.epochs = EpochManager(self.config.epoch_length, lock=state.lock)
        self.ledger = ClientLedger(lock=state.lock)

    def decide_stale(self, submission: Any, ctx: Context) -> Decision:
        r = self.required_difficulty(ctx)
        if not self.in_grace(ctx):
            return self.reject(ctx, r, Reason.GRACE_EXPIRED)
        ep = self.epochs.index(ctx.now)
        if self.ledger.total_count_in(ep) >= self.config.count_quota:
            return self.reject(ctx, r, Reason.COUNT_QUOTA_GLOBAL)
        return self.accept(ctx, r)

    def apply(self, decision: Decision, submission: Any, ctx: Context) -> Optional[str]:
        if not decision.stale:
            return None  # invariant I8: fresh proofs never consume quota
        ep = self.epochs.index(ctx.now)
        if self.ledger.total_count_in(ep) >= self.config.count_quota:
            return Reason.COUNT_QUOTA_GLOBAL
        self.ledger.roll_to(ep)
        self.ledger.add(submission.submitter_id, 0)
        return None

    def on_difficulty_change(self, t: float, d: int) -> None:
        # COUNTERFACTUAL ONLY (reset-per-transition amplification experiment).
        if self.config.reset_mode == "transition":
            self.ledger.reset_all()

    def memory_bytes(self) -> int:
        return self.ledger.memory_bytes()

    def snapshot(self) -> Dict[str, Any]:
        return {"ledger": self.ledger.snapshot()}
