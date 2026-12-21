"""P5: grace window plus a per-client per-epoch stale count quota (DESIGN.md section 8).

Each client may submit up to ``floor(cap_fraction * count_quota)`` (``f * Qc``)
stale proofs per epoch within the grace window.

In ``reset_mode="epoch"`` (default), quotas reset only at epoch boundaries
(invariant I5). ``reset_mode="transition"`` is a COUNTERFACTUAL mode used only
for the transition-amplification experiment and resets quotas on every
difficulty change.
"""

from __future__ import annotations

import math
from typing import Any, Dict, Optional

from ..accounting.epochs import EpochManager
from ..accounting.ledger import ClientLedger
from ..protocol.config import Config, Reason
from .base import Context, Decision
from .p3_grace import P3Grace


class P5ClientQuota(P3Grace):
    """Accept stale proofs within the grace window up to ``f * Qc`` per client per epoch."""

    name = "P5"

    def __init__(self, config: Optional[Config] = None) -> None:
        super().__init__(config)
        self.epochs = EpochManager(self.config.epoch_length)
        self.ledger = ClientLedger()

    def bind(self, state: Any) -> None:
        super().bind(state)
        self.epochs = EpochManager(self.config.epoch_length, lock=state.lock)
        self.ledger = ClientLedger(lock=state.lock)

    @property
    def client_quota(self) -> int:
        return int(math.floor(self.config.cap_fraction * self.config.count_quota))

    def decide_stale(self, submission: Any, ctx: Context) -> Decision:
        r = self.required_difficulty(ctx)
        if not self.in_grace(ctx):
            return self.reject(ctx, r, Reason.GRACE_EXPIRED)
        ep = self.epochs.index(ctx.now)
        if self.ledger.count_in(submission.submitter_id, ep) >= self.client_quota:
            return self.reject(ctx, r, Reason.COUNT_QUOTA_CLIENT)
        return self.accept(ctx, r)

    def apply(self, decision: Decision, submission: Any, ctx: Context) -> Optional[str]:
        if not decision.stale:
            return None  # invariant I8: fresh proofs never consume quota
        ep = self.epochs.index(ctx.now)
        if self.ledger.count_in(submission.submitter_id, ep) >= self.client_quota:
            return Reason.COUNT_QUOTA_CLIENT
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
