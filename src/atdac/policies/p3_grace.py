"""P3: accept stale proofs only within a grace window after the first rise (section 8)."""

from __future__ import annotations

from typing import Any

from ..protocol.config import Reason
from .base import Context, Decision, Policy


class P3Grace(Policy):
    """Accept a stale proof only if submit_time <= first_rise_time + T.

    Expiry is checked earlier (step 2), so grace is always capped by expiry.
    """

    name = "P3"

    @property
    def grace(self) -> float:
        return self.config.grace

    def in_grace(self, ctx: Context) -> bool:
        return ctx.first_rise is not None and ctx.now <= ctx.first_rise + self.grace

    def decide_stale(self, submission: Any, ctx: Context) -> Decision:
        r = self.required_difficulty(ctx)
        if self.in_grace(ctx):
            return self.accept(ctx, r)
        return self.reject(ctx, r, Reason.GRACE_EXPIRED)
