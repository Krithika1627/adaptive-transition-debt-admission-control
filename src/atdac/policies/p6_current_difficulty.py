"""P6: verification-time difficulty baseline (DESIGN.md section 8).

No stale logic, no grace window, no quota and no budget: every proof must
satisfy ``r = max(issued_diff, d_now)`` at verification time.
"""

from __future__ import annotations

from typing import Any

from .base import Context, Decision, Policy


class P6CurrentDifficulty(Policy):
    """Requires ``zeros >= max(issued_diff, d_now)``; accepts once step 5 passes."""

    name = "P6"

    def required_difficulty(self, ctx: Context) -> int:
        return max(ctx.issued_diff, ctx.d_now)

    def decide_stale(self, submission: Any, ctx: Context) -> Decision:
        return self.accept(ctx, self.required_difficulty(ctx))
