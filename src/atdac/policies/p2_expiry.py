"""P2: accept stale proofs at their issued difficulty until expiry (section 8)."""

from __future__ import annotations

from typing import Any

from .base import Context, Decision, Policy


class P2Expiry(Policy):
    """Expiry is enforced by the verifier (step 2), so every stale proof that
    reaches the policy is accepted."""

    name = "P2"

    def decide_stale(self, submission: Any, ctx: Context) -> Decision:
        return self.accept(ctx, self.required_difficulty(ctx))
