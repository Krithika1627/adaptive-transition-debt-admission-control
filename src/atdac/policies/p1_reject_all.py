"""P1: reject every stale proof (strict-rejection baseline, section 8)."""

from __future__ import annotations

from typing import Any

from ..protocol.config import Reason
from .base import Context, Decision, Policy


class P1RejectAll(Policy):
    """Rejects any proof with peak(issue_time, submit_time) > issued_diff,
    even if the current difficulty has dropped back since."""

    name = "P1"

    def decide_stale(self, submission: Any, ctx: Context) -> Decision:
        return self.reject(ctx, self.required_difficulty(ctx), Reason.STALE_REJECTED)
