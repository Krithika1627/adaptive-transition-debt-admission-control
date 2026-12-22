"""Verification pipeline and server state (DESIGN.md sections 5 and 6).

One pipeline for every policy:

====  =====================================================  ===========================
Step  Check                                                  Reason code
====  =====================================================  ===========================
1     recompute challenge tag, ``hmac.compare_digest``       bad_tag
2     issue_time <= submit_time <= expiry                    not_yet_valid, expired
3     registered, equals challenge client_id, auth_tag ok    unknown_client,
                                                             identity_mismatch,
                                                             bad_identity_tag
4     challenge id not yet consumed (peek)                   replayed
5     zeros >= r                                             insufficient_work
6     policy decide                                          policy codes
7     commit under one lock                                  race_lost
====  =====================================================  ===========================

The first failure rejects the submission and leaves all state unchanged.
Steps 1, 3 and 5 each count one hash/HMAC operation.
"""

from __future__ import annotations

import random
import secrets
import threading
from dataclasses import dataclass, field, replace
from typing import Any, Dict, Optional

from ..policies.base import Decision, Policy, build_context
from .authentication import Challenge, ChallengeIssuer, ClientRegistry, Submission
from .clock import VirtualClock
from .config import Config, Reason
from .difficulty import DifficultyLog
from .puzzle import RealBackend, SampledOracle, ZeroCounter
from .replay import ReplayStore


@dataclass
class ServerState:
    """Everything the server holds. ``lock`` is the single global lock shared by
    difficulty-log updates and proof commits."""

    config: Config
    clock: VirtualClock
    lock: threading.RLock
    log: DifficultyLog
    replay: ReplayStore
    registry: ClientRegistry
    issuer: ChallengeIssuer
    backend: ZeroCounter
    accounting: Dict[str, Any] = field(default_factory=dict)  # owned by parts 2 and 3


@dataclass
class OpsTotals:
    submissions: int = 0
    hmac_ops: int = 0
    hash_ops: int = 0

    @property
    def total_ops(self) -> int:
        return self.hmac_ops + self.hash_ops

    @property
    def ops_per_submission(self) -> float:
        return self.total_ops / self.submissions if self.submissions else 0.0


class Verifier:
    """The server: issues challenges, tracks difficulty and verifies submissions."""

    def __init__(
        self,
        policy: Policy,
        config: Optional[Config] = None,
        *,
        clock: Optional[VirtualClock] = None,
        registry: Optional[ClientRegistry] = None,
        server_key: Optional[bytes] = None,
        backend: Optional[ZeroCounter] = None,
        rng: Optional[random.Random] = None,
    ) -> None:
        config = config or policy.config
        lock = threading.RLock()
        clock = clock or VirtualClock()
        if backend is None:
            backend = SampledOracle() if config.solve_mode == "sampled" else RealBackend()
        self.state = ServerState(
            config=config,
            clock=clock,
            lock=lock,
            log=DifficultyLog(
                config.initial_difficulty,
                start_time=0.0,
                max_lifetime=config.challenge_lifetime,
                lock=lock,
            ),
            replay=ReplayStore(lock=lock),
            registry=registry or ClientRegistry(),
            issuer=ChallengeIssuer(
                server_key or secrets.token_bytes(32), config.challenge_lifetime, rng=rng
            ),
            backend=backend,
        )
        self.policy = policy
        policy.bind(self.state)
        self.ops = OpsTotals()
        self._ops_lock = threading.Lock()

    # -- convenience accessors ---------------------------------------------
    @property
    def config(self) -> Config:
        return self.state.config

    @property
    def clock(self) -> VirtualClock:
        return self.state.clock

    @property
    def registry(self) -> ClientRegistry:
        return self.state.registry

    @property
    def log(self) -> DifficultyLog:
        return self.state.log

    @property
    def replay(self) -> ReplayStore:
        return self.state.replay

    @property
    def backend(self) -> ZeroCounter:
        return self.state.backend

    def register_client(self, client_id: str, **kwargs: Any):
        return self.state.registry.register(client_id, **kwargs)

    # -- difficulty and issuance -------------------------------------------
    def set_difficulty(self, d: int, t: Optional[float] = None) -> bool:
        """Record a difficulty change at ``t`` (default: now) under the global lock."""
        t = self.clock.now() if t is None else t
        with self.state.lock:
            changed = self.state.log.set(t, d)
            if changed:
                self.policy.on_difficulty_change(t, d)
            return changed

    def current_difficulty(self, t: Optional[float] = None) -> int:
        return self.state.log.current(self.clock.now() if t is None else t)

    def issue_challenge(
        self, client_id: str, difficulty: Optional[int] = None, now: Optional[float] = None
    ) -> Challenge:
        """Stateless issuance at the current difficulty (or an explicit one)."""
        if client_id not in self.state.registry:
            raise ValueError(f"cannot issue a challenge to unregistered client {client_id!r}")
        now = self.clock.now() if now is None else now
        if difficulty is None:
            difficulty = self.state.log.current(now)
        return self.state.issuer.issue(client_id, difficulty, now)

    # -- verification -------------------------------------------------------
    def _count(self, hmac_ops: int, hash_ops: int) -> None:
        with self._ops_lock:
            self.ops.submissions += 1
            self.ops.hmac_ops += hmac_ops
            self.ops.hash_ops += hash_ops

    @staticmethod
    def _early_reject(challenge: Any, reason: str, now: float, ops: int) -> Decision:
        issued = getattr(challenge, "issued_diff", 0)
        return Decision(False, reason, False, 0.0, issued if isinstance(issued, int) else 0, now, ops)

    def check(self, submission: Submission) -> Decision:
        """Steps 1 to 6. Read-only: never changes state.

        Does not update the ops totals; :meth:`submit` does that.
        """
        decision, _, _ = self._check(submission)
        return decision

    def _check(self, submission: Submission):
        st = self.state
        now = st.clock.now()  # server-assigned submit_time
        ch = submission.challenge
        hmac_ops = hash_ops = 0

        # Step 1: challenge tag
        hmac_ops += 1
        if not st.issuer.verify_tag(ch):
            return self._early_reject(ch, Reason.BAD_TAG, now, 1), hmac_ops, hash_ops

        # Step 2: validity window
        if now < ch.issue_time:
            return self._early_reject(ch, Reason.NOT_YET_VALID, now, 1), hmac_ops, hash_ops
        if now > ch.expiry:
            return self._early_reject(ch, Reason.EXPIRED, now, 1), hmac_ops, hash_ops

        # Step 3: identity
        if st.registry.get(submission.submitter_id) is None:
            return self._early_reject(ch, Reason.UNKNOWN_CLIENT, now, 1), hmac_ops, hash_ops
        if submission.submitter_id != ch.client_id:
            return self._early_reject(ch, Reason.IDENTITY_MISMATCH, now, 1), hmac_ops, hash_ops
        hmac_ops += 1
        if not st.registry.verify_auth_tag(submission):
            return self._early_reject(ch, Reason.BAD_IDENTITY_TAG, now, 2), hmac_ops, hash_ops

        # Step 4: replay peek
        if st.replay.is_consumed(ch.id):
            return self._early_reject(ch, Reason.REPLAYED, now, 2), hmac_ops, hash_ops

        # Step 5: work
        hash_ops += 1
        try:
            zeros = st.backend.zeros(ch.id, submission.nonce)
        except (ValueError, TypeError):
            zeros = 0
        ctx = build_context(st, ch, now, zeros)
        ops = hmac_ops + hash_ops
        r = self.policy.required_difficulty(ctx)
        if zeros < r:
            d = self.policy.reject(ctx, r, Reason.INSUFFICIENT_WORK)
            return replace(d, submit_time=now, ops_count=ops, context=ctx), hmac_ops, hash_ops

        # Step 6: policy decision (read-only)
        d = self.policy.decide(submission, ctx)
        return replace(d, submit_time=now, ops_count=ops, context=ctx), hmac_ops, hash_ops

    def commit(self, decision: Decision, submission: Submission) -> Decision:
        """Step 7: commit a decision from :meth:`check` under the global lock."""
        final = self.policy.commit(decision, submission)
        return replace(final, submit_time=decision.submit_time, ops_count=decision.ops_count)

    def submit(self, submission: Submission) -> Decision:
        """Run the whole pipeline (steps 1 to 7) and return the final decision."""
        decision, hmac_ops, hash_ops = self._check(submission)
        self._count(hmac_ops, hash_ops)
        if decision.accepted:
            decision = self.commit(decision, submission)
        self.policy.observe(decision, submission)
        return decision

    # -- maintenance and metrics -------------------------------------------
    def prune(self, now: Optional[float] = None) -> Dict[str, int]:
        """Prune expired replay ids and difficulty-log entries no live challenge needs."""
        now = self.clock.now() if now is None else now
        with self.state.lock:
            return {
                "replay": self.state.replay.prune(now),
                "log": self.state.log.prune(now),
            }

    def memory(self) -> Dict[str, int]:
        """mem_replay, mem_log and mem_acct in estimated bytes (section 5)."""
        acct = self.policy.memory_bytes()
        for obj in self.state.accounting.values():
            size = getattr(obj, "memory_bytes", None)
            if callable(size):
                acct += size()
        return {
            "mem_replay": self.state.replay.memory_bytes(),
            "mem_log": self.state.log.memory_bytes(),
            "mem_acct": acct,
        }

    def snapshot(self) -> Dict[str, Any]:
        """A comparable copy of the mutable server state (used for invariant I7)."""
        with self.state.lock:
            snap: Dict[str, Any] = {
                "replay": self.state.replay.snapshot(),
                "log": self.state.log.entries(),
            }
            for name, obj in self.state.accounting.items():
                fn = getattr(obj, "snapshot", None)
                snap[f"acct:{name}"] = fn() if callable(fn) else repr(obj)
            fn = getattr(self.policy, "snapshot", None)
            if callable(fn):
                snap["policy"] = fn()
            return snap
