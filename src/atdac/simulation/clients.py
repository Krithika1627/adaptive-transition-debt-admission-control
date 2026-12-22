"""Legitimate clients, hash-rate profiles and the P6 continuation model (DESIGN.md section 11).

A legitimate client is closed-loop: wait ``Exp(mean_wait)``, request a
challenge, solve it (attempts divided by its hash rate), submit. On a
rejection other than a security failure it retries with a fresh challenge, at
most ``max_retries`` times and within ``retry_window`` seconds of the first
request; otherwise the request fails. Latency runs from the first request to
admission.

P6 continuation: when a submission is rejected for ``insufficient_work`` the
client keeps its challenge and draws more attempts from ``Geometric(2^-r)``
(memoryless), then resubmits, without requesting a new challenge.

Timing (virtual seconds): a challenge request reaches the server after
``network_delay``; the challenge comes back after another ``network_delay``;
the solved proof reaches the server ``network_delay`` after solving ends; the
verdict reaches the client ``network_delay`` later.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, List, Optional

from ..protocol.authentication import Challenge, make_submission
from ..protocol.config import MAX_DIFFICULTY, Reason
from ..protocol.puzzle import RealSolver, SampledSolver, Solver, sample_attempts

if TYPE_CHECKING:  # pragma: no cover
    from .engine import Engine

# Hashes per second. Simulation parameters, not device benchmarks.
HASH_RATES: Dict[str, float] = {"slow": 2000.0, "medium": 8000.0, "fast": 32000.0}
PROFILE_ORDER = ("slow", "medium", "fast")
CLIENT_PROFILES = ("mix",) + PROFILE_ORDER


def assign_profiles(n: int, profile: str = "mix") -> List[str]:
    """Hash-rate profile per client: ``mix`` splits ``n`` evenly into slow, medium and fast."""
    if profile == "mix":
        return [PROFILE_ORDER[(i * 3) // n] for i in range(n)] if n > 0 else []
    if profile not in HASH_RATES:
        raise ValueError(f"unknown client profile {profile!r}; expected one of {CLIENT_PROFILES}")
    return [profile] * n


def sample_solve_time(difficulty: int, hash_rate: float, rng: random.Random) -> float:
    """Seconds to solve one puzzle in sampled mode: Geometric(2^-d) attempts / hash rate."""
    return sample_attempts(difficulty, rng) / hash_rate


def prob_already_qualifies(attempts: int, r: int) -> float:
    """Chance that at least one of ``attempts`` hashes already has >= r leading zeros."""
    return 1.0 - (1.0 - 2.0 ** -r) ** attempts


def sample_best_zeros(attempts: int, rng: random.Random) -> int:
    """Maximum leading zero bits over ``attempts`` uniform hashes (inverse transform).

    Uses ``P(max >= j) = 1 - (1 - 2^-j)^attempts``.
    """
    if attempts <= 0:
        return 0
    u = rng.random()
    j = 0
    while j < MAX_DIFFICULTY and prob_already_qualifies(attempts, j + 1) > u:
        j += 1
    return j


def make_solver(mode: str, oracle, rng: random.Random) -> Solver:
    """A solver for ``mode`` drawing from ``rng`` (sampled mode records into ``oracle``)."""
    if mode == "sampled":
        return SampledSolver(oracle, rng)
    if mode == "real":
        return RealSolver(rng)
    raise ValueError(f"unknown solve mode {mode!r}")


@dataclass
class Request:
    """One legitimate request, possibly spanning several submissions."""

    client_id: str
    start: float
    submissions: int = 0
    admitted: bool = False
    failed: bool = False
    latency: Optional[float] = None
    end: Optional[float] = None
    reasons: List[str] = field(default_factory=list)

    @property
    def done(self) -> bool:
        return self.admitted or self.failed


class LegitClient:
    """A closed-loop legitimate client with a fixed hash rate."""

    def __init__(
        self,
        engine: "Engine",
        client_id: str,
        hash_rate: float,
        solver: Solver,
        rng: random.Random,
        *,
        stop_time: float,
        mean_wait: float = 5.0,
        max_retries: int = 3,
        retry_window: float = 60.0,
        continuation: bool = True,
    ) -> None:
        self.engine = engine
        self.client_id = client_id
        self.hash_rate = float(hash_rate)
        self.solver = solver
        self.rng = rng
        self.stop_time = stop_time
        self.mean_wait = mean_wait
        self.max_retries = max_retries
        self.retry_window = retry_window
        self.continuation = continuation
        self.requests: List[Request] = []
        self.hashes_spent = 0
        cfg = engine.verifier.config
        self.delay = cfg.network_delay
        self._secret = engine.verifier.registry.get(client_id).secret

    # -- lifecycle -------------------------------------------------------------
    def start(self) -> None:
        self._wait(self.engine.now())

    def _wait(self, t: float) -> None:
        t_next = t + self.rng.expovariate(1.0 / self.mean_wait)
        if t_next < self.stop_time:
            self.engine.schedule(t_next, self._begin_request)

    def _begin_request(self) -> None:
        req = Request(self.client_id, self.engine.now())
        self.requests.append(req)
        self.engine.schedule(self.engine.now() + self.delay, self._issue, req)

    def _issue(self, req: Request) -> None:
        ch = self.engine.issue_challenge(self.client_id)
        self._solve_and_send(req, ch, ch.issued_diff, self.engine.now() + self.delay)

    def _solve_and_send(self, req: Request, ch: Challenge, difficulty: int, t_start: float) -> None:
        sol = self.solver.solve(ch.id, difficulty)
        self.hashes_spent += sol.attempts
        arrive = t_start + sol.attempts / self.hash_rate + self.delay
        self.engine.schedule(arrive, self._submit, req, ch, sol.nonce, sol.attempts)

    def _submit(self, req: Request, ch: Challenge, nonce: int, attempts: int) -> None:
        sub = make_submission(ch, nonce, self.client_id, self._secret)
        d = self.engine.submit(sub, hashes_spent=attempts, request_start=req.start)
        req.submissions += 1
        req.reasons.append(d.reason)
        now = self.engine.now()
        reply = now + self.delay
        if d.accepted:
            req.admitted = True
            req.latency = now - req.start
            req.end = now
            self._wait(reply)
            return
        retries_used = req.submissions - 1
        if (
            d.reason in Reason.SECURITY_FAILURES
            or retries_used >= self.max_retries
            or reply - req.start > self.retry_window
        ):
            req.failed = True
            req.end = now
            self._wait(reply)
            return
        if self.continuation and d.reason == Reason.INSUFFICIENT_WORK:
            # Keep the challenge and continue solving towards the required difficulty.
            self._solve_and_send(req, ch, d.required_difficulty, reply)
            return
        # Retry with a fresh challenge.
        self.engine.schedule(reply + self.delay, self._issue, req)


def expected_solve_time(difficulty: int, hash_rate: float) -> float:
    """2^d / hash rate."""
    return math.ldexp(1.0, difficulty) / hash_rate
