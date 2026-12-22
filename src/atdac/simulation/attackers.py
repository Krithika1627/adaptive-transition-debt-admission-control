"""Attackers (DESIGN.md sections 3 and 11).

Both attackers have a fixed hash budget ``H_a``, solve challenges
sequentially at the low difficulty under their identities (round-robin over
``m`` registered identities), hold the proofs, and submit them in batches.

* :class:`PrecomputationAttacker` solves while the difficulty is low before
  the first rise and submits everything it holds once, one second after it.
* :class:`FlipAttacker` keeps solving whenever the difficulty is low, pacing
  its budget evenly over the low windows so every rise finds it holding fresh
  proofs. It submits its held proofs one second after every rise (optionally
  also one second after every fall), and keeps proofs rejected for a policy
  reason so it can try them again in the next window.

The attacker never spends more than its budget: a solve that would cross the
budget spends the remainder and yields no proof. It can copy, store, time and
replay proofs but cannot forge tags or other clients' secrets; the optional
security probes replay an admitted proof and submit a tampered challenge, both
of which must be rejected.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, List, Optional, Sequence, Tuple

from ..protocol.authentication import Challenge, make_submission
from ..protocol.config import Reason
from ..protocol.puzzle import RealSolver, Solution, Solver

if TYPE_CHECKING:  # pragma: no cover
    from .engine import Engine

# Proofs rejected for these reasons are dropped; any other rejection is retried later.
DROP_REASONS = frozenset(Reason.SECURITY_FAILURES | {Reason.EXPIRED, Reason.NOT_YET_VALID})


@dataclass
class HeldProof:
    challenge: Challenge
    nonce: int
    attempts: int
    submitted: bool = False


def solve_within_budget(
    solver: Solver, rng: random.Random, challenge_id: bytes, difficulty: int, remaining: int
) -> Tuple[Optional[Solution], int]:
    """Solve with at most ``remaining`` hashes. Returns (solution or None, hashes spent)."""
    if remaining <= 0:
        return None, 0
    if isinstance(solver, RealSolver):
        try:
            sol = RealSolver(rng, max_attempts=remaining).solve(challenge_id, difficulty)
        except RuntimeError:
            return None, remaining
        return sol, sol.attempts
    sol = solver.solve(challenge_id, difficulty)
    if sol.attempts > remaining:
        return None, remaining  # budget ran out mid-search: no proof
    return sol, sol.attempts


class Attacker:
    """Shared solving loop: sequential solves while the announced difficulty is low."""

    kind = "attacker"
    pace = False  # split the budget evenly over the solve windows

    def __init__(
        self,
        engine: "Engine",
        identities: Sequence[str],
        solver: Solver,
        rng: random.Random,
        *,
        hash_budget: int,
        hash_rate: float,
        low_difficulty: int,
        solve_windows: Sequence[Tuple[float, float]],
        submit_times: Sequence[float],
        probes: bool = False,
    ) -> None:
        if not identities:
            raise ValueError("an attacker needs at least one identity")
        self.engine = engine
        self.identities = list(identities)
        self.solver = solver
        self.rng = rng
        self.hash_budget = int(hash_budget)
        self.hash_rate = float(hash_rate)
        self.low = low_difficulty
        self.solve_windows = sorted(solve_windows)
        self.submit_times = sorted(submit_times)
        self.probes = probes
        self.delay = engine.verifier.config.network_delay
        self.hashes_used = 0
        self.proofs_found = 0
        self.held: List[HeldProof] = []
        self.batches: List[Tuple[float, int]] = []  # (time, submissions in the batch)
        self.solve_log: List[Tuple[float, float, int]] = []  # (issue time, done time, difficulty)
        self._next_identity = 0
        self._busy_until = -1.0
        self._window_allowance = 0
        self._probed = False
        self._secrets = {i: engine.verifier.registry.get(i).secret for i in self.identities}

    @property
    def remaining(self) -> int:
        return self.hash_budget - self.hashes_used

    def start(self) -> None:
        for i, (t0, _) in enumerate(self.solve_windows):
            if t0 >= self.engine.now():
                self.engine.schedule(t0, self._open_window, i)
        for t in self.submit_times:
            self.engine.schedule(t, self._submit_batch)

    def _window_end(self, t: float) -> Optional[float]:
        for t0, t1 in self.solve_windows:
            if t0 <= t < t1:
                return t1
        return None

    def _open_window(self, i: int) -> None:
        windows_left = len(self.solve_windows) - i
        self._window_allowance = self.remaining // windows_left if self.pace else self.remaining
        self._request()

    def _request(self) -> None:
        """Start (or resume) solving at the beginning of a low-difficulty window."""
        now = self.engine.now()
        if self.remaining <= 0 or self._window_end(now) is None or now < self._busy_until:
            return
        self._busy_until = now + self.delay
        self.engine.schedule(now + self.delay, self._issue)

    def _issue(self) -> None:
        """Take one challenge and solve it. The attacker pipelines its requests:
        the next challenge is fetched while this one is solved, so only the
        first request of a window pays the network delay."""
        now = self.engine.now()
        if self.remaining <= 0 or self._window_allowance <= 0 or self._window_end(now) is None:
            return
        if self.engine.announced_difficulty() != self.low:
            # The attacker only precomputes cheap proofs: wait for the drop to be announced.
            retry = now + self.engine.verifier.config.announcement_delay
            if retry < self._window_end(now):
                self._busy_until = retry
                self.engine.schedule(retry, self._issue)
            else:
                self._busy_until = now
            return
        ident = self.identities[self._next_identity % len(self.identities)]
        self._next_identity += 1
        ch = self.engine.issue_challenge(ident)
        sol, spent = solve_within_budget(self.solver, self.rng, ch.id, ch.issued_diff, self.remaining)
        self.hashes_used += spent
        self._window_allowance -= spent
        done = now + spent / self.hash_rate
        self._busy_until = done
        self.solve_log.append((now, done, ch.issued_diff))
        if sol is not None:
            self.proofs_found += 1
            self.held.append(HeldProof(ch, sol.nonce, sol.attempts))
        if self.remaining > 0:
            self.engine.schedule(done, self._issue)

    # -- submissions -------------------------------------------------------------
    def _keep_after(self, reason: str) -> bool:
        return False

    def _submit_batch(self) -> None:
        batch, self.held = self.held, []
        accepted: List[HeldProof] = []
        for p in batch:
            ident = p.challenge.client_id
            sub = make_submission(p.challenge, p.nonce, ident, self._secrets[ident])
            d = self.engine.submit(sub, hashes_spent=0 if p.submitted else p.attempts)
            p.submitted = True
            if d.accepted:
                accepted.append(p)
            elif self._keep_after(d.reason):
                self.held.append(p)
        self.batches.append((self.engine.now(), len(batch)))
        if self.probes and not self._probed and accepted:
            self._probe(accepted[0])

    def _probe(self, admitted: HeldProof) -> None:
        """Replay an admitted proof and submit a tampered copy. Both must be rejected."""
        self._probed = True
        ch = admitted.challenge
        ident = ch.client_id
        secret = self._secrets[ident]
        self.engine.submit(make_submission(ch, admitted.nonce, ident, secret), hashes_spent=0, probe=True)
        tampered = replace(ch, issued_diff=max(0, ch.issued_diff - 2))
        self.engine.submit(make_submission(tampered, admitted.nonce, ident, secret), hashes_spent=0, probe=True)


class PrecomputationAttacker(Attacker):
    """Attacker 1: precompute before the rise, submit everything one second after it."""

    kind = "precompute"


class FlipAttacker(Attacker):
    """Attacker 2: solve whenever the difficulty is low, submit after every rise."""

    kind = "flip"
    pace = True

    def _keep_after(self, reason: str) -> bool:
        return reason not in DROP_REASONS

