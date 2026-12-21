"""SHA-256 leading-zero puzzles with real and sampled solving (sections 2 and 11).

Both solving modes sit behind one interface:

* a :class:`Solver` produces a :class:`Solution` (nonce, attempts, zeros);
* a :class:`ZeroCounter` backend tells the verifier how many leading zero bits
  the proof ``(challenge_id, nonce)`` has.

In real mode the backend recomputes SHA-256. In sampled mode the solver draws
the attempt count and the achieved zeros from the theoretical distributions and
records the outcome in a :class:`SampledOracle`, which plays the role of the
hash function for the verifier.
"""

from __future__ import annotations

import hashlib
import math
import random
import struct
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from .config import MAX_DIFFICULTY

NONCE_MAX = 2**64 - 1


def _check_difficulty(d: int) -> None:
    if not isinstance(d, int) or not (0 <= d <= MAX_DIFFICULTY):
        raise ValueError(f"difficulty must be an int in [0, {MAX_DIFFICULTY}]")


def puzzle_input(challenge_id: bytes, nonce: int) -> bytes:
    """Canonical puzzle pre-image: 16 raw id bytes then the 8-byte big-endian nonce."""
    if len(challenge_id) != 16:
        raise ValueError("challenge id must be 16 bytes")
    if not (0 <= nonce <= NONCE_MAX):
        raise ValueError("nonce must fit in 64 bits")
    return bytes(challenge_id) + struct.pack(">Q", nonce)


def puzzle_hash(challenge_id: bytes, nonce: int) -> bytes:
    """SHA-256(challenge id and nonce)."""
    return hashlib.sha256(puzzle_input(challenge_id, nonce)).digest()


def leading_zero_bits(digest: bytes) -> int:
    """Number of leading zero bits of ``digest`` (256 for an all-zero SHA-256)."""
    total = len(digest) * 8
    value = int.from_bytes(digest, "big")
    if value == 0:
        return total
    return total - value.bit_length()


def expected_work(d: int) -> int:
    """Expected hashes for difficulty d: l(d) = 2^d."""
    _check_difficulty(d)
    return 1 << d


@dataclass(frozen=True)
class Solution:
    """Result of solving a challenge."""

    nonce: int
    attempts: int  # hashes spent
    zeros: int  # leading zero bits of the found hash


# ---------------------------------------------------------------------------
# Verifier-side backends
# ---------------------------------------------------------------------------


class ZeroCounter(ABC):
    """Returns the leading zero bits of a proof. Counted as one hash op."""

    mode: str = "abstract"

    @abstractmethod
    def zeros(self, challenge_id: bytes, nonce: int) -> int:
        raise NotImplementedError


class RealBackend(ZeroCounter):
    """Recomputes SHA-256."""

    mode = "real"

    def zeros(self, challenge_id: bytes, nonce: int) -> int:
        return leading_zero_bits(puzzle_hash(challenge_id, nonce))


class SampledOracle(ZeroCounter):
    """Stands in for SHA-256 in sampled mode.

    The solver records the zeros it drew; any proof that was never produced by
    a solver has 0 zeros (it represents a random hash that did no work).
    """

    mode = "sampled"

    def __init__(self) -> None:
        self._table: Dict[Tuple[bytes, int], int] = {}
        self._lock = threading.Lock()

    def record(self, challenge_id: bytes, nonce: int, zeros: int) -> None:
        with self._lock:
            self._table[(bytes(challenge_id), nonce)] = zeros

    def zeros(self, challenge_id: bytes, nonce: int) -> int:
        with self._lock:
            return self._table.get((bytes(challenge_id), nonce), 0)

    def __len__(self) -> int:
        with self._lock:
            return len(self._table)


# ---------------------------------------------------------------------------
# Client-side solvers
# ---------------------------------------------------------------------------


class Solver(ABC):
    """Common solving interface for real and sampled mode."""

    mode: str = "abstract"

    @abstractmethod
    def solve(self, challenge_id: bytes, difficulty: int) -> Solution:
        """Find a nonce whose hash has at least ``difficulty`` leading zeros."""
        raise NotImplementedError


class RealSolver(Solver):
    """Brute-force SHA-256 search. Used for correctness tests."""

    mode = "real"

    def __init__(self, rng: Optional[random.Random] = None, max_attempts: Optional[int] = None) -> None:
        self._rng = rng or random.Random()
        self._max_attempts = max_attempts

    def solve(self, challenge_id: bytes, difficulty: int) -> Solution:
        _check_difficulty(difficulty)
        nonce = self._rng.getrandbits(64)
        attempts = 0
        while True:
            attempts += 1
            zeros = leading_zero_bits(puzzle_hash(challenge_id, nonce))
            if zeros >= difficulty:
                return Solution(nonce=nonce, attempts=attempts, zeros=zeros)
            if self._max_attempts is not None and attempts >= self._max_attempts:
                raise RuntimeError("attempt limit reached without a solution")
            nonce = (nonce + 1) & NONCE_MAX


def sample_attempts(difficulty: int, rng: random.Random) -> int:
    """Draw attempts ~ Geometric(2^-d) on {1, 2, ...} (inverse transform)."""
    _check_difficulty(difficulty)
    if difficulty == 0:
        return 1
    p = 2.0 ** -difficulty
    u = rng.random()  # in [0, 1)
    return 1 + int(math.floor(math.log1p(-u) / math.log1p(-p)))


def sample_extra_zeros(rng: random.Random) -> int:
    """Draw X with P(X >= j) = 2^-j for j >= 0."""
    u = rng.random()
    return int(math.floor(math.log1p(-u) / math.log(0.5)))


class SampledSolver(Solver):
    """Samples attempts and zeros instead of hashing. Used for sweeps."""

    mode = "sampled"

    def __init__(self, oracle: SampledOracle, rng: Optional[random.Random] = None) -> None:
        self.oracle = oracle
        self._rng = rng or random.Random()

    def solve(self, challenge_id: bytes, difficulty: int) -> Solution:
        attempts = sample_attempts(difficulty, self._rng)
        zeros = min(MAX_DIFFICULTY, difficulty + sample_extra_zeros(self._rng))
        nonce = self._rng.getrandbits(64)
        self.oracle.record(challenge_id, nonce, zeros)
        return Solution(nonce=nonce, attempts=attempts, zeros=zeros)


def make_puzzle_mode(mode: str, rng: Optional[random.Random] = None) -> Tuple[Solver, ZeroCounter]:
    """Return a matching ``(solver, backend)`` pair for ``"real"`` or ``"sampled"``."""
    if mode == "real":
        return RealSolver(rng), RealBackend()
    if mode == "sampled":
        oracle = SampledOracle()
        return SampledSolver(oracle, rng), oracle
    raise ValueError(f"unknown solve mode: {mode!r}")
