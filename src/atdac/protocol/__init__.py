"""Protocol and security layer (Part 1): config, clock, puzzle, authentication,
difficulty log, replay store and the verification pipeline."""

from .authentication import (
    Challenge,
    ChallengeIssuer,
    ClientRecord,
    ClientRegistry,
    Submission,
    compute_auth_tag,
    compute_challenge_tag,
    encode_challenge_body,
    encode_fields,
    encode_proof,
    make_submission,
)
from .clock import VirtualClock
from .config import HASHES_PER_UNIT, Config, Reason, hashes_to_units, units_to_hashes
from .difficulty import DifficultyLog, debt_hashes, is_stale
from .puzzle import (
    RealBackend,
    RealSolver,
    SampledOracle,
    SampledSolver,
    Solution,
    Solver,
    ZeroCounter,
    expected_work,
    leading_zero_bits,
    make_puzzle_mode,
    puzzle_hash,
)
from .replay import ReplayStore

__all__ = [
    "Challenge",
    "ChallengeIssuer",
    "ClientRecord",
    "ClientRegistry",
    "Submission",
    "compute_auth_tag",
    "compute_challenge_tag",
    "encode_challenge_body",
    "encode_fields",
    "encode_proof",
    "make_submission",
    "VirtualClock",
    "HASHES_PER_UNIT",
    "Config",
    "Reason",
    "hashes_to_units",
    "units_to_hashes",
    "DifficultyLog",
    "debt_hashes",
    "is_stale",
    "RealBackend",
    "RealSolver",
    "SampledOracle",
    "SampledSolver",
    "Solution",
    "Solver",
    "ZeroCounter",
    "expected_work",
    "leading_zero_bits",
    "make_puzzle_mode",
    "puzzle_hash",
    "ReplayStore",
]
# The verifier is imported lazily (``from atdac.protocol.verifier import Verifier``)
# to avoid a circular import with ``atdac.policies``.
