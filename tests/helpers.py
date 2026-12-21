"""Shared test helpers. Importing this module puts ``src`` on ``sys.path``."""

import os
import random
import sys

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from atdac.protocol.authentication import make_submission  # noqa: E402
from atdac.protocol.config import Config  # noqa: E402
from atdac.protocol.puzzle import RealSolver  # noqa: E402
from atdac.protocol.verifier import Verifier  # noqa: E402


def make_verifier(policy_cls, config=None, schedule=(), clients=("alice",), seed=0, **kwargs):
    """Build a verifier with ``policy_cls``, a difficulty schedule [(t, d), ...]
    and registered clients."""
    config = config or Config()
    verifier = Verifier(policy_cls(config), config, rng=random.Random(seed), **kwargs)
    for t, d in schedule:
        verifier.set_difficulty(d, t)
    for cid in clients:
        verifier.register_client(cid)
    return verifier


def solved_submission(verifier, client_id="alice", difficulty=None, submitter_id=None, seed=1):
    """Issue a challenge for ``client_id`` now, solve it for real, and sign it."""
    challenge = verifier.issue_challenge(client_id, difficulty=difficulty)
    solution = RealSolver(random.Random(seed)).solve(challenge.id, challenge.issued_diff)
    submitter_id = submitter_id or client_id
    secret = verifier.registry.get(submitter_id).secret
    return make_submission(challenge, solution.nonce, submitter_id, secret), solution


def find_nonce_with_exact_zeros(challenge_id, zeros, seed=1):
    """A nonce whose hash has exactly ``zeros`` leading zero bits."""
    from atdac.protocol.puzzle import leading_zero_bits, puzzle_hash

    nonce = random.Random(seed).getrandbits(48)
    while leading_zero_bits(puzzle_hash(challenge_id, nonce)) != zeros:
        nonce += 1
    return nonce
