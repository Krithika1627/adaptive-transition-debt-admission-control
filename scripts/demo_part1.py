"""Part 1 hand-over demo (DESIGN.md section 14).

Shows (a) a replayed proof failing and (b) a stale proof accepted by P2 but
rejected by P1, plus the identity checks. Run with::

    python scripts/demo_part1.py
"""

import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from atdac.policies import P1RejectAll, P2Expiry, P3Grace  # noqa: E402
from atdac.protocol import Config, RealSolver, make_submission  # noqa: E402
from atdac.protocol.verifier import Verifier  # noqa: E402


def show(label, decision):
    status = "ACCEPTED" if decision.accepted else "REJECTED"
    print(
        f"  {label:<44} {status:<9} reason={decision.reason:<18} stale={decision.stale!s:<5} "
        f"debt={decision.debt_units:g} units  r={decision.required_difficulty}  ops={decision.ops_count}"
    )


def server(policy_cls, seed=0):
    cfg = Config(initial_difficulty=10, challenge_lifetime=30, grace=3)
    v = Verifier(policy_cls(cfg), cfg, rng=random.Random(seed))
    v.register_client("alice")
    v.register_client("mallory")
    return v


def solve_and_sign(v, client="alice", seed=1):
    ch = v.issue_challenge(client)
    sol = RealSolver(random.Random(seed)).solve(ch.id, ch.issued_diff)
    return make_submission(ch, sol.nonce, client, v.registry.get(client).secret), sol


def main():
    print("1) Replay protection (P2)")
    v = server(P2Expiry)
    sub, sol = solve_and_sign(v)
    print(f"  solved d={sub.challenge.issued_diff} in {sol.attempts} hashes ({sol.zeros} zeros)")
    show("first submission", v.submit(sub))
    show("same proof again", v.submit(sub))

    print("\n2) Identity binding")
    v = server(P2Expiry)
    sub, sol = solve_and_sign(v)
    m_secret = v.registry.get("mallory").secret
    show("copied under mallory's own identity", v.submit(make_submission(sub.challenge, sol.nonce, "mallory", m_secret)))
    show("claims alice, signed with mallory's key", v.submit(make_submission(sub.challenge, sol.nonce, "alice", m_secret)))
    show("unregistered submitter", v.submit(make_submission(sub.challenge, sol.nonce, "ghost", b"x")))
    show("genuine submission", v.submit(sub))

    print("\n3) Stale proof: issued at t=0 (d=10), difficulty 12 from t=5, submitted at t=6")
    for cls in (P1RejectAll, P2Expiry, P3Grace):
        v = server(cls)
        v.set_difficulty(12, t=5)
        sub, _ = solve_and_sign(v)
        v.clock.advance_to(6)
        show(f"{cls.name}", v.submit(sub))

    print("\n4) Flip: 10 -> 12 at t=5 -> 10 at t=8, submitted at t=9")
    for cls in (P1RejectAll, P2Expiry, P3Grace):
        v = server(cls)
        v.set_difficulty(12, t=5)
        v.set_difficulty(10, t=8)
        sub, _ = solve_and_sign(v)
        v.clock.advance_to(9)
        show(f"{cls.name}", v.submit(sub))
    print("\n  memory:", v.memory(), " ops totals:", v.ops)


if __name__ == "__main__":
    main()
