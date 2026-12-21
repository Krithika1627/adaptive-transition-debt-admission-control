"""Part 1: P1 to P3 timeline, flip example and the P1 to P3 rows of the golden matrix (section 13)."""

import random
import unittest

import helpers
from helpers import make_verifier, solved_submission

from atdac.policies import P1RejectAll, P2Expiry, P3Grace, Policy
from atdac.protocol.authentication import make_submission
from atdac.protocol.config import Config, Reason

POLICIES = {"P1": P1RejectAll, "P2": P2Expiry, "P3": P3Grace}


class VerificationTimeStub(Policy):
    """Minimal P6-style rule (r = max(issued, d_now)) used only to check that the
    pipeline honours ``required_difficulty``. The real P6 belongs to Part 2."""

    name = "P6-stub"

    def required_difficulty(self, ctx):
        return max(ctx.issued_diff, ctx.d_now)

    def decide_stale(self, submission, ctx):
        return self.accept(ctx, self.required_difficulty(ctx))


def outcome(policy_cls, schedule, submit_at, config=None):
    v = make_verifier(policy_cls, config=config or Config(challenge_lifetime=30, grace=3), schedule=schedule)
    sub, _ = solved_submission(v)  # t = 0, d = 10
    v.clock.advance_to(submit_at)
    return v.submit(sub)


class TimelineTest(unittest.TestCase):
    """Challenge at t=0, d=10, L=30, rise to 12 at t=5, T=3."""

    schedule = [(5, 12)]
    expected = {
        6: {"P1": Reason.STALE_REJECTED, "P2": Reason.ACCEPTED, "P3": Reason.ACCEPTED},
        9: {"P1": Reason.STALE_REJECTED, "P2": Reason.ACCEPTED, "P3": Reason.GRACE_EXPIRED},
        31: {"P1": Reason.EXPIRED, "P2": Reason.EXPIRED, "P3": Reason.EXPIRED},
    }

    def test_timeline(self):
        for t, row in self.expected.items():
            for name, reason in row.items():
                with self.subTest(t=t, policy=name):
                    d = outcome(POLICIES[name], self.schedule, t)
                    self.assertEqual(d.reason, reason)
                    self.assertEqual(d.accepted, reason == Reason.ACCEPTED)

    def test_grace_boundary_is_inclusive(self):
        self.assertTrue(outcome(P3Grace, self.schedule, 8.0).accepted)
        self.assertEqual(outcome(P3Grace, self.schedule, 8.001).reason, Reason.GRACE_EXPIRED)

    def test_expiry_boundary_is_inclusive(self):
        self.assertTrue(outcome(P2Expiry, self.schedule, 30.0).accepted)
        self.assertEqual(outcome(P2Expiry, self.schedule, 30.001).reason, Reason.EXPIRED)

    def test_grace_capped_by_expiry(self):
        cfg = Config(challenge_lifetime=30, grace=100)
        self.assertTrue(outcome(P3Grace, self.schedule, 29, cfg).accepted)
        self.assertEqual(outcome(P3Grace, self.schedule, 31, cfg).reason, Reason.EXPIRED)


class FlipExampleTest(unittest.TestCase):
    """d=10, rise to 12 at t=5, back to 10 at t=8; submit at t=9 a challenge issued at t=0, d=10."""

    schedule = [(5, 12), (8, 10)]

    def test_policies(self):
        d1 = outcome(P1RejectAll, self.schedule, 9)
        self.assertTrue(d1.stale)
        self.assertEqual(d1.reason, Reason.STALE_REJECTED)
        d2 = outcome(P2Expiry, self.schedule, 9)
        self.assertTrue(d2.stale and d2.accepted)
        d3 = outcome(P3Grace, self.schedule, 9)
        self.assertEqual(d3.reason, Reason.GRACE_EXPIRED)

    def test_peak_versus_submission_time_debt(self):
        ctx = outcome(P2Expiry, self.schedule, 9).context
        self.assertEqual((ctx.d_now, ctx.peak), (10, 12))
        self.assertEqual(ctx.debt_units("peak"), 3)
        self.assertEqual(ctx.debt_units("submission"), 0)
        sub_cfg = Config(debt_mode="submission")
        self.assertEqual(outcome(P2Expiry, self.schedule, 9, sub_cfg).debt_units, 0)
        self.assertEqual(outcome(P2Expiry, self.schedule, 9).debt_units, 3)

    def test_verification_time_rule_needs_only_10(self):
        d = outcome(VerificationTimeStub, self.schedule, 9)
        self.assertEqual(d.required_difficulty, 10)
        self.assertTrue(d.accepted)
        # ... while at d_now = 12 a proof with exactly 10 zeros is rejected.
        v = make_verifier(VerificationTimeStub, schedule=[(5, 12)])
        ch = v.issue_challenge("alice")
        nonce = helpers.find_nonce_with_exact_zeros(ch.id, 10)
        v.clock.advance_to(6)
        d = v.submit(make_submission(ch, nonce, "alice", v.registry.get("alice").secret))
        self.assertEqual((d.reason, d.required_difficulty), (Reason.INSUFFICIENT_WORK, 12))


class GoldenMatrixP1toP3Test(unittest.TestCase):
    """Rows P1 to P3 of the golden policy matrix (sampled backend so each
    proof has exactly 10 zeros)."""

    expected = {"P1": (False, 0), "P2": (True, 1000), "P3": (True, 1000)}

    def run_matrix(self, cls):
        cfg = Config(solve_mode="sampled", challenge_lifetime=30, grace=3)
        v = make_verifier(cls, config=cfg, schedule=[(5, 12)], clients=("A", "B"))
        rng = random.Random(11)

        def stale_proof(client):
            ch = v.issue_challenge(client)  # at t = 0, d = 10
            nonce = rng.getrandbits(64)
            v.backend.record(ch.id, nonce, 10)
            return make_submission(ch, nonce, client, v.registry.get(client).secret)

        a = stale_proof("A")
        bs = [stale_proof("B") for _ in range(1000)]
        v.clock.advance_to(6)
        a_ok = v.submit(a).accepted
        b_ok = sum(v.submit(s).accepted for s in bs)
        return a_ok, b_ok

    def test_rows(self):
        for name, expected in self.expected.items():
            with self.subTest(policy=name):
                self.assertEqual(self.run_matrix(POLICIES[name]), expected)


if __name__ == "__main__":
    unittest.main()
