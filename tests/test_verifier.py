"""Part 1: verifier pipeline (section 6)."""

import dataclasses
import random
import unittest

import helpers
from helpers import find_nonce_with_exact_zeros, make_verifier, solved_submission

from atdac.policies import P1RejectAll, P2Expiry, P3Grace, Policy
from atdac.protocol.authentication import make_submission
from atdac.protocol.config import Config, Reason
from atdac.protocol.puzzle import SampledSolver


class ScriptedPolicy(Policy):
    """Test double: rejects stale proofs with a chosen reason, or fails at apply."""

    name = "scripted"
    stale_reason = None
    apply_reason = None

    def decide_stale(self, submission, ctx):
        r = self.required_difficulty(ctx)
        if self.stale_reason:
            return self.reject(ctx, r, self.stale_reason)
        return self.accept(ctx, r)

    def apply(self, decision, submission, ctx):
        return self.apply_reason


class ReasonCodeReachabilityTest(unittest.TestCase):
    """Every reason code of section 6 is reachable and every rejection leaves
    a state snapshot unchanged (I7)."""

    def setUp(self):
        self.seen = set()

    def assertRejectedUnchanged(self, v, sub, reason):
        before = v.snapshot()
        d = v.submit(sub)
        self.assertFalse(d.accepted)
        self.assertEqual(d.reason, reason)
        self.assertEqual(v.snapshot(), before)
        self.seen.add(reason)
        return d

    def stale_setup(self, policy_cls, submit_at=6.0):
        v = make_verifier(policy_cls, schedule=[(5, 12)], clients=("alice", "bob"))
        sub, _ = solved_submission(v)  # issued at t=0, d=10
        v.clock.advance_to(submit_at)
        return v, sub

    def test_all_reason_codes(self):
        # Prime replay state so "unchanged" is non-trivial.
        v = make_verifier(P2Expiry, clients=("alice", "bob"))
        first, _ = solved_submission(v)
        self.assertTrue(v.submit(first).accepted)
        sub, sol = solved_submission(v, seed=2)

        # 1 bad_tag
        tampered = dataclasses.replace(sub, challenge=dataclasses.replace(sub.challenge, issued_diff=1))
        self.assertRejectedUnchanged(v, tampered, Reason.BAD_TAG)
        # 2 not_yet_valid
        future = v.issue_challenge("alice", now=5.0)
        fsol = helpers.RealSolver(random.Random(3)).solve(future.id, future.issued_diff)
        fsub = make_submission(future, fsol.nonce, "alice", v.registry.get("alice").secret)
        self.assertRejectedUnchanged(v, fsub, Reason.NOT_YET_VALID)
        # 3 identity
        bob = v.registry.get("bob").secret
        self.assertRejectedUnchanged(v, make_submission(sub.challenge, sol.nonce, "eve", bob), Reason.UNKNOWN_CLIENT)
        self.assertRejectedUnchanged(v, make_submission(sub.challenge, sol.nonce, "bob", bob), Reason.IDENTITY_MISMATCH)
        self.assertRejectedUnchanged(v, make_submission(sub.challenge, sol.nonce, "alice", bob), Reason.BAD_IDENTITY_TAG)
        # 4 replayed
        self.assertRejectedUnchanged(v, first, Reason.REPLAYED)
        # 5 insufficient_work
        weak = make_submission(
            sub.challenge, find_nonce_with_exact_zeros(sub.challenge.id, 3), "alice", v.registry.get("alice").secret
        )
        self.assertRejectedUnchanged(v, weak, Reason.INSUFFICIENT_WORK)
        # 2 expired
        v.clock.advance_to(30.5)
        self.assertRejectedUnchanged(v, sub, Reason.EXPIRED)

        # 6 policy codes: P1, P3, and the codes Part 2 policies emit
        v1, s1 = self.stale_setup(P1RejectAll)
        self.assertRejectedUnchanged(v1, s1, Reason.STALE_REJECTED)
        v3, s3 = self.stale_setup(P3Grace, submit_at=9.0)
        self.assertRejectedUnchanged(v3, s3, Reason.GRACE_EXPIRED)
        for reason in (
            Reason.COUNT_QUOTA_GLOBAL,
            Reason.COUNT_QUOTA_CLIENT,
            Reason.BUDGET_INSUFFICIENT,
            Reason.CAP_EXCEEDED,
        ):
            policy = type("P", (ScriptedPolicy,), {"stale_reason": reason})
            vs, ss = self.stale_setup(policy)
            self.assertRejectedUnchanged(vs, ss, reason)

        # 7 race_lost
        vr = make_verifier(P2Expiry)
        sr, _ = solved_submission(vr)
        d1, d2 = vr.check(sr), vr.check(sr)
        self.assertTrue(d1.accepted and d2.accepted)
        self.assertTrue(vr.commit(d1, sr).accepted)
        before = vr.snapshot()
        lost = vr.commit(d2, sr)
        self.assertEqual(lost.reason, Reason.RACE_LOST)
        self.assertEqual(vr.snapshot(), before)
        self.seen.add(Reason.RACE_LOST)

        self.assertEqual(self.seen, set(Reason.ALL_REJECTIONS))

    def test_apply_failure_changes_nothing(self):
        policy = type("P", (ScriptedPolicy,), {"apply_reason": Reason.BUDGET_INSUFFICIENT})
        v, sub = self.stale_setup(policy)
        self.assertRejectedUnchanged(v, sub, Reason.BUDGET_INSUFFICIENT)


class OpsCounterTest(unittest.TestCase):
    def test_ops_increment_in_steps_1_3_5(self):
        v = make_verifier(P2Expiry, clients=("alice", "bob"))
        sub, sol = solved_submission(v)
        tampered = dataclasses.replace(sub, challenge=dataclasses.replace(sub.challenge, tag=bytes(32)))
        self.assertEqual(v.submit(tampered).ops_count, 1)  # step 1 only
        self.assertEqual((v.ops.hmac_ops, v.ops.hash_ops), (1, 0))
        unknown = make_submission(sub.challenge, sol.nonce, "eve", b"x")
        self.assertEqual(v.submit(unknown).ops_count, 1)  # step 1, no HMAC for unknown id
        forged = make_submission(sub.challenge, sol.nonce, "alice", v.registry.get("bob").secret)
        self.assertEqual(v.submit(forged).ops_count, 2)  # steps 1 and 3
        self.assertEqual((v.ops.hmac_ops, v.ops.hash_ops), (4, 0))
        ok = v.submit(sub)
        self.assertTrue(ok.accepted)
        self.assertEqual(ok.ops_count, 3)  # steps 1, 3 and 5
        self.assertEqual((v.ops.hmac_ops, v.ops.hash_ops, v.ops.submissions), (6, 1, 4))
        self.assertEqual(v.ops.total_ops, 7)


class CommitRecheckTest(unittest.TestCase):
    def test_difficulty_rise_between_decide_and_commit(self):
        v = make_verifier(P1RejectAll)
        sub, _ = solved_submission(v)
        v.clock.advance_to(6.0)
        d = v.check(sub)
        self.assertTrue(d.accepted)
        self.assertFalse(d.stale)
        v.set_difficulty(12, t=6.0)  # lands before the commit takes the lock
        before = v.snapshot()
        final = v.commit(d, sub)
        self.assertFalse(final.accepted)
        self.assertEqual(final.reason, Reason.STALE_REJECTED)
        self.assertTrue(final.stale)
        self.assertEqual(v.snapshot(), before)

    def test_check_is_read_only(self):
        v = make_verifier(P2Expiry)
        sub, _ = solved_submission(v)
        before = v.snapshot()
        for _ in range(3):
            self.assertTrue(v.check(sub).accepted)
        self.assertEqual(v.snapshot(), before)

    def test_decision_fields(self):
        v = make_verifier(P2Expiry, schedule=[(5, 12)])
        sub, _ = solved_submission(v)
        v.clock.advance_to(6.0)
        d = v.submit(sub)
        self.assertTrue(d.accepted)
        self.assertTrue(d.stale)
        self.assertEqual(d.debt_units, 3.0)
        self.assertEqual(d.required_difficulty, 10)
        self.assertEqual(d.submit_time, 6.0)
        self.assertEqual((d.context.d_now, d.context.peak, d.context.first_rise), (12, 12, 5.0))


class FreshProofTest(unittest.TestCase):
    def test_fresh_proof_accepted_by_every_policy(self):
        for cls in (P1RejectAll, P2Expiry, P3Grace):
            v = make_verifier(cls)
            sub, _ = solved_submission(v)
            v.clock.advance_to(1.0)
            d = v.submit(sub)
            self.assertTrue(d.accepted, cls.name)
            self.assertFalse(d.stale)
            self.assertEqual(d.debt_units, 0.0)

    def test_issued_at_new_difficulty_is_fresh(self):
        v = make_verifier(P1RejectAll, schedule=[(5, 12)])
        v.clock.advance_to(6.0)
        sub, _ = solved_submission(v)
        self.assertEqual(sub.challenge.issued_diff, 12)
        self.assertTrue(v.submit(sub).accepted)


class SampledModeTest(unittest.TestCase):
    def test_pipeline_in_sampled_mode(self):
        cfg = Config(solve_mode="sampled")
        v = make_verifier(P1RejectAll, config=cfg)
        solver = SampledSolver(v.backend, random.Random(1))
        ch = v.issue_challenge("alice")
        sol = solver.solve(ch.id, ch.issued_diff)
        secret = v.registry.get("alice").secret
        self.assertTrue(v.submit(make_submission(ch, sol.nonce, "alice", secret)).accepted)
        ch2 = v.issue_challenge("alice")
        self.assertEqual(
            v.submit(make_submission(ch2, 12345, "alice", secret)).reason, Reason.INSUFFICIENT_WORK
        )


class MemoryTest(unittest.TestCase):
    def test_memory_metrics(self):
        v = make_verifier(P2Expiry, schedule=[(5, 12)])
        sub, _ = solved_submission(v)
        v.submit(sub)
        self.assertEqual(v.memory(), {"mem_replay": 24, "mem_log": 32, "mem_acct": 0})


if __name__ == "__main__":
    unittest.main()
