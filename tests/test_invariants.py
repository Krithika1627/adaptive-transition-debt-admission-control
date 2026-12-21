"""Part 2, Chunk B: invariants I1, I2, I4, I5, I6, I7, I8 (DESIGN.md section 9).

Note: I3 applies to P7 (adaptive allocation) only and is tested in Part 3.
"""

import random
import unittest

import helpers
from helpers import make_verifier

from atdac.accounting.budget import BUDGET_TOLERANCE
from atdac.policies import P4GlobalQuota, P5ClientQuota, P8StaticCaps
from atdac.protocol.authentication import make_submission
from atdac.protocol.config import Config, Reason, units_to_hashes


def sampled_proof(v, client_id, zeros, rng):
    ch = v.issue_challenge(client_id)
    nonce = rng.getrandbits(64)
    v.backend.record(ch.id, nonce, zeros)
    return make_submission(ch, nonce, client_id, v.registry.get(client_id).secret)


def audit_i1(decisions, budget_units, replenish_rate_units, duration_s):
    """Return (passed, total_debt_units, bound_units) for invariant I1."""
    total_debt = sum(d.debt_units for d in decisions if d.accepted and d.stale)
    bound = budget_units + replenish_rate_units * duration_s
    return total_debt <= bound + BUDGET_TOLERANCE, total_debt, bound


class InvariantsTest(unittest.TestCase):
    def test_i1_100s_attack_bounded_by_q_plus_rho_t(self):
        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            budget_units=100.0,
            replenish_rate_units=0.5,
            cap_fraction=1.0,
            epoch_length=10.0,
        )
        v = make_verifier(P8StaticCaps, config=cfg, clients=("attacker",))
        rng = random.Random(101)
        decisions = []
        # 100 s scripted attack: every 20 s issue stale d=10 batch before a rise to 12.
        for window_start in range(0, 100, 20):
            v.clock.advance_to(window_start)
            v.set_difficulty(10, t=window_start)
            batch = [sampled_proof(v, "attacker", 10, rng) for _ in range(30)]
            v.clock.advance_to(window_start + 1.0)
            v.set_difficulty(12, t=window_start + 1.0)
            for t_off in (2.0, 5.0, 10.0, 15.0):
                v.clock.advance_to(window_start + t_off)
                while batch:
                    decisions.append(v.submit(batch.pop(0)))
                    if not decisions[-1].accepted:
                        break

        ok, total_debt, bound = audit_i1(decisions, cfg.budget_units, cfg.replenish_rate_units, 100.0)
        self.assertEqual(bound, 150.0)
        self.assertTrue(ok, f"I1 violated: {total_debt} > {bound}")

    def test_i2_and_i4_per_client_cap_and_constancy_within_epoch(self):
        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            budget_units=100.0,
            cap_fraction=0.5,
            replenish_rate_units=0.0,
            epoch_length=10.0,
        )
        v = make_verifier(P8StaticCaps, config=cfg, schedule=[(1.0, 12)], clients=("a", "b"))
        rng = random.Random(102)
        proofs_a = [sampled_proof(v, "a", 10, rng) for _ in range(25)]
        proofs_b = [sampled_proof(v, "b", 10, rng) for _ in range(25)]
        v.clock.advance_to(2.0)

        seen_caps = set()
        for p in proofs_a + proofs_b:
            d = v.submit(p)
            if d.context is not None:
                seen_caps.add(v.policy.cap_hashes("a", d.context))
                seen_caps.add(v.policy.cap_hashes("b", d.context))
            # I2: current epoch spent never exceeds cap (50 units).
            self.assertLessEqual(v.policy.ledger.spent("a"), units_to_hashes(50.0))
            self.assertLessEqual(v.policy.ledger.spent("b"), units_to_hashes(50.0))

        # I4: caps stay constant inside the epoch.
        self.assertEqual(len(seen_caps), 1)
        self.assertEqual(next(iter(seen_caps)), units_to_hashes(50.0))

    def test_i5_difficulty_changes_do_not_alter_budget_or_counters_in_epoch_mode(self):
        rng = random.Random(103)
        for policy_cls in (P4GlobalQuota, P5ClientQuota, P8StaticCaps):
            with self.subTest(policy=policy_cls.name):
                cfg = Config(
                    solve_mode="sampled",
                    challenge_lifetime=30.0,
                    grace=10.0,
                    budget_units=100.0,
                    count_quota=10,
                    cap_fraction=0.5,
                    replenish_rate_units=0.0,
                    reset_mode="epoch",
                )
                v = make_verifier(policy_cls, config=cfg, schedule=[(1.0, 12)], clients=("a",))
                p = sampled_proof(v, "a", 10, rng)
                v.clock.advance_to(2.0)
                self.assertTrue(v.submit(p).accepted)
                before = v.policy.snapshot()
                # Repeated difficulty flips must not touch budget or counters.
                v.set_difficulty(10, t=3.0)
                v.set_difficulty(14, t=4.0)
                v.set_difficulty(10, t=5.0)
                self.assertEqual(v.policy.snapshot(), before)

    def test_i6_challenge_id_admitted_at_most_once(self):
        cfg = Config(solve_mode="sampled", challenge_lifetime=30.0, budget_units=100.0)
        v = make_verifier(P8StaticCaps, config=cfg, schedule=[(1.0, 12)], clients=("a",))
        rng = random.Random(104)
        p = sampled_proof(v, "a", 10, rng)
        v.clock.advance_to(2.0)
        self.assertTrue(v.submit(p).accepted)
        self.assertEqual(v.submit(p).reason, Reason.REPLAYED)
        self.assertEqual(v.policy.ledger.count("a"), 1)

    def test_i7_rejected_submission_leaves_snapshot_unchanged_even_at_later_time(self):
        rng = random.Random(105)
        # P8: rejected due to budget_insufficient at a later time (with replenishment > 0)
        # and across an epoch boundary (without rolling ledger!).
        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            budget_units=3.0,
            cap_fraction=1.0,
            replenish_rate_units=0.1,
            epoch_length=10.0,
        )
        v = make_verifier(P8StaticCaps, config=cfg, schedule=[(1.0, 12)], clients=("a",))
        p1 = sampled_proof(v, "a", 10, rng)
        p2 = sampled_proof(v, "a", 10, rng)
        v.clock.advance_to(2.0)
        self.assertTrue(v.submit(p1).accepted)
        snap = v.snapshot()

        # Advance to t=12.0 (new epoch, +1.0 unit replenished -> still < 3 units needed).
        v.clock.advance_to(12.0)
        d = v.submit(p2)
        self.assertFalse(d.accepted)
        self.assertEqual(d.reason, Reason.BUDGET_INSUFFICIENT)
        self.assertEqual(v.snapshot(), snap)

        # P4 and P5: rejected across an epoch boundary leaves snapshot unchanged.
        for cls, expected_reason in (
            (P4GlobalQuota, Reason.GRACE_EXPIRED),
            (P5ClientQuota, Reason.GRACE_EXPIRED),
        ):
            with self.subTest(policy=cls.name):
                cfg_q = Config(
                    solve_mode="sampled",
                    challenge_lifetime=30.0,
                    grace=2.0,
                    count_quota=5,
                    epoch_length=10.0,
                )
                vq = make_verifier(cls, config=cfg_q, schedule=[(1.0, 12)], clients=("a",))
                pq = sampled_proof(vq, "a", 10, rng)
                vq.clock.advance_to(12.0)  # new epoch AND past grace
                snap_q = vq.snapshot()
                dq = vq.submit(pq)
                self.assertFalse(dq.accepted)
                self.assertEqual(dq.reason, expected_reason)
                self.assertEqual(vq.snapshot(), snap_q)

    def test_i8_fresh_proof_never_changes_budget_ledger_or_quota(self):
        rng = random.Random(106)
        for policy_cls in (P4GlobalQuota, P5ClientQuota, P8StaticCaps):
            with self.subTest(policy=policy_cls.name):
                cfg = Config(
                    solve_mode="sampled",
                    challenge_lifetime=30.0,
                    budget_units=100.0,
                    count_quota=10,
                    replenish_rate_units=0.5,
                )
                v = make_verifier(policy_cls, config=cfg, clients=("a",))
                fresh = sampled_proof(v, "a", 10, rng)
                before = v.policy.snapshot()
                v.clock.advance_to(2.0)
                d = v.submit(fresh)
                self.assertTrue(d.accepted)
                self.assertFalse(d.stale)
                self.assertEqual(v.policy.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
