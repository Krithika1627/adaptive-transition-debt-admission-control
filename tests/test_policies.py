"""Part 2, Chunk B: unit tests for policies P4, P5, P6 and P8 (DESIGN.md sections 8, 9, 13)."""

import random
import unittest

import helpers
from helpers import make_verifier, solved_submission

from atdac.accounting.budget import BUDGET_TOLERANCE
from atdac.policies import P4GlobalQuota, P5ClientQuota, P6CurrentDifficulty, P8StaticCaps
from atdac.protocol.authentication import make_submission
from atdac.protocol.config import Config, Reason, units_to_hashes


def sampled_proof(v, client_id, zeros, rng):
    """Issue a challenge now and record a sampled proof with exact ``zeros``."""
    ch = v.issue_challenge(client_id)
    nonce = rng.getrandbits(64)
    v.backend.record(ch.id, nonce, zeros)
    return make_submission(ch, nonce, client_id, v.registry.get(client_id).secret)


class P4GlobalQuotaTest(unittest.TestCase):
    def test_global_quota_enforced_and_resets_per_epoch(self):
        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            grace=10.0,
            count_quota=5,
            epoch_length=10.0,
        )
        v = make_verifier(P4GlobalQuota, config=cfg, schedule=[(5.0, 12)], clients=("alice", "bob"))
        rng = random.Random(1)

        # Fresh proof at t=0 never consumes stale quota.
        fresh = sampled_proof(v, "alice", 10, rng)
        self.assertTrue(v.submit(fresh).accepted)
        self.assertEqual(v.policy.ledger.total_count(), 0)

        # Prepare 6 stale proofs across alice and bob (issued at t=0, d=10).
        proofs = [sampled_proof(v, "alice" if i % 2 == 0 else "bob", 10, rng) for i in range(6)]
        v.clock.advance_to(6.0)
        for i in range(5):
            d = v.submit(proofs[i])
            self.assertTrue(d.accepted, f"proof {i} should pass")
        sixth = v.submit(proofs[5])
        self.assertFalse(sixth.accepted)
        self.assertEqual(sixth.reason, Reason.COUNT_QUOTA_GLOBAL)

        # Next epoch (t=10.0, still inside grace window ending at 15.0): quota resets!
        v.clock.advance_to(10.0)
        self.assertTrue(v.submit(proofs[5]).accepted)

    def test_grace_window_still_applies(self):
        cfg = Config(solve_mode="sampled", challenge_lifetime=30.0, grace=3.0, count_quota=10)
        v = make_verifier(P4GlobalQuota, config=cfg, schedule=[(5.0, 12)], clients=("alice",))
        rng = random.Random(2)
        p = sampled_proof(v, "alice", 10, rng)
        v.clock.advance_to(9.0)
        d = v.submit(p)
        self.assertFalse(d.accepted)
        self.assertEqual(d.reason, Reason.GRACE_EXPIRED)

    def test_transition_reset_mode_counterfactual(self):
        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            grace=10.0,
            count_quota=2,
            epoch_length=10.0,
            reset_mode="transition",
        )
        v = make_verifier(P4GlobalQuota, config=cfg, schedule=[(5.0, 12)], clients=("alice",))
        rng = random.Random(3)
        proofs = [sampled_proof(v, "alice", 10, rng) for _ in range(4)]
        v.clock.advance_to(6.0)
        self.assertTrue(v.submit(proofs[0]).accepted)
        self.assertTrue(v.submit(proofs[1]).accepted)
        self.assertEqual(v.submit(proofs[2]).reason, Reason.COUNT_QUOTA_GLOBAL)
        # Transition resets count quota in counterfactual mode.
        v.set_difficulty(10, t=6.5)
        self.assertTrue(v.submit(proofs[2]).accepted)
        self.assertTrue(v.submit(proofs[3]).accepted)


class P5ClientQuotaTest(unittest.TestCase):
    def test_per_client_quota_and_independence(self):
        # f=0.5, Qc=6 -> per-client quota = 3.
        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            grace=10.0,
            count_quota=6,
            cap_fraction=0.5,
            epoch_length=10.0,
        )
        v = make_verifier(P5ClientQuota, config=cfg, schedule=[(5.0, 12)], clients=("alice", "bob"))
        rng = random.Random(4)

        alice_fresh = sampled_proof(v, "alice", 10, rng)
        self.assertTrue(v.submit(alice_fresh).accepted)

        alice = [sampled_proof(v, "alice", 10, rng) for _ in range(4)]
        bob = [sampled_proof(v, "bob", 10, rng) for _ in range(4)]
        v.clock.advance_to(6.0)

        for i in range(3):
            self.assertTrue(v.submit(alice[i]).accepted)
        self.assertEqual(v.submit(alice[3]).reason, Reason.COUNT_QUOTA_CLIENT)

        # Bob is unaffected by Alice hitting her cap.
        for i in range(3):
            self.assertTrue(v.submit(bob[i]).accepted)
        self.assertEqual(v.submit(bob[3]).reason, Reason.COUNT_QUOTA_CLIENT)

        # Next epoch resets both.
        v.clock.advance_to(10.0)
        self.assertTrue(v.submit(alice[3]).accepted)
        self.assertTrue(v.submit(bob[3]).accepted)

    def test_grace_window_still_applies(self):
        cfg = Config(solve_mode="sampled", challenge_lifetime=30.0, grace=3.0, count_quota=10)
        v = make_verifier(P5ClientQuota, config=cfg, schedule=[(5.0, 12)], clients=("alice",))
        rng = random.Random(5)
        p = sampled_proof(v, "alice", 10, rng)
        v.clock.advance_to(9.0)
        self.assertEqual(v.submit(p).reason, Reason.GRACE_EXPIRED)


class P6CurrentDifficultyTest(unittest.TestCase):
    def test_rejects_below_current_difficulty_and_accepts_when_equal(self):
        cfg = Config(solve_mode="sampled", challenge_lifetime=30.0)
        v = make_verifier(P6CurrentDifficulty, config=cfg, schedule=[(5.0, 12)], clients=("alice",))
        rng = random.Random(6)
        p10 = sampled_proof(v, "alice", 10, rng)
        p12 = sampled_proof(v, "alice", 12, rng)

        v.clock.advance_to(6.0)
        d10 = v.submit(p10)
        self.assertFalse(d10.accepted)
        self.assertEqual(d10.reason, Reason.INSUFFICIENT_WORK)
        self.assertEqual(d10.required_difficulty, 12)

        d12 = v.submit(p12)
        self.assertTrue(d12.accepted)
        self.assertEqual(d12.required_difficulty, 12)

    def test_accepts_when_difficulty_returns_to_issued(self):
        cfg = Config(solve_mode="sampled", challenge_lifetime=30.0)
        v = make_verifier(
            P6CurrentDifficulty, config=cfg, schedule=[(5.0, 12), (8.0, 10)], clients=("alice",)
        )
        rng = random.Random(7)
        p10 = sampled_proof(v, "alice", 10, rng)
        v.clock.advance_to(9.0)
        d = v.submit(p10)
        self.assertTrue(d.accepted)
        self.assertEqual(d.required_difficulty, 10)

    def test_required_difficulty_is_max_of_issued_and_current(self):
        cfg = Config(solve_mode="sampled", challenge_lifetime=30.0, initial_difficulty=14)
        v = make_verifier(P6CurrentDifficulty, config=cfg, schedule=[(5.0, 10)], clients=("alice",))
        rng = random.Random(8)
        p14 = sampled_proof(v, "alice", 14, rng)
        p10 = sampled_proof(v, "alice", 10, rng)
        v.clock.advance_to(6.0)
        d14 = v.submit(p14)
        self.assertTrue(d14.accepted)
        self.assertEqual(d14.required_difficulty, 14)
        d10 = v.submit(p10)
        self.assertEqual(d10.reason, Reason.INSUFFICIENT_WORK)
        self.assertEqual(d10.required_difficulty, 14)

    def test_fresh_proof_passes_and_zero_accounting_memory(self):
        v = make_verifier(P6CurrentDifficulty, clients=("alice",))
        sub, _ = solved_submission(v, "alice")
        d = v.submit(sub)
        self.assertTrue(d.accepted)
        self.assertFalse(d.stale)
        self.assertEqual(v.memory()["mem_acct"], 0)


class P8StaticCapsTest(unittest.TestCase):
    def test_debt_10_to_12_and_cap_boundary(self):
        # Q=10, f=0.6 -> cap=6 units (exact fit for two 3-unit stale proofs, 3rd rejected).
        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            budget_units=10.0,
            cap_fraction=0.6,
            replenish_rate_units=0.0,
        )
        v = make_verifier(P8StaticCaps, config=cfg, schedule=[(5.0, 12)], clients=("alice",))
        rng = random.Random(9)
        proofs = [sampled_proof(v, "alice", 10, rng) for _ in range(3)]
        v.clock.advance_to(6.0)
        d0 = v.submit(proofs[0])
        self.assertTrue(d0.accepted)
        self.assertEqual(d0.debt_units, 3.0)
        d1 = v.submit(proofs[1])
        self.assertTrue(d1.accepted)
        self.assertEqual(d1.debt_units, 3.0)
        d2 = v.submit(proofs[2])
        self.assertFalse(d2.accepted)
        self.assertEqual(d2.reason, Reason.CAP_EXCEEDED)

    def test_cap_boundary_plus_one_hash_rejected(self):
        # Override cap to 3*1024 - 1 hashes so 3 units exceeds by exactly 1 hash.
        class TightCap(P8StaticCaps):
            def cap_hashes(self, client_id, ctx):
                return units_to_hashes(3) - 1

        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            budget_units=100.0,
            replenish_rate_units=0.0,
        )
        v = make_verifier(TightCap, config=cfg, schedule=[(5.0, 12)], clients=("alice",))
        rng = random.Random(10)
        p = sampled_proof(v, "alice", 10, rng)
        v.clock.advance_to(6.0)
        self.assertEqual(v.submit(p).reason, Reason.CAP_EXCEEDED)

    def test_budget_boundary_exact_and_plus_one_hash(self):
        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            budget_units=6.0,
            cap_fraction=1.0,
            replenish_rate_units=0.0,
        )
        v = make_verifier(P8StaticCaps, config=cfg, schedule=[(5.0, 12)], clients=("alice",))
        rng = random.Random(11)
        proofs = [sampled_proof(v, "alice", 10, rng) for _ in range(3)]
        v.clock.advance_to(6.0)
        self.assertTrue(v.submit(proofs[0]).accepted)
        self.assertTrue(v.submit(proofs[1]).accepted)
        self.assertAlmostEqual(v.policy.budget.available(6.0), 0.0, delta=BUDGET_TOLERANCE)
        self.assertEqual(v.submit(proofs[2]).reason, Reason.BUDGET_INSUFFICIENT)

        # Budget of 3 units minus 1 hash fails for a 3-unit proof.
        cfg_tight = cfg.with_(budget_units=3.0 - 1.0 / 1024.0)
        v2 = make_verifier(P8StaticCaps, config=cfg_tight, schedule=[(5.0, 12)], clients=("alice",))
        p = sampled_proof(v2, "alice", 10, rng)
        v2.clock.advance_to(6.0)
        self.assertEqual(v2.submit(p).reason, Reason.BUDGET_INSUFFICIENT)

    def test_peak_vs_submission_debt_mode(self):
        schedule = [(5.0, 12), (8.0, 10)]
        rng = random.Random(12)
        for mode, expected_debt in (("peak", 3.0), ("submission", 0.0)):
            with self.subTest(debt_mode=mode):
                cfg = Config(
                    solve_mode="sampled",
                    challenge_lifetime=30.0,
                    budget_units=100.0,
                    replenish_rate_units=0.0,
                    debt_mode=mode,
                )
                v = make_verifier(P8StaticCaps, config=cfg, schedule=schedule, clients=("alice",))
                p = sampled_proof(v, "alice", 10, rng)
                v.clock.advance_to(9.0)
                d = v.submit(p)
                self.assertTrue(d.accepted)
                self.assertTrue(d.stale)
                self.assertEqual(d.debt_units, expected_debt)
                self.assertAlmostEqual(
                    v.policy.budget.available(9.0),
                    units_to_hashes(100.0 - expected_debt),
                    delta=BUDGET_TOLERANCE,
                )

    def test_caps_may_sum_above_global_budget_and_budget_still_bounds(self):
        # 3 clients * f=0.5 * Q=10 = 15 units of total caps (> Q=10).
        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            budget_units=10.0,
            cap_fraction=0.5,
            replenish_rate_units=0.0,
        )
        v = make_verifier(P8StaticCaps, config=cfg, schedule=[(5.0, 12)], clients=("a", "b", "c"))
        rng = random.Random(13)
        # Each client submits two 3-unit proofs (wants 6 units > 5-unit cap, global only has 10).
        proofs = [sampled_proof(v, cid, 10, rng) for cid in ("a", "b", "c") for _ in range(2)]
        v.clock.advance_to(6.0)
        decisions = [v.submit(p) for p in proofs]
        admitted_debt = sum(d.debt_units for d in decisions if d.accepted)
        self.assertLessEqual(admitted_debt, 10.0)
        self.assertEqual(admitted_debt, 9.0)  # floor(10 / 3) = 3 proofs accepted

    def test_cap_hashes_is_overridable(self):
        class CustomCap(P8StaticCaps):
            def cap_hashes(self, client_id, ctx):
                return units_to_hashes(6 if client_id == "vip" else 3)

        cfg = Config(
            solve_mode="sampled",
            challenge_lifetime=30.0,
            budget_units=100.0,
            replenish_rate_units=0.0,
        )
        v = make_verifier(CustomCap, config=cfg, schedule=[(5.0, 12)], clients=("vip", "std"))
        rng = random.Random(14)
        vips = [sampled_proof(v, "vip", 10, rng) for _ in range(3)]
        stds = [sampled_proof(v, "std", 10, rng) for _ in range(2)]
        v.clock.advance_to(6.0)
        self.assertEqual([v.submit(p).accepted for p in vips], [True, True, False])
        self.assertEqual([v.submit(p).accepted for p in stds], [True, False])

    def test_memory_not_double_counted(self):
        cfg = Config(solve_mode="sampled", challenge_lifetime=30.0, budget_units=100.0)
        v = make_verifier(P8StaticCaps, config=cfg, schedule=[(5.0, 12)], clients=("alice",))
        self.assertEqual(v.state.accounting, {})
        self.assertEqual(v.memory()["mem_acct"], v.policy.memory_bytes())
        self.assertGreater(v.policy.memory_bytes(), 0)


if __name__ == "__main__":
    unittest.main()
