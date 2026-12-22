"""Part 3: P7 adaptive allocation (DESIGN.md sections 10 and 13)."""

import random
import unittest

import helpers
from helpers import make_verifier

from atdac.policies import P7Adaptive, P8StaticCaps
from atdac.policies.p7_adaptive import EpochSignals, allocate_caps, pool_size, pressure
from atdac.protocol.authentication import make_submission
from atdac.protocol.config import Config, Reason, units_to_hashes
from atdac.simulation import Scenario, run_simulation


def sampled_proof(v, client_id, zeros, rng):
    ch = v.issue_challenge(client_id)
    nonce = rng.getrandbits(64)
    v.backend.record(ch.id, nonce, zeros)
    return make_submission(ch, nonce, client_id, v.registry.get(client_id).secret)


def scripted_run(policy_cls, cfg):
    """Several epochs of stale submissions from clients with different appetites."""
    clients = ("a", "b", "c", "d")
    v = make_verifier(policy_cls, config=cfg, clients=clients, seed=3)
    rng = random.Random(9)
    out = []
    appetite = {"a": 30, "b": 5, "c": 1, "d": 12}
    for epoch in range(5):
        t0 = epoch * cfg.epoch_length
        v.clock.advance_to(t0 + 0.5)
        v.set_difficulty(10, t=t0 + 0.5)
        held = [sampled_proof(v, k, 10, rng) for k in clients for _ in range(appetite[k])]
        v.clock.advance_to(t0 + 1.0)
        v.set_difficulty(12 + (epoch % 2), t=t0 + 1.0)
        v.clock.advance_to(t0 + 2.0)
        for sub in held:
            d = v.submit(sub)
            out.append((sub.submitter_id, d.accepted, d.reason, d.stale, d.debt_units))
        # A couple of fresh proofs per epoch: never charged.
        for k in clients:
            sub = sampled_proof(v, k, 13, rng)
            d = v.submit(sub)
            out.append((k, d.accepted, d.reason, d.stale, d.debt_units))
    return out, v


class AllocationFunctionTest(unittest.TestCase):
    def test_pool_shrinks_with_pressure(self):
        rng = random.Random(1)
        for _ in range(1000):
            b_max = rng.uniform(0, 1e6)
            kappa = rng.random()
            p1, p2 = sorted((rng.random(), rng.random()))
            self.assertGreaterEqual(pool_size(b_max, kappa, p1), pool_size(b_max, kappa, p2))
            self.assertLessEqual(pool_size(b_max, kappa, p2), b_max)

    def test_pressure_is_max_of_ratio_and_debt_rate(self):
        self.assertEqual(pressure(0, 0, 0.0, 100.0), 0.0)
        self.assertAlmostEqual(pressure(3, 10, 20.0, 100.0), 0.3)
        self.assertAlmostEqual(pressure(1, 10, 80.0, 100.0), 0.8)
        self.assertEqual(pressure(1, 10, 500.0, 100.0), 1.0)

    def test_allocate_caps_random_inputs(self):
        rng = random.Random(7)
        for _ in range(1000):
            n = rng.randint(1, 30)
            q = units_to_hashes(rng.choice([50, 100, 200, 500]))
            fq = rng.choice([0.25, 0.5, 0.75, 1.0]) * q
            pool = rng.uniform(0, n * fq)
            weights = {f"k{i}": rng.uniform(0.25, 4.0) for i in range(n)}
            caps = allocate_caps(pool, weights, fq, q, 0.25, 2.0)
            self.assertEqual(set(caps), set(weights))
            for m in caps.values():
                self.assertIsInstance(m, int)
                self.assertGreaterEqual(m, 0)
                self.assertLessEqual(m, q)
            self.assertLessEqual(sum(caps.values()), pool)


class P7ControllerTest(unittest.TestCase):
    def _policy(self, n, cfg, rng):
        v = make_verifier(P7Adaptive, config=cfg, clients=())
        for i in range(n):
            v.register_client(f"c{i}", service_class=1 if rng.random() < 0.7 else 2)
        return v.policy

    def test_random_signals_keep_caps_within_bounds_and_pool(self):
        """I3 over 1,000 random inputs: 0 <= M_k <= Q and sum M_k <= B(e) <= B_max."""
        rng = random.Random(11)
        for _ in range(1000):
            cfg = Config(
                solve_mode="sampled",
                budget_units=rng.choice([50.0, 100.0, 200.0, 500.0]),
                cap_fraction=rng.choice([0.25, 0.5, 0.75, 1.0]),
                alpha=rng.random(),
                beta=rng.uniform(0, 2),
                gamma=rng.uniform(0, 2),
                kappa=rng.random(),
            )
            n = rng.randint(1, 20)
            p = self._policy(n, cfg, rng)
            q = cfg.budget_hashes
            for e in range(4):
                sig = EpochSignals(submissions=rng.randint(0, 500))
                sig.stale_submissions = rng.randint(0, sig.submissions)
                for i in range(n):
                    k = f"c{i}"
                    r = rng.random()
                    if r < 0.4:
                        units = rng.uniform(0, cfg.budget_units)
                        sig.spent_units[k] = units
                        sig.admitted[k] = 1
                        sig.stale_debt_units += units
                    elif r < 0.7:
                        sig.capacity_rejected[k] = rng.randint(1, 5)
                p._signals[e] = sig
            for alloc in p.allocations(4):
                if alloc.epoch == 0:
                    continue
                self.assertLessEqual(alloc.pool_hashes, alloc.b_max_hashes + 1e-6)
                self.assertLessEqual(sum(alloc.caps.values()), alloc.pool_hashes + 1e-6)
                for m in alloc.caps.values():
                    self.assertGreaterEqual(m, 0)
                    self.assertLessEqual(m, q)

    def test_rising_pressure_never_raises_the_pool(self):
        cfg = Config(solve_mode="sampled")
        rng = random.Random(5)
        for _ in range(200):
            p = self._policy(6, cfg, random.Random(0))
            base = EpochSignals(submissions=100, stale_submissions=rng.randint(0, 50))
            base.stale_debt_units = rng.uniform(0, 50)
            more = base.copy()
            more.stale_submissions = min(100, base.stale_submissions + rng.randint(0, 50))
            more.stale_debt_units = base.stale_debt_units + rng.uniform(0, 100)
            p._signals = {0: base}
            low = p.allocation(1)
            p._signals = {0: more}
            high = p.allocation(1)
            self.assertLessEqual(high.pool_hashes, low.pool_hashes)
            self.assertLessEqual(sum(high.caps.values()), sum(low.caps.values()) + len(high.caps))

    def test_epoch_zero_is_equal_split(self):
        cfg = Config(solve_mode="sampled")
        v = make_verifier(P7Adaptive, config=cfg, clients=("a", "b"))
        alloc = v.policy.allocation(0)
        self.assertEqual(alloc.cap("a", cfg.cap_fraction * cfg.budget_hashes), cfg.cap_fraction * cfg.budget_hashes)

    def test_heavy_spender_gets_a_smaller_cap_and_starved_client_a_larger_one(self):
        cfg = Config(solve_mode="sampled", kappa=0.0)
        v = make_verifier(P7Adaptive, config=cfg, clients=("heavy", "starved", "idle"))
        sig = EpochSignals(submissions=50, stale_submissions=20, stale_debt_units=50.0)
        sig.spent_units["heavy"] = 50.0
        sig.admitted["heavy"] = 16
        sig.capacity_rejected["starved"] = 3
        v.policy._signals = {0: sig}
        caps = v.policy.allocation(1).caps
        self.assertLess(caps["heavy"], caps["idle"])
        self.assertGreater(caps["starved"], caps["idle"])


class P7AdmissionTest(unittest.TestCase):
    def test_equivalence_with_p8_on_scripted_run(self):
        """beta = gamma = kappa = 0 and every c_k = 1: P7 decides exactly like P8."""
        cfg = Config(solve_mode="sampled", beta=0.0, gamma=0.0, kappa=0.0, replenish_rate_units=2.0)
        p7, _ = scripted_run(P7Adaptive, cfg)
        p8, _ = scripted_run(P8StaticCaps, cfg)
        self.assertTrue(p7 == p8, "P7 with adaptation off must decide exactly like P8")
        self.assertTrue(any(r[2] == Reason.CAP_EXCEEDED for r in p8))  # caps actually bind

    def test_equivalence_with_p8_on_simulated_flip_run(self):
        cfg = Config(solve_mode="sampled", beta=0.0, gamma=0.0, kappa=0.0)
        sc = Scenario(name="flip", attacker="flip", transitions=2, identities=4)
        for seed in (1, 2, 3):
            a = run_simulation("P7", cfg, sc, seed).rows
            b = run_simulation("P8", cfg, sc, seed).rows
            strip = lambda rows: [{k: v for k, v in r.items() if k != "policy"} for r in rows]
            self.assertEqual(strip(a), strip(b))

    def test_adaptation_changes_decisions_by_default(self):
        cfg = Config(solve_mode="sampled", cap_fraction=0.25, replenish_rate_units=10.0)
        p7, _ = scripted_run(P7Adaptive, cfg)
        p8, _ = scripted_run(P8StaticCaps, cfg)
        self.assertTrue(p7 != p8, "default P7 parameters should change some decision")
        admitted = lambda rows, k: sum(1 for r in rows if r[0] == k and r[1] and r[3])
        # The heaviest client "a" is held back after its first epoch.
        self.assertLess(admitted(p7, "a"), admitted(p8, "a"))

    def test_caps_constant_within_epoch_and_spend_within_cap(self):
        """I2 and I4: record the cap at every admission and check it never moves inside an epoch."""
        cfg = Config(solve_mode="sampled")
        v = make_verifier(P7Adaptive, config=cfg, clients=("a", "b"), seed=4)
        rng = random.Random(2)
        seen = {}
        spent = {}
        for epoch in range(4):
            t0 = epoch * 10.0
            v.clock.advance_to(t0 + 0.5)
            v.set_difficulty(10, t=t0 + 0.5)
            subs = [sampled_proof(v, k, 10, rng) for k in ("a", "b") for _ in range(25)]
            v.set_difficulty(12, t=t0 + 1.0)
            for i, sub in enumerate(subs):
                v.clock.advance_to(t0 + 2.0 + i * 0.1)
                d = v.submit(sub)
                cap = v.policy.cap_hashes(sub.submitter_id, d.context)
                key = (sub.submitter_id, epoch)
                self.assertEqual(seen.setdefault(key, cap), cap)
                if d.accepted:
                    spent[key] = spent.get(key, 0) + units_to_hashes(d.debt_units)
                    self.assertLessEqual(spent[key], cap)

    def test_rejected_submission_leaves_snapshot_unchanged(self):
        """I7, including the first submission of a new epoch."""
        cfg = Config(solve_mode="sampled", replenish_rate_units=0.0)
        v = make_verifier(P7Adaptive, config=cfg, clients=("a",), seed=1)
        rng = random.Random(3)
        subs = [sampled_proof(v, "a", 10, rng) for _ in range(40)]
        v.set_difficulty(12, t=1.0)
        v.clock.advance_to(2.0)
        decisions = [v.submit(s) for s in subs[:20]]
        self.assertTrue(any(not d.accepted for d in decisions))
        v.clock.advance_to(12.0)  # epoch 1 starts: caps are recomputed lazily
        for sub in subs[20:]:
            before = v.snapshot()
            d = v.submit(sub)
            if not d.accepted:
                self.assertEqual(before, v.snapshot())

    def test_fresh_proofs_never_touch_accounting(self):
        cfg = Config(solve_mode="sampled")
        v = make_verifier(P7Adaptive, config=cfg, clients=("a",))
        rng = random.Random(4)
        before = v.policy.snapshot()
        d = v.submit(sampled_proof(v, "a", 10, rng))
        self.assertTrue(d.accepted)
        self.assertFalse(d.stale)
        self.assertEqual(before, v.policy.snapshot())


if __name__ == "__main__":
    unittest.main()
