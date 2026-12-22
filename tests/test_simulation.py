"""Part 3: simulator engine, legitimate clients and attackers (DESIGN.md sections 11 and 13)."""

import math
import os
import random
import tempfile
import time
import unittest
from unittest import mock

import helpers

from atdac.metrics import read_events
from atdac.protocol.config import Config, Reason
from atdac.protocol.puzzle import SampledOracle, SampledSolver, sample_attempts
from atdac.simulation import (
    EventQueue,
    Scenario,
    assign_profiles,
    expected_solve_time,
    prob_already_qualifies,
    run_simulation,
    sample_best_zeros,
    sample_solve_time,
    solve_within_budget,
)
from atdac.simulation.clients import HASH_RATES

SAMPLED = Config(solve_mode="sampled")


class EngineTest(unittest.TestCase):
    def test_event_queue_orders_by_time_then_insertion(self):
        q = EventQueue()
        out = []
        for t, tag in [(2.0, "c"), (1.0, "a"), (2.0, "d"), (1.0, "b")]:
            q.push(t, out.append, tag)
        while q:
            _, fn, args = q.pop()
            fn(*args)
        self.assertEqual(out, ["a", "b", "c", "d"])

    def test_same_seed_gives_identical_csv(self):
        sc = Scenario(name="flip", attacker="flip", transitions=2)
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i in range(2):
                r = run_simulation("P8", SAMPLED, sc, seed=42)
                p = os.path.join(tmp, f"run{i}.csv")
                r.engine.write_csv(p)
                paths.append(p)
            other = os.path.join(tmp, "other.csv")
            run_simulation("P8", SAMPLED, sc, seed=43).engine.write_csv(other)
            with open(paths[0], "rb") as a, open(paths[1], "rb") as b, open(other, "rb") as c:
                first, second, third = a.read(), b.read(), c.read()
        self.assertEqual(first, second)
        self.assertNotEqual(first, third)

    def test_same_seed_is_identical_in_real_mode(self):
        cfg = Config(solve_mode="real")
        sc = Scenario(n_legit=3, attacker_budget=8000, mean_wait=10.0)
        a = run_simulation("P2", cfg, sc, seed=5).rows
        b = run_simulation("P2", cfg, sc, seed=5).rows
        self.assertEqual(a, b)
        self.assertTrue(any(r["is_attacker"] and r["stale"] and r["accepted"] for r in a))

    def test_events_are_time_ordered_and_rows_valid(self):
        r = run_simulation("P7", SAMPLED, Scenario(), seed=1)
        times = [row["time"] for row in r.rows]
        self.assertEqual(times, sorted(times))
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "events.csv")
            r.engine.write_csv(p)
            back = read_events(p)
        self.assertEqual(back, r.rows)

    def test_nothing_sleeps(self):
        def boom(*_a, **_k):
            raise AssertionError("the simulator must never sleep")

        start = time.perf_counter()
        with mock.patch("time.sleep", boom):
            r = run_simulation("P8", SAMPLED, Scenario(name="flip", attacker="flip", transitions=3), seed=2)
        elapsed = time.perf_counter() - start
        self.assertGreater(r.engine.last_time, 60.0)  # >60 virtual seconds ...
        self.assertLess(elapsed, 10.0)  # ... in a fraction of the wall-clock time

    def test_every_legit_request_resolves(self):
        r = run_simulation("P1", SAMPLED, Scenario(), seed=3)
        self.assertTrue(r.requests)
        for req in r.requests:
            self.assertTrue(req.done)
            self.assertLessEqual(req.submissions, 4)  # at most 3 retries


class ClientTest(unittest.TestCase):
    def test_profiles_split_evenly(self):
        p = assign_profiles(20, "mix")
        self.assertEqual((p.count("slow"), p.count("medium"), p.count("fast")), (7, 7, 6))
        self.assertEqual(set(assign_profiles(5, "fast")), {"fast"})
        self.assertEqual(assign_profiles(0), [])

    def test_sampled_solve_time_mean(self):
        rng = random.Random(10)
        for name, rate in HASH_RATES.items():
            for d in (10, 12):
                n = 20000
                mean = sum(sample_solve_time(d, rate, rng) for _ in range(n)) / n
                target = expected_solve_time(d, rate)
                self.assertLess(abs(mean - target) / target, 0.05, (name, d, mean, target))

    def test_proof_at_10_satisfies_12_with_probability_quarter(self):
        oracle = SampledOracle()
        solver = SampledSolver(oracle, random.Random(11))
        n = 20000
        hits = 0
        for i in range(n):
            if solver.solve(i.to_bytes(16, "big"), 10).zeros >= 12:
                hits += 1
        self.assertAlmostEqual(hits / n, 0.25, delta=0.01)

    def test_after_1000_attempts_chance_of_already_qualifying_at_12(self):
        expected = prob_already_qualifies(1000, 12)
        self.assertAlmostEqual(expected, 0.217, delta=0.001)
        rng = random.Random(12)
        n = 20000
        hits = sum(1 for _ in range(n) if sample_best_zeros(1000, rng) >= 12)
        self.assertAlmostEqual(hits / n, expected, delta=0.01)

    def test_p6_client_continues_on_the_same_challenge(self):
        sc = Scenario(n_legit=12, attacker="none", rise_time=10.0)
        r = run_simulation("P6", SAMPLED, sc, seed=7)
        rows = r.rows
        by_challenge = {}
        for row in rows:
            by_challenge.setdefault(row["challenge_id"], []).append(row)
        continued = [rs for rs in by_challenge.values() if rs[0]["reason"] == Reason.INSUFFICIENT_WORK and len(rs) > 1]
        self.assertTrue(continued, "expected at least one P6 continuation in this run")
        for rs in continued:
            self.assertTrue(all(x["client_id"] == rs[0]["client_id"] for x in rs))
        self.assertTrue(all(req.admitted for req in r.requests))

    def test_security_failures_are_not_retried(self):
        self.assertIn(Reason.REPLAYED, Reason.SECURITY_FAILURES)
        self.assertNotIn(Reason.STALE_REJECTED, Reason.SECURITY_FAILURES)
        # P1 rejects legitimate stale proofs; those clients retry and get in with fresh ones.
        r = run_simulation("P1", SAMPLED, Scenario(client_profile="slow"), seed=8)
        stale_rejected = [q for q in r.requests if Reason.STALE_REJECTED in q.reasons]
        self.assertTrue(stale_rejected)
        self.assertTrue(all(q.admitted and q.submissions >= 2 for q in stale_rejected))


class AttackerTest(unittest.TestCase):
    def test_budget_is_never_exceeded(self):
        for kind, transitions in (("precompute", 1), ("flip", 3)):
            for seed in range(30):
                sc = Scenario(attacker=kind, transitions=transitions, n_legit=0, probes=False,
                              attacker_budget=50_000 + 997 * seed)
                r = run_simulation("P2", SAMPLED, sc, seed, check_invariants=False)
                a = r.attacker
                self.assertLessEqual(a.hashes_used, a.hash_budget)
                spent = sum(row["hashes_spent"] for row in r.rows if row["is_attacker"])
                self.assertLessEqual(spent, a.hash_budget)

    def test_budget_is_never_exceeded_in_real_mode(self):
        rng = random.Random(1)
        from atdac.protocol.puzzle import RealSolver

        for remaining in (1, 50, 700, 3000):
            sol, spent = solve_within_budget(RealSolver(rng), rng, os.urandom(16), 10, remaining)
            self.assertLessEqual(spent, remaining)
            if sol is not None:
                self.assertEqual(spent, sol.attempts)

    def test_expected_proofs_match_budget_over_difficulty(self):
        sc = Scenario(n_legit=0, probes=False)
        counts = [
            run_simulation("P2", SAMPLED, sc, seed, check_invariants=False).attacker.proofs_found
            for seed in range(200)
        ]
        mean = sum(counts) / len(counts)
        target = sc.attacker_budget / 2**sc.low
        self.assertLess(abs(mean - target) / target, 0.05, (mean, target))

    def test_precompute_attacker_solves_before_rise_and_submits_once(self):
        r = run_simulation("P2", SAMPLED, Scenario(), seed=4)
        a = r.attacker
        self.assertTrue(all(issue < 20.0 for issue, _, d in a.solve_log))
        att_times = {row["time"] for row in r.rows if row["is_attacker"]}
        self.assertEqual(att_times, {21.0})

    def test_flip_attacker_submits_in_the_defined_windows(self):
        sc = Scenario(name="flip", attacker="flip", transitions=2)
        self.assertEqual(sc.schedule(), [(20.0, 12), (28.0, 10), (36.0, 12)])
        r = run_simulation("P8", SAMPLED, sc, seed=5)
        att_times = {row["time"] for row in r.rows if row["is_attacker"]}
        self.assertEqual(att_times, {21.0, 37.0})
        a = r.attacker
        for issue, _, d in a.solve_log:
            self.assertEqual(d, sc.low)
            self.assertTrue(issue < 20.0 or 28.0 <= issue < 36.0, issue)
        self.assertTrue(any(28.0 <= issue < 36.0 for issue, _, _ in a.solve_log))
        # With submit_on_fall the attacker also submits one second after the fall.
        r2 = run_simulation("P8", SAMPLED, sc.with_(submit_on_fall=True), seed=5)
        self.assertEqual({row["time"] for row in r2.rows if row["is_attacker"]}, {21.0, 29.0, 37.0})

    def test_multi_identity_attacker_spreads_proofs(self):
        r = run_simulation("P8", SAMPLED, Scenario(identities=4), seed=6)
        ids = {row["client_id"] for row in r.rows if row["is_attacker"]}
        self.assertEqual(ids, {"A00", "A01", "A02", "A03"})
        # Every identity is a registered client, so each gets its own cap under P8.
        per_id = {}
        for row in r.rows:
            if row["is_attacker"] and row["accepted"] and row["stale"]:
                per_id[row["client_id"]] = per_id.get(row["client_id"], 0) + 1
        self.assertGreater(sum(per_id.values()), 16)

    def test_security_probes_are_rejected(self):
        r = run_simulation("P2", SAMPLED, Scenario(), seed=9)
        probes = [r.rows[i] for i in r.engine.probe_rows]
        self.assertEqual(sorted(p["reason"] for p in probes), [Reason.BAD_TAG, Reason.REPLAYED])


if __name__ == "__main__":
    unittest.main()
