"""Part 2, Chunk C: metrics collector, CSV reporting and event audit (DESIGN.md sections 4, 12)."""

import os
import random
import tempfile
import unittest

import helpers  # noqa: F401
from helpers import make_verifier
from test_integration import sampled_proof

from atdac.metrics import (
    EVENT_FIELDS,
    attacker_capture,
    audit_events,
    budget_utilization,
    fairness_success,
    intended_work,
    jain,
    latency_stats,
    legit_success_rate,
    make_event_row,
    metric_difference,
    overhead_summary,
    read_events,
    replay_acceptance,
    stale_attacker_admissions,
    summarize,
    tamper_acceptance,
    total_debt_units,
    transition_amplification,
    work_per_admission,
    write_events,
)
from atdac.policies import P8StaticCaps
from atdac.protocol.authentication import make_submission
from atdac.protocol.config import Config


def row(**overrides):
    """Build a valid event row with sensible defaults and caller overrides."""
    base = {
        "time": 6.0,
        "client_id": "A",
        "is_attacker": False,
        "policy": "P8",
        "scenario": "default",
        "seed": 1,
        "challenge_id": "cid-default",
        "issued_diff": 10,
        "d_now": 12,
        "peak": 12,
        "stale": True,
        "accepted": True,
        "reason": "accepted",
        "debt_units": 3.0,
        "hashes_spent": 1024,
        "latency": 1.0,
        "ops_count": 3,
    }
    base.update(overrides)
    return make_event_row(**base)


class CollectorTest(unittest.TestCase):
    def test_event_fields_order_and_validation(self):
        expected = (
            "time",
            "client_id",
            "is_attacker",
            "policy",
            "scenario",
            "seed",
            "challenge_id",
            "issued_diff",
            "d_now",
            "peak",
            "stale",
            "accepted",
            "reason",
            "debt_units",
            "hashes_spent",
            "latency",
            "ops_count",
        )
        self.assertEqual(EVENT_FIELDS, expected)
        r = row()
        self.assertEqual(tuple(r.keys()), EVENT_FIELDS)

        # Missing field raises ValueError.
        incomplete = dict(r)
        del incomplete["ops_count"]
        with self.assertRaises(ValueError):
            make_event_row(**incomplete)

        # Unknown field raises ValueError.
        extra = dict(r)
        extra["bogus"] = 123
        with self.assertRaises(ValueError):
            make_event_row(**extra)

    def test_legit_success_rate(self):
        rows = [
            row(client_id="a", accepted=True),
            row(client_id="b", accepted=True),
            row(client_id="c", accepted=True),
            row(client_id="d", accepted=False, reason="budget_insufficient"),
            row(client_id="att1", is_attacker=True, accepted=True),
            row(client_id="att2", is_attacker=True, accepted=False, reason="budget_insufficient"),
        ]
        self.assertAlmostEqual(legit_success_rate(rows), 0.75)
        self.assertAlmostEqual(legit_success_rate(rows, total_requests=5), 0.6)
        self.assertIsNone(legit_success_rate([]))
        self.assertIsNone(legit_success_rate(rows, total_requests=0))

    def test_latency_stats_nearest_rank_p95(self):
        rows_20 = [row(latency=float(x)) for x in range(1, 21)]
        s20 = latency_stats(rows_20)
        self.assertEqual(s20["n"], 20)
        self.assertEqual(s20["p95"], 19.0)

        rows_100 = [row(latency=float(x)) for x in range(1, 101)]
        s100 = latency_stats(rows_100)
        self.assertEqual(s100["n"], 100)
        self.assertEqual(s100["p95"], 95.0)

        s1 = latency_stats([row(latency=7.0)])
        self.assertEqual((s1["n"], s1["mean"], s1["median"], s1["p95"]), (1, 7.0, 7.0, 7.0))

        s4 = latency_stats([row(latency=float(x)) for x in (4, 1, 3, 2)])
        self.assertEqual(s4["median"], 2.5)

        # Non-integer 0.95 * n verifies ceiling (nearest-rank), not floor/truncation.
        self.assertEqual(latency_stats([row(latency=float(x)) for x in range(1, 11)])["p95"], 10.0)
        self.assertEqual(latency_stats([row(latency=float(x)) for x in range(1, 6)])["p95"], 5.0)

        # Rejected and attacker rows are ignored.
        mixed = [
            row(latency=10.0, accepted=True, is_attacker=False),
            row(latency=999.0, accepted=False, is_attacker=False),
            row(latency=999.0, accepted=True, is_attacker=True),
        ]
        self.assertEqual(latency_stats(mixed)["mean"], 10.0)

        # Empty denominator returns None stats.
        empty = latency_stats([])
        self.assertEqual(empty, {"mean": None, "median": None, "p95": None, "n": 0})

    def test_stale_attacker_admissions(self):
        rows = [
            row(is_attacker=True, accepted=True, stale=True),
            row(is_attacker=True, accepted=True, stale=True),
            row(is_attacker=True, accepted=True, stale=True),
            row(is_attacker=True, accepted=True, stale=False, debt_units=0.0),
            row(is_attacker=True, accepted=False, stale=True),
            row(is_attacker=False, accepted=True, stale=True),
        ]
        self.assertEqual(stale_attacker_admissions(rows), 3)

    def test_attacker_capture_debt_and_count(self):
        rows = [
            row(is_attacker=True, accepted=True, stale=True, debt_units=48.0),
            row(is_attacker=False, accepted=True, stale=True, debt_units=3.0),
            row(is_attacker=True, accepted=False, stale=True, debt_units=3.0),
        ]
        self.assertAlmostEqual(attacker_capture(rows, basis="debt"), 48.0 / 51.0)

        rows_count = [
            row(is_attacker=True, accepted=True, stale=True, debt_units=3.0) for _ in range(16)
        ] + [row(is_attacker=False, accepted=True, stale=True, debt_units=3.0)]
        self.assertAlmostEqual(attacker_capture(rows_count, basis="count"), 16.0 / 17.0)

        self.assertIsNone(attacker_capture([], basis="debt"))
        self.assertIsNone(attacker_capture([], basis="count"))
        self.assertIsNone(attacker_capture([row(accepted=False)], basis="debt"))
        with self.assertRaises(ValueError):
            attacker_capture(rows, basis="invalid")

    def test_work_per_admission_and_intended_work(self):
        rows = [
            row(is_attacker=True, accepted=True, stale=True, hashes_spent=1024)
            for _ in range(16)
        ]
        self.assertAlmostEqual(work_per_admission(rows), 1024.0)
        self.assertAlmostEqual(work_per_admission(rows, total_attacker_hashes=32768), 2048.0)
        self.assertIsNone(work_per_admission([]))
        self.assertIsNone(work_per_admission([row(is_attacker=True, accepted=False, stale=True)]))
        self.assertEqual(intended_work(12), 4096)

    def test_budget_utilization_and_total_debt(self):
        rows = [
            row(accepted=True, stale=True, debt_units=48.0),
            row(accepted=True, stale=True, debt_units=3.0),
            row(accepted=False, stale=True, debt_units=99.0),
            row(accepted=True, stale=False, debt_units=0.0),
        ]
        self.assertEqual(total_debt_units(rows), 51.0)
        self.assertAlmostEqual(budget_utilization(rows, 100.0, 0.5, 60.0), 51.0 / 130.0)
        self.assertIsNone(budget_utilization(rows, 0.0, 0.0, 60.0))

    def test_transition_amplification(self):
        repeated = [row(is_attacker=True, accepted=True, stale=True) for _ in range(30)]
        single = [row(is_attacker=True, accepted=True, stale=True) for _ in range(10)]
        self.assertAlmostEqual(transition_amplification(repeated, single), 3.0)
        self.assertIsNone(transition_amplification(repeated, []))

    def test_jain_and_fairness_success(self):
        self.assertAlmostEqual(jain([1, 1, 1, 1]), 1.0)
        self.assertAlmostEqual(jain([1, 0, 0, 0]), 0.25)
        self.assertAlmostEqual(jain([2, 1]), 0.9)
        self.assertIsNone(jain([]))
        self.assertIsNone(jain([0, 0]))

        rows = [
            row(client_id="c1", accepted=True),
            row(client_id="c1", accepted=True),
            row(client_id="c2", accepted=True),
            row(client_id="c2", accepted=False),
            row(client_id="att", is_attacker=True, accepted=True),
        ]
        # Legitimate rates: c1 = 1.0, c2 = 0.5 -> Jain([1.0, 0.5]) = 0.9
        self.assertAlmostEqual(fairness_success(rows), 0.9)
        self.assertIsNone(fairness_success([row(is_attacker=True)]))

    def test_replay_and_tamper_acceptance(self):
        rows = [
            row(challenge_id="c1", accepted=True),
            row(challenge_id="c1", accepted=True),
            row(challenge_id="c2", accepted=True),
            row(challenge_id="c2", accepted=False),
        ]
        self.assertEqual(replay_acceptance(rows), 1)
        self.assertEqual(
            tamper_acceptance(rows, lambda r: r["challenge_id"] == "c2"),
            1,
        )

    def test_overhead_summary_and_metric_difference(self):
        rows = [row(ops_count=3), row(ops_count=1), row(ops_count=2)]
        mem = {"mem_replay": 24, "mem_log": 32, "mem_acct": 72}
        ov = overhead_summary(rows, mem)
        self.assertEqual(ov["total_ops"], 6)
        self.assertAlmostEqual(ov["mean_ops"], 2.0)
        self.assertEqual(ov["mem_replay"], 24)
        self.assertEqual(ov["mem_log"], 32)
        self.assertEqual(ov["mem_acct"], 72)

        empty_ov = overhead_summary([], mem)
        self.assertIsNone(empty_ov["mean_ops"])
        self.assertEqual(empty_ov["total_ops"], 0)

        diff = metric_difference({"a": 0.9, "b": 0.5, "c": None}, {"a": 0.7, "b": None, "c": 1.0}, ("a", "b", "c"))
        self.assertAlmostEqual(diff["a"], 0.2)
        self.assertIsNone(diff["b"])
        self.assertIsNone(diff["c"])


class ReportingAndAuditTest(unittest.TestCase):
    def test_summarize(self):
        s = summarize([1, 2, 3, 4, 5])
        self.assertEqual(s["n"], 5)
        self.assertAlmostEqual(s["mean"], 3.0)
        self.assertAlmostEqual(s["median"], 3.0)
        half = (s["ci95_high"] - s["ci95_low"]) / 2.0
        self.assertAlmostEqual(half, 1.3859, places=4)

        s_none = summarize([1, None, 2, 3, 4, 5])
        self.assertEqual(s_none["n"], 5)

        s1 = summarize([7])
        self.assertEqual((s1["n"], s1["mean"], s1["ci95_low"], s1["ci95_high"]), (1, 7.0, 7.0, 7.0))

        se = summarize([])
        self.assertEqual(se["n"], 0)
        self.assertIsNone(se["mean"])
        self.assertIsNone(se["ci95_low"])

    def test_csv_round_trip_exact(self):
        rows = [
            row(
                time=6.0,
                client_id="alice",
                is_attacker=False,
                policy="P8",
                scenario="default",
                seed=7,
                challenge_id="cid-1",
                issued_diff=10,
                d_now=12,
                peak=12,
                stale=True,
                accepted=True,
                reason="accepted",
                debt_units=3.0,
                hashes_spent=1024,
                latency=0.25,
                ops_count=3,
            ),
            row(
                time=6.5,
                client_id="mallory",
                is_attacker=True,
                policy="P8",
                scenario="default",
                seed=7,
                challenge_id="cid-2",
                issued_diff=10,
                d_now=12,
                peak=12,
                stale=True,
                accepted=False,
                reason="cap_exceeded",
                debt_units=3.0,
                hashes_spent=512,
                latency=None,
                ops_count=3,
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "events.csv")
            write_events(path, rows)
            with open(path, "r", encoding="utf-8") as fh:
                header = fh.readline().strip().split(",")
            self.assertEqual(tuple(header), EVENT_FIELDS)
            loaded = read_events(path)
            self.assertEqual(loaded, rows)
            for orig, back in zip(rows, loaded):
                for key in EVENT_FIELDS:
                    self.assertIs(type(back[key]), type(orig[key]), f"type mismatch on {key}")

    def test_audit_events(self):
        clean = [
            row(challenge_id="c1", stale=False, accepted=True, debt_units=0.0),
            row(challenge_id="c2", stale=True, accepted=True, debt_units=3.0),
        ]
        self.assertEqual(audit_events(clean, 100.0, 0.5, 60.0), [])

        over_budget = [
            row(challenge_id="c1", stale=True, accepted=True, debt_units=100.0),
            row(challenge_id="c2", stale=True, accepted=True, debt_units=51.0),
        ]
        v1 = audit_events(over_budget, 100.0, 0.5, 100.0)  # bound 150
        self.assertTrue(any(v.startswith("I1:") for v in v1))

        dup = [
            row(challenge_id="dup", stale=True, accepted=True, debt_units=3.0),
            row(challenge_id="dup", stale=True, accepted=True, debt_units=3.0),
        ]
        v6 = audit_events(dup, 100.0, 0.0, 10.0)
        self.assertTrue(any(v.startswith("I6:") for v in v6))

        fresh_debt = [
            row(challenge_id="f1", stale=False, accepted=True, debt_units=3.0),
        ]
        v8 = audit_events(fresh_debt, 100.0, 0.0, 10.0)
        self.assertTrue(any(v.startswith("I8:") for v in v8))


class GoldenMatrixMetricsIntegrationTest(unittest.TestCase):
    def test_p8_f05_metrics_match_golden_matrix(self):
        cfg = Config(
            solve_mode="sampled",
            initial_difficulty=10,
            challenge_lifetime=30.0,
            grace=3.0,
            budget_units=100.0,
            replenish_rate_units=0.0,
            cap_fraction=0.5,
            epoch_length=10.0,
            reset_mode="epoch",
            debt_mode="peak",
        )
        v = make_verifier(P8StaticCaps, config=cfg, schedule=[(5.0, 12)], clients=("A", "B"))
        rng = random.Random(2024)

        subs = [("A", False, sampled_proof(v, "A", 10, rng))] + [
            ("B", True, sampled_proof(v, "B", 10, rng)) for _ in range(1000)
        ]
        v.clock.advance_to(6.0)

        rows = []
        for cid, is_att, sub in subs:
            d = v.submit(sub)
            rows.append(
                make_event_row(
                    time=d.submit_time,
                    client_id=cid,
                    is_attacker=is_att,
                    policy=v.policy.name,
                    scenario="golden_matrix",
                    seed=2024,
                    challenge_id=sub.challenge.id.hex(),
                    issued_diff=sub.challenge.issued_diff,
                    d_now=d.context.d_now,
                    peak=d.context.peak,
                    stale=d.stale,
                    accepted=d.accepted,
                    reason=d.reason,
                    debt_units=d.debt_units,
                    hashes_spent=1024,
                    latency=d.submit_time - sub.challenge.issue_time if d.accepted else None,
                    ops_count=d.ops_count,
                )
            )

        self.assertEqual(stale_attacker_admissions(rows), 16)
        self.assertEqual(total_debt_units(rows), 51.0)
        self.assertEqual(legit_success_rate(rows), 1.0)
        self.assertAlmostEqual(attacker_capture(rows, basis="debt"), 48.0 / 51.0)
        self.assertEqual(audit_events(rows, 100.0, 0.0, 10.0), [])
        self.assertEqual(replay_acceptance(rows), 0)
        ov = overhead_summary(rows, v.memory())
        self.assertEqual(ov["mem_acct"], v.policy.memory_bytes())


if __name__ == "__main__":
    unittest.main()
