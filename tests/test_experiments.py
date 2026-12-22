"""Part 3: experiment runner, post-run audit and analysis (DESIGN.md section 13)."""

import csv
import os
import tempfile
import time
import unittest

import helpers

from atdac.analysis import make_figures, make_tables
from atdac.experiments import (
    INVARIANTS,
    METRICS,
    audit_run,
    load_plan,
    read_events_any,
    run_plan,
)
from atdac.metrics import EVENT_FIELDS
from atdac.protocol.config import Config
from atdac.simulation import ALL_POLICIES, Scenario, run_simulation
from atdac.simulation.engine import AdmissionRecord

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SMOKE = os.path.join(ROOT, "experiments", "configs", "smoke.json")
FULL = os.path.join(ROOT, "experiments", "configs", "experiments.json")


class SmokeRunTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = cls.tmp.name
        start = time.perf_counter()
        cls.summary = run_plan(load_plan(SMOKE), cls.out, jobs=1, log=None)
        cls.elapsed = time.perf_counter() - start

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_smoke_run_finishes_under_a_minute(self):
        self.assertLess(self.elapsed, 60.0)

    def test_audit_is_clean_on_every_run(self):
        self.assertEqual(self.summary["runs"], 2 * 2 * len(ALL_POLICIES))
        self.assertEqual(self.summary["runs_with_violations"], 0)
        self.assertEqual(set(self.summary["violations_by_invariant"]), set(INVARIANTS))

    def test_every_event_row_has_every_field(self):
        files = []
        for dirpath, _, names in os.walk(os.path.join(self.out, "events")):
            files += [os.path.join(dirpath, n) for n in names]
        self.assertEqual(len(files), 2 * len(ALL_POLICIES))
        for path in files:
            rows = read_events_any(path)
            self.assertTrue(rows)
            for r in rows:
                self.assertEqual(tuple(r), EVENT_FIELDS)
                for k in ("time", "client_id", "policy", "scenario", "seed", "challenge_id", "issued_diff",
                          "d_now", "peak", "stale", "accepted", "reason", "debt_units", "hashes_spent",
                          "ops_count", "is_attacker"):
                    self.assertIsNotNone(r[k], (path, k))
                self.assertEqual(r["latency"] is not None, r["accepted"] and not r["is_attacker"])

    def test_runs_csv_has_every_metric(self):
        with open(os.path.join(self.out, "runs.csv"), encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for m in METRICS:
                self.assertIn(m, reader.fieldnames)
            rows = list(reader)
        self.assertEqual(len(rows), self.summary["runs"])
        self.assertTrue(all(r["violations"] == "0" for r in rows))

    def test_figures_regenerate_from_the_csvs(self):
        figs = os.path.join(self.out, "figures")
        paths = make_figures(self.out, figs)
        self.assertGreaterEqual(len(paths), 3)
        for p in paths:
            self.assertGreater(os.path.getsize(p), 1000)
        md = make_tables(self.out, os.path.join(self.out, "results.md"), figures_rel="figures")
        self.assertIn("no violations", md)
        self.assertIn("| P8 |", md)


class PlanTest(unittest.TestCase):
    def test_full_plan_has_thirty_seeds_and_every_sweep(self):
        plan = load_plan(FULL)
        self.assertGreaterEqual(plan["seeds"], 30)
        names = {s["name"] for s in plan["sweeps"]}
        for required in ("default", "gap", "speed", "grace", "budget", "caps", "replenish",
                         "transitions", "debt_mode", "adaptive", "identities"):
            self.assertIn(required, names)
        Config.from_dict(plan["config"])
        Scenario.from_dict(plan["scenario"])


class AuditTest(unittest.TestCase):
    def test_audit_detects_injected_violations(self):
        cfg = Config(solve_mode="sampled")
        r = run_simulation("P8", cfg, Scenario(), seed=1)
        self.assertEqual(audit_run(r), [])
        # I6: duplicate an accepted row.
        accepted = next(row for row in r.rows if row["accepted"])
        r.engine.rows.append(dict(accepted))
        # I1 and I2: pretend a huge admission was charged.
        r.engine.trace.admissions.append(AdmissionRecord(30.0, "A00", 3, 500.0, 1.0))
        found = {v.split(":", 1)[0] for v in audit_run(r)}
        self.assertTrue({"I1", "I2", "I6"} <= found, found)

    def test_audit_detects_an_accepted_probe(self):
        r = run_simulation("P2", Config(solve_mode="sampled"), Scenario(), seed=2)
        i = r.engine.probe_rows[0]
        r.engine.rows[i] = dict(r.engine.rows[i], accepted=True)
        self.assertTrue(any(v.startswith("SEC") for v in audit_run(r)))

    def test_i1_holds_under_a_long_budget_bound_attack(self):
        cfg = Config(solve_mode="sampled", cap_fraction=1.0, run_length=100.0)
        sc = Scenario(name="flip", attacker="flip", transitions=5, identities=4)
        r = run_simulation("P8", cfg, sc, seed=3)
        self.assertEqual(audit_run(r), [])
        charged = sum(a.debt_units for a in r.engine.trace.admissions)
        self.assertLessEqual(charged, cfg.budget_units + cfg.replenish_rate_units * r.run_length + 1e-6)


if __name__ == "__main__":
    unittest.main()
