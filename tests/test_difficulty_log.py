"""Part 1: difficulty log (sections 2 and 7)."""

import random
import unittest

import helpers  # noqa: F401

from atdac.protocol.difficulty import DifficultyLog, debt_hashes, is_stale


def example_log(**kw):
    log = DifficultyLog(10, start_time=0.0, **kw)
    log.set(5, 12)
    log.set(8, 10)
    return log


class DifficultyLogTest(unittest.TestCase):
    def test_design_example(self):
        log = example_log()
        self.assertEqual(log.peak(1, 4), 10)
        self.assertEqual(log.peak(1, 6), 12)
        self.assertEqual(log.peak(6, 9), 12)
        self.assertEqual(log.peak(9, 10), 10)
        self.assertEqual(log.first_rise_time(0, 10), 5)

    def test_current_and_boundaries(self):
        log = example_log()
        self.assertEqual(log.current(0), 10)
        self.assertEqual(log.current(4.999), 10)
        self.assertEqual(log.current(5), 12)
        self.assertEqual(log.current(8), 10)
        self.assertEqual(log.peak(1, 5), 12)  # change at t1 is included
        self.assertEqual(log.peak(5, 5), 12)
        self.assertEqual(log.peak(8, 8), 10)

    def test_first_rise(self):
        log = example_log()
        self.assertEqual(log.first_rise_time(6, 10), 6)  # already above at issue
        self.assertIsNone(log.first_rise_time(9, 10))
        self.assertIsNone(log.first_rise_time(0, 12))
        log.set(20, 14)
        self.assertEqual(log.first_rise_time(0, 12), 20)

    def test_set_rules(self):
        log = DifficultyLog(10)
        self.assertFalse(log.set(1, 10))  # no-op
        self.assertTrue(log.set(2, 12))
        with self.assertRaises(ValueError):
            log.set(1, 14)  # out of order
        self.assertTrue(log.set(2, 14))  # same instant overrides
        self.assertEqual(log.entries(), [(0.0, 10), (2.0, 14)])
        self.assertTrue(log.set(2, 10))  # back to the previous value at the same instant
        self.assertEqual(log.entries(), [(0.0, 10)])
        with self.assertRaises(ValueError):
            log.set(3, -1)

    def test_prune_keeps_latest_entry_before_cutoff(self):
        log = DifficultyLog(10, max_lifetime=30)
        for t, d in [(10, 11), (20, 12), (40, 13), (50, 14)]:
            log.set(t, d)
        removed = log.prune(now=65)  # cutoff 35: keep (20, 12) and later
        self.assertEqual(removed, 2)
        self.assertEqual(log.entries(), [(20.0, 12), (40.0, 13), (50.0, 14)])
        self.assertEqual(log.memory_bytes(), 3 * 16)
        self.assertEqual(log.prune(now=65), 0)

    def test_prune_never_removes_an_entry_a_live_challenge_needs(self):
        rng = random.Random(42)
        L = 30.0
        for _ in range(300):
            log = DifficultyLog(rng.randint(8, 14), max_lifetime=L)
            t = 0.0
            for _ in range(rng.randint(0, 25)):
                t += rng.choice([0.5, 1, 2, 5, 10, 17])
                log.set(t, rng.randint(8, 16))
            now = rng.uniform(0, t + 40)
            probes = []
            for _ in range(20):
                issue = rng.uniform(max(0.0, now - L), now)  # a live challenge
                issued = rng.randint(8, 16)
                submit = rng.uniform(issue, now)
                probes.append((issue, issued, submit))
            before = [
                (log.current(s), log.peak(i, s), log.first_rise_time(i, d)) for i, d, s in probes
            ]
            log.prune(now)
            after = [
                (log.current(s), log.peak(i, s), log.first_rise_time(i, d)) for i, d, s in probes
            ]
            self.assertEqual(before, after)


class StaleAndDebtTest(unittest.TestCase):
    def test_stale_definition(self):
        self.assertTrue(is_stale(10, 12))
        self.assertFalse(is_stale(10, 10))
        self.assertFalse(is_stale(12, 10))

    def test_worked_peak_debt_values_in_units(self):
        cases = [((10, 10), 0), ((10, 11), 1), ((10, 12), 3), ((10, 14), 15), ((10, 16), 63), ((14, 16), 48)]
        for (issued, peak), units in cases:
            self.assertEqual(debt_hashes(issued, peak, peak, "peak"), units * 1024)

    def test_submission_time_mode(self):
        self.assertEqual(debt_hashes(10, 12, 10, "submission"), 0)
        self.assertEqual(debt_hashes(10, 12, 10, "peak"), 3 * 1024)
        self.assertEqual(debt_hashes(10, 12, 12, "submission"), 3 * 1024)
        with self.assertRaises(ValueError):
            debt_hashes(10, 12, 12, "other")


if __name__ == "__main__":
    unittest.main()
