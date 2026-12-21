"""Part 2, Chunk A: global debt budget (DESIGN.md sections 9 and 13)."""

import unittest

import helpers  # noqa: F401

from atdac.accounting.budget import GlobalBudget
from atdac.protocol.config import LEDGER_ENTRY_BYTES, units_to_hashes

TOL = 1e-6


class GlobalBudgetTest(unittest.TestCase):
    def test_starts_full_and_never_exceeds_max(self):
        max_h = units_to_hashes(100)
        rate_h = units_to_hashes(0.5)
        b = GlobalBudget(max_h, rate_h, start_time=0.0)
        self.assertAlmostEqual(b.available(0.0), max_h, delta=TOL)
        # Replenishing when already full stays capped at max_h.
        self.assertAlmostEqual(b.available(1000.0), max_h, delta=TOL)

    def test_replenishment_rate_and_cap(self):
        max_h = units_to_hashes(100)
        rate_h = units_to_hashes(0.5)  # 512 hashes/s
        b = GlobalBudget(max_h, rate_h, start_time=0.0)
        self.assertTrue(b.spend(units_to_hashes(40), now=0.0))
        self.assertAlmostEqual(b.available(0.0), units_to_hashes(60), delta=TOL)
        # After 10 s: +5 units -> 65 units.
        self.assertAlmostEqual(b.available(10.0), units_to_hashes(65), delta=TOL)
        # After another 20 s: +10 units -> 75 units.
        self.assertAlmostEqual(b.available(30.0), units_to_hashes(75), delta=TOL)
        # After 100 s total from t=0 (70 s more): capped at 100 units.
        self.assertAlmostEqual(b.available(100.0), max_h, delta=TOL)

    def test_spend_is_all_or_nothing(self):
        b = GlobalBudget(units_to_hashes(10), 0.0, start_time=0.0)
        self.assertTrue(b.spend(units_to_hashes(6), now=1.0))
        self.assertFalse(b.can_spend(units_to_hashes(5), now=1.0))
        before = b.snapshot()
        self.assertFalse(b.spend(units_to_hashes(5), now=1.0))
        self.assertEqual(b.snapshot(), before)
        self.assertAlmostEqual(b.available(1.0), units_to_hashes(4), delta=TOL)
        # Exact remaining balance succeeds.
        self.assertTrue(b.spend(units_to_hashes(4), now=1.0))
        self.assertAlmostEqual(b.available(1.0), 0.0, delta=TOL)

    def test_failed_spend_at_later_time_leaves_snapshot_unchanged(self):
        b = GlobalBudget(units_to_hashes(10), units_to_hashes(1.0), start_time=0.0)
        self.assertTrue(b.spend(units_to_hashes(10), now=0.0))
        before = b.snapshot()
        # At t=2 only 2 units replenished, so asking for 5 must fail without altering state.
        self.assertFalse(b.spend(units_to_hashes(5), now=2.0))
        self.assertEqual(b.snapshot(), before)
        self.assertAlmostEqual(b.available(2.0), units_to_hashes(2), delta=TOL)

    def test_same_now_repeatedly_is_valid(self):
        b = GlobalBudget(units_to_hashes(10), units_to_hashes(0.5), start_time=5.0)
        for i in range(5):
            self.assertAlmostEqual(b.available(5.0), units_to_hashes(10 - i), delta=TOL)
            self.assertTrue(b.spend(units_to_hashes(1), now=5.0))
        self.assertAlmostEqual(b.available(5.0), units_to_hashes(5), delta=TOL)

    def test_reads_are_pure_and_do_not_mutate_snapshot(self):
        b = GlobalBudget(units_to_hashes(10), units_to_hashes(1.0), start_time=0.0)
        self.assertTrue(b.spend(units_to_hashes(6), now=0.0))
        before = b.snapshot()
        # Query at a future time: values reflect replenishment, snapshot stays untouched.
        self.assertAlmostEqual(b.available(2.0), units_to_hashes(6), delta=TOL)
        self.assertTrue(b.can_spend(units_to_hashes(6), now=2.0))
        self.assertFalse(b.can_spend(units_to_hashes(7), now=2.0))
        self.assertEqual(b.snapshot(), before)
        # Reading at t=1.0 after reading at t=2.0 is still valid since state didn't move.
        self.assertAlmostEqual(b.available(1.0), units_to_hashes(5), delta=TOL)
        self.assertEqual(b.snapshot(), before)

    def test_backwards_time_raises(self):
        b = GlobalBudget(units_to_hashes(10), units_to_hashes(0.5), start_time=0.0)
        self.assertTrue(b.spend(units_to_hashes(1), now=10.0))
        with self.assertRaises(ValueError):
            b.available(5.0)
        with self.assertRaises(ValueError):
            b.can_spend(1, 5.0)
        with self.assertRaises(ValueError):
            b.spend(1, 5.0)
        with self.assertRaises(ValueError):
            b.reset_full(5.0)

    def test_reset_full_counterfactual(self):
        b = GlobalBudget(units_to_hashes(100), 0.0, start_time=0.0)
        self.assertTrue(b.spend(units_to_hashes(90), now=1.0))
        self.assertAlmostEqual(b.available(1.0), units_to_hashes(10), delta=TOL)
        b.reset_full(now=2.0)
        self.assertAlmostEqual(b.available(2.0), units_to_hashes(100), delta=TOL)

    def test_memory_and_validation(self):
        b = GlobalBudget(units_to_hashes(10), 0.0)
        self.assertEqual(b.memory_bytes(), LEDGER_ENTRY_BYTES)
        with self.assertRaises(ValueError):
            GlobalBudget(-1, 0.0)
        with self.assertRaises(ValueError):
            GlobalBudget(10, -0.1)
        with self.assertRaises(ValueError):
            GlobalBudget(10, 0.0, start_time=-1.0)
        with self.assertRaises(ValueError):
            b.spend(-1, 0.0)
        with self.assertRaises(ValueError):
            b.can_spend(-1, 0.0)


if __name__ == "__main__":
    unittest.main()
