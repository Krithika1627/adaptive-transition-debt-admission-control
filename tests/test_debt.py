"""Part 2, Chunk A: transition debt helpers (DESIGN.md sections 2 and 13)."""

import unittest

import helpers  # noqa: F401

from atdac.accounting import granted_discount_units
from atdac.accounting.debt import debt_in_hashes, debt_units
from atdac.protocol.config import HASHES_PER_UNIT


class DebtTest(unittest.TestCase):
    def test_worked_peak_debt_units(self):
        cases = [
            ((10, 10), 0.0),
            ((10, 11), 1.0),
            ((10, 12), 3.0),
            ((10, 14), 15.0),
            ((10, 16), 63.0),
            ((14, 16), 48.0),
        ]
        for (issued, peak), expected_units in cases:
            with self.subTest(issued=issued, peak=peak):
                self.assertEqual(debt_units(issued, peak, peak, mode="peak"), expected_units)
                self.assertEqual(
                    debt_in_hashes(issued, peak, peak, mode="peak"),
                    int(expected_units * HASHES_PER_UNIT),
                )

    def test_fresh_proof_costs_zero(self):
        self.assertEqual(debt_units(10, 10, 10), 0.0)
        self.assertEqual(debt_in_hashes(10, 10, 10), 0)
        self.assertEqual(debt_units(12, 12, 12, mode="submission"), 0.0)
        self.assertEqual(debt_units(12, 10, 10, mode="peak"), 0.0)

    def test_submission_vs_peak_mode_after_decrease(self):
        # Flip: issued 10 -> peak 12 -> submitted at d_now 10
        self.assertEqual(debt_units(10, 12, 10, mode="submission"), 0.0)
        self.assertEqual(debt_in_hashes(10, 12, 10, mode="submission"), 0)
        self.assertEqual(debt_units(10, 12, 10, mode="peak"), 3.0)
        self.assertEqual(debt_in_hashes(10, 12, 10, mode="peak"), 3 * HASHES_PER_UNIT)

    def test_invalid_mode_raises(self):
        with self.assertRaises(ValueError):
            debt_units(10, 12, 12, mode="unknown")
        with self.assertRaises(ValueError):
            debt_in_hashes(10, 10, 10, mode="unknown")

    def test_granted_discount_units(self):
        cases = [
            ((10, 12, 10), 3.0),
            ((10, 12, 12), 0.0),  # P6 case
            ((10, 10, 10), 0.0),  # fresh proof
            ((10, 14, 12), 12.0),  # (16384 - 4096) / 1024
        ]
        for (issued, peak, required), expected in cases:
            with self.subTest(issued=issued, peak=peak, required=required):
                self.assertEqual(granted_discount_units(issued, peak, required), expected)


if __name__ == "__main__":
    unittest.main()
