"""Part 1: puzzle module (DESIGN.md section 13)."""

import random
import statistics
import unittest

import helpers  # noqa: F401  (sets up sys.path)

from atdac.protocol.puzzle import (
    RealBackend,
    RealSolver,
    SampledOracle,
    SampledSolver,
    expected_work,
    leading_zero_bits,
    make_puzzle_mode,
    puzzle_hash,
    sample_attempts,
)


class LeadingZeroBitsTest(unittest.TestCase):
    def test_digest_starting_00_0f_has_12_zeros(self):
        self.assertEqual(leading_zero_bits(bytes([0x00, 0x0F]) + b"\xff" * 30), 12)

    def test_all_zero_digest_has_256(self):
        self.assertEqual(leading_zero_bits(bytes(32)), 256)

    def test_first_byte_0x80_has_0(self):
        self.assertEqual(leading_zero_bits(bytes([0x80]) + bytes(31)), 0)

    def test_misc(self):
        self.assertEqual(leading_zero_bits(bytes([0x01]) + bytes(31)), 7)
        self.assertEqual(leading_zero_bits(bytes([0x00, 0x00, 0x40]) + bytes(29)), 17)

    def test_expected_work(self):
        self.assertEqual(expected_work(10), 1024)
        self.assertEqual(expected_work(0), 1)


class RealSolvingTest(unittest.TestCase):
    def test_solutions_at_d_8_to_12_verify(self):
        solver = RealSolver(random.Random(7))
        backend = RealBackend()
        rng = random.Random(3)
        for d in range(8, 13):
            cid = rng.randbytes(16)
            sol = solver.solve(cid, d)
            self.assertGreaterEqual(sol.zeros, d)
            self.assertGreaterEqual(sol.attempts, 1)
            self.assertEqual(backend.zeros(cid, sol.nonce), sol.zeros)
            self.assertEqual(leading_zero_bits(puzzle_hash(cid, sol.nonce)), sol.zeros)

    def test_wrong_challenge_does_not_verify(self):
        solver = RealSolver(random.Random(1))
        cid = bytes(range(16))
        sol = solver.solve(cid, 12)
        other = bytes(range(1, 17))
        # A proof for one challenge is (overwhelmingly) not a proof for another.
        self.assertLess(RealBackend().zeros(other, sol.nonce), 12 + 20)
        self.assertNotEqual(puzzle_hash(cid, sol.nonce), puzzle_hash(other, sol.nonce))

    def test_rejects_bad_inputs(self):
        with self.assertRaises(ValueError):
            puzzle_hash(b"short", 1)
        with self.assertRaises(ValueError):
            puzzle_hash(bytes(16), -1)
        with self.assertRaises(ValueError):
            RealSolver().solve(bytes(16), 300)


class SampledSolvingTest(unittest.TestCase):
    def test_mean_of_10000_sampled_attempts_at_d8_within_5_percent(self):
        rng = random.Random(2024)
        mean = statistics.fmean(sample_attempts(8, rng) for _ in range(10_000))
        self.assertLess(abs(mean - 256) / 256, 0.05)

    def test_sampled_zeros_distribution(self):
        oracle = SampledOracle()
        solver = SampledSolver(oracle, random.Random(5))
        sols = [solver.solve(random.Random(i).randbytes(16), 10) for i in range(20_000)]
        self.assertTrue(all(s.zeros >= 10 for s in sols))
        frac12 = sum(s.zeros >= 12 for s in sols) / len(sols)
        self.assertAlmostEqual(frac12, 0.25, delta=0.01)

    def test_oracle_verifies_sampled_proofs(self):
        oracle = SampledOracle()
        solver = SampledSolver(oracle, random.Random(9))
        cid = bytes(16)
        sol = solver.solve(cid, 14)
        self.assertEqual(oracle.zeros(cid, sol.nonce), sol.zeros)
        self.assertEqual(oracle.zeros(cid, sol.nonce ^ 1), 0)  # never produced: no work

    def test_one_interface_for_both_modes(self):
        for mode in ("real", "sampled"):
            solver, backend = make_puzzle_mode(mode, random.Random(1))
            cid = bytes([7]) * 16
            sol = solver.solve(cid, 8)
            self.assertEqual(solver.mode, mode)
            self.assertEqual(backend.mode, mode)
            self.assertGreaterEqual(backend.zeros(cid, sol.nonce), 8)
        with self.assertRaises(ValueError):
            make_puzzle_mode("other")


if __name__ == "__main__":
    unittest.main()
