"""Part 2, Chunk A: fixed accounting epochs (DESIGN.md sections 2 and 9)."""

import unittest

import helpers  # noqa: F401

from atdac.accounting.epochs import EpochManager


class EpochManagerTest(unittest.TestCase):
    def test_index_values(self):
        em = EpochManager(10.0)
        self.assertEqual(em.index(0.0), 0)
        self.assertEqual(em.index(9.99), 0)
        self.assertEqual(em.index(10.0), 1)
        self.assertEqual(em.index(25.0), 2)

    def test_epoch_start(self):
        em = EpochManager(10.0)
        self.assertEqual(em.epoch_start(0), 0.0)
        self.assertEqual(em.epoch_start(1), 10.0)
        self.assertEqual(em.epoch_start(3), 30.0)
        with self.assertRaises(ValueError):
            em.epoch_start(-1)

    def test_advance_returns_true_only_on_new_epoch(self):
        em = EpochManager(10.0)
        self.assertFalse(em.advance(0.0))
        self.assertFalse(em.advance(5.0))
        self.assertFalse(em.advance(9.999))
        self.assertTrue(em.advance(10.0))
        self.assertFalse(em.advance(10.0))
        self.assertFalse(em.advance(19.5))
        self.assertTrue(em.advance(25.0))

    def test_backwards_time_raises(self):
        em = EpochManager(10.0)
        em.advance(12.0)
        with self.assertRaises(ValueError):
            em.advance(11.9)
        with self.assertRaises(ValueError):
            em.index(-0.1)

    def test_invalid_epoch_length_raises(self):
        with self.assertRaises(ValueError):
            EpochManager(0.0)
        with self.assertRaises(ValueError):
            EpochManager(-5.0)


if __name__ == "__main__":
    unittest.main()
