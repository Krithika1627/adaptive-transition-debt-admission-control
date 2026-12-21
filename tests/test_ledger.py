"""Part 2, Chunk A: client ledger and atomic combined spend (DESIGN.md sections 9 and 13)."""

import sys
import threading
import unittest

import helpers  # noqa: F401

from atdac.accounting import ClientLedger, GlobalBudget, spend_stale
from atdac.protocol.config import LEDGER_ENTRY_BYTES, units_to_hashes
from atdac.protocol.difficulty import DifficultyLog

TOL = 1e-6


def run_threads(n, target):
    barrier = threading.Barrier(n)
    results = [None] * n

    def worker(i):
        barrier.wait()
        results[i] = target(i)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


class ClientLedgerTest(unittest.TestCase):
    def test_independent_clients_and_global_count(self):
        ledger = ClientLedger()
        self.assertEqual(ledger.spent("alice"), 0)
        self.assertEqual(ledger.count("alice"), 0)
        self.assertEqual(ledger.total_count(), 0)

        ledger.add("alice", 3072)
        ledger.add("alice", 1024)
        ledger.add("bob", 2048)

        self.assertEqual(ledger.spent("alice"), 4096)
        self.assertEqual(ledger.count("alice"), 2)
        self.assertEqual(ledger.spent("bob"), 2048)
        self.assertEqual(ledger.count("bob"), 1)
        self.assertEqual(ledger.total_count(), 3)
        self.assertEqual(ledger.memory_bytes(), 2 * LEDGER_ENTRY_BYTES)

    def test_cap_boundary(self):
        ledger = ClientLedger()
        cap = 5120
        ledger.add("alice", 2048)
        self.assertTrue(ledger.can_spend("alice", 3072, cap))
        self.assertFalse(ledger.can_spend("alice", 3073, cap))

    def test_roll_to_moves_current_to_previous_and_resets(self):
        ledger = ClientLedger()
        ledger.add("alice", 3072)
        ledger.add("bob", 1024)

        self.assertFalse(ledger.roll_to(0))
        self.assertEqual(ledger.spent("alice"), 3072)

        self.assertTrue(ledger.roll_to(1))
        self.assertEqual(ledger.spent("alice"), 0)
        self.assertEqual(ledger.count("alice"), 0)
        self.assertEqual(ledger.total_count(), 0)
        self.assertEqual(ledger.previous_spent("alice"), 3072)
        self.assertEqual(ledger.previous_count("alice"), 1)
        self.assertEqual(ledger.previous_spent("bob"), 1024)
        self.assertEqual(ledger.previous_count("bob"), 1)
        self.assertEqual(ledger.memory_bytes(), 2 * LEDGER_ENTRY_BYTES)

        # Rolling to the same epoch does nothing.
        ledger.add("alice", 2048)
        self.assertFalse(ledger.roll_to(1))
        self.assertEqual(ledger.spent("alice"), 2048)
        self.assertEqual(ledger.previous_spent("alice"), 3072)

        # Rolling forward again replaces previous with epoch 1's values.
        self.assertTrue(ledger.roll_to(2))
        self.assertEqual(ledger.previous_spent("alice"), 2048)
        self.assertEqual(ledger.previous_count("alice"), 1)
        self.assertEqual(ledger.previous_spent("bob"), 0)
        self.assertEqual(ledger.previous_count("bob"), 0)

        with self.assertRaises(ValueError):
            ledger.roll_to(1)

    def test_roll_to_skipping_epochs_clears_previous(self):
        ledger = ClientLedger()
        ledger.add("alice", 3072)
        # Skip epoch 1 and roll straight from 0 -> 2: epoch 1 had no activity.
        self.assertTrue(ledger.roll_to(2))
        self.assertEqual(ledger.spent("alice"), 0)
        self.assertEqual(ledger.count("alice"), 0)
        self.assertEqual(ledger.total_count(), 0)
        self.assertEqual(ledger.previous_spent("alice"), 0)
        self.assertEqual(ledger.previous_count("alice"), 0)

    def test_epoch_aware_reads_are_pure(self):
        ledger = ClientLedger()
        ledger.add("alice", 4096)
        snap = ledger.snapshot()

        # Current epoch (0)
        self.assertEqual(ledger.spent("alice", epoch=0), 4096)
        self.assertEqual(ledger.count("alice", epoch=0), 1)
        self.assertEqual(ledger.total_count(epoch=0), 1)
        self.assertFalse(ledger.can_spend("alice", 2048, 5120, epoch=0))
        self.assertEqual(ledger.previous_spent("alice", epoch=0), 0)

        # Next epoch (1): not rolled yet, sees fresh 0 spend and epoch 0 as previous.
        self.assertEqual(ledger.spent("alice", epoch=1), 0)
        self.assertEqual(ledger.count("alice", epoch=1), 0)
        self.assertEqual(ledger.total_count(epoch=1), 0)
        self.assertTrue(ledger.can_spend("alice", 2048, 5120, epoch=1))
        self.assertFalse(ledger.can_spend("alice", 6000, 5120, epoch=1))
        self.assertEqual(ledger.previous_spent("alice", epoch=1), 4096)
        self.assertEqual(ledger.previous_count("alice", epoch=1), 1)

        # Skipped future epoch (3): both current and previous (epoch 2) are empty.
        self.assertEqual(ledger.spent("alice", epoch=3), 0)
        self.assertEqual(ledger.previous_spent("alice", epoch=3), 0)
        self.assertEqual(ledger.previous_count("alice", epoch=3), 0)

        # Pure: ledger snapshot completely unchanged.
        self.assertEqual(ledger.snapshot(), snap)

        # Querying before current epoch raises.
        ledger.roll_to(2)
        with self.assertRaises(ValueError):
            ledger.spent("alice", epoch=1)
        with self.assertRaises(ValueError):
            ledger.can_spend("alice", 1, 10, epoch=0)

    def test_epoch_in_accessors_read_only(self):
        ledger = ClientLedger()
        ledger.roll_to(1)
        ledger.add("alice", 4096)
        snap = ledger.snapshot()

        # Ledger epoch == queried epoch (1): uses current values.
        self.assertEqual(ledger.spent_in("alice", 1), 4096)
        self.assertEqual(ledger.count_in("alice", 1), 1)
        self.assertEqual(ledger.total_count_in(1), 1)
        self.assertTrue(ledger.can_spend_in("alice", 1024, 5120, 1))
        self.assertFalse(ledger.can_spend_in("alice", 1025, 5120, 1))

        # Ledger epoch < queried epoch (2): treated as fresh empty epoch.
        self.assertEqual(ledger.spent_in("alice", 2), 0)
        self.assertEqual(ledger.count_in("alice", 2), 0)
        self.assertEqual(ledger.total_count_in(2), 0)
        self.assertTrue(ledger.can_spend_in("alice", 5120, 5120, 2))
        self.assertFalse(ledger.can_spend_in("alice", 5121, 5120, 2))

        # Pure: snapshot unchanged.
        self.assertEqual(ledger.snapshot(), snap)

        # Ledger epoch > queried epoch (0): raises ValueError.
        with self.assertRaises(ValueError):
            ledger.spent_in("alice", 0)
        with self.assertRaises(ValueError):
            ledger.count_in("alice", 0)
        with self.assertRaises(ValueError):
            ledger.total_count_in(0)
        with self.assertRaises(ValueError):
            ledger.can_spend_in("alice", 1, 10, 0)

    def test_reset_all_counterfactual(self):
        ledger = ClientLedger()
        ledger.add("alice", 3072)
        ledger.roll_to(1)
        ledger.add("bob", 1024)
        ledger.reset_all()
        self.assertEqual(ledger.spent("bob"), 0)
        self.assertEqual(ledger.count("bob"), 0)
        self.assertEqual(ledger.total_count(), 0)
        self.assertEqual(ledger.previous_spent("alice"), 0)
        self.assertEqual(ledger.previous_count("alice"), 0)

    def test_no_side_effects_from_reads_or_difficulty_changes(self):
        lock = threading.RLock()
        budget = GlobalBudget(units_to_hashes(100), 0.0, lock=lock)
        ledger = ClientLedger(lock=lock)
        log = DifficultyLog(10, lock=lock)

        self.assertTrue(spend_stale(budget, ledger, "alice", units_to_hashes(3), units_to_hashes(50), now=1.0))
        b_snap = budget.snapshot()
        l_snap = ledger.snapshot()

        # Simulate difficulty changes and read-only queries.
        log.set(2.0, 12)
        log.set(3.0, 10)
        log.set(4.0, 16)
        _ = ledger.spent("alice")
        _ = ledger.count("alice")
        _ = ledger.total_count()
        _ = ledger.can_spend("alice", units_to_hashes(10), units_to_hashes(50))
        _ = budget.can_spend(units_to_hashes(10), now=1.0)
        _ = budget.available(1.0)

        self.assertEqual(budget.snapshot(), b_snap)
        self.assertEqual(ledger.snapshot(), l_snap)

    def test_negative_amounts_raise(self):
        ledger = ClientLedger()
        with self.assertRaises(ValueError):
            ledger.add("alice", -1)
        with self.assertRaises(ValueError):
            ledger.can_spend("alice", -1, 10)
        with self.assertRaises(ValueError):
            ledger.can_spend("alice", 1, -10)


class AtomicSpendTest(unittest.TestCase):
    def test_200_threads_spending_3_from_100(self):
        lock = threading.RLock()
        budget = GlobalBudget(units_to_hashes(100), 0.0, start_time=0.0, lock=lock)
        ledger = ClientLedger(lock=lock)
        cost = units_to_hashes(3)
        large_cap = units_to_hashes(1000)

        results = run_threads(
            200,
            lambda i: spend_stale(budget, ledger, f"c{i}", cost, large_cap, now=0.0),
        )
        succeeded = results.count(True)
        self.assertEqual(succeeded, 33)
        self.assertLessEqual(succeeded * 3, 100)
        self.assertEqual(ledger.total_count(), 33)
        self.assertAlmostEqual(budget.available(0.0), units_to_hashes(1), delta=TOL)

    def test_client_cap_failure_leaves_global_budget_unchanged(self):
        lock = threading.RLock()
        budget = GlobalBudget(units_to_hashes(100), 0.0, start_time=0.0, lock=lock)
        ledger = ClientLedger(lock=lock)
        cost = units_to_hashes(3)
        small_cap = units_to_hashes(5)

        self.assertTrue(spend_stale(budget, ledger, "alice", cost, small_cap, now=0.0))
        b_before = budget.snapshot()
        l_before = ledger.snapshot()

        self.assertFalse(spend_stale(budget, ledger, "alice", cost, small_cap, now=0.0))
        self.assertEqual(budget.snapshot(), b_before)
        self.assertEqual(ledger.snapshot(), l_before)
        self.assertAlmostEqual(budget.available(0.0), units_to_hashes(97), delta=TOL)

    def test_budget_failure_leaves_ledger_unchanged(self):
        lock = threading.RLock()
        budget = GlobalBudget(units_to_hashes(2), 0.0, start_time=0.0, lock=lock)
        ledger = ClientLedger(lock=lock)
        b_before = budget.snapshot()
        l_before = ledger.snapshot()

        self.assertFalse(spend_stale(budget, ledger, "alice", units_to_hashes(3), units_to_hashes(50), now=0.0))
        self.assertEqual(budget.snapshot(), b_before)
        self.assertEqual(ledger.snapshot(), l_before)

    def test_200_threads_same_client_cap_enforced(self):
        """Exercises spend_stale's outer lock across ledger.can_spend -> budget.spend -> ledger.add."""
        old_interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            cost = units_to_hashes(3)
            cap = units_to_hashes(15)
            for _ in range(20):
                lock = threading.RLock()
                budget = GlobalBudget(units_to_hashes(1000), 0.0, start_time=0.0, lock=lock)
                ledger = ClientLedger(lock=lock)
                results = run_threads(
                    200,
                    lambda i: spend_stale(budget, ledger, "alice", cost, cap, now=0.0),
                )
                self.assertEqual(results.count(True), 5)
                self.assertEqual(ledger.spent("alice"), cap)
                self.assertEqual(ledger.count("alice"), 5)
                self.assertAlmostEqual(budget.available(0.0), units_to_hashes(985), delta=TOL)
        finally:
            sys.setswitchinterval(old_interval)


if __name__ == "__main__":
    unittest.main()
