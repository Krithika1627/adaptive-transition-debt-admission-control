"""Part 1: replay protection under concurrency (sections 5 and 6)."""

import threading
import unittest

import helpers
from helpers import make_verifier, solved_submission

from atdac.policies import P2Expiry
from atdac.protocol.config import Reason
from atdac.protocol.replay import ReplayStore


def run_threads(n, target):
    barrier = threading.Barrier(n)
    results = [None] * n

    def worker(i):
        barrier.wait()
        results[i] = target()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


class ReplayStoreTest(unittest.TestCase):
    def test_sequential_duplicate(self):
        store = ReplayStore()
        self.assertFalse(store.is_consumed(b"a" * 16))
        self.assertTrue(store.consume(b"a" * 16, 30))
        self.assertTrue(store.is_consumed(b"a" * 16))
        self.assertFalse(store.consume(b"a" * 16, 30))
        self.assertEqual(len(store), 1)
        self.assertEqual(store.memory_bytes(), 24)

    def test_100_threads_one_id_exactly_one_wins(self):
        store = ReplayStore()
        results = run_threads(100, lambda: store.consume(b"x" * 16, 30))
        self.assertEqual(results.count(True), 1)

    def test_only_expired_ids_are_pruned(self):
        store = ReplayStore()
        store.consume(b"a" * 16, 10)
        store.consume(b"b" * 16, 20)
        store.consume(b"c" * 16, 30)
        self.assertEqual(store.prune(20), 1)  # expiry == now is still valid
        self.assertFalse(store.is_consumed(b"a" * 16))
        self.assertTrue(store.is_consumed(b"b" * 16))
        self.assertTrue(store.is_consumed(b"c" * 16))
        self.assertEqual(store.prune(20.001), 1)
        self.assertEqual(set(store.snapshot()), {b"c" * 16})


class VerifierReplayTest(unittest.TestCase):
    def test_sequential_duplicate_rejected(self):
        v = make_verifier(P2Expiry)
        sub, _ = solved_submission(v)
        self.assertTrue(v.submit(sub).accepted)
        self.assertEqual(v.submit(sub).reason, Reason.REPLAYED)

    def test_100_threads_submitting_one_proof(self):
        v = make_verifier(P2Expiry)
        sub, _ = solved_submission(v)
        results = run_threads(100, lambda: v.submit(sub))
        accepted = [d for d in results if d.accepted]
        self.assertEqual(len(accepted), 1)
        self.assertTrue(all(d.reason in (Reason.REPLAYED, Reason.RACE_LOST) for d in results if not d.accepted))
        self.assertEqual(len(v.replay), 1)

    def test_pruning_keeps_live_ids_so_replay_still_fails(self):
        v = make_verifier(P2Expiry)
        sub, _ = solved_submission(v)
        v.submit(sub)
        v.clock.advance_to(30.0)  # expiry == now: still live
        v.prune()
        self.assertEqual(len(v.replay), 1)
        self.assertEqual(v.submit(sub).reason, Reason.REPLAYED)
        v.clock.advance_to(30.5)
        v.prune()
        self.assertEqual(len(v.replay), 0)
        self.assertEqual(v.submit(sub).reason, Reason.EXPIRED)  # expiry still protects it


if __name__ == "__main__":
    unittest.main()
