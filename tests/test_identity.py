"""Part 1: identity bound to the registry (section 6, step 3)."""

import unittest

import helpers
from helpers import make_verifier, solved_submission

from atdac.policies import P2Expiry
from atdac.protocol.authentication import ClientRegistry, Submission, make_submission
from atdac.protocol.config import Reason


class IdentityTest(unittest.TestCase):
    def setUp(self):
        self.v = make_verifier(P2Expiry, clients=("victim", "attacker"))
        self.sub, self.sol = solved_submission(self.v, "victim")
        self.attacker_secret = self.v.registry.get("attacker").secret

    def test_copied_challenge_under_attackers_own_identity(self):
        copied = make_submission(self.sub.challenge, self.sol.nonce, "attacker", self.attacker_secret)
        self.assertEqual(self.v.submit(copied).reason, Reason.IDENTITY_MISMATCH)

    def test_claimed_victim_id_with_wrong_auth_tag(self):
        forged = make_submission(self.sub.challenge, self.sol.nonce, "victim", self.attacker_secret)
        self.assertEqual(self.v.submit(forged).reason, Reason.BAD_IDENTITY_TAG)
        garbage = Submission(self.sub.challenge, self.sol.nonce, "victim", b"\x00" * 32)
        self.assertEqual(self.v.submit(garbage).reason, Reason.BAD_IDENTITY_TAG)

    def test_unregistered_id(self):
        ghost = make_submission(self.sub.challenge, self.sol.nonce, "ghost", b"s" * 32)
        self.assertEqual(self.v.submit(ghost).reason, Reason.UNKNOWN_CLIENT)

    def test_auth_tag_binds_the_nonce(self):
        moved = Submission(self.sub.challenge, self.sol.nonce + 1, "victim", self.sub.auth_tag)
        self.assertEqual(self.v.submit(moved).reason, Reason.BAD_IDENTITY_TAG)

    def test_genuine_submission_accepted_after_failed_forgeries(self):
        forged = make_submission(self.sub.challenge, self.sol.nonce, "victim", self.attacker_secret)
        self.v.submit(forged)
        self.assertTrue(self.v.submit(self.sub).accepted)

    def test_cannot_issue_to_unregistered(self):
        with self.assertRaises(ValueError):
            self.v.issue_challenge("ghost")


class RegistryTest(unittest.TestCase):
    def test_register_and_lookup(self):
        reg = ClientRegistry()
        rec = reg.register("a", service_class=2)
        self.assertIn("a", reg)
        self.assertEqual(reg.get("a"), rec)
        self.assertEqual(len(rec.secret), 32)
        self.assertEqual(rec.service_class, 2)
        self.assertIsNone(reg.get("b"))
        with self.assertRaises(ValueError):
            reg.register("a")
        with self.assertRaises(ValueError):
            reg.register("c", service_class=3)
        self.assertNotEqual(reg.register("d").secret, rec.secret)


if __name__ == "__main__":
    unittest.main()
