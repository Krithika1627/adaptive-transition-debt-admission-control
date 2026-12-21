"""Part 1: protocol (challenge tags and canonical encoding) and config/clock."""

import dataclasses
import random
import unittest

import helpers  # noqa: F401

from atdac.protocol.authentication import (
    Challenge,
    ChallengeIssuer,
    compute_auth_tag,
    encode_challenge_body,
    encode_fields,
    encode_proof,
)
from atdac.protocol.clock import VirtualClock
from atdac.protocol.config import Config, Reason, hashes_to_units, units_to_hashes

KEY = b"k" * 32


class ChallengeTagTest(unittest.TestCase):
    def setUp(self):
        self.issuer = ChallengeIssuer(KEY, 30.0, rng=random.Random(1))
        self.ch = self.issuer.issue("alice", 10, 5.0)

    def test_valid_tag_verifies(self):
        self.assertTrue(self.issuer.verify_tag(self.ch))
        self.assertEqual(self.ch.issue_time, 5.0)
        self.assertEqual(self.ch.expiry, 35.0)

    def test_changing_any_field_fails(self):
        changes = {
            "id": bytes(16),
            "client_id": "mallory",
            "issued_diff": 9,
            "issue_time": 6.0,
            "expiry": 99.0,
            "tag": bytes(32),
        }
        for name, value in changes.items():
            with self.subTest(field=name):
                tampered = dataclasses.replace(self.ch, **{name: value})
                self.assertFalse(self.issuer.verify_tag(tampered))

    def test_one_millisecond_change_fails(self):
        self.assertFalse(self.issuer.verify_tag(dataclasses.replace(self.ch, expiry=35.001)))

    def test_changing_the_key_fails(self):
        other = ChallengeIssuer(b"x" * 32, 30.0)
        self.assertFalse(other.verify_tag(self.ch))

    def test_malformed_challenge_fails_cleanly(self):
        self.assertFalse(self.issuer.verify_tag(dataclasses.replace(self.ch, id=b"short")))
        self.assertFalse(self.issuer.verify_tag(dataclasses.replace(self.ch, issued_diff=-1)))
        self.assertFalse(self.issuer.verify_tag(dataclasses.replace(self.ch, issue_time=-5.0)))

    def test_ids_are_random_and_16_bytes(self):
        ids = {self.issuer.issue("alice", 10, 0.0).id for _ in range(100)}
        self.assertEqual(len(ids), 100)
        self.assertTrue(all(len(i) == 16 for i in ids))

    def test_issuer_is_stateless(self):
        # A second issuer with the same key verifies challenges of the first.
        twin = ChallengeIssuer(KEY, 30.0)
        self.assertTrue(twin.verify_tag(self.ch))


class EncodingTest(unittest.TestCase):
    def test_fields_ab_c_and_a_bc_differ(self):
        self.assertNotEqual(encode_fields("ab", "c"), encode_fields("a", "bc"))
        self.assertNotEqual(encode_fields(b"ab", b"c"), encode_fields(b"a", b"bc"))

    def test_ambiguous_client_ids_give_different_tags(self):
        cid = bytes(range(16))
        # Without length prefixes, "ab"+u32(...) and "a"+"b..." could collide.
        t1 = encode_challenge_body(cid, "ab", 10, 0.0, 30.0)
        t2 = encode_challenge_body(cid, "a", 10, 0.0, 30.0)
        self.assertNotEqual(t1, t2)
        k = ChallengeIssuer(KEY, 30.0)
        self.assertFalse(
            k.verify_tag(Challenge(cid, "a", 10, 0.0, 30.0, k.issue("ab", 10, 0.0).tag))
        )

    def test_layout(self):
        cid = bytes(range(16))
        body = encode_challenge_body(cid, "ab", 10, 1.5, 31.5)
        expected = (
            cid
            + (2).to_bytes(4, "big") + b"ab"
            + (10).to_bytes(4, "big")
            + (1500).to_bytes(8, "big")
            + (31500).to_bytes(8, "big")
        )
        self.assertEqual(body, expected)
        self.assertEqual(encode_proof(cid, 5), cid + (5).to_bytes(8, "big"))

    def test_auth_tag_depends_on_secret_id_and_nonce(self):
        cid = bytes(16)
        base = compute_auth_tag(b"s1", cid, 1)
        self.assertNotEqual(base, compute_auth_tag(b"s2", cid, 1))
        self.assertNotEqual(base, compute_auth_tag(b"s1", bytes([1]) + bytes(15), 1))
        self.assertNotEqual(base, compute_auth_tag(b"s1", cid, 2))


class ConfigAndClockTest(unittest.TestCase):
    def test_defaults(self):
        c = Config()
        self.assertEqual(c.challenge_lifetime, 30.0)
        self.assertEqual(c.grace, 3.0)
        self.assertEqual(c.epoch_length, 10.0)
        self.assertEqual(c.budget_units, 100.0)
        self.assertEqual(c.budget_hashes, 102400)
        self.assertEqual(c.reset_mode, "epoch")
        self.assertEqual(c.debt_mode, "peak")
        self.assertEqual(units_to_hashes(3), 3072)
        self.assertEqual(hashes_to_units(3072), 3)

    def test_validation_and_round_trip(self):
        with self.assertRaises(ValueError):
            Config(debt_mode="other")
        with self.assertRaises(ValueError):
            Config(cap_fraction=0)
        with self.assertRaises(ValueError):
            Config.from_dict({"nope": 1})
        c = Config(grace=5.0)
        self.assertEqual(Config.from_dict(c.to_dict()), c)
        self.assertEqual(c.with_(grace=1.0).grace, 1.0)

    def test_reason_codes(self):
        self.assertEqual(len(set(Reason.ALL_REJECTIONS)), 15)
        self.assertNotIn(Reason.ACCEPTED, Reason.ALL_REJECTIONS)

    def test_virtual_clock(self):
        clock = VirtualClock()
        self.assertEqual(clock.now(), 0.0)
        clock.advance(1.5)
        clock.advance_to(4.0)
        self.assertEqual(clock.now(), 4.0)
        with self.assertRaises(ValueError):
            clock.advance_to(3.0)
        with self.assertRaises(ValueError):
            clock.advance(-1)


if __name__ == "__main__":
    unittest.main()
