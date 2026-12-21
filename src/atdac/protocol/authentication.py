"""Challenges, submissions, canonical encoding and the client registry (sections 3, 4).

* Challenge tag: HMAC-SHA256(K, encode(id, client_id, issued_diff, issue_time, expiry)).
* Auth tag: HMAC-SHA256(secret of submitter_id, encode(challenge id, nonce)).

Encoding is canonical: fixed field order; id as its 16 raw bytes; client_id as
UTF-8 preceded by a 4-byte big-endian length; issued_diff as a 4-byte unsigned
big-endian integer; issue_time and expiry as 8-byte unsigned big-endian integer
milliseconds; the nonce as an 8-byte unsigned big-endian integer. No ambiguous
raw concatenation is used.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import secrets
import struct
import threading
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Union

CHALLENGE_ID_BYTES = 16
SECRET_BYTES = 32

# ---------------------------------------------------------------------------
# Canonical encoding
# ---------------------------------------------------------------------------


def encode_u32(value: int) -> bytes:
    if not isinstance(value, int) or not (0 <= value < 2**32):
        raise ValueError("value does not fit in 4 unsigned bytes")
    return struct.pack(">I", value)


def encode_u64(value: int) -> bytes:
    if not isinstance(value, int) or not (0 <= value < 2**64):
        raise ValueError("value does not fit in 8 unsigned bytes")
    return struct.pack(">Q", value)


def encode_var(value: Union[str, bytes]) -> bytes:
    """Variable-length field: 4-byte big-endian length then the bytes (str as UTF-8)."""
    data = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    return encode_u32(len(data)) + data


def encode_fields(*values: Union[str, bytes]) -> bytes:
    """Length-prefix every field, so ('ab', 'c') and ('a', 'bc') differ."""
    return b"".join(encode_var(v) for v in values)


def time_to_ms(t: float) -> int:
    """Virtual seconds to integer milliseconds."""
    if t < 0:
        raise ValueError("times must be non-negative")
    return int(round(t * 1000))


def quantize_time(t: float) -> float:
    """Round a time to the millisecond resolution used in tags."""
    return time_to_ms(t) / 1000.0


def _check_id(challenge_id: bytes) -> bytes:
    if not isinstance(challenge_id, (bytes, bytearray)) or len(challenge_id) != CHALLENGE_ID_BYTES:
        raise ValueError("challenge id must be exactly 16 bytes")
    return bytes(challenge_id)


def encode_challenge_body(
    challenge_id: bytes, client_id: str, issued_diff: int, issue_time: float, expiry: float
) -> bytes:
    return (
        _check_id(challenge_id)
        + encode_var(client_id)
        + encode_u32(issued_diff)
        + encode_u64(time_to_ms(issue_time))
        + encode_u64(time_to_ms(expiry))
    )


def encode_proof(challenge_id: bytes, nonce: int) -> bytes:
    """encode(challenge id, nonce) for the auth tag."""
    return _check_id(challenge_id) + encode_u64(nonce)


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# Data contract
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Challenge:
    id: bytes
    client_id: str
    issued_diff: int
    issue_time: float
    expiry: float
    tag: bytes

    def body(self) -> bytes:
        return encode_challenge_body(
            self.id, self.client_id, self.issued_diff, self.issue_time, self.expiry
        )

    @property
    def lifetime(self) -> float:
        return self.expiry - self.issue_time


@dataclass(frozen=True)
class Submission:
    challenge: Challenge
    nonce: int
    submitter_id: str
    auth_tag: bytes


def compute_challenge_tag(
    key: bytes, challenge_id: bytes, client_id: str, issued_diff: int, issue_time: float, expiry: float
) -> bytes:
    return hmac_sha256(key, encode_challenge_body(challenge_id, client_id, issued_diff, issue_time, expiry))


def compute_auth_tag(secret: bytes, challenge_id: bytes, nonce: int) -> bytes:
    return hmac_sha256(secret, encode_proof(challenge_id, nonce))


def make_submission(challenge: Challenge, nonce: int, submitter_id: str, secret: bytes) -> Submission:
    """Client-side helper: sign ``(challenge.id, nonce)`` with the submitter's secret."""
    return Submission(
        challenge=challenge,
        nonce=nonce,
        submitter_id=submitter_id,
        auth_tag=compute_auth_tag(secret, challenge.id, nonce),
    )


# ---------------------------------------------------------------------------
# Issuer (stateless)
# ---------------------------------------------------------------------------


class ChallengeIssuer:
    """Issues and verifies challenge tags with the server key K. Holds no per-challenge state."""

    def __init__(self, key: bytes, lifetime: float, rng: Optional[random.Random] = None) -> None:
        if not key:
            raise ValueError("server key must be non-empty")
        if lifetime <= 0:
            raise ValueError("lifetime must be positive")
        self._key = bytes(key)
        self.lifetime = float(lifetime)
        self._rng = rng
        self._rng_lock = threading.Lock()

    def _new_id(self) -> bytes:
        if self._rng is None:
            return secrets.token_bytes(CHALLENGE_ID_BYTES)
        with self._rng_lock:
            return self._rng.getrandbits(8 * CHALLENGE_ID_BYTES).to_bytes(CHALLENGE_ID_BYTES, "big")

    def issue(self, client_id: str, issued_diff: int, now: float) -> Challenge:
        issue_time = quantize_time(now)
        expiry = quantize_time(issue_time + self.lifetime)
        cid = self._new_id()
        tag = compute_challenge_tag(self._key, cid, client_id, issued_diff, issue_time, expiry)
        return Challenge(cid, client_id, issued_diff, issue_time, expiry, tag)

    def verify_tag(self, challenge: Challenge) -> bool:
        """Recompute the tag and compare in constant time (step 1)."""
        try:
            expected = compute_challenge_tag(
                self._key,
                challenge.id,
                challenge.client_id,
                challenge.issued_diff,
                challenge.issue_time,
                challenge.expiry,
            )
            return hmac.compare_digest(expected, bytes(challenge.tag))
        except (ValueError, TypeError, AttributeError, struct.error):
            return False


# ---------------------------------------------------------------------------
# Identity registry
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClientRecord:
    client_id: str
    secret: bytes
    service_class: int = 1
    is_attacker: bool = False  # simulation label only; the server never reads it


class ClientRegistry:
    """Registered clients: id, secret key and service class (section 3).

    This is an identity assumption, not Sybil resistance.
    """

    def __init__(self, rng: Optional[random.Random] = None) -> None:
        self._clients: Dict[str, ClientRecord] = {}
        self._lock = threading.Lock()
        self._rng = rng

    def register(
        self,
        client_id: str,
        secret: Optional[bytes] = None,
        service_class: int = 1,
        is_attacker: bool = False,
    ) -> ClientRecord:
        if not isinstance(client_id, str) or not client_id:
            raise ValueError("client_id must be a non-empty string")
        if service_class not in (1, 2):
            raise ValueError("service class must be 1 or 2")
        with self._lock:
            if client_id in self._clients:
                raise ValueError(f"client {client_id!r} already registered")
            if secret is None:
                if self._rng is None:
                    secret = secrets.token_bytes(SECRET_BYTES)
                else:
                    secret = self._rng.getrandbits(8 * SECRET_BYTES).to_bytes(SECRET_BYTES, "big")
            record = ClientRecord(client_id, bytes(secret), service_class, is_attacker)
            self._clients[client_id] = record
        return record

    def get(self, client_id: str) -> Optional[ClientRecord]:
        with self._lock:
            return self._clients.get(client_id)

    def verify_auth_tag(self, submission: Submission) -> bool:
        """True if the auth tag matches the submitter's registered secret."""
        record = self.get(submission.submitter_id)
        if record is None:
            return False
        try:
            expected = compute_auth_tag(record.secret, submission.challenge.id, submission.nonce)
            return hmac.compare_digest(expected, bytes(submission.auth_tag))
        except (ValueError, TypeError, struct.error):
            return False

    def __contains__(self, client_id: object) -> bool:
        with self._lock:
            return client_id in self._clients

    def __len__(self) -> int:
        with self._lock:
            return len(self._clients)

    def __iter__(self) -> Iterator[ClientRecord]:
        with self._lock:
            return iter(list(self._clients.values()))

    def ids(self) -> List[str]:
        with self._lock:
            return list(self._clients)
