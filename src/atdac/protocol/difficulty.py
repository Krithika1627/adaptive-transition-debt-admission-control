"""Difficulty log d(t) with peak queries and safe pruning (sections 2 and 7)."""

from __future__ import annotations

import bisect
import threading
from typing import List, Optional, Tuple

from .config import LOG_ENTRY_BYTES, MAX_DIFFICULTY


class DifficultyLog:
    """Piecewise-constant difficulty function recorded as timestamped changes.

    API (section 7): ``set(t, d)``, ``current(t)``, ``peak(t0, t1)``,
    ``first_rise_time(t_issue, d_issued)``, ``prune(now)``.

    The log may share the server's global lock so that difficulty updates and
    proof commits are serialized (section 6, commit rule 1).
    """

    def __init__(
        self,
        initial_difficulty: int,
        start_time: float = 0.0,
        max_lifetime: float = 30.0,
        lock: Optional[threading.RLock] = None,
    ) -> None:
        self._check(initial_difficulty)
        if max_lifetime <= 0:
            raise ValueError("max_lifetime must be positive")
        self.max_lifetime = float(max_lifetime)
        self._lock = lock if lock is not None else threading.RLock()
        self._times: List[float] = [float(start_time)]
        self._diffs: List[int] = [initial_difficulty]

    @staticmethod
    def _check(d: int) -> None:
        if not isinstance(d, int) or not (0 <= d <= MAX_DIFFICULTY):
            raise ValueError(f"difficulty must be an int in [0, {MAX_DIFFICULTY}]")

    # ------------------------------------------------------------------
    def set(self, t: float, d: int) -> bool:
        """Record that difficulty becomes ``d`` at time ``t``.

        Times must be non-decreasing. Returns True if the log changed (setting
        the difficulty already in force is a no-op).
        """
        self._check(d)
        t = float(t)
        with self._lock:
            last_t = self._times[-1]
            if t < last_t:
                raise ValueError(f"difficulty changes must be time-ordered ({t} < {last_t})")
            if t == last_t:
                if self._diffs[-1] == d:
                    return False
                if len(self._diffs) >= 2 and self._diffs[-2] == d:
                    # The new value equals the one before: drop the zero-length step.
                    self._times.pop()
                    self._diffs.pop()
                else:
                    self._diffs[-1] = d
                return True
            if self._diffs[-1] == d:
                return False
            self._times.append(t)
            self._diffs.append(d)
            return True

    def _index_at(self, t: float) -> int:
        """Index of the entry in force at t (the earliest entry for older times)."""
        i = bisect.bisect_right(self._times, t) - 1
        return max(i, 0)

    def current(self, t: float) -> int:
        """d(t)."""
        with self._lock:
            return self._diffs[self._index_at(t)]

    def peak(self, t0: float, t1: float) -> int:
        """max d(t) over [t0, t1]: the value in force at t0 and every change in (t0, t1]."""
        if t1 < t0:
            raise ValueError("peak interval must satisfy t0 <= t1")
        with self._lock:
            i0 = self._index_at(t0)
            i1 = bisect.bisect_right(self._times, t1)  # entries with time <= t1
            best = self._diffs[i0]
            for j in range(i0 + 1, i1):
                if self._diffs[j] > best:
                    best = self._diffs[j]
            return best

    def first_rise_time(self, t_issue: float, d_issued: int) -> Optional[float]:
        """Earliest t >= t_issue with d(t) > d_issued, or None if there is none."""
        with self._lock:
            i0 = self._index_at(t_issue)
            if self._diffs[i0] > d_issued:
                return float(t_issue)
            for j in range(i0 + 1, len(self._times)):
                if self._diffs[j] > d_issued:
                    return self._times[j]
            return None

    def prune(self, now: float) -> int:
        """Drop entries no live challenge can need. Returns the number removed.

        Keeps every entry with time >= now - L and the latest entry before
        now - L, where L is the maximum challenge lifetime.
        """
        cutoff = now - self.max_lifetime
        with self._lock:
            # k = index of the latest entry with time < cutoff; drop everything before it.
            k = bisect.bisect_left(self._times, cutoff) - 1
            if k <= 0:
                return 0
            del self._times[:k]
            del self._diffs[:k]
            return k

    # ------------------------------------------------------------------
    def entries(self) -> List[Tuple[float, int]]:
        with self._lock:
            return list(zip(self._times, self._diffs))

    def __len__(self) -> int:
        with self._lock:
            return len(self._times)

    def memory_bytes(self) -> int:
        return len(self) * LOG_ENTRY_BYTES


def is_stale(issued_diff: int, peak: int) -> bool:
    """The single stale definition: peak(issue_time, submit_time) > issued_diff."""
    return peak > issued_diff


def debt_hashes(issued_diff: int, peak: int, d_now: int, mode: str = "peak") -> int:
    """Debt of a proof in hashes (section 2).

    * peak mode: 2^peak - 2^issued if stale, else 0;
    * submission-time mode: max(0, 2^d_now - 2^issued).
    """
    if mode == "peak":
        return (1 << peak) - (1 << issued_diff) if peak > issued_diff else 0
    if mode == "submission":
        return max(0, (1 << d_now) - (1 << issued_diff))
    raise ValueError(f"unknown debt mode: {mode!r}")
