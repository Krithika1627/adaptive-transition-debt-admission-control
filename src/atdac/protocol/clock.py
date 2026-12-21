"""Virtual clock (section 3: all time is virtual, in seconds, nothing sleeps)."""

from __future__ import annotations

import threading


class VirtualClock:
    """A monotonic virtual clock shared by the server and the simulator.

    The server assigns ``submit_time`` from this clock; client-supplied
    timestamps are never trusted.
    """

    def __init__(self, start: float = 0.0) -> None:
        if start < 0:
            raise ValueError("start time must be non-negative")
        self._now = float(start)
        self._lock = threading.Lock()

    def now(self) -> float:
        with self._lock:
            return self._now

    def advance(self, dt: float) -> float:
        """Move time forward by ``dt`` seconds and return the new time."""
        if dt < 0:
            raise ValueError("cannot move the clock backwards")
        with self._lock:
            self._now += dt
            return self._now

    def advance_to(self, t: float) -> float:
        """Move time forward to ``t`` (must not be in the past)."""
        with self._lock:
            if t < self._now:
                raise ValueError(f"cannot move the clock backwards ({t} < {self._now})")
            self._now = float(t)
            return self._now

    def __repr__(self) -> str:
        return f"VirtualClock(now={self.now()})"
