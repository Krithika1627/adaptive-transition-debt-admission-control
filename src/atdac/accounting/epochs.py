"""Fixed-duration accounting epochs (DESIGN.md sections 2 and 9).

Epoch index is ``floor(t / epoch_len_s)``. All times are virtual seconds.
"""

from __future__ import annotations

import math
import threading
from typing import Optional


class EpochManager:
    """Tracks monotonic fixed-length accounting epochs."""

    def __init__(self, epoch_len_s: float, lock: Optional[threading.RLock] = None) -> None:
        if epoch_len_s <= 0:
            raise ValueError("epoch_len_s must be positive")
        self.epoch_len_s = float(epoch_len_s)
        self._lock = lock if lock is not None else threading.RLock()
        self._last_time: Optional[float] = None
        self._current_index: int = 0

    def index(self, t: float) -> int:
        """Return ``floor(t / epoch_len_s)``."""
        t = float(t)
        if t < 0:
            raise ValueError("time must be non-negative")
        return int(math.floor(t / self.epoch_len_s))

    def advance(self, t: float) -> bool:
        """Advance to virtual time ``t`` and return True iff a new epoch started."""
        t = float(t)
        if t < 0:
            raise ValueError("time must be non-negative")
        with self._lock:
            if self._last_time is not None and t < self._last_time:
                raise ValueError(f"cannot move epoch time backwards ({t} < {self._last_time})")
            self._last_time = t
            new_index = self.index(t)
            if new_index > self._current_index:
                self._current_index = new_index
                return True
            return False

    def epoch_start(self, index: int) -> float:
        """Return the virtual start time of epoch ``index``."""
        if not isinstance(index, int) or isinstance(index, bool) or index < 0:
            raise ValueError("epoch index must be a non-negative integer")
        return float(index) * self.epoch_len_s
