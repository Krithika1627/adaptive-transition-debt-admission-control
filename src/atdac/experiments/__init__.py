"""Experiments layer (Part 3): plans, multi-seed runner, per-run metrics and the post-run audit."""

from .audit import INVARIANTS, audit_run
from .metrics import METRICS, run_metrics
from .runner import (
    expand_plan,
    load_plan,
    read_events_any,
    read_runs,
    read_summary,
    run_plan,
    run_task,
    summarize_runs,
    write_events_gz,
)

__all__ = [
    "INVARIANTS",
    "METRICS",
    "audit_run",
    "expand_plan",
    "load_plan",
    "read_events_any",
    "read_runs",
    "read_summary",
    "run_metrics",
    "run_plan",
    "run_task",
    "summarize_runs",
    "write_events_gz",
]
