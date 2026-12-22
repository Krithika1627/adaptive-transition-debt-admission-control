"""Experiment runner: default setting plus one-factor sweeps, many seeds, audited.

A *plan* (JSON, see ``experiments/configs/``) holds the base :class:`Config`
overrides, the base :class:`Scenario`, the number of seeds and a list of
sweeps. Each sweep has a list of policies and a list of settings; a setting
overrides fields of the base config and/or scenario. Every
(sweep, setting, policy) group runs the same seeds (``base_seed + i``), so
policies are compared on identical workloads.

Outputs in ``out_dir``:

* ``runs.csv``: one row per run, identifying columns plus :data:`METRICS`;
* ``summary.csv``: per (sweep, setting, policy, metric): n, mean, median,
  p95 and the 95% interval;
* ``audit.csv``: every invariant violation found by the post-run audit
  (header only when all runs are clean) and ``audit_summary.json``;
* ``events/<sweep>/<setting>__<policy>.csv.gz``: the event rows of every run
  (gzip-compressed CSV, same columns and encoding as ``write_events``);
* ``plan.json``: the resolved plan that produced the results.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import os
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from ..metrics.collector import EVENT_FIELDS, make_event_row
from ..metrics.reporting import _decode_value, _encode_value, summarize
from ..protocol.config import Config
from ..simulation.scenarios import ALL_POLICIES, Scenario, run_simulation
from .audit import INVARIANTS, audit_run
from .metrics import METRICS, run_metrics

RUN_KEYS = ("sweep", "setting", "policy", "scenario", "seed", "solve_mode")
SUMMARY_FIELDS = ("sweep", "setting", "policy", "metric", "n", "mean", "median", "p95", "ci95_low", "ci95_high")
AUDIT_FIELDS = ("sweep", "setting", "policy", "seed", "invariant", "message")


@dataclass(frozen=True)
class Task:
    sweep: str
    setting: str
    policy: str
    config: Dict[str, Any]
    scenario: Dict[str, Any]
    seeds: Tuple[int, ...]
    events_path: Optional[str]


# ---------------------------------------------------------------------------
# Plans
# ---------------------------------------------------------------------------


def load_plan(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def expand_plan(
    plan: Mapping[str, Any],
    out_dir: Optional[str],
    *,
    sweeps: Optional[Sequence[str]] = None,
    seeds: Optional[int] = None,
    write_event_files: bool = True,
) -> List[Task]:
    """Turn a plan into one task per (sweep, setting, policy)."""
    n_seeds = int(seeds if seeds is not None else plan.get("seeds", 30))
    base_seed = int(plan.get("base_seed", 1000))
    seed_list = tuple(base_seed + i for i in range(n_seeds))
    base_cfg = dict(plan.get("config", {}))
    base_sc = dict(plan.get("scenario", {}))
    tasks: List[Task] = []
    known = {s["name"] for s in plan["sweeps"]}
    if sweeps:
        missing = set(sweeps) - known
        if missing:
            raise ValueError(f"unknown sweeps {sorted(missing)}; plan has {sorted(known)}")
    for sweep in plan["sweeps"]:
        if sweeps and sweep["name"] not in sweeps:
            continue
        policies = sweep.get("policies", "all")
        if policies == "all":
            policies = list(ALL_POLICIES)
        for setting in sweep["settings"]:
            cfg = {**base_cfg, **setting.get("config", {})}
            sc = {**base_sc, **setting.get("scenario", {})}
            Config.from_dict(cfg)  # validate early
            Scenario.from_dict(sc)
            for policy in policies:
                path = None
                if write_event_files and out_dir:
                    path = os.path.join(out_dir, "events", sweep["name"], f"{setting['label']}__{policy}.csv.gz")
                tasks.append(Task(sweep["name"], setting["label"], policy, cfg, sc, seed_list, path))
    return tasks


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------


def write_events_gz(path: str, rows: Iterable[Mapping[str, Any]]) -> None:
    """Like :func:`atdac.metrics.write_events`, gzip-compressed."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    # mtime=0 keeps the compressed bytes identical for identical rows.
    with gzip.GzipFile(path, "wb", mtime=0) as gz, io.TextIOWrapper(gz, encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(EVENT_FIELDS)
        for r in rows:
            row = make_event_row(**r)
            w.writerow([_encode_value(k, row[k]) for k in EVENT_FIELDS])


def read_events_any(path: str) -> List[Dict[str, Any]]:
    """Read an event CSV written by ``write_events`` or :func:`write_events_gz`."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if tuple(reader.fieldnames or ()) != EVENT_FIELDS:
            raise ValueError(f"unexpected CSV header in {path}")
        return [{k: _decode_value(k, raw[k]) for k in EVENT_FIELDS} for raw in reader]


def run_task(task: Task) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Run every seed of one task. Returns (runs rows, audit rows)."""
    cfg = Config.from_dict(task.config)
    sc = Scenario.from_dict(task.scenario)
    runs: List[Dict[str, Any]] = []
    audits: List[Dict[str, Any]] = []
    events: List[Dict[str, Any]] = []
    for seed in task.seeds:
        result = run_simulation(task.policy, cfg, sc, seed, check_invariants=True)
        violations = audit_run(result)
        row = {
            "sweep": task.sweep,
            "setting": task.setting,
            "policy": task.policy,
            "scenario": sc.name,
            "seed": seed,
            "solve_mode": cfg.solve_mode,
        }
        row.update(run_metrics(result, violations))
        runs.append(row)
        for msg in violations:
            audits.append(
                {
                    "sweep": task.sweep,
                    "setting": task.setting,
                    "policy": task.policy,
                    "seed": seed,
                    "invariant": msg.split(":", 1)[0],
                    "message": msg,
                }
            )
        if task.events_path:
            events.extend(result.rows)
    if task.events_path:
        write_events_gz(task.events_path, events)
    return runs, audits


def _write_csv(path: str, fields: Sequence[str], rows: Iterable[Mapping[str, Any]]) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(fields)
        for r in rows:
            w.writerow(["" if r.get(k) is None else r.get(k) for k in fields])


def summarize_runs(runs: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[Tuple[str, str, str], List[Mapping[str, Any]]] = {}
    for r in runs:
        groups.setdefault((r["sweep"], r["setting"], r["policy"]), []).append(r)
    out: List[Dict[str, Any]] = []
    for (sweep, setting, policy), rows in groups.items():
        for m in METRICS:
            s = summarize(r[m] for r in rows)
            out.append({"sweep": sweep, "setting": setting, "policy": policy, "metric": m, **s})
    return out


def run_plan(
    plan: Mapping[str, Any],
    out_dir: str,
    *,
    sweeps: Optional[Sequence[str]] = None,
    seeds: Optional[int] = None,
    jobs: int = 1,
    write_event_files: bool = True,
    log=print,
) -> Dict[str, Any]:
    """Run a plan, write every output file and return the audit summary."""
    tasks = expand_plan(plan, out_dir, sweeps=sweeps, seeds=seeds, write_event_files=write_event_files)
    os.makedirs(out_dir, exist_ok=True)
    started = time.time()
    runs: List[Dict[str, Any]] = []
    audits: List[Dict[str, Any]] = []
    if jobs > 1 and len(tasks) > 1:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            for i, (r, a) in enumerate(pool.map(run_task, tasks, chunksize=1)):
                runs.extend(r)
                audits.extend(a)
                _progress(log, i + 1, len(tasks), tasks[i], started)
    else:
        for i, task in enumerate(tasks):
            r, a = run_task(task)
            runs.extend(r)
            audits.extend(a)
            _progress(log, i + 1, len(tasks), task, started)

    _write_csv(os.path.join(out_dir, "runs.csv"), RUN_KEYS + METRICS, runs)
    _write_csv(os.path.join(out_dir, "summary.csv"), SUMMARY_FIELDS, summarize_runs(runs))
    _write_csv(os.path.join(out_dir, "audit.csv"), AUDIT_FIELDS, audits)
    counts = {inv: 0 for inv in INVARIANTS}
    for a in audits:
        counts[a["invariant"]] = counts.get(a["invariant"], 0) + 1
    summary = {
        "runs": len(runs),
        "runs_with_violations": len({(a["sweep"], a["setting"], a["policy"], a["seed"]) for a in audits}),
        "violations_by_invariant": counts,
        "seconds": round(time.time() - started, 1),
    }
    with open(os.path.join(out_dir, "audit_summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    resolved = dict(plan)
    if seeds is not None:
        resolved["seeds"] = seeds
    if sweeps:
        resolved["sweeps"] = [s for s in plan["sweeps"] if s["name"] in sweeps]
    with open(os.path.join(out_dir, "plan.json"), "w", encoding="utf-8") as fh:
        json.dump(resolved, fh, indent=2)
    return summary


def _progress(log, done: int, total: int, task: Task, started: float) -> None:
    if log is not None:
        log(f"[{done}/{total}] {task.sweep}/{task.setting}/{task.policy} ({time.time() - started:.0f}s)")


def read_runs(path: str) -> List[Dict[str, Any]]:
    """Read runs.csv back with numeric columns as float (empty -> None)."""
    out: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8", newline="") as fh:
        for raw in csv.DictReader(fh):
            row: Dict[str, Any] = {}
            for k, v in raw.items():
                if k in ("sweep", "setting", "policy", "scenario", "solve_mode"):
                    row[k] = v
                elif v == "":
                    row[k] = None
                else:
                    row[k] = float(v)
            out.append(row)
    return out


def read_summary(path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8", newline="") as fh:
        for raw in csv.DictReader(fh):
            row: Dict[str, Any] = {}
            for k, v in raw.items():
                if k in ("sweep", "setting", "policy", "metric"):
                    row[k] = v
                else:
                    row[k] = None if v == "" else float(v)
            out.append(row)
    return out
