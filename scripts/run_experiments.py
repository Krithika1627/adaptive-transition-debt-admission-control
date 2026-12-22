"""Run an experiment plan with every run audited.

    python scripts/run_experiments.py                         # full plan, 30 seeds
    python scripts/run_experiments.py --plan experiments/configs/smoke.json --out experiments/results/smoke
    python scripts/run_experiments.py --sweeps default,gap --seeds 5 --jobs 4

Writes runs.csv, summary.csv, audit.csv, audit_summary.json, plan.json and
events/<sweep>/<setting>__<policy>.csv.gz into --out. Exits with status 1 if
the audit found any invariant violation.
"""

import argparse
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from atdac.experiments import load_plan, run_plan  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--plan", default=os.path.join(ROOT, "experiments", "configs", "experiments.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "experiments", "results"))
    ap.add_argument("--sweeps", default="", help="comma-separated sweep names (default: all)")
    ap.add_argument("--seeds", type=int, default=None, help="override the plan's seed count")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--no-events", action="store_true", help="skip the per-run event CSVs")
    args = ap.parse_args()

    plan = load_plan(args.plan)
    sweeps = [s for s in args.sweeps.split(",") if s] or None
    summary = run_plan(
        plan,
        args.out,
        sweeps=sweeps,
        seeds=args.seeds,
        jobs=args.jobs,
        write_event_files=not args.no_events,
    )
    print(
        f"{summary['runs']} runs in {summary['seconds']}s; "
        f"runs with violations: {summary['runs_with_violations']} {summary['violations_by_invariant']}"
    )
    print(f"results in {args.out}")
    return 1 if summary["runs_with_violations"] else 0


if __name__ == "__main__":
    sys.exit(main())
