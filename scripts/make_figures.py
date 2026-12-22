"""Regenerate every figure and the results tables from the experiment CSVs.

    python scripts/make_figures.py                       # experiments/results -> report/figures, docs/experiment_results.md
    python scripts/make_figures.py --results DIR --figures DIR --tables FILE
"""

import argparse
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from atdac.analysis import make_figures, make_tables  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default=os.path.join(ROOT, "experiments", "results"))
    ap.add_argument("--figures", default=os.path.join(ROOT, "report", "figures"))
    ap.add_argument("--tables", default=os.path.join(ROOT, "docs", "experiment_results.md"))
    args = ap.parse_args()
    if not os.path.exists(os.path.join(args.results, "summary.csv")):
        print(f"no summary.csv in {args.results}; run scripts/run_experiments.py first")
        return 1
    paths = make_figures(args.results, args.figures)
    rel = os.path.relpath(args.figures, os.path.dirname(os.path.abspath(args.tables))).replace(os.sep, "/")
    make_tables(args.results, args.tables, figures_rel=rel)
    for p in paths:
        print("wrote", p)
    print("wrote", args.tables)
    return 0


if __name__ == "__main__":
    sys.exit(main())
