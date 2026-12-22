"""Run one seeded simulation and write its event CSV.

    python scripts/run_simulation.py --policy P8 --seed 1
    python scripts/run_simulation.py --policy P7 --attacker flip --transitions 2 --out flip.csv
    python scripts/run_simulation.py --policy P2 --solve-mode real --n-legit 5

Prints the run metrics and the post-run audit (invariants I1 to I8).
"""

import argparse
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from atdac.experiments import audit_run, run_metrics  # noqa: E402
from atdac.protocol import Config  # noqa: E402
from atdac.simulation import ALL_POLICIES, Scenario, run_simulation  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy", default="P8", choices=ALL_POLICIES)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--solve-mode", default="sampled", choices=("sampled", "real"))
    ap.add_argument("--attacker", default="precompute", choices=("none", "precompute", "flip"))
    ap.add_argument("--transitions", type=int, default=None, help="number of rises (flip default 2)")
    ap.add_argument("--high", type=int, default=12)
    ap.add_argument("--identities", type=int, default=1)
    ap.add_argument("--n-legit", type=int, default=20)
    ap.add_argument("--profile", default="mix", choices=("mix", "slow", "medium", "fast"))
    ap.add_argument("--debt-mode", default="peak", choices=("peak", "submission"))
    ap.add_argument("--reset-mode", default="epoch", choices=("epoch", "transition"))
    ap.add_argument("--submit-on-fall", action="store_true")
    ap.add_argument("--out", default=None, help="event CSV path (default: experiments/results/single_<policy>_<seed>.csv)")
    args = ap.parse_args()

    transitions = args.transitions or (2 if args.attacker == "flip" else 1)
    sc = Scenario(
        name=args.attacker if transitions <= 2 else f"repeat{transitions}",
        attacker=args.attacker,
        transitions=transitions,
        high=args.high,
        identities=args.identities,
        n_legit=args.n_legit,
        client_profile=args.profile,
        submit_on_fall=args.submit_on_fall,
    )
    cfg = Config(solve_mode=args.solve_mode, debt_mode=args.debt_mode, reset_mode=args.reset_mode)
    result = run_simulation(args.policy, cfg, sc, args.seed)
    violations = audit_run(result)
    out = args.out or os.path.join(ROOT, "experiments", "results", f"single_{args.policy}_{args.seed}.csv")
    result.engine.write_csv(out)
    for k, v in run_metrics(result, violations).items():
        print(f"{k:28s} {v}")
    print("audit:", "clean" if not violations else violations)
    print("events:", out)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
