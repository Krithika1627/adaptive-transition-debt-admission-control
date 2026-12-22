# A-TDAC: Adaptive Transition-Debt Admission Control

A-TDAC evaluates admission-control policies for stale client-puzzle proofs during adaptive difficulty changes.

## Overview

Client puzzles require clients to perform computational work before accessing a protected service. When server load increases, the server may raise puzzle difficulty. However, clients may still possess valid puzzles issued at an earlier, lower difficulty.

A-TDAC studies how accepting these stale proofs can give clients a computational advantage and evaluates policies that control this advantage.

The project uses SHA-256 puzzles, where difficulty is defined by the required number of leading zero bits in the hash.

## Research Questions

- How large is the stale-work discount for different difficulty gaps?
- How do policies P1–P8 balance legitimate-client success and attacker admissions?
- Does a persistent budget prevent repeated difficulty transitions from creating fresh admission capacity?
- Does peak-based debt prevent difficulty-flip evasion?
- How does adaptive allocation (P7) compare with static caps (P8)?
- How does verification-time difficulty checking (P6) compare?
- What are the verification and memory overheads?

## Policies

The project evaluates eight admission policies:

| Policy | Description |
|---|---|
| P1 | Reject all stale proofs |
| P2 | Accept stale proofs until expiry |
| P3 | Accept stale proofs within a grace period |
| P4 | P3 with a global count quota |
| P5 | P3 with per-client count quotas |
| P6 | Require the current difficulty at verification time |
| P7 | Debt-based admission with adaptive per-client caps |
| P8 | Debt-based admission with static per-client caps and a shared global budget |

## Technology

- Python 3
- SHA-256 and HMAC-SHA256
- Python standard library
- Matplotlib for experiment visualisation
- unittest for testing

## Project Structure

```text
src/atdac/
    protocol/       Puzzle creation, authentication and verification
    accounting/     Debt, budget, ledger and epoch management
    policies/       Admission-control policies P1–P8
    simulation/     Client, attacker and simulation logic
    metrics/        Metrics collection and reporting

tests/              Unit, invariant and integration tests
experiments/        Experiment configurations, scripts and results
docs/               Research background and implementation notes
report/             Figures and final report
scripts/            Test and simulation entry points
```

## Setup

Clone the repository:

```bash
git clone https://github.com/Krithika1627/adaptive-transition-debt-admission-control.git
cd adaptive-transition-debt-admission-control
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
# or, on any OS without setting PYTHONPATH:
python scripts/run_all_tests.py
```

Part 1 demo (a replay failing, and a stale proof accepted by P2 but rejected by P1):

```bash
python scripts/demo_part1.py
```

Experiments and figures (Part 3):

```bash
python scripts/run_experiments.py      # every sweep, 30 seeds, audited; --jobs N to parallelise
python scripts/make_figures.py         # regenerate report/figures and docs/experiment_results.md
python scripts/run_simulation.py --policy P7 --attacker flip   # a single run
```

## Project Status

Currently under development. The implementation and experiments follow the design specification in [DESIGN.md](DESIGN.md).

- Part 1 (protocol and security): done. Config, clock, puzzle (real and sampled solving), challenge tags and identity, difficulty log, replay store, verifier and policies P1 to P3, with tests. See [docs/part1_protocol_api.md](docs/part1_protocol_api.md) for the API.
- Part 2 (accounting, policies P4–P6 and P8, metrics): done. Debt helpers, pure-read global budget, epoch-aware client ledger, atomic combined spend, policies P4, P5, P6 and P8, golden policy matrix ([docs/golden_policy_matrix.md](docs/golden_policy_matrix.md)), invariants I1, I2 and I4–I8, and the metrics/CSV/audit library. Run all tests with `python3 scripts/run_all_tests.py`. See [docs/part2_api.md](docs/part2_api.md) for the API.
- Part 3 (simulation, P7 adaptive allocation, experiments and analysis): done. Seeded event simulator, legitimate clients (with P6 continuation), precomputation, flip and multi-identity attackers, P7 adaptive allocation, the experiment runner (default setting plus one-factor sweeps, 30 seeds, 6,030 runs) with a post-run audit of I1 to I8 on every run (all clean), figures in [report/figures](report/figures), result tables in [docs/experiment_results.md](docs/experiment_results.md) and the report draft in [report/paper/report.md](report/paper/report.md). See [docs/part3_api.md](docs/part3_api.md) for the API.

## Reference

Noureddine et al., DSN 2019 — the base paper motivating this project. A-TDAC is a simplified Python simulation and does not reproduce the original kernel-level implementation.

