# Part 3 API: simulator, attackers, P7, experiments and analysis

This document covers the Part 3 handoff (DESIGN.md sections 10 to 13): the seeded simulator, legitimate clients, both attackers and the identity study, P7 adaptive allocation, the experiment runner with its post-run audit, and the figures and tables.

```bash
python scripts/run_all_tests.py                 # all tests (Parts 1-3)
python scripts/run_experiments.py               # full plan: 6,030 audited runs, about 1 minute with --jobs 12
python scripts/make_figures.py                  # figures -> report/figures, tables -> docs/experiment_results.md
python scripts/run_simulation.py --policy P7 --attacker flip   # one run, event CSV + metrics + audit
```

See also [part1_protocol_api.md](part1_protocol_api.md), [part2_api.md](part2_api.md) and [experiment_results.md](experiment_results.md).

## One run

```python
from atdac.protocol import Config
from atdac.simulation import Scenario, run_simulation
from atdac.experiments import audit_run, run_metrics

cfg = Config(solve_mode="sampled")                       # protocol + accounting parameters
sc = Scenario(name="flip", attacker="flip", transitions=2)  # workload + attack
r = run_simulation("P7", cfg, sc, seed=1)                # RunResult
r.rows                    # event rows (DESIGN.md section 4), one per submission
r.requests                # legitimate requests with outcome and latency
r.engine.write_csv(path)  # identical bytes for the same seed
audit_run(r)              # [] when I1 to I8 and the security probes hold
run_metrics(r, [])        # one runs.csv row
```

Policy labels: `P1` to `P8` plus `P7k0` (P7 with kappa = 0, redistribution without restriction). `BUDGET_POLICIES = {"P7", "P7k0", "P8"}`.

## Modules

| Module | Main names | Notes |
| --- | --- | --- |
| `simulation/engine.py` | `Engine`, `EventQueue`, `InvariantTrace`, `derive_rng` | Heap of `(time, seq)` events on the verifier's `VirtualClock`. Ties run in scheduling order. Nothing sleeps. `derive_rng(seed, name)` gives each stream (`server`, `registry`, `attacker`, `solve:<id>`, `wait:<id>`) its own generator. `Engine.submit` runs the pipeline and writes the event row. With `check_invariants=True` it snapshots the server around every rejected submission (I7) and every difficulty change (I5), and records each stale admission with the debt charged and the cap in force (I1, I2, I4). It samples the peak `Verifier.memory()` at every prune (once per second). |
| `simulation/clients.py` | `LegitClient`, `Request`, `HASH_RATES`, `assign_profiles`, `sample_solve_time`, `prob_already_qualifies`, `sample_best_zeros` | Closed loop: wait Exp(5 s), request, solve, submit. Retries with a fresh challenge on non-security rejections: at most 3 retries, within 60 s. On `insufficient_work` the client keeps the challenge and keeps solving towards `r` (P6 continuation). Each network hop adds 0.05 s. |
| `simulation/attackers.py` | `PrecomputationAttacker`, `FlipAttacker`, `solve_within_budget` | Both use a fixed hash budget (`H_a`) and solve sequentially, round-robin over `m` registered identities, only while the announced difficulty is low. They pipeline requests, so only the first request of a window pays the network delay. A solve that would cross the budget spends what is left and yields no proof. The precomputation attacker submits everything at the first rise + 1 s. The flip attacker paces its budget evenly over the low windows, submits at each rise + 1 s (and each fall + 1 s with `submit_on_fall`), and keeps proofs rejected for a policy reason for the next window. Optional probes replay one admitted proof and submit one tampered challenge. |
| `simulation/scenarios.py` | `Scenario`, `run_simulation`, `RunResult`, `POLICIES` | `Scenario.schedule()` rises from `low` to `high` at `rise_time + 16 i` and falls back 8 s after each rise except the last. `transitions = 2` is the flip schedule of section 11 (20 → 12, 28 → 10, 36 → 12). Legitimate arrivals stop at `config.run_length`; the engine then drains, so every request has an outcome. `RunResult.run_length` is the last event time, and it is the `T` used for I1. |
| `policies/p7_adaptive.py` | `P7Adaptive`, `allocate_caps`, `pool_size`, `pressure`, `client_weight`, `Allocation`, `EpochSignals` | Section 10 exactly. A subclass of `P8StaticCaps` that overrides only `cap_hashes`. See "P7 design notes" below. |
| `experiments/runner.py` | `run_plan`, `expand_plan`, `run_task`, `load_plan`, `read_runs`, `read_summary`, `read_events_any`, `write_events_gz` | Plans are JSON files in `experiments/configs/`: `experiments.json` (full, 30 seeds) and `smoke.json` (2 seeds, under 10 s). Every (sweep, setting, policy) runs the same seeds, `base_seed + i`. |
| `experiments/audit.py` | `audit_run`, `INVARIANTS` | I1 (charged debt ≤ Q + ρT, P7/P8 in epoch mode), I2, I3 (P7: Σ M_k ≤ B(e) ≤ B_max and 0 ≤ M_k ≤ Q for every epoch), I4, I5, I6, I7, I8, plus `SEC` (no probe accepted). |
| `experiments/metrics.py` | `run_metrics`, `METRICS` | Every section 12 metric per run. Legitimate success is counted per request. Capture uses debt for P7/P8 and counts for P4/P5. Fairness is Jain over each legitimate client's request success, plus Jain over the caps allocated to legitimate clients (P7/P8). Also reports `legit_stale_rejected` and `legit_wasted_hashes`. |
| `analysis/figures.py`, `analysis/tables.py` | `make_figures`, `make_tables`, `Summary` | Read only `summary.csv` / `audit_summary.json` / `plan.json`. |

## Output files (`experiments/results/`)

| File | Contents |
| --- | --- |
| `runs.csv` | `sweep, setting, policy, scenario, seed, solve_mode` + `METRICS`, one row per run |
| `summary.csv` | `sweep, setting, policy, metric, n, mean, median, p95, ci95_low, ci95_high` |
| `audit.csv`, `audit_summary.json` | every violation (header only when clean) and counts per invariant |
| `events/<sweep>/<setting>__<policy>.csv.gz` | every event row of every seed: the 17 `EVENT_FIELDS`, the same encoding as `write_events`, gzip-compressed (about 80 MB in total, git-ignored) |
| `plan.json` | the resolved plan |

The existing `.gitignore` already ignores `experiments/results/*.csv`. I added `experiments/results/events/`. The figures in `report/figures/` and the tables in `docs/experiment_results.md` are the committed artefacts, and running the two scripts again regenerates everything.

## Change to Part 1 code

`Verifier.submit` now calls `policy.observe(decision, submission)` with every final decision, accepted or not. `Policy.observe` is a no-op by default, so P1 to P6 and P8 are unaffected and every existing test still passes. P7 needs it because its section 10 signals (A = stale submissions / all submissions, and s_k, which counts `budget_insufficient` / `cap_exceeded` rejections) depend on rejected submissions, and those never reach `commit`.

## P7 design notes

- **Read-only decide.** The controller state for epoch e (h_k, s_k, caps) is a pure function of the observations of epochs < e. `cap_hashes` computes it without storing anything. It is materialized only in `apply`, under the global lock, when a stale proof is admitted.
- **I7.** A rejected submission never changes `snapshot()`: budget, ledger and the materialized controller. This holds at epoch boundaries too, and the engine checks it on every rejected submission. The observation counters that `observe` updates are telemetry for the next epoch's caps. `signals_snapshot()` reports them, and they are deliberately not part of the admission state.
- **I4.** Caps depend only on finished epochs, so they cannot change inside an epoch.
- **Epoch 0.** The equal split M_k = f·Q, as in P8, so in epoch 0 the sum equals B_max.
- **Late registration.** A client registered after an epoch's caps were computed has cap 0 until the next epoch. The simulator registers everyone up front.
- **Equivalence.** With beta = gamma = kappa = 0 and every c_k = 1, P7's decisions equal P8's. This is tested on a scripted multi-epoch run and on full simulated flip runs, where the event rows match row for row.

## Modelling choices to know about

- **Announcement delay.** Challenges are issued at the difficulty in force 0.1 s ago (`Engine.announced_difficulty`). A challenge issued just after a rise therefore carries the old difficulty. This is the realistic way legitimate clients end up holding stale work.
- **Attacker hash rate.** The design does not specify it. The default is 16,000 hashes per second (`Scenario.attacker_rate`), so the budget, not the window, is the binding limit. Expected proofs are H_a / 2^10 ≈ 156; the measured mean over 200 seeds is 157.7.
- **Flip pacing.** Without pacing, the flip attacker would spend its whole budget before the first rise and have nothing new for later windows.
- **Debt in the CSV.** Following the Part 2 convention, `debt_units` in event rows is the discount granted, `granted_discount_units(issued, peak, r)`. The debt actually charged under the configured mode comes from the engine trace, and the I1 audit uses it. They differ only in `debt_mode="submission"`, and that difference is the RQ4 finding.

## Tests (DESIGN.md section 13, Part 3)

| Module | File |
| --- | --- |
| engine (same seed gives identical CSV, sampled and real mode; time ordering; no sleeping; every request resolves) | `tests/test_simulation.py` |
| clients (solve-time mean within 5% of 2^d/rate; P(10 → 12) = 0.25 ± 0.01; 1,000 attempts at d = 12 qualify with 0.217 ± 0.01; P6 continuation; retry rules) | `tests/test_simulation.py` |
| attackers (budget never exceeded, sampled and real; mean proofs within 5% of H_a/2^10 over 200 seeds; flip windows; identities; probes rejected) | `tests/test_simulation.py` |
| P7 (P8 equivalence; 1,000 random inputs for I3; pool never rises with pressure; I2/I4/I7/I8; adaptation behaviour) | `tests/test_p7.py` |
| experiments (smoke run under a minute; every row has every field; clean audit; audit catches injected I1/I2/I6/SEC violations; plan coverage) and analysis (figures and tables regenerate from the CSVs) | `tests/test_experiments.py` |
