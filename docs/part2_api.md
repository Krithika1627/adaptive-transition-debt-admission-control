# Part 2 API: accounting, policies (P4–P6, P8) and metrics

This document covers the Part 2 handoff (`DESIGN.md` sections 4, 8, 9, 12 and 13) for Part 3 (simulation, P7 adaptive allocation, experiments and analysis).

```bash
python3 scripts/run_all_tests.py   # runs all Part 1 + Part 2 tests
```

See also [part1_protocol_api.md](part1_protocol_api.md) and [golden_policy_matrix.md](golden_policy_matrix.md).

---

## 1. Building Policies (P1–P6, P8) from `Config`

Every policy takes an optional `Config` and is wired into `Verifier(PolicyCls(cfg), cfg, ...)`:

```python
import random
from atdac.protocol import Config
from atdac.protocol.verifier import Verifier
from atdac.policies import (
    P1RejectAll,
    P2Expiry,
    P3Grace,
    P4GlobalQuota,
    P5ClientQuota,
    P6CurrentDifficulty,
    P8StaticCaps,
)

cfg = Config(
    initial_difficulty=10,
    challenge_lifetime=30.0,
    grace=3.0,
    epoch_length=10.0,
    budget_units=100.0,
    replenish_rate_units=0.5,
    cap_fraction=0.5,
    count_quota=100,
    debt_mode="peak",       # "peak" or "submission"
    reset_mode="epoch",     # "epoch" or counterfactual "transition"
    solve_mode="sampled",   # "real" or "sampled"
)
v = Verifier(P8StaticCaps(cfg), cfg, rng=random.Random(seed))
```

| Policy | Class | `Config` fields used | Notes |
| --- | --- | --- | --- |
| P1 | `P1RejectAll` | *(none)* | Rejects all stale proofs (`stale_rejected`). |
| P2 | `P2Expiry` | *(none)* | Accepts stale proofs until expiry (checked in verifier step 2). |
| P3 | `P3Grace` | `grace` | Accepts stale iff `submit_time <= first_rise_time + grace`. |
| P4 | `P4GlobalQuota` | `grace`, `epoch_length`, `count_quota`, `reset_mode` | P3 + global stale count quota `Qc` per epoch (`count_quota_global`). |
| P5 | `P5ClientQuota` | `grace`, `epoch_length`, `count_quota`, `cap_fraction`, `reset_mode` | P3 + per-client stale count quota `floor(f * Qc)` per epoch (`count_quota_client`). |
| P6 | `P6CurrentDifficulty` | *(none)* | Sets `r = max(issued_diff, d_now)`; no grace, quota or budget. |
| P8 | `P8StaticCaps` | `epoch_length`, `budget_units`, `replenish_rate_units`, `cap_fraction`, `debt_mode`, `reset_mode` | Debt-based admission with static caps `M_k = f * Q` (`budget_insufficient`, `cap_exceeded`). No grace window. |

- `reset_mode="transition"` is **counterfactual only** (resets count quotas for P4/P5 or refills budget and clears ledger for P8 on every difficulty transition) for the amplification experiment.
- All policy accounting state is reported via `policy.memory_bytes()` and `policy.snapshot()` only — nothing is registered in `state.accounting`, so `Verifier.memory()` never double-counts.

---

## 2. Accounting API (`src/atdac/accounting/`) & P7 Extension Hook

### Debt (`atdac.accounting.debt`)
Wraps `atdac.protocol.difficulty.debt_hashes` and `is_stale`:
- `debt_in_hashes(issued_diff: int, peak: int, d_now: int, mode: str = "peak") -> int`
- `debt_units(issued_diff: int, peak: int, d_now: int, mode: str = "peak") -> float`
- `granted_discount_units(issued_diff: int, peak: int, required_diff: int) -> float`
- `is_stale(issued_diff: int, peak: int) -> bool` *(re-exported)*

### Global Budget (`atdac.accounting.budget`)
- `BUDGET_TOLERANCE = 1e-6`
- `GlobalBudget(max_hashes, rate_hashes_per_s=0.0, start_time=0.0, lock=None)`
  - **Pure reads** (never mutate `_available` or `_last_time`; still raise `ValueError` if `now < _last_time`):
    - `available(now: float) -> float`
    - `can_spend(amount_hashes: float, now: float) -> bool`
  - **Mutating calls:**
    - `spend(amount_hashes: float, now: float) -> bool` *(all-or-nothing; leaves snapshot untouched on failure)*
    - `reset_full(now: float) -> None` *(counterfactual only)*
  - `snapshot() -> Dict[str, float]`, `memory_bytes() -> int` (`LEDGER_ENTRY_BYTES`)

### Client Ledger (`atdac.accounting.ledger`)
- `ClientLedger(lock=None)`
  - `roll_to(epoch_index: int) -> bool` *(moves current → previous only when `epoch_index == current + 1`; clears previous to `{}` if epochs were skipped; raises `ValueError` if backwards)*
  - `spent(client_id, epoch=None) -> HashAmount`
  - `count(client_id, epoch=None) -> int`
  - `total_count(epoch=None) -> int`
  - `can_spend(client_id, amount_hashes, cap_hashes, epoch=None) -> bool`
  - `previous_spent(client_id, epoch=None) -> HashAmount` *(P7 history signal)*
  - `previous_count(client_id, epoch=None) -> int` *(P7 history signal)*
  - **Read-only epoch-aware helpers** (never roll; return `0` / `amount <= cap` when ledger epoch `< epoch_index`, current values when equal, raise `ValueError` when ledger epoch `> epoch_index`):
    - `spent_in(client_id, epoch_index) -> HashAmount`
    - `count_in(client_id, epoch_index) -> int`
    - `total_count_in(epoch_index) -> int`
    - `can_spend_in(client_id, amount_hashes, cap_hashes, epoch_index) -> bool`
  - `add(client_id, amount_hashes) -> None`
  - `reset_all() -> None` *(counterfactual only)*
  - `snapshot() -> Dict[str, Any]`, `memory_bytes() -> int`

### Epochs (`atdac.accounting.epochs`) & Atomic Combined Spend (`atdac.accounting`)
- `EpochManager(epoch_len_s: float, lock=None)` — `index(t) -> int`, `advance(t) -> bool`, `epoch_start(index) -> float`
- `spend_stale(budget, ledger, client_id, amount_hashes, cap_hashes, now) -> bool` — charges both atomically or neither under `budget._lock` then `ledger._lock`.

### Subclassing Hook for P7 (`P8StaticCaps.cap_hashes`)
P7 can subclass `P8StaticCaps` and override **only** `cap_hashes`:
```python
def cap_hashes(self, client_id: str, ctx: Context) -> float:
    return self.config.cap_fraction * self.config.budget_hashes
```
`P8StaticCaps.decide_stale()` and `apply()` read live budget and ledger state, call `cap_hashes(submission.submitter_id, ctx)` on every check/commit, defer `ledger.roll_to(ep)` until admission succeeds (preserving I7 across epoch boundaries), and skip accounting when `not decision.stale` (preserving I8).

---

## 3. Metrics & Reporting API (`src/atdac/metrics/`)

All calculators use plain loops (standard library only) and return `None` whenever a denominator is zero.

### `collector.py`
- `EVENT_FIELDS` — frozen 17-field tuple in exact CSV column order.
- `make_event_row(**fields) -> Dict[str, Any]` — raises `ValueError` on missing or unknown keys.
- `legit_success_rate(rows, total_requests=None) -> Optional[float]`
- `latency_stats(rows) -> {"mean", "median", "p95", "n"}` *(accepted legitimate rows; nearest-rank P95)*
- `stale_attacker_admissions(rows) -> int`
- `total_debt_units(rows) -> float`
- `budget_utilization(rows, budget_units, rho_units_per_s, run_length_s) -> Optional[float]`
- `attacker_capture(rows, basis="debt") -> Optional[float]` *(`basis` is `"debt"` or `"count"`)*
- `work_per_admission(rows, total_attacker_hashes=None) -> Optional[float]`
- `intended_work(d_now: int) -> int` *(`2 ** d_now`)*
- `transition_amplification(repeated_rows, single_rows) -> Optional[float]`
- `jain(values) -> Optional[float]`
- `fairness_success(rows) -> Optional[float]`
- `replay_acceptance(rows) -> int`
- `tamper_acceptance(rows, is_tampered) -> int`
- `overhead_summary(rows, memory) -> {"n", "total_ops", "mean_ops", "mem_replay", "mem_log", "mem_acct"}`
- `metric_difference(a, b, keys) -> Dict[str, Optional[float]]`

### `reporting.py`
- `write_events(path, rows) -> None` — UTF-8 CSV with header `EVENT_FIELDS`; booleans as `true`/`false`, `None` as empty string.
- `read_events(path) -> List[Dict[str, Any]]` — validates header and restores exact Python types (`bool`, `int`, `float`, `None`, `str`).
- `summarize(values) -> {"n", "mean", "median", "p95", "ci95_low", "ci95_high"}` — ignores `None`; 95% CI uses `mean ± 1.96 * sd / sqrt(n)` (collapses to `mean` when `n == 1`).
- `audit_events(rows, budget_units, rho_units_per_s, run_length_s) -> List[str]` — checks `I1` (tolerance `1e-6` units), `I6`, and `I8` (lite: accepted fresh rows have `debt_units == 0`). **Note:** the `I1` check (`total debt <= Q + rho * T`) is valid **only for the budget policies (`P7` and `P8`)**; non-budget policies (`P2`–`P5`) have no global debt budget, so their accepted stale rows would legitimately exceed `Q + rho * T`.

---

## 4. Building an Event Row from `Verifier.submit`

```python
d = verifier.submit(sub)
ch = sub.challenge
ctx = d.context  # None only for early pre-step-5 rejections (steps 1-4)
row = make_event_row(
    # From Verifier / Decision / Challenge:
    time=d.submit_time,
    client_id=sub.submitter_id,
    challenge_id=ch.id.hex(),
    issued_diff=ch.issued_diff,
    d_now=ctx.d_now if ctx is not None else verifier.current_difficulty(d.submit_time),
    peak=ctx.peak if ctx is not None else ch.issued_diff,
    stale=d.stale,
    accepted=d.accepted,
    reason=d.reason,
    debt_units=granted_discount_units(ch.issued_diff, ctx.peak, d.required_difficulty) if (ctx is not None and d.accepted) else 0.0,
    ops_count=d.ops_count,
    # Supplied by the simulator:
    policy=verifier.policy.name,
    scenario=scenario_name,
    seed=seed,
    is_attacker=client_record.is_attacker,
    hashes_spent=hashes_spent,
    latency=latency if d.accepted else None,
)
```

- **From `Decision` / `Verifier` / `Challenge`:** `time`, `client_id`, `challenge_id` (use `.hex()` for CSV strings), `issued_diff`, `d_now`, `peak`, `stale`, `accepted`, `reason`, `debt_units`, `ops_count`.
- **Supplied by simulator:** `policy`, `scenario`, `seed`, `is_attacker`, `hashes_spent`, `latency`.
- **Debt-logging convention (for cross-policy comparison):**
  1. Every accepted row logs `granted_discount_units(issued_diff, peak, required_diff)`, where `required_diff` is the policy's required difficulty; this equals peak-mode debt for `P2`–`P5`, `P7`, `P8` and is `0` for `P6` in the normal case.
  2. Run `audit_events`'s `I1` check (`total debt <= Q + rho * T`) **only on `P7` and `P8` runs** (the budget policies). `P2`–`P5` have no debt budget, so exceeding `Q + rho * T` is expected for them, not a bug.

---

## 5. Invariants Tested in Part 2

| Invariant | Where tested |
| --- | --- |
| I1 (`total debt <= Q + rho * T`) | `tests/test_invariants.py` (`test_i1_100s_attack_bounded_by_q_plus_rho_t`), `tests/test_integration.py` (`AmplificationTest`), `audit_events()` |
| I2 (per-client spend `<= cap`) | `tests/test_invariants.py` (`test_i2_and_i4_per_client_cap_and_constancy_within_epoch`) |
| I4 (caps constant within epoch) | `tests/test_invariants.py` (`test_i2_and_i4_per_client_cap_and_constancy_within_epoch`) |
| I5 (difficulty changes leave budget/counters unchanged in epoch mode) | `tests/test_invariants.py` (`test_i5_difficulty_changes_do_not_alter_budget_or_counters_in_epoch_mode`), `tests/test_ledger.py` |
| I6 (challenge ID admitted at most once) | `tests/test_invariants.py` (`test_i6_challenge_id_admitted_at_most_once`), `tests/test_integration.py` (`CommitRaceTest`), `audit_events()` |
| I7 (rejected submission leaves snapshot unchanged, including later time / new epoch) | `tests/test_invariants.py` (`test_i7_rejected_submission_leaves_snapshot_unchanged_even_at_later_time`), `tests/test_budget.py` |
| I8 (fresh proof never changes budget, ledger or quota) | `tests/test_invariants.py` (`test_i8_fresh_proof_never_changes_budget_ledger_or_quota`), `audit_events()` |

*(Invariant I3 applies only to P7 adaptive allocation and is left to Part 3.)*
