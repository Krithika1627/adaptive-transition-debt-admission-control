# Part 1 API: protocol and security

This document covers the Part 1 package (DESIGN.md section 14): config, clock, puzzle, protocol and identity, difficulty log, replay store, verifier, and policies P1 to P3. Parts 2 and 3 build on the interfaces below.

```bash
python scripts/run_all_tests.py     # all tests, no PYTHONPATH needed
python scripts/demo_part1.py        # hand-over demo
```

## Quick start

```python
import random
from atdac.protocol import Config, RealSolver, make_submission
from atdac.protocol.verifier import Verifier
from atdac.policies import P1RejectAll, P2Expiry, P3Grace

cfg = Config()                                   # defaults from DESIGN.md sections 11-12
v = Verifier(P2Expiry(cfg), cfg, rng=random.Random(seed))
alice = v.register_client("alice")               # ClientRecord(client_id, secret, service_class)

v.set_difficulty(12, t=20)                       # difficulty log entry, taken under the global lock
ch = v.issue_challenge("alice")                  # stateless, at the current difficulty
sol = RealSolver(random.Random(1)).solve(ch.id, ch.issued_diff)
sub = make_submission(ch, sol.nonce, "alice", alice.secret)

v.clock.advance_to(21.0)                         # virtual time, nothing sleeps
d = v.submit(sub)                                # steps 1-7 -> Decision
d.accepted, d.reason, d.stale, d.debt_units, d.required_difficulty, d.ops_count
```

## Modules

| Module | Main names | Notes |
| --- | --- | --- |
| `protocol/config.py` | `Config`, `Reason`, `HASHES_PER_UNIT`, `units_to_hashes`, `hashes_to_units` | Frozen dataclass holding every parameter (protocol, accounting, P7, simulation) with validation. `Config.with_(**kw)` and `to_dict` / `from_dict`. `Reason` holds every reason code, `Reason.ALL_REJECTIONS` and `Reason.SECURITY_FAILURES` (rejections a legitimate client must not retry). |
| `protocol/clock.py` | `VirtualClock` | `now()`, `advance(dt)`, `advance_to(t)`. Monotonic. The server takes `submit_time` from this clock. |
| `protocol/puzzle.py` | `puzzle_hash`, `leading_zero_bits`, `Solution`, `RealSolver`, `SampledSolver`, `RealBackend`, `SampledOracle`, `make_puzzle_mode` | The hash input is the 16-byte id followed by an 8-byte big-endian nonce. Solvers return `Solution(nonce, attempts, zeros)`. The verifier asks a `ZeroCounter` backend for `zeros(id, nonce)`. `RealBackend` hashes. In sampled mode the `SampledOracle` records what the `SampledSolver` drew, and any other nonce has 0 zeros. Use `make_puzzle_mode(mode, rng)` to get a matching (solver, backend) pair, or pass `v.backend` to a `SampledSolver` when `Config(solve_mode="sampled")`. |
| `protocol/authentication.py` | `Challenge`, `Submission`, `ChallengeIssuer`, `ClientRegistry`, `make_submission`, `encode_*` | Canonical encoding as in section 4: every variable-length field has a length prefix, integers have fixed width, and times are integer milliseconds. Challenge times are rounded to 1 ms. `ClientRegistry.register(id, secret=None, service_class=1, is_attacker=False)`. `is_attacker` is a simulation label that the server never reads. |
| `protocol/difficulty.py` | `DifficultyLog`, `is_stale`, `debt_hashes` | `set(t, d)` (times must not decrease; setting the current value does nothing), `current(t)`, `peak(t0, t1)`, `first_rise_time(t_issue, d_issued)`, `prune(now)`, `entries()`, `memory_bytes()`. `debt_hashes(issued, peak, d_now, mode)` implements the peak and submission-time debt from section 2. |
| `protocol/replay.py` | `ReplayStore` | `is_consumed(id)` (peek), `consume(id, expiry)` (atomic test-and-set that returns True for exactly one caller), `prune(now)` (removes only ids with expiry < now), `memory_bytes()`. |
| `protocol/verifier.py` | `Verifier`, `ServerState`, `OpsTotals` | The single pipeline (see below). |
| `policies/base.py` | `Policy`, `Context`, `Decision`, `build_context` | The policy contract (see below). |
| `policies/p1_reject_all.py`, `p2_expiry.py`, `p3_grace.py` | `P1RejectAll`, `P2Expiry`, `P3Grace` | Rules from section 8. |

## Verifier

`Verifier(policy, config=None, *, clock=None, registry=None, server_key=None, backend=None, rng=None)`

- `rng` makes challenge ids reproducible for a seed. With no `rng`, ids come from `secrets`.
- `register_client(id, **kw)`, `issue_challenge(client_id, difficulty=None, now=None)`, `set_difficulty(d, t=None)`, `current_difficulty(t=None)`.
- `submit(sub)` runs steps 1 to 7. `check(sub)` runs steps 1 to 6 and never changes state. `commit(decision, sub)` runs step 7. `check` followed by `commit` lets tests reproduce races such as `race_lost`.
- `prune(now=None)` prunes the replay store and the difficulty log. The engine should call it periodically.
- `memory()` returns `{"mem_replay", "mem_log", "mem_acct"}` in estimated bytes. `mem_acct` is the sum of `policy.memory_bytes()` and every object in `state.accounting` that has a `memory_bytes()` method.
- `snapshot()` returns a comparable copy of all mutable state (replay, log, plus `snapshot()` of accounting objects and of the policy, when present). It is used for invariant I7.
- `ops` is an `OpsTotals` (`submissions`, `hmac_ops`, `hash_ops`, `total_ops`, `ops_per_submission`). Each `Decision.ops_count` holds the per-submission count. Steps 1, 3 and 5 add one each. Step 3 counts only when an HMAC is actually computed, and unknown or mismatched ids stop before the HMAC.

Pipeline order and reason codes follow section 6 exactly. Pre-policy rejections return `stale=False` and `debt_units=0` because no context has been built yet.

### Server state and locking

`v.state` is a `ServerState`: `config, clock, lock, log, replay, registry, issuer, backend, accounting`. `lock` is one global `threading.RLock`. The difficulty log and the replay store are constructed with this lock, so difficulty updates and proof commits are serialized (commit rule 1). `state.accounting` is a dict where Parts 2 and 3 can register budget, ledger and quota objects so that memory and snapshots include them.

## Policy contract (for Parts 2 and 3)

```python
class Policy(ABC):
    name: str
    def __init__(self, config: Config | None = None)
    def bind(self, state)                                   # called by Verifier
    def required_difficulty(self, ctx) -> int               # default ctx.issued_diff (P6 overrides)
    def decide(self, submission, ctx) -> Decision           # read-only; fresh -> accept; stale -> decide_stale
    def decide_stale(self, submission, ctx) -> Decision     # abstract: the policy rule
    def apply(self, decision, submission, ctx) -> str|None  # all-or-nothing charge under the lock
    def commit(self, decision, submission) -> Decision      # the commit protocol, already implemented
    def on_difficulty_change(self, t, d)                    # hook under the lock (reset mode 'transition')
    def memory_bytes(self) -> int
    # helpers: Policy.accept(ctx, r), Policy.reject(ctx, r, reason)
```

`commit` implements section 6 commit rules 2 to 6. Under the global lock it:

1. returns `race_lost` if the id has already been consumed;
2. rebuilds the context from the latest difficulty log at the same `submit_time` and zeros;
3. re-runs `decide`, so any rejection (stale, quota, budget, cap, insufficient work) becomes the final reason;
4. calls `apply`. If `apply` returns a reason, nothing changes and that reason is returned;
5. marks the challenge consumed.

To add a debt or quota policy, override `decide_stale` to check the budget, cap or quota without changing anything, and override `apply` to re-check and charge atomically. A fresh proof never reaches `decide_stale`. `apply` is called for every accepted proof, fresh ones included, so check `decision.stale` and return `None` for fresh proofs without charging (invariant I8).

`Context` fields: `now` (submit_time), `d_now`, `peak`, `zeros`, `first_rise`, `issued_diff`, `issue_time`, `expiry` and `state` (handles), plus `ctx.stale`, `ctx.debt_hashes(mode=None)` and `ctx.debt_units(mode=None)`. The mode defaults to `config.debt_mode`.

`Decision` fields: `accepted`, `reason`, `stale`, `debt_units`, `required_difficulty`, and, filled in by the verifier, `submit_time`, `ops_count` and `context`. For stale proofs `debt_units` is the proof's debt under the configured mode, whether or not it was admitted. P1 to P3 report it but do not charge it. Fresh proofs always report 0.

## Policies P1 to P3

| Policy | Stale proof rule |
| --- | --- |
| `P1RejectAll` | `stale_rejected`, even if the difficulty has since dropped back (flip example). |
| `P2Expiry` | accepted. Expiry was already enforced in step 2. |
| `P3Grace` | accepted iff `submit_time <= first_rise_time + config.grace` (inclusive), otherwise `grace_expired`. Expiry is checked first, so grace never extends past expiry. |

## Tests (DESIGN.md section 13, Part 1)

| Module | File |
| --- | --- |
| puzzle | `tests/test_puzzle.py` |
| protocol (tags, encoding), config, clock | `tests/test_protocol.py` |
| identity | `tests/test_identity.py` |
| difficulty log, stale and debt definitions | `tests/test_difficulty_log.py` |
| replay (sequential, 100 threads, pruning) | `tests/test_replay.py` |
| verifier (every reason code, I7 snapshots, ops counter, commit re-check, sampled mode) | `tests/test_verifier.py` |
| P1 to P3 timeline, flip example, golden-matrix rows P1 to P3 | `tests/test_policies_p1_p3.py` |

The flip test checks the peak (3 units) versus submission-time (0 units) debt through `Context`, and the P6 rule through a minimal stub policy. The real P6 and P8 assertions belong to Part 2.
