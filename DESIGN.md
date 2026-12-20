# A-TDAC Design Document

Adaptive Transition-Debt Admission Control for adaptive client puzzles. Base paper: Noureddine et al., DSN 2019. Team of three, 10-day implementation window, code generated with AI assistance and verified by the tests in section 13.

## 0. How to use this document

This is the single source of truth for implementation. The definitions (section 2), data contract (section 4) and policy rules (section 8) are frozen at the end of day 1. Any later change needs all three members to agree and the document to be updated first. A module is done only when its tests pass.

## 1. Goal and research questions

Goal: measure the computational discount that stale puzzle proofs give attackers after a difficulty rise, and evaluate debt-based admission control that preserves legitimate work while bounding the aggregate discount.

- RQ1: How large is the stale-work discount for each difficulty gap?
- RQ2: How do P1 to P8 trade legitimate success against attacker stale admissions?
- RQ3: Does a persistent budget stop repeated transitions from creating fresh capacity (fixed epoch versus reset-per-transition)?
- RQ4: Does peak-based debt prevent flip evasion, and what does it cost legitimate clients compared with submission-time debt?
- RQ5: Does adaptive allocation (P7) beat static caps (P8) on legitimate success and fairness?
- RQ6: How does verification-time checking (P6) compare?
- RQ7: What is the verification and memory overhead?

## 2. Definitions (single source)

| Term | Definition |
| --- | --- |
| Difficulty d | Required leading zero bits of SHA-256(challenge id and nonce). Expected work l(d) = 2^d hashes. |
| Difficulty function d(t) | Piecewise constant, recorded in the difficulty log. |
| Debt unit | 1 unit = 1,024 hashes. Internally all amounts are integer hashes; configuration and reports use units. |
| peak(t0, t1) | Maximum d(t) for t in \[t0, t1\]. |
| Stale | peak(issue\_time, submit\_time) > issued\_diff. Otherwise fresh. This is the only definition of stale. Every policy and every metric uses it. |
| First rise time | Earliest t >= issue\_time with d(t) > issued\_diff. |
| Debt, peak mode | C = 2^peak - 2^issued hashes if stale, else 0. |
| Debt, submission-time mode | C = max(0, 2^d(submit\_time) - 2^issued) hashes. |
| Required difficulty r | issued\_diff for every policy except P6. For P6, r = max(issued\_diff, d(submit\_time)). |
| Epoch | Fixed intervals of E seconds. Epoch index = floor(t / E). |

Worked debt values (peak mode, in units): 10 to 10 = 0, 10 to 11 = 1, 10 to 12 = 3, 10 to 14 = 15, 10 to 16 = 63, 14 to 16 = 48.

## 3. System model and assumptions

- A registry holds each client’s id, secret key and service class. Clients are authenticated against it. This is an identity assumption, not Sybil resistance.
- The server holds a secret key K used for challenge tags.
- Attacker: has a fixed hash budget, may control m registered identities, can copy, store and time submissions of valid proofs, and can replay. It cannot forge tags or client secrets, and cannot change the server’s difficulty.
- The server cannot tell attackers from legitimate clients. Attacker identities count as registered clients for caps and fairness.
- SHA-256 is treated as a random function. Work is counted in hashes, not time.
- All time is virtual, in seconds. Nothing sleeps.

## 4. Data contract (frozen)

**Challenge:** id (16 random bytes), client\_id, issued\_diff, issue\_time, expiry, tag. The tag is HMAC-SHA256(K, encode(id, client\_id, issued\_diff, issue\_time, expiry)). Encoding uses a fixed field order. Each field is serialized canonically: id as its 16 raw bytes; client\_id as UTF-8; issued\_diff as a 4-byte unsigned big-endian integer; issue\_time and expiry as 8-byte unsigned big-endian integer milliseconds; and every variable-length byte field is preceded by a 4-byte unsigned big-endian length. No ambiguous raw concatenation is permitted.

**Submission**: challenge, nonce, submitter\_id, auth\_tag. The server assigns submit\_time from its own clock when the submission arrives. Client-supplied timestamps are never trusted. The auth\_tag is HMAC-SHA256(secret of submitter\_id, encode(challenge id, nonce)).

**Context (built by the verifier):** now, d\_now, peak, zeros (leading zero bits of the submitted hash), first\_rise, handles to the state objects.

**Decision:** accepted, reason (code from section 6), stale, debt\_units, required\_difficulty.

**Policy interface:**

- required\_difficulty(ctx) returns r.
- decide(submission, ctx) returns a Decision and never changes state.
- commit(decision, submission) takes the lock, re-checks, applies and returns the final Decision.

**Event row (one per submission, written to CSV):** time, client\_id, is\_attacker, policy, scenario, seed, challenge\_id, issued\_diff, d\_now, peak, stale, accepted, reason, debt\_units, hashes\_spent, latency, ops\_count.

## 5. State and statelessness (exact wording)

Challenge issuance and all pre-solution checks need no per-challenge state. The server holds three kinds of state, measured separately.

| State | Contents | Kept until | Metric |
| --- | --- | --- | --- |
| Replay state | ID of every admitted proof, fresh and stale | challenge expiry | mem\_replay |
| Difficulty log | timestamped difficulty changes | pruning rule in section 7 | mem\_log |
| Stale accounting | global budget, per-client ledgers, count quotas, P7 histories | permanent (counters per epoch) | mem\_acct |

The base paper relies on timestamp expiry to limit replay. This design adds a consumed-ID set for all admitted proofs, which is stronger and is reported as extra memory. Describe the design as: stateless challenge issuance and verification, stateful replay tracking, stateful stale accounting. Estimated entry sizes for reporting: replay entry 24 bytes, log entry 16 bytes, ledger entry 24 bytes.

## 6. Verification pipeline and commit protocol

Ordered steps. The first failure rejects the submission and leaves all state unchanged.

| Step | Check | Reason code |
| --- | --- | --- |
| 1 | Recompute challenge tag, compare with hmac.compare\_digest | bad\_tag |
| 2 | issue\_time <= submit\_time <= expiry | not\_yet\_valid, expired |
| 3 | Submitter is registered, equals challenge client\_id, auth\_tag valid | unknown\_client, identity\_mismatch, bad\_identity\_tag |
| 4 | Challenge id not yet consumed (peek) | replayed |
| 5 | zeros >= r | insufficient\_work |
| 6 | Policy decide | stale\_rejected, grace\_expired, count\_quota\_global, count\_quota\_client, budget\_insufficient, cap\_exceeded |
| 7 | commit under one lock | race\_lost |

Commit rules:

1. Difficulty-log updates and proof commits use the same global lock. This ensures that the difficulty cannot change between the final validation and the commit.
2. Under the lock, re-check that the challenge is unconsumed, recompute d\_now, peak, stale status and debt using the latest difficulty log, and re-evaluate the policy decision.
3. Re-check that the budget (after lazy replenishment), the client's remaining cap and any applicable count quota cover the recomputed debt.
4. If every check succeeds, deduct the debt, update the ledgers and counters, and mark the challenge consumed, all atomically.
5. If any re-check fails, change nothing and return race\_lost or the appropriate final rejection reason.
6. A fresh accepted proof only consumes its replay entry. A stale accepted proof also consumes budget, ledger and applicable quota.

Count hash and HMAC operations in steps 1, 3 and 5 (one each) for the verification-overhead metric. Two simultaneous submissions of one challenge: at most one is ever accepted.

## 7. Difficulty log

API: set(t, d), current(t), peak(t0, t1), first\_rise\_time(t\_issue, d\_issued), prune(now).

peak(t0, t1) = max of the difficulty in force at t0 and every change in (t0, t1\].

Pruning: let L be the maximum challenge lifetime (expiry minus issue\_time, configured, default 30 s). On prune(now), keep every entry with time >= now - L and also the latest entry before now - L. A live challenge therefore never loses a transition it needs. Pruning older entries is safe because older challenges are already expired.

## 8. Admission policies (frozen rules)

Every policy accepts a fresh proof that passes steps 1 to 5. The rules below apply to stale proofs unless stated.

| Policy | Rule |
| --- | --- |
| P1 | Reject all stale proofs (stale\_rejected). |
| P2 | Accept stale proofs at their issued difficulty until expiry. |
| P3 | Accept stale proofs only if submit\_time <= first\_rise\_time + T (otherwise grace\_expired). |
| P4 | P3, plus a global count quota Qc stale admissions per epoch. |
| P5 | P3, plus a per-client count quota of f x Qc stale admissions per epoch. |
| P6 | No stale logic. The proof must satisfy r = max(issued\_diff, d\_now). No grace, quota or budget. |
| P7 | Debt admission with adaptive per-client caps M\_k(e) from section 10. |
| P8 | Debt admission with static per-client caps M\_k = f x Q. |

P7 and P8 accept a stale proof only if its debt is at most the available global budget and spent\_k + debt <= M\_k. They have no grace window. Challenge expiry still applies, and the proof must still meet r = issued\_diff.

Expiry is enforced before any grace rule, so grace is always capped by expiry. P1 uses the same stale definition as every other policy. It serves as the strict-rejection baseline: every proof issued before a difficulty increase is rejected if a higher difficulty has occurred since issuance, even if the current difficulty has subsequently decreased.

**Counterfactual variant (not part of A-TDAC):** reset mode ‘transition’ resets the count quotas (P4, P5) or refills the budget and counters (P8) at every difficulty change, instead of at epoch boundaries. It exists only for the amplification experiment. The default is reset mode ‘epoch’.

## 9. Accounting for P7 and P8

- Global budget: Q units, full at t = 0. Replenishment is lazy: Q\_t = min(Q, Q\_last + rho x (t - t\_last)) whenever it is read. Stored in hashes as a float, compared with tolerance 1e-6 in tests.
- Ledger: S\_k(e), the debt admitted to client k in epoch e. It resets only when a new epoch starts.
- P8 caps: every registered client has M\_k = f x Q, where f is in {0.25, 0.5, 0.75, 1.0}. The caps may sum to more than Q. The global budget is the hard aggregate bound. P7 is compared against exactly this design.
- The spend operation is all-or-nothing: either the global budget and the client cap are both charged, or neither is.
- A difficulty transition never changes the budget, the ledgers or the caps.

**Invariants (each is a test and is audited after every run):**

| ID | Statement |
| --- | --- |
| I1 | Total admitted stale debt over a run of length T is at most Q + rho x T (units). |
| I2 | For every client k and epoch e, spent S\_k(e) <= M\_k(e). |
| I3 | For P7 only, sum over k of M\_k(e) <= B(e) <= B\_max = n x f x Q. P8 does not require the sum of individual caps to be <= Q or B(e); its shared global budget enforces the aggregate debt bound. |
| I4 | Caps are constant inside an epoch. |
| I5 | Difficulty changes never alter budget or counters in epoch mode. |
| I6 | Each challenge id is admitted at most once. |
| I7 | A rejected submission leaves all state unchanged. |
| I8 | A fresh proof never consumes budget, ledger or quota. |

I1 bounds the aggregate expected-work discount granted through stale admissions, because peak debt is at least the discount at submission time. It does not bound the attack as a whole.

## 10. P7: adaptive allocation (exact specification)

P7 differs from P8 only in how per-client caps are set at the start of each epoch. In the proposal text, Q\_allocation(e) is the pool B(e) defined here.

**Parameters (defaults):** alpha = 0.5, beta = 0.5, S\_max = 4, gamma = 1.0, w\_min = 0.25, w\_max = 4, kappa = 0.5, floor factor l = 0.25, ceiling factor u = 2. Service class c\_k is 1 or 2 and defaults to 1.

**Per-client signals** (epoch e uses data from epoch e - 1; epoch 0 uses an equal split M\_k = f x Q):

- spent\_k: stale debt units admitted to client k in e - 1.
- h\_k(e) = alpha x spent\_k + (1 - alpha) x h\_k(e - 1), with h\_k(0) = 0.
- u\_k = min(1, h\_k(e) / (f x Q)).
- s\_k(e): if client k had at least one stale submission rejected for budget\_insufficient or cap\_exceeded and no stale admission in e - 1, then s\_k = min(S\_max, s\_k(e - 1) + 1), else 0.

**Weight:** w\_k = clamp(c\_k x (1 + beta x s\_k) / (1 + gamma x u\_k), w\_min, w\_max).

**Pressure:** A = stale submissions / all submissions in e - 1 (0 if none). R = min(1, total stale debt admitted in e - 1 / Q). pi = max(A, R).

**Pool:** B(e) = (1 - kappa x pi) x B\_max, with B\_max = n x f x Q. Pressure can only shrink the pool.

**Caps:**

1. a\_k = B(e) x w\_k / sum of w\_j.
2. M\_k = min(Q, u x f x Q, max(l x f x Q, a\_k)).
3. If the sum of M\_k exceeds B(e), multiply every M\_k by B(e) / sum.
4. Floor each M\_k to an integer number of hashes.

P7 never raises the global budget. It only redistributes or restricts. For the P7 versus P8 equivalence test, set beta = gamma = kappa = 0 and set every client's service class c\_k = 1. Under these conditions, all clients receive equal weights, pressure does not shrink the pool, and P7 produces the same equal per-client caps as P8. A second configuration with kappa = 0 separates the effect of redistribution from the effect of restriction.

## 11. Simulation model

**Defaults:** run length 60 s, epoch E = 10 s, challenge lifetime L = 30 s, grace T = 3 s, network delay 0.05 s, difficulty announcements to clients delayed 0.1 s. Legitimate clients n\_L = 20, split evenly into slow, medium and fast profiles at 2,000, 8,000 and 32,000 hashes per second. These are simulation parameters, not device benchmarks. Tune only the workload (arrival rates, hash rates) and freeze it before final runs.

**Solving modes (one flag):**

- Real mode: actual SHA-256 search. Used for correctness tests.
- Sampled mode: attempts drawn from Geometric(2^-d), and the found hash has zeros = d + X with P(X >= j) = 2^-j. Used for sweeps. Report the two modes separately.

**Legitimate client:** wait Exp(mean 5 s), request a challenge at the current difficulty, solve (attempts divided by hash rate), submit. On rejection for any reason except a security failure, retry with a fresh challenge, at most 3 retries and within 60 s of the first request, otherwise the request fails. Latency runs from the first request to admission.

**P6 client (continuing):** keeps its best result and continues on the same challenge. If a submission is rejected for insufficient\_work, it draws more attempts from Geometric(2^-r) (memoryless) and resubmits, without requesting a new challenge. A proof found at difficulty d also satisfies a higher r with probability 2^-(r - d).

**Attacker 1, stale precomputation:** a fixed hash budget H\_a (default 160,000 hashes) spent over \[0, 20) requesting and solving challenges at difficulty 10 under its identity or identities, sequentially, until the budget is gone. At t = 20 the difficulty rises to 12. At t = 21 it submits every proof it holds.

**Attacker 2, difficulty flip:** same budget and solving, difficulty 10 to 12 at t = 20, back to 10 at t = 28, to 12 at t = 36. It submits its proofs in batches one second after each rise and keeps solving while difficulty is 10.

**Multiple identities:** the attacker splits its proofs over m identities, m in {1, 4, 16}. All identities are registered clients (so they receive caps and count in n).

Each run takes one seed. Every random stream (arrivals, solves, attacker) is derived from it.

## 12. Experiments and metrics

**Default setting:** difficulty 10 to 12 at t = 20, medium-heavy mix as above, grace 3 s, Q = 100 units, f = 0.5, rho = 0.5 units per second, Qc = 100, reset mode epoch, peak debt mode, m = 1.

**One-factor sweeps:**

- Difficulty gap: 10 to 11, 12, 14, 16.
- Client speed profile.
- Grace T in {1, 3, 5, 10}.
- Budget Q in {50, 100, 200, 500}.
- Cap fraction f in {0.25, 0.5, 0.75, 1.0}.
- Replenishment rho in {0, 0.5, 2}.
- Reset mode epoch versus transition.
- Debt mode peak versus submission-time.
- P7 versus P8, and P7 with kappa = 0.
- Repeated transitions.
- Attacker identities m.

Use at least 30 seeds per setting. Report mean, median, 95th percentile and a 95% interval.

**Metric definitions:**

| Metric | Definition |
| --- | --- |
| Legitimate success | Admitted legitimate requests / all legitimate requests |
| Latency | Mean, median, P95 of admitted legitimate requests |
| Stale attacker admissions | Accepted attacker submissions with stale = true |
| Total debt consumed | Sum of debt units of accepted stale proofs |
| Budget utilization | Total debt consumed / (Q + rho x run length) |
| Attacker capture | Attacker share of admitted stale capacity (debt units for P7 and P8, admissions for P4 and P5) |
| Work per admission | Attacker hashes spent / attacker stale admissions, reported with the count, undefined when the count is 0; compared with 2^d\_now |
| Transition amplification | Attacker stale admissions in the repeated-transition scenario / the same in a single-transition scenario, same budgets |
| Fairness | Jain index (sum of x)^2 / (n x sum of x^2) over each legitimate client’s admission success rate. A second value uses allocated caps M\_k(e). |
| Replay and tamper acceptance | Count of invalid or repeated submissions accepted (target 0) |
| Verification overhead | Hash and HMAC operations per submission; mem\_replay, mem\_log, mem\_acct |
| Adaptive allocation benefit | Difference between P7 and P8 in success, fairness, capture and overhead |

## 13. Test plan and expected outcomes

### Part 1 modules

| Module | Tests | Outcome |
| --- | --- | --- |
| puzzle | A digest starting 00 0f gives 12 zeros, all zeros gives 256, first byte 0x80 gives 0. Solutions at d = 8 to 12 verify. Mean of 10,000 sampled attempts at d = 8 is within 5% of 256. | Real and sampled solving behind one interface |
| protocol | Changing any field or the key fails the tag. Fields (‘ab’, ‘c’) and (‘a’, ‘bc’) give different tags. | Unforgeable, unambiguous challenges |
| identity | A copied challenge submitted under the attacker’s own identity gives identity\_mismatch. A claimed victim id with a wrong auth\_tag gives bad\_identity\_tag. An unregistered id gives unknown\_client. | Identity bound to the registry |
| difficulty log | For \[(0,10), (5,12), (8,10)\]: peak(1,4) = 10, peak(1,6) = 12, peak(6,9) = 12, peak(9,10) = 10, first\_rise(0,10) = 5. Pruning never removes an entry a live challenge needs. | Peak without per-challenge state |
| replay | A sequential duplicate is rejected. With 100 threads submitting one id, exactly one is accepted. Only expired ids are pruned. | Replay protection under concurrency |
| verifier | Every reason code in section 6 is reachable. A rejection leaves a state snapshot unchanged. The ops counter increments in steps 1, 3 and 5. | One pipeline for all policies |
| P1 to P3 timeline | Challenge at t = 0, d = 10, L = 30, rise to 12 at t = 5, T = 3. At t = 6: P1 rejects, P2 and P3 accept. At t = 9: P1 rejects, P2 accepts, P3 rejects (grace\_expired). At t = 31: all reject (expired). | First three policies correct |
| flip example | Difficulty 10, rise to 12 at t = 5, back to 10 at t = 8, submit at t = 9 a challenge issued at t = 0 at d = 10. It is stale. P1 rejects, P2 accepts, P3 rejects. P8 peak mode charges 3 units, submission-time mode charges 0. P6 needs zeros >= 10 and accepts. | Peak versus submission-time behaviour fixed |

### Part 2 modules

| Module | Tests | Outcome |
| --- | --- | --- |
| debt | Values from section 2. | Debt function verified |
| budget | Never above Q. Replenishment equals rho x elapsed up to Q. Transitions change nothing. Counters reset only at epoch boundaries (I5). | I1, I4, I5 hold |
| atomic spend | Q = 100 units, 200 threads each spending 3: exactly 33 succeed, total <= 100. If the client cap fails, the global budget is unchanged. | No double spending |
| commit re-check | Two threads decide on the same challenge: one commits, the other gets race\_lost. Two threads whose debts together exceed the budget: the sum admitted stays <= budget. | Read-only decide, safe commit |
| P4 and P5 | With quota 5, the 6th stale proof is rejected. Fresh proofs never consume quota. P5 clients are independent. | Count baselines |
| P6 | A proof with zeros = 10 is rejected when d\_now = 12 and accepted when d\_now = 10. | Verification-time baseline |
| reset variant | Three transitions with a large attacker stock: reset mode transition admits about three times the epoch-mode amount. Epoch mode stays within Q + rho x T. | Amplification experiment ready |
| metrics | Jain of \[1,1,1,1\] = 1 and of \[1,0,0,0\] = 0.25. Hand-computed P95 and capture examples match. Work per admission is undefined when there are no admissions. | Metrics library |

### Part 3 modules

| Module | Tests | Outcome |
| --- | --- | --- |
| engine | The same seed gives an identical CSV. Events are time-ordered. No real sleeping. | Reproducible simulator |
| clients | Sampled solve time mean is within 5% of 2^d divided by hash rate. For a proof found at d = 10, the chance that it also satisfies 12 is 0.25 (within 0.01 over 20,000 trials). | Clients match the theory |
| attackers | The budget is never exceeded. Expected proofs are within 5% of H\_a / 2^10 over 200 seeds. The flip attacker submits in the defined windows. | Both attacks and the identity study |
| P7 | With beta = gamma = kappa = 0 and all service classes c\_k = 1, decisions equal P8 on a scripted run. Over 1,000 random inputs: 0 <= M\_k <= Q and the sum <= B(e) <= B\_max. Caps constant within an epoch. Higher pressure never raises B(e). | Adaptive controller safe |
| experiments | A smoke run finishes in under a minute. Every row has every field. The post-run audit checks I1 to I8 on every run. | Auditable results |
| analysis | All figures regenerate from the CSVs with one command. | Graphs and tables |

### Golden policy matrix (integration test)

Setup: difficulty 10 until t = 5, then 12. L = 30, T = 3, Q = 100 units, rho = 0, f = 0.5, Qc = 100 (so the P5 quota is 50), E = 10. Two registered clients. Legitimate client A submits one stale proof at t = 6, immediately followed by attacker B submitting 1,000 distinct valid stale proofs (each solved at exactly 10 zeros). Each stale proof costs 3 units in peak mode.

| Policy | A | B admitted | Notes |
| --- | --- | --- | --- |
| P1 | rejected | 0 |  |
| P2 | accepted | 1,000 |  |
| P3 | accepted | 1,000 | t = 6 is inside the grace window (ends at 8) |
| P4 | accepted | 99 | global count quota of 100 |
| P5 | accepted | 50 | per-client count quota |
| P6 | rejected | 0 | zeros = 10 < r = 12 |
| P8, f = 0.5 | accepted | 16 | cap 50 units gives floor(50 / 3) = 16, total debt 51 |
| P8, f = 1.0 | accepted | 32 | global budget: floor(97 / 3) = 32, total debt 99 |

Bound test: a scripted 100 s attack with Q = 100 and rho = 0.5 must admit at most 150 units of debt (I1).

## 14. Work split and schedule

All three start on day 1 against stubs built from the contract. Part 1 must deliver a working verifier by the end of day 3.

| Part | Owner modules | Hands over |
| --- | --- | --- |
| 1. Protocol and security | config, clock, puzzle, protocol and identity, difficulty log, replay, verifier, P1 to P3 | Package with passing tests, README of the API, demo of a replay failing and a stale proof accepted by P2 but rejected by P1 |
| 2. Accounting and policies | debt, budget, ledgers, epochs, P4 to P6, P8, reset variant, metrics, golden matrix | Policies P1 to P6 and P8 with invariant tests green, metrics library |
| 3. Simulation and experiments | engine, clients, attackers, P7, experiment runner, audit, analysis | Event CSVs with audited invariants, figures, report material |

| Day | Work |
| --- | --- |
| 1 (morning) | Freeze the contract, definitions and policy rules. Build the stubs and repo skeleton. |
| 1 to 3 | Parts 1, 2 and 3 in parallel, each against stubs. |
| 4 | Integration, run the golden matrix and all invariant tests. |
| 5 | P7 go or no-go. If integration or P8 fails any invariant test, drop P7 and report P8 as the proposed mechanism, with adaptive allocation as future work. |
| 6 to 8 | Run experiments, generate figures. |
| 9 | Audit all runs against I1 to I8, check surprising results, write methods and results. |
| 10 | Buffer, fixes, final figures. |

If time is short, cut in this order: P3, parameter grids, the multi-identity sweep, P7. Never cut the security tests, P2, P6 or the peak versus submission-time comparison.

## 15. Limitations and clarifications

- The simulation is a Python model. The base paper’s TCP kernel implementation, k-solution puzzles and game-theoretic difficulty selection are not reproduced. The puzzle here is a single leading-zero SHA-256 puzzle.
- Registered identities are assumed. Attackers with many identities obtain many caps and dilute P7 allocations. This is measured, not solved.
- The debt is an expected-work accounting quantity, not a measurement of the work a client performed. Peak debt is conservative and may overcharge after a difficulty decrease.
- Results hold for the chosen workload and parameters and for sampled solving in the sweeps.

Clarifications that refine the proposal text without changing its intent:

1. Fresh proofs have no per-challenge state before a valid proof, but every admitted proof is recorded for replay until expiry.
2. A valid tag does not prove who is submitting. Identity is checked separately (section 6, step 3).
3. P1 rejects all stale proofs using the single stale definition. P6 requires max(issued difficulty, current difficulty).
4. Q\_allocation(e) in the proposal is the pool B(e). P8 caps are f x Q each and may sum to more than Q. The global budget bounds the aggregate.
5. Amounts are integer hashes internally and reported in units of 1,024 hashes.