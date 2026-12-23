# A-TDAC: Bounding the Stale-Work Discount of Adaptive Client Puzzles

*Draft report. Every number comes from `experiments/results/summary.csv`: 30 seeds per setting, sampled solving, 6,990 runs, all audited. The tables in `docs/experiment_results.md` and the figures in `report/figures/` regenerate with `python scripts/run_experiments.py && python scripts/make_figures.py`.*

## Abstract

Adaptive client puzzles raise the difficulty when a server comes under load. A proof issued before a rise still verifies at its issued difficulty, so a client that precomputed cheap proofs gets a discount of 2^d_new − 2^d_old hashes per stale proof. We measure this discount and compare eight admission policies for stale proofs. Our proposal, A-TDAC, charges each stale proof its *transition debt* against a persistent global budget and per-client caps (P8), and optionally adapts the caps per epoch (P7). In a 60 s simulation with a 10 → 12 rise, accepting stale proofs until expiry (P2) admits all 155 of an attacker's precomputed proofs at a quarter of the intended work. P8 admits 16, and the granted discount stays inside Q + ρT in every run. No legitimate request fails under any policy at the default gap, because rejected clients retry with fresh challenges. Peak-based debt stops a difficulty-flip attacker that submission-time debt lets through (31.8 vs 95.0 admissions). Fixed epochs stop repeated transitions from creating new capacity; a reset-per-transition counterfactual is amplified 3.0× after three rises. Adaptive caps (P7) reduce flip-attacker admissions by 28% relative to P8 with one identity, and under a contended multi-epoch workload (40 slow clients, Q = 60, ρ = 2.0) P7 admits 65% more legitimate stale proofs (20.9 vs 12.7) while cutting attacker admissions by 29% (21.0 vs 29.4). With four or more identities the global budget binds and P7 and P8 behave identically.

## 1. Introduction

Client puzzles make a client pay computation before the server commits resources (Juels and Brainard, 1999; Aura et al., 2000). Adaptive schemes tune difficulty to load (Noureddine et al., 2019). The transition itself creates a gap. Proofs issued at the old difficulty are still valid, so an attacker who stockpiles them before a rise, or who times submissions around a short flip, pays the old price after the server has decided the price should be higher.

We ask seven questions (DESIGN.md section 1): how large the discount is (RQ1); how policies P1 to P8 trade legitimate success against attacker stale admissions (RQ2); whether a persistent budget stops repeated transitions from creating fresh capacity (RQ3); whether peak-based debt prevents flip evasion and what it costs (RQ4); whether adaptive caps beat static caps (RQ5); how verification-time checking (P6) compares (RQ6); and what the overhead is (RQ7).

## 2. Background and related work

**Client puzzles and proof of work.** Dwork and Naor (1992) proposed pricing via processing to deter junk mail. Back's Hashcash (2002) made hash-preimage puzzles practical. Juels and Brainard (1999) introduced client puzzles against connection depletion, and Aura, Nikander and Leiwo (2000) applied them to DoS-resistant authentication with stateless servers. Our challenge design follows the latter: HMAC-tagged, stateless until a valid proof arrives.

**Difficulty selection.** Wang and Reiter (2003) let clients bid puzzle difficulty in a puzzle auction. Feng et al. (2005) studied network-layer puzzles. Noureddine et al. (DSN 2019), our base paper, revisit client puzzles against state-exhaustion attacks and choose difficulty adaptively. None of these treats proofs that straddle a difficulty change as a separate accounting problem, and that is the gap A-TDAC addresses.

**Puzzle security definitions.** Chen et al. (2009) and Stebila et al. (2011) formalize puzzle difficulty and unforgeability. Our debt is an *expected-work* quantity consistent with their view of difficulty as expected hashes.

**Limits of proof of work.** Laurie and Clayton (2004) argue that heterogeneous client hardware makes proof of work a blunt instrument. We see the same tension: slow legitimate clients hold stale work more often (2.7 stale proofs per run for slow clients vs 0.9 for fast ones).

## 3. System and threat model

The model follows DESIGN.md section 3. A registry holds every client's identity, secret and service class, and the server authenticates submitters against it. This is an identity assumption, not Sybil resistance. The attacker has a fixed hash budget H_a = 160,000 hashes, can control m registered identities, and can store, time and replay proofs. It cannot forge tags or secrets, and it cannot change the difficulty. The server cannot tell attackers from legitimate clients. Work is counted in hashes; 1 debt unit = 1,024 hashes.

## 4. Policies and the A-TDAC mechanism

A proof is *stale* if peak(issue_time, submit_time) > issued_diff. P1 rejects every stale proof. P2 accepts until expiry. P3 accepts within T = 3 s of the first rise. P4 and P5 add global and per-client count quotas per epoch. P6 requires the current difficulty at verification time.

**A-TDAC (P8).** A stale proof costs debt C = 2^peak − 2^issued. It is admitted only if C fits both the global budget Q (lazily replenished at rate ρ) and the client's epoch cap M_k = f·Q. The charge is all-or-nothing, under the same lock as difficulty updates. Invariant I1 bounds the total admitted debt by Q + ρT. Difficulty transitions never touch the budget or the ledgers.

**Adaptive allocation (P7).** At each epoch start P7 recomputes the caps from the previous epoch. Clients that consumed debt recently get lower weight (h_k, γ). Clients repeatedly refused for capacity get higher weight (s_k, β). Service class c_k scales the weight. Pressure π = max(stale share, debt rate) shrinks the pool B(e) = (1 − κπ)·n·f·Q. Caps are clamped to [l·f·Q, min(Q, u·f·Q)] and scaled to fit B(e). P7 only redistributes or restricts; it never raises the global budget. With β = γ = κ = 0 it reproduces P8 decision for decision (tested).

## 5. Implementation

Python 3 standard library plus Matplotlib. Part 1 provides the verifier: seven ordered checks, one global lock, HMAC-SHA256 challenge and identity tags, a replay store and a difficulty log with peak reconstruction. Part 2 provides the accounting layer, P4 to P6 and P8. Part 3, described here, provides:

* a seeded discrete-event simulator on a virtual clock, which never sleeps and gives byte-identical event CSVs for the same seed;
* closed-loop legitimate clients (slow, medium and fast at 2,000, 8,000 and 32,000 hashes/s; Exp(5 s) think time; up to 3 retries within 60 s; continuation on `insufficient_work`);
* a precomputation attacker, a budget-paced flip attacker and multi-identity attackers;
* P7;
* an experiment runner with a post-run audit of I1 to I8 and of replay/tamper probes on every run;
* the analysis scripts.

The sweeps use sampled solving: Geometric(2^−d) attempts, and zeros = d + X with P(X ≥ j) = 2^−j. Real SHA-256 solving is used for correctness tests, and the event CSVs are identical across repeated runs in both modes.

## 6. Methodology

The defaults come from DESIGN.md sections 11 and 12. The run is 60 s with epochs of 10 s, L = 30 s and T = 3 s. Difficulty rises 10 → 12 at t = 20. There are 20 legitimate clients (7 slow, 7 medium, 6 fast). Q = 100 units, f = 0.5, ρ = 0.5 units/s, Qc = 100, epoch reset mode, peak debt, m = 1. The precomputation attacker solves at difficulty 10 from t = 0 at 16,000 hashes/s until its budget runs out (about 156 proofs) and submits them all at t = 21. The flip attacker faces the schedule 20 → 12, 28 → 10, 36 → 12. It splits its budget over the low windows and submits one second after each rise.

We sweep one factor at a time: gap, client speed, grace T, Q, f, ρ, number of rises k ∈ {1, 2, 3} under fixed epochs and under the reset-per-transition counterfactual, debt mode, P7 vs P8 vs P7 with κ = 0, and identities m ∈ {1, 4, 16}. Five targeted follow-up sweeps isolate effects that were flat or unmodeled under the default settings: replenishment ρ when the global budget binds (f = 1.0, flip attacker), grace T against a delayed attacker submitting 4 s after the rise, a contended multi-epoch flip workload (40 slow clients, Q = 60, ρ = 2.0, mean wait 1.5 s) testing P7 vs P8 fairness, an attacker submitting at the exact rise instant (t = 20 s, f = 1.0), and gap 6 with Q = 200, f = 1.0 so a per-client cap exceeds one stale proof's debt of 63 units. Each setting runs 30 seeds, the same seeds for every policy. We report means with 95% intervals; `summary.csv` also has medians and P95.

**Audit.** After every run we check I1 to I8 from the event rows and from engine traces: debt charged per admission, caps in force, server snapshots around every rejected submission and every difficulty change, and P7's allocations for every epoch. We also check that no replay or tamper probe was accepted. All 6,990 runs pass. I1 is checked only for P7 and P8 in epoch mode, since the counterfactual reset mode is designed to exceed it.

## 7. Results

### RQ1: the stale-work discount

![RQ1](../figures/rq1_discount_by_gap.png)

The attacker pays about 2^10 hashes per proof regardless of the new difficulty (1,034 hashes per admission under P2). The intended price is 2^d_new, so the discount factor is 2, 4, 16 and 64 for gaps of 1, 2, 4 and 6 bits. Under P2 the discount granted to 155 proofs totals 157, 470, 2,352 and 9,878 units. Under P8 the attacker's work per admission rises to 3,200, 10,000 and 53,333 hashes for gaps 1, 2 and 4, above the intended price, because the cap admits only part of its stock. At gap 6 a single stale proof costs 63 units, more than the 50-unit cap, so P8 admits no stale proofs at all, legitimate ones included.

### RQ2: legitimate success versus attacker admissions

![RQ2](../figures/rq2_policies.png)

| policy | attacker stale admitted | discount granted (units) | legit stale rejected | legit latency P95 (s) |
|---|---|---|---|---|
| P1 | 0.0 | 0.0 | 1.5 | 3.05 |
| P2 / P3 | 155.3 | 470.4 | 0.0 | 2.99 |
| P4 | 98.6 | 300.0 | 0.1 | 3.00 |
| P5 | 50.0 | 154.5 | 0.0 | 2.99 |
| P6 | 38.8 | 0.0 | 1.0 | 3.03 |
| P7 / P8 | 16.0 | 52.5 | 0.0 | 2.99 |

Legitimate success is 100% under every policy at the default gap. A rejected legitimate client retries with a fresh challenge and gets in, so the cost of strictness shows up as latency and wasted work rather than failures. P1 rejects about 1.5 legitimate stale proofs per run and raises P95 latency slightly (3.05 s vs 2.99 s). P8 admits every legitimate stale proof in the default setting, because legitimate stale proofs appear in the first ~0.6 s after the rise, before the attacker's batch at t = 21. When the attacker instead races legitimate clients at the rise instant (`rise_race`, t = 20 s, f = 1.0, see below), P4, P7 and P8 reject all 1.5 legitimate stale proofs and the attacker captures 100% of the admitted debt. P8 cuts attacker admissions by about 10× relative to P2. The grace window (P3) offers no protection when the attacker submits one second after the rise.

Under the flip attacker, P4's global quota renews in the next epoch, so it admits the attacker's whole stock (155.3), and P5 admits 100. P8 admits 31.8 and P7 admits 22.9.

### RQ3: repeated transitions

![RQ3](../figures/rq3_transition_amplification.png)

When the global budget is the binding limit (f = 1, ρ = 0), fixed-epoch accounting admits 31.6 attacker proofs whether the difficulty rises once, twice or three times. The reset-per-transition counterfactual admits 31.6, 63.2 and 94.7, an amplification of 3.00×. With the default caps (f = 0.5, ρ = 0.5), new epochs bring new per-client caps, but the persistent budget plus replenishment keeps P8 at 33.7 after three rises, against 48.0 for reset-per-transition. P7 under reset-per-transition grows less (2.2×), because its pressure signal shrinks the next epoch's pool.

### RQ4: peak versus submission-time debt

![RQ4](../figures/rq4_debt_mode.png)

Here the flip attacker also submits one second after the fall (t = 29). Proofs issued before t = 20 are stale (the peak was 12), but under submission-time debt they cost nothing at t = 29. P8 with submission-time debt admits 95.0 attacker proofs and grants a 293.5-unit discount, yet charges only 104.0 units. The budget accounting holds, but it no longer bounds the discount actually given. Peak debt admits 31.8 and grants exactly what it charges (104.0). Peak debt had no measurable cost for legitimate clients in this workload: latency and legitimate stale rejections are identical in both modes. The conservative overcharge after a decrease (section 15 of the design) did not bind.

### RQ5: adaptive versus static caps

![RQ5](../figures/rq5_adaptive_vs_static.png)

Against a single-identity flip attacker, P7 admits 22.9 stale proofs, P7 with κ = 0 admits 27.0 and P8 admits 31.8. Redistribution (the past-debt penalty on the attacker's weight) and restriction (pressure shrinking the pool) each account for roughly half of the 28% reduction. With m ≥ 4 identities the attacker holds enough caps that the global budget binds, and the three policies coincide (31.6 admissions, 95.7% capture). In the default workload legitimate clients never come close to their caps, so Jain's index over legitimate success is 1.000 for both. Under the contended multi-epoch flip workload (40 slow clients, Q = 60, f = 0.5, ρ = 2.0, mean wait 1.5 s; `contended_fairness.png`), P7's adaptive allocation separates sharply from P8 at the same total discount (~126 units):

![Contended multi-epoch flip](../figures/contended_fairness.png)

| policy | legit stale admitted | legit stale rejected | attacker stale admitted | attacker capture | Jain (success) | Jain (caps) |
|---|---|---|---|---|---|---|
| P8 | 12.7 | 25.5 | 29.4 | 69.9% | 1.000 | 1.000 |
| P7k0 | 19.0 | 19.1 | 23.0 | 54.8% | 1.000 | 0.988 |
| P7 | 20.9 | 16.9 | 21.0 | 50.1% | 1.000 | 0.990 |

P7 admits 65% more legitimate stale proofs than P8 (20.9 vs 12.7), cuts legitimate stale rejections by 34% (16.9 vs 25.5), and lowers attacker capture from 69.9% to 50.1%. Redistribution (`P7k0`) drives most of the gain and pressure shrinking (`P7`) adds the remainder, while P7's cap Jain index stays near 1.0 (0.990).

### RQ6: verification-time difficulty (P6)

![RQ6](../figures/rq6_p6_cost.png)

P6 grants no stale discount. Attacker proofs are accepted only when they happen to reach the new difficulty (38.8 of 155 at gap 2, a 25% chance per proof), and the attacker then pays about 2^12 hashes per admission (4,223). The cost falls on legitimate clients: about one legitimate stale proof per run is rejected and must be continued, slightly raising latency (P95 3.03 s vs 2.99 s for P8) and wasted work. The effect grows with the gap. Unlike P8, P6 needs no state beyond the replay set.

### RQ7: overhead

![RQ7](../figures/rq7_overhead.png)

Every policy needs about 3 cryptographic operations per submission: the challenge HMAC, the identity HMAC and one hash. Rejections that stop before the work check cost fewer. Replay state peaks at 2.7 to 6.3 KB; it is larger for permissive policies, which admit more proofs. The difficulty log stays at 32 B. Stale accounting is 58 to 84 B for P4, P5 and P8, and 1.8 KB for P7, which keeps per-client history and signals.

### Other sweeps

The admitted attacker count scales linearly with Q and f for the budget policies (8, 16, 33 and 83 proofs for Q = 50, 100, 200 and 500). Replenishment ρ ∈ {0, 0.5, 2} and grace T ∈ {1, 3, 5, 10} had no effect in the single-transition default setting, where the per-client cap binds before the budget and the attacker submits within one second of the rise. Slow clients hold three times as many stale proofs as fast ones. At gap 6 (10 → 16), 2.2% of legitimate requests fail under every policy, because a slow client needs about 33 s per proof. That is a workload limit, not a policy effect.

Four additional targeted sweeps confirm the expected boundary behaviors:

* **Replenishment when budget-bound (`replenish_budget.png`).** With f = 1.0 under the flip attacker, raising ρ from 0.0 to 0.5 to 2.0 increases attacker admissions from 31.6 to 33.2 to 41.1 (discount 99.0 to 108.0 to 132.0 units) identically for P7 and P8.
* **Grace against a delayed attacker (`grace_delayed.png`).** When the attacker submits 4 s after the rise, grace windows shorter than 4 s (T = 1, 3) admit zero attacker proofs while still admitting 1.4–1.5 legitimate stale proofs; windows longer than 4 s (T = 5, 10) admit 155.3 (P3), 98.5 (P4) and 50.0 (P5).
* **Rise-instant race (`rise_race.png`).** When the attacker submits at the exact rise instant (t = 20 s, f = 1.0), P4, P7 and P8 let the attacker capture 100% of admitted stale debt (100.0 for P4; 33.0 for P7/P8) and reject all 1.5 legitimate stale proofs. Only P5 (per-client count quota) preserves the legitimate stale proofs, at the cost of admitting 100.0 attacker proofs (98.5% capture).
* **Gap 6 with headroom (`gap6_q200.png`).** Raising Q to 200 with f = 1.0 lifts the per-client cap above one stale proof's debt (63 units). P7 and P8 then admit 1.4 legitimate stale proofs and 1.6 attacker proofs (189.0 units, 52.2% capture), whereas P6 admits 1.0 legitimate and 2.2 attacker proofs with zero discount.

![Replenishment budget-bound](../figures/replenish_budget.png)

![Grace delayed attacker](../figures/grace_delayed.png)

![Rise-instant race](../figures/rise_race.png)

![Gap 6 with Q = 200](../figures/gap6_q200.png)

## 8. Limitations

* This is a Python model, not the base paper's kernel implementation. k-solution puzzles and game-theoretic difficulty selection are not reproduced.
* Identities are assumed. Multi-identity attackers get more caps and dilute P7's allocation; we measure this but do not solve it.
* Debt is an expected-work quantity, not the work actually performed. Peak debt can overcharge after a decrease; this did not bind in our workload.
* Results hold for the evaluated workloads. In the default setting legitimate stale demand is low (about 1 to 4 stale proofs per run), which is why legitimate success saturates; the contended multi-epoch sweep separates P7 from P8 on legitimate stale admissions (20.9 vs 12.7), though request-level success still saturates at 100% because clients retry. Attacker timing and pacing are modelling choices, and `rise_race` shows that a synchronized attacker submitting at the rise instant can starve legitimate stale proofs under global-budget policies.
* Sweeps use sampled solving. Real solving is used for correctness tests and agrees with the sampled distributions.
* I1 bounds the discount granted through stale admissions, not the attack as a whole. Under submission-time debt it bounds only the charged debt (RQ4).

## 9. Conclusion

Accepting stale proofs at their issued difficulty hands an attacker a discount that grows exponentially with the gap. Count quotas only cap it per epoch. Verification-time checking removes it, at a cost to legitimate clients. Charging peak-based transition debt against a persistent budget with per-client caps bounds the aggregate discount, admits every legitimate stale proof when the attacker lags the rise, and is immune to both flips and repeated transitions. Adaptive caps cut returning single-identity attacker admissions by 28% and, under contended multi-epoch demand, admit 65% more legitimate stale proofs while lowering attacker capture from 69.9% to 50.1%, at a cost of about 1.8 KB of state. Against a synchronized attacker racing at the exact rise instant, global-budget policies remain vulnerable to stale-budget starvation.

## References

* T. Aura, P. Nikander, J. Leiwo. DoS-Resistant Authentication with Client Puzzles. *8th International Security Protocols Workshop*, LNCS 2133, Springer, 2000.
* A. Back. Hashcash — A Denial of Service Counter-Measure. Technical report, August 2002.
* L. Chen, P. Morrissey, N. P. Smart, B. Warinschi. Security Notions and Generic Constructions for Client Puzzles. *ASIACRYPT 2009*, LNCS 5912, pp. 505–523, Springer, 2009. doi:10.1007/978-3-642-10366-7_30.
* C. Dwork, M. Naor. Pricing via Processing or Combatting Junk Mail. *CRYPTO 1992*, Springer, 1992.
* W.-c. Feng, E. Kaiser, W.-c. Feng, A. Luu. The Design and Implementation of Network Puzzles. *IEEE INFOCOM 2005*, 2005.
* A. Juels, J. Brainard. Client Puzzles: A Cryptographic Countermeasure Against Connection Depletion Attacks. *NDSS 1999*, February 1999.
* B. Laurie, R. Clayton. "Proof-of-Work" Proves Not to Work. *Workshop on the Economics of Information Security (WEIS)*, May 2004.
* M. A. Noureddine, A. M. Fawaz, A. Hsu, C. Guldner, S. Vijay, T. Başar, W. H. Sanders. Revisiting Client Puzzles for State Exhaustion Attacks Resilience. *49th Annual IEEE/IFIP International Conference on Dependable Systems and Networks (DSN)*, 2019.
* D. Stebila, L. Kuppusamy, J. Rangasamy, C. Boyd, J. González Nieto. Stronger Difficulty Notions for Client Puzzles and Denial-of-Service-Resistant Protocols. *CT-RSA 2011*, LNCS 6558, pp. 284–301, Springer, 2011. doi:10.1007/978-3-642-19074-2_19.
* X. Wang, M. K. Reiter. Defending against Denial-of-Service Attacks with Puzzle Auctions. *IEEE Symposium on Security and Privacy (S&P)*, 2003.
