"""Scenarios and the single-run builder (DESIGN.md sections 11 and 12).

:func:`run_simulation` wires one seeded run together: a verifier with the
chosen policy, the difficulty schedule, legitimate clients, the attacker and
the engine. It returns a :class:`RunResult` with the event rows, the
per-request outcomes and what the post-run audit needs.
"""

from __future__ import annotations

import random
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..policies import (
    P1RejectAll,
    P2Expiry,
    P3Grace,
    P4GlobalQuota,
    P5ClientQuota,
    P6CurrentDifficulty,
    P7Adaptive,
    P8StaticCaps,
)
from ..policies.base import Policy
from ..protocol.authentication import ClientRegistry
from ..protocol.config import Config
from ..protocol.verifier import Verifier
from .attackers import Attacker, FlipAttacker, PrecomputationAttacker
from .clients import HASH_RATES, LegitClient, Request, assign_profiles, make_solver
from .engine import Engine, derive_rng

# label -> (policy class, config overrides applied on top of the run config)
POLICIES: Dict[str, Tuple[Callable[[Config], Policy], Dict[str, Any]]] = {
    "P1": (P1RejectAll, {}),
    "P2": (P2Expiry, {}),
    "P3": (P3Grace, {}),
    "P4": (P4GlobalQuota, {}),
    "P5": (P5ClientQuota, {}),
    "P6": (P6CurrentDifficulty, {}),
    "P7": (P7Adaptive, {}),
    "P7k0": (P7Adaptive, {"kappa": 0.0}),  # redistribution only, no restriction
    "P8": (P8StaticCaps, {}),
}
ALL_POLICIES = tuple(POLICIES)
BUDGET_POLICIES = frozenset({"P7", "P7k0", "P8"})

ATTACKERS = ("none", "precompute", "flip")
FLIP_PERIOD = 16.0  # a rise every 16 s
FLIP_HIGH_FOR = 8.0  # the difficulty stays high for 8 s, then falls back


@dataclass(frozen=True)
class Scenario:
    """Workload and attack. Protocol and accounting parameters live in :class:`Config`."""

    name: str = "precompute"
    low: int = 10
    high: int = 12
    rise_time: float = 20.0
    transitions: int = 1  # number of rises; between rises the difficulty falls back
    attacker: str = "precompute"  # "none", "precompute" or "flip"
    submit_on_fall: bool = False  # flip only: also submit one second after each fall
    submit_delay: float = 1.0  # seconds after each rise (or fall) before submitting
    identities: int = 1  # m
    attacker_budget: int = 160_000  # H_a, hashes
    attacker_rate: float = 16_000.0  # hashes per second
    n_legit: int = 20
    client_profile: str = "mix"  # "mix", "slow", "medium" or "fast"
    mean_wait: float = 5.0
    max_retries: int = 3
    retry_window: float = 60.0
    probes: bool = True

    def __post_init__(self) -> None:
        if self.attacker not in ATTACKERS:
            raise ValueError(f"attacker must be one of {ATTACKERS}")
        if self.transitions < 1:
            raise ValueError("transitions must be >= 1")
        if self.identities < 1:
            raise ValueError("identities must be >= 1")
        if self.submit_delay < 0.0:
            raise ValueError("submit_delay must be >= 0")
        if self.client_profile != "mix" and self.client_profile not in HASH_RATES:
            raise ValueError(f"unknown client profile {self.client_profile!r}")

    def with_(self, **changes: Any) -> "Scenario":
        return replace(self, **changes)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Scenario":
        unknown = set(data) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown scenario keys: {sorted(unknown)}")
        return cls(**data)

    # -- timeline ----------------------------------------------------------------
    def rises(self) -> List[float]:
        return [self.rise_time + i * FLIP_PERIOD for i in range(self.transitions)]

    def falls(self) -> List[float]:
        return [t + FLIP_HIGH_FOR for t in self.rises()[:-1]]

    def schedule(self) -> List[Tuple[float, int]]:
        """Difficulty changes [(t, d)], low -> high at each rise and back between rises."""
        changes = [(t, self.high) for t in self.rises()] + [(t, self.low) for t in self.falls()]
        return sorted(changes)

    def solve_windows(self) -> List[Tuple[float, float]]:
        """Intervals during which the difficulty is low."""
        if self.attacker == "precompute":
            return [(0.0, self.rises()[0])]
        starts = [0.0] + self.falls()
        return list(zip(starts, self.rises()))

    def submit_times(self) -> List[float]:
        times = [t + self.submit_delay for t in self.rises()]
        if self.attacker == "precompute":
            return times[:1]
        if self.submit_on_fall:
            times += [t + self.submit_delay for t in self.falls()]
        return sorted(times)


def build_config(policy_label: str, config: Config) -> Config:
    _, overrides = POLICIES[policy_label]
    return config.with_(**overrides) if overrides else config


@dataclass
class RunResult:
    policy: str
    scenario: Scenario
    config: Config
    seed: int
    engine: Engine
    clients: List[LegitClient]
    attacker: Optional[Attacker]
    run_length: float  # time of the last processed event (>= config.run_length when draining)

    @property
    def rows(self) -> List[Dict[str, Any]]:
        return self.engine.rows

    @property
    def verifier(self) -> Verifier:
        return self.engine.verifier

    @property
    def requests(self) -> List[Request]:
        out: List[Request] = []
        for c in self.clients:
            out.extend(c.requests)
        return out


def run_simulation(
    policy_label: str,
    config: Config,
    scenario: Scenario,
    seed: int,
    *,
    check_invariants: bool = True,
) -> RunResult:
    """One seeded run. Legitimate arrivals stop at ``config.run_length``; the
    engine then drains the remaining events so every request has an outcome."""
    if policy_label not in POLICIES:
        raise ValueError(f"unknown policy {policy_label!r}; expected one of {ALL_POLICIES}")
    cfg = build_config(policy_label, config).with_(initial_difficulty=scenario.low)
    policy_cls, _ = POLICIES[policy_label]
    server_rng = derive_rng(seed, "server")
    verifier = Verifier(
        policy_cls(cfg),
        cfg,
        registry=ClientRegistry(rng=derive_rng(seed, "registry")),
        server_key=server_rng.getrandbits(256).to_bytes(32, "big"),
        rng=server_rng,
    )
    profiles = assign_profiles(scenario.n_legit, scenario.client_profile)
    legit_ids = [f"L{i:02d}-{p}" for i, p in enumerate(profiles)]
    for cid in legit_ids:
        verifier.register_client(cid)
    attacker_ids: List[str] = []
    if scenario.attacker != "none":
        attacker_ids = [f"A{i:02d}" for i in range(scenario.identities)]
        for aid in attacker_ids:
            verifier.register_client(aid, is_attacker=True)

    engine = Engine(
        verifier,
        seed=seed,
        scenario=scenario.name,
        policy_label=policy_label,
        check_invariants=check_invariants,
    )
    for t, d in scenario.schedule():
        engine.schedule_difficulty(t, d)
    engine.start_pruning(cfg.run_length)

    clients: List[LegitClient] = []
    for cid, prof in zip(legit_ids, profiles):
        c = LegitClient(
            engine,
            cid,
            HASH_RATES[prof],
            make_solver(cfg.solve_mode, verifier.backend, engine.rng(f"solve:{cid}")),
            engine.rng(f"wait:{cid}"),
            stop_time=cfg.run_length,
            mean_wait=scenario.mean_wait,
            max_retries=scenario.max_retries,
            retry_window=scenario.retry_window,
        )
        c.start()
        clients.append(c)

    attacker: Optional[Attacker] = None
    if scenario.attacker != "none":
        cls = PrecomputationAttacker if scenario.attacker == "precompute" else FlipAttacker
        arng = engine.rng("attacker")
        attacker = cls(
            engine,
            attacker_ids,
            make_solver(cfg.solve_mode, verifier.backend, arng),
            arng,
            hash_budget=scenario.attacker_budget,
            hash_rate=scenario.attacker_rate,
            low_difficulty=scenario.low,
            solve_windows=scenario.solve_windows(),
            submit_times=scenario.submit_times(),
            probes=scenario.probes,
        )
        attacker.start()

    engine.run()
    engine.finish()
    return RunResult(
        policy=policy_label,
        scenario=scenario,
        config=cfg,
        seed=seed,
        engine=engine,
        clients=clients,
        attacker=attacker,
        run_length=max(cfg.run_length, engine.last_time),
    )
