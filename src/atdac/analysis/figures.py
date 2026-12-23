"""Figures for each research question, regenerated from ``summary.csv`` (DESIGN.md section 1).

Every figure reads only the experiment output files, so
``python scripts/make_figures.py`` rebuilds all of them from the CSVs.
Error bars are the 95% interval of the mean over seeds.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from ..experiments.runner import read_summary  # noqa: E402

# Reference categorical palette, light mode, fixed order (never cycled).
SERIES = ("#2a78d6", "#eb6834", "#1baf7a", "#eda100")
BAR = "#2a78d6"
HIGHLIGHT = "#eb6834"
INK = "#0b0b0b"
INK_2 = "#52514e"
GRID = "#e4e3df"
SURFACE = "#fcfcfb"

POLICY_ORDER = ("P1", "P2", "P3", "P4", "P5", "P6", "P7", "P7k0", "P8")


def _style() -> None:
    plt.rcParams.update(
        {
            "figure.facecolor": SURFACE,
            "axes.facecolor": SURFACE,
            "axes.edgecolor": GRID,
            "axes.labelcolor": INK_2,
            "axes.titlecolor": INK,
            "axes.titlesize": 10,
            "axes.labelsize": 9,
            "axes.grid": True,
            "axes.axisbelow": True,
            "grid.color": GRID,
            "grid.linewidth": 0.6,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "xtick.color": INK_2,
            "ytick.color": INK_2,
            "xtick.labelsize": 8,
            "ytick.labelsize": 8,
            "legend.fontsize": 8,
            "legend.frameon": False,
            "lines.linewidth": 2,
            "lines.markersize": 6,
            "font.size": 9,
        }
    )


class Summary:
    """Index over summary.csv: ``get(sweep, setting, policy, metric)`` -> row or None."""

    def __init__(self, rows: Sequence[Dict[str, Any]]) -> None:
        self._idx = {(r["sweep"], r["setting"], r["policy"], r["metric"]): r for r in rows}
        self.sweeps = sorted({r["sweep"] for r in rows})

    @classmethod
    def load(cls, results_dir: str) -> "Summary":
        return cls(read_summary(os.path.join(results_dir, "summary.csv")))

    def get(self, sweep: str, setting: str, policy: str, metric: str) -> Optional[Dict[str, Any]]:
        return self._idx.get((sweep, setting, policy, metric))

    def mean(self, *key: str) -> Optional[float]:
        r = self.get(*key)
        return None if r is None else r["mean"]

    def mean_err(self, *key: str) -> Tuple[Optional[float], float]:
        r = self.get(*key)
        if r is None or r["mean"] is None:
            return None, 0.0
        lo = r["ci95_low"] if r["ci95_low"] is not None else r["mean"]
        return r["mean"], r["mean"] - lo

    def settings(self, sweep: str) -> List[str]:
        seen: List[str] = []
        for (s, setting, _, _) in self._idx:
            if s == sweep and setting not in seen:
                seen.append(setting)
        return seen

    def policies(self, sweep: str) -> List[str]:
        got = {p for (s, _, p, _) in self._idx if s == sweep}
        return [p for p in POLICY_ORDER if p in got]

    def has(self, sweep: str) -> bool:
        return sweep in self.sweeps


def _bars(ax, labels: Sequence[str], values: Sequence[Optional[float]], errs: Sequence[float],
          highlight: Sequence[str] = ()) -> None:
    xs = list(range(len(labels)))
    vals = [0.0 if v is None else v for v in values]
    colors = [HIGHLIGHT if lab in highlight else BAR for lab in labels]
    ax.bar(xs, vals, width=0.6, color=colors, edgecolor=SURFACE, linewidth=2)
    ax.errorbar(xs, vals, yerr=errs, fmt="none", ecolor=INK_2, elinewidth=1, capsize=2)
    ax.set_xticks(xs)
    ax.set_xticklabels(labels)
    ax.grid(axis="x", visible=False)


MARKERS = ("o", "s", "^", "D")


def _line(ax, xs, ys, errs, label: str, i: int, marker: Optional[str] = None, dodge: float = 0.0,
          log_x: bool = False) -> None:
    """One series. ``dodge`` shifts it sideways (x units, or octaves on a log axis) so
    series that coincide stay visible."""
    pts = [(x, y, e) for x, y, e in zip(xs, ys, errs) if y is not None]
    if not pts:
        return
    px, py, pe = zip(*pts)
    px = [x * 2 ** dodge if log_x else x + dodge for x in px]
    marker = marker or MARKERS[i % len(MARKERS)]
    ax.errorbar(px, py, yerr=pe, label=label, color=SERIES[i], marker=marker, capsize=2,
                markeredgecolor=SURFACE, markeredgewidth=1.5)


def _save(fig, out_dir: str, name: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, name)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


# ---------------------------------------------------------------------------
# One function per research question
# ---------------------------------------------------------------------------


def fig_policies(s: Summary, out: str, sweep: str = "default", setting: str = "default",
                 name: str = "rq2_policies.png", title: str = "") -> Optional[str]:
    """RQ2: attacker stale admissions, legitimate cost and latency for every policy."""
    if not s.has(sweep):
        return None
    pols = s.policies(sweep)
    panels = [
        ("stale_attacker_admissions", "Attacker stale admissions"),
        ("legit_stale_rejected", "Legitimate stale proofs rejected"),
        ("lat_p95", "Legitimate latency P95 (s)"),
    ]
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.2))
    for ax, (metric, label) in zip(axes, panels):
        vals, errs = zip(*(s.mean_err(sweep, setting, p, metric) for p in pols))
        _bars(ax, pols, vals, errs, highlight=("P7", "P8"))
        ax.set_title(label)
    fig.suptitle(title or f"Policies under the {setting} setting (mean, 95% CI)", fontsize=10, color=INK)
    return _save(fig, out, name)


def fig_discount(s: Summary, out: str) -> Optional[str]:
    """RQ1 and RQ6: work the attacker pays per stale admission against the intended 2^d."""
    if not s.has("gap"):
        return None
    settings = s.settings("gap")
    highs = [int(x.split("to")[1]) for x in settings]
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    ax = axes[0]
    for i, pol in enumerate(("P2", "P6", "P8")):
        vals, errs = zip(*(s.mean_err("gap", st, pol, "work_per_admission") for st in settings))
        _line(ax, highs, vals, errs, pol, i, dodge=(i - 1) * 0.08)
    ax.plot(highs, [2**h for h in highs], color=INK_2, linestyle="--", linewidth=1.2, label="intended 2^d")
    ax.set_yscale("log", base=2)
    ax.set_xlabel("difficulty after the rise (from 10)")
    ax.set_title("Attacker hashes per stale admission")
    ax.legend()
    ax = axes[1]
    for i, pol in enumerate(("P2", "P6", "P8")):
        vals, errs = zip(*(s.mean_err("gap", st, pol, "stale_attacker_admissions") for st in settings))
        _line(ax, highs, vals, errs, pol, i, dodge=(i - 1) * 0.08)
    ax.set_xlabel("difficulty after the rise (from 10)")
    ax.set_title("Attacker stale admissions")
    ax.legend()
    return _save(fig, out, "rq1_discount_by_gap.png")


def fig_amplification(s: Summary, out: str) -> Optional[str]:
    """RQ3: repeated transitions under fixed epochs vs reset-per-transition."""
    if not s.has("transitions"):
        return None
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4), sharey=False)
    for ax, caps, title in (
        (axes[0], "default", "f = 0.5, rho = 0.5 (caps bind)"),
        (axes[1], "budget", "f = 1.0, rho = 0 (budget binds)"),
    ):
        i = 0
        for pol in ("P8", "P7"):
            for mode in ("epoch", "transition"):
                ks, vals, errs = [], [], []
                for k in (1, 2, 3):
                    v, e = s.mean_err("transitions", f"{caps}_k{k}_{mode}", pol, "stale_attacker_admissions")
                    ks.append(k)
                    vals.append(v)
                    errs.append(e)
                _line(ax, ks, vals, errs, f"{pol}, reset per {mode}", i, dodge=(i - 1.5) * 0.04)
                i += 1
        ax.set_xticks([1, 2, 3])
        ax.set_xlabel("number of difficulty rises")
        ax.set_title(title)
        ax.set_ylim(bottom=0)
    axes[0].set_ylabel("attacker stale admissions")
    axes[1].legend()
    return _save(fig, out, "rq3_transition_amplification.png")


def fig_debt_mode(s: Summary, out: str) -> Optional[str]:
    """RQ4: peak vs submission-time debt against the flip attacker."""
    if not s.has("debt_mode"):
        return None
    pols = [p for p in ("P7", "P8") if p in s.policies("debt_mode")]
    modes = ("peak", "submission")
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.2))
    panels = (
        ("stale_attacker_admissions", "Attacker stale admissions"),
        ("total_debt_units", "Discount granted (units)"),
        ("lat_p95", "Legitimate latency P95 (s)"),
    )
    width = 0.36
    for ax, (metric, label) in zip(axes, panels):
        for j, mode in enumerate(modes):
            xs = [i + (j - 0.5) * width for i in range(len(pols))]
            vals, errs = zip(*(s.mean_err("debt_mode", mode, p, metric) for p in pols))
            vals = [0.0 if v is None else v for v in vals]
            ax.bar(xs, vals, width=width, color=SERIES[j], edgecolor=SURFACE, linewidth=2, label=f"{mode} debt")
            ax.errorbar(xs, vals, yerr=errs, fmt="none", ecolor=INK_2, elinewidth=1, capsize=2)
        ax.set_xticks(range(len(pols)))
        ax.set_xticklabels(pols)
        ax.grid(axis="x", visible=False)
        ax.set_title(label)
    axes[0].set_ylim(0, axes[0].get_ylim()[1] * 1.25)
    axes[0].legend(loc="upper left", ncol=2)
    fig.suptitle("Flip attacker that also submits after the fall", fontsize=10, color=INK)
    return _save(fig, out, "rq4_debt_mode.png")


def fig_adaptive(s: Summary, out: str) -> Optional[str]:
    """RQ5: P7 (and P7 with kappa = 0) against P8, by number of attacker identities."""
    if not s.has("identities") and not s.has("adaptive"):
        return None
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.2))
    pols = ("P8", "P7", "P7k0")
    if s.has("adaptive"):
        settings = s.settings("adaptive")
        width = 0.26
        for j, pol in enumerate(pols):
            xs = [i + (j - 1) * width for i in range(len(settings))]
            vals, errs = zip(*(s.mean_err("adaptive", st, pol, "stale_attacker_admissions") for st in settings))
            vals = [0.0 if v is None else v for v in vals]
            axes[0].bar(xs, vals, width=width, color=SERIES[j], edgecolor=SURFACE, linewidth=2, label=pol)
            axes[0].errorbar(xs, vals, yerr=errs, fmt="none", ecolor=INK_2, elinewidth=1, capsize=2)
        axes[0].set_xticks(range(len(settings)))
        axes[0].set_xticklabels(settings)
        axes[0].grid(axis="x", visible=False)
        axes[0].set_title("Flip attacker: stale admissions")
        axes[0].set_ylim(0, axes[0].get_ylim()[1] * 1.3)
        axes[0].legend(loc="upper center", ncol=3)
    if s.has("identities"):
        settings = s.settings("identities")
        ms = [int(x[1:]) for x in settings]
        for ax, metric, label in (
            (axes[1], "stale_attacker_admissions", "Attacker stale admissions"),
            (axes[2], "attacker_capture", "Attacker share of stale debt"),
        ):
            for i, pol in enumerate(pols):
                vals, errs = zip(*(s.mean_err("identities", st, pol, metric) for st in settings))
                _line(ax, ms, vals, errs, pol, i, dodge=(i - 1) * 0.08, log_x=True)
            ax.set_xscale("log", base=2)
            ax.set_xticks(ms)
            ax.set_xticklabels([str(m) for m in ms])
            ax.set_xlabel("attacker identities m")
            ax.set_title(label)
        axes[1].legend()
        axes[1].text(0.98, 0.04, "P7, P7k0 and P8 coincide for m >= 4", transform=axes[1].transAxes,
                     ha="right", fontsize=7, color=INK_2)
    return _save(fig, out, "rq5_adaptive_vs_static.png")


def fig_p6(s: Summary, out: str) -> Optional[str]:
    """RQ6: P6 against P1 and P8 on legitimate latency and wasted work."""
    if not s.has("gap"):
        return None
    settings = s.settings("gap")
    highs = [int(x.split("to")[1]) for x in settings]
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    for ax, metric, label in (
        (axes[0], "lat_p95", "Legitimate latency P95 (s)"),
        (axes[1], "legit_wasted_hashes", "Legitimate hashes wasted on rejections"),
    ):
        for i, pol in enumerate(("P1", "P6", "P8")):
            vals, errs = zip(*(s.mean_err("gap", st, pol, metric) for st in settings))
            _line(ax, highs, vals, errs, pol, i, dodge=(i - 1) * 0.08)
        ax.set_xlabel("difficulty after the rise (from 10)")
        ax.set_title(label)
        ax.legend()
    return _save(fig, out, "rq6_p6_cost.png")


def fig_overhead(s: Summary, out: str) -> Optional[str]:
    """RQ7: verification operations per submission and peak state size."""
    if not s.has("default"):
        return None
    pols = s.policies("default")
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.2))
    for ax, metric, label in (
        (axes[0], "mean_ops", "Hash + HMAC ops per submission"),
        (axes[1], "mem_replay", "Peak replay state (bytes)"),
        (axes[2], "mem_acct", "Peak stale accounting (bytes)"),
    ):
        vals, errs = zip(*(s.mean_err("default", "default", p, metric) for p in pols))
        _bars(ax, pols, vals, errs, highlight=("P7", "P8"))
        ax.set_title(label)
    return _save(fig, out, "rq7_overhead.png")


def fig_sweeps(s: Summary, out: str) -> Optional[str]:
    """One-factor sweeps of Q, f, rho and grace T: attacker stale admissions."""
    specs = (
        ("budget", "Budget Q (units)", lambda st: float(st[1:])),
        ("caps", "Cap fraction f", lambda st: float(st[1:])),
        ("replenish", "Replenishment rho (units/s)", lambda st: float(st[3:])),
        ("grace", "Grace T (s)", lambda st: float(st[1:])),
    )
    specs = [sp for sp in specs if s.has(sp[0])]
    if not specs:
        return None
    fig, axes = plt.subplots(1, len(specs), figsize=(3.2 * len(specs), 3.2))
    if len(specs) == 1:
        axes = [axes]
    for ax, (sweep, label, parse) in zip(axes, specs):
        settings = s.settings(sweep)
        xs = [parse(st) for st in settings]
        span = (max(xs) - min(xs)) or 1.0
        pols = s.policies(sweep)[:4]
        for i, pol in enumerate(pols):
            vals, errs = zip(*(s.mean_err(sweep, st, pol, "stale_attacker_admissions") for st in settings))
            _line(ax, xs, vals, errs, pol, i, dodge=(i - (len(pols) - 1) / 2) * 0.015 * span)
        ax.set_xlabel(label)
        ax.set_ylim(bottom=0)
        ax.legend()
    axes[0].set_ylabel("attacker stale admissions")
    return _save(fig, out, "sweeps_attacker_admissions.png")


def fig_speed(s: Summary, out: str) -> Optional[str]:
    """Client speed profile: legitimate latency P95 per policy."""
    if not s.has("speed"):
        return None
    settings = s.settings("speed")
    pols = [p for p in ("P1", "P6", "P8") if p in s.policies("speed")]
    fig, ax = plt.subplots(figsize=(5.5, 3.2))
    width = 0.26
    for j, pol in enumerate(pols):
        xs = [i + (j - 1) * width for i in range(len(settings))]
        vals, errs = zip(*(s.mean_err("speed", st, pol, "lat_p95") for st in settings))
        vals = [0.0 if v is None else v for v in vals]
        ax.bar(xs, vals, width=width, color=SERIES[j], edgecolor=SURFACE, linewidth=2, label=pol)
        ax.errorbar(xs, vals, yerr=errs, fmt="none", ecolor=INK_2, elinewidth=1, capsize=2)
    ax.set_xticks(range(len(settings)))
    ax.set_xticklabels(settings)
    ax.grid(axis="x", visible=False)
    ax.set_title("Legitimate latency P95 (s) by client speed")
    ax.legend()
    return _save(fig, out, "speed_latency.png")


def fig_replenish_budget(s: Summary, out: str) -> Optional[str]:
    """Option B: replenishment rho when the global budget binds (f = 1.0, flip attacker)."""
    if not s.has("replenish_budget"):
        return None
    settings = s.settings("replenish_budget")
    xs = [float(st.split("_")[0][3:]) for st in settings]
    pols = s.policies("replenish_budget")
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.2))
    for ax, metric, label in (
        (axes[0], "stale_attacker_admissions", "Attacker stale admissions"),
        (axes[1], "total_debt_units", "Discount granted (units)"),
    ):
        span = (max(xs) - min(xs)) or 1.0
        for i, pol in enumerate(pols):
            vals, errs = zip(*(s.mean_err("replenish_budget", st, pol, metric) for st in settings))
            _line(ax, xs, vals, errs, pol, i, dodge=(i - (len(pols) - 1) / 2) * 0.02 * span)
        ax.set_xlabel("replenishment rate rho (units/s)")
        ax.set_title(label)
        ax.set_ylim(bottom=0)
        ax.legend()
    fig.suptitle("Replenishment sweep when global budget binds (f = 1.0, flip)", fontsize=10, color=INK)
    return _save(fig, out, "replenish_budget.png")


def fig_grace_delayed(s: Summary, out: str) -> Optional[str]:
    """Option B: grace T sweep against a delayed attacker (submit at rise + 4 s)."""
    if not s.has("grace_delayed"):
        return None
    settings = s.settings("grace_delayed")
    xs = [float(st.split("_")[0][1:]) for st in settings]
    pols = s.policies("grace_delayed")
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.2))
    for ax, metric, label in (
        (axes[0], "stale_attacker_admissions", "Attacker stale admissions"),
        (axes[1], "legit_stale_admissions", "Legitimate stale admissions"),
    ):
        span = (max(xs) - min(xs)) or 1.0
        for i, pol in enumerate(pols):
            vals, errs = zip(*(s.mean_err("grace_delayed", st, pol, metric) for st in settings))
            _line(ax, xs, vals, errs, pol, i, dodge=(i - (len(pols) - 1) / 2) * 0.015 * span)
        ax.axvline(4.0, color=INK_2, linestyle="--", linewidth=1, label="attacker submit (4 s)")
        ax.set_xlabel("grace window T (s)")
        ax.set_title(label)
        ax.set_ylim(bottom=0)
        ax.legend()
    fig.suptitle("Grace window sweep with delayed attacker (t = rise + 4 s)", fontsize=10, color=INK)
    return _save(fig, out, "grace_delayed.png")


def fig_contended(s: Summary, out: str) -> Optional[str]:
    """Option B: contended multi-epoch flip comparing P7, P7k0 and P8 fairness."""
    if not s.has("contended"):
        return None
    pols = [p for p in ("P8", "P7k0", "P7") if p in s.policies("contended")]
    setting = s.settings("contended")[0]
    panels = (
        ("legit_stale_admissions", "Legitimate stale admitted"),
        ("legit_stale_rejected", "Legitimate stale rejected"),
        ("stale_attacker_admissions", "Attacker stale admitted"),
    )
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.2))
    for ax, (metric, label) in zip(axes, panels):
        vals, errs = zip(*(s.mean_err("contended", setting, p, metric) for p in pols))
        _bars(ax, pols, vals, errs, highlight=("P7",))
        ax.set_title(label)
    fig.suptitle("Contended multi-epoch flip (40 slow clients, Q = 60, rho = 2.0)", fontsize=10, color=INK)
    return _save(fig, out, "contended_fairness.png")


def fig_rise_race(s: Summary, out: str) -> Optional[str]:
    """Option B: attacker submits at the rise instant (t = 20 s, f = 1.0)."""
    if not s.has("rise_race"):
        return None
    pols = s.policies("rise_race")
    setting = s.settings("rise_race")[0]
    panels = (
        ("stale_attacker_admissions", "Attacker stale admitted"),
        ("legit_stale_admissions", "Legitimate stale admitted"),
        ("legit_stale_rejected", "Legitimate stale rejected"),
    )
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.2))
    for ax, (metric, label) in zip(axes, panels):
        vals, errs = zip(*(s.mean_err("rise_race", setting, p, metric) for p in pols))
        _bars(ax, pols, vals, errs, highlight=("P7", "P8"))
        ax.set_title(label)
    fig.suptitle("Attacker submits at rise instant (t = 20 s, f = 1.0)", fontsize=10, color=INK)
    return _save(fig, out, "rise_race.png")


def fig_gap6_q200(s: Summary, out: str) -> Optional[str]:
    """Option B: gap 6 (10 -> 16, debt = 63) with Q = 200, f = 1.0 so cap exceeds one proof."""
    if not s.has("gap6_q200"):
        return None
    pols = s.policies("gap6_q200")
    setting = s.settings("gap6_q200")[0]
    panels = (
        ("legit_stale_admissions", "Legitimate stale admitted"),
        ("stale_attacker_admissions", "Attacker stale admitted"),
        ("total_debt_units", "Discount granted (units)"),
    )
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.2))
    for ax, (metric, label) in zip(axes, panels):
        vals, errs = zip(*(s.mean_err("gap6_q200", setting, p, metric) for p in pols))
        _bars(ax, pols, vals, errs, highlight=("P7", "P8"))
        ax.set_title(label)
    fig.suptitle("Gap 6 (10 → 16, debt = 63) with Q = 200, f = 1.0", fontsize=10, color=INK)
    return _save(fig, out, "gap6_q200.png")


ALL_FIGURES = (
    fig_policies,
    fig_discount,
    fig_amplification,
    fig_debt_mode,
    fig_adaptive,
    fig_p6,
    fig_overhead,
    fig_sweeps,
    fig_speed,
    fig_replenish_budget,
    fig_grace_delayed,
    fig_contended,
    fig_rise_race,
    fig_gap6_q200,
)


def make_figures(results_dir: str, out_dir: str) -> List[str]:
    """Regenerate every figure from ``results_dir/summary.csv``. Returns the written paths."""
    _style()
    s = Summary.load(results_dir)
    written: List[str] = []
    for fn in ALL_FIGURES:
        p = fn(s, out_dir)
        if p:
            written.append(p)
    if s.has("flip"):
        p = fig_policies(s, out_dir, sweep="flip", setting="flip", name="rq2_policies_flip.png",
                         title="Policies under the flip attacker (mean, 95% CI)")
        if p:
            written.append(p)
    return written
