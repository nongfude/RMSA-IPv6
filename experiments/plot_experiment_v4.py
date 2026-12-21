"""Plot the v4 method-comparison, ablation, and scale-trend results."""
from __future__ import annotations

import csv
import math
import statistics
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from scipy.stats import t

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "v4"
FIGURES = ROOT.parent / "figures" / "v4"
SCALES = (264, 528, 1056)
SEEDS = (42, 43, 44)
ATTACKS = ("blackhole", "ddos", "link_flooding")
ATTACK_LABELS = {"blackhole": "Blackhole", "ddos": "Satellite DDoS",
                 "link_flooding": "Link flooding"}
METHODS = ("SPR", "SMH", "MPTCP", "RMSA")
METHOD_COLORS = {"SPR": "#737373", "SMH": "#4daf4a",
                 "MPTCP": "#ff9f1c", "RMSA": "#2166ac"}
ABLATIONS = ("RMSA-no-complete-path", "RMSA-no-link-risk",
             "RMSA-no-node-risk", "RMSA-no-risk-evidence",
             "RMSA-no-q-update", "RMSA-no-feedback")
ABLATION_LABELS = {"RMSA-no-complete-path": "No complete-path set",
                   "RMSA-no-link-risk": "No link-risk mechanism",
                   "RMSA-no-node-risk": "No node-risk mechanism",
                   "RMSA-no-risk-evidence": "No risk evidence",
                   "RMSA-no-q-update": "No Q update",
                   "RMSA-no-feedback": "No packet feedback"}
ABLATION_COLORS = {"RMSA-no-complete-path": "#d73027",
                   "RMSA-no-link-risk": "#fc8d59",
                   "RMSA-no-node-risk": "#4575b4",
                   "RMSA-no-risk-evidence": "#66bd63",
                   "RMSA-no-q-update": "#8073ac",
                   "RMSA-no-feedback": "#984ea3"}


def read_rows(path: Path):
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def mean_ci(values):
    vals = [float(v) for v in values if v not in (None, "")]
    if not vals:
        return math.nan, math.nan
    mean = statistics.fmean(vals)
    if len(vals) < 2:
        return mean, 0.0
    half = t.ppf(.975, len(vals) - 1) * statistics.stdev(vals) / math.sqrt(len(vals))
    return mean, half


def summary_value(rows, scale, attack, method, metric):
    subset = [r for r in rows if int(r["scale"]) == scale and r["attack"] == attack
              and r["method"] == method]
    return mean_ci([r[metric] for r in subset])


def method_comparison():
    rows = read_rows(RESULTS / "security" / "summary.csv")
    fig, axes = plt.subplots(2, 3, figsize=(9.0, 4.6), sharex="col")
    x = np.arange(len(ATTACKS))
    width = .19
    for col, scale in enumerate(SCALES):
        for row_index, (metric, title) in enumerate((
                ("pdr", "Attack-period PDR"),
                ("target_hit", "Attacked-resource hit rate"))):
            ax = axes[row_index, col]
            for idx, method in enumerate(METHODS):
                means, errors = [], []
                for attack in ATTACKS:
                    mean, half = summary_value(rows, scale, attack, method, metric)
                    means.append(mean)
                    errors.append(half)
                ax.bar(x + (idx - 1.5) * width, means, width,
                       yerr=errors, capsize=2.2, label=method,
                       color=METHOD_COLORS[method], edgecolor="white", linewidth=.4)
            ax.set_ylim(0, 1.08)
            ax.grid(axis="y", color="#dddddd", linewidth=.6)
            ax.set_axisbelow(True)
            ax.spines[["top", "right"]].set_visible(False)
            if col == 0:
                ax.set_ylabel(title)
            if row_index == 0:
                ax.set_title(f"{scale} satellites")
            if row_index == 1:
                ax.set_xticks(x, ["BH", "DDoS", "Flood"])
    for ax in axes[0]:
        ax.set_ylim(0, 1.4)
        ax.set_yticks([0, .25, .5, .75, 1.0])
    axes[0, 0].legend(loc="upper right", ncol=2, fontsize=6,
                      frameon=False, handlelength=1.1, handletextpad=.4,
                      columnspacing=.7, labelspacing=.25, borderaxespad=.35)
    fig.tight_layout()
    fig.savefig(FIGURES / "v4_security_methods.pdf", bbox_inches="tight")
    fig.savefig(FIGURES / "v4_security_methods.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def qos_comparison():
    rows = read_rows(RESULTS / "security" / "summary.csv")
    fig, axes = plt.subplots(1, 2, figsize=(9.0, 3.5))
    metrics = (("latency_p95_ms", "Successful-packet P95 latency (ms)"),
               ("hops", "Mean route hops"))
    markers = {"SPR": "o", "SMH": "s", "MPTCP": "^", "RMSA": "D"}
    for ax, (metric, ylabel) in zip(axes, metrics):
        for method in METHODS:
            means, errors = [], []
            for scale in SCALES:
                vals = [r[metric] for r in rows if int(r["scale"]) == scale
                        and r["method"] == method]
                mean, half = mean_ci(vals)
                means.append(mean)
                errors.append(half)
            ax.errorbar(SCALES, means, yerr=errors, marker=markers[method],
                        capsize=3, linewidth=1.5, markersize=4,
                        color=METHOD_COLORS[method], label=method)
        ax.set_ylabel(ylabel)
        ax.set_xticks(SCALES)
        ax.grid(color="#dddddd", linewidth=.6)
        ax.spines[["top", "right"]].set_visible(False)
        ax.set_xlabel("Satellites")
    axes[0].legend(frameon=False, ncol=2, fontsize=8)
    fig.tight_layout()
    fig.savefig(FIGURES / "v4_service_cost.pdf", bbox_inches="tight")
    fig.savefig(FIGURES / "v4_service_cost.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def scale_contrasts():
    rows = read_rows(RESULTS / "security" / "paired_contrasts.csv")
    # Use the same primary metrics as the method comparison, but encode the
    # paired RMSA--SPR means as a compact scale-by-attack heatmap. This keeps
    # the scale result visually distinct from the bar and line charts.
    fig, axes = plt.subplots(1, 2, figsize=(7.8, 3.2), constrained_layout=True)
    for ax, (metric, title) in zip(axes, (
            ("pdr_delta", "PDR gain over SPR (pp)"),
            ("target_hit_reduction", "Exposure reduction over SPR (pp)"))):
        matrix = np.full((len(ATTACKS), len(SCALES)), np.nan)
        for row_index, attack in enumerate(ATTACKS):
            for col_index, scale in enumerate(SCALES):
                subset = [r for r in rows if r["experiment"] == "security"
                          and int(r["scale"]) == scale and r["attack"] == attack
                          and r["baseline"] == "SPR" and r["treatment"] == "RMSA"]
                mean, _ = mean_ci([r[metric] for r in subset])
                matrix[row_index, col_index] = 100 * mean
        limit = max(1.0, float(np.nanmax(np.abs(matrix))))
        image = ax.imshow(matrix, cmap="RdYlGn", vmin=-limit, vmax=limit,
                          aspect="auto")
        ax.set_xticks(range(len(SCALES)), [str(scale) for scale in SCALES])
        ax.set_yticks(range(len(ATTACKS)), [ATTACK_LABELS[a] for a in ATTACKS])
        ax.set_xlabel("Satellites")
        ax.set_title(title)
        for row_index in range(len(ATTACKS)):
            for col_index in range(len(SCALES)):
                value = matrix[row_index, col_index]
                text_color = "white" if abs(value) > 0.55 * limit else "black"
                ax.text(col_index, row_index, f"{value:+.1f}", ha="center",
                        va="center", color=text_color, fontsize=8)
        ax.spines[:].set_visible(False)
        fig.colorbar(image, ax=ax, fraction=.045, pad=.04, label="percentage points")
    fig.savefig(FIGURES / "v4_security_scaling.pdf", bbox_inches="tight")
    fig.savefig(FIGURES / "v4_security_scaling.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def ablation_figures():
    rows = read_rows(RESULTS / "security" / "paired_contrasts.csv")
    fig, axes = plt.subplots(2, 3, figsize=(10.0, 5.5), sharex=True)
    x = np.arange(len(ABLATIONS))
    for col, attack in enumerate(ATTACKS):
        for row_index, (metric, ylabel) in enumerate((
                ("pdr_delta", "Change in PDR vs. full RMSA"),
                ("target_hit_reduction", "Exposure reduction vs. full RMSA"))):
            ax = axes[row_index, col]
            means, errors, colors = [], [], []
            for ablation in ABLATIONS:
                subset = [r for r in rows if r["experiment"] == "ablation"
                          and int(r["scale"]) == 264 and r["attack"] == attack
                          and r["treatment"] == ablation]
                mean, half = mean_ci([r[metric] for r in subset])
                means.append(mean)
                errors.append(half)
                colors.append(ABLATION_COLORS[ablation])
            ax.bar(x, means, yerr=errors, capsize=2.5, color=colors,
                   edgecolor="white", linewidth=.5)
            ax.axhline(0, color="#555555", linewidth=.7)
            ax.set_xticks(x, ["Path", "Link", "Node", "Evidence", "Q", "All"])
            ax.tick_params(axis="x", labelsize=7)
            ax.grid(axis="y", color="#dddddd", linewidth=.6)
            ax.set_axisbelow(True)
            ax.spines[["top", "right"]].set_visible(False)
            if col == 0:
                ax.set_ylabel(ylabel)
            if row_index == 0:
                ax.set_title(ATTACK_LABELS[attack])
    fig.tight_layout()
    fig.savefig(FIGURES / "v4_ablation_264.pdf", bbox_inches="tight")
    fig.savefig(FIGURES / "v4_ablation_264.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    rows = read_rows(RESULTS / "security" / "paired_contrasts.csv")
    fig, ax = plt.subplots(figsize=(6.5, 3.7))
    for attack, color, marker in (("blackhole", "#b2182b", "o"),
                                  ("ddos", "#2166ac", "s"),
                                  ("link_flooding", "#4daf4a", "D")):
        means, errors = [], []
        for scale in (528, 1056):
            subset = [r for r in rows if r["experiment"] == "ablation"
                      and int(r["scale"]) == scale and r["attack"] == attack
                      and r["baseline"] == "RMSA"
                      and r["treatment"] == "RMSA-no-complete-path"]
            if len(subset) != len(SEEDS):
                raise ValueError(
                    f"Expected {len(SEEDS)} paired ablation contrasts for "
                    f"{attack} at {scale} satellites; found {len(subset)}")
            mean, half = mean_ci([r["pdr_delta"] for r in subset])
            means.append(-100 * mean if not math.isnan(mean) else mean)
            errors.append(100 * half)
        ax.errorbar((528, 1056), means, yerr=errors, marker=marker,
                    color=color, capsize=3, linewidth=1.5,
                    label=ATTACK_LABELS[attack])
    ax.axhline(0, color="#555555", linewidth=.7)
    ax.set_xticks((528, 1056))
    ax.set_xlabel("Satellites")
    ax.set_ylabel("PDR gain over no-complete-path (pp)")
    ax.grid(color="#dddddd", linewidth=.6)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, fontsize=7, loc="upper center",
              bbox_to_anchor=(.50, 1.0), ncol=3, handlelength=1.5,
              labelspacing=.3)
    fig.subplots_adjust(left=.13, right=.97, bottom=.19, top=.97)
    fig.savefig(FIGURES / "v4_ablation_scaling.pdf", bbox_inches="tight", pad_inches=.12)
    fig.savefig(FIGURES / "v4_ablation_scaling.png", dpi=300,
                bbox_inches="tight", pad_inches=.12)
    plt.close(fig)


def module_figures():
    """Plot the small perception and handoff module checks."""
    detector = read_rows(ROOT / "results" / "module_eval" / "detector_metrics.csv")
    handoff = read_rows(ROOT / "results" / "module_eval" / "handoff_trials.csv")
    operating_points = ["paper_threshold_0.65", "validation_normal_5pct_fpr"]
    attacks = ("blackhole", "ddos", "link_flooding")
    attack_labels = {"blackhole": "Blackhole", "ddos": "DDoS",
                     "link_flooding": "Flooding"}
    colors = {"paper_threshold_0.65": "#2166ac",
              "validation_normal_5pct_fpr": "#b2182b"}

    fig, axes = plt.subplots(1, 3, figsize=(9.4, 3.1))
    x = np.arange(len(attacks))
    width = .34
    for idx, point in enumerate(operating_points):
        rows = {r["scenario"]: r for r in detector
                if r["operating_point"] == point}
        recall = [float(rows[a]["recall"]) for a in attacks]
        axes[0].bar(x + (idx - .5) * width, recall, width,
                    label=("Threshold 0.65" if idx == 0 else "Validation-calibrated"),
                    color=colors[point])
    axes[0].set_xticks(x, [attack_labels[a] for a in attacks], rotation=0)
    axes[0].tick_params(axis="x", labelsize=8)
    axes[0].set_ylim(0, 1.45)
    axes[0].set_yticks([0, .2, .4, .6, .8, 1.0])
    axes[0].set_ylabel("Detection recall")
    axes[0].set_title("Detector recall")
    axes[0].legend(loc="upper right", fontsize=6, frameon=False,
                   handlelength=1.1, handletextpad=.4, labelspacing=.3)

    fpr = [float(next(r["false_positive_rate"] for r in detector
                     if r["operating_point"] == point and r["scenario"] == "normal"))
           for point in operating_points]
    for idx, point in enumerate(operating_points):
        axes[1].bar(idx, fpr[idx], color=colors[point], width=.55,
                    label=("Threshold 0.65" if idx == 0 else "Validation-calibrated"))
    axes[1].set_xticks(np.arange(len(operating_points)), ["0.65", "Calibrated"])
    axes[1].set_ylim(0, max(.30, max(fpr) * 1.6))
    axes[1].set_ylabel("False-positive rate")
    axes[1].set_title("Normal-condition tradeoff")
    axes[1].legend(loc="upper right", fontsize=6, frameon=False,
                   handlelength=1.1, handletextpad=.4, labelspacing=.3)

    modes = ("predictive", "emergency")
    mode_labels = {"predictive": "Predictive", "emergency": "Emergency"}
    mean_ms, p95_ms, messages = [], [], []
    for mode in modes:
        rows = [r for r in handoff if r["mode"] == mode]
        values = sorted(float(r["handoff_ms"]) for r in rows)
        mean_ms.append(statistics.fmean(values))
        p95_ms.append(float(np.percentile(values, 95)))
        messages.append(statistics.fmean(float(r["handoff_messages"]) for r in rows))
    ax = axes[2]
    ax.bar(np.arange(2) - .18, mean_ms, .36, label="Mean switch time",
           color="#4daf4a")
    ax.scatter(np.arange(2) - .18, p95_ms, marker="v", s=24,
               color="#2166ac", label="P95 switch time", zorder=3)
    ax.set_xticks(np.arange(2), [mode_labels[m] for m in modes])
    ax.set_ylabel("Local switch time (ms)")
    ax.set_title("MH-SKAP execution path")
    ax2 = ax.twinx()
    ax2.bar(np.arange(2) + .18, messages, .36, label="Messages",
            color="#ff9f1c")
    ax2.set_ylabel("Logical handoff messages")
    ax.set_ylim(0, max(max(mean_ms), max(p95_ms)) * 1.65)
    ax2.set_ylim(0, max(messages) * 1.65)
    ax.spines["top"].set_visible(False)
    ax2.spines["top"].set_visible(False)

    handles, labels = ax.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    ax2.legend(handles + h2, labels + l2, loc="upper right", fontsize=6,
               frameon=False, handlelength=1.1, handletextpad=.4,
               labelspacing=.3)
    fig.tight_layout()
    fig.savefig(FIGURES / "v4_module_checks.pdf", bbox_inches="tight")
    fig.savefig(FIGURES / "v4_module_checks.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def main():
    FIGURES.mkdir(parents=True, exist_ok=True)
    method_comparison()
    qos_comparison()
    scale_contrasts()
    ablation_figures()
    module_figures()
    print(f"wrote v4 figures under {FIGURES}")


if __name__ == "__main__":
    main()
