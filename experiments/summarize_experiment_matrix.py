"""Summarize the results/v4 experiment matrix for reproducibility validation."""
from __future__ import annotations

import csv
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path

from scipy.stats import t

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "results" / "v4"
QUALIFICATION_THRESHOLDS = {
    "min_packets": 100,
    "min_pdr": 0.95,
    "min_route_availability": 0.95,
}


def ci(values):
    values = list(values)
    if not values:
        return None, None, None
    mean = statistics.fmean(values)
    if len(values) < 2:
        return mean, None, None
    half = t.ppf(.975, len(values) - 1) * statistics.stdev(values) / math.sqrt(len(values))
    return mean, mean - half, mean + half


def summarize(path: Path):
    row = json.loads(path.read_text(encoding="utf-8"))
    records = [r for r in row["records"] if r["phase"] == "attack"]
    if row["mode"] == "qualification":
        records = [r for r in row["records"] if r["phase"] == "benign"]
    routes = [r for r in records if r.get("route")]
    delivered = [r for r in records if r.get("delivered") is True]
    return {"mode": row["mode"], "scale": row["scale"], "seed": row["seed"],
            "attack": row["attack"] or "benign", "method": row["method"],
            "n_packets": len(records),
            "pdr": sum(r.get("delivered") is True for r in records) / len(records),
            "route_availability": len(routes) / len(records) if records else 0.0,
            "target_hit": (sum(r.get("attack_route_hit") is True for r in routes) / len(routes)
                           if routes else None),
            "latency_ms": statistics.fmean(r["latency_ms"] for r in delivered) if delivered else None,
            "latency_p95_ms": (statistics.quantiles(
                [r["latency_ms"] for r in delivered], n=20,
                method="inclusive")[18] if len(delivered) >= 2 else
                (delivered[0]["latency_ms"] if delivered else None)),
            "hops": statistics.fmean(r["route_hops"] for r in routes) if routes else None,
            "decision_mean_ms": row["decision_mean_ms"],
            "decision_p95_ms": row["decision_p95_ms"],
            "init_wall_ms": row.get("init_wall_ms"),
            "peak_python_mb": row.get("peak_python_mb"),
            "topology_nodes": row.get("topology_nodes"),
            "topology_edges": row.get("topology_edges"),
            "config_sha256": row["config_sha256"]}


def qualification_report(rows):
    grouped = defaultdict(list)
    for row in rows:
        grouped[(row["scale"], row["seed"])].append(row)
    report = []
    for (scale, seed), group in sorted(grouped.items()):
        values = {
            "scale": scale,
            "seed": seed,
            "methods": sorted(r["method"] for r in group),
            "n_packets_min": min(r["n_packets"] for r in group),
            "pdr_min": min(r["pdr"] for r in group),
            "route_availability_min": min(r["route_availability"] for r in group),
        }
        values["qualified"] = (
            set(values["methods"]) >= {"SPR", "SMH", "MPTCP", "RMSA"}
            and values["n_packets_min"] >= QUALIFICATION_THRESHOLDS["min_packets"]
            and values["pdr_min"] >= QUALIFICATION_THRESHOLDS["min_pdr"]
            and values["route_availability_min"] >= QUALIFICATION_THRESHOLDS["min_route_availability"]
        )
        report.append(values)
    return report


def main():
    run_paths = []
    for path in BASE.glob("**/*.json"):
        if path.name == "manifest.json":
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if "records" in payload and "metrics" in payload:
            run_paths.append(path)
    rows = [summarize(path) for path in run_paths]
    if not rows:
        raise SystemExit("No results found under results/v4")
    for mode in ("qualification", "security"):
        selected = [r for r in rows if r["mode"] == mode]
        if not selected:
            continue
        output = BASE / mode / "summary.csv"
        with output.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(selected[0]))
            writer.writeheader()
            writer.writerows(selected)
        if mode == "qualification":
            qreport = qualification_report(selected)
            (BASE / mode / "qualification_report.json").write_text(
                json.dumps({"thresholds": QUALIFICATION_THRESHOLDS,
                            "scales": qreport}, indent=2), encoding="utf-8")
            print("qualification status:",
                  ", ".join(f"{r['scale']}/{r['seed']}={'PASS' if r['qualified'] else 'FAIL'}"
                            for r in qreport))
        print(f"wrote {output}: {len(selected)} runs")
    groups = defaultdict(list)
    for path in run_paths:
        experiment = next((part for part in path.parts
                           if part in ("security", "ablation")), None)
        if experiment is None:
            continue
        row = json.loads(path.read_text(encoding="utf-8"))
        groups[(experiment, row["scale"], row["seed"], row["attack"])].append(row)
    for key, group in groups.items():
        assert len({r["metrics"]["sampled_packet_sha256"] for r in group}) == 1, key
        assert len({r["attack_targets_sha256"] for r in group}) == 1, key
    print(f"matched security groups: {len(groups)}")

    contrasts = []
    for key, group in sorted(groups.items()):
        by_method = {row["method"]: row for row in group}
        experiment = key[0]
        if experiment == "ablation":
            baseline = "RMSA"
            treatments = [m for m in by_method if m != baseline]
        else:
            baseline = "SPR"
            treatments = [m for m in by_method if m != baseline]
        if baseline not in by_method:
            continue
        summaries = {method: summarize_row(row) for method, row in by_method.items()}
        if experiment == "security":
            pairs = [(baseline, treatment) for treatment in sorted(treatments)]
            pairs.extend((other, "RMSA") for other in ("SMH", "MPTCP")
                         if other in summaries and "RMSA" in summaries)
        else:
            pairs = [(baseline, treatment) for treatment in sorted(treatments)]
        for baseline_method, treatment in pairs:
            before, after = summaries[baseline_method], summaries[treatment]
            contrasts.append({
                "experiment": experiment, "scale": key[1], "seed": key[2],
                "attack": by_method[baseline]["attack"],
                "baseline": baseline_method, "treatment": treatment,
                "pdr_delta": after["pdr"] - before["pdr"],
                "target_hit_reduction": (before["target_hit"] - after["target_hit"])
                    if before["target_hit"] is not None and after["target_hit"] is not None else None,
                "latency_p95_delta_ms": (after["latency_p95_ms"] - before["latency_p95_ms"])
                    if after["latency_p95_ms"] is not None and before["latency_p95_ms"] is not None else None,
                "hops_delta": (after["hops"] - before["hops"])
                    if after["hops"] is not None and before["hops"] is not None else None,
                "decision_p95_delta_ms": after["decision_p95_ms"] - before["decision_p95_ms"],
            })
    if contrasts:
        output = BASE / "security" / "paired_contrasts.csv"
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(contrasts[0]))
            writer.writeheader()
            writer.writerows(contrasts)
        print(f"wrote {output}: {len(contrasts)} paired contrasts")
        aggregate = []
        for key in sorted({(r["experiment"], r["scale"], r["attack"], r["baseline"], r["treatment"])
                            for r in contrasts}):
            subset = [r for r in contrasts if tuple(r[k] for k in
                       ("experiment", "scale", "attack", "baseline", "treatment")) == key]
            for metric in ("pdr_delta", "target_hit_reduction", "latency_p95_delta_ms",
                           "hops_delta", "decision_p95_delta_ms"):
                values = [r[metric] for r in subset if r[metric] not in (None, "")]
                mean, low, high = ci(values)
                aggregate.append({"experiment": key[0], "scale": key[1],
                                  "attack": key[2], "baseline": key[3],
                                  "treatment": key[4], "metric": metric,
                                  "n_seeds": len(values), "mean": mean,
                                  "ci95_low": low, "ci95_high": high})
        aggregate_path = BASE / "security" / "paired_ci95.csv"
        with aggregate_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(aggregate[0]))
            writer.writeheader()
            writer.writerows(aggregate)
        print(f"wrote {aggregate_path}: {len(aggregate)} intervals")

    scale_rows = []
    for scale in sorted({r["scale"] for r in rows if r["mode"] == "qualification"}):
        selected = [r for r in rows if r["mode"] == "qualification"
                    and r["scale"] == scale and r["method"] == "RMSA"]
        if not selected:
            continue
        def avg(name):
            values = [float(r[name]) for r in selected if r.get(name) is not None]
            return statistics.fmean(values) if values else None
        first = selected[0]
        scale_rows.append({"scale": scale, "n_runs": len(selected),
                           "topology_nodes": first["topology_nodes"],
                           "topology_edges": first["topology_edges"],
                           "decision_mean_ms": avg("decision_mean_ms"),
                           "decision_p95_ms": avg("decision_p95_ms"),
                           "init_wall_ms": avg("init_wall_ms"),
                           "peak_python_mb": avg("peak_python_mb")})
    if scale_rows:
        output = BASE / "security" / "scale_cost.csv"
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(scale_rows[0]))
            writer.writeheader()
            writer.writerows(scale_rows)
        print(f"wrote {output}: {len(scale_rows)} scales")


def summarize_row(row):
    selected = [r for r in row["records"] if r["phase"] == "attack"]
    routes = [r for r in selected if r.get("route")]
    delivered = [r for r in selected if r.get("delivered") is True]
    return {
        "pdr": (sum(r.get("delivered") is True for r in selected) / len(selected)
                if selected else 0.0),
        "target_hit": (sum(r.get("attack_route_hit") is True for r in routes) / len(routes)
                       if routes else None),
        "latency_p95_ms": (statistics.quantiles(
            [r["latency_ms"] for r in delivered if r.get("latency_ms") is not None],
            n=20, method="inclusive")[18]
            if len([r for r in delivered if r.get("latency_ms") is not None]) >= 2
            else (delivered[0].get("latency_ms") if delivered else None)),
        "hops": (statistics.fmean(r["route_hops"] for r in routes)
                 if routes else None),
        "decision_mean_ms": row.get("decision_mean_ms"),
        "decision_p95_ms": row.get("decision_p95_ms"),
        "latency_ms": statistics.fmean(r["latency_ms"] for r in delivered
                                        if r.get("latency_ms") is not None) if delivered else None,
    }


if __name__ == "__main__":
    main()
