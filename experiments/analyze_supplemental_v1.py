"""Validate and summarize the completed supplemental experiment matrix."""
from __future__ import annotations

import csv
import json
import statistics
from pathlib import Path

from scipy.stats import t

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "results" / "supplemental_v1"
SEEDS = range(42, 47)


def load_records():
    records = []
    for path in OUTPUT.rglob("*.json"):
        if path.name == "manifest.json":
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        if "records" not in data or "metrics" not in data:
            continue
        phase = "benign" if data.get("attack") is None else "attack"
        packets = [row for row in data["records"] if row.get("phase") == phase]
        routes = [row for row in packets if row.get("route")]
        delivered = [row for row in packets if row.get("delivered") is True]
        data["summary"] = {
            "n_packets": len(packets),
            "pdr": len(delivered) / len(packets) if packets else None,
            "route_availability": len(routes) / len(packets) if packets else None,
            "target_hit": (sum(row.get("attack_route_hit") is True for row in routes)
                           / len(routes) if routes else None),
            "mean_hops": (statistics.mean(row["route_hops"] for row in routes)
                          if routes else None),
            "decision_p95_ms": data.get("decision_p95_ms"),
        }
        records.append(data)
    return records


def check_complete_and_paired(records):
    lookup = {(r["mode"], r["seed"], r.get("attack"), r["method"],
               r.get("witness_drop_probability", 0.0)): r for r in records}
    expected = 0
    for seed in SEEDS:
        for method in ("SPR", "SMH", "MPTCP", "RMSA"):
            expected += 1
            row = lookup.get(("qualification", seed, None, method, 0.0))
            if row is None:
                raise RuntimeError(f"Missing qualification {seed}/{method}")
            summary = row["summary"]
            if summary["n_packets"] < 100 or summary["pdr"] < .95:
                raise RuntimeError(f"Qualification PDR/sample gate failed {seed}/{method}")
            if summary["route_availability"] < .95:
                raise RuntimeError(f"Route-availability gate failed {seed}/{method}")
        qualification = [lookup[("qualification", seed, None, method, 0.0)]
                         for method in ("SPR", "SMH", "MPTCP", "RMSA")]
        assert_paired(qualification, seed, "qualification")

    for seed in SEEDS:
        for attack in ("blackhole", "ddos", "link_flooding"):
            group = [lookup.get(("mechanism", seed, attack, method, 0.0))
                     for method in ("RMSA", "RMSA-no-risk-guard",
                                    "RMSA-no-witness", "RMSA-no-outcome-feedback")]
            if any(row is None for row in group):
                raise RuntimeError(f"Missing mechanism records {seed}/{attack}")
            assert_paired(group, seed, f"mechanism/{attack}")
            expected += len(group)
        for attack in ("blackhole", "link_flooding"):
            reference = lookup.get(("mechanism", seed, attack, "RMSA", 0.0))
            if reference is None:
                raise RuntimeError(f"Missing witness reference {seed}/{attack}")
            for rate in (.2, .5, .8):
                row = lookup.get((f"witness_miss_{int(rate * 100)}", seed,
                                  attack, "RMSA", rate))
                if row is None:
                    raise RuntimeError(f"Missing witness result {seed}/{attack}/{rate}")
                assert_paired([reference, row], seed, f"witness/{attack}/{rate}")
                if row.get("witnesses_seen", 0) <= 0:
                    raise RuntimeError(f"No witnesses counted for {seed}/{attack}/{rate}")
                expected += 1
    if len(records) != expected:
        raise RuntimeError(f"Expected {expected} records, found {len(records)}")


def assert_paired(group, seed, label):
    trace_hashes = {row.get("sampled_packet_sha256") for row in group}
    target_hashes = {row.get("attack_targets_sha256") for row in group}
    if len(trace_hashes) != 1 or len(target_hashes) != 1:
        raise RuntimeError(f"Paired input hashes differ at {label}, seed {seed}")


def confidence_interval(values):
    mean = statistics.mean(values)
    if len(values) < 2:
        return mean, None, None
    half_width = t.ppf(.975, len(values) - 1) * statistics.stdev(values) / len(values) ** .5
    return mean, mean - half_width, mean + half_width


def write_summaries(records):
    summary_rows = []
    for row in records:
        s = row["summary"]
        summary_rows.append({
            "mode": row["mode"], "scale": row["scale"], "seed": row["seed"],
            "attack": row.get("attack") or "benign", "method": row["method"],
            **s, "witness_drop_probability": row.get("witness_drop_probability", 0.0),
            "witnesses_seen": row.get("witnesses_seen", 0),
            "witnesses_dropped": row.get("witnesses_dropped", 0),
            "mechanism_flags": json.dumps(row.get("mechanism_flags", {}), sort_keys=True),
        })
    with (OUTPUT / "summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(summary_rows[0]))
        writer.writeheader()
        writer.writerows(sorted(summary_rows, key=lambda x:
                                (x["mode"], x["attack"], x["seed"], x["method"])))

    contrasts = []
    for attack in ("blackhole", "ddos", "link_flooding"):
        for ablation in ("RMSA-no-risk-guard", "RMSA-no-witness",
                         "RMSA-no-outcome-feedback"):
            paired = []
            for seed in SEEDS:
                full = next(r for r in records if r["mode"] == "mechanism"
                            and r["seed"] == seed and r["attack"] == attack
                            and r["method"] == "RMSA")
                variant = next(r for r in records if r["mode"] == "mechanism"
                               and r["seed"] == seed and r["attack"] == attack
                               and r["method"] == ablation)
                paired.append((full, variant))
            for metric, direction in (("pdr", 1), ("target_hit", -1),
                                      ("mean_hops", -1), ("decision_p95_ms", -1)):
                values = [direction * (a["summary"][metric] - b["summary"][metric])
                          for a, b in paired]
                mean, low, high = confidence_interval(values)
                contrasts.append({"family": "mechanism",
                                  "contrast": f"RMSA minus {ablation}",
                                  "attack": attack, "metric": metric,
                                  "unit": "percentage_points" if metric in ("pdr", "target_hit") else "native",
                                  "n_seeds": len(values),
                                  "mean_difference": mean * (100 if metric in ("pdr", "target_hit") else 1),
                                  "ci95_low": low * (100 if metric in ("pdr", "target_hit") else 1),
                                  "ci95_high": high * (100 if metric in ("pdr", "target_hit") else 1)})
    for attack in ("blackhole", "link_flooding"):
        for rate in (.2, .5, .8):
            paired = []
            for seed in SEEDS:
                full = next(r for r in records if r["mode"] == "mechanism"
                            and r["seed"] == seed and r["attack"] == attack
                            and r["method"] == "RMSA")
                miss = next(r for r in records if r["mode"] == f"witness_miss_{int(rate*100)}"
                            and r["seed"] == seed and r["attack"] == attack)
                paired.append((miss, full))
            for metric in ("pdr", "target_hit"):
                values = [a["summary"][metric] - b["summary"][metric]
                          for a, b in paired]
                mean, low, high = confidence_interval(values)
                contrasts.append({"family": "witness_sensitivity",
                                  "contrast": f"{int(rate*100)}% witnesses missing minus complete",
                                  "attack": attack, "metric": metric,
                                  "unit": "percentage_points", "n_seeds": len(values),
                                  "mean_difference": mean * 100,
                                  "ci95_low": low * 100, "ci95_high": high * 100})
    with (OUTPUT / "paired_contrasts_ci95.csv").open(
            "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(contrasts[0]))
        writer.writeheader()
        writer.writerows(contrasts)


def main():
    records = load_records()
    check_complete_and_paired(records)
    write_summaries(records)
    print(f"Validated {len(records)} paired run records")
    print(f"Wrote {OUTPUT / 'summary.csv'}")
    print(f"Wrote {OUTPUT / 'paired_contrasts_ci95.csv'}")


if __name__ == "__main__":
    main()
