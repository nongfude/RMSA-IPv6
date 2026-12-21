"""Summarize orbit-driven handoff-continuity trials by handoff event."""
from __future__ import annotations

import csv
import statistics
from pathlib import Path

from scipy.stats import t

ROOT = Path(__file__).resolve().parents[1]
RESULT = ROOT / "results" / "handoff_continuity_v1" / "full_trials.csv"
OUT = RESULT.parent / "paired_summary.csv"


def interval(values):
    mean = statistics.mean(values)
    half = t.ppf(.975, len(values) - 1) * statistics.stdev(values) / len(values) ** .5
    return mean, mean - half, mean + half


def main():
    with RESULT.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    modes = sorted({row["mode"] for row in rows})
    metrics = ("modeled_outage_ms", "packets_lost_during_outage", "service_window_pdr",
               "local_protocol_elapsed_ms", "modeled_control_delay_ms")
    event_means = {}
    for mode in modes:
        for event_index in sorted({int(row["event_index"]) for row in rows}):
            group = [row for row in rows if row["mode"] == mode
                     and int(row["event_index"]) == event_index]
            event_means[(mode, event_index)] = {
                metric: statistics.mean(float(row[metric]) for row in group)
                for metric in metrics
            }
    summary = []
    for mode in modes:
        for metric in metrics:
            values = [event_means[(mode, event_index)][metric]
                      for event_index in sorted({int(row["event_index"]) for row in rows})]
            mean, low, high = interval(values)
            summary.append({"mode": mode, "contrast": "absolute",
                            "metric": metric, "n_events": len(values),
                            "mean": mean, "ci95_low": low, "ci95_high": high})
    baseline = "single_reactive"
    for mode in modes:
        if mode == baseline:
            continue
        for metric in metrics[:3]:
            values = [event_means[(mode, event_index)][metric]
                      - event_means[(baseline, event_index)][metric]
                      for event_index in sorted({int(row["event_index"]) for row in rows})]
            mean, low, high = interval(values)
            summary.append({"mode": mode, "contrast": f"{mode} minus {baseline}",
                            "metric": metric, "n_events": len(values),
                            "mean": mean, "ci95_low": low, "ci95_high": high})
    with OUT.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(summary[0]))
        writer.writeheader()
        writer.writerows(summary)
    print(f"Events={len({row['event_index'] for row in rows})}, "
          f"seeds={len({row['seed'] for row in rows})}, rows={len(rows)}")
    for row in summary:
        if row["contrast"] == "absolute" and row["metric"] in (
                "modeled_outage_ms", "packets_lost_during_outage", "service_window_pdr"):
            print(row)
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
