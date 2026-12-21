"""Small, dependency-light paired statistics helpers for the new matrix."""
from __future__ import annotations

import math
import statistics


def paired_summary(pairs, metric: str) -> dict:
    values = []
    reductions = []
    for baseline, treatment in pairs:
        before = baseline.get("metrics", {}).get(metric)
        after = treatment.get("metrics", {}).get(metric)
        if before is None or after is None:
            continue
        # Positive delta means the treatment is lower than the baseline.
        delta = float(before) - float(after)
        values.append(delta)
        # Keep a separate denominator for percentage comparisons.  A zero
        # post-change value has no meaningful relative denominator and is
        # excluded from this statistic while remaining in the delta sample.
        if float(after) != 0:
            reductions.append((float(after) - float(before)) / float(after) * 100.0)
    result = {
        f"{metric}_n_pairs": len(values),
        f"{metric}_delta_mean": statistics.fmean(values) if values else None,
        f"{metric}_reduction_n_pairs": len(reductions),
        f"{metric}_reduction_pct_mean": statistics.fmean(reductions) if reductions else None,
    }
    if len(values) > 1:
        result[f"{metric}_delta_std"] = statistics.stdev(values)
        result[f"{metric}_delta_sem"] = result[f"{metric}_delta_std"] / math.sqrt(len(values))
    else:
        result[f"{metric}_delta_std"] = None
        result[f"{metric}_delta_sem"] = None
    return result
