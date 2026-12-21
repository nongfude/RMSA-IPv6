"""Run paired sensitivity experiments for the RMSA evaluation.

All output is isolated under results/sensitivity_v1. The runner reuses the
paper's simulator and attack implementations while recording explicit Q-update
and forwarding-witness counters for each run.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hashlib
import json
import random
import statistics
import sys
from pathlib import Path

import numpy as np
from scipy.stats import t

ROOT = Path(__file__).resolve().parents[1]
EXPERIMENTS = Path(__file__).resolve().parent
sys.path.insert(0, str(EXPERIMENTS))

import run_experiment_matrix as matrix

OUTPUT = ROOT / "results" / "sensitivity_v5"
matrix.OUT = OUTPUT
SCALE = 528
SEEDS = tuple(range(42, 47))
ATTACKS = ("blackhole", "ddos", "link_flooding")
HORIZON_ATTACKS = ("blackhole", "link_flooding")
ACCESS_SEEDS = (42, 43, 44)
WITNESS_SEEDS = (42, 43, 44)
CAPTURED: list[dict] = []
ACTIVE_WITNESS_DROP = 0.0
BASE_SIMULATOR = matrix.LEOSimulator


def core_fingerprint():
    digest = hashlib.sha256()
    files = sorted(list((ROOT / "src").rglob("*.py"))
                   + list((ROOT / "config").rglob("*.yaml"))
                   + [EXPERIMENTS / "run_experiment_matrix.py"])
    for path in files:
        digest.update(path.relative_to(ROOT).as_posix().encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


class InstrumentedSimulator(BASE_SIMULATOR):
    """Capture learning activity and optionally omit forwarding witnesses."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._witness_rng = random.Random(self.random_seed + 910_271)
        self._witness_drop_probability = ACTIVE_WITNESS_DROP
        self._witness_seen = 0
        self._witness_dropped = 0
        agent = getattr(self, "q_agent", None)
        self._initial_q_weights = (agent.weights.copy() if agent is not None else None)

    def _observe_security_witness(self, route, witness):
        self._witness_seen += 1
        if self._witness_rng.random() < self._witness_drop_probability:
            self._witness_dropped += 1
            return
        super()._observe_security_witness(route, witness)

    def run(self):
        result = super().run()
        agent = getattr(self, "q_agent", None)
        initial_weights = self._initial_q_weights
        CAPTURED.append({
            "q_learning_enabled": bool(getattr(self, "learning_enabled", False)),
            "q_replay_size": len(agent.replay_buffer) if agent is not None else 0,
            "q_update_steps": int(agent.total_steps) if agent is not None else 0,
            "q_weight_change_l2": (
                float(np.linalg.norm(agent.weights - initial_weights))
                if agent is not None and initial_weights is not None else 0.0
            ),
            "learning_observations": int(getattr(self, "_learning_observation_count", 0)),
            "witness_drop_probability": self._witness_drop_probability,
            "witnesses_seen": self._witness_seen,
            "witnesses_dropped": self._witness_dropped,
        })
        return result


def experiment_jobs():
    jobs = []

    # Paired horizon and Q-update experiment. MPTCP provides a non-learning
    # routing reference at both horizons, while no-Q isolates learning.
    for duration in (20, 60):
        mode = f"horizon_{duration}s"
        methods = ("RMSA", "RMSA-no-q-update", "MPTCP")
        for seed in SEEDS:
            for attack in HORIZON_ATTACKS:
                for method in methods:
                    jobs.append((mode, SCALE, seed, attack, method, duration, 1, 0.0))

    # K=1 records are available from the paired horizon_20s matrix.
    for seed in ACCESS_SEEDS:
        for attack in ATTACKS:
            for method in ("RMSA", "MPTCP"):
                jobs.append(("access_3", SCALE, seed, attack, method, 20, 3, 0.0))

    # Test missing-witness sensitivity at two rates against the complete-witness
    # RMSA records from horizon_20s, using the same seeds and attack targets.
    for miss_rate, mode in ((0.20, "witness_miss_20"), (0.50, "witness_miss_50")):
        for seed in WITNESS_SEEDS:
            for attack in HORIZON_ATTACKS:
                jobs.append((mode, SCALE, seed, attack, "RMSA", 20, 1, miss_rate))

    # Qualify additional K=1 seeds and check the K=3 configuration before using
    # either in security comparisons.
    for seed in range(45, 47):
        for method in matrix.METHODS:
            jobs.append(("qualification_k1", SCALE, seed, None, method, 20, 1, 0.0))
    for seed in ACCESS_SEEDS:
        for method in ("RMSA", "MPTCP"):
            jobs.append(("qualification_k3", SCALE, seed, None, method, 20, 3, 0.0))

    return jobs


def job_path(job):
    mode, scale, seed, attack, method, duration, _access, _drop = job
    label = attack or "benign"
    root = OUTPUT / "qualification" if mode.startswith("qualification_") else OUTPUT / "security"
    return root / mode / label / f"{scale}_{seed}_{method}_{duration}.json"


def run_job(job, resume: bool):
    global ACTIVE_WITNESS_DROP
    mode, scale, seed, attack, method, duration, access, witness_drop = job
    matrix.OUT = (OUTPUT / "qualification" if mode.startswith("qualification_")
                  else OUTPUT / "security")
    path = job_path(job)
    if path.exists():
        if not resume:
            raise FileExistsError(f"Refusing to overwrite existing result: {path}")
        row = json.loads(path.read_text(encoding="utf-8"))
        expected = {
            "mode": mode, "scale": scale, "seed": seed, "attack": attack,
            "method": method, "duration_sec": duration,
            "user_access_limit": access,
            "witness_drop_probability": witness_drop,
        }
        differences = [key for key, value in expected.items()
                       if row.get(key) != value]
        if differences:
            raise ValueError(f"Existing result metadata mismatch at {path}: {differences}")
        return row

    ACTIVE_WITNESS_DROP = witness_drop
    CAPTURED.clear()
    matrix.LEOSimulator = InstrumentedSimulator
    try:
        row = matrix.run_one(
            scale=scale, seed=seed, method=method, attack_name=attack,
            duration=duration, experiment=mode, user_access_limit=access,
        )
    finally:
        matrix.LEOSimulator = BASE_SIMULATOR
        ACTIVE_WITNESS_DROP = 0.0

    if len(CAPTURED) != 1:
        raise RuntimeError(f"Expected one instrumented run, captured {len(CAPTURED)}")
    row.update(CAPTURED.pop())
    path.write_text(json.dumps(row, indent=2), encoding="utf-8")
    return row


def ci(values):
    values = [float(value) for value in values]
    mean = statistics.fmean(values)
    if len(values) < 2:
        return mean, None, None
    half = t.ppf(0.975, len(values) - 1) * statistics.stdev(values) / len(values) ** 0.5
    return mean, mean - half, mean + half


def summarize_record(row):
    phase = "benign" if row.get("attack") is None else "attack"
    records = [record for record in row["records"] if record.get("phase") == phase]
    routes = [record for record in records if record.get("route")]
    delivered = [record for record in records if record.get("delivered") is True]
    latencies = [float(record["latency_ms"]) for record in delivered
                 if record.get("latency_ms") is not None]
    return {
        "mode": row["mode"], "scale": row["scale"], "seed": row["seed"],
        "attack": row["attack"] or "benign", "method": row["method"],
        "duration_sec": row["duration_sec"],
        "user_access_limit": row["user_access_limit"],
        "n_packets": len(records),
        "pdr": sum(record.get("delivered") is True for record in records) / len(records)
        if records else None,
        "target_hit": sum(record.get("attack_route_hit") is True for record in routes) / len(routes)
        if routes else None,
        "latency_p95_ms": float(np.percentile(latencies, 95)) if latencies else None,
        "mean_hops": statistics.fmean(record["route_hops"] for record in routes)
        if routes else None,
        "decision_p95_ms": row.get("decision_p95_ms"),
        "q_learning_enabled": row.get("q_learning_enabled"),
        "q_replay_size": row.get("q_replay_size"),
        "q_update_steps": row.get("q_update_steps"),
        "q_weight_change_l2": row.get("q_weight_change_l2"),
        "learning_observations": row.get("learning_observations"),
        "witness_drop_probability": row.get("witness_drop_probability"),
        "witnesses_seen": row.get("witnesses_seen"),
        "witnesses_dropped": row.get("witnesses_dropped"),
    }


def write_summaries():
    rows = []
    result_roots = (OUTPUT / "qualification", OUTPUT / "security")
    for path in (candidate for root in result_roots if root.exists()
                 for candidate in root.rglob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if "records" in payload and "metrics" in payload:
            rows.append(summarize_record(payload))

    if not rows:
        return

    paired_groups = {}
    result_roots = (OUTPUT / "qualification", OUTPUT / "security")
    for path in (candidate for root in result_roots if root.exists()
                 for candidate in root.rglob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if "records" not in payload or "metrics" not in payload:
            continue
        key = (payload.get("mode"), payload.get("scale"), payload.get("seed"),
               payload.get("attack"), payload.get("duration_sec"),
               payload.get("user_access_limit"),
               payload.get("witness_drop_probability"))
        paired_groups.setdefault(key, []).append(payload)
    for key, group in paired_groups.items():
        if len(group) < 2:
            continue
        packet_hashes = {row.get("sampled_packet_sha256") for row in group}
        target_hashes = {row.get("attack_targets_sha256") for row in group}
        if len(packet_hashes) != 1 or len(target_hashes) != 1:
            raise ValueError(f"Paired inputs differ for sensitivity group {key}")

    summary_path = OUTPUT / "summary.csv"
    with summary_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(sorted(rows, key=lambda row: (
            row["mode"], row["attack"], row["seed"], row["method"])))

    lookup = {(row["mode"], row["attack"], row["seed"], row["method"]): row
              for row in rows}
    contrasts = []

    def add_contrast(factor, label, before_key, after_key, metric_names):
        before = lookup.get(before_key)
        after = lookup.get(after_key)
        if before is None or after is None:
            return
        contrast = {"factor": factor, "contrast": label,
                    "attack": before["attack"], "seed": before["seed"],
                    "metric": None, "difference": None}
        for metric, direction in metric_names:
            value_before, value_after = before.get(metric), after.get(metric)
            if value_before is None or value_after is None:
                continue
            contrasts.append({"factor": factor, "contrast": label,
                              "attack": before["attack"], "seed": before["seed"],
                              "metric": metric,
                              "difference": direction * (value_after - value_before)})

    for seed in SEEDS:
        for attack in ATTACKS:
            for duration in (20, 60):
                mode = f"horizon_{duration}s"
                for baseline in ("RMSA-no-q-update", "MPTCP"):
                    add_contrast("routing_method", f"RMSA minus {baseline} at {duration}s",
                                 (mode, attack, seed, baseline),
                                 (mode, attack, seed, "RMSA"),
                                 (("pdr", 1), ("target_hit", -1),
                                  ("latency_p95_ms", -1), ("mean_hops", -1),
                                  ("decision_p95_ms", -1)))
            for method in ("RMSA", "RMSA-no-q-update", "MPTCP"):
                add_contrast("duration", f"60s minus 20s for {method}",
                             ("horizon_20s", attack, seed, method),
                             ("horizon_60s", attack, seed, method),
                             (("pdr", 1), ("target_hit", -1),
                              ("latency_p95_ms", -1), ("mean_hops", -1),
                              ("decision_p95_ms", -1)))
            add_contrast("q_update", "RMSA minus no-Q at 20s",
                         ("horizon_20s", attack, seed, "RMSA-no-q-update"),
                         ("horizon_20s", attack, seed, "RMSA"),
                         (("pdr", 1), ("target_hit", -1),
                          ("latency_p95_ms", -1), ("mean_hops", -1),
                          ("decision_p95_ms", -1)))
            add_contrast("q_update", "RMSA minus no-Q at 60s",
                         ("horizon_60s", attack, seed, "RMSA-no-q-update"),
                         ("horizon_60s", attack, seed, "RMSA"),
                         (("pdr", 1), ("target_hit", -1),
                          ("latency_p95_ms", -1), ("mean_hops", -1),
                          ("decision_p95_ms", -1)))
            add_contrast("multi_access", "K=1 to K=3 for RMSA",
                         ("horizon_20s", attack, seed, "RMSA"),
                         ("access_3", attack, seed, "RMSA"),
                         (("pdr", 1), ("target_hit", -1),
                          ("latency_p95_ms", -1), ("mean_hops", -1),
                          ("decision_p95_ms", -1)))
            add_contrast("multi_access", "K=1 to K=3 for MPTCP",
                         ("horizon_20s", attack, seed, "MPTCP"),
                         ("access_3", attack, seed, "MPTCP"),
                         (("pdr", 1), ("target_hit", -1),
                          ("latency_p95_ms", -1), ("mean_hops", -1),
                          ("decision_p95_ms", -1)))
            for mode in ("witness_miss_20", "witness_miss_50"):
                add_contrast("witness_loss", f"{mode} versus complete witnesses",
                             ("horizon_20s", attack, seed, "RMSA"),
                             (mode, attack, seed, "RMSA"),
                             (("pdr", 1), ("target_hit", -1),
                              ("latency_p95_ms", -1), ("mean_hops", -1),
                              ("decision_p95_ms", -1)))

    contrast_path = OUTPUT / "paired_contrasts.csv"
    if contrasts:
        with contrast_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(contrasts[0]))
            writer.writeheader()
            writer.writerows(contrasts)

        grouped = {}
        for row in contrasts:
            key = (row["factor"], row["contrast"], row["attack"], row["metric"])
            grouped.setdefault(key, []).append(float(row["difference"]))
        aggregate = []
        for key, values in sorted(grouped.items()):
            mean, low, high = ci(values)
            aggregate.append({"factor": key[0], "contrast": key[1],
                              "attack": key[2], "metric": key[3],
                              "n_seeds": len(values), "mean_difference": mean,
                              "ci95_low": low, "ci95_high": high})
        aggregate_path = OUTPUT / "paired_contrasts_ci95.csv"
        with aggregate_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(aggregate[0]))
            writer.writeheader()
            writer.writerows(aggregate)


def validate_run(row, job):
    mode, scale, seed, attack, method, duration, access, witness_drop = job
    if row.get("mode") != mode or row.get("scale") != scale or row.get("seed") != seed:
        raise ValueError(f"Run identity mismatch for {job}")
    if row.get("method") != method or row.get("attack") != attack:
        raise ValueError(f"Method/attack mismatch for {job}")
    if row.get("duration_sec") != duration or row.get("user_access_limit") != access:
        raise ValueError(f"Duration/access mismatch for {job}")
    if row.get("witness_drop_probability") != witness_drop:
        raise ValueError(f"Witness profile mismatch for {job}")
    if attack is not None and not row.get("records"):
        raise ValueError(f"No packet records for {job}")
    if attack is None:
        records = [record for record in row.get("records", [])
                   if record.get("phase") == "benign"]
        routes = [record for record in records if record.get("route")]
        pdr = (sum(record.get("delivered") is True for record in records) / len(records)
               if records else 0.0)
        availability = len(routes) / len(records) if records else 0.0
        if len(records) < 100 or pdr < 0.95 or availability < 0.95:
            raise ValueError(
                f"Benign qualification failed for {job}: packets={len(records)}, "
                f"PDR={pdr:.3f}, route availability={availability:.3f}"
            )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", choices=("smoke", "qualification", "full"), default="smoke")
    parser.add_argument("--resume", action="store_true",
                        help="resume only when existing metadata matches exactly")
    args = parser.parse_args()

    jobs = experiment_jobs()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    manifest_path = OUTPUT / "manifest.json"
    manifest = {
        "purpose": "paired sensitivity analysis for duration, Q updates, access diversity, and witness loss",
        "scale": SCALE, "seeds": list(SEEDS),
        "horizon_attacks": list(HORIZON_ATTACKS),
        "access_attacks": list(ATTACKS), "access_seeds": list(ACCESS_SEEDS),
        "witness_seeds": list(WITNESS_SEEDS),
        "durations_sec": [20, 60], "access_limits": [1, 3],
        "witness_miss_rates": [0.20, 0.50],
        "planned_jobs": len(jobs), "simulator_fingerprint": core_fingerprint(),
    }
    if manifest_path.exists():
        existing = json.loads(manifest_path.read_text(encoding="utf-8"))
        if existing != manifest:
            raise ValueError(f"Sensitivity manifest mismatch at {manifest_path}")
    else:
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    if args.stage == "smoke":
        selected = [
            next(job for job in jobs if job[:6] == ("horizon_20s", SCALE, 42, "blackhole", "RMSA", 20)),
            next(job for job in jobs if job[:6] == ("horizon_60s", SCALE, 42, "blackhole", "RMSA", 60)),
            next(job for job in jobs if job[:7] == ("access_3", SCALE, 42, "link_flooding", "RMSA", 20, 3)),
            next(job for job in jobs if job[:8] == ("witness_miss_20", SCALE, 42, "link_flooding", "RMSA", 20, 1, 0.20)),
        ]
    elif args.stage == "qualification":
        selected = [job for job in jobs if job[0].startswith("qualification_")]
    else:
        qualification_files = list((OUTPUT / "qualification").rglob("*.json"))
        expected_qualification_count = 14
        if len(qualification_files) != expected_qualification_count:
            raise RuntimeError(
                f"Qualification gate requires {expected_qualification_count} records, "
                f"found {len(qualification_files)}. Run --stage qualification first."
            )
        qualification_rows = [json.loads(path.read_text(encoding="utf-8"))
                              for path in qualification_files]
        for row in qualification_rows:
            records = [record for record in row.get("records", [])
                       if record.get("phase") == "benign"]
            routes = [record for record in records if record.get("route")]
            pdr = (sum(record.get("delivered") is True for record in records) / len(records)
                   if records else 0.0)
            availability = len(routes) / len(records) if records else 0.0
            if len(records) < 100 or pdr < 0.95 or availability < 0.95:
                raise RuntimeError(
                    f"Qualification failed for {row.get('seed')}/{row.get('method')}: "
                    f"packets={len(records)}, PDR={pdr:.3f}, "
                    f"route availability={availability:.3f}"
                )
        selected = [job for job in jobs if not job[0].startswith("qualification_")]

    print(f"Sensitivity stage={args.stage}, jobs={len(selected)}, output={OUTPUT}", flush=True)
    for index, job in enumerate(selected, start=1):
        print(f"[{index}/{len(selected)}] {job}", flush=True)
        row = run_job(job, resume=args.resume)
        validate_run(row, job)
        if job[0] == "horizon_20s" and job[4] == "RMSA-no-q-update":
            if row.get("q_update_steps") != 0:
                raise ValueError("Q-disabled run unexpectedly recorded Q updates")
        if job[0] == "horizon_60s" and job[4] == "RMSA":
            if row.get("q_update_steps", 0) <= 0:
                raise ValueError("60-second RMSA run did not trigger Q updates")
        print("  ok: packets={0}, q_updates={1}, witnesses={2}/{3}".format(
            row.get("metrics", {}).get("sampled_packets"),
            row.get("q_update_steps"), row.get("witnesses_dropped"),
            row.get("witnesses_seen")), flush=True)

    write_summaries()
    print("Sensitivity stage complete.", flush=True)


if __name__ == "__main__":
    main()
