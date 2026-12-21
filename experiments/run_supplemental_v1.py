"""Paired 528-satellite mechanism and witness-robustness experiments."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPERIMENTS = Path(__file__).resolve().parent
sys.path.insert(0, str(EXPERIMENTS))
import run_experiment_matrix as matrix

OUTPUT = ROOT / "results" / "supplemental_v1"
SCALE = 528
SEEDS = tuple(range(42, 47))
ATTACKS = ("blackhole", "ddos", "link_flooding")
MECHANISMS = ("RMSA", "RMSA-no-risk-guard", "RMSA-no-witness",
              "RMSA-no-outcome-feedback")
WITNESS_ATTACKS = ("blackhole", "link_flooding")
WITNESS_RATES = (0.20, 0.50, 0.80)
ACTIVE_WITNESS_RATE = 0.0
BASE_SIMULATOR = matrix.LEOSimulator
WITNESS_COUNTS = []


class WitnessInstrumentedSimulator(BASE_SIMULATOR):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._witness_rng = random.Random(self.random_seed + 910_271)
        self._witness_rate = ACTIVE_WITNESS_RATE
        self.witnesses_seen = 0
        self.witnesses_dropped = 0

    def _observe_security_witness(self, route, witness):
        self.witnesses_seen += 1
        if self._witness_rng.random() < self._witness_rate:
            self.witnesses_dropped += 1
            return
        super()._observe_security_witness(route, witness)

    def run(self):
        result = super().run()
        WITNESS_COUNTS.append({
            "witnesses_seen": self.witnesses_seen,
            "witnesses_dropped": self.witnesses_dropped,
        })
        return result


def fingerprint():
    digest = hashlib.sha256()
    files = sorted(list((ROOT / "src").rglob("*.py"))
                   + list((ROOT / "config").rglob("*.yaml"))
                   + list(EXPERIMENTS.glob("*.py")))
    for path in files:
        digest.update(path.relative_to(ROOT).as_posix().encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def run_one(mode, seed, attack, method, witness_rate=0.0):
    global ACTIVE_WITNESS_RATE
    matrix.OUT = OUTPUT
    matrix.LEOSimulator = WitnessInstrumentedSimulator
    ACTIVE_WITNESS_RATE = witness_rate
    WITNESS_COUNTS.clear()
    label = attack or "benign"
    path = OUTPUT / mode / label / f"{SCALE}_{seed}_{method}_20.json"
    try:
        row = matrix.run_one(
            scale=SCALE, seed=seed, method=method, attack_name=attack,
            duration=20, experiment=mode, user_access_limit=1, overwrite=True,
        )
    finally:
        matrix.LEOSimulator = BASE_SIMULATOR
        ACTIVE_WITNESS_RATE = 0.0
    row["witness_drop_probability"] = witness_rate
    row["mechanism_flags"] = {
        "risk_guard_enabled": method != "RMSA-no-risk-guard",
        "witness_enabled": method != "RMSA-no-witness",
        "path_outcome_feedback_enabled": method != "RMSA-no-outcome-feedback",
    }
    row.update(WITNESS_COUNTS[0] if WITNESS_COUNTS else {
        "witnesses_seen": 0, "witnesses_dropped": 0,
    })
    path.write_text(json.dumps(row, indent=2), encoding="utf-8")
    return row


def verify_pair(rows):
    keys = {"sampled_packet_sha256", "attack_targets_sha256"}
    for key in keys:
        if len({row.get(key) for row in rows}) != 1:
            raise RuntimeError(f"Paired experiment mismatch in {key}")


def validate_qualification(row):
    records = [item for item in row["records"] if item["phase"] == "benign"]
    routes = [item for item in records if item.get("route")]
    pdr = sum(item.get("delivered") is True for item in records) / len(records)
    availability = len(routes) / len(records)
    if len(records) < 100 or pdr < 0.95 or availability < 0.95:
        raise RuntimeError(
            f"Qualification failed {row['seed']}/{row['method']}: "
            f"n={len(records)}, PDR={pdr:.3f}, availability={availability:.3f}"
        )


def write_summary():
    rows = []
    for path in OUTPUT.rglob("*.json"):
        if path.name == "manifest.json":
            continue
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if "records" not in record or "metrics" not in record:
            continue
        phase = "benign" if record.get("attack") is None else "attack"
        packets = [p for p in record["records"] if p.get("phase") == phase]
        routes = [p for p in packets if p.get("route")]
        delivered = [p for p in packets if p.get("delivered") is True]
        row = {
            "mode": record["mode"], "scale": record["scale"],
            "seed": record["seed"], "attack": record.get("attack") or "benign",
            "method": record["method"], "n_packets": len(packets),
            "pdr": len(delivered) / len(packets) if packets else None,
            "route_availability": len(routes) / len(packets) if packets else None,
            "target_hit": (sum(p.get("attack_route_hit") is True for p in routes)
                           / len(routes) if routes else None),
            "mean_hops": (sum(p["route_hops"] for p in routes) / len(routes)
                          if routes else None),
            "decision_p95_ms": record.get("decision_p95_ms"),
            "witness_drop_probability": record.get("witness_drop_probability", 0),
            "mechanism_flags": json.dumps(record.get("mechanism_flags", {})),
        }
        rows.append(row)
    if rows:
        with (OUTPUT / "summary.csv").open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(sorted(rows, key=lambda x:
                                    (x["mode"], x["attack"], x["seed"], x["method"])))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=("smoke", "qualification", "full"))
    args = parser.parse_args()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    manifest = {
        "purpose": "paired STAR mechanism ablation and forwarding-witness sensitivity",
        "scale": SCALE, "seeds": list(SEEDS), "attacks": list(ATTACKS),
        "mechanisms": list(MECHANISMS), "witness_attacks": list(WITNESS_ATTACKS),
        "witness_drop_rates": list(WITNESS_RATES), "duration_sec": 20,
        "source_fingerprint": fingerprint(),
    }
    manifest_path = OUTPUT / "manifest.json"
    if manifest_path.exists() and json.loads(manifest_path.read_text()) != manifest:
        raise RuntimeError("Supplemental manifest differs from existing run plan")
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    if args.stage == "smoke":
        jobs = [("qualification", 42, None, "RMSA", 0.0),
                ("mechanism", 42, "blackhole", "RMSA-no-witness", 0.0),
                ("witness_miss_20", 42, "blackhole", "RMSA", 0.20)]
    elif args.stage == "qualification":
        jobs = [("qualification", seed, None, method, 0.0)
                for seed in SEEDS for method in ("SPR", "SMH", "MPTCP", "RMSA")]
    else:
        qualification = []
        for seed in SEEDS:
            for method in ("SPR", "SMH", "MPTCP", "RMSA"):
                row = run_one("qualification", seed, None, method)
                validate_qualification(row)
                qualification.append(row)
        for seed in SEEDS:
            verify_pair([row for row in qualification if row["seed"] == seed])
        jobs = [("mechanism", seed, attack, method, 0.0)
                for seed in SEEDS for attack in ATTACKS for method in MECHANISMS]
        jobs += [(f"witness_miss_{int(rate * 100)}", seed, attack, "RMSA", rate)
                 for seed in SEEDS for attack in WITNESS_ATTACKS
                 for rate in WITNESS_RATES]

    for index, (mode, seed, attack, method, rate) in enumerate(jobs, 1):
        print(f"[{index}/{len(jobs)}] {mode} seed={seed} attack={attack} "
              f"method={method} witness_drop={rate}", flush=True)
        row = run_one(mode, seed, attack, method, rate)
        if attack is not None and not row.get("records"):
            raise RuntimeError(f"Missing packet records for {mode}/{seed}/{attack}/{method}")
    write_summary()
    print(f"Supplemental {args.stage} stage complete at {OUTPUT}", flush=True)


if __name__ == "__main__":
    main()
