"""Experiment runner for STAR security and scalability validation.

The runner has two explicit stages:
  qualification: attack-free connectivity and candidate-path checks;
  security: matched attack experiments run only for qualified scales.

No previous result directory is read. All records are written below results/v4.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import platform
import sys
import time
import tracemalloc
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from attacks.blackhole_attack import BlackholeAttack
from attacks.distributed_satellite_ddos import DistributedSatelliteDDoS
from attacks.link_flooding_attack import LinkFloodingAttack
from simulation.simulator import LEOSimulator


OUT = ROOT / "results" / "v4"
DEFAULT_SCALES = (264, 528, 1056)
SEEDS = (42, 43, 44)
METHODS = ("SPR", "SMH", "MPTCP", "RMSA")
ABLATION_METHODS = (
    "RMSA-no-complete-path", "RMSA-no-link-risk",
    "RMSA-no-node-risk", "RMSA-no-risk-evidence",
    "RMSA-no-q-update", "RMSA-no-feedback",
    "RMSA-no-risk-guard", "RMSA-no-witness",
    "RMSA-no-outcome-feedback", "RMSA",
)
ATTACKS = ("blackhole", "ddos", "link_flooding")


def qualified_pairs(scales, seeds):
    """Return qualified scale/seed pairs from the new benign matrix only."""
    report_path = OUT / "qualification" / "qualification_report.json"
    if not report_path.exists():
        raise SystemExit("Run qualification first; no qualification_report.json was found")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    requested = {(int(scale), int(seed)) for scale in scales for seed in seeds}
    available = {(int(row["scale"]), int(row["seed"]))
                 for row in report.get("scales", []) if row.get("qualified")}
    missing = sorted(requested - available)
    if missing:
        raise SystemExit(
            "Unqualified scale/seed pairs; run only qualified configurations: "
            + ", ".join(f"{scale}/{seed}" for scale, seed in missing)
        )
    return requested


def fingerprint() -> str:
    digest = hashlib.sha256()
    files = sorted(list(SRC.rglob("*.py")) + list((ROOT / "config").rglob("*.yaml"))
                   + list(Path(__file__).parent.glob("*.py")))
    for path in files:
        digest.update(path.relative_to(ROOT).as_posix().encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def configure(sim: LEOSimulator, method: str) -> None:
    if method == "SPR":
        sim.enable_static_routing()
        return
    if method == "SMH":
        sim.enable_static_multihoming()
        return
    if method == "MPTCP":
        sim.enable_mptcp()
        return
    sim.enable_rmsa()
    cfg = sim.algo_config["algorithms"]["star_algorithm"]
    cfg["progress_mode"] = "path_set"
    cfg["path_set_size"] = 3
    cfg["path_node_risk_guard"] = True
    cfg["path_node_risk_threshold"] = 0.30
    cfg["risk_guard_enabled"] = True
    cfg["edge_risk_threshold"] = 0.40
    cfg["use_link_risk"] = True
    cfg["use_node_risk"] = True
    cfg["feedback_enabled"] = True
    cfg["witness_enabled"] = True
    # Use one exploration setting for the full method and all ablations so
    # mechanism contrasts do not also change the learning schedule.
    cfg["exploration"]["epsilon_initial"] = 0.05
    cfg["exploration"]["epsilon_min"] = 0.01
    sim.q_agent.epsilon = 0.05
    sim.q_agent.epsilon_min = 0.01
    if method == "RMSA-no-complete-path":
        cfg["progress_mode"] = "strict"
        cfg["path_node_risk_guard"] = False
        cfg["risk_guard_enabled"] = False
    elif method == "RMSA-no-link-risk":
        cfg["use_link_risk"] = False
        cfg["risk_guard_enabled"] = False
    elif method == "RMSA-no-node-risk":
        cfg["use_node_risk"] = False
        cfg["path_node_risk_guard"] = False
    elif method == "RMSA-no-risk-evidence":
        cfg["feedback_enabled"] = False
    elif method == "RMSA-no-q-update":
        sim.learning_enabled = False
    elif method == "RMSA-no-feedback":
        cfg["feedback_enabled"] = False
        sim.learning_enabled = False
    elif method == "RMSA-no-risk-guard":
        cfg["risk_guard_enabled"] = False
        cfg["path_node_risk_guard"] = False
    elif method == "RMSA-no-witness":
        cfg["witness_enabled"] = False
    elif method == "RMSA-no-outcome-feedback":
        cfg["path_outcome_feedback_enabled"] = False


def make_attack(name: str, seed: int):
    if name == "blackhole":
        return BlackholeAttack(malicious_fraction=0.10, drop_probability=1.0,
                               detection_delay_sec=0.0, seed=seed)
    if name == "grayhole":
        return BlackholeAttack(malicious_fraction=0.10, drop_probability=0.5,
                               detection_delay_sec=0.0, seed=seed)
    if name == "ddos":
        return DistributedSatelliteDDoS(targeted_satellite_fraction=0.15,
                                        attack_intensity=20.0,
                                        drop_probability=0.4,
                                        queuing_delay_ms=80.0, seed=seed)
    if name == "link_flooding":
        return LinkFloodingAttack(targeted_links_fraction=0.30,
                                  drop_probability=0.4,
                                  latency_multiplier=3.0, seed=seed)
    raise ValueError(name)


def targets(attack, name):
    if name == "link_flooding":
        return [[int(u), int(v)] for u, v in sorted(attack.flooded_links)]
    if name in ("blackhole", "grayhole"):
        return sorted(int(x) for x in attack.malicious_satellites)
    return sorted(int(x) for x in attack.targeted_satellites)


def hit(route, attack, name):
    if name == "link_flooding":
        return any(tuple(sorted(edge)) in attack.flooded_links
                   for edge in zip(route, route[1:]))
    attacked = (attack.malicious_satellites
                if name in ("blackhole", "grayhole")
                else attack.targeted_satellites)
    return any(node in attacked for node in route[1:-1])


def run_one(scale: int, seed: int, method: str, attack_name: str | None,
            duration: int, experiment: str, overwrite: bool = False, *,
            user_access_limit: int = 1, fixed_flooded_links=None) -> dict:
    mode = experiment
    label = attack_name or "benign"
    path = OUT / mode / label / f"{scale}_{seed}_{method}_{duration}.json"
    if path.exists() and not overwrite:
        return json.loads(path.read_text(encoding="utf-8"))
    path.parent.mkdir(parents=True, exist_ok=True)

    tracemalloc.start()
    init_start = time.perf_counter()
    sim = LEOSimulator(constellation_size=scale, duration_sec=duration,
                       random_seed=seed, user_access_limit=user_access_limit)
    init_wall_ms = (time.perf_counter() - init_start) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    sim.sim_config["topology_update_interval_sec"] = 10.0
    sim.sim_config["sample_packets_per_step"] = 50
    configure(sim, method)
    attack = make_attack(attack_name, seed) if attack_name else None
    warmup_end = sim.warmup
    attack_end = max(warmup_end + 1, int(duration * 0.70))
    records, by_packet = [], {}
    attack_targets = []
    activated = False
    candidate_ingresses = []

    def capture_candidates(paths):
        candidate_ingresses[:] = sorted({int(path[1]) for path in paths})

    if experiment.startswith('access_diversity_'):
        sim.path_candidates_callback = capture_candidates

    with path.with_suffix(".log").open("w", encoding="utf-8") as log, contextlib.redirect_stdout(log):
        sim.attack_module = None
        sim.attack_enabled = False

        def route_callback(packet, route, _graph):
            active = attack is not None and warmup_end <= sim.current_time < attack_end
            item = {"packet_id": int(packet["packet_id"]),
                    "time_sec": float(sim.current_time),
                    "phase": ("attack" if active else
                              "recovery" if attack is not None and sim.current_time >= attack_end
                              else "benign"),
                    "route": [int(node) for node in route],
                    "route_hops": len(route) - 1,
                    "attack_route_hit": bool(active and hit(route, attack, attack_name))}
            if experiment.startswith('access_diversity_') and len(route) > 1:
                neighbors = list(_graph.successors(route[0]))
                item['access_count'] = len(neighbors)
                item['primary_ingress'] = max(
                    neighbors, key=lambda node: _graph[route[0]][node]['elevation_deg'])
                item['candidate_ingresses'] = candidate_ingresses.copy()
            by_packet[item["packet_id"]] = item
            records.append(item)

        def outcome_callback(packet, delivered, reason, latency_ms=None):
            item = by_packet.get(int(packet["packet_id"]))
            if item is None:
                item = {"packet_id": int(packet["packet_id"]),
                        "time_sec": float(sim.current_time),
                        "phase": "attack" if attack is not None and warmup_end <= sim.current_time < attack_end else "benign",
                        "route": None, "route_hops": None, "attack_route_hit": False}
                records.append(item)
            item.update({"delivered": bool(delivered), "drop_reason": reason,
                         "latency_ms": latency_ms})

        sim.route_decision_callback = route_callback
        sim.packet_outcome_callback = outcome_callback
        original_step = sim._simulation_step

        def staged_step():
            nonlocal activated, attack_targets
            if attack is not None and not activated and sim.current_time >= warmup_end:
                if attack_name == "link_flooding":
                    if fixed_flooded_links is None:
                        attack.setup(sim.satellite_ids, sim.topology.graph)
                    else:
                        attack.flooded_links = {tuple(edge) for edge in fixed_flooded_links}
                elif attack_name in ("blackhole", "grayhole"):
                    attack.setup(sim.satellite_ids, start_time=sim.current_time)
                else:
                    attack.setup(sim.satellite_ids)
                attack_targets = targets(attack, attack_name)
                sim.attack_module = attack
                sim.attack_enabled = True
                sim.attack_activation_time = sim.current_time
                activated = True
            if attack is not None and activated and sim.current_time >= attack_end:
                sim.attack_module = None
                sim.attack_enabled = False
            original_step()

        sim._simulation_step = staged_step
        sim.run()

    metrics = sim.collect_metrics()
    assert len(records) == metrics["sampled_packets"]
    assert all(record.get("delivered") is not None for record in records)
    row = {"mode": mode, "scale": scale, "seed": seed, "method": method,
           "attack": attack_name, "duration_sec": duration,
           "warmup_sec": warmup_end, "attack_end_sec": attack_end,
           "config_sha256": fingerprint(), "platform": platform.platform(),
           "attack_targets": attack_targets,
           "attack_targets_sha256": hashlib.sha256(json.dumps(attack_targets).encode()).hexdigest(),
           "init_wall_ms": init_wall_ms,
           "peak_python_mb": peak_bytes / (1024.0 * 1024.0),
           "topology_nodes": int(sim.topology.get_topology_snapshot().get("num_nodes", 0)),
           "topology_edges": int(sim.topology.get_topology_snapshot().get("num_edges", 0)),
           "metrics": metrics,
           "decision_mean_ms": float(np.mean(getattr(sim, "routing_decision_samples_ms", []))) if getattr(sim, "routing_decision_samples_ms", []) else None,
           "decision_p95_ms": float(np.percentile(getattr(sim, "routing_decision_samples_ms", []), 95)) if getattr(sim, "routing_decision_samples_ms", []) else None,
           "user_access_limit": user_access_limit,
           "sampled_packet_sha256": sim.sampled_packet_digest.hexdigest(),
           "records": records}
    path.write_text(json.dumps(row, indent=2), encoding="utf-8")
    return row


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("qualification", "security", "ablation"))
    parser.add_argument("--scales", nargs="+", type=int, default=list(DEFAULT_SCALES))
    parser.add_argument("--seeds", nargs="+", type=int, default=list(SEEDS))
    parser.add_argument("--duration", type=int, default=20)
    parser.add_argument("--methods", nargs="+", choices=sorted(
        set(METHODS) | set(ABLATION_METHODS)),
        help="optional subset of methods for qualification, security, or ablation")
    parser.add_argument("--overwrite", action="store_true",
                        help="rerun existing records using the current source")
    args = parser.parse_args()
    if args.mode in ("security", "ablation"):
        qualified_pairs(args.scales, args.seeds)
    attacks = (None,) if args.mode == "qualification" else ATTACKS
    methods = (METHODS if args.mode == "security" else
               ABLATION_METHODS if args.mode == "ablation" else
               METHODS)
    if args.methods:
        invalid = sorted(set(args.methods) - set(methods))
        if invalid:
            raise SystemExit(f"Methods are invalid for {args.mode}: {', '.join(invalid)}")
        methods = tuple(args.methods)
    total = len(args.scales) * len(args.seeds) * len(attacks) * len(methods)
    done = 0
    for scale in args.scales:
        for seed in args.seeds:
            for attack in attacks:
                for method in methods:
                    done += 1
                    print(f"[{done}/{total}] mode={args.mode} scale={scale} seed={seed} attack={attack} method={method}", flush=True)
                    run_one(scale, seed, method, attack, args.duration,
                            args.mode, args.overwrite)
    manifest = {"mode": args.mode, "scales": args.scales, "seeds": args.seeds,
                "attacks": [a for a in attacks if a], "methods": methods,
                "duration_sec": args.duration, "config_sha256": fingerprint()}
    (OUT / args.mode / "manifest.json").parent.mkdir(parents=True, exist_ok=True)
    (OUT / args.mode / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"EXPERIMENT COMPLETE {args.mode} {total} runs")


if __name__ == "__main__":
    main()

