"""Integrated detector--STAR--MH-SKAP persistent-flow simulation.

This experiment connects synthetic telemetry windows to the detector, uses
detector alerts to initiate an authenticated access handoff, restricts STAR to
the active IPv6 association, and records each packet of one persistent flow.
Propagation during control exchange is modeled from logical message counts.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import sys
from pathlib import Path

import numpy as np
import networkx as nx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments"))

from attacks.link_flooding_attack import LinkFloodingAttack
from execution.cryptography import CryptographyModule
from execution.mh_skap import MHSKAPProtocol
from execution.threshold_key import ThresholdKeyManager
from network.traffic_generator import TrafficGenerator
from perception.feature_extractor import FeatureExtractor
from perception.isolation_forest import IsolationForestDetector
from simulation.simulator import LEOSimulator


OUT = ROOT / "results" / "system_integration_v1"
SAMPLE_INTERVAL_MS = 20.0
ATTACK_START_SEC = 60.0
ATTACK_STOP_SEC = 130.0
DETECTOR_WINDOW_SEC = 10
MIN_DETECTOR_HANDOFF_INTERVAL_SEC = 30.0
MIN_PATH_RISK_IMPROVEMENT = 0.05
DETECTOR_THRESHOLD = 0.8849465757657958


def make_detector(seed: int, baseline_windows: np.ndarray) -> IsolationForestDetector:
    detector = IsolationForestDetector(
        n_estimators=8, max_samples=256, contamination=0.05,
        anomaly_threshold=0.5, feature_dim=50,
        online_learning=False, random_state=42,
    )
    rng = np.random.default_rng(seed + 711)
    baseline = np.mean(baseline_windows, axis=0)
    variation = np.std(baseline_windows, axis=0)
    scale = np.maximum(np.maximum(np.abs(baseline) * 0.03, variation), 1e-3)
    training = rng.normal(baseline, scale, size=(512, baseline.size))
    validation = rng.normal(baseline, scale, size=(256, baseline.size))
    detector.fit(training)
    validation_scores = detector.predict(validation)[1]
    detector.anomaly_threshold = float(np.percentile(validation_scores, 95.0))
    return detector


def make_protocol(seed: int):
    random.seed(seed)
    config = {
        "phases": {
            "pre_authentication": {"prediction_window_sec": 10.0},
            "threshold_key_generation": {"threshold_t": 2, "total_shares_n": 3},
            "vouching": {"min_vouches_required": 2},
            "handoff": {"max_handoff_latency_ms": 50.0},
        },
        "cryptography": {
            "signature": {"algorithm": "ECDSA", "curve": "P-256"},
            "encryption": {"algorithm": "AES-GCM", "key_size_bits": 128},
        },
    }
    crypto = CryptographyModule(config["cryptography"])
    crypto.generate_key_pair()
    manager = ThresholdKeyManager(config["phases"])
    return MHSKAPProtocol(config, crypto, manager)


def make_attack(name: str, seed: int):
    if name == "none":
        return None
    if name == "blackhole":
        from attacks.blackhole_attack import BlackholeAttack
        return BlackholeAttack(malicious_fraction=0.10, drop_probability=1.0,
                               detection_delay_sec=0.0, seed=seed)
    if name == "ddos":
        from attacks.distributed_satellite_ddos import DistributedSatelliteDDoS
        return DistributedSatelliteDDoS(targeted_satellite_fraction=0.15,
                                        attack_intensity=20.0,
                                        drop_probability=0.4,
                                        queuing_delay_ms=80.0, seed=seed)
    if name == "link_flooding":
        return LinkFloodingAttack(targeted_links_fraction=0.30,
                                  drop_probability=0.4,
                                  latency_multiplier=3.0, seed=seed)
    raise ValueError(f"Unsupported attack: {name}")


def configure_star(sim: LEOSimulator) -> None:
    sim.enable_rmsa()
    cfg = sim.algo_config["algorithms"]["star_algorithm"]
    cfg["progress_mode"] = "path_set"
    cfg["path_set_size"] = 3
    cfg["risk_guard_enabled"] = True
    cfg["edge_risk_threshold"] = 0.40
    cfg["path_node_risk_guard"] = True
    cfg["path_node_risk_threshold"] = 0.30
    cfg["use_link_risk"] = True
    cfg["use_node_risk"] = True
    cfg["witness_enabled"] = True
    cfg["feedback_enabled"] = True
    cfg["exploration"]["epsilon_initial"] = 0.05
    cfg["exploration"]["epsilon_min"] = 0.01
    sim.q_agent.epsilon = 0.05
    sim.q_agent.epsilon_min = 0.01


def route_and_outcome_rows(sim, packet, route, delivered, latency, reason):
    graph = sim.topology.graph
    edges = [graph.get_edge_data(u, v, {}) for u, v in zip(route, route[1:])]
    loss = 1.0 - (1.0 if delivered else 0.0)
    if edges:
        loss = max(loss, float(np.mean([edge.get("loss_rate", 0.0) for edge in edges])))
    rtt = float(latency) if latency is not None else float(
        sum(edge.get("latency_ms", 20.0) for edge in edges))
    return {
        "traffic": {
            "packet_count": 1,
            "byte_count": int(packet["size_bytes"]),
            "packet_size": int(packet["size_bytes"]),
            "flow_count": 1,
            "flow_duration": float(packet["timestamp"]),
            "flow_interarrival": SAMPLE_INTERVAL_MS / 1000.0,
            "syn_count": 0, "fin_count": 0, "rst_count": int(not delivered),
            "retransmission_count": int(not delivered), "out_of_order_count": 0,
        },
        "network": {
            "rtt": rtt, "packet_loss": loss, "jitter": 0.0,
            "throughput": int(packet["size_bytes"]) * 8 / 1e6,
            "queue_length": 0 if delivered else 1,
            "link_utilization": 0.25, "congestion_window": 20,
            "num_active_connections": 1, "handoff_count": 0,
            "route_change_count": 0,
        },
        "link_quality": {
            "signal_strength_dbm": -90, "snr_db": 20,
            "bit_error_rate": 1e-6, "doppler_shift_hz": 500,
            "elevation_deg": 45, "visibility_remaining_sec": 60,
            "num_visible_satellites": 3,
        },
        "routing": {
            "hop_count": len(route) - 1,
            "path_length_km": rtt * 300.0,
            "route_changed": 0, "convergence_time_sec": 0,
            "routing_update_count": 0,
            # A failed forwarding observation is the detector's observable
            # evidence of a possible blackhole or congested route. The
            # detector does not receive the attack label.
            "blackhole_detected": int(not delivered and reason in
                                       {"route_or_attack_drop", "handoff_outage"}),
            "loop_detected": int(reason == "invalid_route"),
            "next_hop_changed": 0,
        },
    }


def feature_window(rows: list[dict]) -> np.ndarray:
    names = ("traffic", "network", "link_quality", "routing")
    observations = {name: [row[name] for row in rows] for name in names}
    return FeatureExtractor().extract_features(observations).reshape(1, -1)


def aggregate_packet_rows(rows: list[dict]) -> dict:
    aggregate = {}
    sum_fields = {
        "traffic": {"packet_count", "byte_count", "syn_count", "fin_count",
                    "rst_count", "retransmission_count", "out_of_order_count"},
        "network": {"handoff_count", "route_change_count"},
        "link_quality": set(),
        "routing": {"route_changed", "routing_update_count", "blackhole_detected",
                    "loop_detected", "next_hop_changed"},
    }
    for group in ("traffic", "network", "link_quality", "routing"):
        keys = rows[0][group].keys()
        aggregate[group] = {}
        for key in keys:
            values = [row[group][key] for row in rows]
            aggregate[group][key] = (sum(values) if key in sum_fields[group]
                                     else float(np.mean(values)))
    aggregate["network"]["packet_loss"] = float(np.mean([
        row["network"]["packet_loss"] for row in rows]))
    return aggregate


def get_ingresses(sim: LEOSimulator, user: int) -> list[int]:
    graph = sim.topology.graph
    if user not in graph:
        return []
    candidates = [node for node in graph.successors(user)
                  if graph.nodes[node].get("type") == "satellite"]
    return sorted(candidates, key=lambda node: graph[user][node].get("elevation_deg", 0),
                  reverse=True)


def select_risk_aware_ingress(sim: LEOSimulator, user: int, destination: int,
                              candidates: list[int]) -> int | None:
    """Choose an accessible ingress using STAR's current path-risk evidence."""
    graph = sim.topology.graph
    evidence = getattr(sim, "_star_path_evidence", None)
    scored = []
    for candidate in candidates:
        hidden = {
            neighbor: dict(graph.get_edge_data(user, neighbor, {}))
            for neighbor in list(graph.successors(user))
            if graph.nodes[neighbor].get("type") == "satellite" and neighbor != candidate
        }
        for neighbor in hidden:
            graph.remove_edge(user, neighbor)
        try:
            path = nx.shortest_path(
                graph, user, destination,
                weight=lambda u, v, data: float(data.get("latency_ms", 20.0))
                + 1000.0 * max(
                    float(data.get("loss_rate", 0.0)),
                    evidence.link_risk((u, v), sim.current_time)
                    if evidence is not None else 0.0,
                    evidence.node_risk(v, sim.current_time)
                    if evidence is not None and v != destination else 0.0,
                ),
            )
            risks = []
            latency = 0.0
            for u, v in zip(path, path[1:]):
                edge = graph.get_edge_data(u, v, {})
                latency += float(edge.get("latency_ms", 20.0))
                risk = float(edge.get("loss_rate", 0.0))
                if evidence is not None:
                    risk = max(risk, evidence.link_risk((u, v), sim.current_time))
                    if v != destination:
                        risk = max(risk, evidence.node_risk(v, sim.current_time))
                risks.append(float(np.clip(risk, 0.0, 1.0)))
            path_risk = 1.0 - float(np.prod([1.0 - risk for risk in risks]))
            scored.append((path_risk, latency, candidate))
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            pass
        finally:
            for neighbor, attributes in hidden.items():
                graph.add_edge(user, neighbor, **attributes)
    return min(scored)[2] if scored else None


def ingress_path_risk(sim: LEOSimulator, user: int, destination: int,
                      ingress: int) -> float:
    """Estimate the current complete-path risk through one ingress."""
    graph = sim.topology.graph
    evidence = getattr(sim, "_star_path_evidence", None)
    hidden = {n: dict(graph.get_edge_data(user, n, {}))
              for n in list(graph.successors(user))
              if graph.nodes[n].get("type") == "satellite" and n != ingress}
    for n in hidden:
        graph.remove_edge(user, n)
    try:
        path = nx.shortest_path(graph, user, destination, weight="latency_ms")
        risks = []
        for u, v in zip(path, path[1:]):
            edge = graph.get_edge_data(u, v, {})
            risk = float(edge.get("loss_rate", 0.0))
            if evidence is not None:
                risk = max(risk, evidence.link_risk((u, v), sim.current_time))
                if v != destination:
                    risk = max(risk, evidence.node_risk(v, sim.current_time))
            risks.append(float(np.clip(risk, 0.0, 1.0)))
        return 1.0 - float(np.prod([1.0 - risk for risk in risks]))
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return 1.0
    finally:
        for n, attrs in hidden.items():
            graph.add_edge(user, n, **attrs)


def run_one(attack_name: str, seed: int, duration: int, stage: str,
            detector_handoffs: bool = True, *, access_failure_sec=None,
            prepare_access=True, active_backup=False, access_ddos=False) -> dict:
    sim = LEOSimulator(constellation_size=528, duration_sec=duration,
                       random_seed=seed, user_access_limit=3)
    sim.sim_config["topology_update_interval_sec"] = 10.0
    sim.sim_config["sample_packets_per_step"] = 50
    configure_star(sim)
    sim.learning_enabled = False
    sim.anomaly_detector = None

    user = sim.user_terminal_ids[0]
    source_address = sim.ipv6_manager.allocate_user_address(user, 0)
    active_ingress = get_ingresses(sim, user)[0]
    protocol = make_protocol(seed)
    session_id = f"integrated-user-{seed}"
    packet_id = 0
    outage_until = 0.0
    failed_ingress = None
    backup = None
    backup_preparation = None
    preparation_messages = 0
    access_candidate = None
    pending_candidates: dict[int, str] = {}
    telemetry_rows: list[dict] = []
    telemetry_seconds: list[dict] = []
    pre_attack_windows: list[np.ndarray] = []
    second_rows: list[dict] = []
    packet_rows: list[dict] = []
    alerts: list[dict] = []
    handoffs: list[dict] = []
    route_changes = 0
    current_route = []
    last_detector_time = -1
    attack = make_attack(attack_name, seed)
    attack_targets = []
    attack_active = False
    attack_started = False
    detector_threshold = None
    last_detector_handoff_time = -float("inf")

    def on_route(packet, route, _graph):
        nonlocal current_route, route_changes
        if current_route and route != current_route:
            route_changes += 1
        current_route = list(route)

    def on_outcome(packet, delivered, reason, latency=None):
        route = current_route or [user]
        telemetry_rows.append(route_and_outcome_rows(
            sim, packet, route, delivered, latency, reason))

    sim.route_decision_callback = on_route
    sim.packet_outcome_callback = on_outcome

    def update_topology(at_time: float):
        positions = sim.propagator.propagate_constellation(at_time)
        sim._update_topology(positions)
        return positions

    def process_handoff(candidate: int, event_time: float, reason: str):
        nonlocal active_ingress, outage_until, source_address
        if candidate == active_ingress:
            return
        prepared_id = pending_candidates.get(candidate)
        reactive_messages = 0
        if prepared_id is None:
            prepared = protocol.preauthenticate_candidate(session_id, candidate)
            if not prepared.get("success"):
                handoffs.append({"time_sec": event_time, "candidate": candidate,
                                 "success": False, "trigger": reason,
                                 "failure": prepared.get("error")})
                return
            prepared_id = prepared["session_id"]
            if access_failure_sec is not None:
                reactive_messages = int(prepared["logical_messages"])
        result = protocol.initiate_handoff(
            session_id,
            [active_ingress] + [node for node in get_ingresses(sim, user)
                                if node not in (active_ingress, candidate)][:2],
            candidate, float("inf"),
            preauthenticated_session_id=prepared_id)
        if not result.get("success"):
            handoffs.append({"time_sec": event_time, "candidate": candidate,
                             "success": False, "trigger": reason,
                             "failure": result.get("error")})
            return
        new_address = sim.ipv6_manager.update_user_address(user, candidate)
        if not sim.ipv6_manager.validate_address(str(new_address)):
            raise RuntimeError("IPv6 address transition failed validation")
        source_address = new_address
        one_way_ms = 0.0
        edge = sim.topology.graph.get_edge_data(user, candidate, {})
        if edge:
            # User-link graph attributes retain propagation latency, while
            # slant range is consumed when the topology builds the edge.
            one_way_ms = float(edge.get("latency_ms", 0.0))
        modeled_outage_ms = (int(result.get("logical_messages", 0)) + reactive_messages) * one_way_ms
        outage_until = event_time + modeled_outage_ms / 1000.0
        old_ingress = active_ingress
        active_ingress = candidate
        pending_candidates.pop(candidate, None)
        handoffs.append({
            "time_sec": event_time, "old_ingress": old_ingress,
            "new_ingress": candidate, "success": True, "trigger": reason,
            "logical_messages": int(result.get("logical_messages", 0)),
            "modeled_outage_ms": modeled_outage_ms,
            "protocol_execution_ms": float(result.get("latency_ms", 0.0)),
            "address": str(source_address),
        })

    def prepare_alternative(at_time: float):
        nonlocal preparation_messages
        if access_failure_sec is not None and not prepare_access:
            return
        candidates = get_ingresses(sim, user)
        alternative = next((node for node in candidates if node != active_ingress), None)
        if alternative is None or alternative in pending_candidates:
            return
        prepared = protocol.preauthenticate_candidate(session_id, alternative)
        preparation_messages += int(prepared.get("logical_messages", 0))
        if prepared.get("success"):
            pending_candidates[alternative] = prepared["session_id"]

    sim._update_topology(sim.propagator.propagate_constellation(0.0))
    ingresses = get_ingresses(sim, user)
    if not ingresses:
        raise RuntimeError("No initial user access satellite is visible")
    destination = next((ground for ground in sim.ground_station_ids
                        if nx.has_path(sim.topology.graph, user, ground)), None)
    if access_failure_sec is not None:
        satellites = set(sim.satellite_ids)
        destination = next((ground for ground in sim.ground_station_ids
                            if sum(nx.has_path(sim.topology.graph.subgraph(satellites | {ground}),
                                               ingress, ground) for ingress in ingresses) >= 2
                            and nx.has_path(sim.topology.graph.subgraph(satellites | {ground}),
                                            ingresses[0], ground)), None)
    if destination is None:
        raise RuntimeError("No ground station is reachable from the test terminal")
    packet_flow = sim.traffic_gen._create_flow(user, destination, "voip", sim.warmup)
    packet_flow["flow_id"] = f"persistent-flow-{seed}"
    active_ingress = ingresses[0]
    source_address = sim.ipv6_manager.update_user_address(user, active_ingress)
    prepare_alternative(0.0)

    for step_start in np.arange(0.0, duration, 1.0):
        sim.current_time = float(step_start)
        if step_start > 0 and math.isclose(step_start % 10.0, 0.0):
            update_topology(step_start)
            candidates = get_ingresses(sim, user)
            prepare_alternative(step_start)
            if access_failure_sec is None and candidates and candidates[0] != active_ingress:
                process_handoff(candidates[0], step_start, "visibility_rank_change")
        if access_failure_sec is not None and step_start == math.floor(access_failure_sec) - 1:
            graph = sim.topology.graph.subgraph(set(sim.satellite_ids) | {user, destination}).copy()
            for node in get_ingresses(sim, user):
                if node == active_ingress:
                    continue
                probe_graph = graph.copy()
                probe_graph.remove_edges_from((user, other) for other in graph.successors(user) if other != node)
                try:
                    route = sim._select_route_qlearning(user, destination, probe_graph)
                except (nx.NetworkXNoPath, nx.NodeNotFound):
                    continue
                if route and route[0] == user and route[-1] == destination and route[1] == node:
                    access_candidate = node
                    break
            if active_backup and access_candidate is not None:
                original = active_ingress
                process_handoff(access_candidate, step_start, "backup_setup")
                if active_ingress == access_candidate:
                    backup_preparation = handoffs.pop()
                    backup = source_address
                    active_ingress = original
                    source_address = sim.ipv6_manager.update_user_address(user, original)
                    outage_until = 0.0
        if step_start >= ATTACK_START_SEC and not attack_started:
            if attack is not None:
                if attack_name == "blackhole":
                    attack.setup(sim.satellite_ids, start_time=step_start)
                elif attack_name == "link_flooding":
                    attack.setup(sim.satellite_ids, sim.topology.graph)
                else:
                    attack.setup(sim.satellite_ids)
                attack_targets = [int(node) for node in sorted(
                    list(getattr(attack, "malicious_satellites", []))
                    or list(getattr(attack, "targeted_satellites", [])))]
                if hasattr(attack, "flooded_links"):
                    attack_targets = [[int(node) for node in edge]
                                      for edge in sorted(attack.flooded_links)]
                sim.attack_module = attack
                sim.attack_enabled = True
                attack_active = True
            attack_started = True
        if step_start >= ATTACK_STOP_SEC and attack_active:
            sim.attack_module = None
            sim.attack_enabled = False
            attack_active = False

        second_outcomes = []
        telemetry_before = len(telemetry_rows)
        if step_start >= sim.warmup:
            for packet_offset in range(50):
                packet_time = float(step_start + packet_offset * SAMPLE_INTERVAL_MS / 1000.0)
                sim.current_time = packet_time
                if (access_failure_sec is not None and failed_ingress is None
                        and packet_time >= access_failure_sec):
                    failed_ingress = active_ingress
                    if access_ddos:
                        sim.attack_module = make_attack("ddos", seed)
                        sim.attack_module.targeted_satellites = {failed_ingress}
                        sim.attack_enabled = True
                    if access_candidate in get_ingresses(sim, user):
                        if backup is not None:
                            active_ingress = access_candidate
                            source_address = backup
                            sim.ipv6_manager.user_addresses[user] = backup
                            handoffs.append(dict(time_sec=access_failure_sec, old_ingress=failed_ingress,
                                                 new_ingress=active_ingress, success=True,
                                                 trigger="access_failure", logical_messages=0,
                                                 modeled_outage_ms=0.0))
                        else:
                            process_handoff(access_candidate, access_failure_sec, "access_failure")
                packet_id += 1
                packet = sim.traffic_gen._create_packet(
                    packet_flow, packet_time, 160)
                packet["packet_id"] = packet_id
                packet["flow_id"] = packet_flow["flow_id"]
                packet["ipv6_source"] = str(source_address)
                packet["association_satellite"] = int(active_ingress)
                before = len(sim.stats["packets_dropped"])
                if packet_time < outage_until or (active_ingress == failed_ingress and not access_ddos):
                    sim.stats["packets_dropped"].append(1)
                    sim.stats["drop_reason_handoff_outage"].append(1)
                    sim._update_route_decisions(-1.0)
                    sim.packet_outcome_callback(packet, False, "handoff_outage", None)
                    delivered = False
                    reason = "handoff_outage"
                    latency = None
                else:
                    graph = sim.topology.graph
                    inactive_edges = {
                        neighbor: dict(graph.get_edge_data(user, neighbor, {}))
                        for neighbor in list(graph.successors(user))
                        if neighbor != active_ingress
                    }
                    for neighbor in inactive_edges:
                        graph.remove_edge(user, neighbor)
                    try:
                        sim._process_packet(packet)
                    finally:
                        for neighbor, attributes in inactive_edges.items():
                            graph.add_edge(user, neighbor, **attributes)
                    delivered = len(sim.stats["packets_dropped"]) == before
                    reason = None if delivered else "route_or_attack_drop"
                    latency = sim.latency_samples[-1] if delivered else None
                second_outcomes.append((packet, delivered, reason, latency))
                packet_rows.append({
                    "packet_id": packet_id, "time_sec": packet_time,
                    "flow_id": packet_flow["flow_id"],
                    "delivered": delivered, "drop_reason": reason,
                    "latency_ms": latency, "ipv6_source": str(source_address),
                    "association_satellite": int(active_ingress),
                })
                sim.sampled_packet_count += 1
                sim.sampled_packet_digest.update(json.dumps(
                    [packet_time, packet_id, user, destination, 160],
                    separators=(",", ":")).encode())
        if step_start >= sim.warmup:
            packet_telemetry = telemetry_rows[telemetry_before:]
            if packet_telemetry:
                telemetry_seconds.append(aggregate_packet_rows(packet_telemetry))
            failures = sum(not row[1] for row in second_outcomes)
            successes = len(second_outcomes) - failures
            latencies = [row[3] for row in second_outcomes if row[3] is not None]
            second_rows.append({
                "time_sec": step_start,
                "packet_count": len(second_outcomes),
                "delivered": successes,
                "dropped": failures,
                "mean_latency_ms": float(np.mean(latencies)) if latencies else 0.0,
                "route_changes": route_changes,
            })

        if (step_start >= ATTACK_START_SEC and sim.anomaly_detector is None
                and len(telemetry_seconds) >= DETECTOR_WINDOW_SEC):
            pre_attack_windows = [
                feature_window(telemetry_seconds[i - DETECTOR_WINDOW_SEC:i])[0]
                for i in range(DETECTOR_WINDOW_SEC, len(telemetry_seconds) + 1)
                if (sim.warmup + i - DETECTOR_WINDOW_SEC) < ATTACK_START_SEC
            ]

        if sim.anomaly_detector is None and step_start < ATTACK_START_SEC:
            continue

        if step_start >= sim.warmup and (int(step_start - sim.warmup + 1) % DETECTOR_WINDOW_SEC == 0):
            rows = telemetry_seconds[-DETECTOR_WINDOW_SEC:]
            if rows:
                window = feature_window(rows)
                if step_start + 1 <= ATTACK_START_SEC:
                    pre_attack_windows.append(window[0])
                if sim.anomaly_detector is None:
                    # Calibrate from all complete normal windows observed
                    # before the attack starts. At least one window exists
                    # for the configured warm-up and attack timing.
                    baselines = np.asarray(pre_attack_windows or [window[0]])
                    sim.anomaly_detector = make_detector(seed, baselines)
                    detector_threshold = sim.anomaly_detector.anomaly_threshold
                scores = sim.anomaly_detector.predict(window)[1]
                score = float(scores[0])
                alert = score > detector_threshold
                alerts.append({"time_sec": step_start + 1,
                               "score": score, "threshold": detector_threshold,
                               "alert": alert})
                if (alert and detector_handoffs and
                        step_start + 1 - last_detector_handoff_time
                        >= MIN_DETECTOR_HANDOFF_INTERVAL_SEC):
                    alternatives = [node for node in get_ingresses(sim, user)
                                    if node != active_ingress]
                    candidate = select_risk_aware_ingress(
                        sim, user, destination, alternatives)
                    current_risk = ingress_path_risk(sim, user, destination,
                                                     active_ingress)
                    candidate_risk = (ingress_path_risk(sim, user, destination,
                                                        candidate)
                                      if candidate is not None else 1.0)
                    if (candidate is not None and
                            current_risk - candidate_risk >= MIN_PATH_RISK_IMPROVEMENT):
                        process_handoff(candidate, step_start + 1,
                                        "detector_alert")
                        if handoffs and handoffs[-1].get("success"):
                            last_detector_handoff_time = step_start + 1

    sim.current_time = float(duration)
    metrics = sim.collect_metrics()
    attack_alerts = [item for item in alerts
                     if ATTACK_START_SEC <= item["time_sec"] < ATTACK_STOP_SEC]
    normal_alerts = [item for item in alerts if item not in attack_alerts]
    return {
        "scale": 528, "seed": seed, "attack": attack_name,
        "duration_sec": duration, "warmup_sec": sim.warmup,
        "detector_handoffs_enabled": detector_handoffs,
        "attack_window_sec": [ATTACK_START_SEC, ATTACK_STOP_SEC],
        "flow_id": packet_flow["flow_id"], "flow_packets": len(packet_rows),
        "initial_address": str(packet_rows[0]["ipv6_source"]) if packet_rows else None,
        "attack_targets": attack_targets,
        "detector_threshold": detector_threshold,
        "sampled_packet_sha256": sim.sampled_packet_digest.hexdigest(),
        "alert_counts": {
            "total": sum(item["alert"] for item in alerts),
            "during_attack": sum(item["alert"] for item in attack_alerts),
            "outside_attack": sum(item["alert"] for item in normal_alerts),
        },
        "handoff_outage_packets": sum(
            row["drop_reason"] == "handoff_outage" for row in packet_rows),
        "metrics": metrics, "detector_alerts": alerts, "handoffs": handoffs,
        "second_summary": second_rows, "packet_records": packet_rows,
        "routing_changes": route_changes,
        "backup_preparation": backup_preparation,
        "preparation_messages": preparation_messages,
        "qualified_access_candidate": access_candidate,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", choices=("smoke", "full"), default="smoke")
    parser.add_argument("--attacks", nargs="+",
                        choices=("none", "blackhole", "ddos", "link_flooding"),
                        default=["blackhole"])
    parser.add_argument("--seeds", nargs="+", type=int, default=[42])
    parser.add_argument("--duration", type=int, default=120)
    parser.add_argument("--disable-detector-handoffs", action="store_true",
                        help="Keep detector telemetry but suppress alert-triggered MH-SKAP handoffs")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    rows = []
    for attack in args.attacks:
        for seed in args.seeds:
            result = run_one(attack, seed, args.duration, args.stage,
                             detector_handoffs=not args.disable_detector_handoffs)
            arm = "no_detector_handoff" if args.disable_detector_handoffs else "integrated"
            path = OUT / f"{args.stage}_{arm}_{attack}_{seed}_{args.duration}.json"
            path.write_text(json.dumps(result, indent=2), encoding="utf-8")
            rows.append({"arm": arm, "attack": attack, "seed": seed,
                         "packets": result["flow_packets"],
                         "packet_pdr": result["metrics"].get("packet_delivery_ratio"),
                         "alerts": result["alert_counts"]["total"],
                         "attack_alerts": result["alert_counts"]["during_attack"],
                         "normal_alerts": result["alert_counts"]["outside_attack"],
                         "handoff_outage_packets": result["handoff_outage_packets"],
                         "handoffs": len(result["handoffs"]),
                         "successfully_completed_handoffs": sum(
                             item["success"] for item in result["handoffs"]),
                         "route_changes": result["routing_changes"],
                         "sha256": result["sampled_packet_sha256"]})
            print(json.dumps(rows[-1]), flush=True)
    arm = "no_detector_handoff" if args.disable_detector_handoffs else "integrated"
    with (OUT / f"{args.stage}_{arm}_summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
