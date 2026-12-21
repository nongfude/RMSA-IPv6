"""Small, reproducible module-level evaluation for the RMSA architecture.

The detector experiment uses independent feature windows generated from the
50-field feature schema.  Training contains only normal windows; normal and
attack windows are held out for evaluation.  The handoff experiment measures
the implemented MH-SKAP protocol path and IPv6 address update separately from
the packet-routing matrix.
"""

from __future__ import annotations

import csv
import json
import pickle
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from execution.cryptography import CryptographyModule
from execution.mh_skap import MHSKAPProtocol
from execution.threshold_key import ThresholdKeyManager
from network.ipv6_addressing import IPv6AddressManager
from perception.isolation_forest import IsolationForestDetector
from perception.feature_extractor import FeatureExtractor


OUT = ROOT / "results" / "module_eval"


def make_features(seed: int, n: int, attack: str | None = None) -> np.ndarray:
    """Generate telemetry windows and pass them through the production extractor."""
    rng = np.random.default_rng(seed)
    if attack not in (None, "blackhole", "ddos", "link_flooding"):
        raise ValueError(f"Unknown attack: {attack}")

    extractor = FeatureExtractor()
    windows = []
    for _ in range(n):
        traffic, network, link, routing = [], [], [], []
        for _ in range(10):
            packet_rate = 100.0
            flow_count = 20.0
            syn_rate = 5.0
            rtt, loss, queue, utilization = 35.0, 0.005, 3.0, 0.25
            throughput, retransmissions = 50.0, 2.0
            snr, signal, ber = 20.0, -90.0, 1e-6
            route_changes, updates, next_hop_changes = 0, 0, 0
            if attack == "blackhole":
                loss, throughput, retransmissions = 0.35, 25.0, 20.0
                route_changes, updates, next_hop_changes = 2, 2, 2
            elif attack == "ddos":
                packet_rate, flow_count, syn_rate = 350.0, 160.0, 220.0
                rtt, loss, queue, utilization = 100.0, 0.12, 45.0, 0.92
                throughput = 35.0
            elif attack == "link_flooding":
                rtt, loss, queue, utilization = 80.0, 0.10, 35.0, 0.95
                throughput, snr, ber = 32.0, 12.0, 1e-4

            packet_rate = max(1.0, rng.normal(packet_rate, packet_rate * 0.05))
            flow_count = max(1.0, rng.normal(flow_count, flow_count * 0.05))
            rtt = max(1.0, rng.normal(rtt, max(1.0, rtt * 0.05)))
            loss = float(np.clip(rng.normal(loss, 0.01), 0.0, 1.0))
            queue = max(0.0, rng.normal(queue, max(0.5, queue * 0.08)))
            utilization = float(np.clip(rng.normal(utilization, 0.025), 0.0, 1.0))
            throughput = max(0.1, rng.normal(throughput, throughput * 0.05))
            traffic.append({
                "packet_count": packet_rate,
                "byte_count": packet_rate * 1000,
                "packet_size": 1000 + rng.normal(0, 40),
                "flow_count": flow_count,
                "flow_duration": rng.normal(12, 2),
                "flow_interarrival": max(0.001, rng.normal(0.1, 0.02)),
                "syn_count": max(0, int(rng.normal(syn_rate, max(1, syn_rate * 0.08)))),
                "fin_count": 4,
                "rst_count": 1,
                "retransmission_count": max(0, int(rng.normal(retransmissions, 1))),
                "out_of_order_count": 1,
            })
            network.append({
                "rtt": rtt, "packet_loss": loss,
                "jitter": max(0.1, rng.normal(rtt * 0.04, 0.5)),
                "throughput": throughput, "queue_length": queue,
                "link_utilization": utilization, "congestion_window": 20,
                "num_active_connections": flow_count,
                "handoff_count": 0, "route_change_count": route_changes,
            })
            link.append({
                "signal_strength_dbm": rng.normal(signal, 1),
                "snr_db": rng.normal(snr, 1), "bit_error_rate": ber,
                "doppler_shift_hz": rng.normal(500, 20),
                "elevation_deg": rng.normal(45, 3),
                "visibility_remaining_sec": rng.normal(300, 20),
                "num_visible_satellites": 6,
            })
            routing.append({
                "hop_count": 8, "path_length_km": 4000,
                "route_changed": int(route_changes > 0),
                "convergence_time_sec": 0,
                "routing_update_count": updates,
                # Keep explicit attack-label fields zero to avoid target leakage.
                "blackhole_detected": 0, "loop_detected": 0,
                "next_hop_changed": next_hop_changes,
            })
        windows.append(extractor.extract_features({
            "traffic": traffic, "network": network,
            "link_quality": link, "routing": routing,
        }))
    return np.asarray(windows, dtype=float)


def detector_evaluation() -> list[dict]:
    train = make_features(seed=1001, n=512)
    validation_normal = make_features(seed=1501, n=256)
    normal = make_features(seed=2001, n=256)
    detector = IsolationForestDetector(
        n_estimators=8,
        max_samples=256,
        contamination=0.05,
        anomaly_threshold=0.65,
        feature_dim=50,
        online_learning=False,
        random_state=42,
    )
    detector.fit(train)
    _, validation_scores = detector.predict(validation_normal)
    calibrated_threshold = float(np.percentile(validation_scores, 95.0))

    rows = []
    test_sets = [("normal", normal, np.zeros(len(normal), dtype=int))]
    for offset, attack in enumerate(("blackhole", "ddos", "link_flooding")):
        test_sets.append((attack, make_features(3001 + offset, 256, attack),
                          np.ones(256, dtype=int)))

    operating_points = (
        ("paper_threshold_0.65", 0.65),
        ("validation_normal_5pct_fpr", calibrated_threshold),
    )
    for operating_point, threshold in operating_points:
        detector.anomaly_threshold = threshold
        for scenario, x, truth in test_sets:
            detector.detection_times.clear()
            predictions = []
            for start in range(0, len(x), 32):
                labels, _ = detector.predict(x[start:start + 32])
                predictions.append(labels)
            pred = np.concatenate(predictions)
            tp = int(np.sum((pred == 1) & (truth == 1)))
            tn = int(np.sum((pred == 0) & (truth == 0)))
            fp = int(np.sum((pred == 1) & (truth == 0)))
            fn = int(np.sum((pred == 0) & (truth == 1)))
            precision = tp / (tp + fp) if tp + fp else 0.0
            recall = tp / (tp + fn) if tp + fn else 0.0
            fpr = fp / (fp + tn) if fp + tn else 0.0
            f1 = (2 * precision * recall / (precision + recall)
                  if precision + recall else 0.0)

            median_delay_s = None
            detected_within_100s = None
            if truth.any():
                delays = []
                detected = 0
                for trace in range(20):
                    sequence = make_features(8000 + trace, 10, scenario)
                    sequence_labels, _ = detector.predict(sequence)
                    hit = np.flatnonzero(sequence_labels)
                    if hit.size:
                        detected += 1
                        delays.append(int((hit[0] + 1) * 10))
                median_delay_s = float(np.median(delays)) if delays else None
                detected_within_100s = detected / 20.0
            rows.append({
                "operating_point": operating_point,
                "threshold": threshold,
                "scenario": scenario,
                "n_test": len(x),
                "precision": precision,
                "recall": recall,
                "false_positive_rate": fpr,
                "f1": f1,
                "median_detection_delay_s": median_delay_s,
                "trace_detection_rate_within_100s": detected_within_100s,
                "mean_batch_detection_ms": float(np.mean(detector.detection_times)),
                "p95_batch_detection_ms": float(np.percentile(detector.detection_times, 95)),
                "serialized_model_kb": len(pickle.dumps(
                    (detector.model, detector.scaler), protocol=pickle.HIGHEST_PROTOCOL
                )) / 1024.0,
            })
    return rows


def protocol_config() -> dict:
    return {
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


def handoff_trial(protocol: MHSKAPProtocol, manager: IPv6AddressManager,
                  mode: str, trial: int) -> dict:
    user_id = f"module-user-{mode}-{trial}"
    address_user_id = trial + (0 if mode == "predictive" else 1000)
    current = [1, 2, 3]
    candidate = 4 + trial
    old_address = manager.allocate_user_address(address_user_id, current[0])

    started = time.perf_counter()
    preparation_ms = 0.0
    preparation_messages = 0
    if mode == "predictive":
        result = protocol.initiate_handoff(
            user_id=user_id,
            current_satellites=current,
            candidate_satellite=candidate,
            predicted_visibility_time=5.0,
        )
    elif mode == "emergency":
        # Emergency switching assumes that the candidate was already validated
        # during the multi-homing preparation phase.
        prepared = protocol.preauthenticate_candidate(user_id, candidate)
        preparation_ms = prepared["latency_ms"]
        preparation_messages = prepared["logical_messages"]
        if not prepared["success"]:
            result = {"success": False, "latency_ms": 0.0,
                      "logical_messages": 0, "error": prepared["error"]}
        else:
            result = protocol.initiate_handoff(
                user_id=user_id,
                current_satellites=current,
                candidate_satellite=candidate,
                predicted_visibility_time=float("inf"),
                preauthenticated_session_id=prepared["session_id"],
            )
    else:
        raise ValueError(mode)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    handoff_messages = result.get("logical_messages", 0)

    new_address = None
    address_changed = False
    address_valid = False
    if result.get("success"):
        new_address = manager.update_user_address(address_user_id, candidate)
        address_changed = str(new_address) != str(old_address)
        address_valid = manager.validate_address(str(new_address))

    return {
        "mode": mode,
        "trial": trial,
        "success": bool(result.get("success")),
        "preparation_ms": preparation_ms,
        "handoff_ms": float(result.get("latency_ms", 0.0)),
        "wall_elapsed_ms": elapsed_ms,
        "preparation_messages": preparation_messages,
        "handoff_messages": handoff_messages,
        "total_logical_messages": preparation_messages + handoff_messages,
        "address_changed": address_changed,
        "address_valid": address_valid,
        "error": result.get("error"),
    }


def handoff_evaluation(n_trials: int = 20) -> list[dict]:
    cfg = protocol_config()
    crypto = CryptographyModule(cfg["cryptography"])
    crypto.generate_key_pair()
    threshold = ThresholdKeyManager(cfg["phases"])
    protocol = MHSKAPProtocol(cfg, crypto, threshold)
    manager = IPv6AddressManager({"network": {"ipv6_prefix": "2001:db8::/32"}})
    rows = []
    for mode in ("predictive", "emergency"):
        for trial in range(n_trials):
            rows.append(handoff_trial(protocol, manager, mode, trial))
    return rows


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    detector_rows = detector_evaluation()
    handoff_rows = handoff_evaluation()
    write_csv(OUT / "detector_metrics.csv", detector_rows)
    write_csv(OUT / "handoff_trials.csv", handoff_rows)
    manifest = {
        "detector": {"train_normal": 512, "test_per_scenario": 256,
                     "validation_normal": 256,
                     "scenarios": ["normal", "blackhole", "ddos", "link_flooding"],
                     "threshold_calibration": "95th percentile of validation-normal scores",
                     "telemetry": "controlled synthetic windows passed through FeatureExtractor",
                     "random_seeds": [1001, 1501, 2001, 3001, 3002, 3003, 8000]},
        "handoff": {"trials_per_mode": 20,
                    "modes": ["predictive", "emergency"],
                    "measurement": "logical protocol messages and local software execution cost",
                    "network_propagation": "not modeled",
                    "packet_loss": "not measurable without a data-plane handoff integration"},
        "integration": {"status": "not evaluated",
                        "reason": "detector outputs, STAR route control, and MH-SKAP are not wired into one simulator event path"},
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"detector_rows": len(detector_rows),
                      "handoff_rows": len(handoff_rows),
                      "output": str(OUT)}, indent=2))


if __name__ == "__main__":
    main()
