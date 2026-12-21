"""Orbit-driven discrete-event evaluation of IPv6 handoff continuity.

The data-plane workload is sampled every 20 ms. Control-plane propagation is
estimated from the logical MH-SKAP message count and the measured slant range.
This experiment does not emulate TCP/QUIC or a wire-level IPv6 stack.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import sys
import time
from datetime import datetime
from pathlib import Path

import numpy as np
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from execution.cryptography import CryptographyModule
from execution.mh_skap import MHSKAPProtocol
from execution.threshold_key import ThresholdKeyManager
from network.ipv6_addressing import IPv6AddressManager
from orbit.propagator import SatellitePropagator
from orbit.visibility import VisibilityCalculator
from orbit.walker_constellation import WalkerConstellation

OUTPUT = ROOT / "results" / "handoff_continuity_v1"
GROUND_LAT = -60.0
GROUND_LON = -180.0
SCAN_STEP_SEC = 10
SCAN_DURATION_SEC = 7200
PACKET_INTERVAL_MS = 20.0
SERVICE_WINDOW_SEC = 2.0
MODES = ("single_reactive", "multi_active", "predictive_preauth")


def protocol_config():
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


def make_orbit_models():
    constellation_cfg = yaml.safe_load(
        (ROOT / "config" / "constellation_528.yaml").read_text(encoding="utf-8"))
    sim_cfg = {"epoch_utc": "2026-11-27T00:00:00+00:00",
               "visibility": {"min_elevation_deg": 25.0,
                              "max_isl_distance_km": 2800.0}}
    walker = WalkerConstellation({**constellation_cfg, **sim_cfg})
    walker.generate_constellation()
    propagator = SatellitePropagator(sim_cfg, walker)
    visibility = VisibilityCalculator(sim_cfg)
    return propagator, visibility


def find_handoff_events(propagator, visibility, required=5):
    events = []
    previous = None
    for event_time in range(0, SCAN_DURATION_SEC + 1, SCAN_STEP_SEC):
        positions = propagator.propagate_constellation(event_time)
        visible = visibility.compute_visibility_for_ground(
            {sat: row["position_ecef_km"] for sat, row in positions.items()},
            GROUND_LAT, GROUND_LON, 0.0)
        ranked = sorted(visible.items(), key=lambda item: item[1]["elevation_angle_deg"],
                        reverse=True)
        current = [sat for sat, _ in ranked[:3]]
        if previous and current and current[0] != previous[0]:
            candidate = current[0]
            if candidate != previous[0]:
                candidate_metrics = visible[candidate]
                old_row = previous[2].get(previous[0])
                events.append({
                    "event_time_sec": event_time,
                    "old_satellite": previous[0],
                    "candidate_satellite": candidate,
                    "current_satellites": previous[1],
                    "candidate_slant_range_km": float(candidate_metrics["slant_range_km"]),
                    "old_satellite_visible_before_event": old_row is not None,
                    "visible_candidate_count": len(ranked),
                })
                if len(events) >= required:
                    break
        previous = (current[0] if current else None, current,
                    {sat: metrics for sat, metrics in ranked}) if current else None
    if len(events) < required:
        raise RuntimeError(f"Found only {len(events)} suitable natural handoffs")
    return events


def make_protocol(seed):
    cfg = protocol_config()
    crypto = CryptographyModule(cfg["cryptography"])
    crypto.generate_key_pair()
    protocol = MHSKAPProtocol(cfg, crypto, ThresholdKeyManager(cfg["phases"]))
    manager = IPv6AddressManager({"network": {"ipv6_prefix": "2001:db8::/32"}})
    random.seed(seed)
    return protocol, manager


def run_control_exchange(protocol, mode, user_id, current, candidate):
    if mode == "multi_active":
        prepared = protocol.preauthenticate_candidate(user_id, candidate)
        if not prepared["success"]:
            raise RuntimeError(prepared["error"])
        result = protocol.initiate_handoff(
            user_id, current, candidate, float("inf"),
            preauthenticated_session_id=prepared["session_id"])
        return result, 0.0, prepared["latency_ms"], prepared["logical_messages"]

    if mode == "predictive_preauth":
        prepared = protocol.preauthenticate_candidate(user_id, candidate)
        if not prepared["success"]:
            raise RuntimeError(prepared["error"])
        result = protocol.initiate_handoff(
            user_id, current, candidate, 0.0,
            preauthenticated_session_id=prepared["session_id"])
        return result, prepared["latency_ms"], 0.0, prepared["logical_messages"]

    result = protocol.initiate_handoff(
        user_id, current, candidate, 0.0)
    return result, 0.0, 0.0, 0


def evaluate_event(event, mode, seed, event_index):
    protocol, address_manager = make_protocol(seed * 100 + event_index)
    user_id = 20000 + event_index
    candidate = int(event["candidate_satellite"])
    current = [int(sat) for sat in event["current_satellites"]]
    address_manager.allocate_user_address(user_id, int(event["old_satellite"]))

    preparation_start = time.perf_counter()
    handoff, preparation_ms, _, preparation_messages = run_control_exchange(
        protocol, mode, str(user_id), current, candidate)
    local_elapsed_ms = (time.perf_counter() - preparation_start) * 1000.0
    if not handoff.get("success"):
        return {"success": False, "mode": mode, "seed": seed,
                "event_index": event_index, "error": handoff.get("error")}

    old_address = address_manager.user_addresses[user_id]
    address_start = time.perf_counter()
    new_address = address_manager.update_user_address(user_id, candidate)
    address_update_ms = (time.perf_counter() - address_start) * 1000.0
    if old_address == new_address or not address_manager.validate_address(str(new_address)):
        raise RuntimeError("IPv6 address transition failed validation")

    one_way_propagation_ms = (event["candidate_slant_range_km"] / 299792.458) * 1000.0
    messages = int(handoff.get("logical_messages", 0))
    # Each logical message is modeled as one access-link traversal. Local
    # execution time is kept separate from this propagation estimate.
    modeled_control_delay_ms = messages * one_way_propagation_ms
    if mode == "multi_active":
        modeled_outage_ms = address_update_ms
    else:
        modeled_outage_ms = modeled_control_delay_ms + address_update_ms

    rng = random.Random(seed * 1000 + event_index)
    packet_phase_ms = rng.uniform(0.0, PACKET_INTERVAL_MS)
    scheduled = np.arange(packet_phase_ms, SERVICE_WINDOW_SEC * 1000.0,
                          PACKET_INTERVAL_MS)
    lost = sum(1 for packet_time in scheduled if packet_time < modeled_outage_ms)
    return {
        "mode": mode, "seed": seed, "event_index": event_index,
        "event_time_sec": event["event_time_sec"],
        "old_satellite": event["old_satellite"],
        "candidate_satellite": candidate,
        "visible_candidate_count": event["visible_candidate_count"],
        "current_association_count": len(current),
        "success": True,
        "logical_messages": messages,
        "preparation_messages": preparation_messages,
        "total_control_messages": messages + preparation_messages,
        "one_way_propagation_ms": one_way_propagation_ms,
        "modeled_control_delay_ms": modeled_control_delay_ms,
        "local_protocol_elapsed_ms": local_elapsed_ms,
        "preparation_local_ms": preparation_ms,
        "address_update_ms": address_update_ms,
        "modeled_outage_ms": modeled_outage_ms,
        "packets_scheduled": int(len(scheduled)),
        "packets_lost_during_outage": int(lost),
        "service_window_pdr": 1.0 - lost / len(scheduled),
        "old_ipv6_address": str(old_address),
        "new_ipv6_address": str(new_address),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=("smoke", "full"))
    args = parser.parse_args()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    propagator, visibility = make_orbit_models()
    events = find_handoff_events(propagator, visibility, required=1 if args.stage == "smoke" else 5)
    seeds = (42,) if args.stage == "smoke" else tuple(range(42, 47))
    rows = []
    for event_index, event in enumerate(events):
        for seed in seeds:
            for mode in MODES:
                row = evaluate_event(event, mode, seed, event_index)
                if not row.get("success"):
                    raise RuntimeError(f"Handoff failed: {row}")
                rows.append({**event, **row})
                print(f"event={event_index} seed={seed} mode={mode} "
                      f"outage_ms={row['modeled_outage_ms']:.3f} "
                      f"lost={row['packets_lost_during_outage']}", flush=True)

    suffix = "smoke" if args.stage == "smoke" else "full"
    result_path = OUTPUT / f"{suffix}_trials.csv"
    with result_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    manifest = {
        "scale": 528, "ground_location": [GROUND_LAT, GROUND_LON],
        "scan_step_sec": SCAN_STEP_SEC, "scan_duration_sec": SCAN_DURATION_SEC,
        "seeds": list(seeds), "modes": list(MODES),
        "mode_definitions": {
            "single_reactive": "selected forwarding ingress is replaced after the event; candidate authentication and key setup occur at switch time",
            "multi_active": "candidate authentication and key setup complete before the event; address/forwarding activation remains at the event",
            "predictive_preauth": "candidate pre-authentication completes before the event; key setup and activation occur at the event",
        },
        "packet_interval_ms": PACKET_INTERVAL_MS,
        "service_window_sec": SERVICE_WINDOW_SEC,
        "control_delay_model": "logical MH-SKAP messages times candidate access one-way propagation; local cryptographic execution is reported separately",
        "transport_session_migration": "not modeled",
        "result_file": result_path.name,
        "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    (OUTPUT / f"{suffix}_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Saved {len(rows)} rows to {result_path}")


if __name__ == "__main__":
    main()
