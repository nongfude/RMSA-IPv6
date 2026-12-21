import os
import sys

import networkx as nx
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from attacks.distributed_satellite_ddos import DistributedSatelliteDDoS
from attacks.link_flooding_attack import LinkFloodingAttack
from simulation.simulator import LEOSimulator


def test_distributed_ddos_setup_selects_configured_fraction():
    attack = DistributedSatelliteDDoS(targeted_satellite_fraction=0.25, seed=7)
    attack.setup(list(range(20)))
    assert len(attack.targeted_satellites) == 5


def test_link_flooding_setup_selects_only_satellite_links():
    graph = nx.Graph()
    graph.add_edges_from([(0, 1), (1, 2), (2, 3), (10000, 0)])
    for u, v in graph.edges:
        graph[u][v]["latency_ms"] = 1.0
    attack = LinkFloodingAttack(targeted_links_fraction=0.5, seed=7)
    attack.setup([0, 1, 2, 3], graph)
    assert attack.flooded_links
    assert all(u < 10000 and v < 10000 for u, v in attack.flooded_links)


def _packet_simulator(graph, attack):
    sim = LEOSimulator.__new__(LEOSimulator)
    sim.topology = type("Topology", (), {"graph": graph})()
    sim.current_time = 0.0
    sim.packet_timestamps = {}
    sim.computation_cycles = 0
    sim.routing_method = "SPR"
    sim.q_agent = None
    sim.attack_module = attack
    sim.stats = defaultdict(list)
    sim.latency_samples = []
    sim.bytes_delivered = 0
    sim.total_bytes_sent = 0
    return sim


def test_distributed_ddos_drops_packets_on_targeted_route_nodes():
    graph = nx.Graph()
    graph.add_edge(0, 1, latency_ms=10.0)
    graph.add_edge(1, 2, latency_ms=10.0)
    attack = DistributedSatelliteDDoS(
        targeted_satellite_fraction=1.0, drop_probability=1.0, seed=3)
    attack.setup([1])
    sim = _packet_simulator(graph, attack)

    sim._process_packet({"source": 0, "dest": 2, "packet_id": 1})

    assert sim.stats["packets_dropped"] == [1]
    assert sim.stats["packets_delivered"] == []
    assert attack.get_statistics()["packets_dropped"] == 1


def test_link_flooding_changes_measured_latency_without_double_counting():
    graph = nx.Graph()
    graph.add_edge(0, 1, latency_ms=10.0)
    graph.add_edge(1, 2, latency_ms=10.0)
    attack = LinkFloodingAttack(
        targeted_links_fraction=0.0, drop_probability=0.0,
        latency_multiplier=3.0, seed=3)
    attack.flooded_links = {(0, 1)}
    attack.update_topology(graph)
    sim = _packet_simulator(graph, attack)

    sim._process_packet({"source": 0, "dest": 2, "packet_id": 1})

    assert sim.stats["packets_delivered"] == [1]
    assert sim.latency_samples == [40.0]
    assert attack.get_statistics()["packets_through_flooded"] == 1


def test_witness_ablation_preserves_path_outcome_feedback():
    sim = LEOSimulator.__new__(LEOSimulator)
    sim.routing_method = "RMSA"
    sim.algo_config = {"algorithms": {"star_algorithm": {
        "progress_mode": "path_set", "feedback_enabled": True,
        "witness_enabled": False,
    }}}
    sim.current_time = 1.0

    sim._observe_path_outcome([0, 1, 2], delivered=False)
    sim._observe_security_witness([0, 1, 2], ("node", 1))

    assert tuple([0, 1, 2]) in sim._star_path_outcomes
    assert sim._star_path_evidence.nodes == {}


def test_path_outcome_ablation_preserves_witness_feedback():
    sim = LEOSimulator.__new__(LEOSimulator)
    sim.routing_method = "RMSA"
    sim.algo_config = {"algorithms": {"star_algorithm": {
        "progress_mode": "path_set", "feedback_enabled": True,
        "path_outcome_feedback_enabled": False, "witness_enabled": True,
        "use_node_risk": True,
    }}}
    sim.current_time = 1.0

    sim._observe_path_outcome([0, 1, 2], delivered=False)
    sim._observe_security_witness([0, 1, 2], ("node", 1))

    assert not hasattr(sim, "_star_path_outcomes")
    assert 1 in sim._star_path_evidence.nodes
