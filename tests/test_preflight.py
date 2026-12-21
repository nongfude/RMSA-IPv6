"""Regression checks required before any new paper experiment."""
import contextlib
import io
import random
from collections import defaultdict
from copy import deepcopy
from datetime import timedelta

import networkx as nx
import numpy as np
import pytest

from simulation.simulator import LEOSimulator
from decision.q_learning import QLearningAgent
from network.traffic_generator import TrafficGenerator
from network.topology import DynamicTopology
from orbit.walker_constellation import WalkerConstellation
from orbit.propagator import SatellitePropagator
from attacks.blackhole_attack import BlackholeAttack
from attacks.distributed_satellite_ddos import DistributedSatelliteDDoS
from attacks.link_flooding_attack import LinkFloodingAttack
from execution.threshold_key import ThresholdKeyManager
from execution.cryptography import CryptographyModule


def packet_sim(route=None, attack=None):
    graph = nx.DiGraph()
    graph.add_edge(0, 1, latency_ms=10.0)
    graph.add_edge(1, 2, latency_ms=15.0)
    s = LEOSimulator.__new__(LEOSimulator)
    s.topology = type("Topology", (), {"graph": graph})()
    s.current_time = 0.0
    s.computation_cycles = 0
    s.routing_method = "RMSA"
    s.q_agent = object()
    s.attack_module = attack
    s.stats = defaultdict(list)
    s.latency_samples = []
    s.bytes_delivered = s.total_bytes_sent = 0
    s.learning_enabled = False
    s._pending_decisions = []
    s._select_route_qlearning = lambda *args: list(route if route is not None else [0, 1, 2])
    return s


@pytest.mark.parametrize("route", [[0, 1], [0], [], [0, 2], [0, 1, 0, 1, 2], [1, 2]])
def test_incomplete_loop_and_disconnected_routes_are_not_deliveries(route):
    s = packet_sim(route)
    s._process_packet({"source": 0, "dest": 2, "size_bytes": 321})
    assert sum(s.stats["packets_dropped"]) == 1
    assert not s.stats["packets_delivered"]
    assert not s.latency_samples
    assert s.total_bytes_sent == 321
    assert s.bytes_delivered == 0


def test_real_packet_size_and_conservation():
    s = packet_sim()
    s._process_packet({"source": 0, "dest": 2, "size": 160})
    assert s.bytes_delivered == s.total_bytes_sent == 160
    assert s.latency_samples == [25.0]
    assert sum(s.stats["packets_delivered"]) == 1
    assert not s.stats["packets_dropped"]


def test_programming_error_is_not_silently_counted_as_network_loss():
    s = packet_sim()
    def broken(*args):
        raise AttributeError("broken routing code")
    s._select_route_qlearning = broken
    with pytest.raises(AttributeError):
        s._process_packet({"source": 0, "dest": 2})
    assert not s.stats["packets_dropped"]


def test_blackhole_has_consistent_counters_and_failed_bytes():
    a = BlackholeAttack(malicious_fraction=1.0, seed=42)
    a.setup([1])
    s = packet_sim(attack=a)
    s._process_packet({"source": 0, "dest": 2, "size_bytes": 200})
    assert sum(s.stats["packets_dropped"]) == 1
    assert s.total_bytes_sent == 200
    stats = a.get_statistics()
    assert stats["total_packets_dropped"] == stats["total_packets_processed"] == 1
    assert stats["global_drop_rate"] == 1.0


@pytest.mark.parametrize("factory", [
    lambda: BlackholeAttack(malicious_fraction=0.0),
    lambda: DistributedSatelliteDDoS(targeted_satellite_fraction=0.0),
])
def test_zero_attack_intensity_means_zero_targets(factory):
    a = factory()
    a.setup(list(range(10)))
    targets = getattr(a, "malicious_satellites", getattr(a, "targeted_satellites", set()))
    assert not targets


def test_flooding_excludes_ground_links_and_counts_packets_not_hops():
    g = nx.Graph()
    g.add_edges_from([(0, 1), (1, 2), (2, 10000)])
    nx.set_edge_attributes(g, 1.0, "latency_ms")
    a = LinkFloodingAttack(targeted_links_fraction=1.0, drop_probability=0.0)
    a.setup([0, 1, 2], g)
    assert (2, 10000) not in a.flooded_links
    a.process_packet({}, g, 0)
    a.check_route_congestion([0, 1, 2, 10000])
    assert a.get_statistics()["congestion_rate"] == 1.0


def traffic_trace(noise=False):
    gen = TrafficGenerator({"traffic": {"max_active_flows": 5}}, rng=np.random.RandomState(143))
    trace = []
    for tick in range(3):
        if noise:
            np.random.normal(size=100)
            for _ in range(100): random.random()
        trace.extend(gen.generate_traffic([20000], [10000], tick, 1))
    return [(x["packet_id"], x["source"], x["dest"], x["size_bytes"]) for x in trace]


def test_traffic_is_reproducible_and_independent_of_global_random_draws():
    first = traffic_trace()
    assert first and first == traffic_trace(noise=True)
    assert len({r[0] for r in first}) == len(first)


def orbit_config():
    return {"epoch_utc": "2026-11-27T00:00:00+00:00", "constellation": {
        "total_satellites": 6, "num_planes": 2, "satellites_per_plane": 3,
        "phase_factor": 1, "altitude_km": 780, "inclination_deg": 86.4}}


def test_walker_phase_and_size_validation():
    c = orbit_config()
    w = WalkerConstellation(c)
    sat = w.generate_constellation()
    assert sat[3]["true_anomaly_deg"] == pytest.approx(60.0)
    c["constellation"]["total_satellites"] = 7
    with pytest.raises(ValueError): WalkerConstellation(c)


def test_orbits_use_fixed_epoch_and_earth_fixed_coordinates():
    from skyfield.api import wgs84
    from skyfield.framelib import itrs
    c = orbit_config()
    w = WalkerConstellation(c); w.generate_constellation()
    first = SatellitePropagator(c, w)
    second = SatellitePropagator(c, w)
    for seconds in [0.0, 12.5, 60.0]:
        a = first.propagate(0, seconds)
        b = second.propagate(0, seconds)
        np.testing.assert_array_equal(a["position_ecef_km"], b["position_ecef_km"])
        t = first.ts.from_datetime(first.epoch + timedelta(seconds=seconds))
        geo = wgs84.latlon(a["latitude_deg"], a["longitude_deg"], elevation_m=a["altitude_km"]*1000)
        np.testing.assert_allclose(a["position_ecef_km"], geo.at(t).frame_xyz(itrs).km, atol=1e-7)
        assert np.isfinite(a["velocity_ecef_km_s"]).all()
    assert np.linalg.norm(first.propagate(0, 0)["position_ecef_km"]-first.propagate(0, 60)["position_ecef_km"]) > 1


def test_topology_order_does_not_depend_on_visibility_dictionary_order():
    edges = {(0, 2): {"distance_km": 100}, (0, 1): {"distance_km": 110}, (1, 2): {"distance_km": 90}}
    graphs = []
    for items in [list(edges.items()), list(reversed(list(edges.items())))]:
        t = DynamicTopology({})
        t.initialize_topology([0, 1, 2], [], [])
        t.update_topology(0, dict(items), {}, {})
        graphs.append(t.graph)
    assert list(graphs[0].edges()) == list(graphs[1].edges())


def test_simulator_maps_yaml_visibility_and_has_independent_rngs(monkeypatch):
    monkeypatch.setattr(LEOSimulator, "_initialize_components", lambda self: None)
    a = LEOSimulator(constellation_size=66, duration_sec=10, random_seed=42)
    b = LEOSimulator(constellation_size=66, duration_sec=10, random_seed=42)
    assert a.sim_config["visibility"] == {"min_elevation_deg": 25, "max_isl_distance_km": 2800}
    a.traffic_rng.normal(size=100)
    np.testing.assert_array_equal(a.sampling_rng.randint(1000, size=30), b.sampling_rng.randint(1000, size=30))


def test_zero_deliveries_have_no_latency_or_fabricated_handoff():
    s = packet_sim([0, 1])
    s.current_time = 10
    s.warmup_duration = 1
    s.constellation_size = 66
    s._collect_results = lambda: {"packet_delivery_ratio": 0.0}
    s._process_packet({"source": 0, "dest": 2})
    m = s.collect_metrics()
    assert m["latency_mean_ms"] is None
    assert m["handoff_latency_ms"] is None
    assert m["availability"] is None
    assert m["throughput_mbps"] == 0


@pytest.mark.parametrize("delay", [0, 1, 99, 100, 150, 1000, 1e9])
def test_delivery_reward_always_above_failure(delay):
    reward = LEOSimulator.packet_reward(True, delay)
    assert 0.5 <= reward <= 1.0
    assert reward > LEOSimulator.packet_reward(False)


@pytest.mark.parametrize("delay", [-1, float("nan"), float("inf")])
def test_invalid_delay_rejected(delay):
    with pytest.raises(ValueError): LEOSimulator.packet_reward(True, delay)


def test_learning_updates_do_not_change_exploration_schedule():
    import yaml
    from pathlib import Path
    config = yaml.safe_load((Path(__file__).resolve().parents[1]/"config/algorithms.yaml").read_text())["algorithms"]["star_algorithm"]
    a, b = QLearningAgent(deepcopy(config)), QLearningAgent(deepcopy(config))
    state = np.zeros(50)
    features = {1: np.array([0., 10., 0.]), 2: np.array([.1, 20., .2])}
    for _ in range(120):
        a.select_action(state, [1, 2], action_features=features)
        b.select_action(state, [1, 2], action_features=features)
        a.update(state, 1, 1., state, [], True, action_features=features)
        assert a.epsilon == b.epsilon
    assert a.total_steps > 0 and b.total_steps == 0


def test_state_action_interactions_change_candidate_ranking():
    import yaml
    from pathlib import Path
    cfg=yaml.safe_load((Path(__file__).resolve().parents[1]/"config/algorithms.yaml").read_text())["algorithms"]["star_algorithm"]
    cfg=deepcopy(cfg)
    cfg["exploration"]["epsilon_initial"]=0.0
    a=QLearningAgent(cfg)
    a.weights[:]=0
    a.weights[a.state_dim+a.action_feature_dim]=1
    features={1:np.array([0.,10.,0.,1.]),2:np.array([1.,10.,0.,1.])}
    pos=np.zeros(50);pos[0]=1
    neg=-pos
    assert a.get_q_value(pos,1,features)>a.get_q_value(pos,2,features)
    assert a.get_q_value(neg,1,features)<a.get_q_value(neg,2,features)


def test_destination_progress_filters_dead_end_and_transit_users():
    import yaml
    from pathlib import Path
    from decision.feature_vector import StateFeatureExtractor
    cfg=yaml.safe_load((Path(__file__).resolve().parents[1]/"config/algorithms.yaml").read_text())["algorithms"]["star_algorithm"]
    s=packet_sim()
    g=nx.DiGraph()
    g.add_nodes_from([(0,{"type":"user_terminal"}),(1,{"type":"satellite"}),
                      (2,{"type":"ground_station"}),(3,{"type":"satellite"}),
                      (4,{"type":"user_terminal"})])
    g.add_edges_from([(0,1),(1,2),(0,3),(3,0),(0,4),(4,2)])
    nx.set_edge_attributes(g,10.,"latency_ms")
    s.topology.graph=g
    s.algo_config={"algorithms":{"star_algorithm":cfg}}
    s.q_agent=QLearningAgent(cfg)
    s.feature_extractor=StateFeatureExtractor(cfg)
    s.anomaly_detector=type("Detector",(),{"predict":lambda self,x:False})()
    s.action_features_enabled=True;s.risk_feature_enabled=True
    assert LEOSimulator._select_route_qlearning(s,0,2,g)==[0,1,2]


def test_bounded_reachability_allows_only_budgeted_unvisited_detours():
    import yaml
    from pathlib import Path
    from decision.feature_vector import StateFeatureExtractor
    cfg=yaml.safe_load((Path(__file__).resolve().parents[1]/"config/algorithms.yaml").read_text())["algorithms"]["star_algorithm"]
    cfg=deepcopy(cfg);cfg['progress_mode']='bounded_reachability';cfg['progress_hop_stretch']=3
    s=packet_sim();g=nx.DiGraph()
    g.add_nodes_from([(0,{"type":"user_terminal"}),(1,{"type":"satellite"}),
                      (2,{"type":"satellite"}),(3,{"type":"satellite"}),
                      (4,{"type":"satellite"}),(5,{"type":"ground_station"})])
    g.add_edges_from([(0,1),(1,5),(0,2),(2,3),(3,4),(4,1)])
    for u,v in g.edges:g[u][v]['latency_ms']=100.0 if (u,v)==(0,1) else 5.0
    s.topology.graph=g;s.algo_config={"algorithms":{"star_algorithm":cfg}}
    class FirstAction:
        def select_action(self,state,actions,**kwargs):return 2 if 2 in actions else actions[0]
    s.q_agent=FirstAction();s.feature_extractor=StateFeatureExtractor(cfg)
    s.anomaly_detector=type("Detector",(),{"predict":lambda self,x:False})()
    s.action_features_enabled=False;s.risk_feature_enabled=False
    assert LEOSimulator._select_route_qlearning(s,0,5,g)==[0,2,3,4,1,5]


def test_path_set_q_selection_uses_complete_path_risk_features():
    import yaml
    from pathlib import Path
    cfg=yaml.safe_load((Path(__file__).resolve().parents[1]/"config/algorithms.yaml").read_text())["algorithms"]["star_algorithm"]
    s=packet_sim();g=nx.DiGraph()
    g.add_nodes_from([(0,{"type":"user_terminal"}),(1,{"type":"satellite"}),
                      (2,{"type":"satellite"}),(3,{"type":"ground_station"})])
    g.add_edge(0,1,latency_ms=5.,loss_rate=.4)
    g.add_edge(1,3,latency_ms=5.,loss_rate=0.)
    g.add_edge(0,2,latency_ms=8.,loss_rate=0.)
    g.add_edge(2,3,latency_ms=8.,loss_rate=0.)
    s.topology.graph=g;s.topology.topology_version=1
    s.algo_config={"algorithms":{"star_algorithm":{
        **cfg,"progress_mode":"path_set","path_node_risk_guard":True,
        "path_node_risk_threshold":0.2}}}
    class SelectSaferPath:
        state_dim=50
        def select_action(self,state,actions,**kwargs):
            features=kwargs["action_features"]
            assert len(features)==2
            assert actions == [1]
            assert max(value[0] for value in features.values()) > 0.39
            assert min(value[0] for value in features.values()) == 0.0
            return min(features,key=lambda action:features[action][0])
    s.q_agent=SelectSaferPath()
    assert LEOSimulator._select_route_path_set(s,0,3,g)==[0,2,3]
    assert s._pending_decisions[0][1] == 1
    # Changing the allowed ingress does not change the topology version.
    g.remove_edge(0, 2)
    s.q_agent.select_action = lambda state, actions, **kwargs: actions[0]
    assert LEOSimulator._select_route_path_set(s, 0, 3, g) == [0, 1, 3]


def test_path_set_outcome_updates_empirical_risk_for_transit_nodes():
    s=packet_sim()
    s.routing_method='RMSA'
    s.algo_config={"algorithms":{"star_algorithm":{"progress_mode":"path_set"}}}
    from decision.path_evidence import PathEvidence
    s._star_path_evidence = PathEvidence(min_samples=2, samples_per_path=4)
    LEOSimulator._observe_path_outcome(s,[0,7,8,9],delivered=False)
    assert s._star_path_evidence.risk([0,7,8,9], 0.0) == 0.0
    LEOSimulator._observe_path_outcome(s,[0,7,8,9],delivered=False)
    assert s._star_path_evidence.risk([0,7,8,9], 0.0) > 0.0


def test_path_evidence_expires_and_does_not_identify_nodes():
    from decision.path_evidence import PathEvidence
    evidence = PathEvidence(window_sec=5, min_samples=2, samples_per_path=4)
    evidence.observe([1, 2, 3], False, 0.0)
    evidence.observe([1, 2, 3], False, 1.0)
    assert evidence.risk([1, 2, 3], 1.0) > 0
    assert evidence.risk([1, 2, 3], 10.0) == 0
    assert evidence.node_risk(2, 1.0) == 0


def test_threshold_shares_reconstruct_full_128_bit_key_space():
    manager = ThresholdKeyManager({"threshold_key_generation": {
        "threshold_t": 2, "total_shares_n": 3}})
    for key in [b"\x00" * 16, b"\xff" * 16,
                (2**127).to_bytes(16, "big"), bytes(range(16))]:
        shares = manager.split_secret(key)
        assert manager.reconstruct_secret(shares[:2]) == key
        assert manager.reconstruct_secret(shares[1:]) == key


def test_ecdsa_authentication_rejects_wrong_key_and_tampering():
    cfg = {"signature": {"algorithm": "ECDSA", "curve": "P-256"},
           "encryption": {"algorithm": "AES-GCM", "key_size_bits": 128}}
    signer = CryptographyModule(cfg)
    _, public = signer.generate_key_pair()
    _, wrong_public = CryptographyModule(cfg).generate_key_pair()
    message = b"handoff-authentication-challenge"
    signature = signer.sign_message(message)
    assert signer.verify_signature(message, signature, public)
    assert not signer.verify_signature(message + b"!", signature, public)
    assert not signer.verify_signature(message, signature, wrong_public)


def test_aes_gcm_handoff_key_confirmation_rejects_tampering():
    cfg = {"signature": {"algorithm": "ECDSA", "curve": "P-256"},
           "encryption": {"algorithm": "AES-GCM", "key_size_bits": 128}}
    sender, receiver = CryptographyModule(cfg), CryptographyModule(cfg)
    key = sender.generate_session_key("session")
    receiver.symmetric_keys["session"] = key
    ciphertext, nonce = sender.encrypt(b"candidate-key-confirmation", "session", b"user|satellite|nonce")
    assert receiver.decrypt(ciphertext, nonce, "session", b"user|satellite|nonce") == b"candidate-key-confirmation"
    with pytest.raises(Exception):
        receiver.decrypt(ciphertext, nonce, "session", b"user|other-satellite|nonce")


@pytest.mark.parametrize("method", ["SPR", "SMH", "MPTCP"])
def test_all_baselines_exclude_user_transit(method):
    s=packet_sim()
    s.routing_method=method
    g=nx.DiGraph()
    g.add_nodes_from([(0,{"type":"user_terminal"}),(1,{"type":"satellite"}),
                      (2,{"type":"ground_station"}),(4,{"type":"user_terminal"})])
    g.add_edge(0,4,latency_ms=1.);g.add_edge(4,2,latency_ms=1.)
    g.add_edge(0,1,latency_ms=10.);g.add_edge(1,2,latency_ms=15.)
    s.topology.graph=g
    s._process_packet({"source":0,"dest":2})
    assert s.latency_samples==[25.]


def test_null_paired_statistics_keep_correct_denominators():
    import sys
    from pathlib import Path
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"experiments"))
    from statistical_utils import paired_summary
    pairs=[({"metrics":{"x":None}},{"metrics":{"x":10.}}),
           ({"metrics":{"x":4.}},{"metrics":{"x":0.}}),
           ({"metrics":{"x":5.}},{"metrics":{"x":10.}})]
    result=paired_summary(pairs,"x")
    assert result["x_n_pairs"]==2
    assert result["x_delta_mean"]==-.5
    assert result["x_reduction_n_pairs"]==1
    assert result["x_reduction_pct_mean"]==50.


def test_isl_degree_distance_occlusion_and_input_order():
    from orbit.visibility import VisibilityCalculator
    v=VisibilityCalculator({"visibility":{"max_isl_distance_km":20000}})
    pos={0:np.array([7151.,0,0]),1:np.array([7150.,100.,0]),
         2:np.array([7150.,200.,0]),3:np.array([-7151.,0,0])}
    first=v.compute_isl_visibility(pos,max_neighbors=1)
    second=v.compute_isl_visibility(dict(reversed(list(pos.items()))),max_neighbors=1)
    assert first==second
    degree=defaultdict(int)
    for (u,w),data in first.items():
        degree[u]+=1;degree[w]+=1
        assert data["distance_km"]<=20000
        assert v._has_line_of_sight(pos[u],pos[w])
    assert max(degree.values())<=1
    assert all(3 not in edge for edge in first)
    assert v.compute_isl_visibility(pos,max_neighbors=0)=={}


def test_flood_fraction_is_physical_not_directed_edge_count():
    g=nx.DiGraph()
    for u,v in [(0,1),(1,2),(2,3),(0,3)]:
        g.add_edge(u,v,latency_ms=10.)
        g.add_edge(v,u,latency_ms=10.)
    a=LinkFloodingAttack(targeted_links_fraction=.5)
    a.setup([0,1,2,3],g)
    assert len(a.flooded_links)==2
    assert all(u<v for u,v in a.flooded_links)
    a.update_topology(g)
    for u,v in a.flooded_links:
        assert g[u][v]["loss_rate"]==g[v][u]["loss_rate"]==.4
    before={(u,v):d["latency_ms"] for u,v,d in g.edges(data=True)}
    a.update_topology(g)
    assert before=={(u,v):d["latency_ms"] for u,v,d in g.edges(data=True)}


def test_attack_packet_outcomes_are_stable_per_packet_and_resource():
    blackhole = BlackholeAttack(malicious_fraction=1.0, drop_probability=0.5, seed=19)
    blackhole.setup([7])
    packet = {"packet_id": 123, "source": 0}
    first = blackhole.process_packet(dict(packet, current_node=7), nx.DiGraph(), 3.0)[0]
    blackhole.process_packet(dict(packet, current_node=7), nx.DiGraph(), 3.0)
    second = blackhole.process_packet(dict(packet, current_node=7), nx.DiGraph(), 3.0)[0]
    assert first == second

    ddos = DistributedSatelliteDDoS(targeted_satellite_fraction=1.0,
                                    drop_probability=0.5, seed=19)
    ddos.setup([7])
    first = ddos.process_packet(packet, 7, 3.0)[0]
    ddos.process_packet(packet, 7, 3.0)
    second = ddos.process_packet(packet, 7, 3.0)[0]
    assert first == second

    flood = LinkFloodingAttack(targeted_links_fraction=1.0,
                               drop_probability=0.5, seed=19)
    graph = nx.DiGraph()
    graph.add_edge(1, 2, latency_ms=1.0)
    graph.add_edge(2, 1, latency_ms=1.0)
    flood.setup([1, 2], graph)
    first = flood.check_route_congestion([1, 2], packet_id=123)[0]
    flood.check_route_congestion([1, 2], packet_id=123)
    second = flood.check_route_congestion([1, 2], packet_id=123)[0]
    assert first == second
