"""
Main Simulation Engine
Orchestrates all components for LEO satellite network simulation
"""

import time
import random
import numpy as np
from typing import Dict, List, Optional
import yaml
import json
import hashlib
from collections import defaultdict

# Import all layers
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from perception.isolation_forest import IsolationForestDetector
from decision.q_learning import QLearningAgent
from decision.feature_vector import StateFeatureExtractor
from decision.routing_policy import RoutingPolicy
from execution.cryptography import CryptographyModule
from execution.threshold_key import ThresholdKeyManager
from execution.mh_skap import MHSKAPProtocol
from execution.handoff_manager import HandoffManager
from network.topology import DynamicTopology
from network.routing import MultiPathRouter
from network.traffic_generator import TrafficGenerator
from network.ipv6_addressing import IPv6AddressManager
from orbit.walker_constellation import WalkerConstellation
from orbit.propagator import SatellitePropagator
from orbit.visibility import VisibilityCalculator


class LEOSimulator:
    """
    Main simulation engine for RMSA-IPv6 LEO satellite network.

    Integrates all three layers:
    - Perception: Anomaly detection
    - Decision: STAR Q-learning routing
    - Execution: MH-SKAP protocol
    """

    def __init__(self, config_path: str = None, constellation_size: int = None,
                 duration_sec: int = None, time_step_sec: float = None, random_seed: int = None,
                 user_access_limit: int = 1):
        """
        Initialize simulator.

        Args:
            config_path: Path to main configuration file (if provided, other params ignored)
            constellation_size: Number of satellites (alternative to config_path)
            duration_sec: Simulation duration in seconds
            time_step_sec: Time step in seconds
            random_seed: Random seed for reproducibility
        """
        if user_access_limit < 1:
            raise ValueError('User access limit must be positive')
        self.user_access_limit = user_access_limit
        # Mode 1: Load from config file
        if config_path is not None:
            with open(config_path, 'r') as f:
                self.config = yaml.safe_load(f)
            self._load_configs()
            self.current_time = 0.0
            self.time_step = time_step_sec if time_step_sec is not None else self.sim_config.get('time_step_sec', 1.0)
            self.duration = duration_sec if duration_sec is not None else self.sim_config.get('duration_sec', 259200)  # 72 hours
            # Use smart warmup when duration is overridden
            if duration_sec is not None:
                self.warmup = min(60, duration_sec // 10)  # 10% of duration or 60s, whichever is smaller
            else:
                self.warmup = self.sim_config.get('warmup_sec', 3600)  # 1 hour

        # Mode 2: Direct parameter initialization
        else:
            if constellation_size is None:
                raise ValueError("Either config_path or constellation_size must be provided")

            # Create minimal config structure
            config_dir = os.path.join(os.path.dirname(__file__), '../../config')

            with open(os.path.join(config_dir, 'algorithms.yaml'), 'r') as f:
                self.algo_config = yaml.safe_load(f)

            # Load a constellation-specific profile when available.  For
            # intermediate evaluation scales, derive a Walker profile from
            # the same 780 km/86.4 degree family instead of silently falling
            # back to a missing legacy ``constellation.yaml`` file.
            constellation_config_map = {
                66: 'constellation_66.yaml',
                264: 'constellation_264.yaml',
                528: 'constellation_528.yaml',
                1056: 'constellation_1056.yaml',
                1584: 'constellation_1584.yaml'
            }

            constellation_config_file = constellation_config_map.get(constellation_size)
            if constellation_config_file is None:
                constellation_config_file = 'constellation_264.yaml'
            with open(os.path.join(config_dir, constellation_config_file), 'r') as f:
                const_data = yaml.safe_load(f)

            if constellation_size not in constellation_config_map:
                # Keep 22 satellites per plane for the scalability matrix
                # whenever possible.  The fallback chooses a nearby divisor
                # so WalkerConstellation receives an exact factorisation.
                satellites_per_plane = 22 if constellation_size % 22 == 0 else None
                if satellites_per_plane is None:
                    for candidate in range(min(32, constellation_size), 1, -1):
                        if constellation_size % candidate == 0:
                            satellites_per_plane = candidate
                            break
                if satellites_per_plane is None:
                    raise ValueError(
                        f'constellation_size={constellation_size} cannot be factorized '
                        'into a valid Walker plane layout')
                const_data['constellation']['total_satellites'] = constellation_size
                const_data['constellation']['satellites_per_plane'] = satellites_per_plane
                const_data['constellation']['num_planes'] = constellation_size // satellites_per_plane
                const_data['constellation']['name'] = (
                    f"Walker Delta {constellation_size}/{const_data['constellation']['num_planes']}"
                    f"/{satellites_per_plane}"
                )

            self.const_config = const_data

            with open(os.path.join(config_dir, 'attacks.yaml'), 'r') as f:
                self.attack_config = yaml.safe_load(f)

            # Create sim_config from parameters
            self.sim_config = {
                'time_step_sec': time_step_sec if time_step_sec is not None else 1.0,
                'duration_sec': duration_sec if duration_sec is not None else 7200,
                'warmup_sec': min(60, (duration_sec if duration_sec is not None else 7200) // 10),  # 60s or 10% of duration, whichever is smaller
                'random_seed': random_seed if random_seed is not None else 42
            }

            self.config = {'simulation': self.sim_config}

            # Simulation time
            self.current_time = 0.0
            self.time_step = self.sim_config['time_step_sec']
            self.duration = self.sim_config['duration_sec']
            self.warmup = self.sim_config['warmup_sec']


        self.random_seed = int(random_seed if random_seed is not None else self.sim_config.get('random_seed', 42))
        self.sim_config['random_seed'] = self.random_seed
        self.sim_config.setdefault('epoch_utc', '2026-11-27T00:00:00+00:00')
        self.sim_config.setdefault('topology_update_interval_sec', 10.0)
        self.sim_config.setdefault('sample_packets_per_step', 50)
        links = self.const_config.get('links', {})
        self.sim_config.setdefault('visibility', {})
        self.sim_config['visibility'].setdefault('min_elevation_deg', links.get('user_sat_min_elevation_deg', 25.0))
        self.sim_config['visibility'].setdefault('max_isl_distance_km', links.get('isl_max_range_km', 2800.0))
        # Explicit matched-workload profile, independent of constellation density.
        self.sim_config.setdefault('infrastructure', {'num_ground_stations': 50, 'num_user_terminals': 100})
        self.sim_config['infrastructure_source'] = 'matched-workload override of constellation infrastructure'
        self.sim_config.setdefault('network', {})
        self.sim_config['network'].setdefault('isl_capacity_gbps', links.get('isl_capacity_gbps', 10.0))
        interval = float(self.sim_config['topology_update_interval_sec'])
        if self.time_step <= 0 or self.duration <= self.warmup or interval <= 0:
            raise ValueError('Invalid duration, warmup, time step, or topology interval')
        if not np.isclose(interval / self.time_step, round(interval / self.time_step)):
            raise ValueError('Topology interval must be an integer number of simulation steps')
        self.traffic_rng = np.random.RandomState(self.random_seed + 101)
        self.sampling_rng = np.random.RandomState(self.random_seed + 202)
        self.sampled_packet_digest = hashlib.sha256()
        self.sampled_packet_count = 0
        self.algo_config['algorithms']['star_algorithm']['random_seed'] = self.random_seed

        # Attack simulation - initialize early (before _initialize_components)
        self.attack_enabled = False
        self.attack_type = None
        self.attack_module = None

        # Initialize components
        self._initialize_components()

        # Statistics collection
        self.stats = defaultdict(list)

        # Real measurement tracking
        self.packet_timestamps = {}  # packet_id -> send_time
        self.latency_samples = []
        self.bytes_delivered = 0
        self.total_bytes_sent = 0
        self.computation_cycles = 0
        # Decision records are completed when the corresponding packet outcome
        # is known.  They keep route selection and online learning connected.
        self._pending_decisions = []
        self._learning_observation_count = 0
        self.learning_enabled = True
        self.action_features_enabled = True
        self.risk_feature_enabled = True

        # Routing method - read from config if available
        routing_protocol = self.sim_config.get('routing', {}).get('protocol', 'RMSA')
        self.routing_method = routing_protocol
        print(f"Routing protocol set to: {routing_protocol}")

        # Convenience attributes for collect_metrics
        self.duration_sec = self.duration
        self.constellation_size = constellation_size if constellation_size is not None else self.const_config['constellation']['total_satellites']
        self.warmup_period = self.warmup
        self.warmup_duration = self.warmup

    def _load_configs(self):
        """Load all configuration files."""
        config_dir = os.path.join(os.path.dirname(__file__), '../../config')

        with open(os.path.join(config_dir, 'algorithms.yaml'), 'r') as f:
            self.algo_config = yaml.safe_load(f)

        with open(os.path.join(config_dir, 'constellation.yaml'), 'r') as f:
            self.const_config = yaml.safe_load(f)

        # Use sim_config from main config (already loaded in __init__)
        self.sim_config = self.config.get('simulation', {})

        with open(os.path.join(config_dir, 'attacks.yaml'), 'r') as f:
            self.attack_config = yaml.safe_load(f)

    def _initialize_components(self):
        """Initialize all simulation components."""
        import time
        print("Initializing LEO Satellite Network Simulator...")

        # Orbital mechanics
        t0 = time.time()
        print("  - Walker constellation...")
        self.constellation = WalkerConstellation(self.const_config)
        self.constellation.generate_constellation()
        print(f"    Generated {len(self.constellation.satellites)} satellites in {time.time()-t0:.2f}s")

        t0 = time.time()
        print("  - Satellite propagator...")
        self.propagator = SatellitePropagator(self.sim_config, self.constellation)
        print(f"    Loaded in {time.time()-t0:.2f}s")

        t0 = time.time()
        print("  - Visibility calculator...")
        self.visibility = VisibilityCalculator(self.sim_config)
        print(f"    Ready in {time.time()-t0:.2f}s")

        # Network layer
        t0 = time.time()
        print("  - Dynamic topology...")
        self.topology = DynamicTopology(self.sim_config)

        # Initialize nodes with non-overlapping ID ranges
        num_satellites = self.const_config['constellation']['total_satellites']
        satellites = list(range(0, num_satellites))  # 0 to num_satellites-1
        infrastructure = self.sim_config['infrastructure']
        ground_stations = list(range(10000, 10000 + infrastructure['num_ground_stations']))
        user_terminals = list(range(20000, 20000 + infrastructure['num_user_terminals']))

        self.topology.initialize_topology(satellites, ground_stations, user_terminals)

        # Store for later use
        self.satellite_ids = satellites
        self.ground_station_ids = ground_stations
        self.user_terminal_ids = user_terminals
        print(f"    Topology initialized in {time.time()-t0:.2f}s")

        # Initial topology update
        t0 = time.time()
        print("  - Computing initial satellite positions...")
        sat_positions = self.propagator.propagate_constellation(0.0)
        print(f"    Propagated {len(sat_positions)} satellites in {time.time()-t0:.2f}s")

        t0 = time.time()
        print("  - Computing initial ISL visibility...")
        self._update_topology(sat_positions)
        topo_snapshot = self.topology.get_topology_snapshot()
        print(f"    Built topology: {topo_snapshot['num_nodes']} nodes, {topo_snapshot['num_edges']} edges in {time.time()-t0:.2f}s")

        print("  - IPv6 addressing...")
        self.ipv6_manager = IPv6AddressManager(self.sim_config)

        print("  - Traffic generator...")
        self.traffic_gen = TrafficGenerator(self.config, rng=self.traffic_rng)

        # Perception layer
        print("  - Isolation Forest detector...")
        self.anomaly_detector = IsolationForestDetector(
            self.algo_config['algorithms']['isolation_forest']
        )

        # Decision layer
        print("  - Feature extractor...")
        self.feature_extractor = StateFeatureExtractor(
            self.algo_config['algorithms']['star_algorithm']
        )

        print("  - Q-learning agent...")
        self.q_agent = QLearningAgent(
            self.algo_config['algorithms']['star_algorithm']
        )

        print("  - Routing policy...")
        self.routing_policy = RoutingPolicy(
            self.sim_config,
            self.q_agent
        )

        print("  - Multi-path router...")
        self.router = MultiPathRouter(
            self.sim_config,
            self.topology,
            self.routing_policy
        )

        # Execution layer
        print("  - Cryptography module...")
        self.crypto = CryptographyModule(
            self.algo_config['algorithms']['mh_skap']['cryptography']
        )

        print("  - Threshold key manager...")
        self.threshold_mgr = ThresholdKeyManager(
            self.algo_config['algorithms']['mh_skap']
        )

        print("  - MH-SKAP protocol...")
        self.mh_skap = MHSKAPProtocol(
            self.algo_config['algorithms']['mh_skap'],
            self.crypto,
            self.threshold_mgr
        )

        print("  - Handoff manager...")
        self.handoff_mgr = HandoffManager(
            self.sim_config,
            self.mh_skap
        )

        # Initialize topology with first satellite positions
        print("  - Initial topology update...")
        initial_positions = self.propagator.propagate_constellation(0.0)
        self._update_topology(initial_positions)
        print(f"    {self.topology.graph.number_of_edges()} initial edges established")

        print("Initialization complete.\n")

    def run(self) -> Dict:
        """
        Run the simulation.

        Returns:
            Dictionary with simulation results
        """
        print(f"Starting simulation: {self.duration}s duration, {self.time_step}s time step")
        print(f"Warmup period: {self.warmup}s\n")
        print("Progress: 0%")

        start_time = time.time()
        last_progress = 0

        step_count = 0
        while self.current_time < self.duration:
            # Update progress every 5%
            progress = int((self.current_time / self.duration) * 100)
            if progress >= last_progress + 5:
                elapsed_so_far = time.time() - start_time
                print(f"Progress: {progress}% ({self.current_time:.0f}s / {self.duration:.0f}s) - {elapsed_so_far:.1f}s elapsed")
                last_progress = progress

            # Simulation step
            self._simulation_step()

            # Advance time
            self.current_time += self.time_step

        elapsed = time.time() - start_time
        print(f"\nSimulation complete in {elapsed:.1f}s")

        # Collect final statistics
        results = self._collect_results()

        return results

    def _simulation_step(self):
        """Execute one simulation time step."""
        import time as time_module

        # 1. Update orbital mechanics
        t1 = time_module.time()
        sat_positions = self.propagator.propagate_constellation(self.current_time)
        t2 = time_module.time()

        # 2. Compute visibility and update topology (every 10 seconds to save computation)
        period_steps = round(self.sim_config['topology_update_interval_sec'] / self.time_step)
        if round(self.current_time / self.time_step) % period_steps == 0:
            self._update_topology(sat_positions)
            t3 = time_module.time()
            if self.current_time < 30:  # Debug first 30 seconds
                print(f"  [t={self.current_time:.0f}s] Propagate: {(t2-t1)*1000:.1f}ms, Topology: {(t3-t2)*1000:.1f}ms")

        # 3. Generate traffic
        if self.current_time >= self.warmup:
            t4 = time_module.time()
            packets = self.traffic_gen.generate_traffic(
                user_terminals=self.user_terminal_ids,
                destinations=self.ground_station_ids,
                current_time=self.current_time,
                time_delta=self.time_step
            )
            t5 = time_module.time()

            # Always print traffic info during warmup transition
            if self.current_time <= self.warmup + 2:
                print(f"  [t={self.current_time:.0f}s] Generated {len(packets)} packets in {(t5-t4)*1000:.1f}ms", flush=True)

            # 4. Process packets through the network (sample for efficiency)
            max_sample = int(self.sim_config['sample_packets_per_step'])

            sample_size = min(max_sample, len(packets))
            if sample_size > 0:
                sampled_packets = self.sampling_rng.choice(len(packets), sample_size, replace=False)
                t5b = time_module.time()
                for i, idx in enumerate(sampled_packets):
                    if self.current_time <= self.warmup + 10 and i % 20 == 0:
                        print(f"    Processing packet {i}/{sample_size}...", flush=True)
                    selected = packets[idx]
                    trace = [float(self.current_time), int(selected['packet_id']), int(selected['source']), int(selected['dest']), int(selected['size_bytes'])]
                    self.sampled_packet_digest.update(json.dumps(trace, separators=(',', ':')).encode())
                    self.sampled_packet_count += 1
                    self._process_packet(selected)
                t6 = time_module.time()

                if self.current_time <= self.warmup + 10:
                    print(f"  [t={self.current_time:.0f}s] Processed {sample_size} packets in {(t6-t5b)*1000:.1f}ms", flush=True)
            else:
                t6 = time_module.time()

        # 5. Update handoff manager
        # Simplified: not updating every step for performance

        # 6. Collect statistics (every 120 seconds as configured)
        if int(self.current_time) % 120 == 0 and self.current_time > 0:
            self._collect_step_stats()

    def _update_topology(self, sat_positions: Dict[int, Dict]):
        """
        Update network topology based on satellite positions.

        Args:
            sat_positions: Dictionary of satellite positions
        """
        # Compute ISL visibility
        positions_ecef = {
            sat_id: pos['position_ecef_km']
            for sat_id, pos in sat_positions.items()
        }

        isl_visibility = self.visibility.compute_isl_visibility(
            positions_ecef,
            max_neighbors=4
        )

        # Compute user terminal visibility
        # Distribute user terminals globally
        user_visibility = {}
        for i, user_id in enumerate(self.user_terminal_ids):
            # Distribute users across latitudes and longitudes
            lat = -60 + (i % 12) * 10  # -60 to +50 degrees
            lon = -180 + (i // 12) * 40  # Distributed across globe

            visible_sats = self.visibility.compute_visibility_for_ground(
                positions_ecef, lat, lon, 0.0
            )

            ranked = sorted(visible_sats.items(),
                            key=lambda item: item[1]['elevation_angle_deg'], reverse=True)
            for sat_id, metrics in ranked[:self.user_access_limit]:
                user_visibility[(user_id, sat_id)] = metrics

        # Compute ground station visibility
        # 50 ground stations at key locations
        ground_locations = [
            (40.7, -74.0),   # New York
            (51.5, -0.1),    # London
            (35.7, 139.7),   # Tokyo
            (1.3, 103.8),    # Singapore
            (-33.9, 18.4),   # Cape Town
            (55.8, 37.6),    # Moscow
            (-23.5, -46.6),  # São Paulo
            (28.6, 77.2),    # New Delhi
            (52.5, 13.4),    # Berlin
            (37.8, -122.4),  # San Francisco
        ]

        # Add more distributed locations
        for i in range(10, 50):
            lat = -70 + (i % 14) * 10
            lon = -180 + (i // 14) * 60
            ground_locations.append((lat, lon))

        ground_visibility = {}
        for i, gs_id in enumerate(self.ground_station_ids):
            if i < len(ground_locations):
                lat, lon = ground_locations[i]
            else:
                # Generate distributed locations for remaining ground stations
                lat = -70 + (i % 14) * 10
                lon = -180 + (i // 14) * 60

            visible_sats = self.visibility.compute_visibility_for_ground(
                positions_ecef, lat, lon, 0.0
            )

            # Ground station can connect to multiple visible satellites
            for sat_id, metrics in visible_sats.items():
                ground_visibility[(sat_id, gs_id)] = metrics

        # Update topology
        self.topology.update_topology(
            self.current_time,
            isl_visibility,
            user_visibility,
            ground_visibility
        )

        # Apply attack effects to topology (if attack is active)
        if self.attack_module is not None and hasattr(self.attack_module, 'update_topology'):
            self.attack_module.update_topology(self.topology.graph)


    @staticmethod
    def packet_reward(delivered: bool, latency_ms: float = 0.0) -> float:
        """Successful delivery always outranks failure; delay penalty is bounded."""
        if not delivered:
            return -1.0
        if not np.isfinite(latency_ms) or latency_ms < 0:
            raise ValueError('Latency must be finite and nonnegative')
        return 1.0 - 0.5 * min(latency_ms / 100.0, 1.0)

    def _process_packet(self, packet: Dict):
        """Count exactly one outcome; incomplete or invalid routes are failures."""
        import networkx as nx
        source, dest = packet['source'], packet['dest']
        size = int(packet.get('size_bytes', packet.get('size', 1500)))
        if size <= 0:
            raise ValueError('Packet size must be positive')
        self.total_bytes_sent += size
        self.computation_cycles += 1
        self._pending_decisions = []
        selected_route = None
        full_graph = self.topology.graph
        # Apply the same endpoint/transit eligibility to every routing method.
        nodes = [n for n in full_graph if n in (source, dest)
                 or full_graph.nodes[n].get('type', 'satellite') == 'satellite']
        graph = full_graph.subgraph(nodes)

        def drop(reason, witness=None):
            if selected_route:
                self._observe_path_outcome(selected_route, delivered=False)
            if witness is not None:
                self._observe_security_witness(selected_route, witness)
            self.stats['packets_dropped'].append(1)
            self.stats['drop_reason_' + reason].append(1)
            self._update_route_decisions(-1.0)
            callback = getattr(self, 'packet_outcome_callback', None)
            if callback is not None:
                callback(packet, False, reason, None)

        if source not in graph or dest not in graph:
            drop('missing_endpoint')
            return
        import time
        decision_start = time.perf_counter()
        try:
            if self.routing_method == 'RMSA' and self.q_agent is not None:
                route = self._select_route_qlearning(source, dest, graph)
            elif self.routing_method == 'SMH':
                route = self._select_route_multihoming(source, dest, graph)
            elif self.routing_method == 'MPTCP':
                route = self._select_route_mptcp(source, dest, graph)
            else:
                route = nx.shortest_path(graph, source, dest)
            selected_route = route
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            drop('no_path')
            return
        decision_samples = getattr(self, 'routing_decision_samples_ms', None)
        if decision_samples is None:
            decision_samples = self.routing_decision_samples_ms = []
        decision_samples.append((time.perf_counter() - decision_start) * 1000.0)
        callback = getattr(self, 'route_decision_callback', None)
        if callback is not None:
            callback(packet, route, graph)
        if not route or route[0] != source or route[-1] != dest:
            drop('incomplete_route')
            return
        max_hops = self.algo_config['algorithms']['star_algorithm'].get('max_route_hops', 64) if self.routing_method == 'RMSA' and hasattr(self, 'algo_config') else None
        if (max_hops is not None and len(route) - 1 > max_hops) or len(route) != len(set(route)) or any(not graph.has_edge(u, v) for u, v in zip(route, route[1:])):
            drop('invalid_route')
            return

        penalty = 0.0
        attack = self.attack_module
        if attack is not None:
            name = attack.__class__.__name__
            if name == 'LinkFloodingAttack':
                attack.process_packet(packet, graph, self.current_time)
            if name == 'BlackholeAttack':
                for node in route[1:-1]:
                    forwarded = dict(packet, current_node=node)
                    failed, delay = attack.process_packet(forwarded, graph, self.current_time)
                    penalty += delay
                    if failed:
                        drop('blackhole', ('node', node))
                        return
                    self._observe_security_witness(route, ('node_success', node))
            elif hasattr(attack, 'is_malicious'):
                if any(attack.is_malicious(node) for node in route[1:-1]):
                    drop('malicious_node')
                    return
            if hasattr(attack, 'check_route_jamming'):
                failed, delay = attack.check_route_jamming(route)
                penalty += delay
                if failed:
                    drop('jamming')
                    return
            if name == 'DistributedSatelliteDDoS':
                for node in route[1:-1]:
                    failed, delay = attack.process_packet(packet, node, self.current_time)
                    penalty += delay
                    if failed:
                        drop('ddos', ('node', node))
                        return
                    self._observe_security_witness(route, ('node_success', node))
            if hasattr(attack, 'check_route_congestion'):
                failed, delay = attack.check_route_congestion(
                    route, packet_id=int(packet.get('packet_id', 0)))
                penalty += delay
                if failed:
                    flooded = next((edge for edge in zip(route, route[1:])
                                    if tuple(sorted(edge)) in getattr(
                                        attack, 'flooded_links', set())), None)
                    drop('flooding', ('link', flooded) if flooded else None)
                    return
        latency = self._calculate_route_latency(route, graph) + penalty
        if not np.isfinite(latency) or latency < 0:
            raise ValueError('Invalid measured route latency')
        self.stats['packets_delivered'].append(1)
        self._observe_path_outcome(route, delivered=True)
        self.latency_samples.append(latency)
        self.bytes_delivered += size
        self._update_route_decisions(self.packet_reward(True, latency))
        self.computation_cycles += len(route)
        callback = getattr(self, 'packet_outcome_callback', None)
        if callback is not None:
            callback(packet, True, None, latency)

    def _select_route_qlearning(self, source: int, dest: int, G) -> List[int]:
        """Select route using Q-learning agent."""
        star_cfg = self.algo_config['algorithms']['star_algorithm']
        if star_cfg.get('progress_mode') == 'path_set':
            return self._select_route_path_set(source, dest, G)
        if not hasattr(self.q_agent, 'select_action'):
            # Fallback if Q-learning not properly initialized
            import networkx as nx
            return nx.shortest_path(G, source, dest)

        import networkx as nx
        route = [source]
        current = source
        visited = {source}
        max_hops = int(self.algo_config['algorithms']['star_algorithm'].get('max_route_hops', 10))
        # Only satellites may act as transit nodes; users and ground nodes are endpoints.
        transit = [n for n in G if n in (source, dest) or G.nodes[n].get('type') == 'satellite']
        forwarding_graph = G.subgraph(transit)
        progress_mode = self.algo_config['algorithms']['star_algorithm'].get(
            'progress_mode', 'strict')
        reverse_graph = forwarding_graph.reverse(copy=False)
        if progress_mode == 'risk_weighted':
            risk_scale = float(self.algo_config['algorithms']['star_algorithm'].get(
                'risk_cost_ms', 1000.0))

            def route_cost(u, v, edge):
                return max(1e-9, float(edge.get('latency_ms', 20.0))
                           + risk_scale * float(edge.get('loss_rate', 0.0)))

            distances = nx.single_source_dijkstra_path_length(
                reverse_graph, dest, weight=route_cost)
        else:
            distances = dict(nx.single_source_shortest_path_length(reverse_graph, dest))
        if source not in distances or (progress_mode != 'risk_weighted'
                                       and distances[source] > max_hops):
            return route
        if progress_mode == 'bounded_reachability':
            stretch = int(self.algo_config['algorithms']['star_algorithm'].get(
                'progress_hop_stretch', 4))
            max_hops = min(max_hops, distances[source] + max(0, stretch))

        for _ in range(max_hops):
            if current == dest:
                break

            # Get neighbors
            neighbors = sorted(G.neighbors(current))
            if not neighbors:
                break

            # Filter out visited nodes (prevent loops)
            remaining = max_hops - (len(route) - 1)
            if progress_mode == 'bounded_reachability':
                unvisited_neighbors = [n for n in neighbors if n not in visited
                                       and n in distances
                                       and distances[n] <= remaining - 1]
            elif progress_mode == 'risk_weighted':
                unvisited_neighbors = [n for n in neighbors if n not in visited
                                       and n in distances
                                       and distances[n] < distances[current]]
            else:
                unvisited_neighbors = [n for n in neighbors if n not in visited
                                       and n in distances and distances[n] < distances[current]
                                       and distances[n] <= remaining - 1]
            if not unvisited_neighbors:
                # If stuck, break
                break

            # Use anomaly detector to filter out potentially malicious nodes
            trusted_neighbors = []
            for neighbor in unvisited_neighbors:
                # Extract metrics for anomaly detection
                node_metrics = self._extract_node_metrics(neighbor, G)

                # Check if node is anomalous (potentially compromised)
                try:
                    is_anomalous = self.anomaly_detector.predict(node_metrics)
                    if not is_anomalous:
                        trusted_neighbors.append(neighbor)
                except Exception:
                    # If anomaly detection fails, keep the node
                    trusted_neighbors.append(neighbor)

            # If all neighbors are suspicious, use unfiltered list (better than being stuck)
            if not trusted_neighbors:
                trusted_neighbors = unvisited_neighbors

            # Keep the learned policy inside the currently observable risk
            # envelope. If at least one candidate satisfies the threshold,
            # high-loss candidates are excluded; otherwise the full candidate
            # set is retained to preserve reachability.
            star_cfg = self.algo_config['algorithms']['star_algorithm']
            if star_cfg.get('risk_guard_enabled', False):
                threshold = float(star_cfg.get('edge_risk_threshold', 1.0))
                safe_neighbors = [neighbor for neighbor in trusted_neighbors
                                  if float(G.get_edge_data(current, neighbor, {})
                                           .get('loss_rate', 0.0)) < threshold]
                if safe_neighbors:
                    trusted_neighbors = safe_neighbors

            # Build network state for feature extraction
            local_edges = [edge for _, _, edge in G.edges(current, data=True)]
            local_latencies = [edge.get('latency_ms', 20.0)
                               for edge in local_edges]
            local_losses = [edge.get('loss_rate', 0.0)
                            for edge in local_edges]
            local_loss = float(np.mean(local_losses)) if local_losses else 0.0
            network_state = {
                'current_node': current,
                'dest_node': dest,
                'available_neighbors': trusted_neighbors,
                'topology': G,
                'current_time': self.current_time,
                'route_so_far': route,
                'network': {
                    'rtt_mean': float(np.mean(local_latencies)) if local_latencies else 0.0,
                    'rtt_min': float(np.min(local_latencies)) if local_latencies else 0.0,
                    'rtt_max': float(np.max(local_latencies)) if local_latencies else 0.0,
                    'packet_loss_rate': local_loss,
                    'packet_delivery_ratio': 1.0 - local_loss,
                    'available_bandwidth_mbps': float(np.mean([
                        edge.get('bandwidth_available', 0.0)
                        for edge in local_edges])) if local_edges else 0.0,
                    'queue_occupancy_ratio': float(np.mean([
                        edge.get('utilization', 0.0)
                        for edge in local_edges])) if local_edges else 0.0,
                },
                'routing': {'next_hop_changes': len(route) - 1}
            }

            # Generate candidate paths (single-hop extensions)
            candidate_paths = [[current, neighbor] for neighbor in trusted_neighbors]

            # Extract state features using feature extractor
            state_features = self.feature_extractor.extract_features(
                network_state, current, candidate_paths)

            # Extract action-specific features (node quality metrics) for each neighbor
            action_features = {}
            for neighbor in trusted_neighbors:
                if self.action_features_enabled:
                    # Candidate quality must describe the selected edge. A
                    # neighbor-wide average can hide a flooded current edge.
                    edge = G.get_edge_data(current, neighbor, {})
                    edge_loss = float(edge.get('loss_rate', 0.0))
                    edge_latency = float(edge.get('latency_ms', 20.0))
                    edge_risk = float(edge_loss)
                    metrics = np.array([edge_loss, edge_latency, edge_risk], dtype=float)
                    if not self.risk_feature_enabled:
                        metrics[2] = 0.0  # Constant across actions in the risk ablation.
                    # The raw fourth metric is remaining-hop progress in [0,1].
                    progress = (distances[current] - distances[neighbor]) / max(1, distances[current])
                    action_features[neighbor] = np.concatenate((metrics, [progress]))

            # Use Q-learning to select next hop with state features AND action features
            next_hop = self.q_agent.select_action(state_features, trusted_neighbors,
                                                   epsilon_greedy=True, action_features=action_features)
            self._pending_decisions.append((state_features.copy(), next_hop,
                                            list(trusted_neighbors),
                                            {key: value.copy()
                                             for key, value in action_features.items()}))
            route.append(next_hop)
            visited.add(next_hop)
            current = next_hop

        return route

    def _select_route_path_set(self, source: int, dest: int, G) -> List[int]:
        """Select a complete route from a bounded risk-aware path set."""
        import networkx as nx

        cfg = self.algo_config['algorithms']['star_algorithm']
        k = max(1, int(cfg.get('path_set_size', 5)))
        risk_cost = float(cfg.get('path_risk_cost_ms', 1000.0))
        hop_cost = float(cfg.get('path_hop_cost_ms', 1.0))
        topology_version = getattr(self.topology, 'topology_version', 0)
        evidence = getattr(self, '_star_path_evidence', None)
        evidence_version = evidence.version if evidence is not None else 0
        source_neighbors = frozenset(G.successors(source))
        cache_key = (topology_version, source, dest, source_neighbors, k, risk_cost, hop_cost)
        cache = getattr(self, '_star_path_set_cache', None)
        if cache is None:
            cache = self._star_path_set_cache = {}
        cached = cache.get(cache_key)
        refresh_interval = max(1, int(cfg.get('path_evidence_refresh_interval', 16)))
        paths = None
        if cached is not None:
            cached_version, cached_paths = cached
            if evidence_version - cached_version < refresh_interval:
                paths = cached_paths

        use_link_risk = bool(cfg.get('use_link_risk', True))
        use_node_risk = bool(cfg.get('use_node_risk', True))

        def edge_cost(u, v, data):
            node_risk = (evidence.node_risk(v, self.current_time)
                         if use_node_risk and evidence is not None and v != dest else 0.0)
            link_risk = (evidence.link_risk((u, v), self.current_time)
                         if use_link_risk and evidence is not None else 0.0)
            edge_loss = float(data.get('loss_rate', 0.0)) if use_link_risk else 0.0
            empirical_risk = max(node_risk, link_risk)
            return (float(data.get('latency_ms', 20.0)) + hop_cost
                    + risk_cost * max(edge_loss, empirical_risk))

        if paths is None:
            transit = [n for n in G if n in (source, dest)
                       or G.nodes[n].get('type') == 'satellite']
            graph = G.subgraph(transit)
            try:
                delay_path = nx.shortest_path(
                    graph, source, dest,
                    weight=lambda u, v, data: float(data.get('latency_ms', 20.0)))
                risk_path = nx.shortest_path(
                    graph, source, dest, weight=edge_cost)
                paths = [delay_path]
                if risk_path != delay_path:
                    paths.append(risk_path)

                if len(paths) < k:
                    diverse_graph = graph.copy()
                    diverse_graph.remove_nodes_from(risk_path[1:-1])
                    alternatives = []
                    try:
                        alternatives.append(nx.shortest_path(
                            diverse_graph, source, dest, weight=edge_cost))
                    except (nx.NetworkXNoPath, nx.NodeNotFound):
                        pass
                    if not alternatives:
                        for u, v in zip(risk_path, risk_path[1:]):
                            edge_graph = graph.copy()
                            edge_graph.remove_edge(u, v)
                            try:
                                alternatives.append(nx.shortest_path(
                                    edge_graph, source, dest, weight=edge_cost))
                                break
                            except (nx.NetworkXNoPath, nx.NodeNotFound):
                                continue
                    paths.extend(path for path in alternatives if path not in paths)
                paths = paths[:k]
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                return [source]
            cache[cache_key] = (evidence_version, paths)

        if not paths:
            return [source]

        callback = getattr(self, 'path_candidates_callback', None)
        if callback is not None:
            callback(paths)

        def path_metrics(path):
            edges = [G.get_edge_data(u, v, {}) for u, v in zip(path, path[1:])]
            latency = sum(float(edge.get('latency_ms', 20.0)) for edge in edges)
            survival = float(np.prod([1.0 - np.clip(
                float(edge.get('loss_rate', 0.0)) if use_link_risk else 0.0,
                0.0, 1.0) for edge in edges]))
            max_edge_risk = max(((float(edge.get('loss_rate', 0.0)) if use_link_risk else 0.0)
                                 for edge in edges), default=0.0)
            evidence = getattr(self, '_star_path_evidence', None)
            observed_drop_rate = (evidence.risk(path, self.current_time)
                                  if use_link_risk and evidence is not None else 0.0)
            observed_node_risks = (max((evidence.node_risk(node, self.current_time)
                                        for node in path[1:-1]), default=0.0)
                                   if use_node_risk and evidence is not None else 0.0)
            observed_link_risks = (max((evidence.link_risk((u, v), self.current_time)
                                        for u, v in zip(path, path[1:])), default=0.0)
                                   if use_link_risk and evidence is not None else 0.0)
            loss = 1.0 - survival
            progress = 1.0 / max(1, len(path) - 1)
            return np.array([loss, latency,
                             max(max_edge_risk, observed_drop_rate,
                                 observed_node_risks, observed_link_risks),
                             progress]), latency

        action_features = {i: path_metrics(path)[0]
                           for i, path in enumerate(paths)}
        local_edges = [data for _, _, data in G.edges(source, data=True)]
        state = np.zeros(self.q_agent.state_dim, dtype=float)
        if hasattr(self, 'feature_extractor'):
            network_state = {
                'current_node': source,
                'dest_node': dest,
                'available_neighbors': sorted(G.neighbors(source)),
                'topology': G,
                'current_time': self.current_time,
                'route_so_far': [source],
                'network': {
                    'rtt_mean': float(np.mean([e.get('latency_ms', 20.0)
                                               for e in local_edges])) if local_edges else 0.0,
                    'packet_loss_rate': float(np.mean([e.get('loss_rate', 0.0)
                                                       for e in local_edges])) if local_edges else 0.0,
                    'packet_delivery_ratio': 1.0 - float(np.mean([
                        e.get('loss_rate', 0.0) for e in local_edges])) if local_edges else 1.0,
                },
                'routing': {'next_hop_changes': 0},
            }
            state = self.feature_extractor.extract_features(
                network_state, source, paths)

        available = list(range(len(paths)))
        if cfg.get('path_node_risk_guard', False):
            threshold = float(cfg.get('path_node_risk_threshold', 0.5))
            safer = [index for index in available
                     if action_features[index][2] < threshold]
            if safer:
                available = safer
        selected = self.q_agent.select_action(
            state, available, epsilon_greedy=True,
            action_features=action_features)
        self._pending_decisions.append((
            state.copy(), selected, available,
            {key: value.copy() for key, value in action_features.items()}))
        return paths[selected]

    def _observe_path_outcome(self, route: List[int], delivered: bool) -> None:
        """Maintain empirical path risk for the path-set controller."""
        algo_config = getattr(self, 'algo_config', {})
        star_cfg = algo_config.get('algorithms', {}).get('star_algorithm', {})
        if (getattr(self, 'routing_method', None) != 'RMSA'
                or star_cfg.get('progress_mode') != 'path_set' or not route):
            return
        if not star_cfg.get(
                'path_outcome_feedback_enabled',
                star_cfg.get('feedback_enabled', True)):
            return
        history = getattr(self, '_star_path_outcomes', None)
        if history is None:
            history = self._star_path_outcomes = {}
        counts = history.setdefault(tuple(route), [0, 0])
        counts[0 if delivered else 1] += 1
        from decision.path_evidence import PathEvidence
        if not hasattr(self, '_star_path_evidence'):
            self._star_path_evidence = PathEvidence(min_samples=4)
        self._star_path_evidence.observe(route, delivered, self.current_time)

    def _observe_security_witness(self, route, witness) -> None:
        """Record only a verifiable failed hop, never infer all nodes from loss."""
        if not route:
            return
        cfg = getattr(self, 'algo_config', {}).get('algorithms', {}).get(
            'star_algorithm', {})
        if not cfg.get('witness_enabled', cfg.get('feedback_enabled', True)):
            return
        if not hasattr(self, '_star_path_evidence'):
            from decision.path_evidence import PathEvidence
            self._star_path_evidence = PathEvidence(min_samples=4)
        kind, value = witness
        if kind == 'node' and cfg.get('use_node_risk', True) and value in route[1:-1]:
            self._star_path_evidence.observe_node(value, True, self.current_time)
        elif kind == 'node_success' and cfg.get('use_node_risk', True) and value in route[1:-1]:
            self._star_path_evidence.observe_node(value, False, self.current_time)
        elif kind == 'link' and cfg.get('use_link_risk', True) and value is not None:
            self._star_path_evidence.observe_link(value, True, self.current_time)

    def _update_route_decisions(self, reward: float) -> None:
        """Apply the observed packet outcome to decisions made for its route."""
        if not getattr(self, 'learning_enabled', False):
            self._pending_decisions = []
            return
        decisions = getattr(self, '_pending_decisions', [])
        if not decisions or not hasattr(self, 'q_agent') or self.q_agent is None:
            return
        self._learning_observation_count += 1
        if self._learning_observation_count % 10 != 0:
            self._pending_decisions = []
            return
        terminal_state = np.zeros(self.q_agent.state_dim, dtype=float)
        for index, (state, action, actions, action_features) in enumerate(decisions):
            terminal = index == len(decisions) - 1
            if terminal:
                next_state = terminal_state
                next_actions = []
                next_action_features = None
            else:
                next_state, _, next_actions, next_action_features = decisions[index + 1]
            self.q_agent.update(
                state, action, reward, next_state, next_actions, terminal,
                action_features=action_features,
                next_action_features=next_action_features)
        self._pending_decisions = []

    def _extract_node_metrics(self, node_id: int, G) -> np.ndarray:
        """
        Extract metrics for a node.
        Returns: [loss_rate, latency_ms, anomaly_score, degree, ...]
        Order matters: Q-learning uses metrics[0], metrics[1], metrics[2] for penalties.
        """
        metrics = []

        # Edge quality metrics FIRST (used by Q-learning penalty formula)
        edges = list(G.edges(node_id, data=True))
        if edges:
            avg_loss = np.mean([e[2].get('loss_rate', 0.0) for e in edges])
            avg_latency = np.mean([e[2].get('latency_ms', 20.0) for e in edges])
            metrics.append(avg_loss)      # metrics[0] = packet loss
            metrics.append(avg_latency)   # metrics[1] = latency
        else:
            metrics.extend([0.0, 20.0])

        # Anomaly score (0 = normal, higher = more anomalous)
        # For now, use simple heuristic based on packet loss
        anomaly_score = min(1.0, avg_loss * 2.0) if edges else 0.0
        metrics.append(anomaly_score)  # metrics[2] = anomaly score

        # Topology metrics (less important for Q-learning penalty)
        metrics.append(G.degree(node_id))  # Node degree

        # Pad to expected dimension
        while len(metrics) < 10:
            metrics.append(0.0)

        return np.array(metrics[:10]).reshape(1, -1)

    def _calculate_route_latency(self, route: List[int], G) -> float:
        """Calculate total latency for a route."""
        if len(route) < 2:
            return 0.0

        total_latency_ms = 0.0

        for i in range(len(route) - 1):
            node_a = route[i]
            node_b = route[i + 1]

            # Get edge data
            if G.has_edge(node_a, node_b):
                edge_data = G[node_a][node_b]

                # Use topology-provided latency so congestion or other
                # topology-aware models affect measured end-to-end delay.
                if 'latency_ms' in edge_data:
                    total_latency_ms += float(edge_data['latency_ms'])
                    continue

                # ISL (Inter-Satellite Link): ~20ms per hop
                if node_a < 10000 and node_b < 10000:
                    total_latency_ms += 20.0

                # User uplink/downlink: ~5ms
                elif (node_a >= 20000 or node_b >= 20000):
                    total_latency_ms += 5.0

                # Ground station link: ~8ms
                elif (node_a >= 10000 and node_a < 20000) or (node_b >= 10000 and node_b < 20000):
                    total_latency_ms += 8.0

                else:
                    total_latency_ms += 15.0  # Default

        return total_latency_ms

    def _select_route_multihoming(self, source: int, dest: int, G) -> List[int]:
        """
        Static Multi-Homing (SMH) route selection.

        Strategy: Use simple shortest path for efficiency.
        No learning, no security awareness.

        NOTE: K-shortest paths (nx.shortest_simple_paths) is too slow for large topologies.
        """
        import networkx as nx

        try:
            # Fast shortest path only - k-shortest is O(KN(E+NlogN)) which is prohibitive
            return nx.shortest_path(G, source, dest, weight='latency_ms')
        except:
            # Fallback: unweighted shortest path
            try:
                return nx.shortest_path(G, source, dest)
            except:
                return [source, dest]

    def _select_route_mptcp(self, source: int, dest: int, G) -> List[int]:
        """
        MPTCP-inspired route selection.

        Strategy: Evaluate K paths by latency and loss rate, select best.
        More sophisticated than SMH but no learning or security awareness.
        """
        import networkx as nx
        from itertools import islice

        try:
            K = 5
            # The topology is refreshed every 10 simulation seconds. Reuse the
            # same candidate set between refreshes instead of enumerating up
            # to K simple paths for every sampled packet.
            topology_version = getattr(self.topology, 'topology_version', 0)
            cache_key = (topology_version, source, dest)
            if not hasattr(self, '_mptcp_path_cache') or \
                    getattr(self, '_mptcp_cache_version', None) != topology_version:
                self._mptcp_path_cache = {}
                self._mptcp_cache_version = topology_version
            paths = self._mptcp_path_cache.get(cache_key)
            if paths is None:
                paths = list(islice(
                    nx.shortest_simple_paths(G, source, dest, weight='latency_ms'), K))
                self._mptcp_path_cache[cache_key] = paths

            if not paths:
                return nx.shortest_path(G, source, dest)

            candidate_paths = paths
            best_path = None
            best_score = float('inf')

            for path in candidate_paths:
                latency = self._calculate_route_latency(path, G)

                # Calculate average loss rate
                loss_rate = 0.0
                for i in range(len(path) - 1):
                    u, v = path[i], path[i + 1]
                    if G.has_edge(u, v):
                        loss_rate += G[u][v].get('loss_rate', 0.0)
                avg_loss_rate = loss_rate / max(1, len(path) - 1)

                # Combined score: lower is better
                score = latency + (avg_loss_rate * 1000.0)

                if score < best_score:
                    best_score = score
                    best_path = path

            return best_path if best_path else candidate_paths[0]
        except:
            return nx.shortest_path(G, source, dest)


    def _get_network_state(self, packet: Dict) -> Dict:
        """Get current network state for a packet."""
        # Calculate network metrics from current stats
        packets_delivered = sum(self.stats.get('packets_delivered', [0]))
        packets_dropped = sum(self.stats.get('packets_dropped', [0]))
        total_packets = packets_delivered + packets_dropped
        pdr = packets_delivered / max(total_packets, 1)

        # Get topology info
        G = self.topology.graph
        num_nodes = G.number_of_nodes()
        num_edges = G.number_of_edges()

        # Calculate average edge metrics
        avg_latency = 0.0
        avg_loss = 0.0
        edge_count = 0
        for u, v, data in G.edges(data=True):
            if 'latency_ms' in data:
                avg_latency += data['latency_ms']
                edge_count += 1
            if 'loss_rate' in data:
                avg_loss += data['loss_rate']

        if edge_count > 0:
            avg_latency /= edge_count
            avg_loss /= edge_count

        return {
            'traffic': {
                'packet_rate': len(self.stats.get('packets_delivered', [])),
                'byte_rate': self.total_bytes_sent,
                'active_flows': len(self.packet_timestamps)
            },
            'network': {
                'rtt_ms': avg_latency * 2,  # Round-trip
                'loss_rate': avg_loss,
                'jitter_ms': 5.0,  # Simplified
                'pdr': pdr
            },
            'link_quality': {
                'avg_snr_db': 15.0,  # Typical LEO link quality
                'avg_signal_strength': 0.8
            },
            'routing': {
                'num_nodes': num_nodes,
                'num_edges': num_edges,
                'avg_degree': num_edges / max(num_nodes, 1)
            }
        }

    def _collect_step_stats(self):
        """Collect statistics for current time step."""
        # Routing metrics
        routing_metrics = self.router.get_routing_metrics()
        self.stats['routing_pdr'].append(routing_metrics.get('packet_delivery_ratio', 0))

        # Topology metrics
        topo_snapshot = self.topology.get_topology_snapshot()
        self.stats['num_edges'].append(topo_snapshot['num_edges'])

    def _collect_results(self) -> Dict:
        """Collect final simulation results."""
        packets_delivered = sum(self.stats.get('packets_delivered', [0]))
        packets_dropped = sum(self.stats.get('packets_dropped', [0]))

        results = {
            'simulation_time_sec': self.duration,
            'warmup_time_sec': self.warmup,
            'packets_generated': self.traffic_gen.get_statistics()['packets_generated'],
            'packets_delivered': packets_delivered,
            'packets_dropped': packets_dropped,
        }

        # Compute packet delivery ratio
        total_packets = packets_delivered + packets_dropped
        if total_packets > 0:
            results['packet_delivery_ratio'] = packets_delivered / total_packets
        else:
            results['packet_delivery_ratio'] = 0.0

        # Routing metrics
        results['routing_metrics'] = self.router.get_routing_metrics()

        # Traffic statistics
        results['traffic_stats'] = self.traffic_gen.get_statistics()

        return results

    def collect_metrics(self) -> Dict:
        """
        Public interface to collect metrics after simulation.

        Returns:
            Dictionary with performance metrics
        """
        results = self._collect_results()

        # Map internal metrics to paper metrics
        pdr = results.get('packet_delivery_ratio', 0.0)

        # Availability ≈ PDR (both measure successful delivery)
        results['availability'] = None  # Connectivity availability is not PDR.

        # Latency: compute from measured samples
        if len(self.latency_samples) > 0:
            results['latency_mean_ms'] = float(np.mean(self.latency_samples))
            results['latency_std_ms'] = float(np.std(self.latency_samples))
            results['latency_95th_ms'] = float(np.percentile(self.latency_samples, 95))

            # Jitter: inter-packet delay variation (真正的jitter定义)
            # RFC 3550: jitter = std(|latency[i] - latency[i-1]|)
            if len(self.latency_samples) >= 2:
                inter_packet_delays = []
                for i in range(1, len(self.latency_samples)):
                    ipd = abs(self.latency_samples[i] - self.latency_samples[i-1])
                    inter_packet_delays.append(ipd)
                results['jitter_ms'] = float(np.std(inter_packet_delays))
                results['jitter_mean_ms'] = float(np.mean(inter_packet_delays))
            else:
                results['jitter_ms'] = None
                results['jitter_mean_ms'] = None
        else:
            # Fallback if no samples (e.g., no packets delivered)
            results['latency_mean_ms'] = None
            results['latency_std_ms'] = None
            results['latency_95th_ms'] = None
            results['jitter_ms'] = None
            results['jitter_mean_ms'] = None

        # Throughput: compute from measured bytes delivered
        simulation_duration_sec = self.current_time - self.warmup_duration
        if simulation_duration_sec > 0:
            results['throughput_mbps'] = (self.bytes_delivered * 8) / (simulation_duration_sec * 1e6)
        else:
            results['throughput_mbps'] = 0.0

        # No packet-level handoff latency has been measured.
        results['handoff_latency_ms'] = None

        # CPU utilization: compute from computation cycles
        # Estimate max theoretical cycles: 1M cycles/sec per satellite
        max_cycles_per_sec = 1e6
        if simulation_duration_sec > 0:
            theoretical_max = max_cycles_per_sec * simulation_duration_sec * self.constellation_size
            results['cpu_utilization'] = min(1.0, self.computation_cycles / theoretical_max)
        else:
            results['cpu_utilization'] = 0.0

        # Protocol overhead: compute from total bytes vs payload bytes
        if self.total_bytes_sent > 0:
            # Assume 60 bytes overhead per packet (IPv6 40B + MH-SKAP 20B)
            num_packets = len(self.stats['packets_delivered']) + len(self.stats['packets_dropped'])
            overhead_bytes = num_packets * 60
            results['protocol_overhead'] = overhead_bytes / self.total_bytes_sent
        else:
            results['protocol_overhead'] = 0.032

        results['sampled_packets'] = getattr(self, 'sampled_packet_count', 0)
        digest = getattr(self, 'sampled_packet_digest', None)
        results['sampled_packet_sha256'] = digest.hexdigest() if digest else None
        return results

    def enable_static_routing(self):
        """Enable Single-Path Static Routing (SPR) baseline method."""
        self.routing_method = 'SPR'
        print("Routing method: Single-Path Static Routing (SPR)")

    def enable_static_multihoming(self):
        """Enable Static Multi-Homing (SMH) baseline method."""
        self.routing_method = 'SMH'
        print("Routing method: Static Multi-Homing (SMH)")

    def enable_mptcp(self):
        """Enable MPTCP baseline method."""
        self.routing_method = 'MPTCP'
        print("Routing method: MPTCP")

    def enable_rmsa(self):
        """Enable RMSA-IPv6 with STAR Q-learning and MH-SKAP."""
        self.routing_method = 'RMSA'
        print("Routing method: RMSA-IPv6 (STAR + MH-SKAP)")

    def enable_attack(self, attack_module):
        """
        Enable attack simulation.

        Args:
            attack_module: Attack module instance (e.g., RFJammingAttack, RoutingManipulationAttack)
        """
        self.attack_enabled = True
        self.attack_module = attack_module

        # Initialize attack with appropriate parameters based on attack type
        attack_name = attack_module.__class__.__name__

        if hasattr(attack_module, 'setup'):
            if attack_name == 'RFJammingAttack':
                attack_module.setup(user_terminals=self.user_terminal_ids)
            elif attack_name == 'RoutingManipulationAttack':
                attack_module.setup(graph=self.topology.graph)
            elif attack_name == 'DDoSAttack':
                attack_module.setup(ground_stations=self.ground_station_ids)
            elif attack_name == 'BlackholeAttack':
                # Get list of satellite IDs (exclude user terminals and ground stations)
                satellites = [nid for nid in self.topology.graph.nodes()
                             if nid not in self.user_terminal_ids
                             and nid not in self.ground_station_ids]
                attack_module.setup(satellites=satellites, start_time=0.0)
            elif attack_name == 'DistributedSatelliteDDoS':
                satellites = [nid for nid in self.topology.graph.nodes()
                              if nid not in self.user_terminal_ids
                              and nid not in self.ground_station_ids]
                attack_module.setup(satellites=satellites)
            elif attack_name == 'LinkFloodingAttack':
                satellites = [nid for nid in self.topology.graph.nodes()
                              if nid not in self.user_terminal_ids
                              and nid not in self.ground_station_ids]
                attack_module.setup(satellites=satellites,
                                    initial_graph=self.topology.graph)
            elif attack_name == 'CoordinatedAttack':
                attack_module.setup(
                    graph=self.topology.graph,
                    user_terminals=self.user_terminal_ids,
                    ground_stations=self.ground_station_ids
                )

        print(f"Attack simulation enabled: {attack_name}")


def main():
    """Main entry point."""
    config_path = os.path.join(
        os.path.dirname(__file__),
        '../../config/simulation.yaml'
    )

    simulator = LEOSimulator(config_path)
    results = simulator.run()

    # Save results
    output_path = 'simulation_results.json'
    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2)

    print(f"\nResults saved to {output_path}")
    print(f"Packet Delivery Ratio: {results['packet_delivery_ratio']:.4f}")


if __name__ == '__main__':
    main()
