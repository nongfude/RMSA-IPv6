"""
Baseline-2: Static Multi-Path Routing
Multi-homing with K=3 paths but no threat-aware adaptation
"""

import networkx as nx
import numpy as np
from typing import Dict, List, Optional, Tuple, Set


class StaticMultiPathBaseline:
    """
    Baseline-2: Static Multi-Path routing with K=3 paths.

    From paper Section IV-A:
    - Users maintain K=3 satellite associations
    - Routing uses pre-computed shortest paths
    - No threat-aware adaptation
    - Multi-homing provides redundancy but lacks security-aware path selection
    - Comparable to terrestrial ECMP (Equal-Cost Multi-Path) routing
    """

    def __init__(self, config: Dict, topology):
        """
        Initialize Static Multi-Path baseline.

        Args:
            config: Configuration dictionary
            topology: DynamicTopology instance
        """
        self.config = config
        self.topology = topology

        # Multi-homing parameter
        self.K = 3

        # User associations: user_id -> set of satellite_ids
        self.user_associations = {}  # user_id -> {sat_id1, sat_id2, sat_id3}

        # Routing cache: (source, dest) -> [path1, path2, path3]
        self.routing_cache = {}

        # Flow assignments: flow_id -> path_index
        self.flow_assignments = {}

        # Performance metrics
        self.metrics = {
            'routes_computed': 0,
            'packets_forwarded': 0,
            'packets_dropped': 0,
            'handoffs': 0,
            'handoff_failures': 0,
            'handoff_latencies': []
        }

    def associate_user(self, user_id: int, visible_satellites: List[int],
                      link_metrics: Dict[int, Dict]) -> Set[int]:
        """
        Associate user with K=3 satellites.

        Args:
            user_id: User terminal ID
            visible_satellites: List of visible satellite IDs
            link_metrics: Link quality metrics

        Returns:
            Set of K selected satellite IDs
        """
        if len(visible_satellites) == 0:
            return set()

        # Rank satellites by elevation angle
        ranked_sats = []
        for sat_id in visible_satellites:
            if sat_id in link_metrics:
                elevation = link_metrics[sat_id].get('elevation_angle_deg', 0.0)
                ranked_sats.append((elevation, sat_id))

        ranked_sats.sort(reverse=True)

        # Select top K satellites
        selected_sats = {sat_id for _, sat_id in ranked_sats[:self.K]}

        # Check if we need handoff
        current_sats = self.user_associations.get(user_id, set())

        if current_sats and current_sats != selected_sats:
            # Perform handoffs
            removed_sats = current_sats - selected_sats
            added_sats = selected_sats - current_sats

            for new_sat in added_sats:
                # Simulate handoff
                handoff_latency_ms = np.random.normal(78.0, 12.0)  # Mean 78ms from paper
                handoff_latency_ms = max(40.0, handoff_latency_ms)

                self.metrics['handoffs'] += 1
                self.metrics['handoff_latencies'].append(handoff_latency_ms)

        self.user_associations[user_id] = selected_sats
        return selected_sats

    def compute_routes(self, source: int, destination: int) -> List[List[int]]:
        """
        Compute K static shortest paths.

        Args:
            source: Source node ID
            destination: Destination node ID

        Returns:
            List of up to K paths
        """
        # Check cache
        cache_key = (source, destination)
        if cache_key in self.routing_cache:
            return self.routing_cache[cache_key]

        # Compute K shortest paths
        try:
            paths = list(nx.shortest_simple_paths(
                self.topology.graph,
                source,
                destination,
                weight='latency'
            ))
            # Take top K paths
            paths = paths[:self.K]

            self.routing_cache[cache_key] = paths
            self.metrics['routes_computed'] += 1
            return paths
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return []

    def route_packet(self, packet: Dict) -> Optional[int]:
        """
        Route packet using static multi-path routing with ECMP-style load balancing.

        Args:
            packet: Packet dictionary

        Returns:
            Next hop node ID, or None if routing fails
        """
        source = packet['source']
        dest = packet['dest']
        current_node = packet.get('current_node', source)
        flow_id = packet.get('flow_id', f"{source}_{dest}")

        # Compute paths if needed
        paths = self.compute_routes(source, dest)

        if not paths:
            self.metrics['packets_dropped'] += 1
            return None

        # Assign flow to a path (static assignment per flow)
        if flow_id not in self.flow_assignments:
            # ECMP: hash-based selection for load balancing
            path_index = hash(flow_id) % len(paths)
            self.flow_assignments[flow_id] = path_index

        path_index = self.flow_assignments[flow_id]
        path = paths[path_index] if path_index < len(paths) else paths[0]

        # Find next hop
        try:
            current_index = path.index(current_node)
            if current_index < len(path) - 1:
                next_hop = path[current_index + 1]
                self.metrics['packets_forwarded'] += 1
                return next_hop
            else:
                # Reached destination
                return None
        except ValueError:
            # Current node not in path - try alternate path
            for alt_path in paths:
                try:
                    current_index = alt_path.index(current_node)
                    if current_index < len(alt_path) - 1:
                        next_hop = alt_path[current_index + 1]
                        self.metrics['packets_forwarded'] += 1
                        return next_hop
                except ValueError:
                    continue

        self.metrics['packets_dropped'] += 1
        return None

    def handle_link_failure(self, source: int, dest: int):
        """
        Handle link failure by invalidating affected routes.

        Args:
            source: Failed link source
            dest: Failed link destination
        """
        routes_to_clear = []

        for route_key, paths in self.routing_cache.items():
            for path in paths:
                for i in range(len(path) - 1):
                    if path[i] == source and path[i+1] == dest:
                        routes_to_clear.append(route_key)
                        break

        for route_key in routes_to_clear:
            del self.routing_cache[route_key]

    def get_user_satellites(self, user_id: int) -> Set[int]:
        """Get the satellites currently serving a user."""
        return self.user_associations.get(user_id, set())

    def get_path_diversity(self, source: int, dest: int) -> float:
        """
        Compute path diversity metric.

        Args:
            source: Source node
            dest: Destination node

        Returns:
            Diversity score (0-1)
        """
        paths = self.compute_routes(source, dest)

        if len(paths) < 2:
            return 0.0

        # Compute pairwise Jaccard distance
        diversities = []
        for i in range(len(paths)):
            for j in range(i + 1, len(paths)):
                nodes_i = set(paths[i])
                nodes_j = set(paths[j])
                intersection = len(nodes_i & nodes_j)
                union = len(nodes_i | nodes_j)
                diversity = 1.0 - (intersection / union) if union > 0 else 0.0
                diversities.append(diversity)

        return np.mean(diversities) if diversities else 0.0

    def get_metrics(self) -> Dict:
        """Get routing performance metrics."""
        metrics = self.metrics.copy()

        # Compute handoff statistics
        if metrics['handoff_latencies']:
            metrics['handoff_latency_mean'] = np.mean(metrics['handoff_latencies'])
            metrics['handoff_latency_p99'] = np.percentile(metrics['handoff_latencies'], 99)
        else:
            metrics['handoff_latency_mean'] = 0.0
            metrics['handoff_latency_p99'] = 0.0

        # Compute packet delivery ratio
        total_packets = metrics['packets_forwarded'] + metrics['packets_dropped']
        if total_packets > 0:
            metrics['packet_delivery_ratio'] = metrics['packets_forwarded'] / total_packets
        else:
            metrics['packet_delivery_ratio'] = 0.0

        # Multi-homing statistics
        if self.user_associations:
            avg_connections = np.mean([len(sats) for sats in self.user_associations.values()])
            metrics['avg_connections_per_user'] = avg_connections
        else:
            metrics['avg_connections_per_user'] = 0.0

        return metrics

    def reset(self):
        """Reset baseline state."""
        self.user_associations.clear()
        self.routing_cache.clear()
        self.flow_assignments.clear()
        self.metrics = {
            'routes_computed': 0,
            'packets_forwarded': 0,
            'packets_dropped': 0,
            'handoffs': 0,
            'handoff_failures': 0,
            'handoff_latencies': []
        }
