"""
Baseline-1: Single-Path Routing
Traditional satellite routing with Dijkstra's shortest path
"""

import networkx as nx
import numpy as np
from typing import Dict, List, Optional, Tuple


class SinglePathBaseline:
    """
    Baseline-1: Single-Path routing using Dijkstra's algorithm.

    From paper Section IV-A:
    - Each user associated with a single satellite
    - Dijkstra's shortest path based on hop count
    - No multi-homing, no game-theoretic optimization
    - Represents current operational practice (e.g., Iridium NEXT)
    """

    def __init__(self, config: Dict, topology):
        """
        Initialize Single-Path baseline.

        Args:
            config: Configuration dictionary
            topology: DynamicTopology instance
        """
        self.config = config
        self.topology = topology

        # User associations: user_id -> satellite_id
        self.user_associations = {}

        # Routing cache: (source, dest) -> path
        self.routing_cache = {}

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
                      link_metrics: Dict[int, Dict]) -> Optional[int]:
        """
        Associate user with a single satellite (best available).

        Args:
            user_id: User terminal ID
            visible_satellites: List of visible satellite IDs
            link_metrics: Link quality metrics for visible satellites

        Returns:
            Selected satellite ID or None
        """
        if not visible_satellites:
            return None

        # Select satellite with best link quality (highest elevation)
        best_sat = None
        best_elevation = -1.0

        for sat_id in visible_satellites:
            if sat_id in link_metrics:
                elevation = link_metrics[sat_id].get('elevation_angle_deg', 0.0)
                if elevation > best_elevation:
                    best_elevation = elevation
                    best_sat = sat_id

        # Check if we need handoff
        current_sat = self.user_associations.get(user_id)
        if current_sat is not None and current_sat != best_sat:
            # Trigger handoff
            handoff_success = self._perform_handoff(user_id, current_sat, best_sat)
            if not handoff_success:
                self.metrics['handoff_failures'] += 1
                return current_sat  # Stay with current satellite

        self.user_associations[user_id] = best_sat
        return best_sat

    def _perform_handoff(self, user_id: int, old_sat: int, new_sat: int) -> bool:
        """
        Perform handoff from old to new satellite.

        Args:
            user_id: User terminal ID
            old_sat: Current satellite ID
            new_sat: Target satellite ID

        Returns:
            True if handoff successful
        """
        # Simulate handoff latency (no pre-authentication)
        handoff_latency_ms = np.random.normal(85.0, 15.0)  # Mean 85ms from paper
        handoff_latency_ms = max(50.0, handoff_latency_ms)

        self.metrics['handoffs'] += 1
        self.metrics['handoff_latencies'].append(handoff_latency_ms)

        # Handoff failure probability (3.2% from paper)
        if np.random.random() < 0.032:
            return False

        return True

    def compute_route(self, source: int, destination: int) -> Optional[List[int]]:
        """
        Compute single shortest path using Dijkstra.

        Args:
            source: Source node ID
            destination: Destination node ID

        Returns:
            Path as list of node IDs, or None if no path exists
        """
        # Check cache
        cache_key = (source, destination)
        if cache_key in self.routing_cache:
            return self.routing_cache[cache_key]

        # Compute shortest path based on hop count
        try:
            path = nx.shortest_path(
                self.topology.graph,
                source,
                destination,
                weight=None  # Unweighted = hop count
            )
            self.routing_cache[cache_key] = path
            self.metrics['routes_computed'] += 1
            return path
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def route_packet(self, packet: Dict) -> Optional[int]:
        """
        Route a packet using single-path routing.

        Args:
            packet: Packet dictionary with 'source', 'dest', 'current_node'

        Returns:
            Next hop node ID, or None if routing fails
        """
        source = packet['source']
        dest = packet['dest']
        current_node = packet.get('current_node', source)

        # Compute path if needed
        path = self.compute_route(source, dest)

        if path is None:
            self.metrics['packets_dropped'] += 1
            return None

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
            # Current node not in path - recompute from current position
            new_path = self.compute_route(current_node, dest)
            if new_path and len(new_path) > 1:
                self.metrics['packets_forwarded'] += 1
                return new_path[1]

        self.metrics['packets_dropped'] += 1
        return None

    def handle_link_failure(self, source: int, dest: int):
        """
        Handle link failure by invalidating cached routes.

        Args:
            source: Failed link source
            dest: Failed link destination
        """
        # Clear all routes using this link
        routes_to_clear = []
        for route_key, path in self.routing_cache.items():
            for i in range(len(path) - 1):
                if path[i] == source and path[i+1] == dest:
                    routes_to_clear.append(route_key)
                    break

        for route_key in routes_to_clear:
            del self.routing_cache[route_key]

    def get_user_satellite(self, user_id: int) -> Optional[int]:
        """Get the satellite currently serving a user."""
        return self.user_associations.get(user_id)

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

        # Handoff success rate
        total_handoffs = metrics['handoffs']
        if total_handoffs > 0:
            metrics['handoff_failure_rate'] = metrics['handoff_failures'] / total_handoffs
        else:
            metrics['handoff_failure_rate'] = 0.0

        return metrics

    def reset(self):
        """Reset baseline state."""
        self.user_associations.clear()
        self.routing_cache.clear()
        self.metrics = {
            'routes_computed': 0,
            'packets_forwarded': 0,
            'packets_dropped': 0,
            'handoffs': 0,
            'handoff_failures': 0,
            'handoff_latencies': []
        }
