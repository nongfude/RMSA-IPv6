"""
Dynamic Network Topology Manager
Maintains LEO satellite network graph with time-varying connectivity
"""

import networkx as nx
import numpy as np
from typing import Dict, List, Set, Tuple, Optional
from collections import defaultdict


class DynamicTopology:
    """
    Manages dynamic LEO satellite network topology.

    Features:
    - Time-varying satellite positions and ISL connectivity
    - Ground station connectivity
    - Link quality metrics (latency, capacity, reliability)
    - Topology updates at 1-second intervals
    """

    def __init__(self, config: Dict):
        """
        Initialize topology manager.

        Args:
            config: Configuration with network parameters
        """
        self.config = config

        # Network parameters
        network_cfg = config.get('network', {})
        self.isl_capacity_gbps = network_cfg.get('isl_capacity_gbps', 10.0)
        self.downlink_capacity_mbps = network_cfg.get('downlink_capacity_mbps', 100.0)
        self.uplink_capacity_mbps = network_cfg.get('uplink_capacity_mbps', 20.0)

        # Graph representing current network state
        self.graph = nx.DiGraph()

        # Node types
        self.satellites = set()
        self.ground_stations = set()
        self.user_terminals = set()

        # Link state
        self.isl_links = {}  # (sat1, sat2) -> link_metrics
        self.user_links = {}  # (user, sat) -> link_metrics
        self.ground_links = {}  # (sat, ground) -> link_metrics

        # Topology update tracking
        self.current_time = 0.0
        self.topology_version = 0
        self.update_history = []

        # Performance metrics
        self.metrics = {
            'topology_updates': 0,
            'isl_changes': 0,
            'user_handoffs': 0,
            'average_node_degree': 0.0
        }

    def initialize_topology(self, satellites: List[int],
                          ground_stations: List[int],
                          user_terminals: List[int]):
        """
        Initialize network topology with nodes.

        Args:
            satellites: List of satellite node IDs
            ground_stations: List of ground station node IDs
            user_terminals: List of user terminal node IDs
        """
        # Add nodes with attributes
        for sat_id in satellites:
            self.graph.add_node(sat_id, type='satellite', active=True)
            self.satellites.add(sat_id)

        for gs_id in ground_stations:
            self.graph.add_node(gs_id, type='ground_station', active=True)
            self.ground_stations.add(gs_id)

        for user_id in user_terminals:
            self.graph.add_node(user_id, type='user_terminal', active=True)
            self.user_terminals.add(user_id)

    def update_topology(self, time_sec: float,
                       isl_visibility: Dict[Tuple[int, int], Dict],
                       user_visibility: Dict[Tuple[int, int], Dict],
                       ground_visibility: Dict[Tuple[int, int], Dict]):
        """
        Update topology based on current satellite positions and visibility.

        Args:
            time_sec: Current simulation time
            isl_visibility: ISL connectivity: (sat1, sat2) -> link_metrics
            user_visibility: User links: (user, sat) -> link_metrics
            ground_visibility: Ground links: (sat, ground) -> link_metrics
        """
        self.current_time = time_sec
        self.topology_version += 1

        # Update ISLs
        isl_changes = self._update_isls(isl_visibility)

        # Update user-satellite links
        user_changes = self._update_user_links(user_visibility)

        # Update satellite-ground links
        ground_changes = self._update_ground_links(ground_visibility)

        # Update metrics
        self.metrics['topology_updates'] += 1
        self.metrics['isl_changes'] += isl_changes
        self.metrics['user_handoffs'] += user_changes
        self.metrics['average_node_degree'] = self._compute_average_degree()

        # Record update
        self.update_history.append({
            'time': time_sec,
            'version': self.topology_version,
            'isl_count': len(self.isl_links),
            'user_links': len(self.user_links),
            'ground_links': len(self.ground_links)
        })

    def _update_isls(self, isl_visibility: Dict[Tuple[int, int], Dict]) -> int:
        """
        Update inter-satellite links.

        Args:
            isl_visibility: Visible ISLs with metrics

        Returns:
            Number of ISL changes (added + removed)
        """
        changes = 0
        new_links = set(isl_visibility.keys())
        old_links = set(self.isl_links.keys())

        # Remove disappeared ISLs
        removed_links = old_links - new_links
        for link in sorted(removed_links):
            sat1, sat2 = link
            if self.graph.has_edge(sat1, sat2):
                self.graph.remove_edge(sat1, sat2)
            if self.graph.has_edge(sat2, sat1):
                self.graph.remove_edge(sat2, sat1)
            del self.isl_links[link]
            changes += 1

        # Add new ISLs
        added_links = new_links - old_links
        for link in sorted(added_links):
            sat1, sat2 = link
            metrics = isl_visibility[link]

            # Add bidirectional edges
            self.graph.add_edge(sat1, sat2, **self._create_isl_attributes(metrics))
            self.graph.add_edge(sat2, sat1, **self._create_isl_attributes(metrics))

            self.isl_links[link] = metrics
            changes += 1

        # Update existing ISLs
        for link in sorted(new_links & old_links):
            sat1, sat2 = link
            metrics = isl_visibility[link]
            self.graph[sat1][sat2].update(self._create_isl_attributes(metrics))
            self.graph[sat2][sat1].update(self._create_isl_attributes(metrics))
            self.isl_links[link] = metrics

        return changes

    def _update_user_links(self, user_visibility: Dict[Tuple[int, int], Dict]) -> int:
        """
        Update user-satellite links.

        Args:
            user_visibility: Visible user links with metrics

        Returns:
            Number of handoff events
        """
        changes = 0
        new_links = set(user_visibility.keys())
        old_links = set(self.user_links.keys())

        # Remove old links
        removed_links = old_links - new_links
        for link in sorted(removed_links):
            user, sat = link
            if self.graph.has_edge(user, sat):
                self.graph.remove_edge(user, sat)
            if self.graph.has_edge(sat, user):
                self.graph.remove_edge(sat, user)
            del self.user_links[link]
            changes += 1

        # Add new links
        added_links = new_links - old_links
        for link in sorted(added_links):
            user, sat = link
            metrics = user_visibility[link]

            # Add bidirectional edges
            self.graph.add_edge(user, sat, **self._create_user_link_attributes(metrics, 'uplink'))
            self.graph.add_edge(sat, user, **self._create_user_link_attributes(metrics, 'downlink'))

            self.user_links[link] = metrics
            changes += 1

        # Update existing links
        for link in sorted(new_links & old_links):
            user, sat = link
            metrics = user_visibility[link]
            self.graph[user][sat].update(self._create_user_link_attributes(metrics, 'uplink'))
            self.graph[sat][user].update(self._create_user_link_attributes(metrics, 'downlink'))
            self.user_links[link] = metrics

        return changes

    def _update_ground_links(self, ground_visibility: Dict[Tuple[int, int], Dict]) -> int:
        """
        Update satellite-ground station links.

        Args:
            ground_visibility: Visible ground links with metrics

        Returns:
            Number of link changes
        """
        changes = 0
        new_links = set(ground_visibility.keys())
        old_links = set(self.ground_links.keys())

        # Remove old links
        for link in sorted(old_links - new_links):
            sat, ground = link
            if self.graph.has_edge(sat, ground):
                self.graph.remove_edge(sat, ground)
            if self.graph.has_edge(ground, sat):
                self.graph.remove_edge(ground, sat)
            del self.ground_links[link]
            changes += 1

        # Add new links
        for link in sorted(new_links - old_links):
            sat, ground = link
            metrics = ground_visibility[link]

            # Add bidirectional edges
            self.graph.add_edge(sat, ground, **self._create_ground_link_attributes(metrics))
            self.graph.add_edge(ground, sat, **self._create_ground_link_attributes(metrics))

            self.ground_links[link] = metrics
            changes += 1

        # Update existing links
        for link in sorted(new_links & old_links):
            sat, ground = link
            metrics = ground_visibility[link]
            self.graph[sat][ground].update(self._create_ground_link_attributes(metrics))
            self.graph[ground][sat].update(self._create_ground_link_attributes(metrics))
            self.ground_links[link] = metrics

        return changes

    def _create_isl_attributes(self, metrics: Dict) -> Dict:
        """Create edge attributes for ISL."""
        # Light speed = 299792.458 km/s, so latency in ms = (distance_km / 299792.458) * 1000
        distance_km = metrics.get('distance_km', 1000)
        latency_ms = (distance_km / 299792.458) * 1000
        return {
            'link_type': 'isl',
            'capacity_mbps': self.isl_capacity_gbps * 1000,
            'latency': latency_ms,
            'latency_ms': latency_ms,  # Add this for consistency with other code
            'reliability': 0.9999,  # Very high for ISLs
            'loss_rate': 0.0,  # Add loss_rate for Q-learning
            'weight': latency_ms,  # For shortest path routing
            'bandwidth_available': self.isl_capacity_gbps * 1000,
            'utilization': 0.0
        }

    def _create_user_link_attributes(self, metrics: Dict, direction: str) -> Dict:
        """Create edge attributes for user link."""
        elevation = metrics.get('elevation_angle_deg', 45.0)

        # Capacity varies with elevation (higher = better)
        capacity_factor = np.clip(elevation / 90.0, 0.3, 1.0)

        if direction == 'uplink':
            capacity = self.uplink_capacity_mbps * capacity_factor
        else:
            capacity = self.downlink_capacity_mbps * capacity_factor

        # Latency based on slant range
        distance_km = metrics.get('slant_range_km', 1000)
        latency_ms = (distance_km / 299792.458) * 1000  # Convert to milliseconds

        return {
            'link_type': 'user_link',
            'direction': direction,
            'capacity_mbps': capacity,
            'latency': latency_ms,
            'latency_ms': latency_ms,  # Add for consistency
            'loss_rate': 0.0,  # Add for Q-learning
            'reliability': 0.99,
            'weight': latency_ms * 2,  # Penalize user links slightly
            'bandwidth_available': capacity,
            'utilization': 0.0,
            'elevation_deg': elevation
        }

    def _create_ground_link_attributes(self, metrics: Dict) -> Dict:
        """Create edge attributes for ground link."""
        distance_km = metrics.get('slant_range_km', 1000)
        latency_ms = (distance_km / 299792.458) * 1000  # Convert to milliseconds

        return {
            'link_type': 'ground_link',
            'capacity_mbps': 1000.0,  # High capacity for ground stations
            'latency': latency_ms,
            'latency_ms': latency_ms,  # Add for consistency
            'loss_rate': 0.0,  # Add for Q-learning
            'reliability': 0.995,
            'weight': latency_ms,
            'bandwidth_available': 1000.0,
            'utilization': 0.0
        }

    def _compute_average_degree(self) -> float:
        """Compute average node degree."""
        if len(self.graph.nodes()) == 0:
            return 0.0

        total_degree = sum(dict(self.graph.degree()).values())
        return total_degree / len(self.graph.nodes())

    def get_neighbors(self, node_id: int) -> List[int]:
        """Get neighboring nodes."""
        return list(self.graph.neighbors(node_id))

    def get_edge_metrics(self, source: int, dest: int) -> Optional[Dict]:
        """Get link metrics between two nodes."""
        if self.graph.has_edge(source, dest):
            return dict(self.graph[source][dest])
        return None

    def find_path(self, source: int, dest: int, weight='latency') -> Optional[List[int]]:
        """Find shortest path between nodes."""
        try:
            path = nx.shortest_path(self.graph, source, dest, weight=weight)
            return path
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def find_k_shortest_paths(self, source: int, dest: int, k: int = 3) -> List[List[int]]:
        """Find k shortest paths."""
        try:
            paths = list(nx.shortest_simple_paths(self.graph, source, dest, weight='weight'))
            return paths[:k]
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return []

    def mark_node_compromised(self, node_id: int):
        """Mark a node as compromised (for attack simulation)."""
        if node_id in self.graph.nodes():
            self.graph.nodes[node_id]['compromised'] = True

    def mark_link_jammed(self, source: int, dest: int):
        """Mark a link as jammed (for attack simulation)."""
        if self.graph.has_edge(source, dest):
            self.graph[source][dest]['jammed'] = True
            self.graph[source][dest]['reliability'] = 0.0

    def get_topology_snapshot(self) -> Dict:
        """Get current topology state."""
        return {
            'time': self.current_time,
            'version': self.topology_version,
            'num_nodes': len(self.graph.nodes()),
            'num_edges': len(self.graph.edges()),
            'num_satellites': len(self.satellites),
            'num_users': len(self.user_terminals),
            'num_ground_stations': len(self.ground_stations),
            'average_degree': self.metrics['average_node_degree']
        }
