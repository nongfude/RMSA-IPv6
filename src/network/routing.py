"""
Multi-Path Router
Implements security-aware routing with K-path selection
"""

import networkx as nx
import numpy as np
from typing import Dict, List, Tuple, Optional, Set
from collections import defaultdict


class MultiPathRouter:
    """
    Multi-path routing engine integrated with STAR decision layer.

    Features:
    - K-path routing (K=3 for multi-homing)
    - Security-aware path selection based on anomaly scores
    - Dynamic path recomputation on topology changes
    - Load-aware traffic splitting
    """

    def __init__(self, config: Dict, topology, routing_policy):
        """
        Initialize multi-path router.

        Args:
            config: Configuration dictionary
            topology: DynamicTopology instance
            routing_policy: RoutingPolicy instance from decision layer
        """
        self.config = config
        self.topology = topology
        self.routing_policy = routing_policy

        # Routing parameters
        self.K = config.get('multi_homing', {}).get('max_connections', 3)

        # Routing tables: (source, dest) -> List[path]
        self.routing_table = {}
        self.path_scores = {}

        # Flow state: flow_id -> active_paths
        self.active_flows = {}

        # Performance metrics
        self.metrics = {
            'routes_computed': 0,
            'path_failures': 0,
            'reroutes': 0,
            'packets_forwarded': 0,
            'packets_dropped': 0
        }

    def compute_routes(self, source: int, destination: int,
                      anomaly_scores: Dict[int, float]) -> List[List[int]]:
        """
        Compute K best paths from source to destination.

        Args:
            source: Source node ID
            destination: Destination node ID
            anomaly_scores: Per-node anomaly scores from perception layer

        Returns:
            List of K paths (each path is list of node IDs)
        """
        # Use routing policy from decision layer
        paths = self.routing_policy.select_paths(
            source=source,
            destination=destination,
            topology=self.topology.graph,
            state_features=np.zeros(50),  # Would come from feature extractor
            anomaly_scores=anomaly_scores
        )

        # Cache computed routes
        route_key = (source, destination)
        self.routing_table[route_key] = paths

        # Compute and cache path scores
        for i, path in enumerate(paths):
            path_id = self.routing_policy.get_path_id(path)
            score = self._compute_path_score(path, anomaly_scores)
            self.path_scores[path_id] = score

        self.metrics['routes_computed'] += 1

        return paths

    def _compute_path_score(self, path: List[int],
                           anomaly_scores: Dict[int, float]) -> float:
        """
        Compute quality score for a path.

        Args:
            path: List of node IDs
            anomaly_scores: Per-node anomaly scores

        Returns:
            Path score (0-1, higher is better)
        """
        if len(path) < 2:
            return 0.0

        # Security score: worst anomaly along path
        path_anomalies = [anomaly_scores.get(node, 0.0) for node in path]
        security_score = 1.0 - max(path_anomalies)

        # Latency score: sum of link latencies
        total_latency = 0.0
        for i in range(len(path) - 1):
            edge_data = self.topology.get_edge_metrics(path[i], path[i+1])
            if edge_data:
                total_latency += edge_data.get('latency', 10.0)

        # Normalize latency (target 85ms from paper)
        latency_score = np.exp(-total_latency / 85.0)

        # Reliability score: product of link reliabilities
        reliability_score = 1.0
        for i in range(len(path) - 1):
            edge_data = self.topology.get_edge_metrics(path[i], path[i+1])
            if edge_data:
                reliability = edge_data.get('reliability', 0.99)
                reliability_score *= reliability

        # Composite score
        score = 0.4 * security_score + 0.3 * latency_score + 0.3 * reliability_score

        return score

    def route_packet(self, packet: Dict, anomaly_scores: Dict[int, float]) -> Optional[int]:
        """
        Route a single packet using multi-path strategy.

        Args:
            packet: Packet dictionary with 'source', 'dest', 'flow_id', 'size', 'current_node'
            anomaly_scores: Current anomaly scores

        Returns:
            Next hop node ID, or None if routing fails or packet reached destination
            Note: packet['reached_dest'] is set to True when destination is reached
        """
        source = packet['source']
        dest = packet['dest']
        flow_id = packet.get('flow_id', f"{source}_{dest}")
        current_node = packet.get('current_node', source)

        # Check if we have cached routes
        route_key = (source, dest)
        if route_key not in self.routing_table:
            paths = self.compute_routes(source, dest, anomaly_scores)
            if not paths:
                self.metrics['packets_dropped'] += 1
                packet['reached_dest'] = False
                return None

        paths = self.routing_table[route_key]

        # Check if paths exist
        if not paths:
            packet['reached_dest'] = False
            return None  # No route available

        # Select path for this flow (consistent per flow)
        if flow_id not in self.active_flows:
            # New flow: select best available path
            path_index = self._select_path_for_flow(paths, anomaly_scores)
            path_index = min(path_index, len(paths) - 1)  # Ensure valid index
            self.active_flows[flow_id] = {
                'path_index': path_index,
                'path': paths[path_index],
                'packets_sent': 0,
                'bytes_sent': 0
            }

        flow_state = self.active_flows[flow_id]
        path = flow_state['path']

        # Find current position in path
        try:
            current_index = path.index(current_node)
            if current_index < len(path) - 1:
                next_hop = path[current_index + 1]

                # Update flow stats
                flow_state['packets_sent'] += 1
                flow_state['bytes_sent'] += packet.get('size', 1500)

                self.metrics['packets_forwarded'] += 1
                packet['reached_dest'] = False
                return next_hop
            else:
                # Reached destination - this is SUCCESS, not failure
                packet['reached_dest'] = True
                self.metrics['packets_delivered'] = self.metrics.get('packets_delivered', 0) + 1
                return None
        except ValueError:
            # Current node not in path - reroute
            new_paths = self.compute_routes(current_node, dest, anomaly_scores)
            if new_paths:
                flow_state['path'] = new_paths[0]
                self.metrics['reroutes'] += 1
                return new_paths[0][1] if len(new_paths[0]) > 1 else None

        self.metrics['packets_dropped'] += 1
        return None

    def _select_path_for_flow(self, paths: List[List[int]],
                             anomaly_scores: Dict[int, float]) -> int:
        """
        Select which path to use for a new flow.

        Args:
            paths: Available paths
            anomaly_scores: Current anomaly scores

        Returns:
            Path index
        """
        if not paths:
            return 0

        # Score all paths
        scores = []
        for path in paths:
            score = self._compute_path_score(path, anomaly_scores)
            scores.append(score)

        # Select path with highest score
        best_index = np.argmax(scores)
        return best_index

    def handle_link_failure(self, source: int, dest: int):
        """
        Handle link failure by invalidating affected routes.

        Args:
            source: Failed link source
            dest: Failed link destination
        """
        affected_routes = []

        # Find all routes using the failed link
        for route_key, paths in self.routing_table.items():
            for path in paths:
                for i in range(len(path) - 1):
                    if path[i] == source and path[i+1] == dest:
                        affected_routes.append(route_key)
                        break

        # Invalidate affected routes
        for route_key in affected_routes:
            del self.routing_table[route_key]

        # Update affected flows
        for flow_id, flow_state in list(self.active_flows.items()):
            path = flow_state['path']
            for i in range(len(path) - 1):
                if path[i] == source and path[i+1] == dest:
                    # Flow path failed
                    self.metrics['path_failures'] += 1
                    # Will trigger reroute on next packet
                    break

    def update_link_utilization(self, source: int, dest: int,
                               bytes_transmitted: float, time_delta: float):
        """
        Update link utilization metrics.

        Args:
            source: Link source node
            dest: Link destination node
            bytes_transmitted: Bytes sent over the link
            time_delta: Time period in seconds
        """
        edge_data = self.topology.get_edge_metrics(source, dest)
        if edge_data:
            capacity_mbps = edge_data.get('capacity_mbps', 100.0)
            capacity_bytes_per_sec = capacity_mbps * 1e6 / 8

            # Compute utilization
            bytes_per_sec = bytes_transmitted / time_delta if time_delta > 0 else 0
            utilization = bytes_per_sec / capacity_bytes_per_sec

            # Update in topology
            self.topology.graph[source][dest]['utilization'] = min(utilization, 1.0)
            self.topology.graph[source][dest]['bandwidth_available'] = \
                capacity_mbps * (1.0 - utilization)

    def get_flow_statistics(self, flow_id: str) -> Optional[Dict]:
        """Get statistics for a specific flow."""
        return self.active_flows.get(flow_id)

    def get_routing_metrics(self) -> Dict:
        """Get routing performance metrics."""
        metrics = self.metrics.copy()

        # Compute additional metrics
        total_packets = metrics['packets_forwarded'] + metrics['packets_dropped']
        if total_packets > 0:
            metrics['packet_delivery_ratio'] = \
                metrics['packets_forwarded'] / total_packets
        else:
            metrics['packet_delivery_ratio'] = 0.0

        metrics['num_active_flows'] = len(self.active_flows)
        metrics['routing_table_size'] = len(self.routing_table)

        return metrics

    def clear_stale_flows(self, current_time: float, timeout_sec: float = 60.0):
        """
        Remove flows that haven't sent packets recently.

        Args:
            current_time: Current simulation time
            timeout_sec: Flow timeout in seconds
        """
        stale_flows = []

        for flow_id, flow_state in self.active_flows.items():
            last_activity = flow_state.get('last_packet_time', 0.0)
            if current_time - last_activity > timeout_sec:
                stale_flows.append(flow_id)

        for flow_id in stale_flows:
            del self.active_flows[flow_id]

    def get_path_diversity(self, source: int, dest: int) -> float:
        """
        Compute path diversity metric for source-dest pair.

        Args:
            source: Source node
            dest: Destination node

        Returns:
            Diversity score (0-1, higher = more diverse)
        """
        route_key = (source, dest)
        if route_key not in self.routing_table:
            return 0.0

        paths = self.routing_table[route_key]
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
