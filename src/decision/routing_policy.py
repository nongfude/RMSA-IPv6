"""
Routing Policy for STAR Algorithm
Implements security-aware multi-path routing decisions
"""

import numpy as np
from typing import Dict, List, Tuple, Set
import networkx as nx


class RoutingPolicy:
    """
    Security-aware routing policy based on Q-learning decisions.

    Implements Algorithm 2 from paper:
    - Multi-path selection (K=3 paths)
    - Security-aware path scoring
    - Traffic splitting based on path quality
    """

    def __init__(self, config: Dict, q_agent=None):
        """
        Initialize routing policy.

        Args:
            config: Configuration with routing parameters
            q_agent: Q-learning agent for action selection
        """
        self.config = config
        self.q_agent = q_agent

        # Multi-homing parameters
        self.K = config.get('multi_homing', {}).get('max_connections', 3)
        self.min_paths = config.get('multi_homing', {}).get('min_connections', 2)

        # Path selection criteria weights
        selection_cfg = config.get('path_selection', {})
        self.w_security = selection_cfg.get('security_weight', 0.4)
        self.w_latency = selection_cfg.get('latency_weight', 0.3)
        self.w_reliability = selection_cfg.get('reliability_weight', 0.3)

        # Traffic splitting method
        self.splitting_method = config.get('traffic_splitting', 'weighted')

        # Path quality cache
        self.path_scores = {}

    def select_paths(self, source: int, destination: int,
                    topology: nx.Graph,
                    state_features: np.ndarray,
                    anomaly_scores: Dict[int, float]) -> List[List[int]]:
        """
        Select K best paths from source to destination using STAR algorithm.

        Args:
            source: Source node ID
            destination: Destination node ID
            topology: Network topology graph
            state_features: Current state feature vector (50-dim)
            anomaly_scores: Per-node anomaly scores from perception layer

        Returns:
            List of K paths (each path is list of node IDs)
        """
        # Fast path computation: use shortest path + node-disjoint alternatives
        try:
            # Get shortest path first
            shortest = nx.shortest_path(topology, source, destination, weight='latency')
            candidate_paths = [shortest]

            # Find alternative paths by removing nodes from shortest path
            # This is much faster than enumerating all simple paths
            if self.K > 1:
                G_copy = topology.copy()
                # Remove intermediate nodes from shortest path (keep src/dest)
                for node in shortest[1:-1]:
                    if node in G_copy:
                        G_copy.remove_node(node)

                # Try to find second path in modified graph
                try:
                    second_path = nx.shortest_path(G_copy, source, destination, weight='latency')
                    if second_path != shortest:
                        candidate_paths.append(second_path)
                except (nx.NetworkXNoPath, nx.NodeNotFound):
                    pass

                # For third path, try removing edges instead of nodes
                if self.K > 2 and len(candidate_paths) >= 2:
                    G_copy2 = topology.copy()
                    # Remove edges from first two paths
                    for path in candidate_paths[:2]:
                        for i in range(len(path) - 1):
                            if G_copy2.has_edge(path[i], path[i+1]):
                                G_copy2.remove_edge(path[i], path[i+1])

                    try:
                        third_path = nx.shortest_path(G_copy2, source, destination, weight='latency')
                        if third_path not in candidate_paths:
                            candidate_paths.append(third_path)
                    except (nx.NetworkXNoPath, nx.NodeNotFound):
                        pass

        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return []

        # Score each candidate path
        path_scores = []
        for path in candidate_paths:
            score = self._score_path(path, topology, anomaly_scores)
            path_scores.append((score, path))

        # Sort by score (descending) and select top K
        path_scores.sort(key=lambda x: x[0], reverse=True)
        selected_paths = [path for score, path in path_scores[:self.K]]

        # Ensure minimum path diversity (node-disjoint preferred)
        if len(selected_paths) >= self.min_paths:
            selected_paths = self._ensure_diversity(selected_paths)

        return selected_paths

    def _score_path(self, path: List[int], topology: nx.Graph,
                   anomaly_scores: Dict[int, float]) -> float:
        """
        Compute composite score for a path.

        Score components:
        - Security: 1 - max_anomaly_score along path
        - Latency: normalized inverse latency
        - Reliability: product of link reliabilities

        Args:
            path: List of node IDs
            topology: Network graph
            anomaly_scores: Per-node anomaly scores

        Returns:
            Composite score (0-1, higher is better)
        """
        if len(path) < 2:
            return 0.0

        # === Security score ===
        # Worst anomaly score along the path
        path_anomaly_scores = [anomaly_scores.get(node, 0.0) for node in path]
        max_anomaly = max(path_anomaly_scores) if path_anomaly_scores else 0.0
        security_score = 1.0 - max_anomaly

        # === Latency score ===
        total_latency = 0.0
        for i in range(len(path) - 1):
            edge_data = topology.get_edge_data(path[i], path[i+1])
            if edge_data:
                total_latency += edge_data.get('latency', 10.0)  # ms
        # Normalize: assume target latency 85ms, exponential decay
        latency_score = np.exp(-total_latency / 85.0)

        # === Reliability score ===
        reliability_score = 1.0
        for i in range(len(path) - 1):
            edge_data = topology.get_edge_data(path[i], path[i+1])
            if edge_data:
                link_reliability = edge_data.get('reliability', 0.99)
                reliability_score *= link_reliability

        # === Path length penalty ===
        # Prefer shorter paths (fewer hops = lower attack surface)
        hop_count = len(path) - 1
        length_penalty = np.exp(-hop_count / 10.0)

        # === Composite score ===
        score = (self.w_security * security_score +
                self.w_latency * latency_score +
                self.w_reliability * reliability_score) * length_penalty

        return score

    def _ensure_diversity(self, paths: List[List[int]]) -> List[List[int]]:
        """
        Ensure path diversity by preferring node-disjoint or link-disjoint paths.

        Args:
            paths: List of candidate paths

        Returns:
            Filtered list with better diversity
        """
        if len(paths) <= 1:
            return paths

        diverse_paths = [paths[0]]  # Always include best path

        for path in paths[1:]:
            # Check node overlap with already selected paths
            path_nodes = set(path[1:-1])  # Exclude source/destination
            overlap_ratios = []

            for selected in diverse_paths:
                selected_nodes = set(selected[1:-1])
                if len(selected_nodes) > 0:
                    overlap = len(path_nodes & selected_nodes) / len(selected_nodes)
                    overlap_ratios.append(overlap)

            # Accept path if overlap is not too high
            avg_overlap = np.mean(overlap_ratios) if overlap_ratios else 0.0
            if avg_overlap < 0.5:  # Less than 50% overlap threshold
                diverse_paths.append(path)

            if len(diverse_paths) >= self.K:
                break

        return diverse_paths

    def split_traffic(self, paths: List[List[int]],
                     path_scores: List[float],
                     total_rate: float) -> Dict[int, float]:
        """
        Split traffic across multiple paths based on path quality.

        Implements Algorithm 2, line 8 from paper.

        Args:
            paths: List of selected paths
            path_scores: Quality scores for each path
            total_rate: Total traffic rate to split (Mbps)

        Returns:
            Dictionary mapping path_index -> allocated_rate
        """
        if not paths or sum(path_scores) == 0:
            return {}

        allocation = {}

        if self.splitting_method == 'weighted':
            # Weighted splitting: allocate proportional to path scores
            total_score = sum(path_scores)
            for i, score in enumerate(path_scores):
                allocation[i] = (score / total_score) * total_rate

        elif self.splitting_method == 'equal':
            # Equal splitting across all paths
            rate_per_path = total_rate / len(paths)
            for i in range(len(paths)):
                allocation[i] = rate_per_path

        elif self.splitting_method == 'primary_backup':
            # Primary path gets most traffic, others are backup
            allocation[0] = 0.7 * total_rate  # Primary
            if len(paths) > 1:
                backup_rate = 0.3 * total_rate / (len(paths) - 1)
                for i in range(1, len(paths)):
                    allocation[i] = backup_rate

        return allocation

    def update_path_cache(self, path_id: str, metrics: Dict):
        """
        Update cached path performance metrics.

        Args:
            path_id: Unique path identifier
            metrics: Performance metrics (latency, loss, etc.)
        """
        self.path_scores[path_id] = {
            'timestamp': metrics.get('timestamp', 0),
            'latency': metrics.get('latency', 0.0),
            'loss_rate': metrics.get('loss_rate', 0.0),
            'throughput': metrics.get('throughput', 0.0),
            'anomaly_score': metrics.get('anomaly_score', 0.0)
        }

    def get_path_id(self, path: List[int]) -> str:
        """Generate unique identifier for a path."""
        return '_'.join(map(str, path))

    def compute_policy_performance(self, paths: List[List[int]],
                                  actual_metrics: Dict) -> Dict:
        """
        Evaluate routing policy performance.

        Args:
            paths: Selected paths
            actual_metrics: Observed performance metrics

        Returns:
            Performance evaluation dictionary
        """
        evaluation = {
            'num_paths': len(paths),
            'path_diversity': self._compute_diversity_metric(paths),
            'aggregate_latency': actual_metrics.get('latency_mean', 0.0),
            'aggregate_loss': actual_metrics.get('packet_loss_rate', 0.0),
            'load_balance_fairness': self._compute_fairness_index(paths, actual_metrics)
        }

        return evaluation

    def _compute_diversity_metric(self, paths: List[List[int]]) -> float:
        """
        Compute path diversity metric (0-1, higher is better).

        Uses Jaccard distance: diversity = 1 - (intersection / union)
        """
        if len(paths) < 2:
            return 0.0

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

    def _compute_fairness_index(self, paths: List[List[int]],
                               metrics: Dict) -> float:
        """
        Compute Jain's fairness index for traffic allocation.

        Returns:
            Fairness index (0-1, 1 = perfectly fair)
        """
        allocations = metrics.get('path_allocations', [])
        if not allocations or len(allocations) == 0:
            return 1.0

        n = len(allocations)
        sum_x = sum(allocations)
        sum_x2 = sum(x**2 for x in allocations)

        if sum_x2 == 0:
            return 1.0

        fairness = (sum_x ** 2) / (n * sum_x2)
        return fairness
