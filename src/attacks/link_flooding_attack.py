"""
Link Flooding (DDoS) Attack Module

Simulates adversary flooding targeted links with bogus traffic:
- Targets high-traffic ISLs (inter-satellite links)
- Causes congestion and packet drops
- Forces routing around congested links

RMSA advantages:
1. Congestion-aware routing detects high latency
2. Q-learning learns to avoid flooded links
3. Multi-path routing distributes load

Based on:
- Coremelt attack on infrastructure links
- Link flooding attacks on backbone networks
- Crossfire attack (2013)
"""

import numpy as np
from typing import Dict, Tuple, Set, List
import networkx as nx
import hashlib


class LinkFloodingAttack:
    """
    Active link flooding (DDoS) attack targeting network links.

    Attack model:
    - Identifies high-traffic links (ISLs)
    - Floods them with bogus traffic
    - Causes congestion: increased latency + packet drops
    - Legitimate traffic must route around flooded links

    Defense evaluation:
    - SPR: forced through flooded links (shortest path unchanged)
    - RMSA: detects high latency and routes around
    """

    def __init__(self,
                 targeted_links_fraction: float = 0.15,
                 congestion_multiplier: float = 5.0,
                 drop_probability: float = 0.40,
                 latency_multiplier: float = 3.0,
                 seed: int = 42):
        """
        Initialize link flooding attack.

        Args:
            targeted_links_fraction: Fraction of high-traffic links to flood (default 15%)
            congestion_multiplier: Traffic amplification factor (default 5x)
            drop_probability: Probability of dropping packets on flooded links (default 40%)
            latency_multiplier: Latency increase factor (default 3x)
            seed: Random seed
        """
        self.targeted_links_fraction = targeted_links_fraction
        self.congestion_multiplier = congestion_multiplier
        self.drop_probability = drop_probability
        self.latency_multiplier = latency_multiplier
        self.seed = int(seed)
        self.rng = np.random.RandomState(seed)

        # Flooded links
        self.flooded_links: Set[Tuple[int, int]] = set()

        # Statistics
        self.packets_through_flooded = 0
        self.packets_dropped_by_congestion = 0
        self.total_packets = 0

    def setup(self, satellites: List[int], initial_graph: nx.Graph = None):
        """
        Identify and target high-traffic links.

        Args:
            satellites: List of satellite node IDs
            initial_graph: Initial network topology for link analysis
        """
        if initial_graph is None:
            print("[Link Flooding] WARNING: No graph provided, cannot identify high-traffic links")
            return

        # Identify ISLs (links between satellites only)
        satellite_set = set(satellites)
        isl_edges = []
        for u, v in initial_graph.edges():
            if u in satellite_set and v in satellite_set:
                isl_edges.append((u, v))

        # One canonical tuple per physical bidirectional ISL.
        isl_edges = sorted({tuple(sorted(edge)) for edge in isl_edges})
        if not isl_edges:
            print("[Link Flooding] WARNING: No ISLs found")
            return

        # Calculate edge betweenness centrality (proxy for traffic)
        try:
            betweenness = nx.edge_betweenness_centrality(initial_graph, weight='latency_ms')

            # Sort ISLs by betweenness (high betweenness = high traffic)
            isl_betweenness = [(edge, betweenness.get(edge, 0) + (betweenness.get((edge[1], edge[0]), 0) if initial_graph.is_directed() else 0)) for edge in isl_edges]
            isl_betweenness.sort(key=lambda x: (-x[1], x[0]))

            # Target top N% high-traffic ISLs
            num_targeted = int(len(isl_edges) * self.targeted_links_fraction)
            self.flooded_links = set([edge for edge, _ in isl_betweenness[:num_targeted]])

            avg_betweenness = np.mean([b for _, b in isl_betweenness[:num_targeted]]) if num_targeted else 0.0
            print(f"[Link Flooding] Flooding {len(self.flooded_links)}/{len(isl_edges)} high-traffic ISLs")
            print(f"[Link Flooding] Average betweenness: {avg_betweenness:.4f}")

        except Exception as exc:
            raise RuntimeError('Unable to construct the declared betweenness-targeted flooding scenario') from exc

    def update_topology(self, graph):
        """
        Update topology to reflect congestion on flooded links.

        Sets high latency and loss rate on flooded links.
        """
        if not self.flooded_links:
            return

        for u, v, data in graph.edges(data=True):
            # Check both directions (undirected edges)
            if (u, v) in self.flooded_links or (v, u) in self.flooded_links:
                # Congestion effects
                # Keep the operation idempotent because the simulator may
                # refresh the topology repeatedly during one run.
                original_latency = data.setdefault(
                    'uncongested_latency_ms', data.get('latency_ms', 20.0))
                data['latency_ms'] = original_latency * self.latency_multiplier
                data['loss_rate'] = self.drop_probability

                # Mark as congested for routing awareness
                data['congested'] = True

    def process_packet(self,
                       packet: Dict,
                       graph,
                       current_time: float) -> Tuple[bool, float]:
        """
        Process packet under link flooding attack (Phase 1: pre-routing).

        Returns:
            (should_drop, latency_penalty)
        """
        self.total_packets += 1

        # Phase 1 doesn't know route yet, return (False, 0)
        # Actual congestion effects are in check_route_congestion()
        return False, 0.0

    def check_route_congestion(self, route: List[int], packet_id: int = 0) -> Tuple[bool, float]:
        """
        Check if route passes through flooded links (Phase 2: post-routing).

        Args:
            route: List of node IDs in the route

        Returns:
            (should_drop, latency_penalty):
                - should_drop: True if packet dropped due to congestion
                - latency_penalty: Additional latency from congestion
        """
        if not route or len(route) < 2 or not self.flooded_links:
            return False, 0.0

        # Check each link in route
        passes_flooded = False

        for i in range(len(route) - 1):
            u, v = route[i], route[i + 1]

            if (u, v) in self.flooded_links or (v, u) in self.flooded_links:
                passes_flooded = True
                break

        if passes_flooded:
            self.packets_through_flooded += 1
            # Probabilistic drop due to congestion
            value = f'{self.seed}|{int(packet_id)}|{min(u, v)}|{max(u, v)}'.encode()
            integer = int.from_bytes(hashlib.blake2b(value, digest_size=8).digest(), 'big')
            draw = integer / float(1 << 64)
            if draw < self.drop_probability:
                self.packets_dropped_by_congestion += 1
                return True, 0.0  # Drop packet

            # The topology already carries the increased propagation delay.
            return False, 0.0

        return False, 0.0

    def get_statistics(self) -> Dict:
        """
        Get attack statistics for evaluation.

        Returns:
            Dictionary with congestion metrics
        """
        if self.total_packets == 0:
            return {
                'total_packets': 0,
                'congestion_rate': 0.0,
                'drop_rate': 0.0
            }

        return {
            'total_packets': self.total_packets,
            'packets_through_flooded': self.packets_through_flooded,
            'packets_dropped_by_congestion': self.packets_dropped_by_congestion,
            'congestion_rate': self.packets_through_flooded / self.total_packets,
            'drop_rate': self.packets_dropped_by_congestion / self.total_packets
        }
