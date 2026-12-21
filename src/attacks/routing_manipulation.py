"""
Routing Manipulation Attack Module

Simulates BGP-style routing table poisoning and path manipulation.
Corrupts 15% of routing entries, causing:
- Suboptimal paths (increased latency)
- Black-hole routing (packet drops)
- Route flapping and instability

Based on realistic routing attacks:
- BGP hijacking and prefix poisoning
- Zheng et al. (2021): LEO routing vulnerabilities
- Link-flooding attacks on critical ISLs
"""

import numpy as np
from typing import Dict, Tuple, Set


class RoutingManipulationAttack:
    """
    Routing manipulation attack corrupting routing tables.

    Attack parameters:
    - corruption_fraction: Percentage of routes corrupted (default 0.15)
    - blackhole_probability: Probability corrupted route causes drop (default 0.40)
    - suboptimal_latency_multiplier: Latency increase for suboptimal routes (default 2.5x)
    """

    def __init__(self,
                 corruption_fraction: float = 0.15,
                 blackhole_probability: float = 0.40,
                 suboptimal_latency_multiplier: float = 2.5,
                 seed: int = 42):
        """
        Initialize routing manipulation attack.

        Args:
            corruption_fraction: Fraction of routing entries to corrupt
            blackhole_probability: Probability corrupted route drops packet
            suboptimal_latency_multiplier: Latency multiplier for bad routes
            seed: Random seed
        """
        self.corruption_fraction = corruption_fraction
        self.blackhole_probability = blackhole_probability
        self.suboptimal_latency_multiplier = suboptimal_latency_multiplier
        self.rng = np.random.RandomState(seed)

        # Corrupted routing entries: (source, dest) pairs
        self.corrupted_routes: Set[Tuple[int, int]] = set()

    def setup(self, graph):
        """
        Select which routing entries to corrupt.

        Args:
            graph: NetworkX graph representing network topology
        """
        # Sample satellite nodes (ID < 10000)
        satellite_nodes = [n for n in graph.nodes() if n < 10000]

        if len(satellite_nodes) < 2:
            print("[Routing Manipulation] Not enough satellites to corrupt routes")
            return

        # Generate random (src, dst) pairs to corrupt
        num_corruptions = int(len(satellite_nodes) * self.corruption_fraction)

        for _ in range(num_corruptions):
            src = self.rng.choice(satellite_nodes)
            dst = self.rng.choice(satellite_nodes)
            if src != dst:
                self.corrupted_routes.add((src, dst))

        print(f"[Routing Manipulation] Corrupted {len(self.corrupted_routes)} routing entries")

    def process_packet(self,
                       packet: Dict,
                       graph,
                       current_time: float) -> Tuple[bool, float]:
        """
        Process packet under routing manipulation attack.

        Returns:
            (should_drop, latency_penalty):
                - should_drop: True if black-hole route
                - latency_penalty: Additional latency from suboptimal routing
        """
        source = packet['source']
        dest = packet['dest']

        # Check if this route is corrupted
        is_corrupted = (source, dest) in self.corrupted_routes

        if not is_corrupted:
            return False, 0.0

        # Corrupted route: may black-hole or add latency
        if self.rng.rand() < self.blackhole_probability:
            return True, 0.0  # Black-hole: drop packet

        # Suboptimal route: significant latency penalty
        # Base latency ~80ms (4 hops × 20ms), penalty ~120ms
        latency_penalty = 80.0 * (self.suboptimal_latency_multiplier - 1.0)
        return False, latency_penalty
