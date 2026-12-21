"""
Eavesdropping Attack Module

Simulates passive adversary monitoring satellite communications:
- Compromises a subset of satellites to intercept traffic
- Records packets passing through compromised nodes
- Calculates data leakage percentage

RMSA advantages:
1. Multi-path routing reduces single-path eavesdropping effectiveness
2. Threshold cryptography ensures no single node can decrypt
3. Route diversity spreads traffic across multiple paths

Based on:
- Snowden revelations (2013): Mass surveillance of satellite communications
- Chinese satellite hacking incidents (2020s)
"""

import numpy as np
from typing import Dict, Tuple, Set, List


class EavesdropAttack:
    """
    Passive eavesdropping attack on satellite communications.

    Attack model:
    - Compromises N% of satellites
    - Intercepts all packets passing through compromised nodes
    - Does NOT drop packets (passive attack)
    - Tracks what percentage of traffic is exposed

    Defense evaluation:
    - Single-path routing: high exposure (all packets via one path)
    - Multi-path routing: lower exposure (traffic split across paths)
    - Encryption: reduces impact but still leaks metadata
    """

    def __init__(self,
                 compromised_sats_fraction: float = 0.10,
                 compromised_users_fraction: float = 0.05,
                 seed: int = 42):
        """
        Initialize eavesdropping attack.

        Args:
            compromised_sats_fraction: Fraction of satellites compromised (default 10%)
            compromised_users_fraction: Fraction of user terminals compromised (default 5%)
            seed: Random seed for reproducibility
        """
        self.compromised_sats_fraction = compromised_sats_fraction
        self.compromised_users_fraction = compromised_users_fraction
        self.rng = np.random.RandomState(seed)

        # Compromised nodes
        self.compromised_satellites: Set[int] = set()
        self.compromised_users: Set[int] = set()

        # Statistics tracking
        self.total_packets = 0
        self.intercepted_packets = 0
        self.fully_exposed_packets = 0  # Packets where source/dest compromised
        self.partially_exposed_packets = 0  # Packets passing through compromised nodes

        # Per-flow tracking (for multi-path analysis)
        self.flow_exposure: Dict[Tuple[int, int], int] = {}  # (src, dst) -> exposure_count

    def setup(self, user_terminals: List[int], satellites: List[int]):
        """
        Select which nodes to compromise.

        Args:
            user_terminals: List of user terminal node IDs
            satellites: List of satellite node IDs
        """
        # Compromise satellites
        num_compromised_sats = int(len(satellites) * self.compromised_sats_fraction)
        self.compromised_satellites = set(self.rng.choice(
            satellites,
            size=num_compromised_sats,
            replace=False
        ))

        # Compromise user terminals
        num_compromised_users = int(len(user_terminals) * self.compromised_users_fraction)
        self.compromised_users = set(self.rng.choice(
            user_terminals,
            size=num_compromised_users,
            replace=False
        ))

        print(f"[Eavesdrop Attack] Compromised {len(self.compromised_satellites)}/{len(satellites)} satellites")
        print(f"[Eavesdrop Attack] Compromised {len(self.compromised_users)}/{len(user_terminals)} user terminals")

    def update_topology(self, graph):
        """
        Eavesdropping is passive - no topology changes.
        But we mark compromised edges for routing awareness.
        """
        if not self.compromised_satellites and not self.compromised_users:
            return

        # Mark compromised edges with a security risk indicator
        # RMSA's anomaly detection can potentially detect this
        for u, v, data in graph.edges(data=True):
            if u in self.compromised_satellites or v in self.compromised_satellites:
                # Set a subtle indicator that security-aware routing might detect
                data['security_risk'] = 0.5
            if u in self.compromised_users or v in self.compromised_users:
                data['security_risk'] = 0.8

    def process_packet(self,
                       packet: Dict,
                       graph,
                       current_time: float) -> Tuple[bool, float]:
        """
        Process packet under eavesdropping attack.

        Passive attack: never drops packets, only monitors.

        Returns:
            (should_drop, latency_penalty) - always (False, 0.0) for passive attack
        """
        self.total_packets += 1

        source = packet['source']
        dest = packet['dest']
        flow_key = (source, dest)

        # Check if source or destination is compromised
        endpoint_compromised = (source in self.compromised_users) or (dest in self.compromised_users)

        if endpoint_compromised:
            self.fully_exposed_packets += 1
            self.intercepted_packets += 1
            self.flow_exposure[flow_key] = self.flow_exposure.get(flow_key, 0) + 1

        # Passive attack: never drop packets
        return False, 0.0

    def check_route_exposure(self, route: List[int]) -> Tuple[bool, float]:
        """
        Check if route passes through compromised satellites.

        Called after routing is computed.

        Args:
            route: List of node IDs in the route

        Returns:
            (is_exposed, exposure_score):
                - is_exposed: True if route passes through compromised node
                - exposure_score: Fraction of route nodes that are compromised
        """
        if not route or not self.compromised_satellites:
            return False, 0.0

        # Count compromised nodes in route
        compromised_count = sum(1 for node in route if node in self.compromised_satellites)

        if compromised_count > 0:
            self.intercepted_packets += 1
            self.partially_exposed_packets += 1

            exposure_score = compromised_count / len(route)
            return True, exposure_score

        return False, 0.0

    def get_statistics(self) -> Dict:
        """
        Get attack statistics for evaluation.

        Returns:
            Dictionary with exposure metrics
        """
        if self.total_packets == 0:
            return {
                'total_packets': 0,
                'interception_rate': 0.0,
                'full_exposure_rate': 0.0,
                'partial_exposure_rate': 0.0,
                'unique_flows_exposed': 0
            }

        return {
            'total_packets': self.total_packets,
            'intercepted_packets': self.intercepted_packets,
            'interception_rate': self.intercepted_packets / self.total_packets,
            'full_exposure_rate': self.fully_exposed_packets / self.total_packets,
            'partial_exposure_rate': self.partially_exposed_packets / self.total_packets,
            'unique_flows_exposed': len(self.flow_exposure),
            'avg_exposure_per_flow': np.mean(list(self.flow_exposure.values())) if self.flow_exposure else 0.0
        }
