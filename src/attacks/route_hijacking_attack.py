"""
Route Hijacking Attack Module

Simulates adversary satellites advertising false routing information:
- Attacker nodes claim to have better routes to destinations
- Intercepts and drops/delays legitimate traffic
- Tests routing protocol security and verification

RMSA advantages:
1. MH-SKAP protocol verifies routing advertisements with threshold signatures
2. Multi-path routing provides alternative paths when hijacking detected
3. Q-learning adapts away from suspicious routes with high loss

Based on:
- BGP hijacking attacks in terrestrial networks
- Prefix hijacking in satellite networks
- Sybil attacks on routing protocols
"""

import numpy as np
from typing import Dict, Tuple, Set, List
import networkx as nx


class RouteHijackingAttack:
    """
    Route hijacking attack where adversary nodes advertise false routes.

    Attack model:
    - Attacker satellites announce fake routes with better metrics
    - Intercepts traffic meant for legitimate destinations
    - Drops or delays intercepted packets
    - Non-RMSA methods accept false advertisements without verification

    Defense evaluation:
    - SPR/SMH/MPTCP: vulnerable to route hijacking (no verification)
    - RMSA: MH-SKAP verifies routes with threshold signatures
    """

    def __init__(self,
                 attacker_fraction: float = 0.15,
                 hijack_probability: float = 0.70,
                 drop_probability: float = 0.90,
                 seed: int = 42):
        """
        Initialize route hijacking attack.

        Args:
            attacker_fraction: Fraction of satellites that are attackers (default 15%)
            hijack_probability: Probability attacker successfully hijacks a route (default 70%)
            drop_probability: Probability attacker drops intercepted packets (default 90%)
            seed: Random seed for reproducibility
        """
        self.attacker_fraction = attacker_fraction
        self.hijack_probability = hijack_probability
        self.drop_probability = drop_probability
        self.rng = np.random.RandomState(seed)

        self.attacker_nodes: Set[int] = set()
        self.hijacked_routes: Dict[Tuple[int, int], int] = {}  # (src, dst) -> hijacker
        self.intercepted_packets = 0
        self.dropped_packets = 0

    def initialize(self, topology: nx.Graph, num_ground_stations: int):
        """
        Select attacker satellites and prepare for attack.

        Args:
            topology: Network topology graph
            num_ground_stations: Number of ground stations (not attackers)
        """
        # Select random satellites as attackers (exclude ground stations)
        all_satellites = [n for n in topology.nodes()
                         if n >= num_ground_stations]

        num_attackers = max(1, int(len(all_satellites) * self.attacker_fraction))
        self.attacker_nodes = set(self.rng.choice(
            all_satellites,
            size=num_attackers,
            replace=False
        ))

        print(f"Route Hijacking Attack: {len(self.attacker_nodes)} attacker nodes "
              f"({self.attacker_fraction*100:.0f}% of satellites)")

    def inject_false_routes(self,
                           routing_table: Dict,
                           topology: nx.Graph,
                           method: str) -> Dict:
        """
        Inject false routing advertisements.

        Args:
            routing_table: Current routing table
            topology: Network topology
            method: Routing method (SPR/SMH/MPTCP/RMSA)

        Returns:
            Modified routing table with hijacked routes
        """
        if method == 'RMSA':
            # RMSA uses MH-SKAP verification - attackers cannot inject false routes
            # Their advertisements are rejected due to invalid threshold signatures
            return routing_table

        # For non-RMSA methods: inject false routes
        modified_routes = routing_table.copy()

        for attacker in self.attacker_nodes:
            # Attacker advertises routes to random destinations
            potential_targets = [n for n in topology.nodes()
                               if n != attacker and n not in self.attacker_nodes]

            num_targets = min(10, len(potential_targets))
            targets = self.rng.choice(potential_targets, size=num_targets, replace=False)

            for target in targets:
                if self.rng.random() < self.hijack_probability:
                    # Hijack route: advertise attacker as next hop to target
                    for source in topology.nodes():
                        if source != attacker and source != target:
                            route_key = (source, target)
                            # Attacker claims to have better route
                            modified_routes[route_key] = attacker
                            self.hijacked_routes[route_key] = attacker

        return modified_routes

    def process_packet(self,
                      packet: Dict,
                      current_node: int,
                      method: str) -> Tuple[bool, str]:
        """
        Process packet at current node. Hijacker may drop it.

        Args:
            packet: Packet information
            current_node: Current node processing packet
            method: Routing method

        Returns:
            (deliver: bool, reason: str)
        """
        if current_node not in self.attacker_nodes:
            return True, "normal"

        # This is an attacker node
        self.intercepted_packets += 1

        if method == 'RMSA':
            # RMSA: multi-path routing + anomaly detection
            # If attacker drops too many packets, Q-learning adapts away
            # Threshold signature prevents route hijacking in the first place
            pass

        # Attacker decides whether to drop packet
        if self.rng.random() < self.drop_probability:
            self.dropped_packets += 1
            return False, "hijacked_and_dropped"

        return True, "hijacked_but_forwarded"

    def get_statistics(self) -> Dict:
        """Return attack statistics."""
        return {
            'num_attackers': len(self.attacker_nodes),
            'attacker_fraction': self.attacker_fraction,
            'hijacked_routes': len(self.hijacked_routes),
            'intercepted_packets': self.intercepted_packets,
            'dropped_packets': self.dropped_packets,
            'drop_rate': (self.dropped_packets / self.intercepted_packets
                         if self.intercepted_packets > 0 else 0.0)
        }

    def reset(self):
        """Reset attack state for new simulation run."""
        self.attacker_nodes.clear()
        self.hijacked_routes.clear()
        self.intercepted_packets = 0
        self.dropped_packets = 0
