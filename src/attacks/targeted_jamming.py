"""
Targeted Satellite Jamming Attack

More realistic than uniform random jamming:
- Attacker targets HIGH-TRAFFIC satellites (hubs)
- Creates bottlenecks in the network topology
- Forces SPR to use congested/jammed paths
- RMSA can intelligently route around targeted hubs

This reflects real attack scenarios where adversaries:
1. Identify critical infrastructure nodes
2. Target chokepoints to maximize impact
3. Create network partitions

Based on real incidents:
- Viasat KA-SAT attack (2022): Targeted ground stations
- GPS jamming: Targets high-value regions
"""

import numpy as np
from typing import Dict, Tuple, Set
import networkx as nx


class TargetedSatelliteJamming:
    """
    Intelligent attack that targets high-degree satellites (network hubs).

    Attack strategy:
    1. Identify satellites with highest connectivity (degree centrality)
    2. Jam top N% of high-connectivity satellites
    3. Higher drop rate than random jamming (focused attack)

    This creates bottlenecks that SPR cannot avoid, but RMSA can route around.
    """

    def __init__(self,
                 jammed_fraction: float = 0.20,
                 targeted_sats_fraction: float = 0.15,
                 drop_probability: float = 0.60,
                 route_drop_probability: float = 0.70,
                 latency_penalty_ms: float = 100.0,
                 seed: int = 42):
        """
        Initialize targeted jamming attack.

        Args:
            jammed_fraction: Fraction of user terminals to jam
            targeted_sats_fraction: Fraction of HIGH-DEGREE satellites to jam
            drop_probability: Drop rate for jammed user terminals
            route_drop_probability: Drop rate for routes through targeted satellites
            latency_penalty_ms: Latency increase
            seed: Random seed
        """
        self.jammed_fraction = jammed_fraction
        self.targeted_sats_fraction = targeted_sats_fraction
        self.drop_probability = drop_probability
        self.route_drop_probability = route_drop_probability
        self.latency_penalty_ms = latency_penalty_ms
        self.rng = np.random.RandomState(seed)

        self.jammed_users: Set[int] = set()
        self.jammed_satellites: Set[int] = set()

    def setup(self, user_terminals: list, satellites: list = None,
              initial_graph: nx.Graph = None):
        """
        Select which entities to jam using intelligent targeting.

        Args:
            user_terminals: List of user terminal IDs
            satellites: List of satellite IDs
            initial_graph: Initial network topology for centrality analysis
        """
        # Jam user terminals (random, as before)
        num_jammed_users = int(len(user_terminals) * self.jammed_fraction)
        self.jammed_users = set(self.rng.choice(
            user_terminals,
            size=num_jammed_users,
            replace=False
        ))
        print(f"[Targeted Jamming] Jamming {len(self.jammed_users)}/{len(user_terminals)} user terminals")

        # Intelligently target high-degree satellites
        if satellites is not None and self.targeted_sats_fraction > 0:
            if initial_graph is not None:
                # Compute degree centrality for satellites
                sat_degrees = {}
                for sat in satellites:
                    if initial_graph.has_node(sat):
                        sat_degrees[sat] = initial_graph.degree(sat)
                    else:
                        sat_degrees[sat] = 0

                # Sort by degree (descending) and jam top N%
                sorted_sats = sorted(sat_degrees.items(), key=lambda x: x[1], reverse=True)
                num_jammed_sats = int(len(satellites) * self.targeted_sats_fraction)

                # Target high-degree satellites (network hubs)
                self.jammed_satellites = set([sat for sat, degree in sorted_sats[:num_jammed_sats]])

                avg_degree = np.mean([degree for sat, degree in sorted_sats[:num_jammed_sats]])
                print(f"[Targeted Jamming] Jamming top {num_jammed_sats}/{len(satellites)} satellites")
                print(f"[Targeted Jamming] Average degree of targeted sats: {avg_degree:.1f}")
            else:
                # Fallback to random if no graph available
                num_jammed_sats = int(len(satellites) * self.targeted_sats_fraction)
                self.jammed_satellites = set(self.rng.choice(
                    satellites,
                    size=num_jammed_sats,
                    replace=False
                ))
                print(f"[Targeted Jamming] Jamming {num_jammed_sats}/{len(satellites)} satellites (random)")
        else:
            self.jammed_satellites = set()

    def update_topology(self, graph):
        """Update topology to reflect jamming effects."""
        if not self.jammed_users and not self.jammed_satellites:
            return

        for u, v, data in graph.edges(data=True):
            if u in self.jammed_users or v in self.jammed_users:
                data['loss_rate'] = self.drop_probability
                data['latency_ms'] = data.get('latency_ms', 20.0) + self.latency_penalty_ms
            elif u in self.jammed_satellites or v in self.jammed_satellites:
                # Higher drop rate for targeted satellites (they're hubs)
                data['loss_rate'] = self.route_drop_probability
                data['latency_ms'] = data.get('latency_ms', 20.0) + self.latency_penalty_ms * 0.8

    def process_packet(self,
                       packet: Dict,
                       graph,
                       current_time: float) -> Tuple[bool, float]:
        """Phase 1: Check endpoint jamming."""
        source = packet['source']
        dest = packet['dest']

        is_endpoint_jammed = (source in self.jammed_users) or (dest in self.jammed_users)

        if is_endpoint_jammed:
            if self.rng.rand() < self.drop_probability:
                return True, 0.0
            return False, self.latency_penalty_ms

        return False, 0.0

    def check_route_jamming(self, route: list) -> Tuple[bool, float]:
        """Phase 2: Check if route passes through targeted high-degree satellites."""
        if not route or not self.jammed_satellites:
            return False, 0.0

        passes_jammed_sat = any(node in self.jammed_satellites for node in route)

        if passes_jammed_sat:
            # Higher drop probability for targeted satellites
            if self.rng.rand() < self.route_drop_probability:
                return True, 0.0
            return False, self.latency_penalty_ms * 0.8

        return False, 0.0
