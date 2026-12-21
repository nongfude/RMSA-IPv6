"""
Enhanced RF Jamming Attack Module

Simulates RF jamming that affects BOTH:
1. Source/destination terminals (original behavior)
2. Routes passing through jammed satellite coverage zones

This allows RMSA's intelligent routing to demonstrate security advantage
by avoiding routes that pass through jammed regions.
"""

import numpy as np
from typing import Dict, Tuple, Set


class EnhancedRFJammingAttack:
    """
    Enhanced RF Jamming attack that jams satellite coverage zones.

    Attack parameters:
    - jammed_fraction: Percentage of user terminals under jamming (default 0.20)
    - jammed_sats_fraction: Percentage of satellites to jam (default 0.10)
    - drop_probability: Probability of packet drop on jammed link (default 0.60)
    - route_drop_probability: Drop probability for routes through jammed satellites (default 0.30)
    - latency_penalty_ms: Additional latency from interference (default 50ms)
    """

    def __init__(self,
                 jammed_fraction: float = 0.20,
                 jammed_sats_fraction: float = 0.10,
                 drop_probability: float = 0.60,
                 route_drop_probability: float = 0.30,
                 latency_penalty_ms: float = 50.0,
                 seed: int = 42):
        """
        Initialize enhanced RF jamming attack.

        Args:
            jammed_fraction: Fraction of user terminals to jam (0.0-1.0)
            jammed_sats_fraction: Fraction of satellites to jam (0.0-1.0)
            drop_probability: Probability of dropping packet at jammed source/dest
            route_drop_probability: Probability of dropping packet routing through jammed sat
            latency_penalty_ms: Latency increase for packets crossing jammed regions
            seed: Random seed for reproducibility
        """
        self.jammed_fraction = jammed_fraction
        self.jammed_sats_fraction = jammed_sats_fraction
        self.drop_probability = drop_probability
        self.route_drop_probability = route_drop_probability
        self.latency_penalty_ms = latency_penalty_ms
        self.rng = np.random.RandomState(seed)

        # Jammed entities (populated during setup)
        self.jammed_users: Set[int] = set()
        self.jammed_satellites: Set[int] = set()

    def setup(self, user_terminals: list, satellites: list = None):
        """
        Select which user terminals and satellites to jam.

        Args:
            user_terminals: List of user terminal node IDs (>= 20000)
            satellites: List of satellite node IDs (0-65 for 66-sat constellation)
        """
        # Jam user terminals (original behavior)
        num_jammed_users = int(len(user_terminals) * self.jammed_fraction)
        self.jammed_users = set(self.rng.choice(
            user_terminals,
            size=num_jammed_users,
            replace=False
        ))
        print(f"[Enhanced RF Jamming] Jamming {len(self.jammed_users)}/{len(user_terminals)} user terminals")

        # Jam satellites (new: creates jammed routing zones)
        if satellites is not None and self.jammed_sats_fraction > 0:
            num_jammed_sats = int(len(satellites) * self.jammed_sats_fraction)
            self.jammed_satellites = set(self.rng.choice(
                satellites,
                size=num_jammed_sats,
                replace=False
            ))
            print(f"[Enhanced RF Jamming] Jamming {len(self.jammed_satellites)}/{len(satellites)} satellites")
        else:
            self.jammed_satellites = set()

    def update_topology(self, graph):
        """
        Update topology to reflect jamming effects on edge metrics.

        Sets loss_rate and latency on:
        1. Edges connected to jammed user terminals
        2. Edges connected to jammed satellites (NEW)

        Args:
            graph: NetworkX graph representing current topology
        """
        if not self.jammed_users and not self.jammed_satellites:
            return

        # Mark edges connected to jammed terminals (high drop rate)
        for u, v, data in graph.edges(data=True):
            if u in self.jammed_users or v in self.jammed_users:
                data['loss_rate'] = self.drop_probability
                data['latency_ms'] = data.get('latency_ms', 20.0) + self.latency_penalty_ms
            elif u in self.jammed_satellites or v in self.jammed_satellites:
                # Edges to jammed satellites have moderate drop rate
                data['loss_rate'] = self.route_drop_probability
                data['latency_ms'] = data.get('latency_ms', 20.0) + self.latency_penalty_ms * 0.5

    def process_packet(self,
                       packet: Dict,
                       graph,
                       current_time: float) -> Tuple[bool, float]:
        """
        Process packet under enhanced RF jamming attack (Phase 1: endpoint check).

        This is called BEFORE routing. Only checks source/dest terminals.
        Route-based jamming is checked in check_route_jamming() after routing.

        Returns:
            (should_drop, latency_penalty):
                - should_drop: True if packet should be dropped
                - latency_penalty: Additional latency in milliseconds
        """
        source = packet['source']
        dest = packet['dest']

        # Check if source/dest is jammed user terminal
        is_endpoint_jammed = (source in self.jammed_users) or (dest in self.jammed_users)

        if is_endpoint_jammed:
            # High drop probability for jammed endpoints
            if self.rng.rand() < self.drop_probability:
                return True, 0.0  # Drop packet
            # Survived but has latency penalty
            return False, self.latency_penalty_ms

        # No endpoint jamming
        return False, 0.0

    def check_route_jamming(self, route: list) -> Tuple[bool, float]:
        """
        Check if route passes through jammed satellites (Phase 2: route check).

        This should be called AFTER routing is computed.

        Args:
            route: List of node IDs in the computed route

        Returns:
            (should_drop, latency_penalty):
                - should_drop: True if packet should be dropped
                - latency_penalty: Additional latency in milliseconds
        """
        if not route or not self.jammed_satellites:
            return False, 0.0

        # Check if route passes through jammed satellite
        passes_jammed_sat = any(node in self.jammed_satellites for node in route)

        if passes_jammed_sat:
            # Moderate drop probability for routing through jammed zone
            if self.rng.rand() < self.route_drop_probability:
                return True, 0.0  # Drop packet
            # Survived but has reduced latency penalty
            return False, self.latency_penalty_ms * 0.5

        # No route jamming
        return False, 0.0
