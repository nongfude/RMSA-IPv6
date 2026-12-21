"""
Coordinated Multi-Vector Attack Module

Combines RF jamming, routing manipulation, and ground station DDoS simultaneously.
Represents sophisticated adversary with multiple attack capabilities:
- RF jammers targeting user terminals
- Routing table poisoning on satellite network
- DDoS flooding on ground infrastructure

Produces worst-case degradation by exploiting multiple vulnerabilities.
"""

import numpy as np
from typing import Dict, Tuple

from .rf_jamming import RFJammingAttack
from .routing_manipulation import RoutingManipulationAttack
from .ddos_attack import DDoSAttack


class CoordinatedAttack:
    """
    Coordinated attack combining multiple attack vectors.

    Executes all three attack types simultaneously:
    - RF jamming (20% user terminals)
    - Routing manipulation (15% routing entries)
    - Ground station DDoS (30% ground stations)

    Packet processing checks all attack modules and applies worst outcome.
    """

    def __init__(self, seed: int = 42):
        """
        Initialize coordinated attack with all sub-modules.

        Args:
            seed: Random seed for reproducibility
        """
        self.rng = np.random.RandomState(seed)

        # Initialize all attack modules with synchronized seeds
        self.rf_jamming = RFJammingAttack(
            jammed_fraction=0.20,
            drop_probability=0.60,
            latency_penalty_ms=50.0,
            seed=seed
        )

        self.routing_manipulation = RoutingManipulationAttack(
            corruption_fraction=0.15,
            blackhole_probability=0.40,
            suboptimal_latency_multiplier=2.5,
            seed=seed + 1
        )

        self.ddos_attack = DDoSAttack(
            targeted_fraction=0.30,
            congestion_multiplier=15.0,
            drop_probability=0.50,
            queuing_delay_ms=100.0,
            seed=seed + 2
        )

    def setup(self, graph, user_terminals: list, ground_stations: list):
        """
        Setup all attack modules.

        Args:
            graph: NetworkX graph representing network topology
            user_terminals: List of user terminal node IDs (>= 20000)
            ground_stations: List of ground station node IDs (10000-10049)
        """
        print("[Coordinated Attack] Launching multi-vector attack")
        self.rf_jamming.setup(user_terminals)
        self.routing_manipulation.setup(graph)
        self.ddos_attack.setup(ground_stations)

    def process_packet(self,
                       packet: Dict,
                       graph,
                       current_time: float) -> Tuple[bool, float]:
        """
        Process packet under coordinated attack.

        Applies all attack modules and returns worst outcome:
        - If any module drops packet, return drop
        - Otherwise, sum all latency penalties

        Returns:
            (should_drop, latency_penalty):
                - should_drop: True if any attack module drops packet
                - latency_penalty: Cumulative latency from all modules
        """
        # Check RF jamming
        drop_rf, latency_rf = self.rf_jamming.process_packet(packet, graph, current_time)

        # Check routing manipulation
        drop_routing, latency_routing = self.routing_manipulation.process_packet(packet, graph, current_time)

        # Check DDoS
        drop_ddos, latency_ddos = self.ddos_attack.process_packet(packet, graph, current_time)

        # If any module drops packet, drop it
        should_drop = drop_rf or drop_routing or drop_ddos

        if should_drop:
            return True, 0.0

        # Otherwise, accumulate latency penalties
        total_latency_penalty = latency_rf + latency_routing + latency_ddos

        return False, total_latency_penalty
