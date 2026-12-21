"""
DDoS Attack Module

Simulates Distributed Denial-of-Service attack targeting ground stations.
Floods ground station links (node IDs 10000-10049) with malicious traffic, causing:
- Congestion on ground station uplinks/downlinks
- Packet drops due to buffer overflow
- Increased queuing latency

Based on realistic DDoS characteristics:
- Viasat KA-SAT incident (2022): ground infrastructure targeted
- Volumetric attacks saturating link capacity
- Typical attack: 10-50 Gbps on 1 Gbps links
"""

import numpy as np
from typing import Dict, Tuple, Set


class DDoSAttack:
    """
    DDoS attack flooding ground station links.

    Attack parameters:
    - targeted_fraction: Percentage of ground stations targeted (default 0.30)
    - congestion_multiplier: Traffic load multiplier on targeted links (default 15.0)
    - drop_probability: Probability of packet drop due to congestion (default 0.50)
    - queuing_delay_ms: Additional queuing latency (default 100ms)
    """

    def __init__(self,
                 targeted_fraction: float = 0.30,
                 congestion_multiplier: float = 15.0,
                 drop_probability: float = 0.50,
                 queuing_delay_ms: float = 100.0,
                 seed: int = 42):
        """
        Initialize DDoS attack.

        Args:
            targeted_fraction: Fraction of ground stations under attack
            congestion_multiplier: Attack traffic volume multiplier
            drop_probability: Probability of drop due to congestion
            queuing_delay_ms: Additional queuing latency
            seed: Random seed
        """
        self.targeted_fraction = targeted_fraction
        self.congestion_multiplier = congestion_multiplier
        self.drop_probability = drop_probability
        self.queuing_delay_ms = queuing_delay_ms
        self.rng = np.random.RandomState(seed)

        # Targeted ground stations (node IDs 10000-10049)
        self.targeted_ground_stations: Set[int] = set()

    def setup(self, ground_stations: list):
        """
        Select which ground stations to target.

        Args:
            ground_stations: List of ground station node IDs (10000-10049)
        """
        num_targeted = int(len(ground_stations) * self.targeted_fraction)
        self.targeted_ground_stations = set(self.rng.choice(
            ground_stations,
            size=num_targeted,
            replace=False
        ))
        print(f"[DDoS Attack] Targeting {len(self.targeted_ground_stations)}/{len(ground_stations)} ground stations")

    def process_packet(self,
                       packet: Dict,
                       graph,
                       current_time: float) -> Tuple[bool, float]:
        """
        Process packet under DDoS attack.

        Returns:
            (should_drop, latency_penalty):
                - should_drop: True if packet dropped due to congestion
                - latency_penalty: Additional queuing delay
        """
        source = packet['source']
        dest = packet['dest']

        # Check if packet traverses targeted ground station
        is_targeted = (source in self.targeted_ground_stations) or (dest in self.targeted_ground_stations)

        if not is_targeted:
            return False, 0.0

        # Congested link: probabilistic drop
        if self.rng.rand() < self.drop_probability:
            return True, 0.0  # Drop due to buffer overflow

        # Packet survives but experiences severe queuing delay
        return False, self.queuing_delay_ms
