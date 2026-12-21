"""
Distributed Satellite DDoS Attack Module

Simulates distributed denial-of-service attack targeting multiple satellite nodes.
Unlike Link Flooding (concentrated attack on links), this attack:
- Targets multiple satellite nodes simultaneously (10-20% of constellation)
- Each attacked satellite receives excessive traffic from multiple sources
- Causes node-level congestion and packet drops
- Tests routing method's ability to detect and avoid overloaded nodes

Key difference from Link Flooding:
- Link Flooding: Floods 30% of links (edge-focused)
- Distributed DDoS: Floods 10-20% of satellite nodes (node-focused)
- DDoS is more distributed and harder to mitigate

Based on realistic LEO threats:
- Botnet attacks targeting satellite uplinks
- Multiple compromised ground terminals flooding satellites
- Coordinated attack on constellation infrastructure
"""

import numpy as np
from typing import Dict, Tuple, Set
import hashlib


class DistributedSatelliteDDoS:
    """
    Distributed DDoS attack targeting satellite nodes.

    Attack parameters:
    - targeted_satellite_fraction: Fraction of satellites under attack (default 0.15)
    - attack_intensity: Traffic multiplier on targeted satellites (default 20.0)
    - drop_probability: Packet drop probability at congested satellites (default 0.40)
    - queuing_delay_ms: Additional delay at congested nodes (default 80ms)
    """

    def __init__(self,
                 targeted_satellite_fraction: float = 0.15,
                 attack_intensity: float = 20.0,
                 drop_probability: float = 0.40,
                 queuing_delay_ms: float = 80.0,
                 seed: int = 42):
        """
        Initialize Distributed Satellite DDoS attack.

        Args:
            targeted_satellite_fraction: Fraction of satellites targeted
            attack_intensity: Attack traffic volume multiplier
            drop_probability: Packet drop probability at attacked nodes
            queuing_delay_ms: Additional queuing delay
            seed: Random seed
        """
        self.targeted_fraction = targeted_satellite_fraction
        self.attack_intensity = attack_intensity
        self.drop_probability = drop_probability
        self.queuing_delay_ms = queuing_delay_ms
        self.seed = int(seed)
        self.rng = np.random.RandomState(seed)

        # Targeted satellites (node IDs 0-N)
        self.targeted_satellites: Set[int] = set()

        # Statistics
        self.packets_dropped = 0
        self.packets_delayed = 0
        self.total_packets_processed = 0

    def setup(self, satellites: list):
        """
        Select which satellites to target.

        Args:
            satellites: List of satellite node IDs (0 to num_satellites-1)
        """
        num_targeted = int(len(satellites) * self.targeted_fraction)
        self.targeted_satellites = set(self.rng.choice(
            satellites,
            size=num_targeted,
            replace=False
        ))
        print(f"[Distributed DDoS] Targeting {len(self.targeted_satellites)}/{len(satellites)} "
              f"satellites ({self.targeted_fraction*100:.0f}%)")
        print(f"[Distributed DDoS] Attack intensity: {self.attack_intensity}x traffic, "
              f"drop probability: {self.drop_probability*100:.0f}%")

    def process_packet(self,
                       packet: Dict,
                       current_node: int,
                       current_time: float) -> Tuple[bool, float]:
        """
        Process packet at a satellite node under DDoS attack.

        Args:
            packet: Packet being processed
            current_node: Current satellite node ID
            current_time: Current simulation time

        Returns:
            (should_drop, latency_penalty):
                - should_drop: True if packet dropped due to congestion
                - latency_penalty: Additional queuing delay (ms)
        """
        self.total_packets_processed += 1

        # Check if current node is under attack
        if current_node not in self.targeted_satellites:
            return False, 0.0

        # Node is congested - probabilistic drop
        if self._packet_random(packet.get('packet_id', 0), current_node) < self.drop_probability:
            self.packets_dropped += 1
            return True, 0.0  # Drop due to buffer overflow

        # Packet survives but experiences severe queuing delay
        self.packets_delayed += 1
        return False, self.queuing_delay_ms

    def _packet_random(self, packet_id: int, node_id: int) -> float:
        """Return a method-independent draw for a packet/resource pair."""
        value = f'{self.seed}|{int(packet_id)}|{int(node_id)}'.encode()
        integer = int.from_bytes(hashlib.blake2b(value, digest_size=8).digest(), 'big')
        return integer / float(1 << 64)

    def get_statistics(self) -> Dict:
        """
        Get attack statistics.

        Returns:
            Dictionary with attack metrics
        """
        return {
            'targeted_satellites': len(self.targeted_satellites),
            'packets_dropped': self.packets_dropped,
            'packets_delayed': self.packets_delayed,
            'total_processed': self.total_packets_processed,
            'drop_rate': self.packets_dropped / max(1, self.total_packets_processed)
        }

    def reset_statistics(self):
        """Reset attack statistics."""
        self.packets_dropped = 0
        self.packets_delayed = 0
        self.total_packets_processed = 0
