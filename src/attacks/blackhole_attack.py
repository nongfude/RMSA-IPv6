"""
Blackhole Attack Module

Simulates malicious satellite nodes that silently drop all packets passing through them.
This represents compromised or malicious satellites in the constellation.

Attack characteristics:
- Malicious satellites drop 100% of packets (blackhole)
- No external signal - appears as normal satellite to routing
- Only detectable through packet loss feedback
- Tests routing method's ability to detect and avoid malicious nodes

Key security threat:
- Insider attack: compromised satellite firmware
- Supply chain attack: pre-compromised hardware
- Byzantine failure: satellite behaving maliciously

RMSA advantage:
- Q-learning detects through packet loss feedback
- Automatically lowers Q-values for malicious routes
- Gradually avoids blackhole nodes without explicit detection

Baseline methods (SPR, SMH, MPTCP):
- Cannot detect blackhole without explicit mechanism
- Continue sending traffic through malicious nodes
- High packet loss and service degradation
"""

import numpy as np
from typing import Dict, Tuple, Set, List
import hashlib


class BlackholeAttack:
    """
    Blackhole attack with malicious satellite nodes.

    Attack parameters:
    - malicious_fraction: Fraction of satellites that are malicious (default 0.05)
    - drop_probability: Probability malicious node drops packets (default 1.0 for pure blackhole)
    - detection_delay_sec: Time before detection mechanisms activate (default 30s)
    """

    def __init__(self,
                 malicious_fraction: float = 0.05,
                 drop_probability: float = 1.0,
                 detection_delay_sec: float = 30.0,
                 seed: int = 42):
        """
        Initialize Blackhole attack.

        Args:
            malicious_fraction: Fraction of satellites that are malicious
            drop_probability: Probability of dropping packets (1.0 = pure blackhole)
            detection_delay_sec: Delay before detection can occur
            seed: Random seed
        """
        self.malicious_fraction = malicious_fraction
        self.drop_probability = drop_probability
        self.detection_delay_sec = detection_delay_sec
        self.seed = int(seed)
        self.rng = np.random.RandomState(seed)

        # Malicious satellites
        self.malicious_satellites: Set[int] = set()

        # Statistics per satellite
        self.packets_received = {}  # node_id -> count
        self.packets_dropped = {}   # node_id -> count
        self.detection_time = {}    # node_id -> time when detected

        # Global stats
        self.total_packets_dropped = 0
        self.total_packets_processed = 0
        self.attack_start_time = None

    def setup(self, satellites: List[int], start_time: float = 0.0):
        """
        Select which satellites are malicious.

        Args:
            satellites: List of satellite node IDs
            start_time: Attack start time
        """
        num_malicious = int(len(satellites) * self.malicious_fraction)
        self.malicious_satellites = set(self.rng.choice(
            satellites,
            size=num_malicious,
            replace=False
        ))
        self.attack_start_time = start_time

        # Initialize statistics
        for sat_id in self.malicious_satellites:
            self.packets_received[sat_id] = 0
            self.packets_dropped[sat_id] = 0
            self.detection_time[sat_id] = None

        print(f"[Blackhole Attack] {len(self.malicious_satellites)}/{len(satellites)} "
              f"malicious satellites ({self.malicious_fraction*100:.1f}%)")
        print(f"[Blackhole Attack] Drop probability: {self.drop_probability*100:.0f}% "
              f"(Pure blackhole)" if self.drop_probability == 1.0 else
              f"(Grayhole {self.drop_probability*100:.0f}%)")

    def process_packet(self,
                       packet: Dict,
                       G,
                       current_time: float) -> Tuple[bool, float]:
        """
        Process packet at a satellite node (possibly malicious).

        Args:
            packet: Packet being processed
            G: Network topology graph
            current_time: Current simulation time

        Returns:
            (should_drop, latency_penalty):
                - should_drop: True if packet should be dropped
                - latency_penalty: Additional delay (always 0 for blackhole)
        """
        self.total_packets_processed += 1

        # Get current node from packet
        current_node = packet.get('current_node', packet.get('source'))

        # Check if current node is malicious
        if current_node not in self.malicious_satellites:
            return False, 0.0

        # Malicious node receives packet
        self.packets_received[current_node] += 1

        # Decide whether to drop (probabilistic for grayhole variant)
        if self._packet_random(packet.get('packet_id', 0), current_node) < self.drop_probability:
            self.packets_dropped[current_node] += 1
            self.total_packets_dropped += 1

            # Record detection time (first drop)
            if self.detection_time[current_node] is None:
                if current_time >= self.attack_start_time + self.detection_delay_sec:
                    self.detection_time[current_node] = current_time

            return True, 0.0  # Drop, no delay

        # Grayhole variant: some packets pass through
        return False, 0.0

    def _packet_random(self, packet_id: int, node_id: int) -> float:
        """Return a method-independent draw for a packet/resource pair."""
        value = f'{self.seed}|{int(packet_id)}|{int(node_id)}'.encode()
        integer = int.from_bytes(hashlib.blake2b(value, digest_size=8).digest(), 'big')
        return integer / float(1 << 64)

    def is_malicious(self, node_id: int) -> bool:
        """
        Check if a node is malicious.

        Args:
            node_id: Satellite node ID

        Returns:
            True if node is malicious
        """
        return node_id in self.malicious_satellites

    def get_statistics(self) -> Dict:
        """
        Get attack statistics.

        Returns:
            Dictionary with attack metrics
        """
        # Calculate per-node drop rates
        node_drop_rates = {}
        for node_id in self.malicious_satellites:
            received = self.packets_received.get(node_id, 0)
            dropped = self.packets_dropped.get(node_id, 0)
            node_drop_rates[node_id] = dropped / max(1, received)

        # Calculate detection statistics
        detected_nodes = [n for n in self.malicious_satellites
                         if self.detection_time.get(n) is not None]
        avg_detection_time = None
        if detected_nodes:
            detection_times = [self.detection_time[n] - self.attack_start_time
                             for n in detected_nodes]
            avg_detection_time = np.mean(detection_times)

        return {
            'num_malicious': len(self.malicious_satellites),
            'total_packets_dropped': self.total_packets_dropped,
            'total_packets_processed': self.total_packets_processed,
            'global_drop_rate': self.total_packets_dropped / max(1, self.total_packets_processed),
            'nodes_detected': len(detected_nodes),
            'detection_rate': len(detected_nodes) / len(self.malicious_satellites),
            'avg_detection_time_sec': avg_detection_time,
            'node_drop_rates': node_drop_rates
        }

    def reset_statistics(self):
        """Reset attack statistics."""
        for node_id in self.malicious_satellites:
            self.packets_received[node_id] = 0
            self.packets_dropped[node_id] = 0
            self.detection_time[node_id] = None
        self.total_packets_dropped = 0
        self.total_packets_processed = 0
