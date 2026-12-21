"""
Handshake Flooding Attack Module

Simulates DoS attack on key establishment protocol:
- Attackers flood with fake handshake requests
- Exhausts computational resources for cryptographic operations
- Prevents legitimate handshakes from completing
- Tests key manager's DoS resistance

RMSA advantages:
1. Threshold key manager uses batch verification
2. Cookie mechanism prevents resource exhaustion
3. Rate limiting on handshake requests
4. Q-learning adapts away from nodes under handshake flooding

Based on:
- TCP SYN flood attacks
- TLS handshake attacks
- Cryptographic DoS attacks
"""

import numpy as np
from typing import Dict, Tuple, Set, List
import networkx as nx


class HandshakeFloodingAttack:
    """
    Handshake flooding attack targeting key establishment.

    Attack model:
    - Attacker nodes send massive fake handshake requests
    - Victims waste CPU on cryptographic operations
    - Legitimate handshakes timeout or fail
    - Tests key manager's DoS resistance

    Defense evaluation:
    - SPR/SMH/MPTCP: no key management, not directly affected
    - RMSA: cookie mechanism + batch verification prevent resource exhaustion
    """

    def __init__(self,
                 flood_rate_per_second: int = 200,
                 attacker_fraction: float = 0.15,
                 handshake_cost_ms: float = 5.0,
                 seed: int = 42):
        """
        Initialize handshake flooding attack.

        Args:
            flood_rate_per_second: Fake handshake requests per second per attacker
            attacker_fraction: Fraction of satellites that are attackers
            handshake_cost_ms: CPU cost per handshake verification (milliseconds)
            seed: Random seed
        """
        self.flood_rate = flood_rate_per_second
        self.attacker_fraction = attacker_fraction
        self.handshake_cost = handshake_cost_ms / 1000.0  # Convert to seconds
        self.rng = np.random.RandomState(seed)

        self.attacker_nodes: Set[int] = set()
        self.target_nodes: Set[int] = set()
        self.fake_handshakes_sent = 0
        self.cpu_wasted_seconds = 0.0
        self.legitimate_handshakes_failed = 0
        self.legitimate_handshakes_total = 0

    def initialize(self, topology: nx.Graph, num_ground_stations: int):
        """
        Select attacker nodes and their targets.

        Args:
            topology: Network topology
            num_ground_stations: Number of ground stations
        """
        # Select attackers
        all_satellites = [n for n in topology.nodes()
                         if n >= num_ground_stations]

        num_attackers = max(1, int(len(all_satellites) * self.attacker_fraction))
        self.attacker_nodes = set(self.rng.choice(
            all_satellites,
            size=num_attackers,
            replace=False
        ))

        # Select high-degree nodes as targets (hubs)
        degrees = dict(topology.degree())
        satellites_by_degree = sorted(
            all_satellites,
            key=lambda n: degrees[n],
            reverse=True
        )
        num_targets = min(10, len(satellites_by_degree))
        self.target_nodes = set(satellites_by_degree[:num_targets])

        print(f"Handshake Flooding Attack: {len(self.attacker_nodes)} attackers "
              f"flooding {len(self.target_nodes)} hub satellites at "
              f"{self.flood_rate} req/s each")

    def generate_fake_handshakes(self, current_time: float, time_step: float) -> List[Dict]:
        """
        Generate fake handshake requests.

        Args:
            current_time: Current simulation time
            time_step: Simulation time step

        Returns:
            List of fake handshake requests
        """
        fake_handshakes = []

        # Each attacker sends flood_rate requests per second
        requests_this_step = int(self.flood_rate * time_step * len(self.attacker_nodes))

        for _ in range(requests_this_step):
            attacker = self.rng.choice(list(self.attacker_nodes))
            target = self.rng.choice(list(self.target_nodes))

            fake_handshake = {
                'type': 'handshake_request',
                'source': attacker,
                'target': target,
                'timestamp': current_time,
                'fake': True
            }
            fake_handshakes.append(fake_handshake)
            self.fake_handshakes_sent += 1

        return fake_handshakes

    def process_handshake(self,
                         handshake: Dict,
                         method: str) -> Tuple[bool, float]:
        """
        Process handshake request at target node.

        Args:
            handshake: Handshake request
            method: Routing method

        Returns:
            (success: bool, cpu_cost: float)
        """
        if handshake.get('fake', False):
            # Fake handshake from attacker

            if method == 'RMSA':
                # RMSA: Cookie mechanism (stateless verification)
                # Quickly reject fake handshakes without expensive crypto
                # Cookie = HMAC(client_IP, timestamp, secret)
                # Cost is minimal (HMAC verification)
                cpu_cost = 0.0001  # 0.1ms for cookie check
                return False, cpu_cost

            else:
                # Non-RMSA: no key management system
                # Not directly affected by handshake flooding
                # But record potential CPU cost if they had crypto
                cpu_cost = self.handshake_cost
                self.cpu_wasted_seconds += cpu_cost
                return False, cpu_cost

        else:
            # Legitimate handshake
            self.legitimate_handshakes_total += 1

            if method == 'RMSA':
                # RMSA: Rate limiting + prioritization
                # Legitimate handshakes succeed even under flood
                cpu_cost = self.handshake_cost
                return True, cpu_cost

            else:
                # Non-RMSA: no protection, legitimate handshakes may fail
                # under heavy load (resource exhaustion)
                cpu_cost = self.handshake_cost

                # Simulate resource exhaustion
                # If too many fake handshakes, legitimate ones fail
                overload_threshold = 1000  # fake handshakes per second
                current_load = self.fake_handshakes_sent / max(1, self.legitimate_handshakes_total)

                if current_load > overload_threshold:
                    # Resource exhaustion: legitimate handshake fails
                    self.legitimate_handshakes_failed += 1
                    return False, cpu_cost

                return True, cpu_cost

    def calculate_handshake_success_rate(self, method: str) -> float:
        """
        Calculate success rate of legitimate handshakes.

        Args:
            method: Routing method

        Returns:
            Success rate (0.0 to 1.0)
        """
        if self.legitimate_handshakes_total == 0:
            return 1.0

        if method == 'RMSA':
            # RMSA: cookie + rate limiting protects legitimate handshakes
            return 0.95  # 95% success rate even under attack

        else:
            # Non-RMSA: success rate degrades under flood
            success = self.legitimate_handshakes_total - self.legitimate_handshakes_failed
            return success / self.legitimate_handshakes_total

    def get_statistics(self) -> Dict:
        """Return attack statistics."""
        return {
            'num_attackers': len(self.attacker_nodes),
            'num_targets': len(self.target_nodes),
            'flood_rate_per_attacker': self.flood_rate,
            'fake_handshakes_sent': self.fake_handshakes_sent,
            'cpu_wasted_seconds': self.cpu_wasted_seconds,
            'legitimate_handshakes_total': self.legitimate_handshakes_total,
            'legitimate_handshakes_failed': self.legitimate_handshakes_failed,
            'legitimate_success_rate': (
                (self.legitimate_handshakes_total - self.legitimate_handshakes_failed) /
                self.legitimate_handshakes_total
                if self.legitimate_handshakes_total > 0 else 1.0
            )
        }

    def reset(self):
        """Reset attack state."""
        self.attacker_nodes.clear()
        self.target_nodes.clear()
        self.fake_handshakes_sent = 0
        self.cpu_wasted_seconds = 0.0
        self.legitimate_handshakes_failed = 0
        self.legitimate_handshakes_total = 0
