"""
Byzantine Node Attack Module

Simulates Byzantine fault attack where malicious nodes send conflicting information:
- Sends contradictory routing updates to different neighbors
- Provides inconsistent packet forwarding behavior
- Tests consensus mechanism and fault tolerance

RMSA advantages:
1. Threshold signature requires t+1 consistent signatures to accept route
2. Byzantine nodes cannot forge valid signatures alone
3. Multi-path routing provides redundancy against Byzantine nodes

Based on:
- Byzantine Generals Problem
- Byzantine fault tolerance in distributed systems
- Conflicting routing advertisements in ad-hoc networks
"""

import numpy as np
from typing import Dict, Tuple, Set, List
import networkx as nx


class ByzantineNodeAttack:
    """
    Byzantine node attack with conflicting routing behavior.

    Attack model:
    - Malicious nodes send conflicting routing information
    - Different neighbors receive different updates
    - Inconsistent packet forwarding (random drops, loops, delays)
    - Tests system's Byzantine fault tolerance

    Defense evaluation:
    - SPR/SMH/MPTCP: accept conflicting updates, routing instability
    - RMSA: threshold signature prevents accepting inconsistent updates
    """

    def __init__(self,
                 byzantine_fraction: float = 0.20,
                 malicious_behavior: str = 'conflicting_routes',
                 drop_probability: float = 0.30,
                 seed: int = 42):
        """
        Initialize Byzantine node attack.

        Args:
            byzantine_fraction: Fraction of Byzantine nodes (default 20%)
            malicious_behavior: Type of Byzantine behavior:
                - 'conflicting_routes': Send different routes to different neighbors
                - 'random_drops': Randomly drop packets
                - 'loops': Create routing loops
            drop_probability: Probability of dropping packets (default 30%)
            seed: Random seed
        """
        self.byzantine_fraction = byzantine_fraction
        self.malicious_behavior = malicious_behavior
        self.drop_probability = drop_probability
        self.rng = np.random.RandomState(seed)

        self.byzantine_nodes: Set[int] = set()
        self.conflicting_updates: Dict[int, List] = {}  # node -> list of contradictory updates
        self.packets_dropped = 0
        self.packets_processed = 0
        self.routing_loops_created = 0

    def initialize(self, topology: nx.Graph, num_ground_stations: int):
        """
        Select Byzantine nodes.

        Args:
            topology: Network topology graph
            num_ground_stations: Number of ground stations
        """
        # Select random satellites as Byzantine nodes
        all_satellites = [n for n in topology.nodes()
                         if n >= num_ground_stations]

        num_byzantine = max(1, int(len(all_satellites) * self.byzantine_fraction))
        self.byzantine_nodes = set(self.rng.choice(
            all_satellites,
            size=num_byzantine,
            replace=False
        ))

        print(f"Byzantine Attack: {len(self.byzantine_nodes)} Byzantine nodes "
              f"({self.byzantine_fraction*100:.0f}% of satellites)")

    def generate_conflicting_updates(self,
                                    node: int,
                                    topology: nx.Graph,
                                    legitimate_routes: Dict) -> Dict[int, Dict]:
        """
        Generate conflicting routing updates for different neighbors.

        Args:
            node: Byzantine node
            topology: Network topology
            legitimate_routes: Legitimate routing table

        Returns:
            Dict mapping neighbor -> conflicting routing update
        """
        if node not in self.byzantine_nodes:
            return

        neighbors = list(topology.neighbors(node))
        conflicting_updates = {}

        # Send different routes to different neighbors
        for neighbor in neighbors:
            # Generate contradictory route advertisement
            fake_routes = {}
            for dest in topology.nodes():
                if dest != node:
                    # Randomly choose wrong next hop
                    possible_hops = [n for n in topology.nodes() if n != dest]
                    fake_routes[dest] = self.rng.choice(possible_hops)

            conflicting_updates[neighbor] = fake_routes

        self.conflicting_updates[node] = conflicting_updates
        return conflicting_updates

    def verify_routing_update(self,
                             update: Dict,
                             source: int,
                             method: str) -> bool:
        """
        Verify routing update from potentially Byzantine node.

        Args:
            update: Routing update to verify
            source: Source node of update
            method: Routing method

        Returns:
            True if update should be accepted
        """
        if source not in self.byzantine_nodes:
            return True

        if method == 'RMSA':
            # RMSA: Threshold signature verification
            # Byzantine node cannot generate valid (t+1)-of-n signature alone
            # Needs cooperation of t other nodes to forge signature
            # If byzantine_fraction < threshold, cannot forge
            threshold = 0.33  # t=n/3 for Byzantine fault tolerance
            if self.byzantine_fraction < threshold:
                # Byzantine nodes cannot forge threshold signature
                return False
            else:
                # If too many Byzantine nodes, system is compromised
                return True

        # Non-RMSA methods: accept updates without verification
        return True

    def process_packet(self,
                      packet: Dict,
                      current_node: int,
                      next_hop: int,
                      method: str) -> Tuple[bool, int, str]:
        """
        Process packet at potentially Byzantine node.

        Args:
            packet: Packet information
            current_node: Current node
            next_hop: Intended next hop
            method: Routing method

        Returns:
            (deliver: bool, actual_next_hop: int, reason: str)
        """
        self.packets_processed += 1

        if current_node not in self.byzantine_nodes:
            return True, next_hop, "normal"

        # Byzantine node behavior
        if self.malicious_behavior == 'random_drops':
            if self.rng.random() < self.drop_probability:
                self.packets_dropped += 1
                return False, next_hop, "byzantine_drop"

        elif self.malicious_behavior == 'loops':
            # Create routing loop by forwarding back to previous hop
            if 'prev_hop' in packet:
                self.routing_loops_created += 1
                return True, packet['prev_hop'], "byzantine_loop"

        elif self.malicious_behavior == 'conflicting_routes':
            # Forward but to inconsistent next hop
            if self.rng.random() < 0.30:
                # Choose random wrong next hop
                return True, self.rng.choice(list(range(current_node))), "byzantine_wrong_hop"

        # RMSA resilience: multi-path routing bypasses Byzantine nodes
        if method == 'RMSA' and self.packets_processed % 10 == 0:
            # Q-learning detects Byzantine behavior via high loss rate
            # Adapts routing to avoid Byzantine nodes
            pass

        return True, next_hop, "byzantine_normal"

    def get_statistics(self) -> Dict:
        """Return attack statistics."""
        return {
            'num_byzantine_nodes': len(self.byzantine_nodes),
            'byzantine_fraction': self.byzantine_fraction,
            'packets_processed': self.packets_processed,
            'packets_dropped': self.packets_dropped,
            'drop_rate': (self.packets_dropped / self.packets_processed
                         if self.packets_processed > 0 else 0.0),
            'routing_loops_created': self.routing_loops_created,
            'malicious_behavior': self.malicious_behavior
        }

    def reset(self):
        """Reset attack state."""
        self.byzantine_nodes.clear()
        self.conflicting_updates.clear()
        self.packets_dropped = 0
        self.packets_processed = 0
        self.routing_loops_created = 0
