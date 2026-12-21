"""
RF Jamming Attack Module

Simulates adversarial RF interference targeting user-satellite links.
Jams 20% of user terminals (node IDs >= 20000), causing:
- Packet drops when traversing jammed uplinks/downlinks
- Increased latency due to retransmissions and interference
- Modified edge loss_rate in topology so Q-learning can detect attack

Based on realistic jamming characteristics from:
- Humphreys et al. (2008): GPS spoofing and jamming
- Viasat KA-SAT incident (2022): 20-30% user impact
"""

import numpy as np
from typing import Dict, Tuple, Set


class RFJammingAttack:
    """
    RF Jamming attack targeting user-satellite links.

    Attack parameters:
    - jammed_fraction: Percentage of user terminals under jamming (default 0.20)
    - drop_probability: Probability of packet drop on jammed link (default 0.60)
    - latency_penalty_ms: Additional latency from interference (default 50ms)
    """

    def __init__(self,
                 jammed_fraction: float = 0.20,
                 drop_probability: float = 0.60,
                 latency_penalty_ms: float = 50.0,
                 seed: int = 42):
        """
        Initialize RF jamming attack.

        Args:
            jammed_fraction: Fraction of user terminals to jam (0.0-1.0)
            drop_probability: Probability of dropping packet on jammed link
            latency_penalty_ms: Latency increase for packets crossing jammed links
            seed: Random seed for reproducibility
        """
        self.jammed_fraction = jammed_fraction
        self.drop_probability = drop_probability
        self.latency_penalty_ms = latency_penalty_ms
        self.rng = np.random.RandomState(seed)

        # Jammed user terminals (populated during setup)
        self.jammed_users: Set[int] = set()

    def setup(self, user_terminals: list):
        """
        Select which user terminals to jam.

        Args:
            user_terminals: List of user terminal node IDs (>= 20000)
        """
        num_jammed = int(len(user_terminals) * self.jammed_fraction)
        self.jammed_users = set(self.rng.choice(
            user_terminals,
            size=num_jammed,
            replace=False
        ))
        print(f"[RF Jamming] Jamming {len(self.jammed_users)}/{len(user_terminals)} user terminals")

    def update_topology(self, graph):
        """
        Update topology to reflect jamming effects on edge metrics.
        Called after each topology update to set loss_rate on affected edges.

        Args:
            graph: NetworkX graph representing current topology
        """
        if not self.jammed_users:
            return

        # Mark all edges connected to jammed terminals with high loss rate
        for u, v, data in graph.edges(data=True):
            if u in self.jammed_users or v in self.jammed_users:
                # Set loss rate to match drop probability
                data['loss_rate'] = self.drop_probability
                # Increase latency
                data['latency_ms'] = data.get('latency_ms', 20.0) + self.latency_penalty_ms

    def process_packet(self,
                       packet: Dict,
                       graph,
                       current_time: float) -> Tuple[bool, float]:
        """
        Process packet under RF jamming attack.

        Returns:
            (should_drop, latency_penalty):
                - should_drop: True if packet should be dropped
                - latency_penalty: Additional latency in milliseconds
        """
        source = packet['source']
        dest = packet['dest']

        # Check if packet involves jammed user terminal
        is_jammed = (source in self.jammed_users) or (dest in self.jammed_users)

        if not is_jammed:
            return False, 0.0

        # Jammed link: probabilistic drop
        if self.rng.rand() < self.drop_probability:
            return True, 0.0  # Drop packet

        # Packet survives but experiences interference latency
        return False, self.latency_penalty_ms
