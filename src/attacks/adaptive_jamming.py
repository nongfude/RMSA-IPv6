"""
Adaptive Jamming Attack

Jamming attack that switches target satellites over time.
This tests RMSA's learning capability vs. static methods (SPR, SMH, MPTCP).

Attack pattern:
- Divides satellites into multiple groups
- Switches jamming focus between groups at regular intervals
- RMSA can learn and adapt; static methods cannot

Based on real adversarial behaviors:
- Dynamic attack patterns to evade detection
- Resource-constrained attackers that move jamming assets
- Testing adaptive defense mechanisms
"""

import numpy as np
from typing import Dict, Tuple, Set, List


class AdaptiveJammingAttack:
    """
    Jamming attack that switches target satellites over time.

    The attack divides satellites into groups and switches which group
    to jam at regular intervals. This tests whether routing methods can
    adapt to changing attack patterns.
    """

    def __init__(self,
                 jammed_fraction: float = 0.20,
                 switch_interval_sec: float = 100.0,
                 drop_probability: float = 0.60,
                 route_drop_probability: float = 0.70,
                 latency_penalty_ms: float = 100.0,
                 seed: int = 42):
        """
        Initialize adaptive jamming attack.

        Args:
            jammed_fraction: Fraction of satellites to jam in each phase
            switch_interval_sec: Time between switching jammed satellite groups
            drop_probability: Drop rate for jammed user terminals
            route_drop_probability: Drop rate for routes through jammed satellites
            latency_penalty_ms: Latency increase for surviving packets
            seed: Random seed
        """
        self.jammed_fraction = jammed_fraction
        self.switch_interval = switch_interval_sec
        self.drop_probability = drop_probability
        self.route_drop_probability = route_drop_probability
        self.latency_penalty_ms = latency_penalty_ms
        self.rng = np.random.RandomState(seed)

        self.jammed_users: Set[int] = set()
        self.jammed_satellites: Set[int] = set()
        self.satellite_groups: List[List[int]] = []
        self.current_phase: int = 0

        # Statistics
        self.stats = {
            'packets_jammed': 0,
            'packets_total': 0,
            'phase_switches': 0
        }

    def setup(self, user_terminals: list, satellites: list = None, **kwargs):
        """
        Initialize attack with user terminals and satellites.

        Args:
            user_terminals: List of user terminal IDs
            satellites: List of satellite IDs
        """
        self.user_terminals = user_terminals
        self.satellites = satellites if satellites else []

        # Randomly select users to jam (20%)
        num_jammed_users = int(len(user_terminals) * 0.20)
        self.jammed_users = set(self.rng.choice(
            user_terminals, num_jammed_users, replace=False
        ))

        # Divide satellites into groups for adaptive switching
        if satellites and len(satellites) > 0:
            self._create_satellite_groups()
            self._update_jammed_satellites(0)  # Start with phase 0

        print(f"[Adaptive Jamming] Jamming {len(self.jammed_users)} users, "
              f"{len(self.satellite_groups)} satellite groups")

    def _create_satellite_groups(self):
        """Divide satellites into groups for adaptive jamming."""
        num_sats = len(self.satellites)

        # Create 3 groups for phase switching
        group_size = num_sats // 3

        self.satellite_groups = [
            self.satellites[0:group_size],
            self.satellites[group_size:2*group_size],
            self.satellites[2*group_size:]
        ]

        print(f"[Adaptive Jamming] Created {len(self.satellite_groups)} groups: "
              f"{[len(g) for g in self.satellite_groups]} satellites each")

    def _update_jammed_satellites(self, phase_idx: int):
        """
        Update jammed satellites based on current phase.

        Args:
            phase_idx: Current phase index (cycles through groups)
        """
        if not self.satellite_groups:
            return

        # Select group for this phase
        group_idx = phase_idx % len(self.satellite_groups)
        group = self.satellite_groups[group_idx]

        # Jam fraction of satellites in this group
        num_jammed = int(len(group) * self.jammed_fraction)
        if num_jammed > 0:
            self.jammed_satellites = set(self.rng.choice(
                group, num_jammed, replace=False
            ))
        else:
            self.jammed_satellites = set()

        print(f"  [Adaptive Jamming] Phase {phase_idx+1}: "
              f"Jamming {len(self.jammed_satellites)} satellites in Group {group_idx+1}")

    def update(self, current_time: float):
        """
        Update attack based on current simulation time.
        Switches to new satellite group if interval has passed.

        Args:
            current_time: Current simulation time in seconds
        """
        # Determine which phase we're in
        phase_idx = int(current_time // self.switch_interval)

        # Switch phase if needed
        if phase_idx != self.current_phase:
            self.current_phase = phase_idx
            self._update_jammed_satellites(phase_idx)
            self.stats['phase_switches'] += 1

    def update_topology(self, graph):
        """
        Update topology to reflect jamming effects.
        Called by simulator before each routing decision.
        """
        if not self.jammed_users and not self.jammed_satellites:
            return

        for u, v, data in graph.edges(data=True):
            if u in self.jammed_users or v in self.jammed_users:
                data['loss_rate'] = self.drop_probability
                data['latency_ms'] = data.get('latency_ms', 20.0) + self.latency_penalty_ms
            elif u in self.jammed_satellites or v in self.jammed_satellites:
                data['loss_rate'] = self.route_drop_probability
                data['latency_ms'] = data.get('latency_ms', 20.0) + self.latency_penalty_ms * 0.8

    def process_packet(self,
                       packet: Dict,
                       graph,
                       current_time: float) -> Tuple[bool, float]:
        """
        Phase 1: Check endpoint jamming.
        Called by simulator for each packet.

        Args:
            packet: Packet dictionary with 'source' and 'dest' keys
            graph: Current network topology
            current_time: Current simulation time

        Returns:
            (should_drop, latency_penalty) tuple
        """
        # Update phase based on current time
        self.update(current_time)

        self.stats['packets_total'] += 1

        source = packet.get('source')
        dest = packet.get('dest')

        # Check if user terminal is jammed
        if source in self.jammed_users or dest in self.jammed_users:
            self.stats['packets_jammed'] += 1
            if self.rng.random() < self.drop_probability:
                return True, 0.0  # Drop packet
            return False, self.latency_penalty_ms  # Add latency penalty

        return False, 0.0

    def check_route_jamming(self, route: list) -> Tuple[bool, float]:
        """
        Phase 2: Check if route passes through jammed satellites.
        Called by simulator after routing decision.

        Args:
            route: List of node IDs in the route

        Returns:
            (should_drop, latency_penalty) tuple
        """
        if not route or not self.jammed_satellites:
            return False, 0.0

        # Check if route passes through jammed satellite
        passes_jammed = any(node in self.jammed_satellites for node in route)

        if passes_jammed:
            if self.rng.random() < self.route_drop_probability:
                return True, 0.0  # Drop packet
            return False, self.latency_penalty_ms * 0.8  # Add latency penalty

        return False, 0.0

    def get_statistics(self) -> Dict:
        """
        Get attack statistics.

        Returns:
            Dictionary with attack statistics
        """
        return {
            'packets_jammed': self.stats['packets_jammed'],
            'packets_total': self.stats['packets_total'],
            'jam_rate': self.stats['packets_jammed'] / max(1, self.stats['packets_total']),
            'phase_switches': self.stats['phase_switches'],
            'current_phase': self.current_phase,
            'num_jammed_sats': len(self.jammed_satellites),
            'num_jammed_users': len(self.jammed_users)
        }
