"""
DDoS Ground Station Attack Implementation
Simulates distributed denial-of-service attacks on ground stations
"""

import numpy as np
from typing import Dict, List, Set


class DDoSGroundStationAttack:
    """
    DDoS Ground Station Attack (Type C from threat model).

    From paper:
    - 5 major ground stations targeted
    - 10 Gbps SYN flood attack
    - 15-minute duration, repeated every hour
    """

    def __init__(self, config: Dict):
        """
        Initialize DDoS attack.

        Args:
            config: Attack configuration
        """
        self.config = config

        # Attack parameters
        attack_cfg = config.get('attacks', {})
        ddos_cfg = next(
            (s for s in attack_cfg.get('scenarios', [])
             if s.get('name') == 'ground_station_ddos'),
            {}
        )

        params = ddos_cfg.get('parameters', {})
        self.num_target_stations = params.get('num_target_stations', 5)
        self.attack_rate_mbps = params.get('attack_rate_mbps', 1000.0)  # 1 Gbps
        self.num_attack_sources = params.get('num_attack_sources', 1000)

        # Attack types
        attack_types = params.get('attack_types', [])
        self.attack_type = 'syn_flood'
        for atype in attack_types:
            if atype.get('type') == 'syn_flood':
                self.syn_rate_pps = atype.get('syn_rate_pps', 10000)

        # Attack schedule
        self.episode_duration_sec = 900  # 15 minutes
        self.episode_interval_sec = 3600  # 1 hour
        self.start_time = attack_cfg.get('start_time_sec', 7200)

        # Attack state
        self.is_active = False
        self.targeted_stations = set()
        self.station_load = {}  # station_id -> current load (Mbps)

        # Statistics
        self.stats = {
            'episodes': 0,
            'total_attack_traffic_mb': 0,
            'packets_sent': 0,
            'stations_saturated': 0
        }

    def initialize(self, ground_stations: List[int]):
        """
        Initialize attack by selecting target ground stations.

        Args:
            ground_stations: List of all ground station IDs
        """
        # Select major ground stations (assume first N are major)
        num_targets = min(self.num_target_stations, len(ground_stations))
        self.targeted_stations = set(ground_stations[:num_targets])

        # Initialize load tracking
        for gs_id in ground_stations:
            self.station_load[gs_id] = 0.0

    def update(self, current_time: float, time_delta: float):
        """
        Update attack state based on current time.

        Args:
            current_time: Current simulation time
            time_delta: Time since last update
        """
        if current_time < self.start_time:
            self.is_active = False
            return

        # Check if we should be in an attack episode
        time_since_start = current_time - self.start_time
        time_in_cycle = time_since_start % self.episode_interval_sec

        # Episode active during first 15 minutes of each hour
        if time_in_cycle < self.episode_duration_sec:
            if not self.is_active:
                self._start_episode()
            self.is_active = True

            # Apply attack traffic
            self._apply_attack_traffic(time_delta)
        else:
            if self.is_active:
                self._end_episode()
            self.is_active = False

    def _start_episode(self):
        """Start a new DDoS episode."""
        self.stats['episodes'] += 1

    def _end_episode(self):
        """End current DDoS episode."""
        # Reset station loads
        for gs_id in self.targeted_stations:
            self.station_load[gs_id] = 0.0

    def _apply_attack_traffic(self, time_delta: float):
        """
        Apply attack traffic to targeted stations.

        Args:
            time_delta: Time interval in seconds
        """
        for gs_id in self.targeted_stations:
            # Add attack traffic load
            attack_traffic_mb = (self.attack_rate_mbps * time_delta) / 8  # Convert to MB
            self.station_load[gs_id] += self.attack_rate_mbps

            # Update statistics
            self.stats['total_attack_traffic_mb'] += attack_traffic_mb

            # Estimate packets sent (assume 1500 byte packets)
            packets = int((attack_traffic_mb * 1024 * 1024) / 1500)
            self.stats['packets_sent'] += packets

    def is_station_targeted(self, station_id: int) -> bool:
        """
        Check if a ground station is currently under attack.

        Args:
            station_id: Ground station ID

        Returns:
            True if station is targeted and attack is active
        """
        return self.is_active and station_id in self.targeted_stations

    def is_station_saturated(self, station_id: int, capacity_mbps: float = 10000.0) -> bool:
        """
        Check if a ground station is saturated.

        Args:
            station_id: Ground station ID
            capacity_mbps: Station capacity in Mbps

        Returns:
            True if station load exceeds capacity
        """
        if not self.is_station_targeted(station_id):
            return False

        current_load = self.station_load.get(station_id, 0.0)
        return current_load >= capacity_mbps

    def process_legitimate_traffic(self, station_id: int, packet: Dict) -> bool:
        """
        Determine if legitimate traffic can be processed at a station.

        Args:
            station_id: Ground station ID
            packet: Packet dictionary

        Returns:
            True if packet is processed, False if dropped due to saturation
        """
        if not self.is_station_targeted(station_id):
            return True

        # Check if station is saturated
        if self.is_station_saturated(station_id):
            # Drop packet with high probability
            if np.random.random() < 0.95:  # 95% drop rate under saturation
                return False

        return True

    def get_station_load(self, station_id: int) -> float:
        """
        Get current load on a ground station.

        Args:
            station_id: Ground station ID

        Returns:
            Current load in Mbps
        """
        return self.station_load.get(station_id, 0.0)

    def add_legitimate_load(self, station_id: int, load_mbps: float):
        """
        Add legitimate traffic load to a station.

        Args:
            station_id: Ground station ID
            load_mbps: Load to add in Mbps
        """
        if station_id not in self.station_load:
            self.station_load[station_id] = 0.0

        self.station_load[station_id] += load_mbps

    def get_targeted_stations(self) -> Set[int]:
        """Get set of targeted ground station IDs."""
        return self.targeted_stations.copy()

    def get_statistics(self) -> Dict:
        """Get attack statistics."""
        stats = self.stats.copy()
        stats['is_active'] = self.is_active
        stats['num_targeted_stations'] = len(self.targeted_stations)

        # Count saturated stations
        saturated = sum(
            1 for gs_id in self.targeted_stations
            if self.is_station_saturated(gs_id)
        )
        stats['currently_saturated'] = saturated

        return stats

    def reset(self):
        """Reset attack state."""
        self.is_active = False
        self.targeted_stations.clear()
        self.station_load.clear()
        self.stats = {
            'episodes': 0,
            'total_attack_traffic_mb': 0,
            'packets_sent': 0,
            'stations_saturated': 0
        }
