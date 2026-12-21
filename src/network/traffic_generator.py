"""
Traffic Generator
Simulates application traffic with Poisson arrivals
"""

import numpy as np
from typing import Dict, List, Optional
from collections import defaultdict


class TrafficGenerator:
    """
    Generates synthetic traffic for network simulation.

    Traffic model from paper Section IV-A:
    - Poisson arrivals (mean 100 Hz per user)
    - Application mix: 40% web, 35% video, 15% VoIP, 10% file transfer
    """

    def __init__(self, config: Dict, rng=None):
        """
        Initialize traffic generator.

        Args:
            config: Configuration with traffic parameters
        """
        self.config = config
        self.rng = rng if rng is not None else np.random.RandomState(config.get("random_seed", 42))
        self.packet_id_counter = 0

        # Traffic model parameters
        traffic_cfg = config.get('traffic', {})
        self.arrival_model = traffic_cfg.get('model', 'poisson')
        self.mean_rate_hz = traffic_cfg.get('mean_arrival_rate_hz', 100.0)
        self.max_active_flows = traffic_cfg.get('max_active_flows', 500)

        # Application mix
        self.applications = traffic_cfg.get('applications', [
            {'name': 'web_browsing', 'percentage': 40.0},
            {'name': 'video_streaming', 'percentage': 35.0},
            {'name': 'voip', 'percentage': 15.0},
            {'name': 'file_transfer', 'percentage': 10.0}
        ])

        # Application characteristics
        self.app_profiles = {
            'web_browsing': {
                'packet_size_mean': 800,  # bytes
                'packet_size_std': 400,
                'burst_size': 10,  # packets per burst
                'inter_burst_time': 2.0  # seconds
            },
            'video_streaming': {
                'packet_size_mean': 1400,
                'packet_size_std': 200,
                'bitrate_mbps': 2.5,  # adaptive 1-5 Mbps
                'frame_rate': 30  # fps
            },
            'voip': {
                'packet_size_mean': 160,  # G.729 codec
                'packet_size_std': 0,
                'packet_rate': 50,  # 20ms packets
                'latency_budget_ms': 150
            },
            'file_transfer': {
                'packet_size_mean': 1500,  # MTU
                'packet_size_std': 0,
                'file_size_mean': 10e6,  # 10 MB
                'file_size_std': 50e6  # Up to 100 MB
            }
        }

        # Active flows
        self.active_flows = {}
        self.flow_id_counter = 0

        # Statistics
        self.stats = {
            'packets_generated': 0,
            'bytes_generated': 0,
            'flows_created': 0,
            'flows_completed': 0
        }

    def generate_traffic(self, user_terminals: List[int],
                        destinations: List[int],
                        current_time: float,
                        time_delta: float) -> List[Dict]:
        """
        Generate traffic for a time interval.

        Args:
            user_terminals: List of active user terminal IDs
            destinations: List of possible destination IDs
            current_time: Current simulation time (seconds)
            time_delta: Time interval (seconds)

        Returns:
            List of packet dictionaries
        """
        packets = []

        # Generate new flows based on Poisson process
        for user_id in user_terminals:
            # Check if we're at flow limit
            if len(self.active_flows) >= self.max_active_flows:
                break

            # Number of new flow arrivals for this user
            if self.arrival_model == 'poisson':
                lambda_rate = self.mean_rate_hz * time_delta
                num_arrivals = self.rng.poisson(lambda_rate)
            else:
                num_arrivals = 0

            # Create new flows
            for _ in range(num_arrivals):
                if len(self.active_flows) >= self.max_active_flows:
                    break

                app_type = self._select_application()
                dest = self.rng.choice(destinations)

                flow = self._create_flow(
                    source=user_id,
                    dest=dest,
                    app_type=app_type,
                    start_time=current_time
                )

                self.active_flows[flow['flow_id']] = flow
                self.stats['flows_created'] += 1

        # Generate packets for active flows
        for flow_id, flow in list(self.active_flows.items()):
            flow_packets = self._generate_flow_packets(
                flow, current_time, time_delta
            )
            packets.extend(flow_packets)

            # Check if flow completed
            if self._is_flow_completed(flow, current_time):
                del self.active_flows[flow_id]
                self.stats['flows_completed'] += 1

        return packets

    def _select_application(self) -> str:
        """Select application type based on configured mix."""
        app_names = [app['name'] for app in self.applications]
        app_probs = [app['percentage'] / 100.0 for app in self.applications]
        return self.rng.choice(app_names, p=app_probs)

    def _create_flow(self, source: int, dest: int,
                    app_type: str, start_time: float) -> Dict:
        """
        Create a new flow.

        Args:
            source: Source user terminal ID
            dest: Destination node ID
            app_type: Application type
            start_time: Flow start time

        Returns:
            Flow dictionary
        """
        self.flow_id_counter += 1
        flow_id = f"flow_{self.flow_id_counter}"

        profile = self.app_profiles.get(app_type, {})

        flow = {
            'flow_id': flow_id,
            'source': source,
            'dest': dest,
            'app_type': app_type,
            'start_time': start_time,
            'last_packet_time': start_time,
            'packets_sent': 0,
            'bytes_sent': 0,
            'profile': profile
        }

        # Application-specific initialization
        if app_type == 'file_transfer':
            # Determine file size
            file_size = max(1000, self.rng.normal(
                profile['file_size_mean'],
                profile['file_size_std']
            ))
            flow['bytes_remaining'] = int(file_size)

        elif app_type == 'video_streaming':
            # Determine session duration (e.g., 1-10 minutes)
            flow['duration_sec'] = self.rng.uniform(60, 600)

        elif app_type == 'voip':
            # Determine call duration (e.g., 1-5 minutes)
            flow['duration_sec'] = self.rng.uniform(60, 300)

        elif app_type == 'web_browsing':
            # Number of objects to fetch
            flow['objects_remaining'] = self.rng.randint(5, 50)
            flow['next_burst_time'] = start_time

        return flow

    def _generate_flow_packets(self, flow: Dict, current_time: float,
                              time_delta: float) -> List[Dict]:
        """
        Generate packets for a specific flow.

        Args:
            flow: Flow dictionary
            current_time: Current time
            time_delta: Time interval

        Returns:
            List of packet dictionaries
        """
        packets = []
        app_type = flow['app_type']
        profile = flow['profile']

        if app_type == 'file_transfer':
            # Continuous transmission until complete
            bytes_remaining = flow.get('bytes_remaining', 0)
            if bytes_remaining > 0:
                # Transmit at maximum rate (limited by TCP/network)
                packet_size = int(profile['packet_size_mean'])
                num_packets = int(time_delta * 100)  # ~100 packets/sec

                for _ in range(num_packets):
                    if bytes_remaining <= 0:
                        break

                    size = min(packet_size, bytes_remaining)
                    packet = self._create_packet(flow, current_time, size)
                    packets.append(packet)

                    bytes_remaining -= size
                    flow['bytes_remaining'] = bytes_remaining

        elif app_type == 'video_streaming':
            # Constant bitrate streaming
            bitrate_mbps = profile['bitrate_mbps']
            bytes_per_interval = (bitrate_mbps * 1e6 / 8) * time_delta

            packet_size = int(profile['packet_size_mean'])
            num_packets = int(bytes_per_interval / packet_size)

            for _ in range(num_packets):
                packet = self._create_packet(flow, current_time, packet_size)
                packets.append(packet)

        elif app_type == 'voip':
            # Fixed rate: 50 packets/sec (20ms intervals)
            packets_per_interval = int(profile['packet_rate'] * time_delta)
            packet_size = profile['packet_size_mean']

            for _ in range(packets_per_interval):
                packet = self._create_packet(flow, current_time, packet_size)
                packet['latency_budget'] = profile['latency_budget_ms']
                packets.append(packet)

        elif app_type == 'web_browsing':
            # Bursty traffic
            if current_time >= flow.get('next_burst_time', 0):
                objects_remaining = flow.get('objects_remaining', 0)
                if objects_remaining > 0:
                    # Send burst
                    burst_size = profile['burst_size']
                    for _ in range(burst_size):
                        size = int(self.rng.normal(
                            profile['packet_size_mean'],
                            profile['packet_size_std']
                        ))
                        size = max(64, min(size, 1500))  # Realistic packet sizes

                        packet = self._create_packet(flow, current_time, size)
                        packets.append(packet)

                    # Update state
                    flow['objects_remaining'] = objects_remaining - 1
                    flow['next_burst_time'] = current_time + profile['inter_burst_time']

        # Update flow statistics
        flow['packets_sent'] += len(packets)
        flow['bytes_sent'] += sum(p['size'] for p in packets)
        if packets:
            flow['last_packet_time'] = current_time

        return packets

    def _create_packet(self, flow: Dict, timestamp: float, size: int) -> Dict:
        """
        Create a packet dictionary.

        Args:
            flow: Flow information
            timestamp: Packet generation time
            size: Packet size in bytes

        Returns:
            Packet dictionary
        """
        self.packet_id_counter += 1
        packet = {
            'packet_id': self.packet_id_counter,
            'size_bytes': int(size),
            'flow_id': flow['flow_id'],
            'source': flow['source'],
            'dest': flow['dest'],
            'current_node': flow['source'],
            'app_type': flow['app_type'],
            'size': size,
            'timestamp': timestamp,
            'delivery_time': None,
            'hops': 0,
            'dropped': False
        }

        self.stats['packets_generated'] += 1
        self.stats['bytes_generated'] += size

        return packet

    def _is_flow_completed(self, flow: Dict, current_time: float) -> bool:
        """Check if a flow has completed."""
        app_type = flow['app_type']

        if app_type == 'file_transfer':
            return flow.get('bytes_remaining', 0) <= 0

        elif app_type in ['video_streaming', 'voip']:
            duration = current_time - flow['start_time']
            return duration >= flow.get('duration_sec', 0)

        elif app_type == 'web_browsing':
            return flow.get('objects_remaining', 0) <= 0

        return False

    def get_statistics(self) -> Dict:
        """Get traffic generation statistics."""
        stats = self.stats.copy()
        stats['active_flows'] = len(self.active_flows)

        # Compute rates
        if stats['packets_generated'] > 0:
            stats['avg_packet_size'] = stats['bytes_generated'] / stats['packets_generated']
        else:
            stats['avg_packet_size'] = 0.0

        return stats

    def reset(self):
        """Reset traffic generator state."""
        self.active_flows.clear()
        self.flow_id_counter = 0
        self.stats = {
            'packets_generated': 0,
            'bytes_generated': 0,
            'flows_created': 0,
            'flows_completed': 0
        }
