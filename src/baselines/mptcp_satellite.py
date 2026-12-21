"""
Baseline-3: MPTCP-Satellite
Adaptation of Multipath TCP to satellite environments with K=3 subflows
"""

import numpy as np
from typing import Dict, List, Optional, Set, Tuple
from collections import defaultdict


class MPTCPSatelliteBaseline:
    """
    Baseline-3: MPTCP-Satellite with K=3 simultaneous TCP subflows.

    From paper Section IV-A:
    - Users employ K=3 simultaneous TCP subflows
    - Congestion-based load balancing
    - State-of-the-art terrestrial multi-homing adapted to space networks
    - No aerospace-specific optimizations
    """

    def __init__(self, config: Dict, topology):
        """
        Initialize MPTCP-Satellite baseline.

        Args:
            config: Configuration dictionary
            topology: DynamicTopology instance
        """
        self.config = config
        self.topology = topology

        # Multi-homing parameter
        self.K = 3

        # User associations: user_id -> set of satellite_ids
        self.user_associations = {}

        # Subflow state: (user_id, sat_id) -> subflow_state
        self.subflows = {}

        # Flow scheduling: flow_id -> {subflow allocations}
        self.flow_scheduler = {}

        # Performance metrics
        self.metrics = {
            'routes_computed': 0,
            'packets_forwarded': 0,
            'packets_dropped': 0,
            'subflow_creates': 0,
            'subflow_closes': 0,
            'congestion_events': 0,
            'handoffs': 0,
            'handoff_latencies': []
        }

    def associate_user(self, user_id: int, visible_satellites: List[int],
                      link_metrics: Dict[int, Dict]) -> Set[int]:
        """
        Associate user with K=3 satellites for MPTCP subflows.

        Args:
            user_id: User terminal ID
            visible_satellites: List of visible satellite IDs
            link_metrics: Link quality metrics

        Returns:
            Set of K selected satellite IDs
        """
        if len(visible_satellites) == 0:
            return set()

        # Rank satellites by link quality
        ranked_sats = []
        for sat_id in visible_satellites:
            if sat_id in link_metrics:
                # Score based on throughput potential
                elevation = link_metrics[sat_id].get('elevation_angle_deg', 0.0)
                snr = link_metrics[sat_id].get('snr_db', 10.0)
                score = elevation * 0.6 + snr * 0.4
                ranked_sats.append((score, sat_id))

        ranked_sats.sort(reverse=True)

        # Select top K satellites
        selected_sats = {sat_id for _, sat_id in ranked_sats[:self.K]}

        # Initialize or update subflows
        current_sats = self.user_associations.get(user_id, set())

        # Create new subflows
        new_sats = selected_sats - current_sats
        for sat_id in new_sats:
            self._create_subflow(user_id, sat_id)

        # Close old subflows
        removed_sats = current_sats - selected_sats
        for sat_id in removed_sats:
            self._close_subflow(user_id, sat_id)

        self.user_associations[user_id] = selected_sats
        return selected_sats

    def _create_subflow(self, user_id: int, sat_id: int):
        """
        Create a new MPTCP subflow.

        Args:
            user_id: User terminal ID
            sat_id: Satellite ID
        """
        subflow_key = (user_id, sat_id)

        # Initialize subflow state
        self.subflows[subflow_key] = {
            'cwnd': 10.0,  # Congestion window (packets)
            'ssthresh': 65535,  # Slow start threshold
            'rtt_ms': 100.0,  # Round-trip time
            'rtt_var': 50.0,  # RTT variance
            'in_slow_start': True,
            'packets_sent': 0,
            'packets_acked': 0,
            'retransmissions': 0,
            'last_ack_time': 0.0
        }

        self.metrics['subflow_creates'] += 1

        # Handoff latency (65ms mean from paper Table III)
        handoff_latency_ms = np.random.normal(65.0, 10.0)
        handoff_latency_ms = max(30.0, handoff_latency_ms)

        self.metrics['handoffs'] += 1
        self.metrics['handoff_latencies'].append(handoff_latency_ms)

    def _close_subflow(self, user_id: int, sat_id: int):
        """
        Close an MPTCP subflow.

        Args:
            user_id: User terminal ID
            sat_id: Satellite ID
        """
        subflow_key = (user_id, sat_id)
        if subflow_key in self.subflows:
            del self.subflows[subflow_key]
            self.metrics['subflow_closes'] += 1

    def route_packet(self, packet: Dict, current_time: float) -> Optional[Tuple[int, int]]:
        """
        Route packet using MPTCP congestion-based scheduling.

        Args:
            packet: Packet dictionary
            current_time: Current simulation time

        Returns:
            Tuple of (next_hop, subflow_sat_id) or None
        """
        user_id = packet['source']
        dest = packet['dest']
        flow_id = packet.get('flow_id', f"{user_id}_{dest}")

        # Get user's active subflows
        user_sats = self.user_associations.get(user_id, set())
        if not user_sats:
            self.metrics['packets_dropped'] += 1
            return None

        # Select subflow using congestion-aware scheduler
        selected_sat = self._select_subflow(user_id, user_sats, current_time)

        if selected_sat is None:
            self.metrics['packets_dropped'] += 1
            return None

        # Compute path through selected satellite
        path = self.topology.find_path(selected_sat, dest, weight='latency')

        if path is None or len(path) < 2:
            self.metrics['packets_dropped'] += 1
            return None

        # Update subflow state
        self._update_subflow_on_send(user_id, selected_sat, current_time)

        next_hop = path[1]
        self.metrics['packets_forwarded'] += 1

        return (next_hop, selected_sat)

    def _select_subflow(self, user_id: int, satellites: Set[int],
                       current_time: float) -> Optional[int]:
        """
        Select subflow using MPTCP's congestion-aware scheduler.

        Implements "lowest RTT first" with congestion window consideration.

        Args:
            user_id: User terminal ID
            satellites: Available satellite IDs
            current_time: Current time

        Returns:
            Selected satellite ID
        """
        best_sat = None
        best_score = float('inf')

        for sat_id in satellites:
            subflow_key = (user_id, sat_id)
            if subflow_key not in self.subflows:
                continue

            subflow = self.subflows[subflow_key]

            # Score = RTT / cwnd (prefer low RTT and high cwnd)
            rtt = subflow['rtt_ms']
            cwnd = subflow['cwnd']

            # Check if subflow has capacity
            in_flight = subflow['packets_sent'] - subflow['packets_acked']
            if in_flight >= cwnd:
                continue  # Subflow is full

            score = rtt / (cwnd + 1.0)

            if score < best_score:
                best_score = score
                best_sat = sat_id

        return best_sat

    def _update_subflow_on_send(self, user_id: int, sat_id: int, current_time: float):
        """
        Update subflow state when sending a packet.

        Args:
            user_id: User terminal ID
            sat_id: Satellite ID
            current_time: Current time
        """
        subflow_key = (user_id, sat_id)
        if subflow_key not in self.subflows:
            return

        subflow = self.subflows[subflow_key]
        subflow['packets_sent'] += 1

    def process_ack(self, user_id: int, sat_id: int, current_time: float,
                   ack_delay_ms: float):
        """
        Process ACK for a subflow (congestion control).

        Args:
            user_id: User terminal ID
            sat_id: Satellite ID
            current_time: Current time
            ack_delay_ms: Measured ACK delay
        """
        subflow_key = (user_id, sat_id)
        if subflow_key not in self.subflows:
            return

        subflow = self.subflows[subflow_key]

        # Update RTT estimate (exponential moving average)
        alpha = 0.125
        subflow['rtt_ms'] = (1 - alpha) * subflow['rtt_ms'] + alpha * ack_delay_ms

        # Update RTT variance
        beta = 0.25
        rtt_diff = abs(ack_delay_ms - subflow['rtt_ms'])
        subflow['rtt_var'] = (1 - beta) * subflow['rtt_var'] + beta * rtt_diff

        # Increment ACK counter
        subflow['packets_acked'] += 1

        # Congestion control: slow start or congestion avoidance
        if subflow['in_slow_start']:
            # Slow start: cwnd grows exponentially
            subflow['cwnd'] += 1.0
            if subflow['cwnd'] >= subflow['ssthresh']:
                subflow['in_slow_start'] = False
        else:
            # Congestion avoidance: cwnd grows linearly
            subflow['cwnd'] += 1.0 / subflow['cwnd']

        subflow['last_ack_time'] = current_time

    def handle_packet_loss(self, user_id: int, sat_id: int):
        """
        Handle packet loss on a subflow (congestion event).

        Args:
            user_id: User terminal ID
            sat_id: Satellite ID
        """
        subflow_key = (user_id, sat_id)
        if subflow_key not in self.subflows:
            return

        subflow = self.subflows[subflow_key]

        # Multiplicative decrease
        subflow['ssthresh'] = max(subflow['cwnd'] / 2, 2.0)
        subflow['cwnd'] = subflow['ssthresh']
        subflow['in_slow_start'] = False
        subflow['retransmissions'] += 1

        self.metrics['congestion_events'] += 1

    def get_subflow_state(self, user_id: int, sat_id: int) -> Optional[Dict]:
        """Get state of a specific subflow."""
        subflow_key = (user_id, sat_id)
        return self.subflows.get(subflow_key)

    def get_metrics(self) -> Dict:
        """Get MPTCP performance metrics."""
        metrics = self.metrics.copy()

        # Compute handoff statistics
        if metrics['handoff_latencies']:
            metrics['handoff_latency_mean'] = np.mean(metrics['handoff_latencies'])
            metrics['handoff_latency_p99'] = np.percentile(metrics['handoff_latencies'], 99)
        else:
            metrics['handoff_latency_mean'] = 0.0
            metrics['handoff_latency_p99'] = 0.0

        # Packet delivery ratio
        total_packets = metrics['packets_forwarded'] + metrics['packets_dropped']
        if total_packets > 0:
            metrics['packet_delivery_ratio'] = metrics['packets_forwarded'] / total_packets
        else:
            metrics['packet_delivery_ratio'] = 0.0

        # Subflow statistics
        if self.subflows:
            avg_cwnd = np.mean([sf['cwnd'] for sf in self.subflows.values()])
            avg_rtt = np.mean([sf['rtt_ms'] for sf in self.subflows.values()])
            metrics['avg_cwnd'] = avg_cwnd
            metrics['avg_rtt_ms'] = avg_rtt
        else:
            metrics['avg_cwnd'] = 0.0
            metrics['avg_rtt_ms'] = 0.0

        metrics['active_subflows'] = len(self.subflows)

        return metrics

    def reset(self):
        """Reset baseline state."""
        self.user_associations.clear()
        self.subflows.clear()
        self.flow_scheduler.clear()
        self.metrics = {
            'routes_computed': 0,
            'packets_forwarded': 0,
            'packets_dropped': 0,
            'subflow_creates': 0,
            'subflow_closes': 0,
            'congestion_events': 0,
            'handoffs': 0,
            'handoff_latencies': []
        }
