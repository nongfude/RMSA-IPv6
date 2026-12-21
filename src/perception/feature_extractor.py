"""
Feature Extraction Module

Extracts 50-dimensional feature vectors from network traffic for anomaly detection:
- 15 traffic features (packet/byte rates, flow characteristics)
- 15 network features (RTT, loss, jitter, throughput, queue)
- 10 link quality features (signal strength, SNR, BER, Doppler)
- 10 routing features (hop count, path length, flapping, convergence)
"""

import numpy as np
from typing import Dict, List, Optional, Tuple
from collections import deque
import time
import logging

logger = logging.getLogger(__name__)


class FeatureExtractor:
    """
    Extracts features from network traffic for anomaly detection.

    Maintains sliding windows of observations and computes statistical
    features over different time scales.
    """

    def __init__(
        self,
        traffic_window_sec: float = 10.0,
        network_window_sec: float = 60.0,
        link_window_sec: float = 30.0,
        routing_window_sec: float = 60.0,
    ):
        """
        Initialize feature extractor.

        Args:
            traffic_window_sec: Window size for traffic features
            network_window_sec: Window size for network features
            link_window_sec: Window size for link quality features
            routing_window_sec: Window size for routing features
        """
        self.traffic_window_sec = traffic_window_sec
        self.network_window_sec = network_window_sec
        self.link_window_sec = link_window_sec
        self.routing_window_sec = routing_window_sec

        # Sliding windows for different feature types
        self.traffic_observations: deque = deque()
        self.network_observations: deque = deque()
        self.link_observations: deque = deque()
        self.routing_observations: deque = deque()

        logger.info("Initialized FeatureExtractor")

    def extract_traffic_features(
        self, observations: List[Dict]
    ) -> np.ndarray:
        """
        Extract 15 traffic features from packet observations.

        Features:
        1. Packet rate (mean)
        2. Packet rate (variance)
        3. Byte rate (mean)
        4. Byte rate (variance)
        5. Packet size (mean)
        6. Packet size (std)
        7. Flow count (mean)
        8. Flow duration (mean)
        9. Flow interarrival time (mean)
        10. Flow interarrival time (std)
        11. SYN packet count
        12. FIN packet count
        13. RST packet count
        14. Retransmission rate
        15. Out-of-order rate

        Args:
            observations: List of traffic observation dicts

        Returns:
            15-dimensional feature vector
        """
        if not observations:
            return np.zeros(15)

        features = np.zeros(15)

        # Extract time series
        packet_counts = [obs.get("packet_count", 0) for obs in observations]
        byte_counts = [obs.get("byte_count", 0) for obs in observations]
        packet_sizes = [
            obs.get("packet_size", 0) for obs in observations if obs.get("packet_size", 0) > 0
        ]
        flow_counts = [obs.get("flow_count", 0) for obs in observations]
        flow_durations = [obs.get("flow_duration", 0) for obs in observations]
        flow_interarrivals = [
            obs.get("flow_interarrival", 0) for obs in observations
        ]

        # 1-2: Packet rate statistics
        if packet_counts:
            features[0] = np.mean(packet_counts)
            features[1] = np.var(packet_counts)

        # 3-4: Byte rate statistics
        if byte_counts:
            features[2] = np.mean(byte_counts)
            features[3] = np.var(byte_counts)

        # 5-6: Packet size statistics
        if packet_sizes:
            features[4] = np.mean(packet_sizes)
            features[5] = np.std(packet_sizes)

        # 7: Flow count
        if flow_counts:
            features[6] = np.mean(flow_counts)

        # 8: Flow duration
        if flow_durations:
            features[7] = np.mean(flow_durations)

        # 9-10: Flow interarrival statistics
        if flow_interarrivals:
            features[8] = np.mean(flow_interarrivals)
            features[9] = np.std(flow_interarrivals)

        # 11-13: TCP control packet counts
        features[10] = sum(obs.get("syn_count", 0) for obs in observations)
        features[11] = sum(obs.get("fin_count", 0) for obs in observations)
        features[12] = sum(obs.get("rst_count", 0) for obs in observations)

        # 14: Retransmission rate
        total_packets = sum(packet_counts)
        total_retransmissions = sum(
            obs.get("retransmission_count", 0) for obs in observations
        )
        features[13] = (
            total_retransmissions / total_packets if total_packets > 0 else 0.0
        )

        # 15: Out-of-order rate
        total_out_of_order = sum(
            obs.get("out_of_order_count", 0) for obs in observations
        )
        features[14] = (
            total_out_of_order / total_packets if total_packets > 0 else 0.0
        )

        return features

    def extract_network_features(
        self, observations: List[Dict]
    ) -> np.ndarray:
        """
        Extract 15 network features from connectivity observations.

        Features:
        1. RTT (mean)
        2. RTT (variance)
        3. RTT (95th percentile)
        4. Packet loss rate
        5. Jitter (mean)
        6. Jitter (std)
        7. Throughput (mean)
        8. Throughput (variance)
        9. Queue length (mean)
        10. Queue length (max)
        11. Link utilization
        12. Congestion window (mean)
        13. Number of active connections
        14. Handoff rate
        15. Route change rate

        Args:
            observations: List of network observation dicts

        Returns:
            15-dimensional feature vector
        """
        if not observations:
            return np.zeros(15)

        features = np.zeros(15)

        # Extract time series
        rtts = [
            obs.get("rtt", 0) for obs in observations if obs.get("rtt", 0) > 0
        ]
        packet_loss = [obs.get("packet_loss", 0) for obs in observations]
        jitters = [
            obs.get("jitter", 0) for obs in observations if obs.get("jitter", 0) > 0
        ]
        throughputs = [obs.get("throughput", 0) for obs in observations]
        queue_lengths = [obs.get("queue_length", 0) for obs in observations]
        utilizations = [obs.get("link_utilization", 0) for obs in observations]
        cwnd = [obs.get("congestion_window", 0) for obs in observations]

        # 1-3: RTT statistics
        if rtts:
            features[0] = np.mean(rtts)
            features[1] = np.var(rtts)
            features[2] = np.percentile(rtts, 95)

        # 4: Packet loss rate
        if packet_loss:
            features[3] = np.mean(packet_loss)

        # 5-6: Jitter statistics
        if jitters:
            features[4] = np.mean(jitters)
            features[5] = np.std(jitters)

        # 7-8: Throughput statistics
        if throughputs:
            features[6] = np.mean(throughputs)
            features[7] = np.var(throughputs)

        # 9-10: Queue statistics
        if queue_lengths:
            features[8] = np.mean(queue_lengths)
            features[9] = np.max(queue_lengths)

        # 11: Link utilization
        if utilizations:
            features[10] = np.mean(utilizations)

        # 12: Congestion window
        if cwnd:
            features[11] = np.mean(cwnd)

        # 13: Active connections
        features[12] = np.mean(
            [obs.get("num_active_connections", 0) for obs in observations]
        )

        # 14: Handoff rate
        total_handoffs = sum(obs.get("handoff_count", 0) for obs in observations)
        features[13] = total_handoffs / len(observations) if observations else 0.0

        # 15: Route change rate
        total_route_changes = sum(
            obs.get("route_change_count", 0) for obs in observations
        )
        features[14] = (
            total_route_changes / len(observations) if observations else 0.0
        )

        return features

    def extract_link_quality_features(
        self, observations: List[Dict]
    ) -> np.ndarray:
        """
        Extract 10 link quality features from physical layer observations.

        Features:
        1. Signal strength (mean dBm)
        2. Signal strength (std)
        3. SNR (mean dB)
        4. SNR (std)
        5. Bit error rate
        6. Doppler shift (Hz)
        7. Elevation angle (degrees)
        8. Visibility time remaining (sec)
        9. Number of visible satellites
        10. Link stability score

        Args:
            observations: List of link quality observation dicts

        Returns:
            10-dimensional feature vector
        """
        if not observations:
            return np.zeros(10)

        features = np.zeros(10)

        # Extract time series
        signal_strengths = [obs.get("signal_strength_dbm", -120) for obs in observations]
        snrs = [obs.get("snr_db", 0) for obs in observations]
        bers = [obs.get("bit_error_rate", 0) for obs in observations]
        dopplers = [obs.get("doppler_shift_hz", 0) for obs in observations]
        elevations = [obs.get("elevation_deg", 0) for obs in observations]
        visibility_times = [
            obs.get("visibility_remaining_sec", 0) for obs in observations
        ]

        # 1-2: Signal strength statistics
        features[0] = np.mean(signal_strengths)
        features[1] = np.std(signal_strengths)

        # 3-4: SNR statistics
        features[2] = np.mean(snrs)
        features[3] = np.std(snrs)

        # 5: Bit error rate
        features[4] = np.mean(bers)

        # 6: Doppler shift
        features[5] = np.mean(np.abs(dopplers))

        # 7: Elevation angle
        features[6] = np.mean(elevations)

        # 8: Visibility time remaining
        features[7] = np.mean(visibility_times)

        # 9: Number of visible satellites
        features[8] = np.mean(
            [obs.get("num_visible_satellites", 0) for obs in observations]
        )

        # 10: Link stability score (composite metric)
        # Higher is better: combines signal strength, SNR, and visibility
        if signal_strengths and snrs and visibility_times:
            normalized_signal = (np.mean(signal_strengths) + 120) / 50  # [-120, -70] -> [0, 1]
            normalized_snr = np.clip(np.mean(snrs) / 30, 0, 1)  # [0, 30+] -> [0, 1]
            normalized_visibility = np.clip(np.mean(visibility_times) / 600, 0, 1)  # [0, 10min] -> [0, 1]
            features[9] = (normalized_signal + normalized_snr + normalized_visibility) / 3

        return features

    def extract_routing_features(
        self, observations: List[Dict]
    ) -> np.ndarray:
        """
        Extract 10 routing features from routing protocol observations.

        Features:
        1. Hop count (mean)
        2. Hop count (variance)
        3. Path length in km (mean)
        4. Path length in km (variance)
        5. Route flap rate
        6. Routing convergence time (sec)
        7. Number of routing updates
        8. Blackhole detection count
        9. Routing loop detection count
        10. Next-hop change count

        Args:
            observations: List of routing observation dicts

        Returns:
            10-dimensional feature vector
        """
        if not observations:
            return np.zeros(10)

        features = np.zeros(10)

        # Extract time series
        hop_counts = [obs.get("hop_count", 0) for obs in observations]
        path_lengths = [obs.get("path_length_km", 0) for obs in observations]

        # 1-2: Hop count statistics
        if hop_counts:
            features[0] = np.mean(hop_counts)
            features[1] = np.var(hop_counts)

        # 3-4: Path length statistics
        if path_lengths:
            features[2] = np.mean(path_lengths)
            features[3] = np.var(path_lengths)

        # 5: Route flap rate (rapid route changes)
        route_changes = sum(
            obs.get("route_changed", 0) for obs in observations
        )
        features[4] = route_changes / len(observations) if observations else 0.0

        # 6: Routing convergence time
        convergence_times = [
            obs.get("convergence_time_sec", 0)
            for obs in observations
            if obs.get("convergence_time_sec", 0) > 0
        ]
        features[5] = np.mean(convergence_times) if convergence_times else 0.0

        # 7: Number of routing updates
        features[6] = sum(obs.get("routing_update_count", 0) for obs in observations)

        # 8: Blackhole detection count
        features[7] = sum(obs.get("blackhole_detected", 0) for obs in observations)

        # 9: Routing loop detection count
        features[8] = sum(obs.get("loop_detected", 0) for obs in observations)

        # 10: Next-hop change count
        features[9] = sum(obs.get("next_hop_changed", 0) for obs in observations)

        return features

    def extract_features(self, observations: Dict[str, List[Dict]]) -> np.ndarray:
        """
        Extract complete 50-dimensional feature vector.

        Args:
            observations: Dictionary containing:
                - 'traffic': Traffic observations
                - 'network': Network observations
                - 'link_quality': Link quality observations
                - 'routing': Routing observations

        Returns:
            50-dimensional feature vector
        """
        traffic_features = self.extract_traffic_features(
            observations.get("traffic", [])
        )
        network_features = self.extract_network_features(
            observations.get("network", [])
        )
        link_features = self.extract_link_quality_features(
            observations.get("link_quality", [])
        )
        routing_features = self.extract_routing_features(
            observations.get("routing", [])
        )

        # Concatenate all features
        feature_vector = np.concatenate([
            traffic_features,
            network_features,
            link_features,
            routing_features,
        ])

        assert feature_vector.shape[0] == 50, f"Expected 50 features, got {feature_vector.shape[0]}"

        return feature_vector

    def update_windows(
        self,
        traffic_obs: Optional[Dict] = None,
        network_obs: Optional[Dict] = None,
        link_obs: Optional[Dict] = None,
        routing_obs: Optional[Dict] = None,
        current_time: float = None,
    ):
        """
        Update sliding windows with new observations.

        Args:
            traffic_obs: Traffic observation dict
            network_obs: Network observation dict
            link_obs: Link quality observation dict
            routing_obs: Routing observation dict
            current_time: Current simulation time
        """
        if current_time is None:
            current_time = time.time()

        # Add timestamped observations
        if traffic_obs is not None:
            self.traffic_observations.append((current_time, traffic_obs))
        if network_obs is not None:
            self.network_observations.append((current_time, network_obs))
        if link_obs is not None:
            self.link_observations.append((current_time, link_obs))
        if routing_obs is not None:
            self.routing_observations.append((current_time, routing_obs))

        # Prune old observations outside windows
        self._prune_window(self.traffic_observations, current_time, self.traffic_window_sec)
        self._prune_window(self.network_observations, current_time, self.network_window_sec)
        self._prune_window(self.link_observations, current_time, self.link_window_sec)
        self._prune_window(self.routing_observations, current_time, self.routing_window_sec)

    def _prune_window(self, window: deque, current_time: float, window_size: float):
        """Remove observations outside the time window."""
        while window and current_time - window[0][0] > window_size:
            window.popleft()
