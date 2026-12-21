"""
State Feature Vector Construction for STAR Algorithm
Extracts 50-dimensional features from network state
"""

import numpy as np
from typing import Dict, List, Any
from collections import deque


class StateFeatureExtractor:
    """
    Constructs 50-dimensional state feature vectors for Q-learning.

    Feature composition (from paper Section III-B):
    - 15 traffic features (packet rates, flow statistics)
    - 15 network quality features (RTT, loss, jitter, throughput)
    - 10 link quality features (signal strength, SNR, elevation)
    - 10 routing features (hop count, path length, route stability)
    """

    def __init__(self, config: Dict):
        """
        Initialize feature extractor.

        Args:
            config: Configuration with feature definitions and normalization params
        """
        self.config = config
        self.feature_dim = 50

        # Feature history windows for temporal features
        self.window_size = config.get('window_size_sec', 10)
        self.history = {}

        # Normalization parameters (computed from training data or predefined)
        self.feature_means = np.zeros(self.feature_dim)
        self.feature_stds = np.ones(self.feature_dim)

    def extract_features(self, network_state: Dict[str, Any],
                        satellite_id: int,
                        candidate_paths: List[List[int]]) -> np.ndarray:
        """
        Extract 50-dimensional feature vector from current network state.

        Args:
            network_state: Dictionary containing network metrics
            satellite_id: Current satellite node ID
            candidate_paths: List of candidate routing paths (for path features)

        Returns:
            50-dimensional normalized feature vector
        """
        features = np.zeros(self.feature_dim)
        idx = 0

        # === Traffic Features (15 dimensions) ===
        traffic = network_state.get('traffic', {})

        # Packet statistics
        features[idx] = traffic.get('packet_rate_mean', 0.0)  # packets/sec
        idx += 1
        features[idx] = traffic.get('packet_rate_variance', 0.0)
        idx += 1
        features[idx] = traffic.get('byte_rate_mean', 0.0)  # bytes/sec
        idx += 1
        features[idx] = traffic.get('byte_rate_variance', 0.0)
        idx += 1
        features[idx] = traffic.get('packet_size_mean', 0.0)  # bytes
        idx += 1
        features[idx] = traffic.get('packet_size_std', 0.0)
        idx += 1

        # Flow statistics
        features[idx] = traffic.get('flow_count', 0.0)
        idx += 1
        features[idx] = traffic.get('flow_duration_mean', 0.0)  # seconds
        idx += 1
        features[idx] = traffic.get('flow_interarrival_mean', 0.0)  # seconds
        idx += 1
        features[idx] = traffic.get('flow_interarrival_std', 0.0)
        idx += 1

        # Security-relevant traffic patterns
        features[idx] = traffic.get('syn_count', 0.0)  # SYN packets (DDoS indicator)
        idx += 1
        features[idx] = traffic.get('rst_count', 0.0)  # RST packets
        idx += 1
        features[idx] = traffic.get('unique_src_ips', 0.0)  # Source diversity
        idx += 1
        features[idx] = traffic.get('unique_dst_ips', 0.0)  # Destination diversity
        idx += 1
        features[idx] = traffic.get('port_scan_score', 0.0)  # Port scanning indicator
        idx += 1

        # === Network Quality Features (15 dimensions) ===
        network = network_state.get('network', {})

        # Latency metrics
        features[idx] = network.get('rtt_mean', 0.0)  # ms
        idx += 1
        features[idx] = network.get('rtt_variance', 0.0)
        idx += 1
        features[idx] = network.get('rtt_min', 0.0)
        idx += 1
        features[idx] = network.get('rtt_max', 0.0)
        idx += 1

        # Loss and reliability
        features[idx] = network.get('packet_loss_rate', 0.0)  # ratio
        idx += 1
        features[idx] = network.get('packet_delivery_ratio', 0.0)  # ratio
        idx += 1
        features[idx] = network.get('out_of_order_rate', 0.0)  # ratio
        idx += 1

        # Jitter and stability
        features[idx] = network.get('jitter_mean', 0.0)  # ms
        idx += 1
        features[idx] = network.get('jitter_variance', 0.0)
        idx += 1

        # Throughput and congestion
        features[idx] = network.get('throughput_mbps', 0.0)  # Mbps
        idx += 1
        features[idx] = network.get('available_bandwidth_mbps', 0.0)  # Mbps
        idx += 1
        features[idx] = network.get('queue_occupancy_ratio', 0.0)  # 0-1
        idx += 1
        features[idx] = network.get('congestion_window_size', 0.0)  # packets
        idx += 1
        features[idx] = network.get('retransmission_rate', 0.0)  # ratio
        idx += 1
        features[idx] = network.get('tcp_timeouts', 0.0)  # count
        idx += 1

        # === Link Quality Features (10 dimensions) ===
        link = network_state.get('link_quality', {})

        features[idx] = link.get('signal_strength_dbm', -100.0)  # dBm
        idx += 1
        features[idx] = link.get('snr_db', 0.0)  # dB
        idx += 1
        features[idx] = link.get('elevation_angle_deg', 0.0)  # degrees
        idx += 1
        features[idx] = link.get('azimuth_angle_deg', 0.0)  # degrees
        idx += 1
        features[idx] = link.get('doppler_shift_hz', 0.0)  # Hz
        idx += 1
        features[idx] = link.get('link_margin_db', 0.0)  # dB
        idx += 1
        features[idx] = link.get('ber', 0.0)  # bit error rate
        idx += 1
        features[idx] = link.get('link_utilization', 0.0)  # 0-1
        idx += 1
        features[idx] = link.get('handoff_probability', 0.0)  # 0-1 (predicted)
        idx += 1
        features[idx] = link.get('visibility_duration_remaining_sec', 0.0)  # seconds
        idx += 1

        # === Routing Features (10 dimensions) ===
        routing = network_state.get('routing', {})

        # Path characteristics (aggregated over candidate paths)
        if candidate_paths:
            path_lengths = [len(p) for p in candidate_paths]
            features[idx] = np.mean(path_lengths)  # mean hop count
            idx += 1
            features[idx] = np.std(path_lengths)  # hop count variance
            idx += 1
            features[idx] = np.min(path_lengths)  # shortest path
            idx += 1
            features[idx] = np.max(path_lengths)  # longest path
            idx += 1
        else:
            idx += 4

        # Routing stability
        features[idx] = routing.get('route_flap_rate', 0.0)  # flaps/minute
        idx += 1
        features[idx] = routing.get('routing_convergence_time_sec', 0.0)  # seconds
        idx += 1
        features[idx] = routing.get('num_routing_updates', 0.0)  # count in window
        idx += 1
        features[idx] = routing.get('next_hop_changes', 0.0)  # count
        idx += 1

        # Anomaly indicators
        features[idx] = routing.get('blackhole_detected', 0.0)  # 0/1
        idx += 1
        features[idx] = routing.get('loop_detected', 0.0)  # 0/1
        idx += 1

        assert idx == self.feature_dim, f"Feature extraction error: {idx} != {self.feature_dim}"

        # Normalize features (z-score normalization)
        features_normalized = (features - self.feature_means) / (self.feature_stds + 1e-8)

        return features_normalized

    def update_normalization(self, feature_batch: np.ndarray):
        """
        Update running mean and std for feature normalization.

        Args:
            feature_batch: Array of shape (N, 50) with raw feature vectors
        """
        self.feature_means = np.mean(feature_batch, axis=0)
        self.feature_stds = np.std(feature_batch, axis=0)

    def get_feature_names(self) -> List[str]:
        """Return list of feature names for interpretability."""
        names = []

        # Traffic features (15)
        names.extend([
            'packet_rate_mean', 'packet_rate_var', 'byte_rate_mean', 'byte_rate_var',
            'packet_size_mean', 'packet_size_std', 'flow_count', 'flow_duration_mean',
            'flow_interarrival_mean', 'flow_interarrival_std', 'syn_count', 'rst_count',
            'unique_src_ips', 'unique_dst_ips', 'port_scan_score'
        ])

        # Network features (15)
        names.extend([
            'rtt_mean', 'rtt_var', 'rtt_min', 'rtt_max', 'packet_loss_rate',
            'packet_delivery_ratio', 'out_of_order_rate', 'jitter_mean', 'jitter_var',
            'throughput_mbps', 'available_bw_mbps', 'queue_occupancy', 'cwnd_size',
            'retrans_rate', 'tcp_timeouts'
        ])

        # Link features (10)
        names.extend([
            'signal_strength_dbm', 'snr_db', 'elevation_deg', 'azimuth_deg',
            'doppler_hz', 'link_margin_db', 'ber', 'link_util',
            'handoff_prob', 'visibility_remaining_sec'
        ])

        # Routing features (10)
        names.extend([
            'path_length_mean', 'path_length_std', 'path_length_min', 'path_length_max',
            'route_flap_rate', 'convergence_time', 'routing_updates', 'nexthop_changes',
            'blackhole_detected', 'loop_detected'
        ])

        return names
