"""
Handoff Manager for Multi-Homing Coordination
Manages K simultaneous satellite connections and seamless handoffs
"""

import time
from typing import Dict, List, Set, Optional, Tuple
from collections import deque
import numpy as np
from .mh_skap import MHSKAPProtocol, HandoffPhase


class HandoffManager:
    """
    Manages multi-homing handoff decisions and coordination.

    Responsibilities:
    - Track K active satellite connections per user
    - Predict visibility loss and trigger proactive handoffs
    - Coordinate MH-SKAP protocol execution
    - Ensure handoff latency < 50ms requirement
    """

    def __init__(self, config: Dict, mh_skap: MHSKAPProtocol):
        """
        Initialize handoff manager.

        Args:
            config: Configuration with multi-homing parameters
            mh_skap: MH-SKAP protocol instance
        """
        self.config = config
        self.mh_skap = mh_skap

        # Multi-homing parameters
        mh_config = config.get('multi_homing', {})
        self.K = mh_config.get('max_connections', 3)
        self.min_connections = mh_config.get('min_connections', 2)

        # Handoff prediction parameters
        self.prediction_horizon_sec = config.get('phases', {}).get(
            'pre_authentication', {}
        ).get('prediction_window_sec', 10.0)

        # User connection state
        self.user_connections = {}  # user_id -> set of satellite_ids
        self.connection_quality = {}  # (user_id, sat_id) -> quality metrics
        self.handoff_history = {}  # user_id -> deque of recent handoffs

        # Performance tracking
        self.metrics = {
            'total_handoffs': 0,
            'successful_handoffs': 0,
            'failed_handoffs': 0,
            'handoff_latencies': [],
            'connection_disruptions': 0
        }

    def update_user_connections(self, user_id: str, visible_satellites: List[int],
                               link_metrics: Dict[int, Dict]) -> Dict:
        """
        Update active connections for a user based on visibility and quality.

        Args:
            user_id: User terminal identifier
            visible_satellites: List of currently visible satellite IDs
            link_metrics: Dictionary mapping sat_id -> link quality metrics

        Returns:
            Update result with handoff decisions
        """
        # Initialize user state if new
        if user_id not in self.user_connections:
            self.user_connections[user_id] = set()
            self.handoff_history[user_id] = deque(maxlen=100)

        current_connections = self.user_connections[user_id]
        result = {
            'handoffs_initiated': [],
            'connections_dropped': [],
            'connections_added': [],
            'current_count': len(current_connections)
        }

        # Update connection quality metrics
        for sat_id in visible_satellites:
            if sat_id in link_metrics:
                self.connection_quality[(user_id, sat_id)] = link_metrics[sat_id]

        # Check for connections that need to be dropped (visibility loss)
        for sat_id in list(current_connections):
            if sat_id not in visible_satellites:
                # Visibility lost - drop connection
                current_connections.remove(sat_id)
                result['connections_dropped'].append(sat_id)
                self.metrics['connection_disruptions'] += 1

        # Predict imminent visibility loss and trigger proactive handoffs
        predicted_losses = self._predict_visibility_loss(
            user_id, list(current_connections), link_metrics
        )

        for sat_id, remaining_time in predicted_losses:
            if remaining_time < self.prediction_horizon_sec:
                # Find replacement satellite
                candidate = self._select_handoff_candidate(
                    user_id, visible_satellites, current_connections, link_metrics
                )

                if candidate is not None:
                    # Initiate proactive handoff
                    handoff_result = self.mh_skap.initiate_handoff(
                        user_id=user_id,
                        current_satellites=list(current_connections),
                        candidate_satellite=candidate,
                        predicted_visibility_time=remaining_time
                    )

                    if handoff_result['success']:
                        # Replace old satellite with new one
                        current_connections.remove(sat_id)
                        current_connections.add(candidate)
                        result['handoffs_initiated'].append({
                            'from': sat_id,
                            'to': candidate,
                            'latency_ms': handoff_result['latency_ms']
                        })
                        self.metrics['successful_handoffs'] += 1
                        self.metrics['handoff_latencies'].append(
                            handoff_result['latency_ms']
                        )

                        # Record in history
                        self.handoff_history[user_id].append({
                            'timestamp': time.time(),
                            'from_sat': sat_id,
                            'to_sat': candidate,
                            'latency_ms': handoff_result['latency_ms']
                        })
                    else:
                        self.metrics['failed_handoffs'] += 1

        # Add connections if below K and good candidates available
        while len(current_connections) < self.K:
            candidate = self._select_handoff_candidate(
                user_id, visible_satellites, current_connections, link_metrics
            )

            if candidate is None:
                break

            # Add new connection (not replacing existing)
            handoff_result = self.mh_skap.initiate_handoff(
                user_id=user_id,
                current_satellites=list(current_connections),
                candidate_satellite=candidate,
                predicted_visibility_time=float('inf')  # No urgency
            )

            if handoff_result['success']:
                current_connections.add(candidate)
                result['connections_added'].append(candidate)
                self.metrics['successful_handoffs'] += 1
            else:
                break

        # Update result
        result['current_count'] = len(current_connections)
        self.user_connections[user_id] = current_connections
        self.metrics['total_handoffs'] += len(result['handoffs_initiated'])

        return result

    def _predict_visibility_loss(self, user_id: str, connected_satellites: List[int],
                                link_metrics: Dict[int, Dict]) -> List[Tuple[int, float]]:
        """
        Predict which satellites will lose visibility soon.

        Args:
            user_id: User terminal ID
            connected_satellites: Currently connected satellites
            link_metrics: Link quality metrics

        Returns:
            List of (sat_id, remaining_time_sec) tuples
        """
        predictions = []

        for sat_id in connected_satellites:
            if sat_id not in link_metrics:
                continue

            metrics = link_metrics[sat_id]

            # Check if visibility duration is provided
            if 'visibility_duration_remaining_sec' in metrics:
                remaining_time = metrics['visibility_duration_remaining_sec']
                predictions.append((sat_id, remaining_time))
            else:
                # Estimate from elevation angle (simple model)
                elevation = metrics.get('elevation_angle_deg', 90.0)

                # Satellites near horizon (low elevation) will disappear soon
                if elevation < 10.0:  # degrees
                    # Rough estimate: each degree = ~20 seconds
                    remaining_time = elevation * 20.0
                    predictions.append((sat_id, remaining_time))

        # Sort by remaining time (most urgent first)
        predictions.sort(key=lambda x: x[1])

        return predictions

    def _select_handoff_candidate(self, user_id: str,
                                 visible_satellites: List[int],
                                 current_connections: Set[int],
                                 link_metrics: Dict[int, Dict]) -> Optional[int]:
        """
        Select best candidate satellite for handoff.

        Scoring based on:
        - Link quality (SNR, elevation, signal strength)
        - Expected visibility duration
        - Path diversity (prefer satellites in different planes)

        Args:
            user_id: User terminal ID
            visible_satellites: Available satellites
            current_connections: Currently connected satellites
            link_metrics: Link quality metrics

        Returns:
            Selected satellite ID or None
        """
        candidates = [
            sat_id for sat_id in visible_satellites
            if sat_id not in current_connections
        ]

        if not candidates:
            return None

        # Score each candidate
        scores = []
        for sat_id in candidates:
            if sat_id not in link_metrics:
                continue

            metrics = link_metrics[sat_id]
            score = self._score_candidate(sat_id, metrics, current_connections)
            scores.append((score, sat_id))

        if not scores:
            return None

        # Select candidate with highest score
        scores.sort(key=lambda x: x[0], reverse=True)
        return scores[0][1]

    def _score_candidate(self, sat_id: int, metrics: Dict,
                        current_connections: Set[int]) -> float:
        """
        Compute quality score for a candidate satellite.

        Args:
            sat_id: Candidate satellite ID
            metrics: Link quality metrics
            current_connections: Currently connected satellites

        Returns:
            Composite score (0-1, higher is better)
        """
        score = 0.0

        # Link quality (40% weight)
        snr_db = metrics.get('snr_db', 0.0)
        snr_score = min(snr_db / 20.0, 1.0) if snr_db > 0 else 0.0
        score += 0.4 * snr_score

        # Elevation angle (30% weight) - prefer high elevation
        elevation = metrics.get('elevation_angle_deg', 0.0)
        elevation_score = min(elevation / 90.0, 1.0)
        score += 0.3 * elevation_score

        # Visibility duration (20% weight)
        visibility_duration = metrics.get('visibility_duration_remaining_sec', 0.0)
        # Normalize to [0,1] assuming 600 sec = good
        duration_score = min(visibility_duration / 600.0, 1.0)
        score += 0.2 * duration_score

        # Link utilization (10% weight) - prefer less loaded satellites
        utilization = metrics.get('link_utilization', 0.0)
        utilization_score = 1.0 - utilization
        score += 0.1 * utilization_score

        return score

    def get_user_connections(self, user_id: str) -> Set[int]:
        """Get current satellite connections for a user."""
        return self.user_connections.get(user_id, set())

    def get_connection_count(self, user_id: str) -> int:
        """Get number of active connections for a user."""
        return len(self.user_connections.get(user_id, set()))

    def is_connected(self, user_id: str) -> bool:
        """Check if user has at least minimum required connections."""
        return self.get_connection_count(user_id) >= self.min_connections

    def get_handoff_metrics(self) -> Dict:
        """Get handoff performance metrics."""
        metrics = self.metrics.copy()

        if metrics['handoff_latencies']:
            metrics['mean_latency_ms'] = np.mean(metrics['handoff_latencies'])
            metrics['median_latency_ms'] = np.median(metrics['handoff_latencies'])
            metrics['p95_latency_ms'] = np.percentile(metrics['handoff_latencies'], 95)
            metrics['max_latency_ms'] = np.max(metrics['handoff_latencies'])
        else:
            metrics['mean_latency_ms'] = 0.0
            metrics['median_latency_ms'] = 0.0
            metrics['p95_latency_ms'] = 0.0
            metrics['max_latency_ms'] = 0.0

        # Success rate
        if metrics['total_handoffs'] > 0:
            metrics['success_rate'] = (
                metrics['successful_handoffs'] / metrics['total_handoffs']
            )
        else:
            metrics['success_rate'] = 0.0

        return metrics

    def get_user_handoff_history(self, user_id: str, limit: int = 10) -> List[Dict]:
        """Get recent handoff history for a user."""
        if user_id not in self.handoff_history:
            return []

        history = list(self.handoff_history[user_id])
        return history[-limit:]
