"""
MH-SKAP: Multi-Homing Secure Key Agreement Protocol
Implements the four-phase handoff protocol from Section III-C
"""

from typing import Dict, List, Tuple, Optional
import time
from enum import Enum
from .cryptography import CryptographyModule
from .threshold_key import ThresholdKeyManager


class HandoffPhase(Enum):
    """MH-SKAP protocol phases."""
    IDLE = 0
    PRE_AUTHENTICATION = 1
    THRESHOLD_KEY_GENERATION = 2
    VOUCHING = 3
    HANDOFF = 4
    COMPLETED = 5


class MHSKAPProtocol:
    """
    Multi-Homing Secure Key Agreement Protocol.

    Four phases (from paper Section III-C):
    1. Predictive pre-authentication
    2. Threshold key generation
    3. Vouching mechanism
    4. Seamless handoff execution
    """

    def __init__(self, config: Dict, crypto: CryptographyModule,
                 threshold_mgr: ThresholdKeyManager):
        """
        Initialize MH-SKAP protocol.

        Args:
            config: Protocol configuration
            crypto: Cryptography module
            threshold_mgr: Threshold key manager
        """
        self.config = config
        self.crypto = crypto
        self.threshold_mgr = threshold_mgr

        # Phase parameters
        phases_cfg = config.get('phases', {})
        self.prediction_window = phases_cfg.get('pre_authentication', {}).get(
            'prediction_window_sec', 10.0
        )
        self.min_vouches = phases_cfg.get('vouching', {}).get(
            'min_vouches_required', 2
        )
        self.max_handoff_latency = phases_cfg.get('handoff', {}).get(
            'max_handoff_latency_ms', 50.0
        )

        # Protocol state
        self.current_phase = HandoffPhase.IDLE
        self.session_state = {}
        self.performance_metrics = {
            'handoff_count': 0,
            'handoff_latencies': [],
            'authentication_failures': 0,
            'vouching_failures': 0
        }

    def preauthenticate_candidate(self, user_id: str,
                                  candidate_satellite: int) -> Dict:
        """Prepare a candidate association for a later make-before-break switch."""
        session_id = f"{user_id}_{candidate_satellite}_{time.perf_counter_ns()}"
        started = time.perf_counter()
        result = self._phase1_pre_authentication(
            user_id, candidate_satellite, session_id
        )
        return {
            'success': result['success'],
            'session_id': session_id if result['success'] else None,
            'latency_ms': (time.perf_counter() - started) * 1000.0,
            'logical_messages': result.get('logical_messages', 0),
            'error': None if result['success'] else result['message'],
        }

    def initiate_handoff(self, user_id: str, current_satellites: List[int],
                        candidate_satellite: int,
                        predicted_visibility_time: float,
                        preauthenticated_session_id: Optional[str] = None) -> Dict:
        """
        Initiate handoff to a new satellite.

        Args:
            user_id: User terminal identifier
            current_satellites: Currently connected satellite IDs
            candidate_satellite: Target satellite for handoff
            predicted_visibility_time: Predicted time until visibility loss (seconds)

        Returns:
            Handoff result dictionary
        """
        handoff_start_time = time.perf_counter()
        session_id = preauthenticated_session_id or (
            f"{user_id}_{candidate_satellite}_{time.perf_counter_ns()}"
        )

        result = {
            'success': False,
            'session_id': session_id,
            'latency_ms': 0.0,
            'logical_messages': 0,
            'phase_completed': HandoffPhase.IDLE,
            'error': None
        }

        try:
            # Phase 1: Predictive Pre-Authentication
            if preauthenticated_session_id is not None:
                prepared = self.session_state.get(session_id, {})
                if (prepared.get('user_id') != user_id or
                        prepared.get('satellite_id') != candidate_satellite):
                    result['error'] = 'Pre-authenticated candidate mismatch'
                    return result
            elif predicted_visibility_time <= self.prediction_window:
                phase1_result = self._phase1_pre_authentication(
                    user_id, candidate_satellite, session_id
                )
                result['logical_messages'] += phase1_result.get('logical_messages', 0)
                if not phase1_result['success']:
                    result['error'] = 'Pre-authentication failed'
                    result['phase_completed'] = HandoffPhase.PRE_AUTHENTICATION
                    return result

            # Phase 2: Threshold Key Generation
            phase2_satellites = current_satellites[-2:] + [candidate_satellite]
            phase2_result = self._phase2_threshold_key_generation(
                session_id, phase2_satellites
            )
            result['logical_messages'] += phase2_result.get('logical_messages', 0)
            if not phase2_result['success']:
                result['error'] = 'Key generation failed'
                result['phase_completed'] = HandoffPhase.THRESHOLD_KEY_GENERATION
                return result

            # Phase 3: Vouching Mechanism
            phase3_result = self._phase3_vouching(
                user_id, candidate_satellite, current_satellites
            )
            result['logical_messages'] += phase3_result.get('logical_messages', 0)
            if not phase3_result['success']:
                result['error'] = 'Vouching failed'
                result['phase_completed'] = HandoffPhase.VOUCHING
                self.performance_metrics['vouching_failures'] += 1
                return result

            # Phase 4: Handoff Execution
            phase4_result = self._phase4_handoff_execution(
                session_id, candidate_satellite
            )
            result['logical_messages'] += phase4_result.get('logical_messages', 0)
            if not phase4_result['success']:
                result['error'] = 'Handoff execution failed'
                result['phase_completed'] = HandoffPhase.HANDOFF
                return result

            # Success
            handoff_latency = (time.perf_counter() - handoff_start_time) * 1000
            result['success'] = True
            result['latency_ms'] = handoff_latency
            result['phase_completed'] = HandoffPhase.COMPLETED

            # Update metrics
            self.performance_metrics['handoff_count'] += 1
            self.performance_metrics['handoff_latencies'].append(handoff_latency)

        except Exception as e:
            result['error'] = str(e)
            self.performance_metrics['authentication_failures'] += 1

        return result

    def _phase1_pre_authentication(self, user_id: str, satellite_id: int,
                                   session_id: str) -> Dict:
        """
        Phase 1: Predictive pre-authentication.

        Pre-authenticate with candidate satellite before handoff needed.

        Args:
            user_id: User terminal ID
            satellite_id: Candidate satellite ID
            session_id: Session identifier

        Returns:
            Phase result dictionary
        """
        result = {'success': False, 'message': '', 'logical_messages': 2}

        try:
            # Generate authentication challenge
            challenge = self.crypto.hash_data(
                f"{user_id}_{satellite_id}_{session_id}".encode()
            )

            # Sign challenge with user's private key
            signature = self.crypto.sign_message(challenge)

            # Store pre-authentication state
            self.session_state[session_id] = {
                'user_id': user_id,
                'satellite_id': satellite_id,
                'challenge': challenge,
                'signature': signature,
                'timestamp': time.time(),
                'phase': HandoffPhase.PRE_AUTHENTICATION
            }

            result['success'] = True
            result['message'] = 'Pre-authentication completed'

        except Exception as e:
            result['message'] = f'Pre-authentication error: {str(e)}'

        return result

    def _phase2_threshold_key_generation(self, session_id: str,
                                        satellite_ids: List[int]) -> Dict:
        """
        Phase 2: Generate threshold-shared session key.

        Create (2,3)-threshold shares distributed to K satellites.

        Args:
            session_id: Session identifier
            satellite_ids: List of K satellite IDs

        Returns:
            Phase result dictionary
        """
        result = {'success': False, 'message': '', 'shares': [], 'logical_messages': 0}

        try:
            # Generate session key
            session_key = self.crypto.generate_session_key(session_id)

            # Split key into threshold shares
            shares = self.threshold_mgr.split_secret(session_key)

            # Distribute shares to satellites
            share_distribution = {}
            for i, satellite_id in enumerate(satellite_ids[:len(shares)]):
                share_id, share_value = shares[i]
                share_distribution[satellite_id] = {
                    'share_id': share_id,
                    'share_value': share_value
                }
            result['logical_messages'] = len(share_distribution)

            # Update session state
            if session_id in self.session_state:
                self.session_state[session_id]['shares'] = share_distribution
                self.session_state[session_id]['session_key'] = session_key
                self.session_state[session_id]['phase'] = HandoffPhase.THRESHOLD_KEY_GENERATION

            result['success'] = True
            result['message'] = 'Threshold key generation completed'
            result['shares'] = share_distribution

        except Exception as e:
            result['message'] = f'Key generation error: {str(e)}'

        return result

    def _phase3_vouching(self, user_id: str, candidate_satellite: int,
                        vouching_satellites: List[int]) -> Dict:
        """
        Phase 3: Vouching mechanism.

        Require min_vouches recommendations from existing satellites.

        Args:
            user_id: User terminal ID
            candidate_satellite: Satellite to vouch for
            vouching_satellites: Current satellites that can vouch

        Returns:
            Phase result dictionary
        """
        result = {'success': False, 'message': '', 'vouches': 0,
                  'logical_messages': 0}

        try:
            vouches = []

            for sat_id in vouching_satellites:
                # Simulate vouch: check if satellite trusts the candidate
                # In real implementation, this would involve:
                # 1. Check satellite reputation
                # 2. Verify no anomalies detected
                # 3. Confirm link quality metrics

                vouch_message = f"{user_id}_{candidate_satellite}_{sat_id}".encode()
                vouch_signature = self.crypto.sign_message(vouch_message)

                vouches.append({
                    'voucher_id': sat_id,
                    'candidate_id': candidate_satellite,
                    'signature': vouch_signature,
                    'timestamp': time.time()
                })

                if len(vouches) >= self.min_vouches:
                    break

            if len(vouches) >= self.min_vouches:
                result['success'] = True
                result['message'] = f'Vouching successful: {len(vouches)} vouches received'
                result['vouches'] = len(vouches)
                result['logical_messages'] = len(vouches)
            else:
                result['message'] = f'Insufficient vouches: {len(vouches)}/{self.min_vouches}'
                result['vouches'] = len(vouches)

        except Exception as e:
            result['message'] = f'Vouching error: {str(e)}'

        return result

    def _phase4_handoff_execution(self, session_id: str,
                                  new_satellite_id: int) -> Dict:
        """
        Phase 4: Execute seamless handoff.

        Switch traffic to new satellite while maintaining connectivity.

        Args:
            session_id: Session identifier
            new_satellite_id: Target satellite ID

        Returns:
            Phase result dictionary
        """
        result = {'success': False, 'message': '', 'logical_messages': 1}

        try:
            if session_id not in self.session_state:
                result['message'] = 'Session not found'
                return result

            session = self.session_state[session_id]

            # Reconstruct session key from shares (verify integrity)
            shares = list(session.get('shares', {}).values())
            if len(shares) >= self.threshold_mgr.threshold_t:
                share_list = [(s['share_id'], s['share_value']) for s in shares]
                reconstructed_key = self.threshold_mgr.reconstruct_secret(
                    share_list
                )

                # Verify key matches original
                if reconstructed_key == session['session_key']:
                    # Update active satellite
                    session['active_satellite'] = new_satellite_id
                    session['phase'] = HandoffPhase.COMPLETED
                    session['handoff_time'] = time.time()

                    result['success'] = True
                    result['message'] = 'Handoff completed successfully'
                else:
                    result['message'] = 'Key reconstruction mismatch'
            else:
                result['message'] = f'Insufficient shares for reconstruction'

        except Exception as e:
            result['message'] = f'Handoff execution error: {str(e)}'

        return result

    def get_session_state(self, session_id: str) -> Optional[Dict]:
        """Get current state of a session."""
        return self.session_state.get(session_id)

    def cleanup_session(self, session_id: str):
        """Clean up session state and keys."""
        if session_id in self.session_state:
            self.crypto.cleanup_session(session_id)
            del self.session_state[session_id]

    def get_performance_metrics(self) -> Dict:
        """Get protocol performance metrics."""
        metrics = self.performance_metrics.copy()

        if metrics['handoff_latencies']:
            import numpy as np
            metrics['handoff_latency_mean'] = np.mean(metrics['handoff_latencies'])
            metrics['handoff_latency_95th'] = np.percentile(
                metrics['handoff_latencies'], 95
            )
            metrics['handoff_latency_max'] = np.max(metrics['handoff_latencies'])
        else:
            metrics['handoff_latency_mean'] = 0.0
            metrics['handoff_latency_95th'] = 0.0
            metrics['handoff_latency_max'] = 0.0

        # Handoff success rate
        total_attempts = metrics['handoff_count'] + metrics['authentication_failures']
        if total_attempts > 0:
            metrics['success_rate'] = metrics['handoff_count'] / total_attempts
        else:
            metrics['success_rate'] = 0.0

        return metrics
