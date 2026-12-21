"""
Stochastic Game Formulation for STAR Algorithm
Models defender-attacker interaction as a two-player stochastic game
"""

import numpy as np
from typing import Dict, List, Tuple, Optional
from enum import Enum


class Player(Enum):
    """Game players."""
    DEFENDER = 0  # Legitimate satellite network
    ATTACKER = 1  # Adversarial entities


class StochasticGame:
    """
    Two-player zero-sum stochastic game for security-aware routing.

    From paper Section III-B:
    - State space S: 50-dimensional continuous state
    - Action spaces: A_d (defender paths), A_a (attacker strategies)
    - Transition probabilities: P(s'|s, a_d, a_a)
    - Reward function: R(s, a_d, a_a) with security and QoS components
    """

    def __init__(self, config: Dict):
        """
        Initialize stochastic game.

        Args:
            config: Game configuration including reward weights
        """
        self.config = config

        # Reward function weights (from paper Eq. 3)
        reward_cfg = config.get('reward_function', {})
        self.w_availability = reward_cfg.get('availability_weight', 0.4)
        self.w_latency = reward_cfg.get('latency_weight', 0.3)
        self.w_security = reward_cfg.get('security_weight', 0.3)

        # Normalization constants
        self.latency_target_ms = 85.0  # Target latency from paper
        self.availability_target = 0.997  # 99.7% target

        # Nash equilibrium tracking
        self.nash_equilibrium = None
        self.equilibrium_converged = False

    def compute_reward(self, state: Dict, action: int,
                      attacker_action: Optional[int] = None) -> float:
        """
        Compute reward for defender given state and actions.

        Reward function from paper:
        R(s, a_d, a_a) = w_1 * R_avail + w_2 * R_latency + w_3 * R_security

        Args:
            state: Current network state dictionary
            action: Defender's action (routing decision)
            attacker_action: Attacker's action (if known/observable)

        Returns:
            Scalar reward value
        """
        reward = 0.0

        # === Availability reward component ===
        # Availability = packet delivery ratio
        pdr = state.get('packet_delivery_ratio', 0.0)
        # Normalize: 0 at 0% PDR, 1 at target (99.7%), clipped
        r_availability = min(pdr / self.availability_target, 1.0)
        reward += self.w_availability * r_availability

        # === Latency reward component ===
        # Latency penalty: 0 penalty at target, increasing penalty beyond
        latency_ms = state.get('latency_mean', 0.0)
        if latency_ms > 0:
            # Exponential penalty for exceeding target
            latency_ratio = latency_ms / self.latency_target_ms
            r_latency = np.exp(-max(0, latency_ratio - 1.0))
        else:
            r_latency = 1.0
        reward += self.w_latency * r_latency

        # === Security reward component ===
        # Based on anomaly scores and attack indicators
        anomaly_score = state.get('anomaly_score', 0.0)  # 0-1, higher = more anomalous
        # Reward decreases with anomaly presence
        r_security = 1.0 - anomaly_score

        # Additional penalties for detected attacks
        if state.get('blackhole_detected', False):
            r_security -= 0.3
        if state.get('loop_detected', False):
            r_security -= 0.2
        if state.get('jamming_detected', False):
            r_security -= 0.4

        r_security = max(0.0, r_security)  # Clip to [0, 1]
        reward += self.w_security * r_security

        # === Path diversity bonus ===
        # Multi-homing with diverse paths improves resilience
        path_diversity = state.get('path_diversity_score', 0.0)  # 0-1
        reward += 0.1 * path_diversity  # Small bonus

        # === Resource constraint penalty ===
        # Penalize excessive CPU usage (constraint from Eq. 5a)
        cpu_utilization = state.get('cpu_utilization', 0.0)
        if cpu_utilization > 0.8:  # 80% threshold
            penalty = 0.5 * (cpu_utilization - 0.8) / 0.2  # Linear penalty above 80%
            reward -= penalty

        return reward

    def transition_probability(self, state: np.ndarray, action: int,
                              next_state: np.ndarray) -> float:
        """
        Compute transition probability P(s'|s, a).

        In practice, this is learned implicitly through Q-learning.
        Explicit computation used for model-based planning (future extension).

        Args:
            state: Current state features
            action: Action taken
            next_state: Next state features

        Returns:
            Transition probability (0-1)
        """
        # For model-free Q-learning, we don't need explicit transition model
        # This method is a placeholder for future model-based extensions
        return 1.0

    def is_terminal_state(self, state: Dict) -> bool:
        """
        Check if state is terminal (episode ends).

        Terminal conditions:
        - Complete network failure (availability < threshold)
        - Simulation time exceeded
        - Objective achieved (attack mitigated)

        Args:
            state: Current state dictionary

        Returns:
            True if terminal state
        """
        # Network failure: availability drops below critical threshold
        if state.get('packet_delivery_ratio', 1.0) < 0.5:
            return True

        # Simulation time limit
        if state.get('simulation_time_sec', 0) >= state.get('max_simulation_time', np.inf):
            return True

        return False

    def compute_nash_equilibrium(self, q_values: Dict[Tuple, float]) -> Dict:
        """
        Compute Nash equilibrium strategy for the stochastic game.

        For two-player zero-sum games, Nash equilibrium is the minimax solution.
        In practice, Q-learning converges to Nash equilibrium under certain conditions.

        Args:
            q_values: Dictionary mapping (state, action) -> Q-value

        Returns:
            Dictionary with equilibrium strategy information
        """
        # Placeholder: In practice, the Q-learning agent learns the Nash equilibrium
        # policy implicitly through adversarial training

        nash = {
            'defender_strategy': 'greedy',  # π*(s) = argmax_a Q(s,a)
            'expected_value': 0.0,
            'converged': False
        }

        return nash

    def get_attacker_strategy(self, state: Dict) -> int:
        """
        Model attacker's strategy (for simulation purposes).

        Attacker types from threat model:
        - Type A: Random jamming attacks
        - Type B: Strategic routing manipulation
        - Type C: Targeted DDoS

        Args:
            state: Current network state

        Returns:
            Attacker action index
        """
        # Simple attacker model: probabilistic strategy
        attack_type = state.get('active_attack_type', None)

        if attack_type == 'rf_jamming':
            # Target links with highest traffic
            return 0  # Jamming action
        elif attack_type == 'routing_manipulation':
            # Advertise false routes
            return 1  # Route poisoning action
        elif attack_type == 'ddos':
            # Flood ground stations
            return 2  # DDoS action
        else:
            # No attack / normal operation
            return -1  # Null action

    def evaluate_policy(self, policy_fn, num_episodes: int = 100) -> Dict:
        """
        Evaluate a policy's performance over multiple episodes.

        Args:
            policy_fn: Function mapping state -> action
            num_episodes: Number of episodes to evaluate

        Returns:
            Dictionary with performance metrics
        """
        metrics = {
            'mean_reward': 0.0,
            'mean_availability': 0.0,
            'mean_latency': 0.0,
            'convergence_episodes': 0
        }

        # Evaluation logic would be implemented in the main simulator
        # This is a placeholder for the interface

        return metrics
