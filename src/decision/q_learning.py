"""Linear Q-learning agent with replay and a periodically copied target."""

from collections import deque
import random
from typing import Dict, List, Optional

import numpy as np


class QLearningAgent:
    """Shared linear action-value model for security-aware route selection."""

    def __init__(self, config: Dict):
        self.config = config
        seed = int(config.get("random_seed", 42))
        self.exploration_rng = random.Random(seed + 303)
        self.replay_rng = random.Random(seed + 404)
        self.alpha_initial = config['learning_rate']['initial']
        self.alpha_decay = config['learning_rate']['decay_rate']
        self.alpha_min = config['learning_rate']['min_value']
        self.alpha = self.alpha_initial
        self.gamma = config['discount_factor']
        self.epsilon = config['exploration']['epsilon_initial']
        self.epsilon_decay = config['exploration']['epsilon_decay']
        self.epsilon_min = config['exploration']['epsilon_min']
        self.state_dim = config['state_features']['dimension']
        self.action_dim = config['action_space']['max_paths']
        self.action_feature_dim = int(config.get("action_feature_dimension", 3))
        self.state_action_interactions = bool(config.get("state_action_interactions", False))
        self.decision_count = 0
        self.feature_dim = self.state_dim + self.action_feature_dim
        if self.state_action_interactions:
            self.feature_dim += self.state_dim * self.action_feature_dim
        self.weights = np.zeros(self.feature_dim, dtype=float)
        prior = config.get('initial_candidate_weights', [0.0] * self.action_feature_dim)
        if len(prior) != self.action_feature_dim:
            raise ValueError('Initial candidate weights dimension mismatch')
        self.weights[self.state_dim:self.state_dim+self.action_feature_dim] = prior
        self.target_weights = self.weights.copy()
        self.target_update_freq = config.get('target_update_frequency', 1000)
        self.steps_since_target_update = 0
        replay = config.get('experience_replay', {})
        self.replay_buffer = deque(maxlen=replay.get('buffer_size', 10000))
        self.batch_size = replay.get('batch_size', 32)
        self.min_replay_size = replay.get('min_size', 100)
        self.episode_count = 0
        self.total_steps = 0
        self.cumulative_reward = 0.0
        self.q_value_history = []

    def select_action(self, state_features: np.ndarray,
                      available_actions: List[int],
                      epsilon_greedy: bool = True,
                      action_features: Optional[Dict[int, np.ndarray]] = None) -> int:
        if not available_actions:
            raise ValueError("available_actions must not be empty")
        # Exploration follows decisions, independently of replay/update frequency.
        epsilon = max(self.epsilon_min, self.config['exploration']['epsilon_initial'] * self.epsilon_decay ** self.decision_count)
        self.epsilon = epsilon
        self.decision_count += 1
        if epsilon_greedy and self.exploration_rng.random() < epsilon:
            return self.exploration_rng.choice(available_actions)
        values = [np.dot(self.weights,
                         self._action_vector(state_features, action, action_features))
                  for action in available_actions]
        best = max(values)
        tied = [a for a, value in zip(available_actions, values) if np.isclose(value, best, rtol=0, atol=1e-12)]
        return self.exploration_rng.choice(tied)

    def update(self, state: np.ndarray, action: int, reward: float,
               next_state: np.ndarray, next_actions: List[int], done: bool,
               action_features: Optional[Dict[int, np.ndarray]] = None,
               next_action_features: Optional[Dict[int, np.ndarray]] = None) -> float:
        self.replay_buffer.append((
            np.asarray(state, dtype=float).copy(), action, float(reward),
            np.asarray(next_state, dtype=float).copy(), list(next_actions), done,
            self._copy_metrics(action_features),
            self._copy_metrics(next_action_features)))

        if len(self.replay_buffer) < self.min_replay_size:
            return 0.0

        batch = self.replay_rng.sample(self.replay_buffer,
                              min(self.batch_size, len(self.replay_buffer)))
        total_td_error = 0.0
        for state_i, action_i, reward_i, next_state_i, next_actions_i, done_i, \
                action_metrics_i, next_metrics_i in batch:
            current_metrics = action_metrics_i.get(action_i)
            current_vector = self._action_vector(
                state_i, action_i,
                {action_i: current_metrics} if current_metrics is not None else None)
            q_current = float(np.dot(self.weights, current_vector))
            if done_i or not next_actions_i:
                target = reward_i
            else:
                next_values = []
                for next_action in next_actions_i:
                    metrics = next_metrics_i.get(next_action)
                    features = ({next_action: metrics} if metrics is not None else None)
                    vector = self._action_vector(next_state_i, next_action, features)
                    next_values.append(float(np.dot(self.target_weights, vector)))
                target = reward_i + self.gamma * max(next_values)

            td_error = float(np.clip(target - q_current, -10.0, 10.0))
            self.weights += self.alpha * td_error * current_vector
            self.weights = np.nan_to_num(self.weights, nan=0.0,
                                         posinf=100.0, neginf=-100.0)
            self.weights = np.clip(self.weights, -100.0, 100.0)
            total_td_error += abs(td_error)

        self.alpha = max(self.alpha_min, self.alpha * self.alpha_decay)
        self.total_steps += 1
        self.steps_since_target_update += 1
        if self.steps_since_target_update >= self.target_update_freq:
            self.target_weights = self.weights.copy()
            self.steps_since_target_update = 0
        return total_td_error / len(batch)

    def get_q_value(self, state: np.ndarray, action: int,
                    action_features: Optional[Dict[int, np.ndarray]] = None) -> float:
        return float(np.dot(self.weights,
                            self._action_vector(state, action, action_features)))

    @staticmethod
    def _copy_metrics(action_features):
        if not action_features:
            return {}
        return {key: np.asarray(value, dtype=float).copy()
                for key, value in action_features.items()}

    def _action_vector(self, state, action, action_features=None):
        state_vector = np.nan_to_num(
            np.asarray(state, dtype=float).reshape(self.state_dim),
            nan=0.0, posinf=10.0, neginf=-10.0)
        state_vector = np.clip(state_vector, -10.0, 10.0)
        metrics = (action_features or {}).get(action)
        action_vector = np.zeros(self.action_feature_dim, dtype=float)
        if metrics is not None:
            metrics = np.asarray(metrics, dtype=float).reshape(-1)
            count = min(self.action_feature_dim, len(metrics))
            action_vector[:count] = metrics[:count]
            if count > 0:
                action_vector[0] = 1.0 - np.clip(action_vector[0], 0.0, 1.0)
            if count > 1:
                action_vector[1] = 1.0 - np.clip(action_vector[1] / 100.0,
                                                 0.0, 1.0)
            if count > 2:
                action_vector[2] = 1.0 - np.clip(action_vector[2], 0.0, 1.0)
        parts = [state_vector, action_vector]
        if self.state_action_interactions:
            # Bound interaction features and allow state-conditioned action ranks.
            parts.append(np.outer(state_vector / 10.0, action_vector).reshape(-1))
        return np.concatenate(parts)

    def save_checkpoint(self, filepath: str):
        np.savez(filepath, weights=self.weights,
                 target_weights=self.target_weights, alpha=self.alpha,
                 epsilon=self.epsilon, episode_count=self.episode_count,
                 total_steps=self.total_steps)

    def load_checkpoint(self, filepath: str):
        checkpoint = np.load(filepath)
        self.weights = checkpoint['weights']
        self.target_weights = checkpoint['target_weights']
        self.alpha = float(checkpoint['alpha'])
        self.epsilon = float(checkpoint['epsilon'])
        self.episode_count = int(checkpoint['episode_count'])
        self.total_steps = int(checkpoint['total_steps'])

    def reset_episode(self):
        self.episode_count += 1
        self.cumulative_reward = 0.0
