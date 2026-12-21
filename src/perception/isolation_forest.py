"""Isolation Forest anomaly detector used by the RMSA perception layer."""

import numpy as np
from typing import Dict, List, Optional, Tuple
from sklearn.ensemble import IsolationForest as SKLearnIsolationForest
from sklearn.preprocessing import StandardScaler
import time
import logging

logger = logging.getLogger(__name__)


class IsolationForestDetector:
    """
    Isolation Forest-based anomaly detector for LEO network traffic.

    Uses an ensemble of isolation trees to detect anomalous behavior patterns
    in network traffic with minimal computational overhead.

    Attributes:
        n_estimators: Number of isolation trees (default: 8)
        max_samples: Subsample size for each tree (default: 256)
        contamination: Expected proportion of anomalies (default: 0.05)
        anomaly_threshold: Score threshold for anomaly classification (default: 0.55)
        feature_dim: Dimensionality of feature vectors (default: 50)
        online_learning: Enable online model updates (default: True)
        update_frequency_sec: Model update interval (default: 300)
    """

    def __init__(
        self,
        n_estimators: int = 8,
        max_samples: int = 256,
        contamination: float = 0.05,
        anomaly_threshold: float = 0.55,
        feature_dim: int = 50,
        online_learning: bool = True,
        update_frequency_sec: float = 300.0,
        random_state: int = 42,
    ):
        """
        Initialize the Isolation Forest detector.

        Args:
            n_estimators: Number of isolation trees
            max_samples: Number of samples to draw for each tree
            contamination: Expected proportion of anomalies in dataset
            anomaly_threshold: Anomaly score threshold (0-1)
            feature_dim: Expected feature vector dimensionality
            online_learning: Whether to enable online model updates
            update_frequency_sec: Seconds between model updates
            random_state: Random seed for reproducibility
        """
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.contamination = contamination
        self.anomaly_threshold = anomaly_threshold
        self.feature_dim = feature_dim
        self.online_learning = online_learning
        self.update_frequency_sec = update_frequency_sec
        self.random_state = random_state

        # Initialize the isolation forest model
        self.model = SKLearnIsolationForest(
            n_estimators=n_estimators,
            max_samples=max_samples,
            contamination=contamination,
            max_features=1.0,
            bootstrap=False,
            random_state=random_state,
            n_jobs=-1,
        )

        # Feature scaling
        self.scaler = StandardScaler()

        # Online learning state
        self.training_buffer: List[np.ndarray] = []
        self.buffer_max_size = 10000
        self.last_update_time = 0.0
        self.is_trained = False
        # Calibration statistics are learned once from the training data.  The
        # previous implementation normalized each prediction batch independently,
        # which made scores depend on the other samples in that batch.
        self._score_low = None
        self._score_high = None

        # Performance tracking
        self.detection_times: List[float] = []
        self.num_detections = 0
        self.num_predictions = 0

        logger.info(
            f"Initialized IsolationForestDetector: "
            f"n_estimators={n_estimators}, max_samples={max_samples}, "
            f"contamination={contamination}, threshold={anomaly_threshold}"
        )

    def fit(self, X: np.ndarray) -> "IsolationForestDetector":
        """
        Train the isolation forest model.

        Args:
            X: Training data of shape (n_samples, feature_dim)

        Returns:
            self for method chaining
        """
        if X.shape[1] != self.feature_dim:
            raise ValueError(
                f"Expected {self.feature_dim} features, got {X.shape[1]}"
            )

        logger.info(f"Training Isolation Forest on {X.shape[0]} samples...")

        # Normalize features
        X_scaled = self.scaler.fit_transform(X)

        # Train model
        self.model.fit(X_scaled)
        raw_scores = -self.model.score_samples(X_scaled)
        self._score_low = float(np.percentile(raw_scores, 1.0))
        self._score_high = float(np.percentile(raw_scores, 99.0))
        if self._score_high <= self._score_low:
            self._score_high = self._score_low + 1e-12
        self.is_trained = True

        logger.info("Training complete")
        return self

    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """
        Predict anomaly labels and scores for input samples.

        Args:
            X: Feature vectors of shape (n_samples, feature_dim)

        Returns:
            Tuple of (labels, scores):
                - labels: Binary array (1=anomaly, 0=normal)
                - scores: Anomaly scores in [0, 1] (higher = more anomalous)
        """
        if not self.is_trained:
            raise RuntimeError("Model must be trained before prediction")

        if X.shape[1] != self.feature_dim:
            raise ValueError(
                f"Expected {self.feature_dim} features, got {X.shape[1]}"
            )

        start_time = time.time()

        # Scale features
        X_scaled = self.scaler.transform(X)

        # Isolation Forest returns larger negative values for more anomalous
        # observations.  Use the training calibration range so that a score has
        # the same meaning across prediction batches and single-sample calls.
        raw_scores = -self.model.score_samples(X_scaled)
        scores = (raw_scores - self._score_low) / (
            self._score_high - self._score_low
        )
        scores = np.clip(scores, 0.0, 1.0)

        # Apply threshold
        labels = (scores > self.anomaly_threshold).astype(int)

        # Track performance
        detection_time = (time.time() - start_time) * 1000  # ms
        self.detection_times.append(detection_time)
        self.num_predictions += len(X)
        self.num_detections += labels.sum()

        if len(self.detection_times) > 1000:
            self.detection_times = self.detection_times[-1000:]

        return labels, scores

    def predict_single(self, x: np.ndarray) -> Tuple[int, float]:
        """
        Predict anomaly label and score for a single sample.

        Args:
            x: Feature vector of shape (feature_dim,)

        Returns:
            Tuple of (label, score)
        """
        labels, scores = self.predict(x.reshape(1, -1))
        return labels[0], scores[0]

    def update_online(
        self, X: np.ndarray, current_time: float
    ) -> bool:
        """
        Update model with new samples (online learning).

        Args:
            X: New feature vectors of shape (n_samples, feature_dim)
            current_time: Current simulation time in seconds

        Returns:
            True if model was updated, False otherwise
        """
        if not self.online_learning:
            return False

        # Add to buffer
        for sample in X:
            self.training_buffer.append(sample)
            if len(self.training_buffer) > self.buffer_max_size:
                self.training_buffer.pop(0)

        # Check if it's time to update
        time_since_update = current_time - self.last_update_time
        if time_since_update < self.update_frequency_sec:
            return False

        # Update model with buffered samples
        if len(self.training_buffer) >= self.max_samples:
            buffer_array = np.array(self.training_buffer)
            logger.info(
                f"Online update: retraining with {len(self.training_buffer)} samples"
            )
            self.fit(buffer_array)
            self.last_update_time = current_time
            return True

        return False

    def get_statistics(self) -> Dict[str, float]:
        """
        Get detector performance statistics.

        Returns:
            Dictionary containing:
                - mean_detection_time_ms: Average detection latency
                - memory_footprint_kb: Estimated memory usage
                - detection_rate: Proportion of anomalies detected
                - num_predictions: Total predictions made
        """
        mean_time = (
            np.mean(self.detection_times) if self.detection_times else 0.0
        )

        # Estimate memory: model parameters + scaler + buffer
        model_memory = (
            self.n_estimators * self.max_samples * self.feature_dim * 4 / 1024
        )  # 4 bytes per float32
        scaler_memory = self.feature_dim * 8 / 1024  # mean + std
        buffer_memory = (
            len(self.training_buffer) * self.feature_dim * 8 / 1024
        )
        total_memory = model_memory + scaler_memory + buffer_memory

        detection_rate = (
            self.num_detections / self.num_predictions
            if self.num_predictions > 0
            else 0.0
        )

        return {
            "mean_detection_time_ms": mean_time,
            "memory_footprint_kb": total_memory,
            "detection_rate": detection_rate,
            "num_predictions": self.num_predictions,
            "num_detections": self.num_detections,
        }
