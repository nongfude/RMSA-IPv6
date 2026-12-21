"""
Perception Layer: Anomaly Detection and Feature Extraction

This module implements the perception layer of RMSA-IPv6, responsible for:
- Network traffic monitoring and feature extraction
- Isolation Forest-based anomaly detection
- Real-time threat detection with 6.3ms latency
"""

from .isolation_forest import IsolationForestDetector
from .feature_extractor import FeatureExtractor

__all__ = [
    "IsolationForestDetector",
    "FeatureExtractor",
]
