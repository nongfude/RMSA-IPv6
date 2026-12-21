"""
Baseline Protocol Implementations for Comparison
Implements Baseline-1, Baseline-2, and Baseline-3 from paper
"""

from .single_path import SinglePathBaseline
from .static_multipath import StaticMultiPathBaseline
from .mptcp_satellite import MPTCPSatelliteBaseline

__all__ = [
    'SinglePathBaseline',
    'StaticMultiPathBaseline',
    'MPTCPSatelliteBaseline'
]
