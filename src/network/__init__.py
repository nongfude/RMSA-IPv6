"""
Network Simulation Layer
Handles topology, routing, traffic generation, and IPv6 addressing
"""

from .topology import DynamicTopology
from .routing import MultiPathRouter
from .traffic_generator import TrafficGenerator
from .ipv6_addressing import IPv6AddressManager

__all__ = [
    'DynamicTopology',
    'MultiPathRouter',
    'TrafficGenerator',
    'IPv6AddressManager'
]
