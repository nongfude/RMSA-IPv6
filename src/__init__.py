"""
RMSA-IPv6: Resilient Multi-homing Security Architecture for IPv6-based LEO Networks

A simulation framework for evaluating resilient multi-homing security architectures
in IPv6-based low Earth orbit (LEO) mega-constellation networks.
"""

__version__ = "1.0.0"
__author__ = "RMSA-IPv6 Contributors"
__license__ = "MIT"

from . import perception
from . import decision
from . import execution
from . import network
from . import orbit
from . import attacks
from . import simulation

__all__ = [
    "perception",
    "decision",
    "execution",
    "network",
    "orbit",
    "attacks",
    "simulation",
]
