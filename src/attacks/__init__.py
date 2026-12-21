"""
Attack injection modules for LEO satellite network simulation.

Implements multiple attack types:
- RF Jamming: Disrupts user-satellite links
- Routing Manipulation: Corrupts routing tables (BGP-style)
- DDoS Attack: Floods ground stations with malicious traffic
- Coordinated Attack: Combines multiple attack vectors
- Distributed Satellite DDoS: Floods multiple satellite nodes
- Blackhole Attack: Malicious satellites drop all packets
- Link Flooding: Concentrated attack on satellite links
- Adaptive Jamming: Dynamic jamming that adapts to routing
"""

from .rf_jamming import RFJammingAttack
from .routing_manipulation import RoutingManipulationAttack
from .ddos_attack import DDoSAttack
from .coordinated_attack import CoordinatedAttack
from .distributed_satellite_ddos import DistributedSatelliteDDoS
from .blackhole_attack import BlackholeAttack
from .link_flooding_attack import LinkFloodingAttack
from .adaptive_jamming import AdaptiveJammingAttack

__all__ = [
    'RFJammingAttack',
    'RoutingManipulationAttack',
    'DDoSAttack',
    'CoordinatedAttack',
    'DistributedSatelliteDDoS',
    'BlackholeAttack',
    'LinkFloodingAttack',
    'AdaptiveJammingAttack',
]
