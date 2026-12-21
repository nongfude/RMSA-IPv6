"""
IPv6 Address Management for LEO Satellite Network
Implements hierarchical addressing scheme
"""

import ipaddress
from typing import Dict, Optional, List


class IPv6AddressManager:
    """
    Manages IPv6 address allocation for LEO satellite network.

    Addressing scheme (from paper Section II-A):
    - Prefix: 2001:db8::/32 (documentation prefix for simulation)
    - Hierarchical allocation:
      - /40: Orbital planes
      - /48: Satellites within plane
      - /64: User terminals
    """

    def __init__(self, config: Dict):
        """
        Initialize IPv6 address manager.

        Args:
            config: Configuration with network parameters
        """
        self.config = config

        # Base prefix
        network_cfg = config.get('network', {})
        prefix_str = network_cfg.get('ipv6_prefix', '2001:db8::/32')
        self.base_network = ipaddress.IPv6Network(prefix_str)

        # Address allocations
        self.plane_prefixes = {}  # plane_id -> /40 prefix
        self.satellite_prefixes = {}  # sat_id -> /48 prefix
        self.user_addresses = {}  # user_id -> /128 address
        self.ground_addresses = {}  # ground_id -> /128 address

        # Reverse mappings
        self.address_to_node = {}  # str(address) -> node_id

    def allocate_plane_prefix(self, plane_id: int) -> ipaddress.IPv6Network:
        """
        Allocate /40 prefix for an orbital plane.

        Args:
            plane_id: Orbital plane ID (0-71 for Walker 72:22:1)

        Returns:
            IPv6 network prefix for the plane
        """
        if plane_id in self.plane_prefixes:
            return self.plane_prefixes[plane_id]

        # Create /40 prefix: base_prefix + plane_id in next byte
        # Example: 2001:db8:XX00::/40 where XX is plane_id
        base_int = int(self.base_network.network_address)
        plane_offset = plane_id << 88  # Shift to /40 position
        plane_address = ipaddress.IPv6Address(base_int + plane_offset)
        plane_prefix = ipaddress.IPv6Network(f"{plane_address}/40", strict=False)

        self.plane_prefixes[plane_id] = plane_prefix
        return plane_prefix

    def allocate_satellite_prefix(self, satellite_id: int,
                                  plane_id: int,
                                  sat_index_in_plane: int) -> ipaddress.IPv6Network:
        """
        Allocate /48 prefix for a satellite.

        Args:
            satellite_id: Global satellite ID
            plane_id: Orbital plane ID
            sat_index_in_plane: Satellite index within plane (0-21)

        Returns:
            IPv6 network prefix for the satellite
        """
        if satellite_id in self.satellite_prefixes:
            return self.satellite_prefixes[satellite_id]

        # Get plane prefix
        plane_prefix = self.allocate_plane_prefix(plane_id)

        # Create /48 prefix: plane_prefix + sat_index
        # Example: 2001:db8:XX YY::/48 where YY is sat_index
        plane_int = int(plane_prefix.network_address)
        sat_offset = sat_index_in_plane << 80  # Shift to /48 position
        sat_address = ipaddress.IPv6Address(plane_int + sat_offset)
        sat_prefix = ipaddress.IPv6Network(f"{sat_address}/48", strict=False)

        self.satellite_prefixes[satellite_id] = sat_prefix
        return sat_prefix

    def allocate_user_address(self, user_id: int,
                             serving_satellite: int) -> ipaddress.IPv6Address:
        """
        Allocate /128 address for a user terminal.

        Args:
            user_id: User terminal ID
            serving_satellite: Current serving satellite ID

        Returns:
            IPv6 address for the user
        """
        if user_id in self.user_addresses:
            return self.user_addresses[user_id]

        # Get satellite prefix
        if serving_satellite not in self.satellite_prefixes:
            # Need to allocate satellite first
            # Assume satellite numbering: sat_id = plane_id * 22 + index
            plane_id = serving_satellite // 22
            sat_index = serving_satellite % 22
            self.allocate_satellite_prefix(serving_satellite, plane_id, sat_index)

        sat_prefix = self.satellite_prefixes[serving_satellite]

        # Create /128 address: sat_prefix + user_id
        sat_int = int(sat_prefix.network_address)
        user_offset = (user_id % 65536)  # Use last 16 bits for user ID
        user_address = ipaddress.IPv6Address(sat_int + user_offset)

        self.user_addresses[user_id] = user_address
        self.address_to_node[str(user_address)] = user_id

        return user_address

    def allocate_ground_address(self, ground_id: int) -> ipaddress.IPv6Address:
        """
        Allocate /128 address for a ground station.

        Args:
            ground_id: Ground station ID

        Returns:
            IPv6 address for the ground station
        """
        if ground_id in self.ground_addresses:
            return self.ground_addresses[ground_id]

        # Ground stations use a dedicated block
        # Example: 2001:db8:ff00::XXXX where XXXX is ground_id
        base_int = int(self.base_network.network_address)
        ground_block_offset = 0xFF << 104  # Reserved block for ground stations
        ground_offset = ground_id
        ground_address = ipaddress.IPv6Address(base_int + ground_block_offset + ground_offset)

        self.ground_addresses[ground_id] = ground_address
        self.address_to_node[str(ground_address)] = ground_id

        return ground_address

    def get_node_address(self, node_id: int, node_type: str) -> Optional[ipaddress.IPv6Address]:
        """
        Get IPv6 address for a node.

        Args:
            node_id: Node identifier
            node_type: 'satellite', 'user', or 'ground_station'

        Returns:
            IPv6 address or None if not allocated
        """
        if node_type == 'satellite':
            prefix = self.satellite_prefixes.get(node_id)
            return prefix.network_address if prefix else None
        elif node_type == 'user':
            return self.user_addresses.get(node_id)
        elif node_type == 'ground_station':
            return self.ground_addresses.get(node_id)
        return None

    def lookup_node_by_address(self, address: str) -> Optional[int]:
        """
        Reverse lookup: get node ID from IPv6 address.

        Args:
            address: IPv6 address string

        Returns:
            Node ID or None if not found
        """
        return self.address_to_node.get(address)

    def update_user_address(self, user_id: int, new_serving_satellite: int) -> ipaddress.IPv6Address:
        """
        Update user address after handoff (mobility support).

        Args:
            user_id: User terminal ID
            new_serving_satellite: New serving satellite ID

        Returns:
            New IPv6 address
        """
        # Remove old address
        if user_id in self.user_addresses:
            old_address = self.user_addresses[user_id]
            del self.address_to_node[str(old_address)]
            del self.user_addresses[user_id]

        # Allocate new address under new satellite
        return self.allocate_user_address(user_id, new_serving_satellite)

    def is_same_subnet(self, node1_id: int, node2_id: int,
                      node1_type: str, node2_type: str,
                      prefix_len: int = 48) -> bool:
        """
        Check if two nodes are in the same subnet.

        Args:
            node1_id: First node ID
            node2_id: Second node ID
            node1_type: First node type
            node2_type: Second node type
            prefix_len: Subnet prefix length to compare

        Returns:
            True if nodes share the same subnet
        """
        addr1 = self.get_node_address(node1_id, node1_type)
        addr2 = self.get_node_address(node2_id, node2_type)

        if addr1 is None or addr2 is None:
            return False

        # Compare network portions
        network1 = ipaddress.IPv6Network(f"{addr1}/{prefix_len}", strict=False)
        network2 = ipaddress.IPv6Network(f"{addr2}/{prefix_len}", strict=False)

        return network1 == network2

    def get_routing_prefix(self, satellite_id: int) -> Optional[str]:
        """
        Get the routing prefix advertised by a satellite.

        Args:
            satellite_id: Satellite ID

        Returns:
            Prefix string (e.g., "2001:db8:1200::/48")
        """
        prefix = self.satellite_prefixes.get(satellite_id)
        return str(prefix) if prefix else None

    def get_address_allocation_summary(self) -> Dict:
        """Get summary of address allocations."""
        return {
            'total_planes': len(self.plane_prefixes),
            'total_satellites': len(self.satellite_prefixes),
            'total_users': len(self.user_addresses),
            'total_ground_stations': len(self.ground_addresses),
            'base_prefix': str(self.base_network)
        }

    def validate_address(self, address_str: str) -> bool:
        """
        Validate if an address belongs to this network.

        Args:
            address_str: IPv6 address string

        Returns:
            True if address is within base network
        """
        try:
            address = ipaddress.IPv6Address(address_str)
            return address in self.base_network
        except ValueError:
            return False
