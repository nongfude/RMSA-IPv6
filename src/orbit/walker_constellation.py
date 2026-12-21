"""
Walker Constellation Generator
Implements Walker 72:22:1 constellation configuration
"""

import numpy as np
from typing import Dict, List, Tuple
from skyfield.api import load, wgs84, EarthSatellite
from skyfield.sgp4lib import EarthSatellite as SGP4Satellite
from datetime import datetime, timedelta


class WalkerConstellation:
    """
    Generates Walker constellation satellite parameters.

    From paper: Walker 72/22/1 notation
    - Total satellites: 1,584
    - Number of planes: 72
    - Satellites per plane: 22
    - Relative spacing: 1
    - Altitude: 550 km
    - Inclination: 53°
    """

    def __init__(self, config: Dict):
        """
        Initialize Walker constellation.

        Args:
            config: Configuration with constellation parameters
        """
        self.config = config

        # Constellation parameters from config/constellation.yaml
        const_cfg = config.get('constellation', {})
        self.total_satellites = const_cfg.get('total_satellites', 1584)
        self.num_planes = const_cfg.get('num_planes', 72)
        self.sats_per_plane = const_cfg.get('satellites_per_plane', 22)
        self.relative_spacing = const_cfg.get('relative_spacing', const_cfg.get('phase_factor', 1))
        self.altitude_km = const_cfg.get('altitude_km', 550.0)
        self.inclination_deg = const_cfg.get('inclination_deg', 53.0)

        if self.total_satellites != self.num_planes * self.sats_per_plane:
            raise ValueError('Constellation size must equal planes times satellites per plane')
        if not 0 <= self.relative_spacing < self.num_planes:
            raise ValueError('Walker phase factor must be in [0, number of planes)')

        # Derived parameters
        self.semi_major_axis_km = 6371.0 + self.altitude_km  # Earth radius + altitude
        self.orbital_period_sec = self._compute_orbital_period()

        # Satellite catalog
        self.satellites = {}  # sat_id -> orbital parameters

    def _compute_orbital_period(self) -> float:
        """
        Compute orbital period using Kepler's third law.

        Returns:
            Orbital period in seconds
        """
        # Earth's gravitational parameter (km^3/s^2)
        mu = 398600.4418

        # Kepler's third law: T = 2π√(a³/μ)
        a = self.semi_major_axis_km
        period = 2 * np.pi * np.sqrt(a**3 / mu)

        return period

    def generate_constellation(self) -> Dict[int, Dict]:
        """
        Generate all satellite orbital parameters.

        Returns:
            Dictionary mapping sat_id -> orbital parameters
        """
        sat_id = 0

        for plane_idx in range(self.num_planes):
            # RAAN (Right Ascension of Ascending Node) for this plane
            raan_deg = (360.0 / self.num_planes) * plane_idx

            for sat_idx in range(self.sats_per_plane):
                # True anomaly for this satellite in the plane
                # Phase offset based on Walker relative spacing parameter
                phase_offset = (360.0 / self.total_satellites) * self.relative_spacing * plane_idx
                true_anomaly_deg = (360.0 / self.sats_per_plane) * sat_idx + phase_offset
                true_anomaly_deg = true_anomaly_deg % 360.0

                # Create satellite parameters
                sat_params = {
                    'sat_id': sat_id,
                    'plane_id': plane_idx,
                    'sat_index_in_plane': sat_idx,
                    'semi_major_axis_km': self.semi_major_axis_km,
                    'eccentricity': 0.0,  # Circular orbit
                    'inclination_deg': self.inclination_deg,
                    'raan_deg': raan_deg,
                    'argument_of_perigee_deg': 0.0,  # Circular orbit
                    'true_anomaly_deg': true_anomaly_deg,
                    'mean_motion_rev_per_day': 86400.0 / self.orbital_period_sec,
                    'epoch': datetime.fromisoformat(self.config.get('epoch_utc', '2026-11-27T00:00:00+00:00').replace('Z', '+00:00'))
                }

                self.satellites[sat_id] = sat_params
                sat_id += 1

        return self.satellites

    def get_satellite_params(self, sat_id: int) -> Dict:
        """Get orbital parameters for a specific satellite."""
        return self.satellites.get(sat_id, {})

    def get_plane_satellites(self, plane_id: int) -> List[int]:
        """Get all satellite IDs in a specific plane."""
        return [
            sat_id for sat_id, params in self.satellites.items()
            if params['plane_id'] == plane_id
        ]

    def get_neighboring_satellites(self, sat_id: int) -> Dict[str, int]:
        """
        Get neighboring satellites for ISL connectivity.

        Returns:
            Dictionary with 'intra_plane_prev', 'intra_plane_next',
            'inter_plane_left', 'inter_plane_right' neighbor IDs
        """
        if sat_id not in self.satellites:
            return {}

        params = self.satellites[sat_id]
        plane_id = params['plane_id']
        sat_idx = params['sat_index_in_plane']

        neighbors = {}

        # Intra-plane neighbors (same plane, adjacent satellites)
        prev_idx = (sat_idx - 1) % self.sats_per_plane
        next_idx = (sat_idx + 1) % self.sats_per_plane

        neighbors['intra_plane_prev'] = plane_id * self.sats_per_plane + prev_idx
        neighbors['intra_plane_next'] = plane_id * self.sats_per_plane + next_idx

        # Inter-plane neighbors (adjacent planes, same index)
        left_plane = (plane_id - 1) % self.num_planes
        right_plane = (plane_id + 1) % self.num_planes

        neighbors['inter_plane_left'] = left_plane * self.sats_per_plane + sat_idx
        neighbors['inter_plane_right'] = right_plane * self.sats_per_plane + sat_idx

        return neighbors

    def generate_tle(self, sat_id: int, epoch: datetime) -> Tuple[str, str]:
        """
        Generate Two-Line Element (TLE) for a satellite.

        Args:
            sat_id: Satellite ID
            epoch: Epoch time for TLE

        Returns:
            Tuple of (line1, line2) TLE strings
        """
        if sat_id not in self.satellites:
            return ("", "")

        params = self.satellites[sat_id]

        # TLE Line 1
        # Format: 1 NNNNNC NNNNNAAA NNNNN.NNNNNNNN +.NNNNNNNN +NNNNN-N +NNNNN-N N NNNNN
        sat_number = sat_id + 1  # TLE uses 1-based indexing
        classification = 'U'  # Unclassified
        intl_designator = f"{epoch.year % 100:02d}001{sat_id % 999:03d}"

        # Epoch (year and day of year with fraction)
        day_of_year = epoch.timetuple().tm_yday
        fraction_of_day = (epoch.hour * 3600 + epoch.minute * 60 + epoch.second) / 86400.0
        epoch_day = day_of_year + fraction_of_day
        epoch_str = f"{epoch.year % 100:02d}{epoch_day:012.8f}"

        # Mean motion derivatives (scientific notation format)
        mean_motion_dot = " -.00002182"  # Small drag term for realism
        bstar_drag = " -11606-4"  # Ballistic coefficient

        # Compute checksum for line 1
        line1_data = f"1 {sat_number:05d}U {intl_designator} {epoch_str}{mean_motion_dot}  00000-0{bstar_drag} 0    0"
        checksum1 = self._compute_tle_checksum(line1_data)
        line1 = line1_data + str(checksum1)

        # TLE Line 2 with proper formatting
        inclination = params['inclination_deg']
        raan = params['raan_deg']
        eccentricity_str = f"{int(params['eccentricity'] * 10000000):07d}"
        arg_perigee = params['argument_of_perigee_deg']
        mean_anomaly = params['true_anomaly_deg']  # Use true anomaly as mean anomaly for circular orbit
        mean_motion = params['mean_motion_rev_per_day']
        rev_number = 1

        line2_data = f"2 {sat_number:05d} {inclination:8.4f} {raan:8.4f} {eccentricity_str} {arg_perigee:8.4f} {mean_anomaly:8.4f} {mean_motion:11.8f}{rev_number:5d}"
        checksum2 = self._compute_tle_checksum(line2_data)
        line2 = line2_data + str(checksum2)

        return (line1, line2)

    def _compute_tle_checksum(self, line: str) -> int:
        """
        Compute TLE checksum (modulo 10 sum of digits and minus signs).

        Args:
            line: TLE line without checksum

        Returns:
            Single digit checksum
        """
        checksum = 0
        for char in line:
            if char.isdigit():
                checksum += int(char)
            elif char == '-':
                checksum += 1
        return checksum % 10

    def get_constellation_statistics(self) -> Dict:
        """Get constellation statistics."""
        return {
            'total_satellites': self.total_satellites,
            'num_planes': self.num_planes,
            'sats_per_plane': self.sats_per_plane,
            'altitude_km': self.altitude_km,
            'inclination_deg': self.inclination_deg,
            'orbital_period_min': self.orbital_period_sec / 60.0,
            'coverage_area_km2': self._estimate_coverage_area()
        }

    def _estimate_coverage_area(self) -> float:
        """
        Estimate single satellite coverage area.

        Returns:
            Coverage area in km²
        """
        # Minimum elevation angle (typically 10° for LEO)
        min_elevation_deg = 10.0
        min_elevation_rad = np.radians(min_elevation_deg)

        # Earth radius
        R_e = 6371.0

        # Satellite altitude
        h = self.altitude_km

        # Half-angle of coverage cone
        rho = np.arccos(R_e * np.cos(np.pi / 2 - min_elevation_rad) / (R_e + h))

        # Coverage radius on Earth's surface
        coverage_radius_rad = np.pi / 2 - min_elevation_rad - rho
        coverage_radius_km = R_e * coverage_radius_rad

        # Coverage area (circular footprint)
        coverage_area = np.pi * coverage_radius_km**2

        return coverage_area
