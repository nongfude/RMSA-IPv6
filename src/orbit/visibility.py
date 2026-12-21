"""
Visibility Calculator
Computes satellite visibility from ground stations and user terminals
"""

import numpy as np
from typing import Dict, List, Tuple, Optional, Set


class VisibilityCalculator:
    """
    Calculates visibility and link geometry between satellites and ground nodes.

    Features:
    - Elevation angle computation
    - Line-of-sight checks
    - ISL visibility
    - Visibility duration prediction
    """

    def __init__(self, config: Dict):
        """
        Initialize visibility calculator.

        Args:
            config: Configuration dictionary
        """
        self.config = config

        # Visibility constraints
        self.min_elevation_deg = config.get('visibility', {}).get(
            'min_elevation_deg', 10.0
        )
        self.max_isl_distance_km = config.get('visibility', {}).get(
            'max_isl_distance_km', 5000.0
        )

        # Earth parameters
        self.earth_radius_km = 6371.0

    def compute_elevation_angle(self, sat_position_ecef: np.ndarray,
                               ground_position_ecef: np.ndarray) -> float:
        """
        Compute elevation angle from ground to satellite.

        Args:
            sat_position_ecef: Satellite ECEF position (km)
            ground_position_ecef: Ground ECEF position (km)

        Returns:
            Elevation angle in degrees
        """
        # Vector from ground to satellite
        los_vector = sat_position_ecef - ground_position_ecef

        # Local up vector (radial from Earth center through ground point)
        up_vector = ground_position_ecef / np.linalg.norm(ground_position_ecef)

        # Elevation angle
        los_norm = np.linalg.norm(los_vector)
        if los_norm == 0:
            return 0.0

        los_unit = los_vector / los_norm
        sin_elevation = np.dot(los_unit, up_vector)

        elevation_rad = np.arcsin(np.clip(sin_elevation, -1.0, 1.0))
        elevation_deg = np.degrees(elevation_rad)

        return elevation_deg

    def compute_azimuth_angle(self, sat_position_ecef: np.ndarray,
                            ground_lat: float, ground_lon: float,
                            ground_position_ecef: np.ndarray) -> float:
        """
        Compute azimuth angle from ground to satellite.

        Args:
            sat_position_ecef: Satellite ECEF position (km)
            ground_lat: Ground latitude (degrees)
            ground_lon: Ground longitude (degrees)
            ground_position_ecef: Ground ECEF position (km)

        Returns:
            Azimuth angle in degrees (0-360, North=0)
        """
        # Vector from ground to satellite
        los_vector = sat_position_ecef - ground_position_ecef

        # Convert to ENU (East-North-Up) coordinates
        lat_rad = np.radians(ground_lat)
        lon_rad = np.radians(ground_lon)

        # Rotation matrix ECEF -> ENU
        sin_lat = np.sin(lat_rad)
        cos_lat = np.cos(lat_rad)
        sin_lon = np.sin(lon_rad)
        cos_lon = np.cos(lon_rad)

        R = np.array([
            [-sin_lon, cos_lon, 0],
            [-sin_lat * cos_lon, -sin_lat * sin_lon, cos_lat],
            [cos_lat * cos_lon, cos_lat * sin_lon, sin_lat]
        ])

        # Transform LOS to ENU
        enu = R @ los_vector

        # Azimuth from North (clockwise)
        azimuth_rad = np.arctan2(enu[0], enu[1])  # East, North
        azimuth_deg = np.degrees(azimuth_rad)

        # Normalize to [0, 360)
        if azimuth_deg < 0:
            azimuth_deg += 360.0

        return azimuth_deg

    def is_visible(self, sat_position_ecef: np.ndarray,
                  ground_position_ecef: np.ndarray) -> bool:
        """
        Check if satellite is visible from ground location.

        Args:
            sat_position_ecef: Satellite ECEF position (km)
            ground_position_ecef: Ground ECEF position (km)

        Returns:
            True if satellite is above minimum elevation
        """
        elevation = self.compute_elevation_angle(sat_position_ecef, ground_position_ecef)
        return elevation >= self.min_elevation_deg

    def compute_visibility_for_ground(self, sat_positions: Dict[int, np.ndarray],
                                     ground_lat: float, ground_lon: float,
                                     ground_alt_km: float = 0.0) -> Dict[int, Dict]:
        """
        Compute visibility for all satellites from a ground location.

        Args:
            sat_positions: Dictionary mapping sat_id -> ECEF position
            ground_lat: Ground latitude (degrees)
            ground_lon: Ground longitude (degrees)
            ground_alt_km: Ground altitude (km)

        Returns:
            Dictionary of visible satellites with link metrics
        """
        # Convert ground location to ECEF
        ground_ecef = self._geodetic_to_ecef(ground_lat, ground_lon, ground_alt_km)

        visible_sats = {}

        for sat_id, sat_pos in sat_positions.items():
            if self.is_visible(sat_pos, ground_ecef):
                # Compute link metrics
                elevation = self.compute_elevation_angle(sat_pos, ground_ecef)
                azimuth = self.compute_azimuth_angle(sat_pos, ground_lat, ground_lon, ground_ecef)
                slant_range = np.linalg.norm(sat_pos - ground_ecef)

                visible_sats[sat_id] = {
                    'elevation_angle_deg': elevation,
                    'azimuth_angle_deg': azimuth,
                    'slant_range_km': slant_range,
                    'distance_km': slant_range
                }

        return visible_sats

    def compute_isl_visibility(self, sat_positions: Dict[int, np.ndarray],
                              max_neighbors: int = 4) -> Dict[Tuple[int, int], Dict]:
        """
        Compute ISL visibility between satellites.

        Args:
            sat_positions: Dictionary mapping sat_id -> ECEF position
            max_neighbors: Maximum ISL neighbors per satellite

        Returns:
            Dictionary of visible ISLs with link metrics
        """
        if not isinstance(max_neighbors, int) or max_neighbors < 0:
            raise ValueError('max_neighbors must be a nonnegative integer')
        sat_ids = sorted(sat_positions)
        positions = {node: np.asarray(sat_positions[node], dtype=float) for node in sat_ids}
        if any(p.shape != (3,) or not np.isfinite(p).all() for p in positions.values()):
            raise ValueError('Satellite positions must be finite three-dimensional vectors')
        # Deterministic nearest-edge greedy matching, degree-bounded at BOTH ends.
        candidates = []
        for i, u in enumerate(sat_ids):
            for v in sat_ids[i+1:]:
                distance = float(np.linalg.norm(positions[u] - positions[v]))
                if 0 < distance <= self.max_isl_distance_km and self._has_line_of_sight(positions[u], positions[v]):
                    candidates.append((distance, u, v))
        degree = dict.fromkeys(sat_ids, 0)
        visible_isls = {}
        for distance, u, v in sorted(candidates):
            if degree[u] < max_neighbors and degree[v] < max_neighbors:
                visible_isls[(u, v)] = {'distance_km': distance}
                degree[u] += 1
                degree[v] += 1
        return visible_isls

    def _has_line_of_sight(self, pos1: np.ndarray, pos2: np.ndarray) -> bool:
        """
        Check if line-of-sight exists between two satellites (no Earth obstruction).

        Args:
            pos1: First satellite ECEF position (km)
            pos2: Second satellite ECEF position (km)

        Returns:
            True if clear line of sight
        """
        # Check if line segment intersects Earth sphere
        # Vector from pos1 to pos2
        v = pos2 - pos1
        v_norm = np.linalg.norm(v)

        if v_norm == 0:
            return False

        # Closest point on line to Earth center
        t = -np.dot(pos1, v) / (v_norm ** 2)
        t = np.clip(t, 0, 1)  # Clamp to segment

        closest_point = pos1 + t * v
        closest_distance = np.linalg.norm(closest_point)

        # Check if closest point is above Earth surface
        return closest_distance > self.earth_radius_km

    def predict_visibility_duration(self, sat_velocity_km_s: np.ndarray,
                                   current_elevation_deg: float,
                                   ground_position_ecef: np.ndarray) -> float:
        """
        Estimate remaining visibility time for a satellite pass.

        Args:
            sat_velocity_km_s: Satellite velocity vector (km/s)
            current_elevation_deg: Current elevation angle (degrees)
            ground_position_ecef: Ground position (km)

        Returns:
            Estimated remaining visibility time (seconds)
        """
        # Simple estimate based on current elevation and typical pass duration
        # Higher elevation = satellite near zenith = less remaining time

        if current_elevation_deg < self.min_elevation_deg:
            return 0.0

        # Typical LEO pass duration: ~10 minutes (600 sec)
        # Peak elevation around 5 minutes in
        max_pass_duration = 600.0

        # Linear approximation: higher elevation = later in pass
        elevation_fraction = (current_elevation_deg - self.min_elevation_deg) / (90.0 - self.min_elevation_deg)

        # Time since pass start (estimated)
        time_since_start = elevation_fraction * max_pass_duration / 2

        # Remaining time
        remaining_time = max_pass_duration - time_since_start

        return max(0.0, remaining_time)

    def _geodetic_to_ecef(self, lat_deg: float, lon_deg: float,
                         alt_km: float) -> np.ndarray:
        """Convert geodetic coordinates to ECEF."""
        # WGS84 parameters
        a = 6378.137  # Semi-major axis (km)
        f = 1.0 / 298.257223563  # Flattening
        e2 = 2 * f - f**2  # Eccentricity squared

        lat_rad = np.radians(lat_deg)
        lon_rad = np.radians(lon_deg)

        # Radius of curvature
        N = a / np.sqrt(1 - e2 * np.sin(lat_rad)**2)

        # ECEF coordinates
        x = (N + alt_km) * np.cos(lat_rad) * np.cos(lon_rad)
        y = (N + alt_km) * np.cos(lat_rad) * np.sin(lon_rad)
        z = (N * (1 - e2) + alt_km) * np.sin(lat_rad)

        return np.array([x, y, z])

    def compute_doppler_shift(self, sat_velocity_km_s: np.ndarray,
                             ground_position_ecef: np.ndarray,
                             sat_position_ecef: np.ndarray,
                             frequency_ghz: float = 28.0) -> float:
        """
        Compute Doppler frequency shift.

        Args:
            sat_velocity_km_s: Satellite velocity (km/s)
            ground_position_ecef: Ground position (km)
            sat_position_ecef: Satellite position (km)
            frequency_ghz: Carrier frequency (GHz)

        Returns:
            Doppler shift in Hz
        """
        # Speed of light (km/s)
        c = 299792.458

        # Line-of-sight unit vector
        los_vector = sat_position_ecef - ground_position_ecef
        los_unit = los_vector / np.linalg.norm(los_vector)

        # Radial velocity (component along LOS)
        radial_velocity = np.dot(sat_velocity_km_s, los_unit)

        # Doppler shift
        doppler_shift_hz = -(radial_velocity / c) * (frequency_ghz * 1e9)

        return doppler_shift_hz
