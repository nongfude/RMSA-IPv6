"""
Satellite Propagator using Skyfield/SGP4
Propagates satellite positions over time
"""

import numpy as np
from typing import Dict, List, Tuple, Optional
from skyfield.api import load, wgs84, EarthSatellite
from datetime import datetime, timedelta, timezone
from skyfield.framelib import itrs


class SatellitePropagator:
    """
    Propagates satellite orbits using SGP4 algorithm via Skyfield.

    Features:
    - Time-varying satellite positions (ECEF and geodetic)
    - Velocity vectors
    - Ground track computation
    """

    def __init__(self, config: Dict, walker_constellation):
        """
        Initialize satellite propagator.

        Args:
            config: Configuration dictionary
            walker_constellation: WalkerConstellation instance
        """
        self.config = config
        self.walker = walker_constellation
        value = config.get("epoch_utc", "2026-11-27T00:00:00+00:00")
        self.epoch = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if self.epoch.tzinfo is None:
            raise ValueError("epoch_utc must include a timezone")
        self.epoch = self.epoch.astimezone(timezone.utc)

        # Load Skyfield timescale
        self.ts = load.timescale()

        # Satellite objects
        self.satellite_objects = {}  # sat_id -> EarthSatellite

        # Position cache
        self.position_cache = {}  # (sat_id, time) -> position

        # Initialize satellites
        self._initialize_satellites()

    def _initialize_satellites(self):
        """Create Skyfield satellite objects from Walker constellation."""
        epoch = self.epoch

        for sat_id, params in self.walker.satellites.items():
            # Generate TLE
            line1, line2 = self.walker.generate_tle(sat_id, epoch)

            # Create satellite name
            sat_name = f"SAT_{sat_id}"

            # Create EarthSatellite object
            try:
                satellite = EarthSatellite(line1, line2, sat_name, self.ts)
                self.satellite_objects[sat_id] = satellite
            except Exception as e:
                raise RuntimeError(f"Failed to create satellite {sat_id}") from e

    def propagate(self, sat_id: int, time_sec: float) -> Optional[Dict]:
        """
        Propagate satellite to a specific time.

        Args:
            sat_id: Satellite ID
            time_sec: Simulation time in seconds from epoch

        Returns:
            Dictionary with position, velocity, and geodetic coordinates
        """
        if sat_id not in self.satellite_objects:
            return None

        # Check cache
        cache_key = (sat_id, time_sec)
        if cache_key in self.position_cache:
            return self.position_cache[cache_key]

        satellite = self.satellite_objects[sat_id]

        # Convert simulation time to Skyfield time
        epoch = self.epoch
        target_time = epoch + timedelta(seconds=time_sec)
        t = self.ts.from_datetime(target_time)

        # Compute satellite position
        geocentric = satellite.at(t)

        # ECEF position (km)
        fixed_position, fixed_velocity = geocentric.frame_xyz_and_velocity(itrs)
        position_km = fixed_position.km

        # Velocity (km/s)
        velocity_km_s = fixed_velocity.km_per_s

        # Geodetic coordinates
        subpoint = wgs84.geographic_position_of(geocentric)
        latitude_deg = subpoint.latitude.degrees
        longitude_deg = subpoint.longitude.degrees
        altitude_km = subpoint.elevation.km

        result = {
            'sat_id': sat_id,
            'time_sec': time_sec,
            'position_ecef_km': position_km,
            'velocity_ecef_km_s': velocity_km_s,
            'latitude_deg': latitude_deg,
            'longitude_deg': longitude_deg,
            'altitude_km': altitude_km
        }

        # Cache result
        self.position_cache[cache_key] = result

        return result

    def propagate_constellation(self, time_sec: float) -> Dict[int, Dict]:
        """
        Propagate all satellites in the constellation.

        Args:
            time_sec: Simulation time in seconds

        Returns:
            Dictionary mapping sat_id -> propagation result
        """
        results = {}

        for sat_id in self.satellite_objects.keys():
            result = self.propagate(sat_id, time_sec)
            if result:
                results[sat_id] = result

        return results

    def compute_distance(self, sat1_id: int, sat2_id: int,
                        time_sec: float) -> Optional[float]:
        """
        Compute distance between two satellites.

        Args:
            sat1_id: First satellite ID
            sat2_id: Second satellite ID
            time_sec: Simulation time

        Returns:
            Distance in km
        """
        pos1 = self.propagate(sat1_id, time_sec)
        pos2 = self.propagate(sat2_id, time_sec)

        if pos1 is None or pos2 is None:
            return None

        # Euclidean distance
        diff = pos1['position_ecef_km'] - pos2['position_ecef_km']
        distance = np.linalg.norm(diff)

        return distance

    def compute_ground_distance(self, sat_id: int, ground_lat: float,
                               ground_lon: float, time_sec: float) -> Optional[float]:
        """
        Compute slant range from satellite to ground location.

        Args:
            sat_id: Satellite ID
            ground_lat: Ground latitude (degrees)
            ground_lon: Ground longitude (degrees)
            time_sec: Simulation time

        Returns:
            Slant range in km
        """
        sat_pos = self.propagate(sat_id, time_sec)
        if sat_pos is None:
            return None

        # Convert ground location to ECEF
        ground_ecef = self._geodetic_to_ecef(ground_lat, ground_lon, 0.0)

        # Compute distance
        diff = sat_pos['position_ecef_km'] - ground_ecef
        distance = np.linalg.norm(diff)

        return distance

    def _geodetic_to_ecef(self, lat_deg: float, lon_deg: float,
                         alt_km: float) -> np.ndarray:
        """
        Convert geodetic coordinates to ECEF.

        Args:
            lat_deg: Latitude in degrees
            lon_deg: Longitude in degrees
            alt_km: Altitude in km

        Returns:
            ECEF coordinates [x, y, z] in km
        """
        # WGS84 parameters
        a = 6378.137  # Semi-major axis (km)
        f = 1.0 / 298.257223563  # Flattening
        e2 = 2 * f - f**2  # Eccentricity squared

        lat_rad = np.radians(lat_deg)
        lon_rad = np.radians(lon_deg)

        # Radius of curvature in prime vertical
        N = a / np.sqrt(1 - e2 * np.sin(lat_rad)**2)

        # ECEF coordinates
        x = (N + alt_km) * np.cos(lat_rad) * np.cos(lon_rad)
        y = (N + alt_km) * np.cos(lat_rad) * np.sin(lon_rad)
        z = (N * (1 - e2) + alt_km) * np.sin(lat_rad)

        return np.array([x, y, z])

    def get_orbital_velocity(self, sat_id: int, time_sec: float) -> Optional[float]:
        """
        Get satellite orbital velocity magnitude.

        Args:
            sat_id: Satellite ID
            time_sec: Simulation time

        Returns:
            Velocity magnitude in km/s
        """
        result = self.propagate(sat_id, time_sec)
        if result is None:
            return None

        velocity = result['velocity_ecef_km_s']
        speed = np.linalg.norm(velocity)

        return speed

    def predict_ground_track(self, sat_id: int, start_time: float,
                            duration_sec: float, step_sec: float = 60.0) -> List[Tuple[float, float]]:
        """
        Predict satellite ground track over time.

        Args:
            sat_id: Satellite ID
            start_time: Start time (seconds)
            duration_sec: Duration to predict (seconds)
            step_sec: Time step for predictions (seconds)

        Returns:
            List of (latitude, longitude) tuples
        """
        track = []
        current_time = start_time

        while current_time <= start_time + duration_sec:
            result = self.propagate(sat_id, current_time)
            if result:
                track.append((result['latitude_deg'], result['longitude_deg']))
            current_time += step_sec

        return track

    def clear_cache(self):
        """Clear position cache to free memory."""
        self.position_cache.clear()

    def get_cache_size(self) -> int:
        """Get number of cached positions."""
        return len(self.position_cache)
