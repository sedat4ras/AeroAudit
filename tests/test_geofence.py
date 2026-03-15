"""
AeroAudit Geofence Tests

Tests for GPS boundary validation, distance calculations,
and compliance enforcement for out-of-bounds waypoints.
"""

from __future__ import annotations

import pytest

from core.models import AuthorizedZone, GeofenceResult, GpsWaypoint
from core.parser import parse_gps
from utils.geofence import validate_flight_path, _calculate_distance_outside


# ===========================================================================
# Distance Calculation Tests
# ===========================================================================


class TestDistanceCalculation:
    """Tests for the distance-from-zone-edge calculation."""

    def test_inside_waypoint_zero_distance(self, in_bounds_waypoint, authorized_zone):
        """A waypoint inside the zone should have 0.0 distance."""
        distance = _calculate_distance_outside(in_bounds_waypoint, authorized_zone)
        assert distance == 0.0

    def test_outside_waypoint_positive_distance(self, oob_waypoint, authorized_zone):
        """A waypoint outside the zone should have a positive distance."""
        distance = _calculate_distance_outside(oob_waypoint, authorized_zone)
        assert distance > 0.0

    def test_oob_distance_is_reasonable(self, oob_waypoint, authorized_zone):
        """Distance for a point ~0.001 deg north should be ~100-150m."""
        distance = _calculate_distance_outside(oob_waypoint, authorized_zone)
        # 0.001 degrees latitude is roughly 111 meters
        assert 50 < distance < 300

    def test_boundary_edge_exact(self, authorized_zone):
        """A waypoint exactly on the boundary edge should be in bounds (distance=0)."""
        edge_wp = GpsWaypoint(
            timestamp="2025-06-15T09:30:00Z",
            latitude=authorized_zone.max_latitude,  # Exactly on edge
            longitude=-73.9850,
            altitude_m=20.0,
            speed_mps=2.0,
            heading_deg=0,
            fix_quality=2,
            satellites=12,
            hdop=0.8,
        )
        distance = _calculate_distance_outside(edge_wp, authorized_zone)
        assert distance == 0.0


# ===========================================================================
# Flight Path Validation Tests
# ===========================================================================


class TestValidateFlightPath:
    """Tests for the full flight path validation."""

    def test_in_bounds_waypoints_count(self, mock_gps_path):
        """13 of 15 waypoints should pass geofence validation."""
        waypoints, zone = parse_gps(mock_gps_path)
        valid, results = validate_flight_path(waypoints, zone)
        assert len(valid) == 13

    def test_oob_waypoints_detected(self, mock_gps_path):
        """2 waypoints should be flagged as out-of-bounds violations."""
        waypoints, zone = parse_gps(mock_gps_path)
        valid, results = validate_flight_path(waypoints, zone)
        violations = [r for r in results if not r.in_bounds]
        assert len(violations) == 2

    def test_oob_indices_correct(self, mock_gps_path):
        """Violations should be at waypoint indices 10 and 11."""
        waypoints, zone = parse_gps(mock_gps_path)
        _, results = validate_flight_path(waypoints, zone)
        violation_indices = [
            idx for idx, r in enumerate(results) if not r.in_bounds
        ]
        assert violation_indices == [10, 11]

    def test_violation_has_details(self, mock_gps_path):
        """Each violation should have violation_details populated."""
        waypoints, zone = parse_gps(mock_gps_path)
        _, results = validate_flight_path(waypoints, zone)
        violations = [r for r in results if not r.in_bounds]
        for v in violations:
            assert v.violation_details is not None
            assert "Out of Bounds" in v.violation_details
            assert "Compliance Enforced" in v.violation_details

    def test_violation_distance_positive(self, mock_gps_path):
        """Each violation should have a positive distance_outside_m."""
        waypoints, zone = parse_gps(mock_gps_path)
        _, results = validate_flight_path(waypoints, zone)
        violations = [r for r in results if not r.in_bounds]
        for v in violations:
            assert v.distance_outside_m > 0

    def test_valid_waypoints_have_no_violations(self, mock_gps_path):
        """Valid waypoints should have in_bounds=True and no violation details."""
        waypoints, zone = parse_gps(mock_gps_path)
        _, results = validate_flight_path(waypoints, zone)
        valid_results = [r for r in results if r.in_bounds]
        for r in valid_results:
            assert r.violation_details is None
            assert r.distance_outside_m == 0.0

    def test_results_count_matches_waypoints(self, mock_gps_path):
        """Total geofence results should equal total waypoints."""
        waypoints, zone = parse_gps(mock_gps_path)
        _, results = validate_flight_path(waypoints, zone)
        assert len(results) == len(waypoints)

    def test_all_oob_waypoints_excluded(self, mock_gps_path):
        """Valid waypoint list should NOT contain any OOB coordinates."""
        waypoints, zone = parse_gps(mock_gps_path)
        valid, _ = validate_flight_path(waypoints, zone)
        for wp in valid:
            assert zone.contains(wp.latitude, wp.longitude)


# ===========================================================================
# Edge Case Tests
# ===========================================================================


class TestGeofenceEdgeCases:
    """Edge cases for geofence validation."""

    def test_empty_waypoints(self, authorized_zone):
        """Empty waypoint list should return empty results."""
        valid, results = validate_flight_path([], authorized_zone)
        assert valid == []
        assert results == []

    def test_all_in_bounds(self, authorized_zone):
        """All-in-bounds waypoints should return all as valid."""
        waypoints = [
            GpsWaypoint(
                timestamp=f"T{i}",
                latitude=40.7610,
                longitude=-73.9850,
                altitude_m=20.0,
                speed_mps=2.0,
                heading_deg=0,
                fix_quality=2,
                satellites=12,
                hdop=0.8,
            )
            for i in range(5)
        ]
        valid, results = validate_flight_path(waypoints, authorized_zone)
        assert len(valid) == 5
        assert all(r.in_bounds for r in results)

    def test_all_out_of_bounds(self, authorized_zone):
        """All-out-of-bounds waypoints should return no valid ones."""
        waypoints = [
            GpsWaypoint(
                timestamp=f"T{i}",
                latitude=41.0000,  # Far north
                longitude=-74.0000,  # Far west
                altitude_m=20.0,
                speed_mps=2.0,
                heading_deg=0,
                fix_quality=2,
                satellites=12,
                hdop=0.8,
            )
            for i in range(3)
        ]
        valid, results = validate_flight_path(waypoints, authorized_zone)
        assert len(valid) == 0
        assert all(not r.in_bounds for r in results)
