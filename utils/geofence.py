"""
AeroAudit Geo-Fencing Engine

Validates drone flight path coordinates against an authorized scan zone
bounding box. Any data collected outside the authorized zone is flagged
as a compliance violation and excluded from analysis.

This ensures AeroAudit respects legal and regulatory boundaries during
authorized penetration testing engagements.
"""

from __future__ import annotations

from geopy.distance import geodesic

from core.models import AuthorizedZone, GeofenceResult, GpsWaypoint
from utils.logger import get_logger

log = get_logger("aeroaudit.geofence")


def _calculate_distance_outside(
    waypoint: GpsWaypoint,
    zone: AuthorizedZone,
) -> float:
    """
    Calculate the distance (in meters) from a waypoint to the nearest
    edge of the authorized zone bounding box.

    For out-of-bounds points, finds the nearest point on the bounding
    box perimeter and computes geodesic distance.

    Args:
        waypoint: The GPS waypoint to measure.
        zone: The authorized zone bounding box.

    Returns:
        Distance in meters from the nearest zone edge. Returns 0.0
        if the waypoint is inside the zone.
    """
    lat = waypoint.latitude
    lon = waypoint.longitude

    # Clamp to the nearest point on the bounding box perimeter
    nearest_lat = max(zone.min_latitude, min(lat, zone.max_latitude))
    nearest_lon = max(zone.min_longitude, min(lon, zone.max_longitude))

    # If clamped point equals the original, waypoint is inside
    if nearest_lat == lat and nearest_lon == lon:
        return 0.0

    return geodesic(
        (lat, lon),
        (nearest_lat, nearest_lon),
    ).meters


def validate_flight_path(
    waypoints: list[GpsWaypoint],
    zone: AuthorizedZone,
) -> tuple[list[GpsWaypoint], list[GeofenceResult]]:
    """
    Validate all waypoints against the authorized scan zone.

    For each waypoint:
    - If inside the zone: included in the valid list.
    - If outside the zone: flagged as a violation, excluded from valid list,
      and logged as "Out of Bounds - Compliance Enforced".

    Args:
        waypoints: List of GPS waypoints from the drone's flight path.
        zone: The authorized scan zone bounding box.

    Returns:
        Tuple of:
        - valid_waypoints: Only waypoints within the authorized zone.
        - geofence_results: Full list of GeofenceResult for all waypoints
          (both valid and violated), for audit trail purposes.
    """
    log.info(
        "Validating %d waypoints against zone: %s",
        len(waypoints),
        zone.description,
    )
    log.info(
        "Authorized bounds: lat [%.4f, %.4f] lon [%.4f, %.4f]",
        zone.min_latitude,
        zone.max_latitude,
        zone.min_longitude,
        zone.max_longitude,
    )

    valid_waypoints: list[GpsWaypoint] = []
    geofence_results: list[GeofenceResult] = []
    violation_count = 0

    for idx, wp in enumerate(waypoints):
        in_bounds = zone.contains(wp.latitude, wp.longitude)

        if in_bounds:
            valid_waypoints.append(wp)
            geofence_results.append(
                GeofenceResult(
                    waypoint=wp,
                    in_bounds=True,
                    violation_details=None,
                    distance_outside_m=0.0,
                )
            )
        else:
            violation_count += 1
            distance_m = _calculate_distance_outside(wp, zone)

            violation_msg = (
                f"Out of Bounds - Compliance Enforced | "
                f"WP#{idx} | "
                f"({wp.latitude:.4f}, {wp.longitude:.4f}) | "
                f"{distance_m:.1f}m outside zone"
            )

            geofence_results.append(
                GeofenceResult(
                    waypoint=wp,
                    in_bounds=False,
                    violation_details=violation_msg,
                    distance_outside_m=distance_m,
                )
            )

            # Use the custom AUDIT log level for compliance events
            log.log(35, violation_msg)  # 35 = AUDIT level

    log.info(
        "Geofence validation complete: %d valid, %d violations out of %d total",
        len(valid_waypoints),
        violation_count,
        len(waypoints),
    )

    return valid_waypoints, geofence_results
