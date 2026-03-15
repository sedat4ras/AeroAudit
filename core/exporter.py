"""
AeroAudit Report Exporter

Consolidates scan findings, geofence results, and network inventory
into a structured JSON report designed for consumption by modern
web dashboards (e.g., Next.js, React).

Includes SHA-256 integrity checksums for forensic evidence chain.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Union

from core.models import (
    AccessPoint,
    Finding,
    GeofenceResult,
    GpsWaypoint,
    NetworkHost,
    ScanSession,
    Severity,
)
from utils.logger import get_logger

log = get_logger("aeroaudit.exporter")

# Tool version — update on each release
TOOL_VERSION = "0.1.0"


def _serialize_access_point(ap: AccessPoint) -> dict:
    """Convert an AccessPoint to a JSON-serializable dict."""
    return {
        "bssid": ap.bssid,
        "essid": ap.essid,
        "channel": ap.channel,
        "privacy": ap.privacy.value,
        "cipher": ap.cipher.value,
        "auth": ap.auth.value,
        "power_dbm": ap.power,
        "signal_label": ap.signal_strength_label(),
        "beacons": ap.beacons,
        "ivs": ap.ivs,
        "first_seen": ap.first_seen,
        "last_seen": ap.last_seen,
    }


def _serialize_host(host: NetworkHost) -> dict:
    """Convert a NetworkHost to a JSON-serializable dict."""
    return {
        "ip": host.ip,
        "mac": host.mac,
        "vendor": host.vendor,
        "hostname": host.hostname,
        "os_match": host.os_match,
        "os_accuracy": host.os_accuracy,
        "ports": [
            {
                "port": p.port,
                "protocol": p.protocol,
                "state": p.state,
                "service": p.service_name,
                "product": p.product,
                "version": p.version,
            }
            for p in host.ports
        ],
    }


def _serialize_waypoint(wp: GpsWaypoint) -> dict:
    """Convert a GpsWaypoint to a JSON-serializable dict."""
    return {
        "timestamp": wp.timestamp,
        "latitude": wp.latitude,
        "longitude": wp.longitude,
        "altitude_m": wp.altitude_m,
        "speed_mps": wp.speed_mps,
        "heading_deg": wp.heading_deg,
        "satellites": wp.satellites,
        "hdop": wp.hdop,
        "note": wp.note,
    }


def _serialize_geofence_violation(result: GeofenceResult) -> dict:
    """Convert an out-of-bounds GeofenceResult to a JSON-serializable dict."""
    return {
        "timestamp": result.waypoint.timestamp,
        "latitude": result.waypoint.latitude,
        "longitude": result.waypoint.longitude,
        "distance_outside_m": round(result.distance_outside_m, 1),
        "violation_details": result.violation_details,
    }


def _compute_checksum(data: dict) -> str:
    """Compute SHA-256 checksum of the report data (excluding the checksum field)."""
    json_bytes = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(json_bytes).hexdigest()


def _count_by_severity(findings: list[Finding]) -> dict[str, int]:
    """Count findings grouped by severity level."""
    counts = {s.name: 0 for s in Severity}
    for f in findings:
        counts[f.severity.name] += 1
    return counts


def export_report(
    session: ScanSession,
    findings: list[Finding],
    geofence_results: list[GeofenceResult],
    valid_waypoints: list[GpsWaypoint],
    access_points: list[AccessPoint],
    hosts: list[NetworkHost],
    output_path: Union[str, Path] = "reports/report.json",
) -> str:
    """
    Generate a comprehensive JSON audit report.

    The report structure is designed for easy consumption by web
    dashboards and includes:
    - Session metadata with integrity checksum
    - Summary statistics (findings by severity, geofence violations)
    - Detailed findings with evidence and remediation
    - Geofence compliance data
    - Full network inventory

    Args:
        session: The current ScanSession instance.
        findings: All security findings from the analysis engine.
        geofence_results: All geofence validation results.
        valid_waypoints: GPS waypoints that passed geofence validation.
        access_points: All parsed access points.
        hosts: All parsed network hosts.
        output_path: File path for the output JSON report.

    Returns:
        The SHA-256 checksum of the generated report.
    """
    output_path = Path(output_path)
    log.info("Generating audit report: %s", output_path)

    # Finalize the session
    session.finalize()

    # Build report structure
    violations = [r for r in geofence_results if not r.in_bounds]
    sorted_findings = sorted(findings, key=lambda f: f.severity.value, reverse=True)

    report_data = {
        "meta": {
            "session_id": session.session_id,
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "tool_name": "AeroAudit",
            "tool_version": TOOL_VERSION,
            "mode": session.mode,
            "operator": session.operator,
            "drone_id": session.drone_id,
        },
        "summary": {
            "total_findings": len(findings),
            "by_severity": _count_by_severity(findings),
            "total_access_points": len(access_points),
            "total_hosts": len(hosts),
            "total_waypoints": len(valid_waypoints) + len(violations),
            "valid_waypoints": len(valid_waypoints),
            "geofence_violations": len(violations),
        },
        "findings": [f.to_dict() for f in sorted_findings],
        "geofence": {
            "authorized_zone": {
                "description": geofence_results[0].waypoint.note if geofence_results else "N/A",
            },
            "violations": [_serialize_geofence_violation(v) for v in violations],
            "valid_flight_path": [_serialize_waypoint(wp) for wp in valid_waypoints],
        },
        "network_inventory": {
            "access_points": [_serialize_access_point(ap) for ap in access_points],
            "hosts": [_serialize_host(h) for h in hosts],
        },
    }

    # Compute integrity checksum
    checksum = _compute_checksum(report_data)
    report_data["meta"]["sha256_checksum"] = checksum

    # Write to file
    os.makedirs(output_path.parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2, ensure_ascii=False)

    file_size = output_path.stat().st_size
    log.info(
        "Report generated: %s (%d bytes) | SHA-256: %s",
        output_path,
        file_size,
        checksum,
    )

    return checksum
