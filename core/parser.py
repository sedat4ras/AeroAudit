"""
AeroAudit Parsing Engine

Parses raw scan output files (airodump-ng CSV, nmap XML, GPS JSON)
into structured dataclass instances. Designed to handle corrupted or
incomplete data streams that are common in real-world drone deployments.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Union

from core.models import (
    AccessPoint,
    AuthorizedZone,
    AuthType,
    CipherType,
    GpsWaypoint,
    NetworkHost,
    PortService,
    PrivacyType,
    Station,
)
from utils.logger import get_logger

log = get_logger("aeroaudit.parser")

# ---------------------------------------------------------------------------
# Airodump-ng CSV Parser
# ---------------------------------------------------------------------------

# Minimum expected fields per section
_MIN_AP_FIELDS = 14
_MIN_STATION_FIELDS = 7


def _map_privacy(raw: str) -> PrivacyType:
    """Map raw privacy string to PrivacyType enum."""
    raw = raw.strip().upper()
    mapping = {
        "WPA3": PrivacyType.WPA3,
        "WPA2": PrivacyType.WPA2,
        "WPA": PrivacyType.WPA,
        "WEP": PrivacyType.WEP,
        "OPN": PrivacyType.OPN,
    }
    return mapping.get(raw, PrivacyType.OPN if raw == "" else PrivacyType.UNKNOWN)


def _map_cipher(raw: str) -> CipherType:
    """Map raw cipher string to CipherType enum."""
    raw = raw.strip().upper()
    mapping = {
        "CCMP": CipherType.CCMP,
        "TKIP": CipherType.TKIP,
        "WEP": CipherType.WEP,
    }
    return mapping.get(raw, CipherType.NONE if raw == "" else CipherType.UNKNOWN)


def _map_auth(raw: str) -> AuthType:
    """Map raw authentication string to AuthType enum."""
    raw = raw.strip().upper()
    mapping = {
        "PSK": AuthType.PSK,
        "MGT": AuthType.MGT,
        "SKA": AuthType.SKA,
        "OPN": AuthType.OPN,
    }
    return mapping.get(raw, AuthType.NONE if raw == "" else AuthType.UNKNOWN)


def parse_airodump(filepath: Union[str, Path]) -> tuple[list[AccessPoint], list[Station]]:
    """
    Parse an airodump-ng CSV output file into AccessPoint and Station lists.

    The airodump-ng CSV format contains two sections separated by a blank
    line and a new header row starting with 'Station MAC':
      - Section 1: Access Points (BSSID, First time seen, ...)
      - Section 2: Stations/Clients (Station MAC, First time seen, ...)

    Corrupted or incomplete lines are logged as warnings and skipped.

    Args:
        filepath: Path to the airodump-ng CSV file.

    Returns:
        Tuple of (access_points, stations).
    """
    filepath = Path(filepath)
    log.info("Parsing airodump CSV: %s", filepath)

    access_points: list[AccessPoint] = []
    stations: list[Station] = []
    parse_errors: list[str] = []

    try:
        raw_content = filepath.read_text(encoding="utf-8")
    except (FileNotFoundError, PermissionError) as e:
        log.error("Failed to read airodump file: %s", e)
        return access_points, stations

    # Split into AP section and Station section
    lines = raw_content.strip().split("\n")
    station_header_idx = None

    for idx, line in enumerate(lines):
        if line.strip().startswith("Station MAC"):
            station_header_idx = idx
            break

    ap_lines = lines[1:station_header_idx] if station_header_idx else lines[1:]
    sta_lines = lines[station_header_idx + 1:] if station_header_idx else []

    # --- Parse Access Points ---
    for line_num, line in enumerate(ap_lines, start=2):
        line = line.strip()
        if not line:
            continue

        try:
            fields = [f.strip() for f in line.split(",")]

            if len(fields) < _MIN_AP_FIELDS:
                raise ValueError(f"Insufficient fields: expected >={_MIN_AP_FIELDS}, got {len(fields)}")

            bssid = fields[0]
            if not bssid or len(bssid) < 11:
                raise ValueError(f"Invalid or empty BSSID: '{bssid}'")

            channel = int(fields[3])
            speed = int(fields[4])
            power = int(fields[8])
            beacons = int(fields[9])
            ivs = int(fields[10])
            id_length = int(fields[12])

            ap = AccessPoint(
                bssid=bssid,
                first_seen=fields[1],
                last_seen=fields[2],
                channel=channel,
                speed=speed,
                privacy=_map_privacy(fields[5]),
                cipher=_map_cipher(fields[6]),
                auth=_map_auth(fields[7]),
                power=power,
                beacons=beacons,
                ivs=ivs,
                lan_ip=fields[11],
                id_length=id_length,
                essid=fields[13] if len(fields) > 13 else "",
            )
            access_points.append(ap)

        except (ValueError, IndexError) as e:
            error_msg = f"Line {line_num}: Skipped corrupted AP entry — {e} | Raw: '{line[:80]}...'"
            parse_errors.append(error_msg)
            log.warning(error_msg)
            continue

    # --- Parse Stations ---
    for line_num, line in enumerate(sta_lines, start=(station_header_idx or 0) + 2):
        line = line.strip()
        if not line:
            continue

        try:
            fields = [f.strip() for f in line.split(",")]

            if len(fields) < _MIN_STATION_FIELDS:
                raise ValueError(f"Insufficient fields: expected >={_MIN_STATION_FIELDS}, got {len(fields)}")

            mac = fields[0]
            if not mac or len(mac) < 11:
                raise ValueError(f"Invalid station MAC: '{mac}'")

            sta = Station(
                mac=mac,
                first_seen=fields[1],
                last_seen=fields[2],
                power=int(fields[3]),
                packets=int(fields[4]),
                bssid=fields[5],
                probed_essids=fields[6] if len(fields) > 6 else "",
            )
            stations.append(sta)

        except (ValueError, IndexError) as e:
            error_msg = f"Line {line_num}: Skipped corrupted station entry — {e} | Raw: '{line[:80]}...'"
            parse_errors.append(error_msg)
            log.warning(error_msg)
            continue

    log.info(
        "Airodump parsing complete: %d APs, %d stations, %d errors",
        len(access_points),
        len(stations),
        len(parse_errors),
    )

    return access_points, stations


# ---------------------------------------------------------------------------
# Nmap XML Parser
# ---------------------------------------------------------------------------

def parse_nmap(filepath: Union[str, Path]) -> list[NetworkHost]:
    """
    Parse an nmap XML output file into NetworkHost instances.

    Extracts host information including IP/MAC addresses, vendor,
    hostname, OS detection, and all open port services.

    Args:
        filepath: Path to the nmap XML file.

    Returns:
        List of NetworkHost instances.
    """
    filepath = Path(filepath)
    log.info("Parsing nmap XML: %s", filepath)

    hosts: list[NetworkHost] = []

    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
    except (FileNotFoundError, ET.ParseError) as e:
        log.error("Failed to parse nmap XML: %s", e)
        return hosts

    for host_elem in root.findall("host"):
        try:
            # Skip hosts that are down
            status = host_elem.find("status")
            if status is not None and status.get("state") != "up":
                continue

            # Extract addresses
            ip_addr = ""
            mac_addr = ""
            vendor = ""
            for addr in host_elem.findall("address"):
                if addr.get("addrtype") == "ipv4":
                    ip_addr = addr.get("addr", "")
                elif addr.get("addrtype") == "mac":
                    mac_addr = addr.get("addr", "")
                    vendor = addr.get("vendor", "")

            # Extract hostname
            hostname = ""
            hostnames_elem = host_elem.find("hostnames")
            if hostnames_elem is not None:
                hostname_elem = hostnames_elem.find("hostname")
                if hostname_elem is not None:
                    hostname = hostname_elem.get("name", "")

            # Extract OS match
            os_match = ""
            os_accuracy = 0
            os_elem = host_elem.find("os")
            if os_elem is not None:
                osmatch = os_elem.find("osmatch")
                if osmatch is not None:
                    os_match = osmatch.get("name", "")
                    os_accuracy = int(osmatch.get("accuracy", "0"))

            # Extract ports and services
            port_services: list[PortService] = []
            ports_elem = host_elem.find("ports")
            if ports_elem is not None:
                for port_elem in ports_elem.findall("port"):
                    state_elem = port_elem.find("state")
                    service_elem = port_elem.find("service")

                    port_service = PortService(
                        port=int(port_elem.get("portid", "0")),
                        protocol=port_elem.get("protocol", "tcp"),
                        state=state_elem.get("state", "unknown") if state_elem is not None else "unknown",
                        service_name=service_elem.get("name", "") if service_elem is not None else "",
                        product=service_elem.get("product", "") if service_elem is not None else "",
                        version=service_elem.get("version", "") if service_elem is not None else "",
                    )
                    port_services.append(port_service)

            host = NetworkHost(
                ip=ip_addr,
                mac=mac_addr,
                vendor=vendor,
                hostname=hostname,
                os_match=os_match,
                os_accuracy=os_accuracy,
                ports=port_services,
            )
            hosts.append(host)

        except Exception as e:
            log.warning("Skipped malformed host element: %s", e)
            continue

    log.info("Nmap parsing complete: %d hosts discovered", len(hosts))
    return hosts


# ---------------------------------------------------------------------------
# GPS JSON Parser
# ---------------------------------------------------------------------------

def parse_gps(filepath: Union[str, Path]) -> tuple[list[GpsWaypoint], AuthorizedZone]:
    """
    Parse a GPS JSON telemetry file into GpsWaypoint and AuthorizedZone instances.

    The JSON file contains mission metadata, an authorized scan zone
    bounding box, and an array of flight path waypoints with telemetry data.

    Args:
        filepath: Path to the GPS JSON file.

    Returns:
        Tuple of (waypoints, authorized_zone).

    Raises:
        FileNotFoundError: If the GPS file does not exist.
        json.JSONDecodeError: If the JSON is malformed.
    """
    filepath = Path(filepath)
    log.info("Parsing GPS JSON: %s", filepath)

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        log.error("Failed to parse GPS JSON: %s", e)
        return [], AuthorizedZone(
            description="UNKNOWN",
            min_latitude=0.0,
            max_latitude=0.0,
            min_longitude=0.0,
            max_longitude=0.0,
        )

    # Parse authorized zone
    zone_data = data.get("authorized_zone", {})
    authorized_zone = AuthorizedZone(
        description=zone_data.get("description", "Unknown Zone"),
        min_latitude=float(zone_data.get("min_latitude", 0.0)),
        max_latitude=float(zone_data.get("max_latitude", 0.0)),
        min_longitude=float(zone_data.get("min_longitude", 0.0)),
        max_longitude=float(zone_data.get("max_longitude", 0.0)),
    )

    # Parse waypoints
    waypoints: list[GpsWaypoint] = []
    parse_errors = 0

    for idx, wp_data in enumerate(data.get("flight_path", [])):
        try:
            waypoint = GpsWaypoint(
                timestamp=wp_data.get("timestamp", ""),
                latitude=float(wp_data["latitude"]),
                longitude=float(wp_data["longitude"]),
                altitude_m=float(wp_data.get("altitude_m", 0.0)),
                speed_mps=float(wp_data.get("speed_mps", 0.0)),
                heading_deg=int(wp_data.get("heading_deg", 0)),
                fix_quality=int(wp_data.get("fix_quality", 0)),
                satellites=int(wp_data.get("satellites", 0)),
                hdop=float(wp_data.get("hdop", 99.9)),
                note=wp_data.get("note", ""),
            )
            waypoints.append(waypoint)

        except (KeyError, ValueError, TypeError) as e:
            parse_errors += 1
            log.warning("Waypoint %d: Skipped malformed entry — %s", idx, e)
            continue

    log.info(
        "GPS parsing complete: %d waypoints, %d errors | Zone: %s",
        len(waypoints),
        parse_errors,
        authorized_zone.description,
    )

    return waypoints, authorized_zone
