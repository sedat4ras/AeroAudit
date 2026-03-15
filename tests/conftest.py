"""
AeroAudit Test Fixtures

Shared fixtures and pre-built model instances used across all test modules.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from core.models import (
    AccessPoint,
    AuthorizedZone,
    AuthType,
    CipherType,
    Finding,
    GpsWaypoint,
    NetworkHost,
    PortService,
    PrivacyType,
    Severity,
    Station,
)
from utils.logger import reset_logging


# ---------------------------------------------------------------------------
# Path Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def project_root() -> Path:
    """Return the project root directory."""
    return Path(__file__).parent.parent


@pytest.fixture
def mock_dir(project_root) -> Path:
    """Return the path to the mocks directory."""
    return project_root / "mocks"


@pytest.fixture
def mock_airodump_path(mock_dir) -> Path:
    """Return the path to mock_airodump.csv."""
    return mock_dir / "mock_airodump.csv"


@pytest.fixture
def mock_nmap_path(mock_dir) -> Path:
    """Return the path to mock_nmap.xml."""
    return mock_dir / "mock_nmap.xml"


@pytest.fixture
def mock_gps_path(mock_dir) -> Path:
    """Return the path to mock_gps.json."""
    return mock_dir / "mock_gps.json"


# ---------------------------------------------------------------------------
# Model Instance Fixtures — Wireless
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_wpa2_ap() -> AccessPoint:
    """A secure WPA2-CCMP access point."""
    return AccessPoint(
        bssid="AA:BB:CC:11:22:33",
        essid="FACTORY-FLOOR-MAIN",
        channel=6,
        speed=54,
        privacy=PrivacyType.WPA2,
        cipher=CipherType.CCMP,
        auth=AuthType.PSK,
        power=-42,
        beacons=1284,
        ivs=0,
        first_seen="2025-06-15 09:12:01",
        last_seen="2025-06-15 09:45:33",
    )


@pytest.fixture
def sample_wep_ap() -> AccessPoint:
    """A vulnerable WEP access point (legacy PLC bridge)."""
    return AccessPoint(
        bssid="DD:EE:FF:44:55:66",
        essid="LEGACY-PLC-BRIDGE",
        channel=6,
        speed=11,
        privacy=PrivacyType.WEP,
        cipher=CipherType.WEP,
        auth=AuthType.SKA,
        power=-60,
        beacons=445,
        ivs=12840,
        first_seen="2025-06-15 09:14:10",
        last_seen="2025-06-15 09:47:55",
    )


@pytest.fixture
def sample_open_ap() -> AccessPoint:
    """An open (no encryption) access point."""
    return AccessPoint(
        bssid="11:22:33:AA:BB:CC",
        essid="GUEST-FACTORY",
        channel=9,
        speed=54,
        privacy=PrivacyType.OPN,
        cipher=CipherType.NONE,
        auth=AuthType.NONE,
        power=-38,
        beacons=2105,
        ivs=0,
        first_seen="2025-06-15 09:16:00",
        last_seen="2025-06-15 09:49:05",
    )


@pytest.fixture
def sample_rogue_ap() -> AccessPoint:
    """A suspected rogue AP with very strong open signal."""
    return AccessPoint(
        bssid="FF:00:11:22:33:44",
        essid="ROGUE_AP",
        channel=6,
        speed=54,
        privacy=PrivacyType.OPN,
        cipher=CipherType.NONE,
        auth=AuthType.NONE,
        power=-28,
        beacons=4100,
        ivs=0,
        first_seen="2025-06-15 09:24:00",
        last_seen="2025-06-15 09:57:00",
    )


@pytest.fixture
def sample_tkip_ap() -> AccessPoint:
    """A WPA2 AP using the deprecated TKIP cipher."""
    return AccessPoint(
        bssid="99:AA:BB:CC:DD:01",
        essid="PARKING-SURVEILLANCE-AP",
        channel=11,
        speed=54,
        privacy=PrivacyType.WPA2,
        cipher=CipherType.TKIP,
        auth=AuthType.PSK,
        power=-62,
        beacons=430,
        ivs=0,
        first_seen="2025-06-15 09:20:00",
        last_seen="2025-06-15 09:53:10",
    )


# ---------------------------------------------------------------------------
# Model Instance Fixtures — Network
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_host_with_telnet() -> NetworkHost:
    """An IoT camera with telnet exposed."""
    return NetworkHost(
        ip="10.0.50.10",
        mac="A0:B1:C2:D3:E4:01",
        vendor="Hangzhou Hikvision",
        hostname="cam-warehouse-01.factory.local",
        os_match="Linux 3.10 - 4.4 (embedded)",
        os_accuracy=92,
        ports=[
            PortService(port=23, protocol="tcp", state="open", service_name="telnet",
                        product="BusyBox telnetd", version="1.24.1"),
            PortService(port=80, protocol="tcp", state="open", service_name="http",
                        product="Hikvision IP Camera httpd", version="2.3"),
        ],
    )


@pytest.fixture
def sample_host_industrial() -> NetworkHost:
    """A Siemens PLC with industrial protocols exposed."""
    return NetworkHost(
        ip="10.0.50.20",
        mac="B0:C1:D2:E3:F4:02",
        vendor="Siemens AG",
        hostname="plc-line-a.factory.local",
        os_match="Siemens SIMATIC S7-1200 PLC",
        os_accuracy=96,
        ports=[
            PortService(port=21, protocol="tcp", state="open", service_name="ftp",
                        product="vsftpd", version="2.3.4"),
            PortService(port=102, protocol="tcp", state="open", service_name="iso-tsap",
                        product="Siemens S7comm"),
            PortService(port=502, protocol="tcp", state="open", service_name="modbus",
                        product="Modbus TCP"),
        ],
    )


@pytest.fixture
def sample_host_no_hostname() -> NetworkHost:
    """A rogue/unmanaged TP-Link device with empty hostname."""
    return NetworkHost(
        ip="10.0.50.40",
        mac="D0:E1:F2:03:14:04",
        vendor="TP-Link Technologies",
        hostname="",
        os_match="Linux 2.6 (MIPS)",
        os_accuracy=90,
        ports=[
            PortService(port=23, protocol="tcp", state="open", service_name="telnet",
                        product="TP-Link telnetd"),
            PortService(port=80, protocol="tcp", state="open", service_name="http",
                        product="TP-Link WR841N WAP http config", version="3.16.9"),
        ],
    )


# ---------------------------------------------------------------------------
# Model Instance Fixtures — GPS / Geofence
# ---------------------------------------------------------------------------

@pytest.fixture
def authorized_zone() -> AuthorizedZone:
    """The authorized scan zone bounding box from mock data."""
    return AuthorizedZone(
        description="Acme Industrial Complex - Main Campus",
        min_latitude=40.7580,
        max_latitude=40.7650,
        min_longitude=-73.9900,
        max_longitude=-73.9800,
    )


@pytest.fixture
def in_bounds_waypoint() -> GpsWaypoint:
    """A waypoint inside the authorized zone."""
    return GpsWaypoint(
        timestamp="2025-06-15T09:12:00Z",
        latitude=40.7610,
        longitude=-73.9850,
        altitude_m=15.0,
        speed_mps=0.0,
        heading_deg=0,
        fix_quality=2,
        satellites=12,
        hdop=0.8,
        note="Launch point - Warehouse A rooftop",
    )


@pytest.fixture
def oob_waypoint() -> GpsWaypoint:
    """A waypoint OUTSIDE the authorized zone (north boundary violation)."""
    return GpsWaypoint(
        timestamp="2025-06-15T09:44:30Z",
        latitude=40.7660,
        longitude=-73.9870,
        altitude_m=30.0,
        speed_mps=4.0,
        heading_deg=0,
        fix_quality=2,
        satellites=9,
        hdop=1.3,
        note="OUT OF BOUNDS - Drifted north of campus",
    )


# ---------------------------------------------------------------------------
# Cleanup Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def clean_logging():
    """Reset logging state between tests to avoid handler accumulation."""
    yield
    reset_logging()
