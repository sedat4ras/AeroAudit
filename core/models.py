"""
AeroAudit Core Data Models

Central data contract for the entire AeroAudit system.
All modules consume and produce these typed dataclasses to ensure
strict inter-module contracts and eliminate raw dict coupling.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Optional


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class Severity(IntEnum):
    """
    Finding severity levels ordered by criticality.
    IntEnum allows natural comparison: Severity.CRITICAL > Severity.LOW
    """
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1


class PrivacyType(str, Enum):
    """Wireless network encryption types."""
    WPA3 = "WPA3"
    WPA2 = "WPA2"
    WPA = "WPA"
    WEP = "WEP"
    OPN = "OPN"
    UNKNOWN = "UNKNOWN"


class CipherType(str, Enum):
    """Wireless cipher suites."""
    CCMP = "CCMP"
    TKIP = "TKIP"
    WEP = "WEP"
    NONE = "NONE"
    UNKNOWN = "UNKNOWN"


class AuthType(str, Enum):
    """Wireless authentication methods."""
    PSK = "PSK"
    MGT = "MGT"  # 802.1X Enterprise
    SKA = "SKA"  # Shared Key Authentication (WEP)
    OPN = "OPN"
    NONE = "NONE"
    UNKNOWN = "UNKNOWN"


# ---------------------------------------------------------------------------
# Wireless Models (from airodump-ng)
# ---------------------------------------------------------------------------

@dataclass
class AccessPoint:
    """Represents a single wireless access point detected during a scan."""
    bssid: str
    essid: str
    channel: int
    speed: int
    privacy: PrivacyType
    cipher: CipherType
    auth: AuthType
    power: int  # dBm (negative value, closer to 0 = stronger)
    beacons: int
    ivs: int
    first_seen: str
    last_seen: str
    lan_ip: str = "0.0.0.0"
    id_length: int = 0

    def is_open(self) -> bool:
        """Check if the network has no encryption."""
        return self.privacy == PrivacyType.OPN

    def is_wep(self) -> bool:
        """Check if the network uses deprecated WEP encryption."""
        return self.privacy == PrivacyType.WEP

    def is_weak_cipher(self) -> bool:
        """Check if the network uses a deprecated cipher (TKIP)."""
        return self.cipher == CipherType.TKIP

    def signal_strength_label(self) -> str:
        """Human-readable signal strength classification."""
        if self.power >= -30:
            return "VERY_STRONG"
        elif self.power >= -50:
            return "STRONG"
        elif self.power >= -60:
            return "MODERATE"
        elif self.power >= -70:
            return "WEAK"
        else:
            return "VERY_WEAK"


@dataclass
class Station:
    """Represents a wireless client (station) associated with an AP."""
    mac: str
    power: int
    packets: int
    bssid: str
    probed_essids: str
    first_seen: str
    last_seen: str


# ---------------------------------------------------------------------------
# Network Models (from nmap)
# ---------------------------------------------------------------------------

@dataclass
class PortService:
    """Represents a single open port and its identified service."""
    port: int
    protocol: str  # "tcp" or "udp"
    state: str  # "open", "closed", "filtered"
    service_name: str
    product: str = ""
    version: str = ""

    def is_insecure_protocol(self) -> bool:
        """Check if the service uses an unencrypted protocol."""
        return self.service_name in ("telnet", "ftp", "http")

    def is_industrial_protocol(self) -> bool:
        """Check if the port runs an industrial control system protocol."""
        return self.service_name in ("modbus", "iso-tsap", "bacnet") or self.port in (502, 102, 47808)


@dataclass
class NetworkHost:
    """Represents a network host discovered during an nmap scan."""
    ip: str
    mac: str
    vendor: str
    hostname: str
    os_match: str
    os_accuracy: int
    ports: list[PortService] = field(default_factory=list)

    def has_port(self, port_number: int) -> bool:
        """Check if host has a specific port open."""
        return any(p.port == port_number and p.state == "open" for p in self.ports)

    def get_insecure_services(self) -> list[PortService]:
        """Return all ports running insecure (unencrypted) protocols."""
        return [p for p in self.ports if p.is_insecure_protocol()]


# ---------------------------------------------------------------------------
# GPS / Geofence Models
# ---------------------------------------------------------------------------

@dataclass
class GpsWaypoint:
    """Represents a single GPS telemetry point from the drone's flight path."""
    timestamp: str
    latitude: float
    longitude: float
    altitude_m: float
    speed_mps: float
    heading_deg: int
    fix_quality: int
    satellites: int
    hdop: float
    note: str = ""


@dataclass
class AuthorizedZone:
    """Defines the geographic bounding box for the authorized scan area."""
    description: str
    min_latitude: float
    max_latitude: float
    min_longitude: float
    max_longitude: float

    def contains(self, lat: float, lon: float) -> bool:
        """Check if a coordinate falls within the authorized zone."""
        return (
            self.min_latitude <= lat <= self.max_latitude
            and self.min_longitude <= lon <= self.max_longitude
        )


@dataclass
class GeofenceResult:
    """Result of a geofence boundary check for a single waypoint."""
    waypoint: GpsWaypoint
    in_bounds: bool
    violation_details: Optional[str] = None
    distance_outside_m: float = 0.0


# ---------------------------------------------------------------------------
# Security Finding Models
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """
    A single security finding produced by the analysis engine.
    Structured for consumption by web dashboards and PDF report generators.
    """
    finding_id: str
    severity: Severity
    title: str
    description: str
    evidence: dict
    recommendation: str
    compliance_refs: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))

    def to_dict(self) -> dict:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "finding_id": self.finding_id,
            "severity": self.severity.name,
            "severity_level": self.severity.value,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "compliance_refs": self.compliance_refs,
            "timestamp": self.timestamp,
        }


# ---------------------------------------------------------------------------
# Scan Session Model
# ---------------------------------------------------------------------------

@dataclass
class ScanSession:
    """
    Represents a complete audit scan session.
    Each run of AeroAudit generates a unique session for traceability.
    """
    session_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    start_time: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
    end_time: Optional[str] = None
    mode: str = "simulation"  # "simulation" or "live"
    operator: str = "unknown"
    drone_id: str = "unknown"
    tool_version: str = "0.1.0"

    def finalize(self) -> None:
        """Mark the session as complete with an end timestamp."""
        self.end_time = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    def to_dict(self) -> dict:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "session_id": self.session_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "mode": self.mode,
            "operator": self.operator,
            "drone_id": self.drone_id,
            "tool_version": self.tool_version,
        }
