"""
AeroAudit Parser Tests

Tests for the airodump CSV, nmap XML, and GPS JSON parsers.
Validates correct parsing, corrupted data handling, and edge cases.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core.models import (
    AccessPoint,
    AuthorizedZone,
    CipherType,
    GpsWaypoint,
    NetworkHost,
    PrivacyType,
    Station,
)
from core.parser import parse_airodump, parse_gps, parse_nmap


# ===========================================================================
# Airodump CSV Parser Tests
# ===========================================================================


class TestParseAirodump:
    """Tests for parse_airodump function."""

    def test_returns_correct_ap_count(self, mock_airodump_path):
        """Should parse exactly 16 valid APs (3 corrupted lines skipped)."""
        aps, _ = parse_airodump(mock_airodump_path)
        assert len(aps) == 16

    def test_returns_correct_station_count(self, mock_airodump_path):
        """Should parse exactly 4 client stations."""
        _, stations = parse_airodump(mock_airodump_path)
        assert len(stations) == 4

    def test_handles_corrupted_lines_gracefully(self, mock_airodump_path):
        """Corrupted lines (empty BSSID, bad channel, truncated) must be skipped."""
        aps, _ = parse_airodump(mock_airodump_path)
        # No corrupted entries should be in the result
        bssids = [ap.bssid for ap in aps]
        assert "" not in bssids
        assert "AA:BB:CC:99:99:99" not in bssids  # bad channel line
        assert "AA:BB:CC:88:88:88" not in bssids  # truncated line

    def test_open_network_fields(self, mock_airodump_path):
        """Open networks should have OPN privacy and NONE cipher."""
        aps, _ = parse_airodump(mock_airodump_path)
        open_aps = [ap for ap in aps if ap.privacy == PrivacyType.OPN]
        assert len(open_aps) >= 2  # GUEST-FACTORY, FREE-WIFI-X, ROGUE_AP

        for ap in open_aps:
            assert ap.cipher == CipherType.NONE
            assert ap.is_open() is True

    def test_wep_networks_detected(self, mock_airodump_path):
        """WEP networks should be correctly identified."""
        aps, _ = parse_airodump(mock_airodump_path)
        wep_aps = [ap for ap in aps if ap.privacy == PrivacyType.WEP]
        assert len(wep_aps) == 3
        for ap in wep_aps:
            assert ap.is_wep() is True

    def test_essid_extraction(self, mock_airodump_path):
        """ESSIDs should be correctly extracted and trimmed."""
        aps, _ = parse_airodump(mock_airodump_path)
        essids = {ap.essid for ap in aps}
        assert "FACTORY-FLOOR-MAIN" in essids
        assert "ROGUE_AP" in essids
        assert "SCADA-MGMT-VLAN" in essids

    def test_signal_strength_parsing(self, mock_airodump_path):
        """Signal strength values should be negative integers."""
        aps, _ = parse_airodump(mock_airodump_path)
        for ap in aps:
            assert ap.power < 0
            assert isinstance(ap.power, int)

    def test_station_bssid_association(self, mock_airodump_path):
        """Stations should reference valid BSSIDs."""
        aps, stations = parse_airodump(mock_airodump_path)
        ap_bssids = {ap.bssid for ap in aps}
        for station in stations:
            assert station.bssid in ap_bssids

    def test_returns_tuple(self, mock_airodump_path):
        """Return type should be a tuple of two lists."""
        result = parse_airodump(mock_airodump_path)
        assert isinstance(result, tuple)
        assert len(result) == 2
        assert isinstance(result[0], list)
        assert isinstance(result[1], list)

    def test_nonexistent_file_returns_empty(self, tmp_path):
        """Should return empty lists for missing files without crashing."""
        aps, stations = parse_airodump(tmp_path / "nonexistent.csv")
        assert aps == []
        assert stations == []

    def test_tkip_cipher_detected(self, mock_airodump_path):
        """PARKING-SURVEILLANCE-AP with TKIP cipher should be parsed correctly."""
        aps, _ = parse_airodump(mock_airodump_path)
        tkip_aps = [ap for ap in aps if ap.cipher == CipherType.TKIP]
        assert len(tkip_aps) == 1
        assert tkip_aps[0].essid == "PARKING-SURVEILLANCE-AP"
        assert tkip_aps[0].is_weak_cipher() is True


# ===========================================================================
# Nmap XML Parser Tests
# ===========================================================================


class TestParseNmap:
    """Tests for parse_nmap function."""

    def test_returns_all_hosts(self, mock_nmap_path):
        """Should parse all 6 hosts from the XML."""
        hosts = parse_nmap(mock_nmap_path)
        assert len(hosts) == 6

    def test_extracts_ip_addresses(self, mock_nmap_path):
        """Each host should have a valid IPv4 address."""
        hosts = parse_nmap(mock_nmap_path)
        expected_ips = {"10.0.50.10", "10.0.50.20", "10.0.50.30",
                        "10.0.50.40", "10.0.50.50", "10.0.50.60"}
        actual_ips = {h.ip for h in hosts}
        assert actual_ips == expected_ips

    def test_extracts_vendor(self, mock_nmap_path):
        """Vendor information should be extracted from MAC address elements."""
        hosts = parse_nmap(mock_nmap_path)
        vendors = {h.vendor for h in hosts}
        assert "Hangzhou Hikvision" in vendors
        assert "Siemens AG" in vendors
        assert "Honeywell" in vendors
        assert "TP-Link Technologies" in vendors

    def test_empty_hostname_for_rogue(self, mock_nmap_path):
        """TP-Link rogue AP (10.0.50.40) should have an empty hostname."""
        hosts = parse_nmap(mock_nmap_path)
        tp_link = [h for h in hosts if h.ip == "10.0.50.40"][0]
        assert tp_link.hostname == ""

    def test_port_extraction(self, mock_nmap_path):
        """Hikvision camera should have 4 open ports."""
        hosts = parse_nmap(mock_nmap_path)
        camera = [h for h in hosts if h.ip == "10.0.50.10"][0]
        assert len(camera.ports) == 4
        port_numbers = {p.port for p in camera.ports}
        assert port_numbers == {23, 80, 554, 8080}

    def test_service_product_extraction(self, mock_nmap_path):
        """Service product names should be extracted."""
        hosts = parse_nmap(mock_nmap_path)
        plc = [h for h in hosts if h.ip == "10.0.50.20"][0]
        ftp_service = [p for p in plc.ports if p.port == 21][0]
        assert ftp_service.product == "vsftpd"
        assert ftp_service.version == "2.3.4"

    def test_os_detection(self, mock_nmap_path):
        """OS match and accuracy should be extracted."""
        hosts = parse_nmap(mock_nmap_path)
        plc = [h for h in hosts if h.ip == "10.0.50.20"][0]
        assert "Siemens SIMATIC" in plc.os_match
        assert plc.os_accuracy == 96

    def test_industrial_protocol_detection(self, mock_nmap_path):
        """Industrial protocols (Modbus, S7comm) should be identifiable."""
        hosts = parse_nmap(mock_nmap_path)
        plc = [h for h in hosts if h.ip == "10.0.50.20"][0]
        industrial_ports = [p for p in plc.ports if p.is_industrial_protocol()]
        assert len(industrial_ports) == 2  # modbus(502) + iso-tsap(102)

    def test_nonexistent_file_returns_empty(self, tmp_path):
        """Should return empty list for missing files."""
        hosts = parse_nmap(tmp_path / "nonexistent.xml")
        assert hosts == []


# ===========================================================================
# GPS JSON Parser Tests
# ===========================================================================


class TestParseGps:
    """Tests for parse_gps function."""

    def test_waypoint_count(self, mock_gps_path):
        """Should parse all 15 waypoints."""
        waypoints, _ = parse_gps(mock_gps_path)
        assert len(waypoints) == 15

    def test_authorized_zone_bounds(self, mock_gps_path):
        """Authorized zone bounding box should match mock data."""
        _, zone = parse_gps(mock_gps_path)
        assert zone.min_latitude == 40.7580
        assert zone.max_latitude == 40.7650
        assert zone.min_longitude == -73.9900
        assert zone.max_longitude == -73.9800

    def test_authorized_zone_description(self, mock_gps_path):
        """Authorized zone description should be extracted."""
        _, zone = parse_gps(mock_gps_path)
        assert "Acme Industrial Complex" in zone.description

    def test_waypoint_coordinates(self, mock_gps_path):
        """First waypoint should match launch coordinates."""
        waypoints, _ = parse_gps(mock_gps_path)
        first = waypoints[0]
        assert first.latitude == 40.7610
        assert first.longitude == -73.9850
        assert first.altitude_m == 15.0

    def test_oob_waypoints_present(self, mock_gps_path):
        """Mock data should contain out-of-bounds waypoints for testing."""
        waypoints, zone = parse_gps(mock_gps_path)
        oob_count = sum(
            1 for wp in waypoints
            if not zone.contains(wp.latitude, wp.longitude)
        )
        assert oob_count == 2  # Waypoints 10 and 11

    def test_telemetry_data(self, mock_gps_path):
        """Waypoints should have valid telemetry (speed, altitude, satellites)."""
        waypoints, _ = parse_gps(mock_gps_path)
        for wp in waypoints:
            assert wp.altitude_m > 0
            assert wp.satellites > 0
            assert 0 < wp.hdop < 10

    def test_returns_tuple(self, mock_gps_path):
        """Should return a tuple of (waypoints, authorized_zone)."""
        result = parse_gps(mock_gps_path)
        assert isinstance(result, tuple)
        assert len(result) == 2
        assert isinstance(result[0], list)
        assert isinstance(result[1], AuthorizedZone)

    def test_nonexistent_file_returns_defaults(self, tmp_path):
        """Should return empty waypoints and default zone for missing files."""
        waypoints, zone = parse_gps(tmp_path / "nonexistent.json")
        assert waypoints == []
        assert zone.description == "UNKNOWN"
