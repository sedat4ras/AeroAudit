"""
AeroAudit Analyzer Tests

Tests for the threat analysis engine including wireless and network
security rules, severity classification, and compliance references.
"""

from __future__ import annotations

import pytest

from core.analyzer import (
    analyze_network,
    analyze_wireless,
    _check_wep_encryption,
    _check_open_network,
    _check_weak_cipher,
    _check_rogue_ap,
    _check_suspicious_ssid,
    _check_telnet_exposed,
    _check_ftp_exposed,
    _check_industrial_protocols,
    _check_mqtt_exposed,
    _check_no_hostname,
)
from core.models import (
    AccessPoint,
    AuthType,
    CipherType,
    NetworkHost,
    PortService,
    PrivacyType,
    Severity,
)
from core.parser import parse_airodump, parse_nmap


# ===========================================================================
# Individual Wireless Rule Tests
# ===========================================================================


class TestWEPDetection:
    """Rule 1: WEP encryption should trigger CRITICAL finding."""

    def test_wep_ap_triggers_critical(self, sample_wep_ap):
        finding = _check_wep_encryption(sample_wep_ap)
        assert finding is not None
        assert finding.severity == Severity.CRITICAL
        assert "WEP" in finding.title

    def test_wpa2_ap_no_finding(self, sample_wpa2_ap):
        finding = _check_wep_encryption(sample_wpa2_ap)
        assert finding is None

    def test_open_ap_no_wep_finding(self, sample_open_ap):
        finding = _check_wep_encryption(sample_open_ap)
        assert finding is None

    def test_wep_finding_has_compliance_refs(self, sample_wep_ap):
        finding = _check_wep_encryption(sample_wep_ap)
        assert len(finding.compliance_refs) > 0
        assert any("NIST" in ref for ref in finding.compliance_refs)


class TestOpenNetworkDetection:
    """Rule 2: Open networks should trigger HIGH finding."""

    def test_open_ap_triggers_high(self, sample_open_ap):
        finding = _check_open_network(sample_open_ap)
        assert finding is not None
        assert finding.severity == Severity.HIGH

    def test_wpa2_ap_no_finding(self, sample_wpa2_ap):
        finding = _check_open_network(sample_wpa2_ap)
        assert finding is None

    def test_evidence_includes_essid(self, sample_open_ap):
        finding = _check_open_network(sample_open_ap)
        assert finding.evidence["essid"] == "GUEST-FACTORY"


class TestWeakCipher:
    """Rule 3: TKIP cipher should trigger MEDIUM finding."""

    def test_tkip_triggers_medium(self, sample_tkip_ap):
        finding = _check_weak_cipher(sample_tkip_ap)
        assert finding is not None
        assert finding.severity == Severity.MEDIUM
        assert "TKIP" in finding.title

    def test_ccmp_no_finding(self, sample_wpa2_ap):
        finding = _check_weak_cipher(sample_wpa2_ap)
        assert finding is None


class TestRogueAPDetection:
    """Rule 4: Open + strong signal should trigger CRITICAL finding."""

    def test_rogue_ap_triggers_critical(self, sample_rogue_ap):
        finding = _check_rogue_ap(sample_rogue_ap)
        assert finding is not None
        assert finding.severity == Severity.CRITICAL
        assert "Rogue" in finding.title

    def test_weak_open_ap_no_rogue(self, sample_open_ap):
        """Open AP with weaker signal (-38 dBm) should NOT trigger rogue rule."""
        finding = _check_rogue_ap(sample_open_ap)
        assert finding is None

    def test_strong_wpa2_no_rogue(self, sample_wpa2_ap):
        """Strong signal but WPA2 should NOT trigger rogue rule."""
        finding = _check_rogue_ap(sample_wpa2_ap)
        assert finding is None


class TestSuspiciousSSID:
    """Rule 5: Suspicious SSID keywords should trigger HIGH finding."""

    def test_rogue_ssid_triggers_high(self, sample_rogue_ap):
        finding = _check_suspicious_ssid(sample_rogue_ap)
        assert finding is not None
        assert finding.severity == Severity.HIGH
        assert "ROGUE" in finding.evidence["matched_keywords"]

    def test_normal_ssid_no_finding(self, sample_wpa2_ap):
        finding = _check_suspicious_ssid(sample_wpa2_ap)
        assert finding is None

    def test_free_wifi_triggers(self):
        """'FREE-WIFI-X' should be flagged as suspicious."""
        ap = AccessPoint(
            bssid="66:77:88:DD:EE:FF",
            essid="FREE-WIFI-X",
            channel=6, speed=54,
            privacy=PrivacyType.OPN,
            cipher=CipherType.NONE,
            auth=AuthType.NONE,
            power=-30, beacons=3200, ivs=0,
            first_seen="", last_seen="",
        )
        finding = _check_suspicious_ssid(ap)
        assert finding is not None
        assert "FREE" in finding.evidence["matched_keywords"]


# ===========================================================================
# Individual Network Rule Tests
# ===========================================================================


class TestTelnetDetection:
    """Rule 6: Telnet exposure should trigger CRITICAL finding."""

    def test_telnet_triggers_critical(self, sample_host_with_telnet):
        finding = _check_telnet_exposed(sample_host_with_telnet)
        assert finding is not None
        assert finding.severity == Severity.CRITICAL
        assert "Telnet" in finding.title

    def test_no_telnet_no_finding(self):
        host = NetworkHost(
            ip="10.0.0.1", mac="AA:BB:CC:DD:EE:FF",
            vendor="Test", hostname="test.local",
            os_match="Linux", os_accuracy=90,
            ports=[PortService(port=80, protocol="tcp", state="open",
                               service_name="http")],
        )
        finding = _check_telnet_exposed(host)
        assert finding is None


class TestFTPDetection:
    """Rule 7: FTP exposure should trigger HIGH finding."""

    def test_ftp_triggers_high(self, sample_host_industrial):
        finding = _check_ftp_exposed(sample_host_industrial)
        assert finding is not None
        assert finding.severity == Severity.HIGH
        assert finding.evidence["port"] == 21

    def test_evidence_includes_version(self, sample_host_industrial):
        finding = _check_ftp_exposed(sample_host_industrial)
        assert finding.evidence["version"] == "2.3.4"


class TestIndustrialProtocols:
    """Rule 8: ICS protocols should trigger CRITICAL findings."""

    def test_modbus_and_s7comm_detected(self, sample_host_industrial):
        findings = _check_industrial_protocols(sample_host_industrial)
        assert len(findings) == 2
        for f in findings:
            assert f.severity == Severity.CRITICAL

    def test_ics_compliance_refs(self, sample_host_industrial):
        findings = _check_industrial_protocols(sample_host_industrial)
        for f in findings:
            assert any("IEC 62443" in ref for ref in f.compliance_refs)

    def test_non_ics_host_no_findings(self, sample_host_with_telnet):
        findings = _check_industrial_protocols(sample_host_with_telnet)
        assert len(findings) == 0


class TestMQTTDetection:
    """Rule 9: Unencrypted MQTT should trigger HIGH finding."""

    def test_mqtt_triggers_high(self):
        host = NetworkHost(
            ip="10.0.50.50", mac="E0:F1:02:13:24:05",
            vendor="Espressif", hostname="env-sensor-gw.factory.local",
            os_match="ESP32", os_accuracy=85,
            ports=[PortService(port=1883, protocol="tcp", state="open",
                               service_name="mqtt", product="Mosquitto MQTT",
                               version="2.0.15")],
        )
        finding = _check_mqtt_exposed(host)
        assert finding is not None
        assert finding.severity == Severity.HIGH
        assert "MQTT" in finding.title


class TestNoHostname:
    """Rule 10: Missing hostname should trigger MEDIUM finding."""

    def test_empty_hostname_triggers_medium(self, sample_host_no_hostname):
        finding = _check_no_hostname(sample_host_no_hostname)
        assert finding is not None
        assert finding.severity == Severity.MEDIUM

    def test_with_hostname_no_finding(self, sample_host_with_telnet):
        finding = _check_no_hostname(sample_host_with_telnet)
        assert finding is None


# ===========================================================================
# Integration / Aggregate Analysis Tests
# ===========================================================================


class TestAnalyzeWireless:
    """Integration tests for full wireless analysis."""

    def test_full_wireless_analysis(self, mock_airodump_path):
        aps, _ = parse_airodump(mock_airodump_path)
        findings = analyze_wireless(aps)
        assert len(findings) > 0

    def test_wep_findings_count(self, mock_airodump_path):
        """Should find exactly 3 WEP findings (LEGACY-PLC-BRIDGE, OLD-SENSOR-NETWORK-2, LEGACY-BADGE-READER-3)."""
        aps, _ = parse_airodump(mock_airodump_path)
        findings = analyze_wireless(aps)
        wep_findings = [f for f in findings if "WEP" in f.title]
        assert len(wep_findings) == 3

    def test_rogue_ap_detected(self, mock_airodump_path):
        """ROGUE_AP with -28dBm open signal should trigger rogue detection."""
        aps, _ = parse_airodump(mock_airodump_path)
        findings = analyze_wireless(aps)
        rogue_findings = [f for f in findings if "Rogue" in f.title]
        assert len(rogue_findings) >= 1

    def test_all_findings_have_ids(self, mock_airodump_path):
        aps, _ = parse_airodump(mock_airodump_path)
        findings = analyze_wireless(aps)
        for f in findings:
            assert f.finding_id.startswith("AA-")
            assert len(f.finding_id) == 11  # "AA-" + 8 hex chars


class TestAnalyzeNetwork:
    """Integration tests for full network analysis."""

    def test_full_network_analysis(self, mock_nmap_path):
        hosts = parse_nmap(mock_nmap_path)
        findings = analyze_network(hosts)
        assert len(findings) > 0

    def test_telnet_findings_count(self, mock_nmap_path):
        """Multiple hosts have telnet open."""
        hosts = parse_nmap(mock_nmap_path)
        findings = analyze_network(hosts)
        telnet_findings = [f for f in findings if "Telnet" in f.title]
        assert len(telnet_findings) >= 3  # Camera, HVAC, TP-Link, Badge Reader

    def test_industrial_findings_count(self, mock_nmap_path):
        """Should detect Modbus, S7comm, and BACnet."""
        hosts = parse_nmap(mock_nmap_path)
        findings = analyze_network(hosts)
        ics_findings = [f for f in findings if "Industrial" in f.title]
        assert len(ics_findings) == 3


class TestSeverityOrdering:
    """Verify severity comparison works correctly."""

    def test_critical_greater_than_high(self):
        assert Severity.CRITICAL > Severity.HIGH

    def test_high_greater_than_medium(self):
        assert Severity.HIGH > Severity.MEDIUM

    def test_severity_sorting(self):
        severities = [Severity.LOW, Severity.CRITICAL, Severity.MEDIUM, Severity.HIGH]
        sorted_sev = sorted(severities, reverse=True)
        assert sorted_sev == [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
