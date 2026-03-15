"""
AeroAudit Exporter Tests

Tests for JSON report generation, SHA-256 integrity verification,
and report structure validation for dashboard consumption.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from core.analyzer import analyze_network, analyze_wireless
from core.exporter import export_report, _count_by_severity
from core.models import Finding, ScanSession, Severity
from core.parser import parse_airodump, parse_gps, parse_nmap
from utils.geofence import validate_flight_path


@pytest.fixture
def full_scan_data(mock_airodump_path, mock_nmap_path, mock_gps_path):
    """Run the complete scan pipeline and return all data."""
    aps, stations = parse_airodump(mock_airodump_path)
    hosts = parse_nmap(mock_nmap_path)
    waypoints, zone = parse_gps(mock_gps_path)
    valid_wps, geo_results = validate_flight_path(waypoints, zone)
    w_findings = analyze_wireless(aps)
    n_findings = analyze_network(hosts)

    return {
        "session": ScanSession(mode="simulation"),
        "findings": w_findings + n_findings,
        "geofence_results": geo_results,
        "valid_waypoints": valid_wps,
        "access_points": aps,
        "hosts": hosts,
    }


@pytest.fixture
def report_path(tmp_path):
    """Provide a temporary report output path."""
    return tmp_path / "test_report.json"


@pytest.fixture
def generated_report(full_scan_data, report_path):
    """Generate a report and return (path, checksum, data)."""
    checksum = export_report(
        output_path=report_path,
        **full_scan_data,
    )
    with open(report_path, "r") as f:
        data = json.load(f)
    return report_path, checksum, data


# ===========================================================================
# Report Structure Tests
# ===========================================================================


class TestReportStructure:
    """Validate the JSON report has all required top-level keys."""

    def test_has_meta_section(self, generated_report):
        _, _, data = generated_report
        assert "meta" in data
        assert "session_id" in data["meta"]
        assert "generated_at" in data["meta"]
        assert "tool_version" in data["meta"]
        assert "mode" in data["meta"]
        assert "sha256_checksum" in data["meta"]

    def test_has_summary_section(self, generated_report):
        _, _, data = generated_report
        assert "summary" in data
        assert "total_findings" in data["summary"]
        assert "by_severity" in data["summary"]
        assert "geofence_violations" in data["summary"]

    def test_has_findings_section(self, generated_report):
        _, _, data = generated_report
        assert "findings" in data
        assert isinstance(data["findings"], list)
        assert len(data["findings"]) > 0

    def test_has_geofence_section(self, generated_report):
        _, _, data = generated_report
        assert "geofence" in data
        assert "violations" in data["geofence"]
        assert "valid_flight_path" in data["geofence"]

    def test_has_network_inventory(self, generated_report):
        _, _, data = generated_report
        assert "network_inventory" in data
        assert "access_points" in data["network_inventory"]
        assert "hosts" in data["network_inventory"]

    def test_mode_is_simulation(self, generated_report):
        _, _, data = generated_report
        assert data["meta"]["mode"] == "simulation"


# ===========================================================================
# Integrity Tests
# ===========================================================================


class TestReportIntegrity:
    """Verify SHA-256 checksum and report integrity."""

    def test_sha256_checksum_present(self, generated_report):
        _, checksum, data = generated_report
        assert len(checksum) == 64  # SHA-256 hex length
        assert data["meta"]["sha256_checksum"] == checksum

    def test_sha256_matches_content(self, generated_report):
        """Checksum should match when recomputed (excluding checksum field)."""
        _, original_checksum, data = generated_report
        # Remove checksum and recompute
        data_copy = json.loads(json.dumps(data))
        del data_copy["meta"]["sha256_checksum"]
        recomputed = hashlib.sha256(
            json.dumps(data_copy, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        assert recomputed == original_checksum

    def test_report_file_exists(self, generated_report):
        path, _, _ = generated_report
        assert path.exists()

    def test_report_is_valid_json(self, generated_report):
        path, _, _ = generated_report
        with open(path, "r") as f:
            data = json.load(f)  # Should not raise
        assert isinstance(data, dict)


# ===========================================================================
# Content Accuracy Tests
# ===========================================================================


class TestReportContent:
    """Verify report content matches analysis results."""

    def test_severity_summary_counts(self, generated_report, full_scan_data):
        _, _, data = generated_report
        expected_total = len(full_scan_data["findings"])
        assert data["summary"]["total_findings"] == expected_total

        # Sum of by_severity should equal total
        severity_sum = sum(data["summary"]["by_severity"].values())
        assert severity_sum == expected_total

    def test_geofence_violation_count(self, generated_report):
        _, _, data = generated_report
        assert data["summary"]["geofence_violations"] == 2

    def test_findings_sorted_by_severity(self, generated_report):
        """Findings should be ordered CRITICAL first, then descending."""
        _, _, data = generated_report
        severity_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
        levels = [severity_order[f["severity"]] for f in data["findings"]]
        assert levels == sorted(levels, reverse=True)

    def test_finding_fields_complete(self, generated_report):
        """Each finding should have all required fields."""
        _, _, data = generated_report
        required_fields = {"finding_id", "severity", "title", "description",
                           "evidence", "recommendation", "compliance_refs"}
        for finding in data["findings"]:
            assert required_fields.issubset(finding.keys())

    def test_access_points_in_inventory(self, generated_report):
        _, _, data = generated_report
        aps = data["network_inventory"]["access_points"]
        assert len(aps) == 16  # 16 valid APs from mock data

    def test_hosts_in_inventory(self, generated_report):
        _, _, data = generated_report
        hosts = data["network_inventory"]["hosts"]
        assert len(hosts) == 6

    def test_no_python_objects_leaked(self, generated_report):
        """Report should not contain Python repr strings like <PrivacyType.WPA2>."""
        path, _, _ = generated_report
        content = path.read_text()
        assert "<" not in content or "<!-" in content  # Allow XML comments if any
        assert "object at 0x" not in content


# ===========================================================================
# Helper Function Tests
# ===========================================================================


class TestCountBySeverity:
    """Tests for the _count_by_severity helper."""

    def test_empty_findings(self):
        counts = _count_by_severity([])
        assert counts["CRITICAL"] == 0
        assert counts["HIGH"] == 0

    def test_mixed_severities(self):
        findings = [
            Finding(finding_id="1", severity=Severity.CRITICAL, title="",
                    description="", evidence={}, recommendation=""),
            Finding(finding_id="2", severity=Severity.CRITICAL, title="",
                    description="", evidence={}, recommendation=""),
            Finding(finding_id="3", severity=Severity.HIGH, title="",
                    description="", evidence={}, recommendation=""),
        ]
        counts = _count_by_severity(findings)
        assert counts["CRITICAL"] == 2
        assert counts["HIGH"] == 1
        assert counts["MEDIUM"] == 0
