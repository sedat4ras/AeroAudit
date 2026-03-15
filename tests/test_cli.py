"""
AeroAudit CLI Tests

Tests for the command-line interface using Click's testing utilities.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from main import cli


@pytest.fixture
def runner():
    """Provide a Click CLI test runner."""
    return CliRunner()


# ===========================================================================
# CLI Command Tests
# ===========================================================================


class TestScanCommand:
    """Tests for the 'scan' command."""

    def test_simulation_mode_runs(self, runner, tmp_path):
        """--simulation should complete without errors."""
        output_path = tmp_path / "report.json"
        result = runner.invoke(cli, [
            "scan", "--simulation",
            "--output", str(output_path),
            "--log-dir", str(tmp_path / "logs"),
        ])
        assert result.exit_code == 0, f"CLI failed: {result.output}"

    def test_output_file_created(self, runner, tmp_path):
        """Report JSON file should be created after scan."""
        output_path = tmp_path / "report.json"
        runner.invoke(cli, [
            "scan", "--simulation",
            "--output", str(output_path),
            "--log-dir", str(tmp_path / "logs"),
        ])
        assert output_path.exists()

    def test_output_is_valid_json(self, runner, tmp_path):
        """Generated report should be valid JSON."""
        output_path = tmp_path / "report.json"
        runner.invoke(cli, [
            "scan", "--simulation",
            "--output", str(output_path),
            "--log-dir", str(tmp_path / "logs"),
        ])
        with open(output_path) as f:
            data = json.load(f)
        assert "meta" in data
        assert "findings" in data

    def test_simulation_shows_findings(self, runner, tmp_path):
        """CLI output should mention findings."""
        output_path = tmp_path / "report.json"
        result = runner.invoke(cli, [
            "scan", "--simulation",
            "--output", str(output_path),
            "--log-dir", str(tmp_path / "logs"),
        ])
        assert "Findings" in result.output or "findings" in result.output.lower()

    def test_no_simulation_flag_exits(self, runner, tmp_path):
        """Running without --simulation should exit with error."""
        result = runner.invoke(cli, [
            "scan",
            "--log-dir", str(tmp_path / "logs"),
        ])
        assert result.exit_code == 1

    def test_report_has_checksum(self, runner, tmp_path):
        """Report should contain SHA-256 checksum."""
        output_path = tmp_path / "report.json"
        runner.invoke(cli, [
            "scan", "--simulation",
            "--output", str(output_path),
            "--log-dir", str(tmp_path / "logs"),
        ])
        with open(output_path) as f:
            data = json.load(f)
        assert "sha256_checksum" in data["meta"]
        assert len(data["meta"]["sha256_checksum"]) == 64


class TestVersionCommand:
    """Tests for the 'version' command."""

    def test_version_flag(self, runner):
        """--version should display version string."""
        result = runner.invoke(cli, ["--version"])
        assert "0.1.0" in result.output

    def test_version_command(self, runner):
        """'version' subcommand should work."""
        result = runner.invoke(cli, ["version"])
        assert result.exit_code == 0
        assert "AeroAudit" in result.output
