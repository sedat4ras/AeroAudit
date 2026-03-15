"""
AeroAudit — Drone-Deployed Wireless Security Auditing Tool

Command-line interface for running authorized wireless security audits
in simulation mode (with mock data) or live mode (with real hardware).

Usage:
    python main.py scan --simulation
    python main.py scan --simulation --output reports/custom_report.json
"""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

from core.analyzer import analyze_network, analyze_wireless
from core.exporter import export_report
from core.models import ScanSession, Severity
from core.parser import parse_airodump, parse_gps, parse_nmap
from utils.geofence import validate_flight_path
from utils.logger import setup_logging, get_logger

console = Console()

# ASCII art banner
BANNER = r"""
     _                      _             _ _ _
    / \   ___ _ __ ___     / \  _   _  __| (_) |_
   / _ \ / _ \ '__/ _ \   / _ \| | | |/ _` | | __|
  / ___ \  __/ | | (_) | / ___ \ |_| | (_| | | |_
 /_/   \_\___|_|  \___/ /_/   \_\__,_|\__,_|_|\__|
"""

MOCK_DIR = Path(__file__).parent / "mocks"


def _print_banner(session: ScanSession) -> None:
    """Display the AeroAudit startup banner."""
    console.print(Panel(
        f"[bold cyan]{BANNER}[/bold cyan]\n"
        f"  [dim]Drone-Deployed Wireless Security Auditing Tool[/dim]\n"
        f"  [dim]Session:[/dim] [bold yellow]{session.session_id}[/bold yellow]\n"
        f"  [dim]Mode:[/dim]    [bold green]{session.mode.upper()}[/bold green]",
        border_style="cyan",
        padding=(0, 2),
    ))


def _print_findings_table(findings: list) -> None:
    """Display findings summary table grouped by severity."""
    table = Table(
        title="Security Findings Summary",
        title_style="bold red",
        show_lines=True,
    )
    table.add_column("Severity", style="bold", width=12)
    table.add_column("Title", width=45)
    table.add_column("Target", width=30)
    table.add_column("Compliance", width=25)

    severity_colors = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "blue",
        "INFO": "dim",
    }

    for f in sorted(findings, key=lambda x: x.severity.value, reverse=True):
        color = severity_colors.get(f.severity.name, "white")
        target = f.evidence.get("essid") or f.evidence.get("hostname") or f.evidence.get("ip", "N/A")
        refs = ", ".join(f.compliance_refs[:1]) if f.compliance_refs else "-"

        table.add_row(
            f"[{color}]{f.severity.name}[/{color}]",
            f.title,
            str(target),
            refs[:25],
        )

    console.print()
    console.print(table)


def _print_geofence_table(geofence_results: list) -> None:
    """Display geofence violations table."""
    violations = [r for r in geofence_results if not r.in_bounds]
    if not violations:
        console.print("\n[green]Geofence: All waypoints within authorized zone.[/green]")
        return

    table = Table(
        title="Geofence Violations",
        title_style="bold yellow",
        show_lines=True,
    )
    table.add_column("Waypoint", style="bold", width=12)
    table.add_column("Coordinates", width=25)
    table.add_column("Distance Outside", width=18)
    table.add_column("Status", width=20)

    for idx, v in enumerate(violations):
        table.add_row(
            f"WP#{geofence_results.index(v)}",
            f"({v.waypoint.latitude:.4f}, {v.waypoint.longitude:.4f})",
            f"[red]{v.distance_outside_m:.1f}m[/red]",
            "[bold red]COMPLIANCE ENFORCED[/bold red]",
        )

    console.print()
    console.print(table)


def _print_summary(findings: list, geofence_results: list, checksum: str, output_path: str) -> None:
    """Display final summary panel."""
    violations = [r for r in geofence_results if not r.in_bounds]
    severity_counts = {}
    for f in findings:
        severity_counts[f.severity.name] = severity_counts.get(f.severity.name, 0) + 1

    summary_lines = []
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = severity_counts.get(sev, 0)
        if count > 0:
            summary_lines.append(f"  {sev}: {count}")

    summary_text = (
        f"[bold]Total Findings:[/bold] {len(findings)}\n"
        + "\n".join(summary_lines)
        + f"\n\n[bold]Geofence Violations:[/bold] {len(violations)}"
        + f"\n[bold]Report:[/bold] {output_path}"
        + f"\n[bold]SHA-256:[/bold] [dim]{checksum}[/dim]"
    )

    console.print()
    console.print(Panel(
        summary_text,
        title="Audit Complete",
        title_align="left",
        border_style="green",
        padding=(1, 2),
    ))


# ---------------------------------------------------------------------------
# CLI Commands
# ---------------------------------------------------------------------------

@click.group()
@click.version_option(version="0.1.0", prog_name="AeroAudit")
def cli():
    """AeroAudit — Drone-Deployed Wireless Security Auditing Tool"""
    pass


@cli.command()
@click.option(
    "--simulation",
    is_flag=True,
    default=False,
    help="Run in simulation mode using mock data files.",
)
@click.option(
    "--output",
    default="reports/report.json",
    type=click.Path(),
    help="Output path for the JSON report.",
)
@click.option(
    "--log-dir",
    default="logs",
    type=click.Path(),
    help="Directory for log files.",
)
def scan(simulation: bool, output: str, log_dir: str) -> None:
    """
    Run a wireless security audit scan.

    In --simulation mode, AeroAudit uses pre-generated mock data
    files to demonstrate the full analysis pipeline without requiring
    physical drone hardware or wireless adapters.
    """
    # Initialize logging
    setup_logging(log_dir=log_dir)
    log = get_logger("aeroaudit.cli")

    if not simulation:
        console.print(
            "[bold red]ERROR:[/bold red] Live mode is not yet implemented. "
            "Use [bold]--simulation[/bold] flag to run with mock data.\n"
            "Future versions will support live hardware via Raspberry Pi + SDR."
        )
        sys.exit(1)

    # Create scan session
    session = ScanSession(mode="simulation", operator="simulation-operator", drone_id="MOCK-DRONE-001")
    _print_banner(session)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:

        # --- Phase 1: Parse mock data ---
        task = progress.add_task("[cyan]Parsing airodump-ng data...", total=None)
        airodump_path = MOCK_DIR / "mock_airodump.csv"
        if not airodump_path.exists():
            console.print(f"[red]ERROR: Mock data not found: {airodump_path}[/red]")
            sys.exit(1)
        access_points, stations = parse_airodump(airodump_path)
        progress.update(task, description=f"[green]Parsed {len(access_points)} APs, {len(stations)} stations")
        log.info("Parsed %d access points, %d stations", len(access_points), len(stations))

        task = progress.add_task("[cyan]Parsing nmap scan data...", total=None)
        nmap_path = MOCK_DIR / "mock_nmap.xml"
        if not nmap_path.exists():
            console.print(f"[red]ERROR: Mock data not found: {nmap_path}[/red]")
            sys.exit(1)
        hosts = parse_nmap(nmap_path)
        progress.update(task, description=f"[green]Parsed {len(hosts)} network hosts")
        log.info("Parsed %d network hosts", len(hosts))

        task = progress.add_task("[cyan]Parsing GPS telemetry...", total=None)
        gps_path = MOCK_DIR / "mock_gps.json"
        if not gps_path.exists():
            console.print(f"[red]ERROR: Mock data not found: {gps_path}[/red]")
            sys.exit(1)
        waypoints, authorized_zone = parse_gps(gps_path)
        progress.update(task, description=f"[green]Parsed {len(waypoints)} GPS waypoints")
        log.info("Parsed %d waypoints, zone: %s", len(waypoints), authorized_zone.description)

        # --- Phase 2: Geofence validation ---
        task = progress.add_task("[cyan]Validating geofence compliance...", total=None)
        valid_waypoints, geofence_results = validate_flight_path(waypoints, authorized_zone)
        violations = [r for r in geofence_results if not r.in_bounds]
        progress.update(
            task,
            description=f"[green]Geofence: {len(valid_waypoints)} valid, {len(violations)} violations"
        )

        # --- Phase 3: Threat analysis ---
        task = progress.add_task("[cyan]Analyzing wireless threats...", total=None)
        wireless_findings = analyze_wireless(access_points)
        progress.update(task, description=f"[green]Wireless: {len(wireless_findings)} findings")

        task = progress.add_task("[cyan]Analyzing network threats...", total=None)
        network_findings = analyze_network(hosts)
        progress.update(task, description=f"[green]Network: {len(network_findings)} findings")

        all_findings = wireless_findings + network_findings

        # --- Phase 4: Export report ---
        task = progress.add_task("[cyan]Generating audit report...", total=None)
        checksum = export_report(
            session=session,
            findings=all_findings,
            geofence_results=geofence_results,
            valid_waypoints=valid_waypoints,
            access_points=access_points,
            hosts=hosts,
            output_path=output,
        )
        progress.update(task, description=f"[green]Report exported: {output}")

    # --- Display results ---
    _print_findings_table(all_findings)
    _print_geofence_table(geofence_results)
    _print_summary(all_findings, geofence_results, checksum, output)


@cli.command()
def version():
    """Display version and system information."""
    console.print(Panel(
        "[bold cyan]AeroAudit[/bold cyan] v0.1.0\n"
        "[dim]Drone-Deployed Wireless Security Auditing Tool[/dim]\n\n"
        "License: MIT\n"
        "GitHub: https://github.com/aeroaudit/aeroaudit",
        border_style="cyan",
    ))


if __name__ == "__main__":
    cli()
