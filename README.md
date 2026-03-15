# AeroAudit

**Drone-Deployed Wireless Security Auditing Tool**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Alpha-orange)

> **AeroAudit** accelerates authorized wireless and IoT vulnerability assessments across large-scale enterprise facilities by replacing time-consuming manual walk-throughs with systematic, drone-based aerial scanning.

---

## Mission & Enterprise Use Cases

Large industrial sites — factories, logistics campuses, power plants — present unique challenges for wireless security teams:

- **Physical scale**: A single factory complex can span hundreds of thousands of square meters, making manual RF surveys impractical.
- **Blind spots**: Rooftops, elevated infrastructure, and restricted zones are often skipped in traditional walking audits.
- **Legacy devices**: Industrial IoT (IIoT) equipment frequently runs outdated protocols (WEP, Telnet, FTP) that are invisible to standard IT security tools.
- **Compliance**: Regulatory frameworks (NIST 800-153, IEC 62443, PCI DSS) require periodic wireless assessments — AeroAudit makes these feasible at scale.

AeroAudit addresses these gaps by providing:

- **Rapid aerial scanning** of Wi-Fi access points, identifying encryption weaknesses (WEP, Open, TKIP) and rogue APs.
- **IoT device discovery** via network scanning, flagging exposed industrial protocols (Modbus, S7comm, BACnet, MQTT).
- **GPS-correlated findings** that map vulnerabilities to physical locations on a facility map.
- **Built-in geo-fencing** that automatically enforces authorized scan boundaries, ensuring compliance and preventing data collection outside permitted zones.

---

## Architecture

```
AeroAudit/
|
|-- main.py                  # CLI entry point (Click-based)
|-- pyproject.toml            # Package configuration
|-- requirements.txt          # Python dependencies
|
|-- core/
|   |-- models.py             # Typed dataclasses (AccessPoint, NetworkHost, Finding, etc.)
|   |-- parser.py             # Parsing engine (airodump CSV, nmap XML, GPS JSON)
|   |-- analyzer.py           # Threat analysis rules (10 detection rules)
|   |-- exporter.py           # JSON report generator with SHA-256 integrity
|
|-- utils/
|   |-- geofence.py           # GPS boundary validation with geodesic distance
|   |-- logger.py             # Structured logging with audit trail
|
|-- mocks/
|   |-- mock_airodump.csv     # Simulated airodump-ng output (16 APs + 4 clients)
|   |-- mock_nmap.xml         # Simulated nmap scan (6 industrial IoT devices)
|   |-- mock_gps.json         # Simulated drone flight path (15 waypoints)
|
|-- tests/
|   |-- conftest.py           # Shared test fixtures
|   |-- test_parser.py        # Parser unit tests (28 tests)
|   |-- test_analyzer.py      # Analyzer unit tests (36 tests)
|   |-- test_geofence.py      # Geofence unit tests (14 tests)
|   |-- test_exporter.py      # Exporter unit tests (19 tests)
|   |-- test_cli.py           # CLI integration tests (8 tests)
|
|-- reports/                  # Generated audit reports (gitignored)
|-- logs/                     # Session log files (gitignored)
```

### Data Flow

```
Mock Data / Live Hardware
        |
        v
  +------------------+
  |   Parsing Engine  |   airodump CSV -> AccessPoint[]
  |   (parser.py)     |   nmap XML     -> NetworkHost[]
  |                   |   GPS JSON     -> GpsWaypoint[]
  +--------+---------+
           |
           v
  +--------+---------+     +------------------+
  |  Threat Analyzer  |     |  Geofence Engine |
  |  (analyzer.py)    |     |  (geofence.py)   |
  |                   |     |                  |
  |  10 Detection     |     |  Boundary check  |
  |  Rules            |     |  Distance calc   |
  +--------+---------+     +--------+---------+
           |                         |
           v                         v
  +------------------------------------------+
  |          Report Exporter                  |
  |          (exporter.py)                    |
  |                                          |
  |  JSON report with SHA-256 checksum       |
  |  Dashboard-ready structure               |
  +------------------------------------------+
           |
           v
     report.json
```

---

## How to Run Simulation Mode

### Prerequisites

- Python 3.10 or higher
- pip (Python package installer)

### Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/aeroaudit/aeroaudit.git
cd aeroaudit

# 2. Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the simulation
python main.py scan --simulation

# 5. View the generated report
cat reports/report.json | python -m json.tool
```

### CLI Options

```
Usage: python main.py scan [OPTIONS]

Options:
  --simulation        Run in simulation mode using mock data files.
  --output PATH       Output path for the JSON report. [default: reports/report.json]
  --log-dir PATH      Directory for log files. [default: logs]
  --help              Show this message and exit.
```

### Running Tests

```bash
# Run full test suite
python -m pytest tests/ -v

# Run with coverage report
python -m pytest tests/ -v --cov=core --cov=utils --cov-report=term-missing
```

---

## Detection Rules

AeroAudit includes 10 built-in security detection rules:

| # | Rule | Severity | Description |
|---|------|----------|-------------|
| 1 | WEP Encryption | CRITICAL | Detects networks using broken WEP encryption |
| 2 | Open Network | HIGH | Identifies unencrypted wireless networks |
| 3 | Weak Cipher (TKIP) | MEDIUM | Flags deprecated TKIP cipher usage |
| 4 | Rogue AP Heuristic | CRITICAL | Detects strong open signals suggesting rogue/evil twin APs |
| 5 | Suspicious SSID | HIGH | Flags SSIDs containing keywords like "ROGUE", "FREE", "TEST" |
| 6 | Telnet Exposed | CRITICAL | Identifies unencrypted remote access on IoT devices |
| 7 | FTP Exposed | HIGH | Detects unencrypted file transfer services |
| 8 | Industrial Protocol | CRITICAL | Flags exposed Modbus, S7comm, BACnet without protection |
| 9 | MQTT Unencrypted | HIGH | Detects plaintext MQTT brokers on IoT sensor networks |
| 10 | No Hostname | MEDIUM | Identifies unmanaged/unauthorized network devices |

---

## Report Format

The generated `report.json` is structured for direct consumption by web dashboards:

```json
{
  "meta": {
    "session_id": "uuid-v4",
    "generated_at": "ISO-8601",
    "tool_version": "0.1.0",
    "sha256_checksum": "64-char-hex"
  },
  "summary": {
    "total_findings": 25,
    "by_severity": {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 2, "INFO": 0},
    "geofence_violations": 2
  },
  "findings": [...],
  "geofence": {
    "authorized_zone": {...},
    "violations": [...],
    "valid_flight_path": [...]
  },
  "network_inventory": {
    "access_points": [...],
    "hosts": [...]
  }
}
```

Each report includes a **SHA-256 integrity checksum** for forensic evidence chain verification.

---

## Compliance & Geo-Fencing

AeroAudit includes built-in compliance features:

- **Geo-fencing enforcement**: The tool validates every GPS waypoint against a pre-defined authorized scan zone. Data collected outside the zone is automatically dropped and logged as "Out of Bounds - Compliance Enforced".
- **Compliance references**: Every finding includes references to relevant standards (NIST SP 800-153, IEC 62443, OWASP IoT Top 10, PCI DSS, CIS Controls).
- **Audit logging**: All actions, parse errors, and compliance events are logged with timestamps for post-engagement review.
- **Session traceability**: Each scan run generates a unique UUID session ID for audit trail purposes.

---

## Future Hardware Integration (Raspberry Pi + SDR)

The current release provides **Simulation Mode** for software testing. Future releases will add live hardware support:

### Planned Hardware Stack

| Component | Purpose |
|-----------|---------|
| **Raspberry Pi 4/5** | Onboard compute platform for the drone |
| **Alfa AWUS036ACH** | External Wi-Fi adapter for monitor mode / airodump-ng |
| **RTL-SDR v3** | Software Defined Radio for extended RF spectrum analysis |
| **u-blox NEO-M8N GPS** | High-accuracy GPS module for geo-tagged scan data |
| **DJI M300 / M350 RTK** | Enterprise drone platform with payload capacity |

### Integration Roadmap

- **v0.2.0**: Live `airodump-ng` capture via subprocess integration
- **v0.3.0**: Real-time `nmap` scanning of discovered networks
- **v0.4.0**: GPS NMEA stream parsing from serial/USB GPS modules
- **v0.5.0**: Live geo-fence enforcement with automatic RTL (Return-to-Launch)
- **v1.0.0**: Full autonomous scan mission with web dashboard

---

## Legal Disclaimer

> **AeroAudit is designed exclusively for authorized security auditing and penetration testing.**
>
> Users must obtain explicit written authorization before conducting any wireless security assessment. Unauthorized interception of wireless communications is illegal in most jurisdictions under laws including (but not limited to) the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, and EU Directive 2013/40/EU.
>
> The built-in geo-fencing feature is provided as a compliance aid but does not replace the operator's legal responsibility to ensure all scanning activities remain within authorized boundaries.
>
> The authors and contributors assume no liability for misuse of this tool.

---

## License

MIT License. See [LICENSE](LICENSE) for details.

---

## Contributing

Contributions are welcome! Please open an issue to discuss proposed changes before submitting a pull request. All contributions must include appropriate tests.
