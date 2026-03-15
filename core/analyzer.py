"""
AeroAudit Threat Analysis Engine

Evaluates parsed scan data against security rules to produce
actionable findings with severity ratings and compliance references.

Rules are organized into two categories:
  - Wireless rules (from airodump-ng data)
  - Network rules (from nmap data)
"""

from __future__ import annotations

import uuid
from typing import Optional

from core.models import (
    AccessPoint,
    Finding,
    NetworkHost,
    PrivacyType,
    CipherType,
    Severity,
)
from utils.logger import get_logger

log = get_logger("aeroaudit.analyzer")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Signal strength threshold: anything stronger than this for an OPN network
# is highly suspicious and likely a rogue AP or evil twin.
ROGUE_AP_SIGNAL_THRESHOLD = -35  # dBm

# SSID patterns that suggest unauthorized or rogue access points
SUSPICIOUS_SSID_KEYWORDS = ["ROGUE", "FREE", "TEST", "HACK", "EVIL", "PWNED"]

# Ports considered insecure when exposed
TELNET_PORT = 23
FTP_PORT = 21
MQTT_PLAIN_PORT = 1883  # Non-TLS MQTT

# Industrial control system ports
ICS_PORTS = {
    502: "Modbus TCP",
    102: "Siemens S7comm (ISO-TSAP)",
    47808: "BACnet/IP",
    44818: "EtherNet/IP",
    20000: "DNP3",
}


# ---------------------------------------------------------------------------
# Finding Factory
# ---------------------------------------------------------------------------

def _create_finding(
    severity: Severity,
    title: str,
    description: str,
    evidence: dict,
    recommendation: str,
    compliance_refs: Optional[list[str]] = None,
) -> Finding:
    """Create a standardized Finding instance with a unique ID."""
    return Finding(
        finding_id=f"AA-{uuid.uuid4().hex[:8].upper()}",
        severity=severity,
        title=title,
        description=description,
        evidence=evidence,
        recommendation=recommendation,
        compliance_refs=compliance_refs or [],
    )


# ---------------------------------------------------------------------------
# Wireless Analysis Rules
# ---------------------------------------------------------------------------

def _check_wep_encryption(ap: AccessPoint) -> Optional[Finding]:
    """
    Rule 1: WEP Encryption Detected — CRITICAL
    WEP is fundamentally broken and can be cracked in minutes.
    """
    if not ap.is_wep():
        return None

    return _create_finding(
        severity=Severity.CRITICAL,
        title="WEP Encryption Detected",
        description=(
            f"Access point '{ap.essid}' ({ap.bssid}) uses WEP encryption, "
            f"which is cryptographically broken. An attacker can recover the "
            f"WEP key in minutes using readily available tools."
        ),
        evidence={
            "bssid": ap.bssid,
            "essid": ap.essid,
            "privacy": ap.privacy.value,
            "channel": ap.channel,
            "iv_count": ap.ivs,
        },
        recommendation=(
            "Immediately migrate to WPA2-Enterprise (802.1X) or WPA3. "
            "If this is a legacy industrial device, isolate it on a "
            "dedicated VLAN with strict firewall rules."
        ),
        compliance_refs=[
            "NIST SP 800-153: Guidelines for Securing WLANs",
            "PCI DSS 4.0 Requirement 4.2.1: Strong cryptography",
        ],
    )


def _check_open_network(ap: AccessPoint) -> Optional[Finding]:
    """
    Rule 2: Open (No Encryption) Network — HIGH
    Any unencrypted wireless network exposes traffic to interception.
    """
    if not ap.is_open():
        return None

    return _create_finding(
        severity=Severity.HIGH,
        title="Open (Unencrypted) Network Detected",
        description=(
            f"Access point '{ap.essid}' ({ap.bssid}) broadcasts without "
            f"any encryption. All traffic is transmitted in cleartext and "
            f"can be captured by anyone within radio range."
        ),
        evidence={
            "bssid": ap.bssid,
            "essid": ap.essid,
            "privacy": "OPN",
            "channel": ap.channel,
            "signal_dbm": ap.power,
        },
        recommendation=(
            "Enable WPA2/WPA3 encryption. For guest networks, use a "
            "captive portal with WPA2 and client isolation enabled."
        ),
        compliance_refs=[
            "NIST SP 800-153 Section 4.2: WLAN Encryption",
            "OWASP IoT Top 10: I3 - Insecure Ecosystem Interfaces",
        ],
    )


def _check_weak_cipher(ap: AccessPoint) -> Optional[Finding]:
    """
    Rule 3: Deprecated TKIP Cipher — MEDIUM
    TKIP has known vulnerabilities and is deprecated by IEEE 802.11.
    """
    if not ap.is_weak_cipher():
        return None

    return _create_finding(
        severity=Severity.MEDIUM,
        title="Deprecated TKIP Cipher in Use",
        description=(
            f"Access point '{ap.essid}' ({ap.bssid}) uses the TKIP cipher, "
            f"which has known cryptographic weaknesses. TKIP was deprecated "
            f"by the IEEE 802.11-2012 standard in favor of CCMP (AES)."
        ),
        evidence={
            "bssid": ap.bssid,
            "essid": ap.essid,
            "cipher": "TKIP",
            "privacy": ap.privacy.value,
        },
        recommendation=(
            "Reconfigure the access point to use CCMP (AES) cipher. "
            "Ensure all connected clients support AES before disabling TKIP."
        ),
        compliance_refs=[
            "IEEE 802.11-2012: TKIP Deprecation",
            "NIST SP 800-153 Section 4.2.3",
        ],
    )


def _check_rogue_ap(ap: AccessPoint) -> Optional[Finding]:
    """
    Rule 4: Rogue AP Heuristic — CRITICAL
    An open network with very strong signal strength in an enterprise
    environment is a strong indicator of a rogue or evil twin AP.
    """
    if not (ap.is_open() and ap.power > ROGUE_AP_SIGNAL_THRESHOLD):
        return None

    return _create_finding(
        severity=Severity.CRITICAL,
        title="Suspected Rogue Access Point",
        description=(
            f"Access point '{ap.essid}' ({ap.bssid}) is broadcasting as an "
            f"open network with unusually strong signal ({ap.power} dBm). "
            f"This combination is a strong indicator of a rogue AP or "
            f"evil twin attack targeting enterprise users."
        ),
        evidence={
            "bssid": ap.bssid,
            "essid": ap.essid,
            "signal_dbm": ap.power,
            "signal_label": ap.signal_strength_label(),
            "privacy": "OPN",
            "channel": ap.channel,
        },
        recommendation=(
            "Immediately investigate this access point. Use WIDS/WIPS to "
            "triangulate its physical location. Compare the BSSID against "
            "your authorized AP inventory. If unauthorized, physically "
            "remove the device and investigate for data exfiltration."
        ),
        compliance_refs=[
            "NIST SP 800-153 Section 5: Rogue AP Detection",
            "PCI DSS 4.0 Requirement 11.2.1: Wireless AP detection",
        ],
    )


def _check_suspicious_ssid(ap: AccessPoint) -> Optional[Finding]:
    """
    Rule 5: Suspicious SSID Pattern — HIGH
    SSIDs containing keywords like 'ROGUE', 'FREE', 'TEST' in an
    enterprise environment are suspicious.
    """
    essid_upper = ap.essid.upper()
    matched_keywords = [kw for kw in SUSPICIOUS_SSID_KEYWORDS if kw in essid_upper]

    if not matched_keywords:
        return None

    return _create_finding(
        severity=Severity.HIGH,
        title="Suspicious SSID Pattern Detected",
        description=(
            f"Access point '{ap.essid}' ({ap.bssid}) has an SSID containing "
            f"suspicious keywords: {', '.join(matched_keywords)}. "
            f"This may indicate a rogue AP, social engineering lure, or "
            f"unauthorized test network."
        ),
        evidence={
            "bssid": ap.bssid,
            "essid": ap.essid,
            "matched_keywords": matched_keywords,
            "channel": ap.channel,
            "signal_dbm": ap.power,
        },
        recommendation=(
            "Verify this access point against the authorized AP inventory. "
            "If not authorized, locate and remove it immediately."
        ),
        compliance_refs=[
            "NIST SP 800-153 Section 5.3: SSID Monitoring",
        ],
    )


# ---------------------------------------------------------------------------
# Network Analysis Rules
# ---------------------------------------------------------------------------

def _check_telnet_exposed(host: NetworkHost) -> Optional[Finding]:
    """
    Rule 6: Telnet Service Exposed — CRITICAL
    Telnet transmits credentials and data in cleartext.
    """
    telnet_ports = [p for p in host.ports if p.port == TELNET_PORT and p.state == "open"]
    if not telnet_ports:
        return None

    service = telnet_ports[0]
    return _create_finding(
        severity=Severity.CRITICAL,
        title="Telnet Service Exposed",
        description=(
            f"Host {host.hostname or host.ip} ({host.ip}) has Telnet (port 23) "
            f"open. Telnet transmits all data including credentials in "
            f"cleartext. Product: {service.product} {service.version}."
        ),
        evidence={
            "ip": host.ip,
            "hostname": host.hostname,
            "port": 23,
            "service": service.service_name,
            "product": service.product,
            "version": service.version,
            "vendor": host.vendor,
        },
        recommendation=(
            "Disable Telnet immediately and replace with SSH (port 22). "
            "If the device does not support SSH, restrict Telnet access "
            "to a management VLAN with strict ACLs."
        ),
        compliance_refs=[
            "NIST SP 800-82 Rev 3: ICS Security Guide",
            "OWASP IoT Top 10: I1 - Weak/Default Passwords",
            "CIS Controls v8: 4.7 - Manage Default Accounts",
        ],
    )


def _check_ftp_exposed(host: NetworkHost) -> Optional[Finding]:
    """
    Rule 7: FTP Service Exposed — HIGH
    FTP transmits credentials and data in cleartext.
    """
    ftp_ports = [p for p in host.ports if p.port == FTP_PORT and p.state == "open"]
    if not ftp_ports:
        return None

    service = ftp_ports[0]
    return _create_finding(
        severity=Severity.HIGH,
        title="FTP Service Exposed",
        description=(
            f"Host {host.hostname or host.ip} ({host.ip}) has FTP (port 21) "
            f"open. FTP transmits credentials in cleartext and is vulnerable "
            f"to credential sniffing. Product: {service.product} {service.version}."
        ),
        evidence={
            "ip": host.ip,
            "hostname": host.hostname,
            "port": 21,
            "product": service.product,
            "version": service.version,
            "vendor": host.vendor,
        },
        recommendation=(
            "Replace FTP with SFTP or SCP. If FTP is required for legacy "
            "devices, restrict access via firewall rules and use FTPS."
        ),
        compliance_refs=[
            "NIST SP 800-82 Rev 3: Secure File Transfer",
            "OWASP IoT Top 10: I3 - Insecure Ecosystem Interfaces",
        ],
    )


def _check_industrial_protocols(host: NetworkHost) -> list[Finding]:
    """
    Rule 8: Industrial Control Protocol Exposed — CRITICAL
    ICS protocols (Modbus, S7comm, BACnet) should never be directly
    accessible without VPN/firewall protection.
    """
    findings: list[Finding] = []

    for port_service in host.ports:
        if port_service.port in ICS_PORTS and port_service.state == "open":
            protocol_name = ICS_PORTS[port_service.port]
            findings.append(
                _create_finding(
                    severity=Severity.CRITICAL,
                    title=f"Industrial Protocol Exposed: {protocol_name}",
                    description=(
                        f"Host {host.hostname or host.ip} ({host.ip}) exposes "
                        f"{protocol_name} on port {port_service.port}. Industrial "
                        f"control protocols lack built-in authentication and "
                        f"encryption, making them trivial to exploit if reachable."
                    ),
                    evidence={
                        "ip": host.ip,
                        "hostname": host.hostname,
                        "port": port_service.port,
                        "protocol_name": protocol_name,
                        "product": port_service.product,
                        "vendor": host.vendor,
                        "os": host.os_match,
                    },
                    recommendation=(
                        f"Isolate {protocol_name} traffic on a dedicated OT network "
                        f"segment. Implement industrial-grade firewall rules. "
                        f"Deploy ICS-aware intrusion detection (e.g., Claroty, Nozomi)."
                    ),
                    compliance_refs=[
                        "NIST SP 800-82 Rev 3: ICS Security Guide",
                        "IEC 62443: Industrial Automation Security",
                        "NERC CIP-005: Electronic Security Perimeter",
                    ],
                )
            )

    return findings


def _check_mqtt_exposed(host: NetworkHost) -> Optional[Finding]:
    """
    Rule 9: Unencrypted MQTT Broker Exposed — HIGH
    MQTT on port 1883 (non-TLS) allows unauthenticated message interception.
    """
    mqtt_ports = [p for p in host.ports if p.port == MQTT_PLAIN_PORT and p.state == "open"]
    if not mqtt_ports:
        return None

    service = mqtt_ports[0]
    return _create_finding(
        severity=Severity.HIGH,
        title="Unencrypted MQTT Broker Exposed",
        description=(
            f"Host {host.hostname or host.ip} ({host.ip}) runs an MQTT broker "
            f"on port 1883 (plaintext). IoT sensor data and commands can be "
            f"intercepted or injected. Product: {service.product} {service.version}."
        ),
        evidence={
            "ip": host.ip,
            "hostname": host.hostname,
            "port": 1883,
            "product": service.product,
            "version": service.version,
        },
        recommendation=(
            "Enable MQTT over TLS (port 8883). Configure client certificate "
            "authentication. Implement topic-level ACLs to restrict "
            "publish/subscribe permissions."
        ),
        compliance_refs=[
            "OWASP IoT Top 10: I7 - Insecure Data Transfer",
            "NIST SP 800-183: Networks of Things",
        ],
    )


def _check_no_hostname(host: NetworkHost) -> Optional[Finding]:
    """
    Rule 10: No Hostname — MEDIUM
    A network device without a hostname may be unmanaged or rogue.
    """
    if host.hostname:
        return None

    return _create_finding(
        severity=Severity.MEDIUM,
        title="Unmanaged Device Detected (No Hostname)",
        description=(
            f"Host {host.ip} (MAC: {host.mac}, Vendor: {host.vendor}) has no "
            f"DNS hostname assigned. This suggests the device may be "
            f"unmanaged, unauthorized, or improperly provisioned."
        ),
        evidence={
            "ip": host.ip,
            "mac": host.mac,
            "vendor": host.vendor,
            "os": host.os_match,
            "open_ports": [p.port for p in host.ports],
        },
        recommendation=(
            "Identify this device and assign a DNS hostname. If unauthorized, "
            "disconnect immediately and investigate. Implement 802.1X NAC "
            "to prevent unauthorized devices from connecting."
        ),
        compliance_refs=[
            "CIS Controls v8: 1.1 - Establish Asset Inventory",
            "NIST SP 800-53: CM-8 - System Component Inventory",
        ],
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_wireless(access_points: list[AccessPoint]) -> list[Finding]:
    """
    Analyze a list of access points against all wireless security rules.

    Args:
        access_points: Parsed AccessPoint instances from airodump data.

    Returns:
        List of Finding instances for all detected vulnerabilities.
    """
    log.info("Starting wireless analysis on %d access points", len(access_points))
    findings: list[Finding] = []

    wireless_rules = [
        _check_wep_encryption,
        _check_open_network,
        _check_weak_cipher,
        _check_rogue_ap,
        _check_suspicious_ssid,
    ]

    for ap in access_points:
        for rule in wireless_rules:
            finding = rule(ap)
            if finding:
                findings.append(finding)
                log.info(
                    "FINDING [%s] %s — %s (%s)",
                    finding.severity.name,
                    finding.title,
                    ap.essid,
                    ap.bssid,
                )

    log.info("Wireless analysis complete: %d findings", len(findings))
    return findings


def analyze_network(hosts: list[NetworkHost]) -> list[Finding]:
    """
    Analyze a list of network hosts against all network security rules.

    Args:
        hosts: Parsed NetworkHost instances from nmap data.

    Returns:
        List of Finding instances for all detected vulnerabilities.
    """
    log.info("Starting network analysis on %d hosts", len(hosts))
    findings: list[Finding] = []

    single_rules = [
        _check_telnet_exposed,
        _check_ftp_exposed,
        _check_mqtt_exposed,
        _check_no_hostname,
    ]

    for host in hosts:
        # Single-finding rules
        for rule in single_rules:
            finding = rule(host)
            if finding:
                findings.append(finding)
                log.info(
                    "FINDING [%s] %s — %s (%s)",
                    finding.severity.name,
                    finding.title,
                    host.hostname or "NO_HOSTNAME",
                    host.ip,
                )

        # Multi-finding rules (ICS protocols)
        ics_findings = _check_industrial_protocols(host)
        for finding in ics_findings:
            findings.append(finding)
            log.info(
                "FINDING [%s] %s — %s (%s)",
                finding.severity.name,
                finding.title,
                host.hostname or "NO_HOSTNAME",
                host.ip,
            )

    log.info("Network analysis complete: %d findings", len(findings))
    return findings
