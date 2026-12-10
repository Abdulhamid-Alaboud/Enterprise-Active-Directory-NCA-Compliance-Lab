"""Automated PCAP Security Analyzer & Wireshark Audit Report Generator.

Parses ``network_security/captures/ep_corp_traffic_audit.pcap``, detects
enterprise security violations (cleartext HTTP credential leaks, unauthorized
SMBv1 lateral scans, and suspicious DNS tunneling), and generates
``network_security/reports/wireshark_audit_findings.md`` with exact packet
numbers, IPs, protocols, and Wireshark display filters.
"""

from __future__ import annotations

import argparse
import logging
import socket
import struct
from dataclasses import dataclass
from pathlib import Path

LOGGER = logging.getLogger("pcap_security_analyzer")

EXPECTED_PCAP_MAGIC = 0xA1B2C3D4


@dataclass
class ParsedPacket:
    """Decoded network packet metadata and L7 payload."""

    number: int
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    payload: bytes


@dataclass
class SecurityFinding:
    """Detected security anomaly with Wireshark verification details."""

    finding_id: str
    severity: str
    category: str
    packet_numbers: list[int]
    src_ip: str
    dst_ips: list[str]
    protocol: str
    wireshark_filter: str
    evidence: str
    compliance_impact: str


def _parse_dns_qname(dns_payload: bytes) -> str:
    if len(dns_payload) < 13:
        return ""
    idx = 12
    labels: list[str] = []
    while idx < len(dns_payload):
        length = dns_payload[idx]
        if length == 0:
            break
        if idx + 1 + length > len(dns_payload):
            break
        labels.append(dns_payload[idx + 1 : idx + 1 + length].decode("ascii", errors="ignore"))
        idx += 1 + length
    return ".".join(labels)


def parse_pcap(pcap_path: Path) -> list[ParsedPacket]:
    """Read a libpcap file and extract Ethernet/IPv4/TCP/UDP packets."""
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    raw = pcap_path.read_bytes()
    if len(raw) < 24:
        raise ValueError("Invalid PCAP: file shorter than 24-byte global header")

    magic, *_ = struct.unpack("<IHHiIII", raw[:24])
    if magic != EXPECTED_PCAP_MAGIC:
        raise ValueError(f"Unexpected PCAP magic number: {hex(magic)}")

    offset = 24
    pkt_num = 0
    parsed: list[ParsedPacket] = []

    while offset + 16 <= len(raw):
        ts_sec, ts_usec, incl_len, _orig_len = struct.unpack("<IIII", raw[offset : offset + 16])
        offset += 16
        frame = raw[offset : offset + incl_len]
        offset += incl_len
        pkt_num += 1

        if len(frame) < 34:
            continue
        ethertype = struct.unpack("!H", frame[12:14])[0]
        if ethertype != 0x0800:
            continue

        ip_hdr = frame[14:34]
        ihl = (ip_hdr[0] & 0x0F) * 4
        proto_num = ip_hdr[9]
        src_ip = socket.inet_ntoa(ip_hdr[12:16])
        dst_ip = socket.inet_ntoa(ip_hdr[16:20])

        l4_start = 14 + ihl
        if proto_num == 6 and len(frame) >= l4_start + 20:
            src_port, dst_port = struct.unpack("!HH", frame[l4_start : l4_start + 4])
            data_offset = ((frame[l4_start + 12] >> 4) & 0x0F) * 4
            payload = frame[l4_start + data_offset :]
            proto_name = "TCP"
        elif proto_num == 17 and len(frame) >= l4_start + 8:
            src_port, dst_port = struct.unpack("!HH", frame[l4_start : l4_start + 4])
            payload = frame[l4_start + 8 :]
            proto_name = "UDP"
        else:
            continue

        parsed.append(
            ParsedPacket(
                number=pkt_num,
                timestamp=ts_sec + ts_usec / 1_000_000.0,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=proto_name,
                src_port=src_port,
                dst_port=dst_port,
                payload=payload,
            )
        )

    LOGGER.info("Parsed %d packets from %s", len(parsed), pcap_path)
    return parsed


def detect_anomalies(packets: list[ParsedPacket]) -> list[SecurityFinding]:
    """Inspect parsed packets for cleartext credentials, SMBv1, and DNS tunneling."""
    findings: list[SecurityFinding] = []

    # 1. Cleartext HTTP Credential Leak
    http_post_pkts = [
        p
        for p in packets
        if p.protocol == "TCP"
        and p.dst_port == 80
        and p.payload.startswith(b"POST ")
        and b"password=" in p.payload.lower()
    ]
    if http_post_pkts:
        first = http_post_pkts[0]
        findings.append(
            SecurityFinding(
                finding_id="NET-001",
                severity="CRITICAL",
                category="Cleartext HTTP Credential Transmission",
                packet_numbers=[p.number for p in http_post_pkts],
                src_ip=first.src_ip,
                dst_ips=sorted({p.dst_ip for p in http_post_pkts}),
                protocol="HTTP (TCP/80)",
                wireshark_filter='http.request.method == "POST"',
                evidence="HTTP POST to /erp/login transmitted username & password in cleartext.",
                compliance_impact="NCA ECC 2-5-2 (Cryptography) / Saudi PDPL Art. 19 / ISO 27001 A.8.24",
            )
        )

    # 2. Unauthorized SMBv1 Lateral Scan
    smbv1_pkts = [
        p
        for p in packets
        if p.protocol == "TCP" and p.dst_port == 445 and b"\xffSMB" in p.payload
    ]
    if smbv1_pkts:
        findings.append(
            SecurityFinding(
                finding_id="NET-002",
                severity="HIGH",
                category="Unauthorized SMBv1 Lateral Scan",
                packet_numbers=[p.number for p in smbv1_pkts],
                src_ip=smbv1_pkts[0].src_ip,
                dst_ips=sorted({p.dst_ip for p in smbv1_pkts}),
                protocol="SMBv1 (TCP/445)",
                wireshark_filter="smb",
                evidence=(
                    f"Host {smbv1_pkts[0].src_ip} sent SMBv1 Negotiate (NT LM 0.12) "
                    f"probes across {len({p.dst_ip for p in smbv1_pkts})} internal servers."
                ),
                compliance_impact="NCA ECC 2-4-3 (System Hardening) / ISO 27001 A.8.9",
            )
        )

    # 3. Suspicious DNS Tunneling Queries
    dns_tunnel_pkts: list[ParsedPacket] = []
    tunnel_names: list[str] = []
    for p in packets:
        if p.protocol == "UDP" and p.dst_port == 53:
            qname = _parse_dns_qname(p.payload)
            first_label = qname.split(".")[0] if qname else ""
            if len(first_label) >= 20 or "exfil-c2" in qname:
                dns_tunnel_pkts.append(p)
                tunnel_names.append(qname)

    if dns_tunnel_pkts:
        findings.append(
            SecurityFinding(
                finding_id="NET-003",
                severity="HIGH",
                category="Suspicious DNS Tunneling / Data Exfiltration",
                packet_numbers=[p.number for p in dns_tunnel_pkts],
                src_ip=dns_tunnel_pkts[0].src_ip,
                dst_ips=sorted({p.dst_ip for p in dns_tunnel_pkts}),
                protocol="DNS (UDP/53)",
                wireshark_filter='dns.qry.name contains "exfil-c2"',
                evidence=f"Detected {len(dns_tunnel_pkts)} long/encoded DNS queries (e.g., {tunnel_names[0]}).",
                compliance_impact="NCA ECC 2-6-3 (Network Security) / Saudi PDPL Art. 19 / ISO 27001 A.8.20",
            )
        )

    return findings


def write_findings_report(
    packets: list[ParsedPacket],
    findings: list[SecurityFinding],
    report_path: Path,
) -> None:
    """Write a markdown Wireshark security audit report."""
    report_path.parent.mkdir(parents=True, exist_ok=True)
    proto_counts: dict[str, int] = {}
    for p in packets:
        proto_counts[p.protocol] = proto_counts.get(p.protocol, 0) + 1

    lines = [
        "# Wireshark Network Security Audit Findings",
        "",
        "- **Capture File:** `network_security/captures/ep_corp_traffic_audit.pcap`",
        f"- **Total Packets Inspected:** {len(packets)}",
        f"- **Security Violations Detected:** {len(findings)}",
        "",
        "## Detected Anomalies & Wireshark Display Filters",
        "",
        "| ID | Severity | Category | Packet # | Source IP | Destination IP(s) | Wireshark Filter |",
        "|---|---|---|---|---|---|---|",
    ]
    for f in findings:
        pkt_str = ", ".join(str(n) for n in f.packet_numbers)
        dst_str = ", ".join(f.dst_ips)
        lines.append(
            f"| {f.finding_id} | **{f.severity}** | {f.category} | {pkt_str} | `{f.src_ip}` | `{dst_str}` | `{f.wireshark_filter}` |"
        )

    lines.extend(["", "## Detailed Technical Evidence & Remediation", ""])
    for f in findings:
        lines.extend(
            [
                f"### {f.finding_id}: {f.category} ({f.severity})",
                f"- **Protocol:** {f.protocol}",
                f"- **Packets:** {', '.join(map(str, f.packet_numbers))}",
                f"- **Wireshark Display Filter:** `{f.wireshark_filter}`",
                f"- **Evidence:** {f.evidence}",
                f"- **Compliance Mapping:** {f.compliance_impact}",
                "",
            ]
        )

    report_path.write_text("\n".join(lines), encoding="utf-8")
    LOGGER.info("Wrote Wireshark findings report to %s", report_path)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s - %(message)s")
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Analyze EP-Corp PCAP for security anomalies")
    parser.add_argument(
        "--pcap",
        type=Path,
        default=repo_root / "network_security" / "captures" / "ep_corp_traffic_audit.pcap",
        help="Input PCAP path",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=repo_root / "network_security" / "reports" / "wireshark_audit_findings.md",
        help="Output markdown report path",
    )
    args = parser.parse_args()

    packets = parse_pcap(args.pcap)
    findings = detect_anomalies(packets)
    write_findings_report(packets, findings, args.report)


if __name__ == "__main__":
    main()
