"""Pure-Python Enterprise Network Traffic PCAP Generator.

Generates ``network_security/captures/ep_corp_traffic_audit.pcap`` in standard
libpcap format (little-endian ``0xa1b2c3d4``) with valid Ethernet, IPv4, UDP/TCP
headers and RFC-compliant checksums so Wireshark and ``tshark`` decode every
frame cleanly.

Simulated traffic includes:
- Normal internal DNS, Kerberos (port 88), and HTTPS/TLS (port 443)
- Anomaly 1: Cleartext HTTP POST credential leak (port 80)
- Anomaly 2: Unauthorized SMBv1 lateral scan (port 445, ``NT LM 0.12`` dialect)
- Anomaly 3: Suspicious DNS tunneling queries (high-entropy subdomains)
"""

from __future__ import annotations

import argparse
import logging
import socket
import struct
from pathlib import Path

LOGGER = logging.getLogger("pcap_generator")

PCAP_GLOBAL_HEADER = struct.pack(
    "<IHHiIII",
    0xA1B2C3D4,  # magic number
    2,           # major version
    4,           # minor version
    0,           # GMT to local correction
    0,           # sigfigs
    65535,       # snaplen
    1,           # LINKTYPE_ETHERNET
)


def _checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _eth_header(src_mac: bytes, dst_mac: bytes, ethertype: int = 0x0800) -> bytes:
    return struct.pack("!6s6sH", dst_mac, src_mac, ethertype)


def _ipv4_header(src_ip: str, dst_ip: str, proto: int, payload_len: int, ip_id: int) -> bytes:
    ver_ihl = (4 << 4) | 5
    total_len = 20 + payload_len
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        0,
        total_len,
        ip_id,
        0x4000,  # Don't Fragment
        64,      # TTL
        proto,
        0,
        src_b,
        dst_b,
    )
    csum = _checksum(hdr_no_csum)
    return struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        0,
        total_len,
        ip_id,
        0x4000,
        64,
        proto,
        csum,
        src_b,
        dst_b,
    )


def _udp_packet(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    ip_id: int,
) -> bytes:
    udp_len = 8 + len(payload)
    udp_no_csum = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        17,
        udp_len,
    )
    csum = _checksum(pseudo + udp_no_csum + payload) or 0xFFFF
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, csum)
    ip_hdr = _ipv4_header(src_ip, dst_ip, 17, len(udp_hdr) + len(payload), ip_id)
    return _eth_header(src_mac, dst_mac) + ip_hdr + udp_hdr + payload


def _tcp_packet(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    ip_id: int,
) -> bytes:
    data_offset = (5 << 4)
    tcp_no_csum = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        data_offset,
        flags,
        65535,
        0,
        0,
    )
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        6,
        len(tcp_no_csum) + len(payload),
    )
    csum = _checksum(pseudo + tcp_no_csum + payload)
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        data_offset,
        flags,
        65535,
        csum,
        0,
    )
    ip_hdr = _ipv4_header(src_ip, dst_ip, 6, len(tcp_hdr) + len(payload), ip_id)
    return _eth_header(src_mac, dst_mac) + ip_hdr + tcp_hdr + payload


def _encode_dns_name(qname: str) -> bytes:
    parts = [p.encode("ascii") for p in qname.strip(".").split(".")]
    return b"".join(struct.pack("!B", len(p)) + p for p in parts) + b"\x00"


def _build_dns_query(tx_id: int, qname: str) -> bytes:
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", 1, 1)  # Type A, Class IN
    return header + question


def _build_dns_response(tx_id: int, qname: str, resolved_ip: str) -> bytes:
    header = struct.pack("!HHHHHH", tx_id, 0x8180, 1, 1, 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", 1, 1)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + socket.inet_aton(resolved_ip)
    return header + question + answer


def _build_smbv1_negotiate() -> bytes:
    """Build a NetBIOS Session Service + SMBv1 Negotiate Protocol Request (NT LM 0.12)."""
    dialect = b"\x02NT LM 0.12\x00"
    smb_header = (
        b"\xffSMB"          # SMBv1 Magic
        b"\x72"             # Command: Negotiate Protocol (0x72)
        b"\x00\x00\x00\x00" # Status
        b"\x18"             # Flags
        b"\x53\xc8"         # Flags2
        b"\x00\x00"         # PID High
        + b"\x00" * 8       # Signature
        + b"\x00\x00"       # Reserved
        + b"\x00\x00"       # TID
        + b"\x2f\x4b"       # PID
        + b"\x00\x00"       # UID
        + b"\x00\x00"       # MID
    )
    smb_params = b"\x00" + struct.pack("<H", len(dialect)) + dialect
    smb_body = smb_header + smb_params
    nbss = struct.pack(">BBH", 0x00, 0x00, len(smb_body))
    return nbss + smb_body


def _build_tls_client_hello() -> bytes:
    """Minimal TLS 1.2 ClientHello payload on port 443."""
    hello_body = (
        b"\x03\x03"          # TLS 1.2
        + b"\x11" * 32       # Random
        + b"\x00"            # Session ID len
        + b"\x00\x02\xc0\x2f" # Cipher Suite: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        + b"\x01\x00"        # Compression: null
    )
    handshake = b"\x01" + struct.pack(">I", len(hello_body))[1:] + hello_body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _build_kerberos_as_req() -> bytes:
    """Minimal ASN.1 DER Kerberos v5 AS-REQ (tag 0x6a) stub for port 88."""
    realm = b"CORP.LOCAL"
    inner = b"\xa1\x03\x02\x01\x05\xa2\x03\x02\x01\x0a\xa3" + bytes([len(realm) + 2, 0x1b, len(realm)]) + realm
    return b"\x6a" + bytes([len(inner)]) + inner


def generate_packets() -> list[tuple[int, int, bytes]]:
    """Construct the ordered sequence of (sec, usec, frame_bytes) packets."""
    mac_dc = b"\x00\x0c\x29\x10\x10\x10"
    mac_ws1 = b"\x00\x0c\x29\x20\x20\x15"
    mac_ws2 = b"\x00\x0c\x29\x20\x20\x22"
    mac_rogue = b"\x00\x0c\x29\x20\x20\x45"
    mac_erp = b"\x00\x0c\x29\x10\x10\x30"

    ip_dc = "10.10.10.10"
    ip_ws1 = "10.10.20.15"
    ip_ws2 = "10.10.20.22"
    ip_rogue = "10.10.20.45"
    ip_erp_https = "10.10.10.30"
    ip_erp_http = "10.10.10.35"

    packets: list[tuple[int, int, bytes]] = []
    base_ts = 1765392000  # 2025-12-10 UTC epoch anchor
    ip_id = 100

    def add(offset_ms: int, frame: bytes) -> None:
        nonlocal ip_id
        ip_id += 1
        sec = base_ts + (offset_ms // 1000)
        usec = (offset_ms % 1000) * 1000
        packets.append((sec, usec, frame))

    # 1-2: Normal DNS dc01.corp.local
    add(100, _udp_packet(mac_ws1, mac_dc, ip_ws1, ip_dc, 54100, 53, _build_dns_query(0x1001, "dc01.corp.local"), ip_id))
    add(115, _udp_packet(mac_dc, mac_ws1, ip_dc, ip_ws1, 53, 54100, _build_dns_response(0x1001, "dc01.corp.local", ip_dc), ip_id))

    # 3-4: Normal DNS erp.corp.local
    add(220, _udp_packet(mac_ws1, mac_dc, ip_ws1, ip_dc, 54101, 53, _build_dns_query(0x1002, "erp.corp.local"), ip_id))
    add(235, _udp_packet(mac_dc, mac_ws1, ip_dc, ip_ws1, 53, 54101, _build_dns_response(0x1002, "erp.corp.local", ip_erp_https), ip_id))

    # 5: Normal Kerberos AS-REQ on port 88
    add(400, _udp_packet(mac_ws1, mac_dc, ip_ws1, ip_dc, 55001, 88, _build_kerberos_as_req(), ip_id))

    # 6-8: Normal HTTPS TLS handshake to erp.corp.local:443
    add(600, _tcp_packet(mac_ws1, mac_erp, ip_ws1, ip_erp_https, 51234, 443, 1000, 0, 0x02, b"", ip_id))
    add(610, _tcp_packet(mac_erp, mac_ws1, ip_erp_https, ip_ws1, 443, 51234, 2000, 1001, 0x12, b"", ip_id))
    add(625, _tcp_packet(mac_ws1, mac_erp, ip_ws1, ip_erp_https, 51234, 443, 1001, 2001, 0x18, _build_tls_client_hello(), ip_id))

    # 9-12: ANOMALY 1 - Cleartext HTTP POST credential leak (port 80)
    http_body = b"username=k.alharbi&password=EP_Dammam2026!&branch=Dhahran"
    http_req = (
        b"POST /erp/login HTTP/1.1\r\n"
        b"Host: legacy-erp.corp.local\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        + f"Content-Length: {len(http_body)}\r\n\r\n".encode("ascii")
        + http_body
    )
    add(1200, _tcp_packet(mac_ws2, mac_erp, ip_ws2, ip_erp_http, 52010, 80, 3000, 0, 0x02, b"", ip_id))
    add(1210, _tcp_packet(mac_erp, mac_ws2, ip_erp_http, ip_ws2, 80, 52010, 4000, 3001, 0x12, b"", ip_id))
    add(1220, _tcp_packet(mac_ws2, mac_erp, ip_ws2, ip_erp_http, 52010, 80, 3001, 4001, 0x18, http_req, ip_id))
    add(1240, _tcp_packet(mac_erp, mac_ws2, ip_erp_http, ip_ws2, 80, 52010, 4001, 3001 + len(http_req), 0x18, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", ip_id))

    # 13-18: ANOMALY 2 - Unauthorized SMBv1 lateral scan from 10.10.20.45 to 10.10.10.10-12
    smbv1_payload = _build_smbv1_negotiate()
    for idx, target_ip in enumerate(["10.10.10.10", "10.10.10.11", "10.10.10.12"]):
        sport = 60100 + idx
        add(2100 + idx * 50, _tcp_packet(mac_rogue, mac_dc, ip_rogue, target_ip, sport, 445, 7000 + idx * 100, 0, 0x02, b"", ip_id))
        add(2115 + idx * 50, _tcp_packet(mac_rogue, mac_dc, ip_rogue, target_ip, sport, 445, 7001 + idx * 100, 1, 0x18, smbv1_payload, ip_id))

    # 19-21: ANOMALY 3 - Suspicious DNS Tunneling queries from 10.10.20.45
    tunnel_domains = [
        "aGVsbG8td29ybGQtZXhmaWwtdjE.exfil-c2.badactor-telemetry.net",
        "ZGFtbWFtLWVycC1zZWNyZXRzLTIwMjY.exfil-c2.badactor-telemetry.net",
        "c2F1ZGktcGRwbC1ocnJlY29yZHMtMDk.exfil-c2.badactor-telemetry.net",
    ]
    for idx, fqdn in enumerate(tunnel_domains):
        add(3500 + idx * 120, _udp_packet(mac_rogue, mac_dc, ip_rogue, ip_dc, 59100 + idx, 53, _build_dns_query(0x9000 + idx, fqdn), ip_id))

    return packets


def write_pcap(output_path: Path, packets: list[tuple[int, int, bytes]]) -> None:
    """Write packets to a standard libpcap file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as handle:
        handle.write(PCAP_GLOBAL_HEADER)
        for sec, usec, frame in packets:
            pkt_hdr = struct.pack("<IIII", sec, usec, len(frame), len(frame))
            handle.write(pkt_hdr + frame)
    LOGGER.info("Wrote %d packets to %s", len(packets), output_path)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s - %(message)s")
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Generate EP-Corp Security Audit PCAP")
    parser.add_argument(
        "--output",
        type=Path,
        default=repo_root / "network_security" / "captures" / "ep_corp_traffic_audit.pcap",
        help="Output PCAP path",
    )
    args = parser.parse_args()
    packets = generate_packets()
    write_pcap(args.output, packets)


if __name__ == "__main__":
    main()
