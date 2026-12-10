# Wireshark Network Security Audit Findings

- **Capture File:** `network_security/captures/ep_corp_traffic_audit.pcap`
- **Total Packets Inspected:** 21
- **Security Violations Detected:** 3

## Detected Anomalies & Wireshark Display Filters

| ID | Severity | Category | Packet # | Source IP | Destination IP(s) | Wireshark Filter |
|---|---|---|---|---|---|---|
| NET-001 | **CRITICAL** | Cleartext HTTP Credential Transmission | 11 | `10.10.20.22` | `10.10.10.35` | `http.request.method == "POST"` |
| NET-002 | **HIGH** | Unauthorized SMBv1 Lateral Scan | 14, 16, 18 | `10.10.20.45` | `10.10.10.10, 10.10.10.11, 10.10.10.12` | `smb` |
| NET-003 | **HIGH** | Suspicious DNS Tunneling / Data Exfiltration | 19, 20, 21 | `10.10.20.45` | `10.10.10.10` | `dns.qry.name contains "exfil-c2"` |

## Detailed Technical Evidence & Remediation

### NET-001: Cleartext HTTP Credential Transmission (CRITICAL)
- **Protocol:** HTTP (TCP/80)
- **Packets:** 11
- **Wireshark Display Filter:** `http.request.method == "POST"`
- **Evidence:** HTTP POST to /erp/login transmitted username & password in cleartext.
- **Compliance Mapping:** NCA ECC 2-5-2 (Cryptography) / Saudi PDPL Art. 19 / ISO 27001 A.8.24

### NET-002: Unauthorized SMBv1 Lateral Scan (HIGH)
- **Protocol:** SMBv1 (TCP/445)
- **Packets:** 14, 16, 18
- **Wireshark Display Filter:** `smb`
- **Evidence:** Host 10.10.20.45 sent SMBv1 Negotiate (NT LM 0.12) probes across 3 internal servers.
- **Compliance Mapping:** NCA ECC 2-4-3 (System Hardening) / ISO 27001 A.8.9

### NET-003: Suspicious DNS Tunneling / Data Exfiltration (HIGH)
- **Protocol:** DNS (UDP/53)
- **Packets:** 19, 20, 21
- **Wireshark Display Filter:** `dns.qry.name contains "exfil-c2"`
- **Evidence:** Detected 3 long/encoded DNS queries (e.g., aGVsbG8td29ybGQtZXhmaWwtdjE.exfil-c2.badactor-telemetry.net).
- **Compliance Mapping:** NCA ECC 2-6-3 (Network Security) / Saudi PDPL Art. 19 / ISO 27001 A.8.20
