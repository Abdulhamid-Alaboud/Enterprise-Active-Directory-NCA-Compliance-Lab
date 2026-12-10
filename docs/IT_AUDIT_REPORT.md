# Executive IT Governance, Risk & Compliance (GRC) Audit Report

**Organization:** EP-Corp (Eastern Province Operations: Dammam, Al-Khobar, Jubail, Dhahran)  
**Domain:** `corp.local`  
**Audit Frameworks:** Saudi NCA Essential Cybersecurity Controls (`ECC-1:2018`), `ISO/IEC 27001:2022`, and `Saudi PDPL`  
**Auditor:** Abdulhamid Alaboud  
**Audit Date:** December 2026  

---

## 1. Executive Summary

This audit evaluates the Identity & Access Management (IAM), Group Policy hardening, centralized logging, and network traffic security posture of the **EP-Corp** virtualized enterprise environment.

- **Identity & Active Directory Controls (Compliant):** The OU hierarchy (`EP-Corp` -> regional branches), least-privilege RBAC security groups (`GRP-ERP-Admins`, `GRP-IT-Support`, `GRP-Finance-ReadOnly`, `GRP-OT-Engineers`), and automated HR onboarding/offboarding workflows passed 100% of validation checks. All terminated staff (`EMP-1009`, `EMP-1010`, `EMP-1011`) were disabled, stripped of RBAC groups, and quarantined in `Disabled_Users`.
- **Network Security Inspection (3 Remediation Findings):** Packet-level inspection of `ep_corp_traffic_audit.pcap` identified three high-priority security violations requiring immediate remediation: a cleartext HTTP login leak (`NET-001`), unauthorized SMBv1 lateral probing (`NET-002`), and suspicious DNS tunneling (`NET-003`).

---

## 2. Audit Scope & Methodology

1. **Configuration & IAM Review:** Inspected PowerShell automation (`scripts/ad_automation/*.ps1`) and executed the cross-platform lifecycle simulator (`simulate_ad_lifecycle.py`) against `data/hr_feed.csv`.
2. **GPO Hardening Baseline Review:** Verified password complexity (`>= 12` chars), 5-attempt account lockout, USB removable storage denial, SMBv1 disablement, Windows Firewall enforcement, and Linux `rsyslog` forwarding.
3. **Packet Capture Inspection:** Analyzed `network_security/captures/ep_corp_traffic_audit.pcap` using `analyze_pcap_security.py` and Wireshark/TShark dissectors.
4. **Regulatory Mapping:** Cross-mapped all technical controls in `compliance_grc/NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx`.

---

## 3. Summary of Findings & Risk Ratings

| Finding ID | Severity | Domain / Control | Observation | Remediation Action |
|---|---|---|---|---|
| **NET-001** | **CRITICAL** | NCA ECC 2-5-2 / ISO A.8.24 / PDPL Art. 19 | Cleartext HTTP `POST /erp/login` on port `80` (`10.10.20.22 -> 10.10.10.35`) exposed `k.alharbi` credentials. | Decommission HTTP port 80, enforce HTTPS/TLS 1.2+ with HSTS, and rotate affected user credentials immediately. |
| **NET-002** | **HIGH** | NCA ECC 2-4-3 / ISO A.8.9 | Workstation `10.10.20.45` sent SMBv1 (`NT LM 0.12`) Negotiate probes to `10.10.10.10-12:445`. | Isolate `10.10.20.45`, verify `GPO-EP-Security-Hardening` SMBv1 block is applied, and block TCP/445 workstation-to-server lateral paths via Windows Firewall. |
| **NET-003** | **HIGH** | NCA ECC 2-6-3 / PDPL Art. 29 | Host `10.10.20.45` issued 3 high-entropy DNS queries to `exfil-c2.badactor-telemetry.net`. | Sinkhole `badactor-telemetry.net` on `DC01` DNS, enable DNS Response Rate Limiting & RPZ, and perform endpoint forensic triage. |
| **IAM-001** | **INFO (PASS)** | NCA ECC 2-2-3 / ISO A.5.18 / PDPL Art. 19 | Automated offboarding disabled 3 terminated accounts, revoked all RBAC groups, and moved objects to `Disabled_Users`. | Maintain scheduled HR feed synchronization and quarterly access reviews. |

---

## 4. Evidence Artifacts

- **IAM Audit Trail:** `logs/iam_audit_trail.json`
- **AD State Snapshot:** `logs/ad_state_snapshot.csv`
- **Wireshark Findings:** `network_security/reports/wireshark_audit_findings.md`
- **Compliance Workbook:** `compliance_grc/NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx`
