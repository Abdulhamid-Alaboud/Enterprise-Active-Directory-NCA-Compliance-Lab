# Executive IT Governance, Risk & Compliance (GRC) Audit Report

**Organization:** EP-Corp (Eastern Province Operations: Dammam, Al-Khobar, Jubail, Dhahran)  
**Domain:** `corp.local`  
**Audit Frameworks:** Saudi NCA Essential Cybersecurity Controls (`ECC-1:2018`), `ISO/IEC 27001:2022`, and `Saudi PDPL`  
**Auditor:** Abdulhamid Alaboud  
**Audit Date:** December 2026  

---

## 1. Executive Summary

This audit evaluates the Identity & Access Management (IAM), Group Policy hardening, and centralized logging posture of the **EP-Corp** virtualized VirtualBox enterprise environment (`EP-DC01-WindowsServer` and `EP-UBUNTU-CLIENT`).

- **Identity & Active Directory Controls (Compliant):** The OU hierarchy (`EP-Corp` -> regional branches), least-privilege RBAC security groups (`GRP-ERP-Admins`, `GRP-IT-Support`, `GRP-Finance-ReadOnly`, `GRP-OT-Engineers`), and automated HR onboarding/offboarding workflows passed 100% of validation checks. All terminated staff (`EMP-1009`, `EMP-1010`, `EMP-1011`) were disabled, stripped of RBAC groups, and quarantined in `Disabled_Users`.
- **GPO & Endpoint Hardening (Compliant):** Enforced 12-character password complexity, 5-attempt account lockout, USB removable storage denial, SMBv1 disablement, Windows Defender Firewall, and centralized Linux `rsyslog` forwarding.

---

## 2. Audit Scope & Methodology

1. **Configuration & IAM Review:** Inspected PowerShell automation (`scripts/ad_automation/*.ps1`) and executed the cross-platform lifecycle simulator (`simulate_ad_lifecycle.py`) against `data/hr_feed.csv`.
2. **GPO Hardening Baseline Review:** Verified password complexity (`>= 12` chars), 5-attempt account lockout, USB removable storage denial, SMBv1 disablement, Windows Firewall enforcement, and Linux `rsyslog` forwarding.
3. **Regulatory Mapping:** Cross-mapped all technical controls in `compliance_grc/NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx`.

---

## 3. Summary of Verified Controls

| Control ID | Status | Domain / Standard | Technical Implementation | Evidence |
|---|---|---|---|---|
| **IAM-001** | **PASS** | NCA ECC 2-2-3 / ISO A.5.18 / PDPL Art. 19 | Automated offboarding disabled 3 terminated accounts, revoked all RBAC groups, and moved objects to `Disabled_Users`. | `logs/iam_audit_trail.json` |
| **GPO-001** | **PASS** | NCA ECC 2-2-2 / ISO A.5.17 | Default Domain Policy enforces 12-char min password, 24 history, and 5-attempt lockout (30 min). | `03_gpo_hardening_baseline.ps1` |
| **GPO-002** | **PASS** | NCA ECC 2-4-2 / ECC 2-4-3 / PDPL Art. 19 | `GPO-EP-Security-Hardening` blocks USB removable media and disables SMBv1 across domain hosts. | `03_gpo_hardening_baseline.ps1` |
| **LOG-001** | **PASS** | NCA ECC 2-11-1 / ISO A.8.15 / PDPL Art. 31 | Advanced Windows Audit Policy + Ubuntu `rsyslog` forwarding to `10.10.10.20:514`. | `setup_rsyslog_client.sh` |

---

## 4. Evidence Artifacts

- **IAM Audit Trail:** `logs/iam_audit_trail.json`
- **AD State Snapshot:** `logs/ad_state_snapshot.csv`
- **Compliance Workbook:** `compliance_grc/NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx`
