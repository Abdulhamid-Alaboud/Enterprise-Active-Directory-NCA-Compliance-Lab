# Enterprise Active Directory, Security & NCA Compliance Lab

![EP-Corp Lab Architecture](docs/lab_architecture.png)

**Domain:** `corp.local` (Eastern Province Operations: Dammam, Al-Khobar, Jubail, Dhahran)  
**Tech Stack:** `Windows Server 2022` · `Active Directory DS` · `PowerShell` · `Linux (Ubuntu rsyslog)` · `Wireshark` · `Python` · `NCA ECC-1:2018` · `ISO/IEC 27001:2022` · `Saudi PDPL`

---

## Project Overview

This repository implements a production-grade **Enterprise Active Directory, Security Hardening, Network Traffic Inspection, and Regulatory Compliance Lab** modeled after an Eastern Province corporate IT environment (**EP-Corp**).

It delivers:
1. **Active Directory OU, RBAC & GPO Automation (`scripts/ad_automation/`)** — PowerShell scripts for regional OU provisioning, least-privilege Helpdesk delegation, HR-driven onboarding/offboarding, and NCA ECC-1:2018 GPO baselines (`>= 12`-char passwords, 5-attempt lockout, USB storage blocking, SMBv1 disablement, Windows Firewall & audit logging).
2. **Cross-Platform IAM Simulation & Verification (`simulate_ad_lifecycle.py`)** — Executes the HR lifecycle against `data/hr_feed.csv`, validates least-privilege rules, and exports `logs/iam_audit_trail.json` and `logs/ad_state_snapshot.csv`.
3. **Network Traffic Inspection & Wireshark Security Analysis (`network_security/`)** — Generates a realistic libpcap capture (`ep_corp_traffic_audit.pcap`) containing normal DNS/Kerberos/HTTPS traffic alongside three simulated security anomalies (cleartext HTTP credential leak, SMBv1 lateral scan, and DNS tunneling), and produces `network_security/reports/wireshark_audit_findings.md`.
4. **GRC Compliance Audit Framework (`compliance_grc/` & `docs/IT_AUDIT_REPORT.md`)** — Multi-sheet Excel workbook (`NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx`) mapping **Saudi NCA ECC-1:2018**, **ISO/IEC 27001:2022**, and **Saudi PDPL** controls to concrete technical evidence.

---

## Logical Architecture

```mermaid
flowchart LR
    HR[(data/hr_feed.csv)] -->|Onboarding / Offboarding| AD[Windows Server 2022 DC<br/>corp.local / EP-Corp OUs]
    AD -->|GPO: 12-char Pwd, USB Block, No SMBv1| WIN11[Windows 11 Enterprise Client<br/>10.10.20.15]
    AD -->|Audit Events| SYSLOG[Ubuntu Server rsyslog<br/>10.10.10.20:514]
    WIN11 -->|Kerberos / DNS / TLS| AD
    ROGUE[Rogue / Legacy Host<br/>10.10.20.45 / .22] -->|HTTP:80, SMBv1:445, DNS Exfil| SPAN[Wireshark SPAN Port<br/>ep_corp_traffic_audit.pcap]
    SPAN --> ANALYZER[analyze_pcap_security.py]
    ANALYZER --> GRC[NCA ECC / ISO 27001 / PDPL<br/>Audit Checklist & Report]
```

---

## Repository Structure

```text
Enterprise-Active-Directory-NCA-Compliance-Lab/
├── compliance_grc/
│   ├── generate_compliance_workbook.py
│   └── NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx
├── data/
│   └── hr_feed.csv
├── docs/
│   ├── generate_architecture_diagram.py
│   ├── lab_architecture.png
│   ├── IT_AUDIT_REPORT.md
│   ├── VIRTUALBOX_HYPERV_LAB_GUIDE.md
│   └── screenshots/
├── logs/
│   ├── ad_state_snapshot.csv
│   └── iam_audit_trail.json
├── network_security/
│   ├── captures/
│   │   └── ep_corp_traffic_audit.pcap
│   ├── reports/
│   │   └── wireshark_audit_findings.md
│   ├── analyze_pcap_security.py
│   └── generate_lab_pcap.py
├── scripts/
│   ├── ad_automation/
│   │   ├── 01_setup_ou_rbac_structure.ps1
│   │   ├── 02_user_onboarding_offboarding.ps1
│   │   ├── 03_gpo_hardening_baseline.ps1
│   │   └── simulate_ad_lifecycle.py
│   └── linux_syslog/
│       └── setup_rsyslog_client.sh
├── tests/
│   └── test_lab_artifacts.py
├── .github/workflows/ci.yml
├── requirements.txt
└── README.md
```

---

## Quick Start (Local Verification)

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run IAM Lifecycle Simulation & RBAC Validation
python scripts/ad_automation/simulate_ad_lifecycle.py

# 3. Generate & Inspect Network Security PCAP
python network_security/generate_lab_pcap.py
python network_security/analyze_pcap_security.py

# 4. Generate GRC Compliance Excel Workbook
python compliance_grc/generate_compliance_workbook.py

# 5. Run Full Automated Test Suite
pytest -v
```

---

## Manual Verification in Wireshark GUI (Capturing Screenshots)

To inspect the simulated corporate traffic and capture screenshots for `docs/screenshots/`:

1. Open **Wireshark** and load `network_security/captures/ep_corp_traffic_audit.pcap`.
2. Apply each of the following display filters and save screenshots into `docs/screenshots/`:
   - **Cleartext Credential Leak (`NET-001`):**
     ```text
     http.request.method == "POST"
     ```
     *Right-click Packet #11 -> Follow -> TCP Stream to view the exposed `k.alharbi` login payload.*
   - **Unauthorized SMBv1 Lateral Scan (`NET-002`):**
     ```text
     smb
     ```
     *Observe Packets #14, #16, #18 (`Negotiate Protocol Request`) from `10.10.20.45` targeting `10.10.10.10–12`.*
   - **Suspicious DNS Tunneling (`NET-003`):**
     ```text
     dns.qry.name contains "exfil-c2"
     ```
     *Observe Packets #19–21 querying high-entropy Base64-like subdomains.*

For full VM deployment on VirtualBox/Hyper-V, see [docs/VIRTUALBOX_HYPERV_LAB_GUIDE.md](docs/VIRTUALBOX_HYPERV_LAB_GUIDE.md).
