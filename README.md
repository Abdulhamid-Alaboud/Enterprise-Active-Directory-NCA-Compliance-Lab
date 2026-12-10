# Enterprise Active Directory, Security & NCA Compliance Lab

![EP-Corp Lab Architecture](docs/lab_architecture.png)

**Domain:** `corp.local` (Eastern Province Operations: Dammam, Al-Khobar, Jubail, Dhahran)  
**Tech Stack:** `Oracle VirtualBox` · `Windows Server 2022` · `Active Directory DS` · `PowerShell` · `Ubuntu Server (rsyslog)` · `Python` · `NCA ECC-1:2018` · `ISO/IEC 27001:2022` · `Saudi PDPL`

---

## Project Overview

This repository implements a virtualized **Enterprise Active Directory, Security Hardening, Linux Logging, and Regulatory Compliance Lab** in **Oracle VirtualBox** modeled after an Eastern Province corporate IT environment (**EP-Corp**).

It delivers:
1. **VirtualBox Multi-VM Lab (`scripts/vm_provisioning/` & `docs/VIRTUALBOX_HYPERV_LAB_GUIDE.md`)** — `EP-DC01-WindowsServer` (Windows Server 2022 DC, 4 GB RAM) and `EP-UBUNTU-CLIENT` (Ubuntu Server, 2 GB RAM) connected over an isolated `EP-Corp-LAN` internal network with VirtualBox Shared Folders (`ad_automation`, `lab_data`, `linux_syslog`).
2. **Active Directory OU, RBAC & GPO Automation (`scripts/ad_automation/`)** — PowerShell scripts for regional OU provisioning, least-privilege Helpdesk delegation, HR-driven onboarding/offboarding, and NCA ECC-1:2018 GPO baselines (`>= 12`-char passwords, 5-attempt lockout, USB storage blocking, SMBv1 disablement, Windows Firewall & audit logging).
3. **Cross-Platform IAM Simulation & Verification (`simulate_ad_lifecycle.py`)** — Executes the HR lifecycle against `data/hr_feed.csv`, validates least-privilege rules, and exports `logs/iam_audit_trail.json` and `logs/ad_state_snapshot.csv`.
4. **GRC Compliance Audit Framework (`compliance_grc/` & `docs/IT_AUDIT_REPORT.md`)** — Multi-sheet Excel workbook (`NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx`) mapping **Saudi NCA ECC-1:2018**, **ISO/IEC 27001:2022**, and **Saudi PDPL** controls to concrete technical evidence.

---

## Logical Architecture

```mermaid
flowchart LR
    HR[(data/hr_feed.csv)] -->|Onboarding / Offboarding| AD[EP-DC01-WindowsServer<br/>corp.local / 10.10.10.10]
    AD -->|GPO: 12-char Pwd, USB Block, No SMBv1| WIN[Domain-Joined Endpoints<br/>EP-Corp-LAN]
    AD -->|Audit Events| SYSLOG[EP-UBUNTU-CLIENT<br/>rsyslog 10.10.10.20:514]
    AD --> GRC[NCA ECC / ISO 27001 / PDPL<br/>Audit Checklist & Report]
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
├── scripts/
│   ├── ad_automation/
│   │   ├── 01_setup_ou_rbac_structure.ps1
│   │   ├── 02_user_onboarding_offboarding.ps1
│   │   ├── 03_gpo_hardening_baseline.ps1
│   │   └── simulate_ad_lifecycle.py
│   ├── linux_syslog/
│   │   └── setup_rsyslog_client.sh
│   └── vm_provisioning/
│       ├── Autounattend.xml
│       ├── meta-data
│       ├── run_lab_setup.ps1
│       └── user-data
├── tests/
│   └── test_lab_artifacts.py
├── pytest.ini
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

# 3. Generate GRC Compliance Excel Workbook
python compliance_grc/generate_compliance_workbook.py

# 4. Run Automated Test Suite
pytest -v
```

For VirtualBox VM deployment and in-guest execution steps, see [docs/VIRTUALBOX_HYPERV_LAB_GUIDE.md](docs/VIRTUALBOX_HYPERV_LAB_GUIDE.md).

---

## Live VirtualBox Lab Verification Screenshots

### 1. Active Directory Users, RBAC Groups & GPOs (`EP-DC01-WindowsServer`)
![AD Users, RBAC Groups and GPOs](docs/screenshots/ad_ou_rbac_users.png)

### 2. NCA ECC-1:2018 GPO Hardening Baseline Execution
![GPO Hardening Execution](docs/screenshots/ad_gpo_execution.png)

### 3. Ubuntu Linux Centralized Syslog Forwarding (`EP-UBUNTU-CLIENT`)
![Ubuntu rsyslog Status](docs/screenshots/ubuntu_rsyslog_client.png)
