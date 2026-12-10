# VirtualBox & Hyper-V Lab Deployment Guide

This guide documents how to deploy the **EP-Corp** virtualized environment on a workstation with **16 GB RAM** using the pre-staged ISOs in `D:\ISOs\` and VirtualBox (`D:\VirtualBox VMs\`).

---

## 1. Hardware & RAM Allocation Plan (15.8 GB Host RAM)

To keep the host responsive while running the lab:
- **Phase A (AD + Client Testing — 8 GB total VM RAM):**
  - `DC01-WS2022` (Windows Server 2022): **4096 MB RAM**, 2 vCPU, 50 GB VDI (`D:\VirtualBox VMs\`)
  - `WIN11-CLIENT` (Windows 11 Enterprise): **4096 MB RAM**, 2 vCPU, 50 GB VDI
- **Phase B (Linux Syslog & Audit Collector — 2 GB VM RAM):**
  - Power off `WIN11-CLIENT` (or both Windows VMs if needed) and boot `UBUNTU-SYSLOG` (Ubuntu Server): **2048 MB RAM**, 2 vCPU, 25 GB VDI.

---

## 2. Network Topology (VirtualBox Host-Only / Internal Network)

Create an Internal Network named `EP-Corp-LAN` (or Host-Only `10.10.0.0/16`):

| VM Name | ISO Image (`D:\ISOs\`) | Static IP | Subnet / Gateway | Role |
|---|---|---|---|---|
| `DC01-WS2022` | `SERVER_EVAL_x64FRE_en-us.iso` | `10.10.10.10` | `255.255.0.0` / `10.10.10.1` | Active Directory DC, DNS (`corp.local`), GPO |
| `UBUNTU-SYSLOG` | `ubuntu-26.10-live-server-amd64.iso` | `10.10.10.20` | `255.255.0.0` / `10.10.10.1` | Central `rsyslog` collector (UDP/514) |
| `WIN11-CLIENT` | `26300.9457...CLIENTENTERPRISEEVAL...iso` | `10.10.20.15` | `255.255.0.0` / `10.10.10.1` | Domain-joined corporate workstation (DNS -> `10.10.10.10`) |

---

## 3. Step-by-Step Deployment

### Step 1: Promote `DC01-WS2022` to Domain Controller (`corp.local`)
1. Set static IP `10.10.10.10`, DNS `127.0.0.1`.
2. Install **Active Directory Domain Services (AD DS)** and **DNS Server** via Server Manager or PowerShell:
   ```powershell
   Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
   Install-ADDSForest -DomainName "corp.local" -DomainNetbiosName "CORP" -InstallDns
   ```
3. After reboot, copy `scripts/ad_automation/` and `data/hr_feed.csv` to `C:\EP-Corp-Lab\` and run:
   ```powershell
   .\01_setup_ou_rbac_structure.ps1 -Verbose
   .\02_user_onboarding_offboarding.ps1 -Verbose
   .\03_gpo_hardening_baseline.ps1 -Verbose
   ```

### Step 2: Join `WIN11-CLIENT` to `corp.local` & Verify GPOs
1. Set IP `10.10.20.15` and Preferred DNS `10.10.10.10`.
2. Join domain `corp.local` using Domain Admin credentials and reboot.
3. Log in as a provisioned user (e.g., `r.alghamdi@corp.local`) and verify forced password change (`>= 12` chars).
4. Run `gpresult /r` and verify `GPO-EP-Security-Hardening` is applied (insert a USB drive to confirm `Access Denied`).

### Step 3: Configure `UBUNTU-SYSLOG`
1. Set IP `10.10.10.20` via Netplan.
2. Run `scripts/linux_syslog/setup_rsyslog_client.sh 10.10.10.20 514` (or enable UDP/514 reception in `/etc/rsyslog.conf`).

### Step 4: Wireshark Verification
1. Open `network_security/captures/ep_corp_traffic_audit.pcap` in **Wireshark** (or capture live on the VirtualBox `EP-Corp-LAN` interface).
2. Apply the display filters documented in `network_security/reports/wireshark_audit_findings.md` and save screenshots to `docs/screenshots/`.
