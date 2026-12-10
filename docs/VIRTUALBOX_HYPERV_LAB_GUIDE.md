# VirtualBox Lab Deployment Guide

This guide documents the **EP-Corp** virtualized environment deployed in **Oracle VirtualBox** (`D:\VirtualBox VMs\`) using the pre-staged ISOs in `D:\ISOs\`.

---

## 1. Virtual Machines & Resource Allocation (15.8 GB Host RAM)

| VM Name | ISO Image (`D:\ISOs\`) | RAM | Static IP (`EP-Corp-LAN`) | Shared Folder |
|---|---|---|---|---|
| `EP-DC01-WindowsServer` | `SERVER_EVAL_x64FRE_en-us.iso` | `4096 MB` | `10.10.10.10` | `ad_automation` (`scripts\ad_automation`), `lab_data` (`data`) |
| `EP-UBUNTU-CLIENT` | `ubuntu-26.10-live-server-amd64.iso` | `2048 MB` | `10.10.10.20` | `linux_syslog` (`scripts\linux_syslog`) |

Both VMs are connected to:
- **NIC 1:** `NAT`
- **NIC 2:** `Internal Network` (`EP-Corp-LAN`)
- **NIC 3:** `Host-Only` (`VirtualBox Host-Only Ethernet Adapter`)

---

## 2. Step-by-Step Execution Inside VirtualBox

### Step 1: Promote `EP-DC01-WindowsServer` to Domain Controller (`corp.local`)
1. Complete the Windows Server 2022 installation (`Desktop Experience`) and install **VirtualBox Guest Additions** (`Devices -> Insert Guest Additions CD image...`).
2. Open **PowerShell (Run as Administrator)** and run:
   ```powershell
   Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
   Install-ADDSForest -DomainName "corp.local" -DomainNetbiosName "CORP" -InstallDns -Force
   ```
3. After reboot, run the AD/RBAC/GPO automation scripts from the shared folder:
   ```powershell
   Set-Location \\VBOXSVR\ad_automation
   .\01_setup_ou_rbac_structure.ps1 -Verbose
   .\02_user_onboarding_offboarding.ps1 -HrFeedPath \\VBOXSVR\lab_data\hr_feed.csv -Verbose
   .\03_gpo_hardening_baseline.ps1 -Verbose
   ```

### Step 2: Configure `EP-UBUNTU-CLIENT`
1. Complete the Ubuntu Server installation (`OpenSSH server` selected).
2. Install `rsyslog` and run the shared Linux script:
   ```bash
   sudo apt update && sudo apt install -y rsyslog
   sudo bash /media/sf_linux_syslog/setup_rsyslog_client.sh 10.10.10.10 514
   ```
3. Save screenshots of Active Directory Users and Computers, GPO settings, and Ubuntu `rsyslog` status into `docs/screenshots/`.
