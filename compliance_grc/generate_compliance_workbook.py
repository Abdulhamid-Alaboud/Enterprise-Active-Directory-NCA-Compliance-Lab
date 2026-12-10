"""Programmatic Multi-Sheet GRC Compliance Workbook Generator.

Generates ``compliance_grc/NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx`` mapping:
  - Saudi NCA Essential Cybersecurity Controls (ECC-1:2018)
  - ISO/IEC 27001:2022 Annex A Controls
  - Saudi Personal Data Protection Law (PDPL) Articles
to concrete technical implementations in Active Directory, GPOs, Linux Syslog,
and Wireshark Network Inspection.
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

LOGGER = logging.getLogger("grc_workbook_generator")

HEADER_FILL = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
HEADER_FONT = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
TITLE_FONT = Font(name="Calibri", size=14, bold=True, color="1F4E78")
SUBTITLE_FONT = Font(name="Calibri", size=10, italic=True, color="4B5563")

STATUS_FILLS = {
    "Compliant": PatternFill(start_color="D1FAE5", end_color="D1FAE5", fill_type="solid"),
    "Remediation Required": PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid"),
    "Partial": PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid"),
}

THIN_BORDER = Border(
    left=Side(style="thin", color="D1D5DB"),
    right=Side(style="thin", color="D1D5DB"),
    top=Side(style="thin", color="D1D5DB"),
    bottom=Side(style="thin", color="D1D5DB"),
)

NCA_ECC_CONTROLS: list[tuple[str, str, str, str, str, str]] = [
    (
        "ECC-1-4-1",
        "1. Cybersecurity Governance",
        "Cybersecurity roles and responsibilities must be defined and assigned without conflicts of interest.",
        "OU hierarchy separates EP-Corp regional branches and delegates Helpdesk (GRP-IT-Support) without Domain Admin privileges.",
        "Compliant",
        "scripts/ad_automation/01_setup_ou_rbac_structure.ps1",
    ),
    (
        "ECC-2-2-1",
        "2.2 Identity & Access Management",
        "Access to systems and data must follow Need-to-Know and Least Privilege principles via RBAC.",
        "Implemented 4 role-scoped security groups (GRP-ERP-Admins, GRP-IT-Support, GRP-Finance-ReadOnly, GRP-OT-Engineers).",
        "Compliant",
        "scripts/ad_automation/01_setup_ou_rbac_structure.ps1",
    ),
    (
        "ECC-2-2-2",
        "2.2 Identity & Access Management",
        "Strong authentication and password policies (>= 12 chars, complexity, lockout) must be enforced.",
        "Default Domain Policy enforces 12-char min length, complexity, 24-password history, and 5-attempt lockout (30 min).",
        "Compliant",
        "scripts/ad_automation/03_gpo_hardening_baseline.ps1",
    ),
    (
        "ECC-2-2-3",
        "2.2 Identity & Access Management",
        "User access must be revoked immediately upon termination or role change.",
        "Automated offboarding disables AD account, revokes all RBAC groups, and moves object to Disabled_Users OU.",
        "Compliant",
        "scripts/ad_automation/02_user_onboarding_offboarding.ps1; logs/iam_audit_trail.json",
    ),
    (
        "ECC-2-4-2",
        "2.4 System & Endpoint Security",
        "Removable storage media (USB) must be restricted to prevent data leakage and malware.",
        "GPO-EP-Security-Hardening blocks RemovableStorageDevices (Deny_Read, Deny_Write, Deny_Execute).",
        "Compliant",
        "scripts/ad_automation/03_gpo_hardening_baseline.ps1",
    ),
    (
        "ECC-2-4-3",
        "2.4 System & Endpoint Security",
        "Insecure legacy protocols (SMBv1) must be disabled across servers and workstations.",
        "GPO disables LanmanServer SMB1 and mrxsmb10; however PCAP audit detected SMBv1 lateral probes from 10.10.20.45.",
        "Remediation Required",
        "network_security/reports/wireshark_audit_findings.md (NET-002)",
    ),
    (
        "ECC-2-5-2",
        "2.5 Cryptography",
        "Sensitive credentials and data in transit must be encrypted using approved TLS protocols.",
        "PCAP inspection detected cleartext HTTP POST credential leak to legacy-erp.corp.local:80 (NET-001).",
        "Remediation Required",
        "network_security/reports/wireshark_audit_findings.md (NET-001)",
    ),
    (
        "ECC-2-6-3",
        "2.6 Network Security",
        "Network traffic must be monitored for anomalous C2 communications and DNS exfiltration.",
        "Wireshark/Python PCAP inspection identified suspicious high-entropy DNS tunneling to exfil-c2 domain (NET-003).",
        "Remediation Required",
        "network_security/reports/wireshark_audit_findings.md (NET-003)",
    ),
    (
        "ECC-2-11-1",
        "2.11 Cybersecurity Event Logs",
        "Security event logs from Windows AD and Linux servers must be enabled and centrally collected.",
        "GPO enforces SCENoApplyLegacyAuditPolicy; Ubuntu rsyslog forwards auth/kernel logs to 10.10.10.20:514.",
        "Compliant",
        "scripts/linux_syslog/setup_rsyslog_client.sh",
    ),
]

ISO_27001_CONTROLS: list[tuple[str, str, str, str, str, str]] = [
    (
        "A.5.15",
        "Organizational - Access Control",
        "Rules to control physical and logical access to information and assets based on business requirements.",
        "RBAC security groups mapped to Dammam, Al-Khobar, Jubail, and Dhahran OUs.",
        "Compliant",
        "scripts/ad_automation/01_setup_ou_rbac_structure.ps1",
    ),
    (
        "A.5.16",
        "Organizational - Identity Management",
        "Full lifecycle of identities from creation to modification and deletion must be managed.",
        "HR-driven provisioning from data/hr_feed.csv with forced password change at first logon.",
        "Compliant",
        "scripts/ad_automation/02_user_onboarding_offboarding.ps1",
    ),
    (
        "A.5.18",
        "Organizational - Access Rights",
        "Access rights must be provisioned, reviewed, modified, and removed in accordance with policy.",
        "Terminated employees (EMP-1009, EMP-1010, EMP-1011) automatically stripped of RBAC groups and quarantined.",
        "Compliant",
        "logs/ad_state_snapshot.csv",
    ),
    (
        "A.8.9",
        "Technological - Configuration Management",
        "Configurations including security settings of hardware, software, and networks must be enforced.",
        "GPO baseline enforces Windows Firewall, disables SMBv1, and locks USB ports.",
        "Compliant",
        "scripts/ad_automation/03_gpo_hardening_baseline.ps1",
    ),
    (
        "A.8.15",
        "Technological - Logging",
        "Logs that record activities, exceptions, faults, and security events must be produced and protected.",
        "JSON IAM audit trail + AD snapshot + Linux rsyslog centralized forwarding.",
        "Compliant",
        "logs/iam_audit_trail.json",
    ),
    (
        "A.8.20",
        "Technological - Networks Security",
        "Networks and network devices must be secured, managed, and controlled to protect information.",
        "Wireshark SPAN capture and automated PCAP analyzer detect lateral SMBv1 and DNS tunneling.",
        "Remediation Required",
        "network_security/analyze_pcap_security.py",
    ),
    (
        "A.8.24",
        "Technological - Use of Cryptography",
        "Rules for the effective use of cryptography must be defined and implemented.",
        "HTTPS/TLS enforced on erp.corp.local:443, but legacy HTTP:80 endpoint still accepts cleartext logins.",
        "Remediation Required",
        "network_security/reports/wireshark_audit_findings.md",
    ),
]

PDPL_CONTROLS: list[tuple[str, str, str, str, str, str]] = [
    (
        "PDPL Art. 11",
        "Data Minimization & Purpose Limitation",
        "Personal data collection and access must be limited to the minimum necessary for the stated purpose.",
        "HR feed fields scoped to IAM provisioning; GRP-Finance-ReadOnly restricts Finance staff from modifying ERP records.",
        "Compliant",
        "data/hr_feed.csv; 01_setup_ou_rbac_structure.ps1",
    ),
    (
        "PDPL Art. 19",
        "Security of Personal Data",
        "Controllers must implement technical and organizational measures to protect personal data against leaks or unauthorized access.",
        "USB storage blocked via GPO; terminated staff offboarded immediately; cleartext HTTP & DNS exfil flagged for remediation.",
        "Partial",
        "docs/IT_AUDIT_REPORT.md",
    ),
    (
        "PDPL Art. 29",
        "Cross-Border Transfer Restriction",
        "Personal data must not be transferred outside KSA without regulatory compliance and safeguards.",
        "DNS tunneling detection (NET-003) flagged unauthorized outbound data exfiltration attempt to external domain.",
        "Remediation Required",
        "network_security/reports/wireshark_audit_findings.md (NET-003)",
    ),
    (
        "PDPL Art. 31",
        "Record of Processing & Auditability",
        "Maintain verifiable records of access and processing operations for regulatory inspection.",
        "Immutable JSON IAM audit trail and AD state snapshot generated on every HR sync run.",
        "Compliant",
        "logs/iam_audit_trail.json",
    ),
]

CROSS_MAPPING: list[tuple[str, str, str, str, str]] = [
    ("Least-Privilege RBAC & Delegation", "ECC-1-4-1 / ECC-2-2-1", "ISO A.5.15", "PDPL Art. 11", "Compliant"),
    ("12-Char Password & 5-Attempt Lockout", "ECC-2-2-2", "ISO A.5.17 / A.8.5", "PDPL Art. 19", "Compliant"),
    ("Automated Offboarding & Group Revocation", "ECC-2-2-3", "ISO A.5.16 / A.5.18", "PDPL Art. 19 / Art. 31", "Compliant"),
    ("USB Removable Media Block", "ECC-2-4-2", "ISO A.8.9", "PDPL Art. 19", "Compliant"),
    ("SMBv1 Disablement & Lateral Scan Detection", "ECC-2-4-3", "ISO A.8.9 / A.8.20", "PDPL Art. 19", "Remediation Required"),
    ("Encryption in Transit (TLS vs HTTP:80)", "ECC-2-5-2", "ISO A.8.24", "PDPL Art. 19", "Remediation Required"),
    ("DNS Tunneling & Exfiltration Monitoring", "ECC-2-6-3", "ISO A.8.20", "PDPL Art. 29", "Remediation Required"),
    ("Centralized AD & Linux Syslog Auditing", "ECC-2-11-1", "ISO A.8.15", "PDPL Art. 31", "Compliant"),
]


def _style_table_sheet(
    ws,
    title: str,
    subtitle: str,
    headers: list[str],
    rows: list[tuple[str, ...]],
    status_col_idx: int,
) -> None:
    ws["A1"] = title
    ws["A1"].font = TITLE_FONT
    ws["A2"] = subtitle
    ws["A2"].font = SUBTITLE_FONT

    start_row = 4
    for col_idx, header in enumerate(headers, start=1):
        cell = ws.cell(row=start_row, column=col_idx, value=header)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = THIN_BORDER
    ws.row_dimensions[start_row].height = 26

    for r_offset, row_data in enumerate(rows, start=1):
        row_num = start_row + r_offset
        for c_idx, value in enumerate(row_data, start=1):
            cell = ws.cell(row=row_num, column=c_idx, value=value)
            cell.border = THIN_BORDER
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            if c_idx == status_col_idx and value in STATUS_FILLS:
                cell.fill = STATUS_FILLS[value]
                cell.font = Font(name="Calibri", size=10, bold=True)
                cell.alignment = Alignment(horizontal="center", vertical="center")
            else:
                cell.font = Font(name="Calibri", size=10)
        ws.row_dimensions[row_num].height = 34

    ws.freeze_panes = f"A{start_row + 1}"
    for col_idx in range(1, len(headers) + 1):
        col_letter = get_column_letter(col_idx)
        max_len = max(
            [len(str(ws.cell(row=r, column=col_idx).value or "")) for r in range(start_row, start_row + len(rows) + 1)]
        )
        ws.column_dimensions[col_letter].width = min(max(max_len + 4, 16), 46)


def generate_workbook(output_path: Path) -> None:
    """Create the multi-sheet GRC compliance Excel workbook."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()

    # Sheet 1: Executive Summary
    ws_summary = wb.active
    ws_summary.title = "Executive Summary"
    ws_summary["A1"] = "EP-Corp IT Security & Regulatory Compliance Audit"
    ws_summary["A1"].font = TITLE_FONT
    ws_summary["A2"] = "Frameworks: Saudi NCA ECC-1:2018 | ISO/IEC 27001:2022 | Saudi PDPL"
    ws_summary["A2"].font = SUBTITLE_FONT

    all_rows = NCA_ECC_CONTROLS + ISO_27001_CONTROLS + PDPL_CONTROLS
    compliant_cnt = sum(1 for r in all_rows if r[4] == "Compliant")
    remed_cnt = sum(1 for r in all_rows if r[4] == "Remediation Required")
    partial_cnt = sum(1 for r in all_rows if r[4] == "Partial")

    summary_headers = ["Metric", "Value", "Notes"]
    summary_rows = [
        ("Total Controls Assessed", str(len(all_rows)), "Across NCA ECC-1:2018, ISO 27001:2022, and Saudi PDPL"),
        ("Compliant Controls", str(compliant_cnt), "Verified via AD/GPO scripts, IAM simulation, and Linux rsyslog"),
        ("Remediation Required", str(remed_cnt), "Flagged by Wireshark PCAP security inspection (NET-001, NET-002, NET-003)"),
        ("Partial Compliance", str(partial_cnt), "Technical controls active; network encryption remediation pending"),
        ("Overall Compliance Rate", f"{(compliant_cnt / len(all_rows)) * 100:.1f}%", "Baseline AD/GPO compliant; network legacy HTTP/SMBv1 requires closure"),
    ]
    _style_table_sheet(
        ws_summary,
        "EP-Corp IT Security & Regulatory Compliance Audit",
        "Frameworks: Saudi NCA ECC-1:2018 | ISO/IEC 27001:2022 | Saudi PDPL",
        summary_headers,
        summary_rows,
        status_col_idx=0,
    )

    std_headers = [
        "Control ID",
        "Domain / Article",
        "Control Requirement",
        "Technical Implementation (AD / GPO / Network)",
        "Compliance Status",
        "Evidence Reference",
    ]

    # Sheet 2: NCA ECC-1-2018
    ws_nca = wb.create_sheet("NCA ECC-1-2018")
    _style_table_sheet(
        ws_nca,
        "Saudi NCA Essential Cybersecurity Controls (ECC-1:2018)",
        "Mapped to EP-Corp Active Directory, GPO Hardening, and Wireshark Traffic Audit",
        std_headers,
        NCA_ECC_CONTROLS,
        status_col_idx=5,
    )

    # Sheet 3: ISO 27001-2022
    ws_iso = wb.create_sheet("ISO 27001-2022")
    _style_table_sheet(
        ws_iso,
        "ISO/IEC 27001:2022 Annex A Compliance Matrix",
        "Organizational and Technological Controls Verified in Lab Environment",
        std_headers,
        ISO_27001_CONTROLS,
        status_col_idx=5,
    )

    # Sheet 4: Saudi PDPL
    ws_pdpl = wb.create_sheet("Saudi PDPL")
    _style_table_sheet(
        ws_pdpl,
        "Saudi Personal Data Protection Law (PDPL) Checklist",
        "Data Minimization, Security Safeguards, Cross-Border Controls & Auditability",
        std_headers,
        PDPL_CONTROLS,
        status_col_idx=5,
    )

    # Sheet 5: Cross-Framework Mapping
    ws_map = wb.create_sheet("Cross-Framework Mapping")
    _style_table_sheet(
        ws_map,
        "Unified Cross-Framework Control Mapping",
        "Harmonized View Across NCA ECC, ISO 27001, and Saudi PDPL",
        ["Control Theme", "NCA ECC-1:2018", "ISO/IEC 27001:2022", "Saudi PDPL", "Overall Status"],
        CROSS_MAPPING,
        status_col_idx=5,
    )

    wb.save(output_path)
    LOGGER.info("Saved GRC compliance workbook to %s", output_path)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s - %(message)s")
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Generate GRC Compliance Excel Workbook")
    parser.add_argument(
        "--output",
        type=Path,
        default=repo_root / "compliance_grc" / "NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx",
        help="Output Excel file path",
    )
    args = parser.parse_args()
    generate_workbook(args.output)


if __name__ == "__main__":
    main()
