"""Generate ``docs/lab_architecture.png`` enterprise VirtualBox & AD topology diagram."""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib import patches


def build_architecture_diagram(output_path: Path) -> None:
    """Render a clean, high-DPI VirtualBox + Active Directory + NCA Compliance diagram."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(14, 7.5), dpi=200)
    ax.set_xlim(0, 14)
    ax.set_ylim(0, 8.0)
    ax.axis("off")
    fig.patch.set_facecolor("#F8FAFC")

    ax.text(
        7.0,
        7.55,
        "EP-Corp VirtualBox Active Directory & NCA ECC Compliance Lab",
        ha="center",
        va="center",
        fontsize=15,
        fontweight="bold",
        color="#0F172A",
    )
    ax.text(
        7.0,
        7.18,
        "VirtualBox Internal Network: EP-Corp-LAN  |  Domain: corp.local  |  Host-Only + NAT",
        ha="center",
        va="center",
        fontsize=10,
        color="#475569",
    )

    def draw_box(x: float, y: float, w: float, h: float, title: str, body: str, facecolor: str, edgecolor: str) -> None:
        rect = patches.FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.12,rounding_size=0.15",
            facecolor=facecolor,
            edgecolor=edgecolor,
            linewidth=2,
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h - 0.32, title, ha="center", va="center", fontsize=10.5, fontweight="bold", color="#0F172A")
        ax.text(x + w / 2, y + (h - 0.5) / 2, body, ha="center", va="center", fontsize=8.8, color="#1E293B", linespacing=1.35)

    # VirtualBox Host Zone
    zone1 = patches.FancyBboxPatch((0.4, 3.8), 8.6, 2.9, boxstyle="round,pad=0.1,rounding_size=0.15", facecolor="#EFF6FF", edgecolor="#93C5FD", linewidth=1.5, linestyle="--")
    ax.add_patch(zone1)
    ax.text(0.65, 6.5, "Oracle VirtualBox — EP-Corp-LAN Internal Network", fontsize=9.5, fontweight="bold", color="#1D4ED8")

    draw_box(
        0.7,
        4.1,
        3.8,
        2.1,
        "EP-DC01-WindowsServer (4 GB RAM)",
        "Windows Server 2022 | 10.10.10.10\nAD DS, DNS (corp.local), GPO Engine\nOUs: Dammam, Al-Khobar, Jubail, Dhahran\nRBAC: ERP, IT-Support, Finance, OT\nShared: \\\\VBOXSVR\\ad_automation",
        "#DBEAFE",
        "#2563EB",
    )

    draw_box(
        4.9,
        4.1,
        3.8,
        2.1,
        "EP-UBUNTU-CLIENT (2 GB RAM)",
        "Ubuntu Server | 10.10.10.20\nCentral rsyslog Collector (UDP/514)\nOpenSSH Server & Auditd\nNCA ECC 2-11 Centralized Logging\nShared: /media/sf_linux_syslog",
        "#DCFCE7",
        "#16A34A",
    )

    # Automation & HR Feed
    draw_box(
        0.7,
        0.8,
        8.0,
        2.3,
        "IAM Automation & GPO Hardening Layer",
        "1. data/hr_feed.csv -> 02_user_onboarding_offboarding.ps1 & simulate_ad_lifecycle.py\n"
        "2. 01_setup_ou_rbac_structure.ps1 -> Regional OUs + Least-Privilege Helpdesk Delegation\n"
        "3. 03_gpo_hardening_baseline.ps1 -> 12-char Pwd, 5-Attempt Lockout, USB Block, SMBv1 Off\n"
        "4. logs/iam_audit_trail.json & logs/ad_state_snapshot.csv",
        "#FFFFFF",
        "#475569",
    )

    # GRC Governance Box
    draw_box(
        9.5,
        0.8,
        4.0,
        5.9,
        "GRC & Compliance Layer",
        "Regulatory Frameworks:\n"
        "- Saudi NCA ECC-1:2018\n"
        "- ISO/IEC 27001:2022\n"
        "- Saudi PDPL (Art. 11, 19, 31)\n\n"
        "Deliverables:\n"
        "- NCA_ECC_ISO27001_PDPL\n  _Audit_Checklist.xlsx\n"
        "- IT_AUDIT_REPORT.md\n"
        "- VIRTUALBOX_HYPERV\n  _LAB_GUIDE.md",
        "#F3E8FF",
        "#7C3AED",
    )

    # Arrows
    ax.annotate("", xy=(4.85, 5.15), xytext=(4.55, 5.15), arrowprops={"arrowstyle": "<->", "lw": 1.8, "color": "#2563EB"})
    ax.annotate("", xy=(2.6, 4.05), xytext=(2.6, 3.15), arrowprops={"arrowstyle": "->", "lw": 1.8, "color": "#2563EB"})
    ax.annotate("", xy=(9.45, 3.75), xytext=(8.75, 2.0), arrowprops={"arrowstyle": "->", "lw": 1.8, "color": "#7C3AED"})

    plt.tight_layout()
    plt.savefig(output_path, dpi=200, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    repo_root = Path(__file__).resolve().parents[1]
    build_architecture_diagram(repo_root / "docs" / "lab_architecture.png")
