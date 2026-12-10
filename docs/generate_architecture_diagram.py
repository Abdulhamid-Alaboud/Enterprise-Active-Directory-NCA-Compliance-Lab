"""Generate ``docs/lab_architecture.png`` enterprise network & AD topology diagram."""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib import patches


def build_architecture_diagram(output_path: Path) -> None:
    """Render a clean, high-DPI enterprise lab architecture diagram."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(14, 8), dpi=200)
    ax.set_xlim(0, 14)
    ax.set_ylim(0, 8.5)
    ax.axis("off")
    fig.patch.set_facecolor("#F8FAFC")

    # Title banner
    ax.text(
        7.0,
        8.05,
        "EP-Corp Enterprise Active Directory, Network Security & NCA ECC Lab",
        ha="center",
        va="center",
        fontsize=15,
        fontweight="bold",
        color="#0F172A",
    )
    ax.text(
        7.0,
        7.68,
        "Domain: corp.local  |  VLAN 10: Servers (10.10.10.0/24)  |  VLAN 20: Clients (10.10.20.0/24)  |  SPAN Monitoring",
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

    # Core Infrastructure Zone (VLAN 10)
    zone1 = patches.FancyBboxPatch((0.4, 4.3), 8.6, 2.9, boxstyle="round,pad=0.1,rounding_size=0.15", facecolor="#EFF6FF", edgecolor="#93C5FD", linewidth=1.5, linestyle="--")
    ax.add_patch(zone1)
    ax.text(0.65, 7.0, "VLAN 10 — Core Infrastructure & Security Zone (10.10.10.0/24)", fontsize=9.5, fontweight="bold", color="#1D4ED8")

    draw_box(
        0.7,
        4.6,
        3.8,
        2.1,
        "Windows Server 2022 DC (DC01)",
        "IP: 10.10.10.10  |  corp.local\nAD DS, DNS, GPO Engine\nOUs: Dammam, Al-Khobar, Jubail, Dhahran\nRBAC: ERP, IT-Support, Finance, OT\nGPO: 12-char Pwd, USB Block, No SMBv1",
        "#DBEAFE",
        "#2563EB",
    )

    draw_box(
        4.9,
        4.6,
        3.8,
        2.1,
        "Ubuntu Server (Syslog & ERP)",
        "IP: 10.10.10.20 / .30\nCentral rsyslog Collector (UDP/514)\nHTTPS ERP Portal (TCP/443)\nLegacy HTTP Endpoint (TCP/80 - Audit)\nNCA ECC 2-11 Centralized Logging",
        "#DCFCE7",
        "#16A34A",
    )

    # Monitoring / Wireshark Zone
    draw_box(
        9.5,
        4.6,
        4.0,
        2.1,
        "Wireshark SPAN / Audit Node",
        "Passive Traffic Mirror (eth0)\nInspects: DNS, Kerberos, TLS, SMB, HTTP\nDetects:\n- NET-001: Cleartext HTTP POST\n- NET-002: SMBv1 Lateral Scan\n- NET-003: DNS Tunneling",
        "#FEF3C7",
        "#D97706",
    )

    # Client Zone (VLAN 20)
    zone2 = patches.FancyBboxPatch((0.4, 0.5), 8.6, 3.0, boxstyle="round,pad=0.1,rounding_size=0.15", facecolor="#F1F5F9", edgecolor="#94A3B8", linewidth=1.5, linestyle="--")
    ax.add_patch(zone2)
    ax.text(0.65, 3.25, "VLAN 20 — Eastern Province Branch Workstations (10.10.20.0/24)", fontsize=9.5, fontweight="bold", color="#334155")

    draw_box(
        0.7,
        0.8,
        3.8,
        2.1,
        "Windows 11 Enterprise Client",
        "IP: 10.10.20.15  |  Domain-Joined\nGPO Enforced: USB Blocked, FW On\nKerberos Auth (UDP/88) & TLS (443)\nBranch: Dammam / Al-Khobar / Dhahran",
        "#FFFFFF",
        "#475569",
    )

    draw_box(
        4.9,
        0.8,
        3.8,
        2.1,
        "Simulated Rogue / Legacy Host",
        "IP: 10.10.20.45 / .22\nSimulates Security Anomalies:\n- SMBv1 Probe -> 10.10.10.10-12:445\n- DNS Exfil -> exfil-c2.badactor...\n- Cleartext Login -> HTTP:80",
        "#FEE2E2",
        "#DC2626",
    )

    # GRC Governance Box
    draw_box(
        9.5,
        0.8,
        4.0,
        2.7,
        "GRC & Compliance Layer",
        "1. NCA ECC-1:2018 Checklist\n2. ISO/IEC 27001:2022 Annex A\n3. Saudi PDPL (Art. 11, 19, 29, 31)\n\nOutputs:\n- NCA_ECC_ISO27001_PDPL_Audit.xlsx\n- IT_AUDIT_REPORT.md\n- iam_audit_trail.json",
        "#F3E8FF",
        "#7C3AED",
    )

    # Arrows
    arrow_kw = {"arrowstyle": "<->", "lw": 1.8, "color": "#2563EB"}
    ax.annotate("", xy=(2.6, 4.55), xytext=(2.6, 2.95), arrowprops=arrow_kw)  # DC <-> Win11
    ax.annotate("", xy=(6.8, 4.55), xytext=(6.8, 2.95), arrowprops={"arrowstyle": "->", "lw": 1.8, "color": "#DC2626"})  # Rogue -> Servers
    ax.annotate("", xy=(9.45, 5.65), xytext=(8.75, 5.65), arrowprops={"arrowstyle": "->", "lw": 1.8, "color": "#D97706", "ls": "--"})  # SPAN -> Wireshark
    ax.annotate("", xy=(11.5, 3.55), xytext=(11.5, 4.55), arrowprops={"arrowstyle": "->", "lw": 1.8, "color": "#7C3AED"})  # Wireshark -> GRC

    plt.tight_layout()
    plt.savefig(output_path, dpi=200, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    repo_root = Path(__file__).resolve().parents[1]
    build_architecture_diagram(repo_root / "docs" / "lab_architecture.png")
