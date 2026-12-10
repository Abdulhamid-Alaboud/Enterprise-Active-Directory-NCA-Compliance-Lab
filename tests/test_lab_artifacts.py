"""Pytest verification suite for Enterprise Active Directory & NCA Compliance Lab."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import openpyxl

from scripts.ad_automation.simulate_ad_lifecycle import (
    DISABLED_OU,
    load_hr_feed,
    process_iam_lifecycle,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_hr_feed_schema_and_statuses() -> None:
    """Verify data/hr_feed.csv exists and contains NewHire, Active, and Terminated records."""
    hr_path = REPO_ROOT / "data" / "hr_feed.csv"
    rows = load_hr_feed(hr_path)
    assert len(rows) >= 10
    statuses = {r["employment_status"] for r in rows}
    assert {"Active", "NewHire", "Terminated"}.issubset(statuses)


def test_ad_lifecycle_simulation_and_audit_artifacts() -> None:
    """Verify IAM lifecycle simulation, RBAC enforcement, and exported JSON/CSV artifacts."""
    hr_records = load_hr_feed(REPO_ROOT / "data" / "hr_feed.csv")
    accounts, events, validation = process_iam_lifecycle(hr_records)

    assert len(accounts) == len(hr_records)
    assert len(events) == len(hr_records)
    assert all(validation.values()), f"Failed validation checks: {validation}"

    audit_json = REPO_ROOT / "logs" / "iam_audit_trail.json"
    snapshot_csv = REPO_ROOT / "logs" / "ad_state_snapshot.csv"
    assert audit_json.exists()
    assert snapshot_csv.exists()

    payload = json.loads(audit_json.read_text(encoding="utf-8"))
    assert payload["domain"] == "corp.local"
    assert payload["summary"]["new_hires_onboarded"] == 4
    assert payload["summary"]["terminated_offboarded"] == 3
    assert all(payload["compliance_validation"].values())

    with snapshot_csv.open("r", encoding="utf-8") as handle:
        snap_rows = list(csv.DictReader(handle))
    terminated_rows = [r for r in snap_rows if r["employment_status"] == "Terminated"]
    assert len(terminated_rows) == 3
    for row in terminated_rows:
        assert row["enabled"] == "False"
        assert row["rbac_groups"] == ""
        assert DISABLED_OU in row["distinguished_name"]


def test_vm_provisioning_configs_exist() -> None:
    """Verify VirtualBox Autounattend.xml, Cloud-Init, and bootstrap scripts exist."""
    vm_dir = REPO_ROOT / "scripts" / "vm_provisioning"
    assert (vm_dir / "Autounattend.xml").exists()
    assert (vm_dir / "user-data").exists()
    assert (vm_dir / "meta-data").exists()
    assert (vm_dir / "run_lab_setup.ps1").exists()


def test_compliance_excel_workbook_integrity() -> None:
    """Verify multi-sheet GRC compliance Excel workbook structure and mapped controls."""
    xlsx_path = REPO_ROOT / "compliance_grc" / "NCA_ECC_ISO27001_PDPL_Audit_Checklist.xlsx"
    assert xlsx_path.exists()

    wb = openpyxl.load_workbook(xlsx_path)
    expected_sheets = {
        "Executive Summary",
        "NCA ECC-1-2018",
        "ISO 27001-2022",
        "Saudi PDPL",
        "Cross-Framework Mapping",
    }
    assert expected_sheets.issubset(set(wb.sheetnames))

    nca_ws = wb["NCA ECC-1-2018"]
    assert nca_ws.max_row >= 10
    assert nca_ws["A4"].value == "Control ID"
    assert nca_ws["A5"].value == "ECC-1-4-1"


def test_architecture_diagram_exists() -> None:
    """Verify architecture PNG was generated and is non-empty."""
    img_path = REPO_ROOT / "docs" / "lab_architecture.png"
    assert img_path.exists()
    assert img_path.stat().st_size > 10_000
