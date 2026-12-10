"""Cross-platform Active Directory IAM Lifecycle Simulator & RBAC Validator.

Executes the enterprise onboarding/offboarding logic against ``data/hr_feed.csv``,
validates least-privilege RBAC and NCA ECC-1:2018 / Saudi PDPL compliance rules,
and writes real execution artifacts to ``logs/iam_audit_trail.json`` and
``logs/ad_state_snapshot.csv``.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

LOGGER = logging.getLogger("ad_lifecycle_simulator")

DOMAIN_DN = "DC=corp,DC=local"
CORP_OU = f"OU=EP-Corp,{DOMAIN_DN}"
DISABLED_OU = f"OU=Disabled_Users,{CORP_OU}"

VALID_BRANCHES = {"Dammam", "Al-Khobar", "Jubail", "Dhahran"}
VALID_RBAC_GROUPS = {
    "GRP-ERP-Admins",
    "GRP-IT-Support",
    "GRP-Finance-ReadOnly",
    "GRP-OT-Engineers",
}

GPO_BASELINE = {
    "min_password_length": 12,
    "password_complexity_enabled": True,
    "account_lockout_threshold": 5,
    "lockout_duration_minutes": 30,
    "usb_removable_storage_blocked": True,
    "smbv1_disabled": True,
    "firewall_enforced": True,
}


@dataclass
class ADUserAccount:
    """Represents a simulated Active Directory user object."""

    employee_id: str
    sam_account_name: str
    user_principal_name: str
    full_name: str
    branch: str
    department: str
    job_title: str
    distinguished_name: str
    enabled: bool
    must_change_password: bool
    rbac_groups: list[str] = field(default_factory=list)
    employment_status: str = "Active"
    last_action: str = "SYNCED"


@dataclass
class AuditEvent:
    """Represents a single IAM lifecycle audit log entry."""

    timestamp_utc: str
    employee_id: str
    username: str
    action: str
    branch: str
    target_ou: str
    rbac_groups_after: list[str]
    account_enabled_after: bool
    compliance_controls: list[str]
    details: str


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def load_hr_feed(hr_feed_path: Path) -> list[dict[str, str]]:
    """Load and validate rows from the HR CSV feed."""
    if not hr_feed_path.exists():
        raise FileNotFoundError(f"HR feed not found: {hr_feed_path}")

    with hr_feed_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = [row for row in reader if row.get("username")]
    LOGGER.info("Loaded %d HR records from %s", len(rows), hr_feed_path)
    return rows


def process_iam_lifecycle(
    hr_records: list[dict[str, str]],
) -> tuple[list[ADUserAccount], list[AuditEvent], dict[str, bool]]:
    """Run onboarding, active sync, and offboarding against HR records."""
    accounts: list[ADUserAccount] = []
    audit_events: list[AuditEvent] = []

    for row in hr_records:
        emp_id = row["employee_id"].strip()
        username = row["username"].strip()
        full_name = row["full_name"].strip()
        branch = row["branch"].strip()
        department = row["department"].strip()
        job_title = row["job_title"].strip()
        rbac_group = row["rbac_group"].strip()
        status = row["employment_status"].strip()
        term_date = row.get("termination_date", "").strip()

        if branch not in VALID_BRANCHES:
            raise ValueError(f"Invalid branch '{branch}' for {username}")
        if rbac_group not in VALID_RBAC_GROUPS:
            raise ValueError(f"Unauthorized RBAC group '{rbac_group}' for {username}")

        branch_users_ou = f"OU=Users,OU={branch},{CORP_OU}"

        if status == "NewHire":
            dn = f"CN={full_name},{branch_users_ou}"
            account = ADUserAccount(
                employee_id=emp_id,
                sam_account_name=username,
                user_principal_name=f"{username}@corp.local",
                full_name=full_name,
                branch=branch,
                department=department,
                job_title=job_title,
                distinguished_name=dn,
                enabled=True,
                must_change_password=True,
                rbac_groups=[rbac_group],
                employment_status=status,
                last_action="ONBOARD_USER",
            )
            audit_events.append(
                AuditEvent(
                    timestamp_utc=_utc_now(),
                    employee_id=emp_id,
                    username=username,
                    action="ONBOARD_USER",
                    branch=branch,
                    target_ou=branch_users_ou,
                    rbac_groups_after=[rbac_group],
                    account_enabled_after=True,
                    compliance_controls=["NCA ECC 2-2-2", "ISO 27001 A.5.16", "PDPL Art.19"],
                    details=f"Provisioned in {branch} OU with {rbac_group} and 12-char password policy",
                )
            )
        elif status == "Terminated":
            dn = f"CN={full_name},{DISABLED_OU}"
            account = ADUserAccount(
                employee_id=emp_id,
                sam_account_name=username,
                user_principal_name=f"{username}@corp.local",
                full_name=full_name,
                branch=branch,
                department=department,
                job_title=job_title,
                distinguished_name=dn,
                enabled=False,
                must_change_password=False,
                rbac_groups=[],
                employment_status=status,
                last_action="OFFBOARD_USER",
            )
            audit_events.append(
                AuditEvent(
                    timestamp_utc=_utc_now(),
                    employee_id=emp_id,
                    username=username,
                    action="OFFBOARD_USER",
                    branch=branch,
                    target_ou=DISABLED_OU,
                    rbac_groups_after=[],
                    account_enabled_after=False,
                    compliance_controls=["NCA ECC 2-2-3", "ISO 27001 A.5.18", "PDPL Art.19"],
                    details=f"Disabled account, revoked {rbac_group}, moved to Disabled_Users (TermDate: {term_date})",
                )
            )
        elif status == "Active":
            dn = f"CN={full_name},{branch_users_ou}"
            account = ADUserAccount(
                employee_id=emp_id,
                sam_account_name=username,
                user_principal_name=f"{username}@corp.local",
                full_name=full_name,
                branch=branch,
                department=department,
                job_title=job_title,
                distinguished_name=dn,
                enabled=True,
                must_change_password=False,
                rbac_groups=[rbac_group],
                employment_status=status,
                last_action="VERIFY_ACTIVE",
            )
            audit_events.append(
                AuditEvent(
                    timestamp_utc=_utc_now(),
                    employee_id=emp_id,
                    username=username,
                    action="VERIFY_ACTIVE",
                    branch=branch,
                    target_ou=branch_users_ou,
                    rbac_groups_after=[rbac_group],
                    account_enabled_after=True,
                    compliance_controls=["NCA ECC 2-2-1", "ISO 27001 A.5.15"],
                    details=f"Verified active RBAC alignment ({rbac_group})",
                )
            )
        else:
            raise ValueError(f"Unsupported employment_status '{status}' for {username}")

        accounts.append(account)

    # RBAC & Compliance Validation Checks
    terminated = [a for a in accounts if a.employment_status == "Terminated"]
    new_hires = [a for a in accounts if a.employment_status == "NewHire"]
    validation = {
        "all_terminated_accounts_disabled": all(not a.enabled for a in terminated),
        "all_terminated_groups_revoked": all(len(a.rbac_groups) == 0 for a in terminated),
        "all_terminated_in_disabled_ou": all(DISABLED_OU in a.distinguished_name for a in terminated),
        "all_newhires_require_password_reset": all(a.must_change_password for a in new_hires),
        "no_domain_admin_assigned_to_standard_users": all(
            "Domain Admins" not in a.rbac_groups for a in accounts
        ),
        "gpo_min_password_12_chars": GPO_BASELINE["min_password_length"] >= 12,
        "gpo_smbv1_disabled": GPO_BASELINE["smbv1_disabled"],
        "gpo_usb_blocked": GPO_BASELINE["usb_removable_storage_blocked"],
    }

    if not all(validation.values()):
        failed = [k for k, v in validation.items() if not v]
        raise RuntimeError(f"RBAC/Compliance validation failed: {failed}")

    return accounts, audit_events, validation


def export_artifacts(
    accounts: list[ADUserAccount],
    events: list[AuditEvent],
    validation: dict[str, bool],
    json_path: Path,
    csv_path: Path,
) -> None:
    """Write IAM audit trail JSON and AD state snapshot CSV."""
    json_path.parent.mkdir(parents=True, exist_ok=True)
    csv_path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "generated_at_utc": _utc_now(),
        "domain": "corp.local",
        "gpo_hardening_baseline": GPO_BASELINE,
        "summary": {
            "total_accounts": len(accounts),
            "active_accounts": sum(1 for a in accounts if a.enabled),
            "disabled_accounts": sum(1 for a in accounts if not a.enabled),
            "new_hires_onboarded": sum(1 for a in accounts if a.last_action == "ONBOARD_USER"),
            "terminated_offboarded": sum(1 for a in accounts if a.last_action == "OFFBOARD_USER"),
        },
        "compliance_validation": validation,
        "audit_events": [asdict(e) for e in events],
    }

    with json_path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)

    fieldnames = [
        "employee_id",
        "sam_account_name",
        "user_principal_name",
        "full_name",
        "branch",
        "department",
        "job_title",
        "distinguished_name",
        "enabled",
        "must_change_password",
        "rbac_groups",
        "employment_status",
        "last_action",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for acc in accounts:
            row = asdict(acc)
            row["rbac_groups"] = ";".join(acc.rbac_groups)
            writer.writerow(row)

    LOGGER.info("Exported audit JSON to %s and AD snapshot CSV to %s", json_path, csv_path)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
    )
    repo_root = Path(__file__).resolve().parents[2]

    parser = argparse.ArgumentParser(description="Simulate AD IAM Lifecycle and RBAC Verification")
    parser.add_argument(
        "--hr-feed",
        type=Path,
        default=repo_root / "data" / "hr_feed.csv",
        help="Path to HR feed CSV",
    )
    parser.add_argument(
        "--audit-json",
        type=Path,
        default=repo_root / "logs" / "iam_audit_trail.json",
        help="Output path for IAM audit trail JSON",
    )
    parser.add_argument(
        "--snapshot-csv",
        type=Path,
        default=repo_root / "logs" / "ad_state_snapshot.csv",
        help="Output path for AD state snapshot CSV",
    )
    args = parser.parse_args()

    records = load_hr_feed(args.hr_feed)
    accounts, events, validation = process_iam_lifecycle(records)
    export_artifacts(accounts, events, validation, args.audit_json, args.snapshot_csv)
    LOGGER.info("All %d compliance checks passed.", len(validation))


if __name__ == "__main__":
    main()
