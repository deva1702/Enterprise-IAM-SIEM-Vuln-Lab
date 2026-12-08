"""Unit tests for the IAM Least-Privilege & SoD Auditor."""

from datetime import datetime, timezone

from config.settings import SAMPLE_DATA_DIR
from iam_auditor.iam_audit import evaluate_account, run_iam_audit


def test_evaluate_account_catches_sod_and_kerberoast():
    ref = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
    acct = {
        "sam_account_name": "j.doe",
        "display_name": "Jane Doe",
        "account_type": "standard_user",
        "enabled": True,
        "groups": ["Domain Users", "Domain Admins", "Backup Operators"],
        "last_logon": "2026-01-01T00:00:00Z",
        "password_last_set": "2024-01-01T00:00:00Z",
        "password_never_expires": True,
        "does_not_require_preauth": True,
        "service_principal_names": ["MSSQLSvc/DB01:1433"],
        "primary_host": "DB01",
    }
    findings = evaluate_account(acct, reference_dt=ref)
    rule_ids = {f.rule_id for f in findings}
    assert {"IAM-001", "IAM-002", "IAM-003", "IAM-004", "IAM-005", "IAM-006"} == rule_ids


def test_clean_standard_user_has_no_findings():
    ref = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
    acct = {
        "sam_account_name": "clean.user",
        "display_name": "Clean User",
        "account_type": "standard_user",
        "enabled": True,
        "groups": ["Domain Users"],
        "last_logon": "2026-12-06T12:00:00Z",
        "password_last_set": "2026-11-15T12:00:00Z",
        "password_never_expires": False,
        "does_not_require_preauth": False,
        "service_principal_names": [],
        "primary_host": "WS-01",
    }
    assert evaluate_account(acct, reference_dt=ref) == []


def test_run_iam_audit_generates_reports(tmp_path):
    res = run_iam_audit(
        input_path=SAMPLE_DATA_DIR / "ad_users_snapshot.json",
        reports_dir=tmp_path,
        reference_date="2026-12-07T12:00:00Z",
    )
    assert res["accounts_scanned"] == 7
    assert len(res["findings"]) >= 6
    assert (tmp_path / "iam_findings.csv").exists()
    assert (tmp_path / "iam_least_privilege_recommendations.md").exists()


def test_never_logged_on_and_local_sam_commands():
    ref = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
    acct = {
        "sam_account_name": "local_test",
        "display_name": "Local Test",
        "account_type": "standard_user",
        "enabled": True,
        "groups": ["Administrators"],
        "last_logon": None,
        "password_last_set": "2026-12-01T00:00:00Z",
        "password_never_expires": True,
        "does_not_require_preauth": False,
        "service_principal_names": [],
        "primary_host": "LOCAL-PC",
    }
    findings = evaluate_account(acct, reference_dt=ref, is_local_sam=True)
    by_rule = {f.rule_id: f for f in findings}
    assert "IAM-001" in by_rule
    assert "Disable-LocalUser" in by_rule["IAM-001"].powershell_command
    assert "Remove-LocalGroupMember" in by_rule["IAM-002"].powershell_command
    assert "Set-LocalUser" in by_rule["IAM-006"].powershell_command
