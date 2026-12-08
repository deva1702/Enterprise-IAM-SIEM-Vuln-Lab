"""Python IAM Least-Privilege & Separation of Duties (SoD) Auditor."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config.settings import PRIVILEGED_GROUPS, REPORTS_DIR, SAMPLE_DATA_DIR, STALE_ACCOUNT_DAYS


SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


@dataclass(frozen=True)
class IAMFinding:
    """Represents a single IAM least-privilege or identity hygiene violation."""

    rule_id: str
    rule_name: str
    severity: str
    sam_account_name: str
    display_name: str
    account_type: str
    primary_host: str
    privileged_groups: str
    evidence: str
    remediation_action: str
    powershell_command: str
    compliance_mapping: str
    detected_at: str


def _parse_iso_dt(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
    if not value:
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _days_between(reference: datetime, past: datetime | None) -> int | None:
    """Return whole days elapsed since `past` relative to `reference`."""
    if past is None:
        return None
    return max(0, (reference - past).days)


def evaluate_account(
    account: dict,
    reference_dt: datetime,
    stale_days: int = STALE_ACCOUNT_DAYS,
    privileged_groups: Iterable[str] = PRIVILEGED_GROUPS,
    is_local_sam: bool = False,
) -> list[IAMFinding]:
    """Evaluate a single account record against least-privilege and AD hygiene rules."""
    findings: list[IAMFinding] = []
    sam = account["sam_account_name"]
    display = account.get("display_name") or sam
    acct_type = account.get("account_type", "standard_user")
    enabled = bool(account.get("enabled", True))
    groups = list(account.get("groups", []))
    priv_set = set(privileged_groups)
    matched_priv = sorted([g for g in groups if g in priv_set])
    priv_str = ", ".join(matched_priv) if matched_priv else "None"
    primary_host = account.get("primary_host") or "UNKNOWN"
    detected_iso = reference_dt.isoformat()

    last_logon = _parse_iso_dt(account.get("last_logon"))
    pwd_last_set = _parse_iso_dt(account.get("password_last_set"))
    days_since_logon = _days_between(reference_dt, last_logon)
    days_since_pwd = _days_between(reference_dt, pwd_last_set)
    spns = list(account.get("service_principal_names", []))

    # IAM-001: Stale, dormant, or never-logged-on enabled account
    is_never_logged_on = enabled and last_logon is None
    is_stale = enabled and days_since_logon is not None and days_since_logon > stale_days
    if is_stale or is_never_logged_on:
        sev = "Critical" if matched_priv else "High"
        evidence_msg = (
            "Enabled account has never logged on (no LastLogon recorded)."
            if is_never_logged_on
            else f"Enabled account inactive for {days_since_logon} days (threshold: {stale_days}d)."
        )
        disable_cmd = f"Disable-LocalUser -Name '{sam}'" if is_local_sam else f"Disable-ADAccount -Identity '{sam}'"
        findings.append(
            IAMFinding(
                rule_id="IAM-001",
                rule_name="Stale Enabled Account",
                severity=sev,
                sam_account_name=sam,
                display_name=display,
                account_type=acct_type,
                primary_host=primary_host,
                privileged_groups=priv_str,
                evidence=evidence_msg,
                remediation_action="Disable stale account and revoke all privileged group memberships after manager confirmation.",
                powershell_command=disable_cmd,
                compliance_mapping="HIPAA 164.308(a)(3)(ii)(C) / NIST AC-2(3)",
                detected_at=detected_iso,
            )
        )

    # IAM-002: Separation of Duties (SoD) — standard daily user holding Tier-0/Admin privileges
    if enabled and acct_type == "standard_user" and matched_priv:
        remove_cmds = "; ".join(
            (
                f"Remove-LocalGroupMember -Group '{grp}' -Member '{sam}'"
                if is_local_sam
                else f"Remove-ADGroupMember -Identity '{grp}' -Members '{sam}' -Confirm:$false"
            )
            for grp in matched_priv
        )
        findings.append(
            IAMFinding(
                rule_id="IAM-002",
                rule_name="Separation of Duties (SoD) Violation",
                severity="Critical",
                sam_account_name=sam,
                display_name=display,
                account_type=acct_type,
                primary_host=primary_host,
                privileged_groups=priv_str,
                evidence=f"Standard user account holds privileged groups: {priv_str}.",
                remediation_action="Remove privileged groups from standard daily account; provision separate PAW/adm_ tier account.",
                powershell_command=remove_cmds,
                compliance_mapping="HIPAA 164.312(a)(1) / NIST AC-5 & AC-6",
                detected_at=detected_iso,
            )
        )

    # IAM-003: Excessive privileged group sprawl
    if enabled and len(matched_priv) >= 2:
        findings.append(
            IAMFinding(
                rule_id="IAM-003",
                rule_name="Excessive Privileged Group Sprawl",
                severity="High",
                sam_account_name=sam,
                display_name=display,
                account_type=acct_type,
                primary_host=primary_host,
                privileged_groups=priv_str,
                evidence=f"Account belongs to {len(matched_priv)} high-privilege groups simultaneously ({priv_str}).",
                remediation_action="Apply least-privilege role scoping; retain only the minimum required admin group or move to JIT/PAM.",
                powershell_command=f"Get-ADPrincipalGroupMembership -Identity '{sam}' | Select-Object Name",
                compliance_mapping="CIS Control 5.4 / NIST AC-6(1)",
                detected_at=detected_iso,
            )
        )

    # IAM-004: AS-REP Roastable (Kerberos pre-authentication disabled)
    if enabled and account.get("does_not_require_preauth"):
        findings.append(
            IAMFinding(
                rule_id="IAM-004",
                rule_name="AS-REP Roastable Account (Pre-Auth Disabled)",
                severity="Critical",
                sam_account_name=sam,
                display_name=display,
                account_type=acct_type,
                primary_host=primary_host,
                privileged_groups=priv_str,
                evidence="DoesNotRequirePreAuth flag is True, exposing Kerberos AS-REP hashes for offline cracking.",
                remediation_action="Re-enable Kerberos pre-authentication immediately and rotate account password.",
                powershell_command=f"Set-ADAccountControl -Identity '{sam}' -DoesNotRequirePreAuth $false",
                compliance_mapping="MITRE ATT&CK T1558.004 / NIST IA-5",
                detected_at=detected_iso,
            )
        )

    # IAM-005: Kerberoastable account (SPN configured)
    if enabled and spns:
        old_pwd = days_since_pwd is not None and days_since_pwd > 365
        sev = "Critical" if (matched_priv or old_pwd) else "High"
        pwd_note = f"; password age {days_since_pwd}d" if days_since_pwd is not None else ""
        findings.append(
            IAMFinding(
                rule_id="IAM-005",
                rule_name="Kerberoastable Account (SPN Exposed)",
                severity=sev,
                sam_account_name=sam,
                display_name=display,
                account_type=acct_type,
                primary_host=primary_host,
                privileged_groups=priv_str,
                evidence=f"SPN(s) registered ({', '.join(spns)}){pwd_note}.",
                remediation_action="Migrate to a Group Managed Service Account (gMSA) or enforce 25+ char AES-256 rotated password.",
                powershell_command=f"Set-ADUser -Identity '{sam}' -KerberosEncryptionType AES256",
                compliance_mapping="MITRE ATT&CK T1558.003 / NIST IA-5(1)",
                detected_at=detected_iso,
            )
        )

    # IAM-006: PasswordNeverExpires or overdue password rotation (>365d)
    pwd_never_expires = bool(account.get("password_never_expires"))
    if enabled and (pwd_never_expires or (days_since_pwd is not None and days_since_pwd > 365)):
        sev = "High" if matched_priv else "Medium"
        reasons = []
        if pwd_never_expires:
            reasons.append("PasswordNeverExpires=True")
        if days_since_pwd is not None and days_since_pwd > 365:
            reasons.append(f"password age={days_since_pwd}d")
        pwd_cmd = f"Set-LocalUser -Name '{sam}' -PasswordNeverExpires $false" if is_local_sam else f"Set-ADUser -Identity '{sam}' -PasswordNeverExpires $false"
        findings.append(
            IAMFinding(
                rule_id="IAM-006",
                rule_name="Non-Expiring or Unrotated Credential",
                severity=sev,
                sam_account_name=sam,
                display_name=display,
                account_type=acct_type,
                primary_host=primary_host,
                privileged_groups=priv_str,
                evidence="; ".join(reasons) + ".",
                remediation_action="Enforce password expiration/rotation or convert service account to gMSA.",
                powershell_command=pwd_cmd,
                compliance_mapping="HIPAA 164.308(a)(5)(ii)(D) / CIS Control 5.2",
                detected_at=detected_iso,
            )
        )

    return findings


def run_iam_audit(
    input_path: Path = SAMPLE_DATA_DIR / "ad_users_snapshot.json",
    reports_dir: Path = REPORTS_DIR,
    reference_date: str | None = None,
    stale_days: int = STALE_ACCOUNT_DAYS,
) -> dict:
    """Load an AD/SAM JSON snapshot, evaluate all accounts, and write CSV/Markdown reports."""
    payload = json.loads(Path(input_path).read_text(encoding="utf-8"))
    ref_dt = _parse_iso_dt(reference_date) or _parse_iso_dt(payload.get("collected_at")) or datetime.now(timezone.utc)
    accounts = payload.get("accounts", [])

    is_local_sam = payload.get("collector_mode") == "LocalSAMFallback"
    all_findings: list[IAMFinding] = []
    for account in accounts:
        all_findings.extend(
            evaluate_account(account, reference_dt=ref_dt, stale_days=stale_days, is_local_sam=is_local_sam)
        )

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.sam_account_name, f.rule_id))

    reports_dir.mkdir(parents=True, exist_ok=True)
    csv_path = reports_dir / "iam_findings.csv"
    md_path = reports_dir / "iam_least_privilege_recommendations.md"

    fieldnames = list(IAMFinding.__dataclass_fields__.keys())
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for finding in all_findings:
            writer.writerow(asdict(finding))

    _write_iam_markdown(md_path, payload, all_findings, ref_dt)

    return {
        "domain": payload.get("domain", "UNKNOWN"),
        "collector_mode": payload.get("collector_mode", "Unknown"),
        "accounts_scanned": len(accounts),
        "findings": [asdict(f) for f in all_findings],
        "csv_path": str(csv_path),
        "md_path": str(md_path),
    }


def _write_iam_markdown(md_path: Path, payload: dict, findings: list[IAMFinding], ref_dt: datetime) -> None:
    """Write an analyst-ready IAM least-privilege remediation plan in Markdown."""
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in ("Critical", "High", "Medium", "Low")}
    lines = [
        "# IAM Least-Privilege Audit & Remediation Report",
        "",
        f"- **Domain / Scope:** `{payload.get('domain', 'UNKNOWN')}` (`{payload.get('collector_mode', 'Unknown')}`)",
        f"- **Evaluation Timestamp (UTC):** `{ref_dt.isoformat()}`",
        f"- **Accounts Evaluated:** {len(payload.get('accounts', []))}",
        f"- **Total Findings:** {len(findings)} "
        f"(Critical: {counts['Critical']}, High: {counts['High']}, Medium: {counts['Medium']}, Low: {counts['Low']})",
        "",
        "## Prioritized Remediation Queue",
        "",
    ]
    if not findings:
        lines.append("No least-privilege or hygiene violations detected.")
    else:
        for idx, f in enumerate(findings, start=1):
            lines.extend(
                [
                    f"### {idx}. [{f.severity}] {f.rule_id} — {f.rule_name} (`{f.sam_account_name}`)",
                    f"- **Display Name / Type:** {f.display_name} (`{f.account_type}`)",
                    f"- **Primary Host:** `{f.primary_host}` | **Privileged Groups:** `{f.privileged_groups}`",
                    f"- **Evidence:** {f.evidence}",
                    f"- **Compliance Mapping:** {f.compliance_mapping}",
                    f"- **Recommended Action:** {f.remediation_action}",
                    f"- **PowerShell Command:** `{f.powershell_command}`",
                    "",
                ]
            )
    md_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS IAM Least-Privilege Auditor")
    parser.add_argument("--input", type=Path, default=SAMPLE_DATA_DIR / "ad_users_snapshot.json")
    parser.add_argument("--reports-dir", type=Path, default=REPORTS_DIR)
    parser.add_argument("--reference-date", type=str, default=None, help="ISO-8601 UTC date override")
    args = parser.parse_args()

    result = run_iam_audit(input_path=args.input, reports_dir=args.reports_dir, reference_date=args.reference_date)
    print(
        f"[AEGIS IAM] Scanned {result['accounts_scanned']} accounts in {result['domain']} -> "
        f"{len(result['findings'])} findings written to {result['csv_path']}"
    )


if __name__ == "__main__":
    main()
