"""End-to-end AEGIS pipeline runner: IAM Audit -> Vuln/SLA -> Correlation -> Splunk HEC -> SQLite."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config.settings import DB_PATH, REPORTS_DIR, SAMPLE_DATA_DIR
from core.correlator import build_splunk_auth_events, correlate_toxic_combinations, normalize_auth_events
from core.database import (
    record_pipeline_run,
    replace_iam_findings,
    replace_siem_events,
    replace_toxic_combinations,
    upsert_vulnerabilities,
)
from iam_auditor.iam_audit import run_iam_audit
from scripts.splunk_shipper import build_hec_payload, ship_events
from vuln_mgmt.remediate_check import compare_scans
from vuln_mgmt.scan_parser import ingest_scan


def run_full_pipeline(
    iam_input: Path = SAMPLE_DATA_DIR / "ad_users_snapshot.json",
    vuln_scan: Path = SAMPLE_DATA_DIR / "openvas_scan_baseline.xml",
    rescan_file: Path | None = SAMPLE_DATA_DIR / "nessus_scan_rescan.csv",
    auth_events_path: Path = SAMPLE_DATA_DIR / "windows_auth_events.json",
    db_path: Path = DB_PATH,
    reports_dir: Path = REPORTS_DIR,
    reference_date: str | None = None,
    push_splunk: bool = False,
) -> dict:
    """Execute all AEGIS modules, persist state in SQLite, and emit consolidated reports."""
    iam_ref = f"{reference_date}T12:00:00Z" if reference_date else None
    iam_res = run_iam_audit(input_path=iam_input, reports_dir=reports_dir, reference_date=iam_ref)
    vuln_res = ingest_scan(scan_path=vuln_scan, reports_dir=reports_dir, reference_date=reference_date)

    if rescan_file and rescan_file.exists():
        compare_scans(
            baseline_path=vuln_scan,
            rescan_path=rescan_file,
            reports_dir=reports_dir,
            reference_date=reference_date,
        )

    raw_auth = json.loads(auth_events_path.read_text(encoding="utf-8")).get("events", [])
    siem_events = normalize_auth_events(raw_auth)
    splunk_auth_events = build_splunk_auth_events(raw_auth)

    combos = correlate_toxic_combinations(
        iam_findings=iam_res["findings"],
        vuln_findings=vuln_res["findings"],
        siem_events=siem_events,
    )

    replace_iam_findings(iam_res["findings"], db_path=db_path)
    upsert_vulnerabilities(vuln_res["findings"], db_path=db_path)
    replace_siem_events(siem_events, db_path=db_path)
    replace_toxic_combinations(combos, db_path=db_path)

    hec_events = (
        [build_hec_payload(f, index="iam_audit", sourcetype="aegis:iam") for f in iam_res["findings"]]
        + [build_hec_payload(v, index="vuln_mgmt", sourcetype="aegis:vuln") for v in vuln_res["findings"]]
        + [build_hec_payload(s, index="wineventlog", sourcetype="aegis:winevent") for s in splunk_auth_events]
    )
    ship_res = ship_events(
        hec_events,
        offline_path=reports_dir / "splunk_hec_events.ndjson",
        push_live=push_splunk,
    )

    run_ts = datetime.now(timezone.utc).isoformat()
    record_pipeline_run(
        run_at=run_ts,
        iam_count=len(iam_res["findings"]),
        vuln_count=len(vuln_res["findings"]),
        toxic_count=len(combos),
        siem_count=len(siem_events),
        splunk_status=ship_res["status"],
        db_path=db_path,
    )

    _write_executive_report(reports_dir / "aegis_executive_report.md", iam_res, vuln_res, combos, siem_events, ship_res)

    return {
        "iam_findings": len(iam_res["findings"]),
        "vuln_findings": len(vuln_res["findings"]),
        "toxic_combinations": len(combos),
        "siem_events": len(siem_events),
        "splunk_status": ship_res["status"],
    }


def _write_executive_report(
    out_path: Path,
    iam_res: dict,
    vuln_res: dict,
    combos: list[dict],
    siem_events: list[dict],
    ship_res: dict,
) -> None:
    """Write a unified executive GRC/SOC posture report."""
    overdue = sum(1 for v in vuln_res["findings"] if v["sla_status"] == "Overdue")
    kev = sum(1 for v in vuln_res["findings"] if v["is_kev"])
    lines = [
        "# AEGIS Executive Security Posture Report",
        "",
        "## Summary Metrics",
        f"- **IAM Least-Privilege Violations:** {len(iam_res['findings'])} across {iam_res['accounts_scanned']} accounts",
        f"- **Open Vulnerabilities:** {len(vuln_res['findings'])} ({kev} CISA KEV, {overdue} SLA Overdue)",
        f"- **Cross-Domain Toxic Combinations:** {len(combos)}",
        f"- **SIEM Auth Events Normalized:** {len(siem_events)} (`{ship_res['status']}`)",
        "",
        "## Top Toxic Combinations (Immediate Action)",
        "",
    ]
    for idx, c in enumerate(combos, start=1):
        lines.extend(
            [
                f"### {idx}. `{c['hostname']}` — {c['asset_criticality']} (Risk Score: {c['combined_risk_score']}/100)",
                f"- **IAM Risk:** {c['iam_summary']}",
                f"- **Vulnerability Risk:** {c['vuln_summary']}",
                f"- **SIEM Telemetry:** {c['siem_summary']}",
                f"- **Playbook:** {c['recommended_playbook']}",
                "",
            ]
        )
    out_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run full AEGIS IAM + Vuln + SIEM pipeline")
    parser.add_argument("--iam-input", type=Path, default=SAMPLE_DATA_DIR / "ad_users_snapshot.json")
    parser.add_argument("--vuln-scan", type=Path, default=SAMPLE_DATA_DIR / "openvas_scan_baseline.xml")
    parser.add_argument("--reference-date", type=str, default=None, help="YYYY-MM-DD override (defaults to snapshot/today)")
    parser.add_argument("--push-splunk", action="store_true", help="Attempt live POST to Splunk HEC")
    args = parser.parse_args()

    summary = run_full_pipeline(
        iam_input=args.iam_input,
        vuln_scan=args.vuln_scan,
        reference_date=args.reference_date,
        push_splunk=args.push_splunk,
    )
    print(f"[AEGIS Pipeline] Complete: {summary}")


if __name__ == "__main__":
    main()
