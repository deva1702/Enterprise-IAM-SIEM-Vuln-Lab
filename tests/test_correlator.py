"""Unit tests for cross-domain Toxic Combination correlation and pipeline persistence."""

import json

from core.correlator import build_splunk_auth_events, correlate_toxic_combinations, normalize_auth_events
from core.database import get_overview_metrics, list_toxic_combinations
from scripts.run_pipeline import run_full_pipeline


def test_correlator_flags_multi_domain_asset():
    iam = [
        {
            "sam_account_name": "adm_legacy",
            "rule_id": "IAM-001",
            "severity": "Critical",
            "primary_host": "CLINICAL-DB-01",
        }
    ]
    vulns = [
        {
            "hostname": "CLINICAL-DB-01",
            "cve_id": "CVE-2024-38077",
            "effective_severity": "Critical",
            "is_kev": True,
            "priority_score": 95.0,
            "asset_criticality": "Tier-1 (Clinical/GxP)",
            "status": "Open",
        }
    ]
    siem = normalize_auth_events(
        [
            {
                "timestamp": "2026-12-07T03:00:00Z",
                "event_id": 4769,
                "host": "CLINICAL-DB-01",
                "source_ip": "10.0.0.5",
                "account": "j.miller",
                "ticket_encryption": "0x17",
                "status": "0x0",
                "message": "RC4 TGS",
            }
        ]
    )
    combos = correlate_toxic_combinations(iam, vulns, siem)
    assert len(combos) == 1
    assert combos[0]["hostname"] == "CLINICAL-DB-01"
    assert combos[0]["combined_risk_score"] >= 80.0


def test_full_pipeline_end_to_end(tmp_path):
    db_file = tmp_path / "test_aegis.db"
    reports_dir = tmp_path / "reports"

    summary = run_full_pipeline(
        db_path=db_file,
        reports_dir=reports_dir,
        reference_date="2026-12-07",
        push_splunk=False,
    )
    assert summary["iam_findings"] > 0
    assert summary["vuln_findings"] == 6
    assert summary["toxic_combinations"] >= 2
    assert summary["siem_events"] == 5

    metrics = get_overview_metrics(db_file)
    assert metrics["vuln_open"] == 6
    assert len(list_toxic_combinations(db_file)) == summary["toxic_combinations"]
    assert (reports_dir / "splunk_hec_events.ndjson").exists()
    assert (reports_dir / "aegis_executive_report.md").exists()

    hec_lines = [
        json.loads(line)
        for line in (reports_dir / "splunk_hec_events.ndjson").read_text(encoding="utf-8").splitlines()
    ]
    winevents = [row["event"] for row in hec_lines if row["index"] == "wineventlog"]
    tgs = next(ev for ev in winevents if ev["event_id"] == 4769)
    assert tgs["ticket_encryption"] == "0x17"
    assert "MSSQLSvc/" in tgs["target_spn"]

    grp_add = next(ev for ev in winevents if ev["event_id"] == 4728)
    assert grp_add["target_group"] == "Domain Admins"
    assert grp_add["actor"] == "adm_r.chen_legacy"


def test_build_splunk_auth_events_preserves_raw_fields():
    raw = [
        {
            "timestamp": "2026-12-07T03:00:00Z",
            "event_id": 4769,
            "host": "DC01",
            "account": "user1",
            "ticket_encryption": "0x17",
            "target_spn": "HTTP/web01",
        }
    ]
    res = build_splunk_auth_events(raw)
    assert res[0]["severity"] == "Critical"
    assert res[0]["ticket_encryption"] == "0x17"
    assert res[0]["target_spn"] == "HTTP/web01"
