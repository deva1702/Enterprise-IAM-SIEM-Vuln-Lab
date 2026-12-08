"""Unit tests for OpenVAS/Nessus vulnerability parsing, CISA KEV enrichment, and SLA tracking."""

from config.settings import SAMPLE_DATA_DIR
from vuln_mgmt.remediate_check import compare_scans
from vuln_mgmt.scan_parser import ingest_scan


def test_ingest_openvas_xml_enriches_kev_and_sla(tmp_path):
    res = ingest_scan(
        scan_path=SAMPLE_DATA_DIR / "openvas_scan_baseline.xml",
        reports_dir=tmp_path,
        reference_date="2026-12-07",
    )
    findings = res["findings"]
    assert len(findings) == 6

    dc_kev = next(f for f in findings if f["hostname"] == "CORP-DC-01" and f["cve_id"] == "CVE-2024-38077")
    assert dc_kev["is_kev"] is True
    assert dc_kev["effective_severity"] == "Critical"
    assert dc_kev["sla_status"] == "Overdue"
    assert dc_kev["days_overdue"] > 0
    assert (tmp_path / "vuln_remediation_tracker.csv").exists()
    assert (tmp_path / "vuln_executive_summary.md").exists()


def test_compare_scans_verifies_closed_and_new_cves(tmp_path):
    res = compare_scans(
        baseline_path=SAMPLE_DATA_DIR / "openvas_scan_baseline.xml",
        rescan_path=SAMPLE_DATA_DIR / "nessus_scan_rescan.csv",
        reports_dir=tmp_path,
        reference_date="2026-12-07",
    )
    assert res["verified_closed"] >= 1
    assert res["persistent_open"] >= 1
    assert res["newly_detected"] >= 1
    assert (tmp_path / "remediation_verification.csv").exists()
