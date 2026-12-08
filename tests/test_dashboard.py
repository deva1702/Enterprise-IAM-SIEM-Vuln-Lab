"""Integration tests for the SQLite-backed AEGIS Flask dashboard."""

from core.database import list_vulnerabilities
from dashboard.app import create_app
from scripts.run_pipeline import run_full_pipeline


def test_dashboard_routes_and_status_update(tmp_path):
    db_file = tmp_path / "ui_test.db"
    reports_dir = tmp_path / "reports"
    run_full_pipeline(db_path=db_file, reports_dir=reports_dir, reference_date="2026-12-07")

    app = create_app(db_path=db_file, reports_dir=reports_dir)
    client = app.test_client()

    for route in ("/", "/iam", "/vulnerabilities", "/siem", "/reports"):
        resp = client.get(route)
        assert resp.status_code == 200

    vulns = list_vulnerabilities(db_file)
    target_key = vulns[0]["finding_key"]

    post_resp = client.post(
        "/vulnerabilities/update",
        data={
            "finding_key": target_key,
            "status": "Verified Closed",
            "analyst_notes": "Patched via KB5040437",
        },
        follow_redirects=True,
    )
    assert post_resp.status_code == 200
    updated = [v for v in list_vulnerabilities(db_file) if v["finding_key"] == target_key][0]
    assert updated["status"] == "Verified Closed"
    assert updated["sla_status"] == "Closed"
    assert updated["analyst_notes"] == "Patched via KB5040437"
