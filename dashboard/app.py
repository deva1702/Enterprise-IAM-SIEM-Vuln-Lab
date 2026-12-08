"""SQLite-backed Flask console for AEGIS IAM, Vulnerability SLA, and Splunk SIEM."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from flask import Flask, abort, flash, redirect, render_template, request, send_from_directory, url_for

from config.settings import DB_PATH, REPORTS_DIR, SPLUNK_DIR
from core.database import (
    VALID_VULN_STATUSES,
    get_overview_metrics,
    list_iam_findings,
    list_siem_events,
    list_toxic_combinations,
    list_vulnerabilities,
    update_vulnerability_status,
)
from scripts.run_pipeline import run_full_pipeline


def _load_spl_queries(savedsearches_path: Path) -> list[dict]:
    """Parse savedsearches.conf stanzas for display in the SIEM workspace."""
    if not savedsearches_path.exists():
        return []
    queries: list[dict] = []
    current: dict | None = None
    for raw_line in savedsearches_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            if current:
                queries.append(current)
            current = {"name": line[1:-1], "search": "", "description": "", "severity": "4"}
        elif current and "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key == "search":
                current["search"] = val
            elif key == "description":
                current["description"] = val
            elif key == "alert.severity":
                current["severity"] = val
    if current:
        queries.append(current)
    return queries


def create_app(db_path: Path | None = None, reports_dir: Path | None = None) -> Flask:
    """Create and configure the AEGIS Flask application."""
    app = Flask(__name__)
    app.secret_key = os.getenv("AEGIS_FLASK_SECRET", "aegis-local-lab-dev-key")

    active_db = Path(db_path) if db_path else DB_PATH
    active_reports = Path(reports_dir) if reports_dir else REPORTS_DIR
    app.config["AEGIS_DB_PATH"] = active_db
    app.config["AEGIS_REPORTS_DIR"] = active_reports

    @app.route("/")
    def overview():
        metrics = get_overview_metrics(active_db)
        combos = list_toxic_combinations(active_db)
        return render_template("overview.html", active_page="overview", metrics=metrics, combos=combos)

    @app.route("/iam")
    def iam_view():
        severity_filter = request.args.get("severity", "").strip()
        findings = list_iam_findings(active_db)
        if severity_filter:
            findings = [f for f in findings if f["severity"].lower() == severity_filter.lower()]
        return render_template(
            "iam.html",
            active_page="iam",
            findings=findings,
            severity_filter=severity_filter,
        )

    @app.route("/vulnerabilities")
    def vuln_view():
        sla_filter = request.args.get("sla", "").strip()
        vulns = list_vulnerabilities(active_db)
        if sla_filter:
            vulns = [v for v in vulns if v["sla_status"].lower() == sla_filter.lower()]
        return render_template(
            "vulnerabilities.html",
            active_page="vulnerabilities",
            vulns=vulns,
            valid_statuses=VALID_VULN_STATUSES,
            sla_filter=sla_filter,
        )

    @app.route("/vulnerabilities/update", methods=["POST"])
    def update_vuln():
        finding_key = request.form.get("finding_key", "").strip()
        status = request.form.get("status", "").strip()
        notes = request.form.get("analyst_notes", "").strip()
        if not finding_key or status not in VALID_VULN_STATUSES:
            flash("Invalid finding key or status.", "error")
            return redirect(url_for("vuln_view"))
        updated = update_vulnerability_status(finding_key, status, notes, db_path=active_db)
        if updated:
            flash(f"Updated {finding_key} -> {status}", "success")
        else:
            flash("Vulnerability record not found.", "error")
        return redirect(url_for("vuln_view"))

    @app.route("/siem")
    def siem_view():
        events = list_siem_events(active_db)
        spl_queries = _load_spl_queries(SPLUNK_DIR / "savedsearches.conf")
        return render_template("siem.html", active_page="siem", events=events, spl_queries=spl_queries)

    @app.route("/reports")
    def reports_view():
        active_reports.mkdir(parents=True, exist_ok=True)
        files = sorted(
            [
                {
                    "name": p.name,
                    "size_kb": round(p.stat().st_size / 1024.0, 2),
                }
                for p in active_reports.iterdir()
                if p.is_file()
            ],
            key=lambda x: x["name"],
        )
        return render_template("reports.html", active_page="reports", files=files)

    @app.route("/reports/download/<path:filename>")
    def download_report(filename: str):
        safe_name = Path(filename).name
        target = active_reports / safe_name
        if not target.is_file():
            abort(404)
        return send_from_directory(active_reports, safe_name, as_attachment=True)

    @app.route("/pipeline/run", methods=["POST"])
    def trigger_pipeline():
        summary = run_full_pipeline(db_path=active_db, reports_dir=active_reports)
        flash(
            f"Pipeline completed: {summary['iam_findings']} IAM, {summary['vuln_findings']} Vulns, "
            f"{summary['toxic_combinations']} Toxic Combinations.",
            "success",
        )
        return redirect(url_for("overview"))

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=False)
