"""SQLite persistence layer for AEGIS IAM, Vulnerability, SIEM, and Correlation state."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from config.settings import DB_PATH


VALID_VULN_STATUSES = ("Open", "In Progress", "Mitigated", "Verified Closed", "Exception Approved")


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with row dictionary access."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    """Create AEGIS SQLite schema if it does not already exist."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS iam_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                sam_account_name TEXT NOT NULL,
                display_name TEXT NOT NULL,
                account_type TEXT NOT NULL,
                primary_host TEXT NOT NULL,
                privileged_groups TEXT NOT NULL,
                evidence TEXT NOT NULL,
                remediation_action TEXT NOT NULL,
                powershell_command TEXT NOT NULL,
                compliance_mapping TEXT NOT NULL,
                detected_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vulnerabilities (
                finding_key TEXT PRIMARY KEY,
                cve_id TEXT NOT NULL,
                title TEXT NOT NULL,
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                port TEXT NOT NULL,
                cvss_score REAL NOT NULL,
                severity TEXT NOT NULL,
                effective_severity TEXT NOT NULL,
                is_kev INTEGER NOT NULL,
                ransomware_linked TEXT NOT NULL,
                asset_criticality TEXT NOT NULL,
                asset_owner TEXT NOT NULL,
                compliance_scope TEXT NOT NULL,
                priority_score REAL NOT NULL,
                detected_date TEXT NOT NULL,
                sla_days INTEGER NOT NULL,
                sla_due_date TEXT NOT NULL,
                days_overdue INTEGER NOT NULL,
                sla_status TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open',
                analyst_notes TEXT NOT NULL DEFAULT '',
                solution TEXT NOT NULL,
                source_scanner TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS toxic_combinations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hostname TEXT NOT NULL,
                asset_criticality TEXT NOT NULL,
                combined_risk_score REAL NOT NULL,
                iam_summary TEXT NOT NULL,
                vuln_summary TEXT NOT NULL,
                siem_summary TEXT NOT NULL,
                recommended_playbook TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS siem_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_id INTEGER NOT NULL,
                host TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                account TEXT NOT NULL,
                detail TEXT NOT NULL,
                status TEXT NOT NULL,
                severity TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pipeline_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_at TEXT NOT NULL,
                iam_count INTEGER NOT NULL,
                vuln_count INTEGER NOT NULL,
                toxic_count INTEGER NOT NULL,
                siem_count INTEGER NOT NULL,
                splunk_status TEXT NOT NULL
            );
            """
        )


def replace_iam_findings(findings: list[dict], db_path: Path = DB_PATH) -> None:
    """Replace current IAM audit findings in SQLite."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM iam_findings")
        conn.executemany(
            """
            INSERT INTO iam_findings (
                rule_id, rule_name, severity, sam_account_name, display_name,
                account_type, primary_host, privileged_groups, evidence,
                remediation_action, powershell_command, compliance_mapping, detected_at
            ) VALUES (
                :rule_id, :rule_name, :severity, :sam_account_name, :display_name,
                :account_type, :primary_host, :privileged_groups, :evidence,
                :remediation_action, :powershell_command, :compliance_mapping, :detected_at
            )
            """,
            findings,
        )


def upsert_vulnerabilities(findings: list[dict], db_path: Path = DB_PATH) -> None:
    """Upsert vulnerability findings while preserving existing analyst status and notes."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        existing = {
            row["finding_key"]: (row["status"], row["analyst_notes"])
            for row in conn.execute("SELECT finding_key, status, analyst_notes FROM vulnerabilities")
        }
        for item in findings:
            prev_status, prev_notes = existing.get(item["finding_key"], (item.get("status", "Open"), ""))
            sla_status = "Closed" if prev_status == "Verified Closed" else item["sla_status"]
            conn.execute(
                """
                INSERT INTO vulnerabilities (
                    finding_key, cve_id, title, hostname, ip_address, port, cvss_score,
                    severity, effective_severity, is_kev, ransomware_linked,
                    asset_criticality, asset_owner, compliance_scope, priority_score,
                    detected_date, sla_days, sla_due_date, days_overdue, sla_status,
                    status, analyst_notes, solution, source_scanner
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_key) DO UPDATE SET
                    cve_id=excluded.cve_id,
                    title=excluded.title,
                    hostname=excluded.hostname,
                    ip_address=excluded.ip_address,
                    port=excluded.port,
                    cvss_score=excluded.cvss_score,
                    severity=excluded.severity,
                    effective_severity=excluded.effective_severity,
                    is_kev=excluded.is_kev,
                    ransomware_linked=excluded.ransomware_linked,
                    asset_criticality=excluded.asset_criticality,
                    asset_owner=excluded.asset_owner,
                    compliance_scope=excluded.compliance_scope,
                    priority_score=excluded.priority_score,
                    detected_date=excluded.detected_date,
                    sla_days=excluded.sla_days,
                    sla_due_date=excluded.sla_due_date,
                    days_overdue=excluded.days_overdue,
                    sla_status=excluded.sla_status,
                    solution=excluded.solution,
                    source_scanner=excluded.source_scanner
                """,
                (
                    item["finding_key"],
                    item["cve_id"],
                    item["title"],
                    item["hostname"],
                    item["ip_address"],
                    item["port"],
                    item["cvss_score"],
                    item["severity"],
                    item["effective_severity"],
                    1 if item["is_kev"] else 0,
                    item["ransomware_linked"],
                    item["asset_criticality"],
                    item["asset_owner"],
                    item["compliance_scope"],
                    item["priority_score"],
                    item["detected_date"],
                    item["sla_days"],
                    item["sla_due_date"],
                    item["days_overdue"],
                    sla_status,
                    prev_status,
                    prev_notes,
                    item["solution"],
                    item["source_scanner"],
                ),
            )


def update_vulnerability_status(
    finding_key: str,
    status: str,
    analyst_notes: str = "",
    db_path: Path = DB_PATH,
) -> bool:
    """Update analyst remediation status and notes for a vulnerability finding."""
    if status not in VALID_VULN_STATUSES:
        raise ValueError(f"Invalid vulnerability status: {status}")
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT days_overdue FROM vulnerabilities WHERE finding_key = ?", (finding_key,)
        ).fetchone()
        if row is None:
            return False
        sla_status = "Closed" if status == "Verified Closed" else ("Overdue" if row["days_overdue"] > 0 else "Within SLA")
        conn.execute(
            """
            UPDATE vulnerabilities
            SET status = ?, analyst_notes = ?, sla_status = ?
            WHERE finding_key = ?
            """,
            (status, analyst_notes.strip(), sla_status, finding_key),
        )
        return True


def replace_toxic_combinations(combos: list[dict], db_path: Path = DB_PATH) -> None:
    """Replace correlated toxic combination records."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM toxic_combinations")
        conn.executemany(
            """
            INSERT INTO toxic_combinations (
                hostname, asset_criticality, combined_risk_score,
                iam_summary, vuln_summary, siem_summary, recommended_playbook
            ) VALUES (
                :hostname, :asset_criticality, :combined_risk_score,
                :iam_summary, :vuln_summary, :siem_summary, :recommended_playbook
            )
            """,
            combos,
        )


def replace_siem_events(events: list[dict], db_path: Path = DB_PATH) -> None:
    """Replace normalized Windows/SIEM auth events."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM siem_events")
        conn.executemany(
            """
            INSERT INTO siem_events (
                timestamp, event_id, host, source_ip, account, detail, status, severity
            ) VALUES (
                :timestamp, :event_id, :host, :source_ip, :account, :detail, :status, :severity
            )
            """,
            events,
        )


def record_pipeline_run(
    run_at: str,
    iam_count: int,
    vuln_count: int,
    toxic_count: int,
    siem_count: int,
    splunk_status: str,
    db_path: Path = DB_PATH,
) -> None:
    """Log an execution record of the AEGIS pipeline."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO pipeline_runs (run_at, iam_count, vuln_count, toxic_count, siem_count, splunk_status)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (run_at, iam_count, vuln_count, toxic_count, siem_count, splunk_status),
        )


def list_iam_findings(db_path: Path = DB_PATH) -> list[dict]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM iam_findings ORDER BY id ASC").fetchall()
        return [dict(r) for r in rows]


def list_vulnerabilities(db_path: Path = DB_PATH) -> list[dict]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM vulnerabilities ORDER BY priority_score DESC, days_overdue DESC, hostname ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def list_toxic_combinations(db_path: Path = DB_PATH) -> list[dict]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM toxic_combinations ORDER BY combined_risk_score DESC, hostname ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def list_siem_events(db_path: Path = DB_PATH) -> list[dict]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM siem_events ORDER BY timestamp DESC").fetchall()
        return [dict(r) for r in rows]


def get_overview_metrics(db_path: Path = DB_PATH) -> dict:
    """Return high-level KPI metrics across IAM, Vulnerabilities, SIEM, and Toxic Combos."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        iam_total = conn.execute("SELECT COUNT(*) FROM iam_findings").fetchone()[0]
        iam_critical = conn.execute(
            "SELECT COUNT(*) FROM iam_findings WHERE severity IN ('Critical', 'High')"
        ).fetchone()[0]
        vuln_open = conn.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE status != 'Verified Closed'"
        ).fetchone()[0]
        vuln_overdue = conn.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE sla_status = 'Overdue' AND status != 'Verified Closed'"
        ).fetchone()[0]
        kev_open = conn.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE is_kev = 1 AND status != 'Verified Closed'"
        ).fetchone()[0]
        toxic_total = conn.execute("SELECT COUNT(*) FROM toxic_combinations").fetchone()[0]
        siem_total = conn.execute("SELECT COUNT(*) FROM siem_events").fetchone()[0]
        last_run = conn.execute(
            "SELECT * FROM pipeline_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()

    return {
        "iam_total": iam_total,
        "iam_high_crit": iam_critical,
        "vuln_open": vuln_open,
        "vuln_overdue": vuln_overdue,
        "kev_open": kev_open,
        "toxic_total": toxic_total,
        "siem_total": siem_total,
        "last_run": dict(last_run) if last_run else None,
    }
