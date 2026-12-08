"""OpenVAS XML & Nessus CSV parser with CISA KEV enrichment and SLA tracking."""

from __future__ import annotations

import argparse
import csv
import json
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, asdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config.settings import CRITICALITY_WEIGHTS, REPORTS_DIR, SAMPLE_DATA_DIR, SLA_DAYS


SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


@dataclass(frozen=True)
class VulnFinding:
    """Normalized vulnerability record enriched with KEV, asset criticality, and SLA state."""

    finding_key: str
    cve_id: str
    title: str
    hostname: str
    ip_address: str
    port: str
    cvss_score: float
    severity: str
    effective_severity: str
    is_kev: bool
    ransomware_linked: str
    asset_criticality: str
    asset_owner: str
    compliance_scope: str
    priority_score: float
    detected_date: str
    sla_days: int
    sla_due_date: str
    days_overdue: int
    sla_status: str
    status: str
    solution: str
    source_scanner: str


def _parse_date(value: str | None, fallback: date) -> date:
    """Parse ISO date or datetime string into a `date`."""
    if not value:
        return fallback
    cleaned = value.strip()
    if "T" in cleaned:
        cleaned = cleaned.split("T", 1)[0]
    try:
        return date.fromisoformat(cleaned)
    except ValueError:
        return fallback


def _normalize_severity(threat: str | None, cvss: float) -> str:
    """Map scanner threat label and CVSS score to standard severity tier."""
    if threat:
        t = threat.strip().title()
        if t in SEVERITY_RANK:
            return t
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    if cvss > 0.0:
        return "Low"
    return "Info"


def _load_kev_map(kev_path: Path) -> dict[str, dict]:
    """Load CISA KEV lookup keyed by uppercase CVE ID."""
    if not kev_path.exists():
        return {}
    data = json.loads(kev_path.read_text(encoding="utf-8"))
    return {item["cve_id"].upper(): item for item in data.get("vulnerabilities", []) if item.get("cve_id")}


def _load_asset_map(inventory_path: Path) -> dict[str, dict]:
    """Load asset criticality metadata keyed by uppercase hostname and IP."""
    if not inventory_path.exists():
        return {}
    data = json.loads(inventory_path.read_text(encoding="utf-8"))
    mapping: dict[str, dict] = {}
    for asset in data.get("assets", []):
        if asset.get("hostname"):
            mapping[asset["hostname"].upper()] = asset
        if asset.get("ip"):
            mapping[asset["ip"]] = asset
    return mapping


def _enrich_record(
    raw: dict,
    kev_map: dict[str, dict],
    asset_map: dict[str, dict],
    reference_date: date,
) -> VulnFinding:
    """Enrich a raw parsed vulnerability record with KEV, criticality, and SLA math."""
    cve_raw = (raw.get("cve_id") or "NOCVE").strip().upper()
    cve_id = "NOCVE" if cve_raw in ("", "NOCVE", "NONE", "N/A") else cve_raw
    hostname = (raw.get("hostname") or raw.get("ip_address") or "UNKNOWN").strip()
    ip_addr = (raw.get("ip_address") or "").strip()

    asset = asset_map.get(hostname.upper()) or asset_map.get(ip_addr) or {}
    criticality = asset.get("criticality", "Tier-3 (Workstation)")
    owner = asset.get("owner", "Unassigned")
    scope = ", ".join(asset.get("compliance_scope", [])) or "Standard"
    if not ip_addr and asset.get("ip"):
        ip_addr = asset["ip"]

    cvss = float(raw.get("cvss_score") or 0.0)
    base_sev = _normalize_severity(raw.get("severity"), cvss)

    kev_entry = kev_map.get(cve_id)
    is_kev = kev_entry is not None
    ransomware_linked = kev_entry.get("known_ransomware_campaign_use", "Unknown") if kev_entry else "No"

    # Escalate KEV vulnerabilities on Tier-0/Tier-1 or high CVSS to Critical SLA
    eff_sev = base_sev
    if is_kev and (base_sev == "High" or "Tier-0" in criticality or "Tier-1" in criticality):
        eff_sev = "Critical"

    weight = CRITICALITY_WEIGHTS.get(criticality, 1.0)
    priority_score = min(100.0, round((cvss / 10.0) * 60.0 * weight + (25.0 if is_kev else 0.0), 1))

    detected = _parse_date(raw.get("detected_date"), reference_date)
    sla_days = SLA_DAYS.get(eff_sev, 30)
    due = detected + timedelta(days=sla_days)
    overdue_days = max(0, (reference_date - due).days)
    sla_status = "Overdue" if overdue_days > 0 else "Within SLA"

    title = (raw.get("title") or cve_id).strip()
    key_token = cve_id if cve_id != "NOCVE" else title.lower().replace(" ", "_")[:40]
    finding_key = f"{hostname.upper()}::{key_token}::{raw.get('port', '0')}"

    return VulnFinding(
        finding_key=finding_key,
        cve_id=cve_id,
        title=title,
        hostname=hostname,
        ip_address=ip_addr or "N/A",
        port=(raw.get("port") or "N/A").strip(),
        cvss_score=cvss,
        severity=base_sev,
        effective_severity=eff_sev,
        is_kev=is_kev,
        ransomware_linked=ransomware_linked,
        asset_criticality=criticality,
        asset_owner=owner,
        compliance_scope=scope,
        priority_score=priority_score,
        detected_date=detected.isoformat(),
        sla_days=sla_days,
        sla_due_date=due.isoformat(),
        days_overdue=overdue_days,
        sla_status=sla_status,
        status="Open",
        solution=(raw.get("solution") or "Review vendor advisory and apply security patch.").strip(),
        source_scanner=raw.get("source_scanner", "Unknown"),
    )


def parse_openvas_xml(xml_path: Path) -> list[dict]:
    """Extract raw vulnerability entries from an OpenVAS/Greenbone XML report."""
    tree = ET.parse(xml_path)
    root = tree.getroot()
    scan_start = (root.findtext("scan_start") or "").strip()
    records: list[dict] = []

    for res in root.findall(".//result"):
        host_el = res.find("host")
        ip_text = ""
        hostname_text = ""
        if host_el is not None:
            ip_text = (host_el.text or "").strip()
            hostname_text = (host_el.findtext("hostname") or "").strip()

        nvt = res.find("nvt")
        cve_text = (nvt.findtext("cve") if nvt is not None else "") or "NOCVE"
        solution_text = (nvt.findtext("solution") if nvt is not None else "") or ""
        cvss_raw = (res.findtext("severity") or (nvt.findtext("cvss_base") if nvt is not None else "0") or "0").strip()

        records.append(
            {
                "cve_id": cve_text.split(",")[0].strip(),
                "title": (res.findtext("name") or "Unnamed Finding").strip(),
                "hostname": hostname_text or ip_text,
                "ip_address": ip_text,
                "port": (res.findtext("port") or "0").strip(),
                "cvss_score": float(cvss_raw) if cvss_raw else 0.0,
                "severity": (res.findtext("threat") or "").strip(),
                "solution": solution_text,
                "detected_date": scan_start,
                "source_scanner": "OpenVAS XML",
            }
        )
    return records


def parse_nessus_csv(csv_path: Path) -> list[dict]:
    """Extract raw vulnerability entries from a Nessus-format CSV export."""
    records: list[dict] = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            cvss_str = (row.get("CVSS v3.0 Base Score") or row.get("CVSS") or "0").strip()
            proto = (row.get("Protocol") or "tcp").strip()
            port_num = (row.get("Port") or "0").strip()
            cve_val = (row.get("CVE") or "NOCVE").strip()
            if cve_val.upper().startswith("NOCVE"):
                cve_val = "NOCVE"

            records.append(
                {
                    "cve_id": cve_val.split(",")[0].strip(),
                    "title": (row.get("Name") or "Unnamed Finding").strip(),
                    "hostname": (row.get("Host") or "UNKNOWN").strip(),
                    "ip_address": "",
                    "port": f"{port_num}/{proto}",
                    "cvss_score": float(cvss_str) if cvss_str else 0.0,
                    "severity": (row.get("Risk") or "").strip(),
                    "solution": (row.get("Solution") or "").strip(),
                    "detected_date": (row.get("Detected Date") or "").strip(),
                    "source_scanner": "Nessus CSV",
                }
            )
    return records


def parse_and_enrich_scan(
    scan_path: Path = SAMPLE_DATA_DIR / "openvas_scan_baseline.xml",
    kev_path: Path = SAMPLE_DATA_DIR / "cisa_kev_subset.json",
    inventory_path: Path = SAMPLE_DATA_DIR / "asset_inventory.json",
    reference_date: str | None = None,
) -> tuple[list[VulnFinding], date]:
    """Parse a scan file and enrich findings in memory without writing report files."""
    ref_dt = (
        date.fromisoformat(reference_date)
        if reference_date
        else datetime.now(timezone.utc).date()
    )
    suffix = scan_path.suffix.lower()
    if suffix == ".xml":
        raw_records = parse_openvas_xml(scan_path)
    elif suffix == ".csv":
        raw_records = parse_nessus_csv(scan_path)
    else:
        raise ValueError(f"Unsupported scan file format: {scan_path.suffix} (expected .xml or .csv)")

    kev_map = _load_kev_map(kev_path)
    asset_map = _load_asset_map(inventory_path)
    findings = [_enrich_record(rec, kev_map, asset_map, ref_dt) for rec in raw_records]
    findings.sort(key=lambda f: (-f.priority_score, -f.days_overdue, f.hostname))
    return findings, ref_dt


def ingest_scan(
    scan_path: Path = SAMPLE_DATA_DIR / "openvas_scan_baseline.xml",
    kev_path: Path = SAMPLE_DATA_DIR / "cisa_kev_subset.json",
    inventory_path: Path = SAMPLE_DATA_DIR / "asset_inventory.json",
    reports_dir: Path = REPORTS_DIR,
    reference_date: str | None = None,
) -> dict:
    """Parse a vulnerability scan (XML or CSV), enrich with KEV/SLA, and write reports."""
    findings, ref_dt = parse_and_enrich_scan(
        scan_path=scan_path,
        kev_path=kev_path,
        inventory_path=inventory_path,
        reference_date=reference_date,
    )

    reports_dir.mkdir(parents=True, exist_ok=True)
    csv_out = reports_dir / "vuln_remediation_tracker.csv"
    md_out = reports_dir / "vuln_executive_summary.md"

    fieldnames = list(VulnFinding.__dataclass_fields__.keys())
    with csv_out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow(asdict(finding))

    _write_vuln_markdown(md_out, scan_path.name, findings, ref_dt)

    return {
        "scan_file": str(scan_path),
        "reference_date": ref_dt.isoformat(),
        "findings": [asdict(f) for f in findings],
        "csv_path": str(csv_out),
        "md_path": str(md_out),
    }


def _write_vuln_markdown(md_path: Path, scan_name: str, findings: list[VulnFinding], ref_dt: date) -> None:
    """Write an executive vulnerability & SLA compliance summary in Markdown."""
    overdue = [f for f in findings if f.sla_status == "Overdue"]
    kev_hits = [f for f in findings if f.is_kev]
    lines = [
        "# Vulnerability Management & SLA Remediation Summary",
        "",
        f"- **Scan Source:** `{scan_name}`",
        f"- **Assessment Date (UTC):** `{ref_dt.isoformat()}`",
        f"- **Total Findings:** {len(findings)}",
        f"- **CISA KEV Matches:** {len(kev_hits)}",
        f"- **SLA Breaches (Overdue):** {len(overdue)}",
        "",
        "## Prioritized Remediation Queue",
        "",
        "| Priority | Host | Criticality | CVE | Eff. Severity | KEV | SLA Due | Status |",
        "|---:|---|---|---|---|---|---|---|",
    ]
    for f in findings:
        kev_flag = "YES" if f.is_kev else "No"
        sla_label = f"{f.sla_status} ({f.days_overdue}d)" if f.days_overdue > 0 else f.sla_status
        lines.append(
            f"| {f.priority_score} | `{f.hostname}` | {f.asset_criticality} | `{f.cve_id}` | "
            f"{f.effective_severity} | {kev_flag} | {f.sla_due_date} | {sla_label} |"
        )
    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS Vulnerability Scan Parser & SLA Tracker")
    parser.add_argument("--scan", type=Path, default=SAMPLE_DATA_DIR / "openvas_scan_baseline.xml")
    parser.add_argument("--reports-dir", type=Path, default=REPORTS_DIR)
    parser.add_argument("--reference-date", type=str, default=None, help="YYYY-MM-DD override")
    args = parser.parse_args()

    result = ingest_scan(scan_path=args.scan, reports_dir=args.reports_dir, reference_date=args.reference_date)
    overdue_count = sum(1 for f in result["findings"] if f["sla_status"] == "Overdue")
    print(
        f"[AEGIS Vuln] Parsed {len(result['findings'])} findings from {args.scan.name} "
        f"({overdue_count} SLA overdue) -> {result['csv_path']}"
    )


if __name__ == "__main__":
    main()
