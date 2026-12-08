"""Compare baseline and follow-up vulnerability scans to verify remediation."""

from __future__ import annotations

import argparse
import csv
import sys
from dataclasses import asdict
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config.settings import REPORTS_DIR, SAMPLE_DATA_DIR
from vuln_mgmt.scan_parser import parse_and_enrich_scan


def compare_scans(
    baseline_path: Path = SAMPLE_DATA_DIR / "openvas_scan_baseline.xml",
    rescan_path: Path = SAMPLE_DATA_DIR / "nessus_scan_rescan.csv",
    reports_dir: Path = REPORTS_DIR,
    reference_date: str | None = None,
) -> dict:
    """Diff baseline findings against a rescan to identify Verified Closed, Persistent, and New CVEs."""
    base_findings, _ = parse_and_enrich_scan(scan_path=baseline_path, reference_date=reference_date)
    rescan_findings, _ = parse_and_enrich_scan(scan_path=rescan_path, reference_date=reference_date)

    base_map = {f.finding_key: asdict(f) for f in base_findings}
    rescan_map = {f.finding_key: asdict(f) for f in rescan_findings}

    rows: list[dict] = []
    for key, bf in base_map.items():
        if key in rescan_map:
            verification_state = "Persistent (Open)"
        else:
            verification_state = "Verified Closed"
        rows.append(
            {
                "finding_key": key,
                "hostname": bf["hostname"],
                "cve_id": bf["cve_id"],
                "title": bf["title"],
                "effective_severity": bf["effective_severity"],
                "is_kev": bf["is_kev"],
                "verification_state": verification_state,
            }
        )

    for key, rf in rescan_map.items():
        if key not in base_map:
            rows.append(
                {
                    "finding_key": key,
                    "hostname": rf["hostname"],
                    "cve_id": rf["cve_id"],
                    "title": rf["title"],
                    "effective_severity": rf["effective_severity"],
                    "is_kev": rf["is_kev"],
                    "verification_state": "Newly Detected",
                }
            )

    reports_dir.mkdir(parents=True, exist_ok=True)
    diff_csv = reports_dir / "remediation_verification.csv"
    fieldnames = [
        "finding_key",
        "hostname",
        "cve_id",
        "title",
        "effective_severity",
        "is_kev",
        "verification_state",
    ]
    with diff_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    summary = {
        "verified_closed": sum(1 for r in rows if r["verification_state"] == "Verified Closed"),
        "persistent_open": sum(1 for r in rows if r["verification_state"] == "Persistent (Open)"),
        "newly_detected": sum(1 for r in rows if r["verification_state"] == "Newly Detected"),
        "rows": rows,
        "diff_csv": str(diff_csv),
    }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify vulnerability remediation across two scans")
    parser.add_argument("--baseline", type=Path, default=SAMPLE_DATA_DIR / "openvas_scan_baseline.xml")
    parser.add_argument("--rescan", type=Path, default=SAMPLE_DATA_DIR / "nessus_scan_rescan.csv")
    parser.add_argument("--reports-dir", type=Path, default=REPORTS_DIR)
    parser.add_argument("--reference-date", type=str, default=None)
    args = parser.parse_args()

    res = compare_scans(
        baseline_path=args.baseline,
        rescan_path=args.rescan,
        reports_dir=args.reports_dir,
        reference_date=args.reference_date,
    )
    print(
        f"[AEGIS Verify] Closed={res['verified_closed']} | Persistent={res['persistent_open']} | "
        f"New={res['newly_detected']} -> {res['diff_csv']}"
    )


if __name__ == "__main__":
    main()
