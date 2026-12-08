"""Cross-domain correlation engine linking IAM, Vulnerabilities, and SIEM auth events."""

from __future__ import annotations

from collections import defaultdict


IAM_SEV_POINTS = {"Critical": 25.0, "High": 15.0, "Medium": 8.0, "Low": 3.0}


def _classify_auth_event(ev: dict) -> tuple[int, str, str]:
    """Return (event_id, account, severity) for a raw Windows Security event."""
    eid = int(ev.get("event_id", 0))
    account = ev.get("account") or ev.get("target_account") or "UNKNOWN"

    severity = "Low"
    if eid == 4769 and ev.get("ticket_encryption") == "0x17":
        severity = "Critical"
    elif eid in (4728, 4732, 4756):
        severity = "Critical"
    elif eid == 4624 and "legacy" in account.lower():
        severity = "High"
    elif eid == 4625:
        severity = "Medium"

    return eid, account, severity


def normalize_auth_events(raw_events: list[dict]) -> list[dict]:
    """Classify Windows Security auth events into SQLite-ready SIEM alerts."""
    normalized: list[dict] = []
    for ev in raw_events:
        eid, account, severity = _classify_auth_event(ev)
        normalized.append(
            {
                "timestamp": ev.get("timestamp", ""),
                "event_id": eid,
                "host": ev.get("host", "UNKNOWN"),
                "source_ip": ev.get("source_ip", "N/A"),
                "account": account,
                "detail": ev.get("message", ""),
                "status": ev.get("status", "Unknown"),
                "severity": severity,
            }
        )
    return normalized


def build_splunk_auth_events(raw_events: list[dict]) -> list[dict]:
    """Preserve raw Windows event fields (e.g., ticket_encryption, target_spn, target_group) for Splunk SPL."""
    enriched: list[dict] = []
    for ev in raw_events:
        eid, account, severity = _classify_auth_event(ev)
        item = dict(ev)
        item["event_id"] = eid
        item["account"] = account
        item["severity"] = severity
        enriched.append(item)
    return enriched


def correlate_toxic_combinations(
    iam_findings: list[dict],
    vuln_findings: list[dict],
    siem_events: list[dict],
) -> list[dict]:
    """Identify hosts where vulnerabilities intersect with IAM weaknesses or suspicious SIEM events."""
    iam_by_host: dict[str, list[dict]] = defaultdict(list)
    for item in iam_findings:
        iam_by_host[item["primary_host"].upper()].append(item)

    vuln_by_host: dict[str, list[dict]] = defaultdict(list)
    for item in vuln_findings:
        if item.get("status") != "Verified Closed":
            vuln_by_host[item["hostname"].upper()].append(item)

    siem_by_host: dict[str, list[dict]] = defaultdict(list)
    for item in siem_events:
        if item.get("severity") in ("Critical", "High", "Medium"):
            siem_by_host[item["host"].upper()].append(item)

    all_hosts = sorted(set(iam_by_host) | set(vuln_by_host) | set(siem_by_host))
    combos: list[dict] = []

    for host in all_hosts:
        h_iam = iam_by_host.get(host, [])
        h_vuln = vuln_by_host.get(host, [])
        h_siem = siem_by_host.get(host, [])

        # A Toxic Combination requires at least two independent risk domains on the same asset
        active_domains = sum(1 for bucket in (h_iam, h_vuln, h_siem) if bucket)
        if active_domains < 2:
            continue

        top_vuln_score = max((float(v["priority_score"]) for v in h_vuln), default=0.0)
        iam_bonus = min(35.0, sum(IAM_SEV_POINTS.get(i["severity"], 5.0) for i in h_iam) * 0.6)
        siem_bonus = min(25.0, len(h_siem) * 12.5)
        combined = min(100.0, round(top_vuln_score * 0.65 + iam_bonus + siem_bonus, 1))

        criticality = (
            h_vuln[0]["asset_criticality"]
            if h_vuln
            else ("Tier-0 (Identity)" if "DC" in host else "Tier-2 (Enterprise)")
        )

        iam_summary = (
            ", ".join(sorted({f"{i['sam_account_name']} ({i['rule_id']})" for i in h_iam}))
            if h_iam
            else "No direct IAM violation"
        )
        vuln_summary = (
            ", ".join(
                f"{v['cve_id']} [{v['effective_severity']}{' KEV' if v['is_kev'] else ''}]"
                for v in h_vuln[:3]
            )
            if h_vuln
            else "No open vulnerabilities"
        )
        siem_summary = (
            ", ".join(f"EID {s['event_id']} ({s['account']})" for s in h_siem[:3])
            if h_siem
            else "No anomalous auth events"
        )

        playbook_steps = []
        if h_iam:
            playbook_steps.append("1) Enforce IAM remediation (revoke admin / disable stale / rotate SPN secret).")
        if h_vuln:
            playbook_steps.append("2) Patch or isolate exposed KEV/Critical CVEs ahead of standard SLA.")
        if h_siem:
            playbook_steps.append("3) Hunt lateral movement & reset Kerberos/session tickets for flagged accounts.")

        combos.append(
            {
                "hostname": host,
                "asset_criticality": criticality,
                "combined_risk_score": combined,
                "iam_summary": iam_summary,
                "vuln_summary": vuln_summary,
                "siem_summary": siem_summary,
                "recommended_playbook": " ".join(playbook_steps),
            }
        )

    combos.sort(key=lambda c: -c["combined_risk_score"])
    return combos
