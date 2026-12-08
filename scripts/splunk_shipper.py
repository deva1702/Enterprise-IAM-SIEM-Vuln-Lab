"""Splunk HTTP Event Collector (HEC) shipper with offline NDJSON fallback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

import requests

from config.settings import REPORTS_DIR, SPLUNK_HEC_TOKEN, SPLUNK_HEC_URL, SPLUNK_VERIFY_SSL


def build_hec_payload(event: dict, index: str, sourcetype: str = "aegis:json", source: str = "aegis_pipeline") -> dict:
    """Wrap a normalized dict in the standard Splunk HEC envelope."""
    return {
        "index": index,
        "sourcetype": sourcetype,
        "source": source,
        "event": event,
    }


def ship_events(
    events: Iterable[dict],
    hec_url: str = SPLUNK_HEC_URL,
    hec_token: str = SPLUNK_HEC_TOKEN,
    verify_ssl: bool = SPLUNK_VERIFY_SSL,
    offline_path: Path = REPORTS_DIR / "splunk_hec_events.ndjson",
    push_live: bool = False,
) -> dict:
    """Write normalized Splunk HEC events locally and optionally POST to Splunk HEC."""
    event_list = list(events)
    offline_path.parent.mkdir(parents=True, exist_ok=True)
    with offline_path.open("w", encoding="utf-8") as fh:
        for item in event_list:
            fh.write(json.dumps(item) + "\n")

    pushed = 0
    hec_status = "offline_ndjson_only"

    if push_live and event_list:
        headers = {"Authorization": f"Splunk {hec_token}"}
        body = "\n".join(json.dumps(item) for item in event_list)
        try:
            resp = requests.post(hec_url, headers=headers, data=body, timeout=5, verify=verify_ssl)
            resp.raise_for_status()
            pushed = len(event_list)
            hec_status = f"pushed_http_{resp.status_code}"
        except requests.RequestException as exc:
            hec_status = f"hec_unreachable_fallback ({exc.__class__.__name__})"

    return {
        "total_events": len(event_list),
        "pushed_live": pushed,
        "status": hec_status,
        "offline_path": str(offline_path),
    }
