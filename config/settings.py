"""Central configuration for AEGIS Enterprise IAM, Vulnerability & SIEM Lab."""

from pathlib import Path
import os

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
SAMPLE_DATA_DIR = BASE_DIR / "sample_data"
SPLUNK_DIR = BASE_DIR / "splunk"

DB_PATH = Path(os.getenv("AEGIS_DB_PATH", str(DATA_DIR / "aegis.db")))

# Splunk HTTP Event Collector (HEC) settings
SPLUNK_HEC_URL = os.getenv("SPLUNK_HEC_URL", "https://localhost:8088/services/collector/event")
SPLUNK_HEC_TOKEN = os.getenv("SPLUNK_HEC_TOKEN", "")
SPLUNK_VERIFY_SSL = os.getenv("SPLUNK_VERIFY_SSL", "true").lower() == "true"

# IAM Least-Privilege Policy Thresholds
STALE_ACCOUNT_DAYS = int(os.getenv("AEGIS_STALE_DAYS", "90"))
PRIVILEGED_GROUPS = {
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Account Operators",
    "Backup Operators",
    "Server Operators",
    "DnsAdmins",
    "Hyper-V Administrators",
}

# Vulnerability Remediation SLA (days by effective severity)
SLA_DAYS = {
    "Critical": 7,
    "High": 15,
    "Medium": 30,
    "Low": 90,
    "Info": 180,
}

# Asset Criticality Multipliers for Risk Scoring
CRITICALITY_WEIGHTS = {
    "Tier-0 (Identity)": 1.5,
    "Tier-1 (Clinical/GxP)": 1.35,
    "Tier-2 (Enterprise)": 1.1,
    "Tier-3 (Workstation)": 1.0,
}
