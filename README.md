# AEGIS — Enterprise IAM, Vulnerability Remediation & Splunk SIEM Lab

An enterprise security operations and governance lab built with **Splunk**, **PowerShell**, **Python**, **SQLite**, and **Flask**. AEGIS integrates three core security engineering workflows into a unified risk correlation pipeline:

1. **IAM Least-Privilege & Active Directory Hygiene Auditor** (`PowerShell` + `Python`)
2. **Vulnerability Scanning, CISA KEV Enrichment & SLA Remediation Tracker** (`OpenVAS XML` / `Nessus CSV`)
3. **Splunk SIEM Integration & Cross-Domain Correlation** (`Docker Splunk HEC`, `savedsearches.conf`, SPL dashboards)

> AEGIS ships with sanitized enterprise clinical-research sample datasets so you can run the full pipeline, unit tests, and dashboard immediately on any machine—and also includes live PowerShell Active Directory / Local SAM collection and Splunk HEC shipping.

---

## Architecture

```text
  [1. IAM Auditor]                       [2. Vulnerability & SLA Engine]
  Invoke-IAMLeastPrivilegeAudit.ps1      OpenVAS XML / Nessus CSV Parser
  (Active Directory / Local SAM)         + CISA KEV + Asset Criticality
        │                                       │
        ▼                                       ▼
  iam_audit.py                           scan_parser.py & remediate_check.py
  (SoD, Stale Admin, Kerberoast, AS-REP) (SLA Windows: 7d / 15d / 30d / 90d)
        │                                       │
        └─────────────► [3. Toxic Combination Correlator] ◄──────────────┐
                        Cross-references IAM + Vuln + Auth Logs          │
                                        │                                │
                 ┌──────────────────────┴──────────────────────┐         │
                 ▼                                             ▼         │
     [4a. Splunk SIEM (HEC)]                        [4b. Flask + SQLite] │
     - docker-compose.yml                           - Interactive SLA UI │
     - savedsearches.conf (SPL)                     - Status persistence │
     - aegis_soc_overview.xml                       - Exec MD/CSV export │
```

---

## Key Capabilities

### 1. IAM Least-Privilege & Separation of Duties (`iam_auditor/`)
- **`Invoke-IAMLeastPrivilegeAudit.ps1`**: Queries Active Directory (`Get-ADUser`, `Get-ADDomain`) via RSAT, automatically falling back to local Windows accounts (`Get-LocalUser`, `Get-LocalGroupMember`) on non-domain machines.
- **`iam_audit.py`**: Evaluates accounts against 6 policy rules mapped to **HIPAA**, **NIST 800-53**, **CIS Controls**, and **MITRE ATT&CK**:
  - `IAM-001`: Stale enabled accounts (`> 90 days` inactive)
  - `IAM-002`: Separation of Duties (SoD) violations (standard daily accounts in privileged groups)
  - `IAM-003`: Excessive privileged group sprawl (`2+` high-privilege groups)
  - `IAM-004`: AS-REP Roastable accounts (`DoesNotRequirePreAuth = True`)
  - `IAM-005`: Kerberoastable accounts (`ServicePrincipalName` exposed)
  - `IAM-006`: `PasswordNeverExpires` or unrotated credentials (`> 365 days`)
- Outputs exact PowerShell remediation commands and Markdown/CSV audit reports.

### 2. Vulnerability Scanning & SLA Remediation (`vuln_mgmt/`)
- Parses **OpenVAS/Greenbone XML** and **Nessus CSV** exports.
- Enriches findings with **CISA KEV** status and **Asset Criticality** (`Tier-0 Identity`, `Tier-1 Clinical/GxP`, `Tier-2 Enterprise`, `Tier-3 Workstation`).
- Enforces remediation SLAs (`Critical/KEV: 7d`, `High: 15d`, `Medium: 30d`, `Low: 90d`) and flags **Overdue** items.
- **`remediate_check.py`**: Diffs baseline scans against follow-up rescans to mark CVEs as `Verified Closed`, `Persistent (Open)`, or `Newly Detected`.

### 3. Splunk SIEM & Cross-Domain Correlation (`splunk/`, `core/correlator.py`)
- **`docker-compose.yml`**: Optional local Splunk Enterprise 9.3 instance with pre-configured `iam_audit`, `vuln_mgmt`, and `wineventlog` indexes and HTTP Event Collector (HEC).
- **`splunk/savedsearches.conf`**: Ready-to-use SPL detection rules for Kerberoasting (`4769` RC4 `0x17`), Privileged Group Additions (`4728`/`4732`/`4756`), Dormant Admin Logons (`4624`), and Overdue KEV CVEs on Clinical/Identity hosts.
- **Toxic Combination Engine**: Ranks assets where an open vulnerability intersects with an IAM violation or suspicious auth event.

---

## Quick Start (Windows PowerShell)

### 1. Create virtual environment & install dependencies
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### 2. Run the full offline lab pipeline
```powershell
python -m scripts.run_pipeline
```
This runs the IAM audit, OpenVAS XML ingestion, rescan verification, Toxic Combination correlation, SQLite persistence (`data/aegis.db`), Splunk HEC NDJSON export, and executive Markdown/CSV generation in `reports/`.

### 3. Launch the Flask Security Console
```powershell
python -m dashboard.app
```
Open [http://127.0.0.1:5050](http://127.0.0.1:5050) to review Toxic Combinations, copy PowerShell remediations and SPL queries, update CVE remediation statuses in SQLite, and download reports.

### 4. Run unit & integration tests
```powershell
pytest -v
```

---

## Optional: Live Modes

### Live Windows / Active Directory Collection
```powershell
.\iam_auditor\Invoke-IAMLeastPrivilegeAudit.ps1 -OutputPath .\data\live_iam_snapshot.json
python -m scripts.run_pipeline --iam-input .\data\live_iam_snapshot.json
```

### Live Splunk Enterprise (Docker)
Copy `.env.example` to `.env` and set your own `SPLUNK_PASSWORD` and `SPLUNK_HEC_TOKEN`, then start Splunk:
```powershell
Copy-Item .env.example .env
docker compose up -d
python -m scripts.run_pipeline --push-splunk
```
Then open Splunk Web at [http://localhost:8000](http://localhost:8000) and sign in with `admin` and the `SPLUNK_PASSWORD` you set in `.env`.
