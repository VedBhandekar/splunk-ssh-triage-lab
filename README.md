# SSH Brute-Force Detection & Triage Lab (Splunk Enterprise Free)

A self-hosted SOC home lab project built on **Kali Linux** using **Splunk Enterprise 10.9.0.3 (Free License — 500 MB/day)**. This lab covers log ingestion, SPL-based threat hunting, dashboarding, and incident documentation for an SSH brute-force attack leading to a confirmed account compromise.

## Lab Architecture & Setup
- **Host OS:** Kali Linux (`ved`)
- **SIEM:** Splunk Enterprise 10.9.0.3 (Free License Group, standalone, no expiration)
- **Dataset:** `sample_auth.log` (`sourcetype=linux_secure`, `index=main`, 12 SSH authentication events)
- **Dashboard:** **SSH Brute-Force Triage** (Classic Dashboard)
  - *Panel 1:* **Failed vs Successful Logins by Source IP** (Column Chart)
  - *Panel 2:* **Targeted Usernames by Outcome** (Statistics Table)

## Key SPL Queries

### 1. Brute-Force Compromise Detection
```spl
index="main" source="*sample_auth.log" ("Failed password" OR "Accepted password")
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| eval status=if(like(_raw, "%Accepted%"), "SUCCESS", "FAIL")
| stats count(eval(status="FAIL")) as failed_logins, count(eval(status="SUCCESS")) as successful_logins by src_ip
| where failed_logins > 0
```

### 2. Targeted Usernames & Outcomes
```spl
index="main" source="*sample_auth.log" ("Failed password" OR "Accepted password")
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3}) port (?<src_port>\d+)"
| rex "(?:invalid user )?(?<user>\S+) from "
| eval outcome=if(like(_raw, "%Accepted%"), "SUCCESS", "FAIL")
| stats count by src_ip, user, outcome
| sort - outcome, - count
```

## Findings Summary (`INC-2026-001`)
- **Confirmed Compromise:** `203.0.113.45` generated 6 failed password attempts (`root` x3, `admin` x2, `backup` x1) followed by **1 successful login as `admin`** (port `44125`).
- **Recon / Noise:** `198.51.100.77` generated 2 failed password attempts against `root` with 0 successes.
- **Baseline Activity:** Successful logins from `192.168.56.10` (`vedant`) and `192.168.56.15` (`dev`).

## Repository Contents
- `README.md` — Project overview, SPL queries, and lab notes
- `INC-2026-001_Report.md` — Full incident report (ready to export/print to PDF via browser or Markdown viewer)
- `screenshots/` — Add your dashboard screenshot and exported PDF here

## Operational Notes
- Start/stop Splunk as your non-root user (`vedant`):
  ```bash
  /opt/splunk/bin/splunk start
  /opt/splunk/bin/splunk stop
  ```
- Note: KV Store was observed in a `failed` state during initial setup and did not impede file ingestion, SPL querying, or Classic Dashboard creation.