# Incident Report: INC-2026-001

**Title:** SSH Brute-Force & Account Compromise on `web-srv-01`  
**Severity:** High  
**Status:** Contained (Lab Simulation)  
**Date / Window:** December 24, 2026, `22:03:45` – `22:04:02` (17-second active compromise burst)  
**Analyst / Environment:** Kali Linux (`ved`) — Splunk Enterprise 10.9.0.3 (Free License)

## 1. Executive Summary
Analysis of `sample_auth.log` (`sourcetype=linux_secure`) in Splunk revealed a coordinated SSH brute-force campaign originating from `203.0.113.45` against `web-srv-01`. After six failed authentication attempts across `root`, `admin`, and `backup`, the adversary achieved a successful password login on the `admin` account. A secondary IP (`198.51.100.77`) conducted low-volume SSH probing against `root` without succeeding.

## 2. Indicators of Compromise (IOCs)
| Indicator | Type | Role / Observation | Associated Accounts |
| :--- | :--- | :--- | :--- |
| `203.0.113.45` | IPv4 | Confirmed compromise (6 FAIL, 1 SUCCESS on port `44125`) | `root` (3 FAIL), `admin` (2 FAIL, 1 SUCCESS), `backup` (1 FAIL) |
| `198.51.100.77` | IPv4 | Recon / brute-force attempts (2 FAIL, 0 SUCCESS) | `root` (2 FAIL) |
| `web-srv-01` | Hostname | Target SSH server | `admin` |

## 3. Benign Baseline
- `192.168.56.10` — Successful login (`vedant`)
- `192.168.56.15` — Successful login (`dev`)

## 4. Timeline
- `22:01:12` — Baseline SSH login for `vedant` from `192.168.56.10`.
- `22:03:45` – `22:03:55` — Burst of 6 failed SSH attempts from `203.0.113.45` (`root`, `admin`, `backup`).
- `22:04:02` — Successful SSH password login for `admin` from `203.0.113.45` (port `44125`).
- `22:05:10` — Baseline SSH login for `dev` from `192.168.56.15`.
- `22:06:18` – `22:06:21` — 2 failed SSH attempts for `root` from `198.51.100.77`.
- `22:08:00` — Baseline publickey SSH login for `vedant` from `192.168.56.10`.

## 5. Containment, Eradication & Recovery
1. **Block Malicious IPs:** Deny `203.0.113.45` and `198.51.100.77` at host firewall (`ufw`/`iptables`) and perimeter controls.
2. **Account Response:** Lock/disable `admin`, terminate active SSH sessions, and rotate credentials.
3. **Post-Compromise Hunt:** Review commands, cron jobs, SSH `authorized_keys`, new local users, and outbound connections after `22:04:02`.
4. **Hardening:** Enforce SSH key-based auth (`PasswordAuthentication no`), disable root SSH (`PermitRootLogin no`), and enable `fail2ban`.

---
*Tip to generate a PDF copy:* Open `INC-2026-001_Report.md` in VS Code/Markdown preview or convert it via `pandoc INC-2026-001_Report.md -o INC-2026-001_Report.pdf` (or print to PDF from your browser).