# Windows Event Log Analyzer

A beginner SOC project that analyses Windows security events in the browser and highlights suspicious activity such as failed-login bursts, audit-log clearing, new admin users, and suspicious PowerShell execution.

## Live Demo

https://suriya081007.github.io/windows-event-log-analyzer/

## Features

- Load built-in sample Windows security logs
- Upload event logs in CSV or JSON format
- Dashboard showing total events, failed logins, alerts, and unique IPs
- Detection rules for:
  - Possible brute-force attacks (5+ failed logins for one user/IP)
  - Audit log cleared (Event ID 1102)
  - New user created (4720) and admin-group changes (4732)
  - Suspicious PowerShell process execution (4688)
  - New service installed (7045)
- Search and severity filtering
- Export a plain-text incident report

## Tech Stack

- HTML
- CSS
- JavaScript

## How to Run

Open the live demo, or download this repository and open `index.html` in a browser. Click **Load sample logs** to see the detection rules work.

## CSV Format

```csv
timestamp,event_id,user,ip,computer,message
2026-12-22 09:04:03,4625,admin,203.0.113.45,SOC-PC-01,Failed logon
```

## What I Learned

- Common Windows Security Event IDs used in SOC monitoring
- How repeated failed logins can indicate a brute-force attempt
- Why audit-log clearing and privilege changes need investigation
- How detection rules turn raw logs into useful alerts

## Future Improvements

- Parse exported Windows `.evtx` / XML logs
- Add charts for events over time
- Add MITRE ATT&CK mapping for each alert
- Build a Python version for command-line log analysis

## Author

**Suriya Narayanan B** — B.Tech Cybersecurity student and aspiring SOC Analyst.
