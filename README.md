# Cyber-SOC v2 – a small, real SIEM-style security dashboard

Everything below is real functionality (no mock data): it parses real logs, reads real packet captures,
scans real hosts and stores results in a database.

## Features
| Area | What it does |
|---|---|
| **Log analysis** | Parses SSH/auth logs, Apache/Nginx access logs, Windows event exports and generic logs. Detects brute force (time-window), password spraying, *successful login after failures* (possible compromise), SQL injection, XSS, path traversal, command injection, scanner tools, directory enumeration, web login brute force. |
| **Live log monitor** | Admins and analysts can follow readable local log files in real time (`tail -f` style) and raise alerts as attacks happen. Survives log rotation. |
| **Packet analysis** | Built-in `.pcap` parser (scapy optional). Detects SYN port scans, XMAS/NULL/FIN stealth scans, ping sweeps, ICMP/SYN floods and cleartext credentials (FTP, Telnet, HTTP Basic/forms – secrets are masked and never stored). Live capture with scapy. |
| **Network scan** | nmap (if installed) or a built-in threaded scanner with banner grabbing; flags risky exposed services (Telnet, RDP, SMB, Redis, Docker API...). |
| **URL to IP** | Looks up the current IPv4/IPv6 DNS addresses for a website URL or domain. It does not start a scan; scanning still requires authorization. |
| **Threat intel** | IP geolocation (ip-api), AbuseIPDB (optional key), this SOC's own history of the IP; URL/phishing scoring with 12+ heuristics and an SSRF-safe page fetch. |
| **Risk score + correlation** | Every IP gets a 0–100 risk score. An IP seen by 2+ sources (log + packets + web login + live monitor) triggers a *Coordinated attack* alert. |
| **MITRE ATT&CK** | Every alert is mapped to a technique/tactic with a recommended response. |
| **Cases** | Alerts have status (Open / Investigating / Closed / False Positive) and notes. |
| **Reports** | PDF incident report and CSV export. |
| **Notifications** | Telegram and/or SMTP e-mail for High/Critical alerts (env vars below). |
| **Security** | Hashed passwords, CSRF protection, login lockout (the SOC raises an alert on attacks against itself), roles (admin/analyst), audit log, safe uploads, no hardcoded secrets. |

## Run
```
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. On first start an **admin** account is created and its random password is
printed once in the terminal (or set `SOC_ADMIN_PASSWORD` yourself).

Try it with the files in `samples/`: `auth.log`, `access.log`, `demo_log.txt`, `demo_capture.pcap`,
and `live_monitor_demo.log` (select **Also analyze existing content** when adding it to the live monitor).
Use the **URL to IP** page to look up a site's current DNS addresses before manually entering one in Network scan.
Run the tests: `python tests/test_all.py`

## Configuration (environment variables)
`SOC_ADMIN_PASSWORD`, `SOC_SECRET_KEY`, `SOC_HOST` (default 127.0.0.1), `SOC_PORT`, `SOC_DATA_DIR`,
`SOC_ALLOW_REGISTER=0` (disable self-registration), `ABUSEIPDB_KEY`,
`SOC_TELEGRAM_TOKEN` + `SOC_TELEGRAM_CHAT`, `SOC_SMTP_HOST/PORT/USER/PASS/FROM/TO`.

## Notes and limits
* Only scan systems you own or have written permission to test.
* The dashboard map and charts load Leaflet/OpenStreetMap from the internet; everything else works offline.
* This is a learning/lab-grade tool, not a replacement for a production SIEM. For internet exposure, put it behind HTTPS (reverse proxy) and a production WSGI server.
