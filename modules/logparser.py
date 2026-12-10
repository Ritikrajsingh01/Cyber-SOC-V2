"""Real log analysis.

Understands: Linux SSH/auth logs, Apache/Nginx access logs (combined format),
Windows security text/CSV exports (event 4625/4624) and generic "failed/denied" lines.
Detections are time-window based, not just raw counts."""
import ipaddress
import re
import urllib.parse
from collections import defaultdict
from datetime import datetime, timedelta

IP = r"(?:\d{1,3}\.){3}\d{1,3}"
SYSLOG_RE = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})")
ISO_RE = re.compile(r"^\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
APACHE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
SSH_FAIL = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>%s)" % IP)
SSH_OK = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>%s)" % IP)
GENERIC_FAIL = re.compile(r"(fail|invalid|denied|unauthori[sz]ed|incorrect password|bad password|auth\w* error|login error)", re.I)
GENERIC_OK = re.compile(r"(accepted|success(?:ful)?(?:ly)? (?:login|logon|authentication)|logged in|logon success)", re.I)
FROM_IP = re.compile(r"(?:from|src|source|rhost=|client|address:?)\s*[=:]?\s*(%s)" % IP, re.I)
USER_RE = re.compile(r"(?:user(?:name)?|account name)[ =:]+([\w.\-@\\]+)", re.I)

WEB_PATTERNS = [
    ("sqli", "SQL injection attempt", "High", "web_exploit",
     re.compile(r"(union\s+(all\s+)?select|select\s.+\sfrom|'\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1|sleep\(\d|benchmark\(|information_schema|;\s*drop\s+table|xp_cmdshell)", re.I)),
    ("xss", "Cross-site scripting attempt", "Medium", "web_exploit",
     re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=)", re.I)),
    ("traversal", "Path traversal attempt", "High", "web_exploit",
     re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini)", re.I)),
    ("cmdi", "Command injection attempt", "High", "web_exploit",
     re.compile(r"((;|\|\||&&|\|)\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell)\b|\$\([^)]+\))", re.I)),
    ("probe", "Sensitive file / admin panel probing", "Medium", "active_scan",
     re.compile(r"(/\.env|/\.git/|/wp-admin|/phpmyadmin|/xmlrpc\.php|/server-status|/\.aws/|/config\.php|/shell\.php|/cgi-bin/)", re.I)),
]
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|wfuzz|hydra|zgrab|nuclei|havij)", re.I)
LOGIN_PATH = re.compile(r"(login|signin|wp-login|admin|auth)", re.I)


def valid_ip(s):
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _ts_syslog(m, year):
    try:
        t = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    if t > datetime.now() + timedelta(days=1):      # syslog has no year: "Dec" read in January means last year
        t = t.replace(year=year - 1)
    return t


def _ts_generic(line, year):
    m = SYSLOG_RE.match(line)
    if m:
        return _ts_syslog(m, year)
    m = ISO_RE.match(line)
    if m:
        try:
            return datetime.fromisoformat(m["ts"].replace("T", " "))
        except ValueError:
            return None
    return None


def _ts_apache(s):
    try:
        return datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    except ValueError:
        return None


def _find_ip(line):
    m = FROM_IP.search(line)
    if m and valid_ip(m.group(1)):
        return m.group(1)
    for cand in re.findall(IP, line):
        if valid_ip(cand):
            return cand
    return None


def parse_line(line, lineno=0, year=None):
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    year = year or datetime.now().year
    base = {"raw": line[:200], "line": lineno, "user": "", "ts": None, "status": None, "req": "", "ua": ""}
    m = APACHE_RE.match(line)
    if m and valid_ip(m["ip"]):
        return {**base, "kind": "web", "ip": m["ip"], "ts": _ts_apache(m["ts"]), "req": m["req"],
                "status": int(m["status"]), "ua": m["ua"] or ""}
    ts = _ts_generic(line, year)
    m = SSH_FAIL.search(line)
    if m and valid_ip(m["ip"]):
        return {**base, "kind": "fail", "ip": m["ip"], "user": m["user"], "ts": ts}
    m = SSH_OK.search(line)
    if m and valid_ip(m["ip"]):
        return {**base, "kind": "success", "ip": m["ip"], "user": m["user"], "ts": ts}
    ip = _find_ip(line)
    if not ip:
        return None
    um = USER_RE.search(line)
    user = um.group(1) if um else ""
    if "4625" in line or GENERIC_FAIL.search(line):
        return {**base, "kind": "fail", "ip": ip, "user": user, "ts": ts}
    if "4624" in line or GENERIC_OK.search(line):
        return {**base, "kind": "success", "ip": ip, "user": user, "ts": ts}
    return None


def _max_window(times, window):
    """Largest number of events inside any `window`-second span (times sorted)."""
    best, best_start, j = 0, None, 0
    for i, t in enumerate(times):
        while (t - times[j]).total_seconds() > window:
            j += 1
        if i - j + 1 > best:
            best, best_start = i - j + 1, times[j]
    return best, best_start


def _bucket(t):
    return t.strftime("%Y%m%d%H") if t else ""


def _decode(s):
    for _ in range(2):
        s = urllib.parse.unquote_plus(s)
    return s


def detect(events, fail_count=3, window=300):
    alerts = []
    fails, oks, webs = defaultdict(list), defaultdict(list), defaultdict(list)
    for e in events:
        {"fail": fails, "success": oks, "web": webs}[e["kind"]][e["ip"]].append(e)

    for ip, fl in fails.items():
        stamped = sorted(e["ts"] for e in fl if e["ts"])
        if len(stamped) == len(fl):
            count, start = _max_window(stamped, window)
            where = f"within {window // 60 or 1} min"
        else:
            count, start, where = len(fl), None, "in the log"
        users = sorted({e["user"] for e in fl if e["user"]})
        if count >= fail_count:
            sev = "Critical" if count >= 50 else "High" if count >= 10 else "Medium"
            alerts.append(dict(ip=ip, title="Brute-force login attempts", severity=sev, technique="brute_force",
                               event_ts=start.isoformat() if start else None, bucket=_bucket(start),
                               detail=f"{count} failed logins {where} ({len(fl)} total). "
                                      f"Accounts tried: {', '.join(users[:8]) or 'unknown'}."))
        if len(users) >= 3 and len(fl) >= fail_count:
            sev = "High" if len(users) >= 10 else "Medium"
            alerts.append(dict(ip=ip, title="Password spraying / user enumeration", severity=sev, technique="spraying",
                               event_ts=None, bucket="",
                               detail=f"{len(users)} different accounts attacked from one IP: {', '.join(users[:10])}."))
        if len(fl) >= fail_count and ip in oks:
            first = min((e["ts"] for e in fl if e["ts"]), default=None)
            hit = [o for o in oks[ip] if first is None or o["ts"] is None or o["ts"] >= first]
            if hit:
                alerts.append(dict(ip=ip, title="Successful login after repeated failures", severity="Critical",
                                   technique="valid_accounts", event_ts=None, bucket="",
                                   detail=f"Account '{hit[0]['user'] or 'unknown'}' logged in from {ip} after "
                                          f"{len(fl)} failed attempts. Treat as possible account compromise."))

    for ip, wl in webs.items():
        hits = defaultdict(list)
        for e in wl:
            text = _decode(e["req"])
            for key, title, sev, tech, rx in WEB_PATTERNS:
                if rx.search(text):
                    hits[key].append(e)
            if e["ua"] and SCANNER_UA.search(e["ua"]):
                hits["scanner"].append(e)
        meta = {k: (t, s, te) for k, t, s, te, _ in WEB_PATTERNS}
        meta["scanner"] = ("Automated scanner / attack tool detected", "Medium", "active_scan")
        for key, evs in hits.items():
            title, sev, tech = meta[key]
            ok200 = sum(1 for e in evs if e["status"] == 200)
            first = next((e["ts"] for e in evs if e["ts"]), None)
            sample = _decode(evs[0]["req"])[:110].replace("\n", " ")
            tool = ""
            if key == "scanner":
                tool = f" Tool: {SCANNER_UA.search(evs[0]['ua']).group(1).lower()}."
            alerts.append(dict(ip=ip, title=title, severity=sev, technique=tech,
                               event_ts=first.isoformat() if first else None, bucket=_bucket(first),
                               detail=f"{len(evs)} request(s); {ok200} answered HTTP 200 (verify these). "
                                      f"Example: {sample}.{tool}"))
        errs = [e for e in wl if e["status"] in (400, 403, 404)]
        if len(errs) >= 15:
            first = next((e["ts"] for e in errs if e["ts"]), None)
            alerts.append(dict(ip=ip, title="Web scanning / directory enumeration",
                               severity="High" if len(errs) >= 50 else "Medium", technique="active_scan",
                               event_ts=first.isoformat() if first else None, bucket=_bucket(first),
                               detail=f"{len(errs)} requests ended in HTTP 400/403/404 – typical of content discovery."))
        lf = [e for e in wl if e["status"] in (401, 403) and LOGIN_PATH.search(e["req"])]
        if len(lf) >= 5:
            first = next((e["ts"] for e in lf if e["ts"]), None)
            alerts.append(dict(ip=ip, title="Web login brute force", severity="High" if len(lf) >= 20 else "Medium",
                               technique="brute_force", event_ts=first.isoformat() if first else None,
                               bucket=_bucket(first), detail=f"{len(lf)} rejected (401/403) requests against login/admin URLs."))
    return alerts


def analyze_text(text, fail_count=3, window=300):
    events, total, ignored = [], 0, 0
    year = datetime.now().year
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        total += 1
        ev = parse_line(line, n, year)
        if ev:
            events.append(ev)
        else:
            ignored += 1
    kinds = defaultdict(int)
    for e in events:
        kinds[e["kind"]] += 1
    per_ip = defaultdict(int)
    for e in events:
        per_ip[e["ip"]] += 1
    return {
        "alerts": detect(events, fail_count, window),
        "stats": {"lines": total, "understood": len(events), "ignored": ignored,
                  "failed_logins": kinds["fail"], "successful_logins": kinds["success"],
                  "web_requests": kinds["web"],
                  "top_ips": sorted(per_ip.items(), key=lambda x: -x[1])[:5]},
    }
