"""Threat intelligence: IP reputation (ip-api, optional AbuseIPDB, plus this SOC's own data)
and URL / phishing analysis (offline heuristics + optional SSRF-safe fetch)."""
import ipaddress
import os
import re
import socket
import urllib.parse

import requests

import db


def is_public(ip):
    a = ipaddress.ip_address(ip)
    return not (a.is_private or a.is_loopback or a.is_reserved or a.is_link_local or a.is_multicast or a.is_unspecified)


def geo_lookup(ip):
    """Return cached/fresh geo dict for a public IP or None."""
    with db.conn() as c:
        r = c.execute("SELECT * FROM geo WHERE ip=?", (ip,)).fetchone()
        if r:
            return dict(r)
    try:
        j = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon,isp,query", timeout=6).json()
    except Exception:
        return None
    if j.get("status") != "success":
        return None
    with db.conn() as c:
        c.execute("INSERT OR REPLACE INTO geo VALUES(?,?,?,?,?,?,?)",
                  (ip, j.get("country"), j.get("city"), j.get("lat"), j.get("lon"), j.get("isp"), db.now()))
    return {"ip": ip, "country": j.get("country"), "city": j.get("city"), "lat": j.get("lat"), "lon": j.get("lon"), "isp": j.get("isp")}


def geo_batch(ips):
    """Fill the geo cache for many IPs with one request (max 100)."""
    ips = [i for i in ips][:100]
    if not ips:
        return
    try:
        res = requests.post("http://ip-api.com/batch?fields=status,country,city,lat,lon,isp,query",
                            json=ips, timeout=8).json()
    except Exception:
        return
    with db.conn() as c:
        for j in res:
            if j.get("status") == "success":
                c.execute("INSERT OR REPLACE INTO geo VALUES(?,?,?,?,?,?,?)",
                          (j["query"], j.get("country"), j.get("city"), j.get("lat"), j.get("lon"), j.get("isp"), db.now()))


def check_ip(ip):
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise ValueError("That is not a valid IP address.")
    out = {"ip": ip, "public": is_public(ip), "geo": None, "abuse": None, "internal": None, "verdict": "", "notes": []}
    with db.conn() as c:
        rows = c.execute("SELECT module,title,severity,status FROM alerts WHERE ip=? AND kind='attack'", (ip,)).fetchall()
    out["internal"] = {"alerts": len(rows), "modules": sorted({r["module"] for r in rows}),
                       "worst": max((r["severity"] for r in rows),
                                    key=lambda s: db.SEV_RANK[s], default=None)}
    if not out["public"]:
        out["notes"].append("Private/reserved address: no public reputation data exists. Internal history is shown instead.")
    else:
        out["geo"] = geo_lookup(ip)
        key = os.environ.get("ABUSEIPDB_KEY")
        if key:
            try:
                d = requests.get("https://api.abuseipdb.com/api/v2/check", timeout=8,
                                 headers={"Key": key, "Accept": "application/json"},
                                 params={"ipAddress": ip, "maxAgeInDays": 90}).json()["data"]
                out["abuse"] = {"score": d["abuseConfidenceScore"], "reports": d["totalReports"], "usage": d.get("usageType")}
            except Exception:
                out["notes"].append("AbuseIPDB lookup failed.")
        else:
            out["notes"].append("Set the ABUSEIPDB_KEY environment variable to add AbuseIPDB reputation scores.")
        if out["geo"] is None:
            out["notes"].append("Geolocation lookup failed (offline or rate-limited).")
    if out["abuse"] and out["abuse"]["score"] >= 50 or out["internal"]["worst"] in ("High", "Critical"):
        out["verdict"] = "Malicious / high risk"
    elif out["internal"]["alerts"] or (out["abuse"] and out["abuse"]["score"] >= 10):
        out["verdict"] = "Suspicious"
    else:
        out["verdict"] = "No known bad activity"
    return out


# ------------------------------------------------------------------ URLs
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}
BAD_TLDS = {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "country", "kim", "work", "support", "rest", "loan"}
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "confirm", "banking", "wallet", "password",
            "paypal", "apple-id", "microsoft", "support", "billing", "suspend", "unlock", "otp"]


def analyze_url(url):
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    p = urllib.parse.urlparse(url)
    host = (p.hostname or "").lower()
    if not host:
        raise ValueError("Invalid URL.")
    score, reasons = 0, []

    def add(n, why):
        nonlocal score
        score += n
        reasons.append(why)

    try:
        ipaddress.ip_address(host)
        add(30, "Host is a raw IP address instead of a domain name.")
    except ValueError:
        pass
    if p.scheme != "https":
        add(10, "Not using HTTPS.")
    if "@" in p.netloc:
        add(25, "Contains '@' – the real host is hidden after it.")
    if host.startswith("xn--") or ".xn--" in host:
        add(25, "Punycode domain – may imitate another site with look-alike characters.")
    if host in SHORTENERS:
        add(15, "URL shortener hides the final destination.")
    tld = host.rsplit(".", 1)[-1]
    if tld in BAD_TLDS:
        add(15, f"TLD '.{tld}' is frequently abused.")
    if host.count(".") >= 4:
        add(15, "Very many subdomain levels.")
    if host.count("-") >= 3:
        add(10, "Many hyphens in the domain.")
    if len(url) > 100:
        add(10, "Unusually long URL.")
    kws = [k for k in KEYWORDS if k in (host + p.path).lower()]
    if kws:
        add(min(25, 8 * len(kws)), "Credential-bait words: " + ", ".join(kws[:5]) + ".")
    if p.port and p.port not in (80, 443):
        add(10, f"Non-standard port {p.port}.")
    if re.search(r"%[0-9a-f]{2}.*%[0-9a-f]{2}.*%[0-9a-f]{2}", url, re.I):
        add(10, "Heavy percent-encoding.")
    score = min(100, score)
    verdict = "Likely phishing / malicious" if score >= 50 else "Suspicious" if score >= 25 else "Looks normal"
    return {"url": url, "host": host, "score": score, "verdict": verdict, "reasons": reasons or ["No suspicious traits found."]}


def fetch_url(url):
    """Fetch headers/title of a public URL (SSRF-safe: only public IPs, no redirects, size-capped)."""
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Only http/https URLs can be fetched.")
    try:
        ips = {i[4][0] for i in socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80))}
    except OSError:
        raise ValueError("Domain does not resolve.")
    if not ips or any(not is_public(i) for i in ips):
        raise ValueError("Refusing to fetch private/internal addresses.")
    try:
        r = requests.get(url, timeout=6, allow_redirects=False, stream=True,
                         headers={"User-Agent": "Cyber-SOC-URLCheck/2.0"})
    except requests.RequestException as ex:
        raise ValueError(f"Could not reach the URL: {type(ex).__name__}")
    body = r.raw.read(200000, decode_content=True).decode("utf-8", "replace")
    t = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
    return {"status": r.status_code, "server": r.headers.get("Server", "n/a"),
            "redirect": r.headers.get("Location"), "title": (t.group(1).strip()[:120] if t else "n/a"),
            "links": len(re.findall(r"(?i)<a\s", body)), "forms": len(re.findall(r"(?i)<form", body)),
            "password_field": bool(re.search(r"(?i)type=[\"']?password", body))}
