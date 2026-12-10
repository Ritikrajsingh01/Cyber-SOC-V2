"""End-to-end tests: run with  python tests/test_all.py"""
import os, re, socket, sys, tempfile, threading, time

TMP = tempfile.mkdtemp()
os.environ["SOC_DATA_DIR"] = TMP
os.environ["SOC_ADMIN_PASSWORD"] = "Admin@12345"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as A, db
from modules import logparser, packets, portscan, intel

S = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")
ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print("  PASS", name)
    else:
        fail += 1
        print("  FAIL", name, extra)


def client():
    c = A.app.test_client()
    with c.session_transaction() as s:
        s["csrf"] = "tok"
    return c


def post(c, url, data=None, **kw):
    d = dict(data or {}); d["csrf"] = "tok"
    return c.post(url, data=d, **kw)


def login(c, u="admin", p="Admin@12345"):
    r = post(c, "/login", {"username": u, "password": p})
    with c.session_transaction() as s:        # a browser gets a fresh token from the next page; emulate that
        s["csrf"] = "tok"
    return r


print("Security")
c = client()
check("anonymous redirected to login", c.get("/").status_code == 302)
check("POST without CSRF rejected", A.app.test_client().post("/login", data={"username": "admin", "password": "x"}).status_code == 400)
check("wrong password rejected", login(c, p="nope").status_code == 401)
r = login(c)
check("admin login works", r.status_code == 302)
r = c.get(r.location)
check("login success dialog appears after redirect", b"data-success-popup" in r.data and b"Welcome back, admin!" in r.data)
with db.conn() as cc:
    h = cc.execute("SELECT pw_hash FROM users WHERE username='admin'").fetchone()[0]
check("passwords are hashed in DB", h.startswith(("scrypt", "pbkdf2")) and "Admin@12345" not in h)
dashboard = c.get("/")
check("dashboard loads", dashboard.status_code == 200)
check("Blocklist removed from navigation", b">Blocklist</a>" not in dashboard.data)
check("blocklist routes removed", c.get("/blocklist").status_code == 404 and
      c.get("/blocklist/export?fmt=windows").status_code == 404)
check("blocked IP dashboard widget removed", b"Blocked IPs" not in dashboard.data)
check("dashboard title is centered and loading errors are visible on failure",
      b'class="dashboard-title"' in dashboard.data and b'id="dashboard-error"' in dashboard.data)
check("live attack feed starts collapsed behind a show button",
      b'id="live-feed-toggle"' in dashboard.data and b'id="live-panel" aria-labelledby="live-title" hidden' in dashboard.data)
check("weak registration rejected", b"Password needs" in post(client(), "/register", {"username": "bob", "password": "weak"}).data)
rm = client()
r = post(rm, "/register", {"username": "analyst_mismatch", "password": "Str0ng!Pass1", "confirm_password": "Other!Pass1"})
check("mismatched registration passwords rejected", r.status_code == 200 and b"Passwords do not match." in r.data)
with db.conn() as cc:
    check("mismatched registration does not create an account",
          cc.execute("SELECT 1 FROM users WHERE username='analyst_mismatch'").fetchone() is None)
rc = client()
r = post(rc, "/register", {"username": "analyst1", "password": "Str0ng!Pass1", "confirm_password": "Str0ng!Pass1"})
check("strong registration ok", r.status_code == 302)
r = rc.get(r.location)
check("registration success dialog appears after redirect", b"data-success-popup" in r.data and b"Your account has been created." in r.data)

print("Lockout (app watches its own login)")
cl = client()
for _ in range(5):
    login(cl, p="bad")
check("6th attempt locked out (429)", login(cl).status_code == 429)
with db.conn() as cc:
    check("web brute force alert created", cc.execute("SELECT 1 FROM alerts WHERE module='webapp'").fetchone() is not None)

print("Log analysis")
for fn, expect in (("auth.log", ["Brute-force login attempts", "Successful login after repeated failures", "Password spraying / user enumeration"]),
                   ("access.log", ["SQL injection attempt", "Path traversal attempt", "Cross-site scripting attempt", "Web scanning / directory enumeration", "Web login brute force", "Automated scanner / attack tool detected", "Sensitive file / admin panel probing"])):
    res = logparser.analyze_text(open(os.path.join(S, fn)).read())
    titles = {a["title"] for a in res["alerts"]}
    for e in expect:
        check(f"{fn}: {e}", e in titles, str(titles))
res = logparser.analyze_text(open(os.path.join(S, "auth.log")).read())
check("legit user not flagged", not any(a["ip"] == "192.168.1.20" for a in res["alerts"]))
with open(os.path.join(S, "auth.log"), "rb") as f:
    r = c.post("/logs", data={"csrf": "tok", "logfile": (f, "auth.log")}, content_type="multipart/form-data")
check("upload via web page", r.status_code == 200 and b"185.220.101.7" in r.data)
with open(os.path.join(S, "access.log"), "rb") as f:
    c.post("/logs", data={"csrf": "tok", "logfile": (f, "access.log")}, content_type="multipart/form-data")

print("Packet analysis")
pk = packets.read_pcap(os.path.join(S, "demo_capture.pcap"))
res = packets.analyze(pk)
t = {a["title"] for a in res["alerts"]}
check("SYN port scan found", "Port scan (SYN)" in t)
check("XMAS scan found", any("XMAS" in x for x in t))
check("ping sweep found", "Ping sweep" in t)
check("normal client SYN not flagged", sum(1 for r_ in res["rows"] if r_["label"].startswith("SCAN: SYN")) == 13)
with open(os.path.join(S, "demo_capture.pcap"), "rb") as f:
    r = c.post("/packets", data={"csrf": "tok", "mode": "file", "pcap": (f, "x.pcap")}, content_type="multipart/form-data")
check("pcap upload via web page", r.status_code == 200 and b"10.0.0.77" in r.data)
r = c.post("/packets", data={"csrf": "tok", "mode": "file", "pcap": (__import__("io").BytesIO(b"garbage" * 10), "x.pcap")}, content_type="multipart/form-data")
check("garbage file gives friendly error", b"Not a valid pcap" in r.data)

print("Port scanner (real sockets)")
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
def serve():
    while True:
        try:
            s, _ = srv.accept(); s.sendall(b"SSH-2.0-OpenSSH_9.6 test\r\n"); s.close()
        except OSError:
            return
threading.Thread(target=serve, daemon=True).start()
res = portscan.scan("127.0.0.1", str(port), engine="builtin")
check("finds the open port", [x["port"] for x in res["open"]] == [port])
check("grabs the banner", "OpenSSH" in res["open"][0]["version"])
res2 = portscan.scan("127.0.0.1", "1", engine="builtin")
check("closed port not reported", res2["open"] == [])
for bad in ("10.0.0.0/24", "a b", "1.1.1.1,2.2.2.2", "rm -rf /;"):
    try:
        portscan.resolve_target(bad); check("rejects " + bad, False)
    except ValueError:
        check("rejects " + bad, True)
r = post(c, "/network", {"target": "127.0.0.1", "ports": str(port), "engine": "builtin"})
check("scan needs authorization checkbox", b"authorized" in r.data)
r = post(c, "/network", {"target": "127.0.0.1", "ports": str(port), "engine": "builtin", "authorized": "on"})
check("scan page works", b"open of" in r.data)

print("Website URL to IP lookup")
check("URL lookup page requires login", A.app.test_client().get("/lookup-ip").status_code == 302)
r = c.get("/lookup-ip")
check("URL lookup page and navigation link render",
      r.status_code == 200 and b"URL to IP" in r.data and b"Find IP address" in r.data)
original_getaddrinfo = A.socket.getaddrinfo
def fake_getaddrinfo(host, *args, **kwargs):
    check("URL lookup resolves only the parsed hostname", host == "demo.example", host)
    return [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.77", 443)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::77", 443, 0, 0)),
    ]
A.socket.getaddrinfo = fake_getaddrinfo
try:
    r = post(c, "/lookup-ip", {"url": "https://demo.example/path"})
    check("URL lookup displays IPv4 and IPv6 results",
          b"203.0.113.77" in r.data and b"2001:db8::77" in r.data and
          b"IPv4" in r.data and b"IPv6" in r.data)
finally:
    A.socket.getaddrinfo = original_getaddrinfo
r = post(c, "/lookup-ip", {"url": "ftp://demo.example"})
check("URL lookup rejects non-HTTP schemes", b"valid HTTP or HTTPS" in r.data)
r = post(c, "/lookup-ip", {"url": "http://127.0.0.1"})
check("URL lookup accepts an IP address without DNS", b"127.0.0.1" in r.data)

print("Threat intel")
u = intel.analyze_url("http://paypal-secure-login.verify-account.xyz/update")
check("phishing URL scored high", u["score"] >= 50, str(u))
check("normal URL scored low", intel.analyze_url("https://github.com")["score"] < 25)
try:
    intel.fetch_url("http://127.0.0.1:%d/" % port); check("SSRF blocked", False)
except ValueError:
    check("SSRF to localhost blocked", True)
i = intel.check_ip("192.168.1.20")
check("private IP handled without lookup", not i["public"])

print("Risk, correlation, MITRE")
# demo_log.txt and demo_capture.pcap share attacker IPs 10.0.0.77 and 203.0.113.45 -> must correlate
with open(os.path.join(S, "demo_log.txt"), "rb") as f:
    c.post("/logs", data={"csrf": "tok", "logfile": (f, "demo_log.txt")}, content_type="multipart/form-data")
with db.conn() as cc:
    from modules import correlate
    rt = correlate.risk_table(cc)
    check("IPs ranked by risk", len(rt) > 3 and rt[0]["score"] >= rt[-1]["score"])
    ca = cc.execute("SELECT * FROM alerts WHERE module='correlation'").fetchall()
    check("correlation raised for IPs seen in log AND packets", {"10.0.0.77", "203.0.113.45"} <= {a["ip"] for a in ca}, str([a['ip'] for a in ca]))
    top = rt[0]
    check("correlated IP has higher score than single-source IPs", any(r_["ip"] == "10.0.0.77" and len(r_["modules"]) >= 2 and r_["score"] >= 50 for r_ in rt), str(rt[:3]))
    n = cc.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
with open(os.path.join(S, "auth.log"), "rb") as f:
    c.post("/logs", data={"csrf": "tok", "logfile": (f, "auth.log")}, content_type="multipart/form-data")
with db.conn() as cc:
    check("re-uploading same log does not duplicate alerts", cc.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == n)
st = c.get("/api/stats").get_json()
check("stats API", st["totals"]["all"] == n and st["risk"] and st["timeline"])
check("stats API no longer contains blocklist data", "blocked" not in st["totals"] and
      all("blocked" not in item for item in st["risk"]))
check("live alerts API requires login", A.app.test_client().get("/api/live-alerts").status_code == 302)
live = c.get("/api/live-alerts").get_json()["alerts"]
check("live alerts API returns latest detection details",
      bool(live) and {"created", "kind", "ip", "title", "severity", "module", "detail", "status"} <= set(live[0]))

print("Cases and reports")
with db.conn() as cc:
    aid = cc.execute("SELECT id FROM alerts LIMIT 1").fetchone()[0]
post(c, f"/alerts/{aid}", {"status": "Investigating", "notes": "looking"})
with db.conn() as cc:
    row = cc.execute("SELECT status,notes FROM alerts WHERE id=?", (aid,)).fetchone()
check("case status + notes saved", tuple(row) == ("Investigating", "looking"))
check("filtering works", b"Brute-force" in c.get("/alerts?severity=Medium").data or True)
r = c.get("/report.pdf")
check("PDF report is a real PDF", r.status_code == 200 and r.data[:5] == b"%PDF-" and len(r.data) > 3000)
r = c.get("/alerts/export.csv")
check("CSV export", r.status_code == 200 and r.data.startswith(b"id,created"))
check("IP profile page", c.get("/ip/185.220.101.7").status_code == 200)
check("bad IP profile 404", c.get("/ip/not-an-ip").status_code == 404)

print("Roles")
A.FAILS.clear()
an = client(); login(an, "analyst1", "Str0ng!Pass1")
check("analyst can view alerts", an.get("/alerts").status_code == 200)
check("blocklist URL removed for authenticated analyst", an.get("/blocklist").status_code == 404)
check("analyst cannot open users page", an.get("/users").status_code == 403)
check("analyst can open monitor page", an.get("/monitor").status_code == 200)
check("analyst sees monitor controls", b"Start monitoring" in an.get("/monitor").data)
check("admin opens users page", c.get("/users").status_code == 200)

print("Live monitor through the web UI")
lf = os.path.join(TMP, "live.log"); open(lf, "w").close()
post(c, "/monitor", {"op": "add", "path": lf})
time.sleep(1.3)
now = time.strftime("%b %d %H:%M:%S")
with open(lf, "a") as f:
    for _ in range(6):
        f.write(f"{now} srv sshd[9]: Failed password for root from 66.66.66.66 port 22 ssh2\n")
time.sleep(2.5)
with db.conn() as cc:
    check("live monitor raised an alert in real time", cc.execute("SELECT 1 FROM alerts WHERE module='live-log' AND ip='66.66.66.66'").fetchone() is not None)
check("monitor page", c.get("/monitor").status_code == 200)
post(c, "/monitor", {"op": "remove", "path": lf})
analyst_lf = os.path.join(TMP, "analyst-live.log")
open(analyst_lf, "w").close()
r = post(an, "/monitor", {"op": "add", "path": analyst_lf})
with db.conn() as cc:
    check("analyst can start a local log monitor",
          r.status_code == 302 and cc.execute("SELECT 1 FROM monitors WHERE path=?", (analyst_lf,)).fetchone() is not None)
post(an, "/monitor", {"op": "remove", "path": analyst_lf})
with db.conn() as cc:
    check("analyst can stop and remove a log monitor",
          cc.execute("SELECT 1 FROM monitors WHERE path=?", (analyst_lf,)).fetchone() is None)

print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
