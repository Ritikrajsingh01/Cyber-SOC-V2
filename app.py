"""Cyber-SOC v2 - a small but real SIEM-style dashboard.

Run:  python app.py      (then open http://127.0.0.1:5000)
"""
import ipaddress
import os
import re
import secrets
import socket
import time
from collections import deque, defaultdict
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urlsplit

from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import db
import mitre
from modules import correlate, intel, logparser, monitor, packets, portscan, report

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("SOC_DATA_DIR", os.path.join(BASE, "data"))
os.makedirs(os.path.join(DATA, "uploads"), exist_ok=True)
db.init(os.path.join(DATA, "soc.db"))

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=64 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=timedelta(hours=8))


def _secret():
    if os.environ.get("SOC_SECRET_KEY"):
        return os.environ["SOC_SECRET_KEY"]
    p = os.path.join(DATA, "secret.key")
    if not os.path.exists(p):
        with open(p, "w") as f:
            f.write(secrets.token_hex(32))
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    return open(p).read().strip()


app.secret_key = _secret()
ALLOW_REGISTER = os.environ.get("SOC_ALLOW_REGISTER", "1") != "0"
STATUSES = ["Open", "Investigating", "Closed", "False Positive"]
SEVERITIES = ["Critical", "High", "Medium", "Low"]


def bootstrap_admin():
    with db.conn() as c:
        if c.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return
        pw = os.environ.get("SOC_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        c.execute("INSERT INTO users(username,pw_hash,role,created) VALUES('admin',?,?,?)",
                  (generate_password_hash(pw), "admin", db.now()))
    if not os.environ.get("SOC_ADMIN_PASSWORD"):
        print("\n" + "=" * 60 + f"\n First run: admin account created\n   username: admin\n   password: {pw}\n"
              " (change it from the Users page; shown only once)\n" + "=" * 60 + "\n")


bootstrap_admin()


# ---------------------------------------------------------------- helpers / security
def ip_of(req=None):
    return (req or request).remote_addr or "0.0.0.0"


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if "user" not in session:
            return redirect(url_for("login", next=request.path))
        return f(*a, **k)
    return w


def admin_required(f):
    @wraps(f)
    def w(*a, **k):
        if session.get("role") != "admin":
            abort(403)
        return f(*a, **k)
    return w


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals.update(csrf_token=csrf_token, mitre_label=mitre.label, SEVERITIES=SEVERITIES, STATUSES=STATUSES)
app.jinja_env.filters["tech"] = mitre.label


@app.before_request
def guard():
    if request.method == "POST":
        tok = request.form.get("csrf") or request.headers.get("X-CSRF")
        if not tok or not secrets.compare_digest(tok, session.get("csrf", "")):
            abort(400, "Invalid or missing CSRF token. Reload the page and try again.")


@app.after_request
def headers(r):
    r.headers.setdefault("X-Content-Type-Options", "nosniff")
    r.headers.setdefault("X-Frame-Options", "DENY")
    r.headers.setdefault("Referrer-Policy", "same-origin")
    return r


@app.errorhandler(403)
def e403(e):
    return render_template("error.html", code=403, msg="Access denied."), 403


@app.errorhandler(400)
def e400(e):
    return render_template("error.html", code=400, msg=getattr(e, "description", "Bad request.")), 400


@app.errorhandler(413)
def e413(e):
    return render_template("error.html", code=413, msg="File too large (max 64 MB)."), 413


def save_alerts(c, module, alerts):
    new = 0
    for a in alerts:
        _, changed = db.add_alert(c, module, a["ip"], a["title"], a["severity"], a["technique"], a["detail"],
                                  kind=a.get("kind", "attack"), event_ts=a.get("event_ts"), bucket=a.get("bucket", ""))
        new += 1 if changed else 0
    correlate.correlate(c)
    return new


def audit(action, detail=""):
    db.audit(session.get("user", "-"), action, detail)


def strong(pw):
    return len(pw) >= 8 and re.search(r"[A-Z]", pw) and re.search(r"[a-z]", pw) and \
        re.search(r"\d", pw) and re.search(r"[^A-Za-z0-9]", pw)


# ---------------------------------------------------------------- auth
FAILS = defaultdict(deque)
LOCK_AFTER, LOCK_SECS = 5, 300


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip, now = ip_of(), time.time()
        q = FAILS[ip]
        while q and now - q[0] > LOCK_SECS:
            q.popleft()
        if len(q) >= LOCK_AFTER:
            flash(f"Too many failed attempts. Try again in {int(LOCK_SECS - (now - q[0]))} seconds.", "error")
            return render_template("login.html"), 429
        u = request.form.get("username", "").strip()
        with db.conn() as c:
            row = c.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if row and check_password_hash(row["pw_hash"], request.form.get("password", "")):
            session.clear()
            session.permanent = True
            session.update(user=row["username"], role=row["role"])
            audit("login")
            flash(f"Welcome back, {row['username']}! You are now signed in.", "auth-success")
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
        q.append(now)
        if len(q) >= LOCK_AFTER:                      # the SOC watches its own front door
            with db.conn() as c:
                db.add_alert(c, "webapp", ip, "Web login brute force", "Medium", "brute_force",
                             f"{len(q)} failed logins against this dashboard within {LOCK_SECS // 60} minutes "
                             f"(last username tried: {u[:30]!r}). Source is now locked out.",
                             bucket=datetime.now().strftime("%Y%m%d%H"))
                correlate.correlate(c)
        flash("Invalid username or password.", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if not ALLOW_REGISTER:
        abort(403)
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p, confirm = request.form.get("password", ""), request.form.get("confirm_password", "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", u):
            flash("Username: 3-32 letters, digits, _ . -", "error")
        elif not strong(p):
            flash("Password needs 8+ characters with upper, lower, digit and special character.", "error")
        elif p != confirm:
            flash("Passwords do not match.", "error")
        else:
            try:
                with db.conn() as c:
                    c.execute("INSERT INTO users(username,pw_hash,role,created) VALUES(?,?,?,?)",
                              (u, generate_password_hash(p), "analyst", db.now()))
                flash("Your account has been created. You can now sign in.", "auth-success")
                return redirect(url_for("login"))
            except Exception:
                flash("That username is taken.", "error")
    return render_template("register.html")


@app.route("/logout", methods=["POST"])
def logout():
    audit("logout")
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- dashboard
@app.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/live-alerts")
@login_required
def api_live_alerts():
    with db.conn() as c:
        alerts = [dict(r) for r in c.execute(
            "SELECT id,created,module,kind,ip,title,severity,technique,detail,status "
            "FROM alerts ORDER BY id DESC LIMIT 10")]
    return jsonify(alerts=alerts)


@app.route("/api/stats")
@login_required
def api_stats():
    with db.conn() as c:
        active = "status NOT IN ('Closed','False Positive')"
        sev = {r[0]: r[1] for r in c.execute(f"SELECT severity,COUNT(*) FROM alerts WHERE {active} GROUP BY severity")}
        mod = {r[0]: r[1] for r in c.execute(f"SELECT module,COUNT(*) FROM alerts WHERE {active} GROUP BY module")}
        tac = defaultdict(int)
        for r in c.execute(f"SELECT technique,COUNT(*) FROM alerts WHERE {active} GROUP BY technique"):
            tac[mitre.tactic(r[0])] += r[1]
        since = (datetime.now() - timedelta(days=13)).strftime("%Y-%m-%d")
        days = {r[0]: r[1] for r in c.execute(
            "SELECT substr(COALESCE(event_ts,created),1,10) d, COUNT(*) FROM alerts WHERE d>=? GROUP BY d", (since,))}
        timeline = []
        for i in range(13, -1, -1):
            d = (datetime.now() - timedelta(days=i)).strftime("%Y-%m-%d")
            timeline.append({"day": d[5:], "n": days.get(d, 0)})
        risk = correlate.risk_table(c, 10)
        recent = [dict(r) for r in c.execute(
            "SELECT id,created,ip,title,severity,module,status FROM alerts ORDER BY id DESC LIMIT 8")]
        totals = {"open": c.execute("SELECT COUNT(*) FROM alerts WHERE status='Open'").fetchone()[0],
                  "all": c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
                  "monitors": sum(1 for m in monitor.status() if m["running"])}
    return jsonify(severity=sev, modules=mod, tactics=dict(tac), timeline=timeline, risk=risk,
                   recent=recent, totals=totals)


@app.route("/api/geo", methods=["GET", "POST"])
@login_required
def api_geo():
    with db.conn() as c:
        ips = [r["ip"] for r in correlate.risk_table(c, 40)]
    pub = [i for i in ips if intel.is_public(i)]
    if request.method == "POST":
        with db.conn() as c:
            have = {r[0] for r in c.execute("SELECT ip FROM geo")}
        intel.geo_batch([i for i in pub if i not in have])
    with db.conn() as c:
        rows = []
        for r in correlate.risk_table(c, 40):
            g = c.execute("SELECT * FROM geo WHERE ip=?", (r["ip"],)).fetchone()
            if g and g["lat"] is not None:
                rows.append({"ip": r["ip"], "score": r["score"], "level": r["level"],
                             "place": ", ".join(x for x in (g["city"], g["country"]) if x), "lat": g["lat"], "lon": g["lon"]})
    return jsonify(markers=rows, private_only=bool(ips) and not pub)


# ---------------------------------------------------------------- analysis pages
def _int(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(request.form.get(name, default))))
    except ValueError:
        return default


@app.route("/logs", methods=["GET", "POST"])
@login_required
def logs():
    result = None
    if request.method == "POST":
        f, text = request.files.get("logfile"), request.form.get("pasted", "")
        if f and f.filename:
            text = f.read().decode("utf-8", errors="replace")
        if not text.strip():
            flash("Upload a log file or paste log lines.", "error")
        else:
            res = logparser.analyze_text(text, _int("fail_count", 3, 2, 100), _int("window", 5, 1, 1440) * 60)
            with db.conn() as c:
                res["new"] = save_alerts(c, "log", res["alerts"])
            audit("log-analysis", f"{res['stats']['lines']} lines, {len(res['alerts'])} alerts")
            result = res
    return render_template("logs.html", result=result)


def resolve_url_ips(value):
    value = (value or "").strip()
    if not value or len(value) > 2048:
        raise ValueError("Enter a website URL or domain name (up to 2048 characters).")

    scheme = re.match(r"^([a-z][a-z0-9+.-]*)://", value, re.I)
    if scheme and scheme.group(1).lower() not in ("http", "https"):
        raise ValueError("Enter a valid HTTP or HTTPS website URL.")
    candidate = value if scheme else "https://" + value
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
        parsed.port
    except ValueError as ex:
        raise ValueError("Enter a valid website URL or domain name.") from ex

    if parsed.scheme.lower() not in ("http", "https") or not host or parsed.username or parsed.password:
        raise ValueError("Enter a valid HTTP or HTTPS website URL without user information.")

    try:
        address = ipaddress.ip_address(host)
        return host, [address.compressed]
    except ValueError:
        pass

    try:
        hostname = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as ex:
        raise ValueError("The website name is not valid.") from ex
    labels = hostname.split(".")
    if (len(hostname) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise ValueError("Enter a valid website domain name.")

    try:
        records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as ex:
        raise ValueError(f"Could not resolve {hostname}: {ex.strerror or 'DNS lookup failed.'}") from ex

    addresses = set()
    for record in records:
        try:
            addresses.add(ipaddress.ip_address(record[4][0]).compressed)
        except ValueError:
            continue
    if not addresses:
        raise ValueError(f"No IP addresses were returned for {hostname}.")

    ordered = sorted(addresses, key=lambda item: (
        ipaddress.ip_address(item).version, int(ipaddress.ip_address(item))))
    return hostname, ordered


@app.route("/lookup-ip", methods=["GET", "POST"])
@login_required
def ip_lookup():
    result = None
    error = None
    if request.method == "POST":
        try:
            host, addresses = resolve_url_ips(request.form.get("url", ""))
            result = {
                "host": host,
                "addresses": [
                    {"address": address, "version": ipaddress.ip_address(address).version}
                    for address in addresses
                ],
            }
        except ValueError as ex:
            error = str(ex)
    return render_template("ip_lookup.html", result=result, error=error)


@app.route("/network", methods=["GET", "POST"])
@login_required
def network():
    result = None
    if request.method == "POST":
        if not request.form.get("authorized"):
            flash("You must confirm you are authorized to scan this target.", "error")
        else:
            try:
                result = portscan.scan(request.form.get("target"), request.form.get("ports", "common"),
                                       versions=bool(request.form.get("versions")),
                                       engine=request.form.get("engine", "auto"))
                with db.conn() as c:
                    result["new"] = save_alerts(c, "scan", result["alerts"])
                audit("port-scan", f"{result['ip']} ports={request.form.get('ports')} open={len(result['open'])}")
            except ValueError as ex:
                flash(str(ex), "error")
    return render_template("network.html", result=result)


@app.route("/packets", methods=["GET", "POST"])
@login_required
def packets_page():
    result = None
    if request.method == "POST":
        try:
            if request.form.get("mode") == "live":
                pk = packets.sniff_live(request.form.get("live_target") or None, _int("count", 200, 10, 2000), _int("timeout", 20, 5, 120))
            else:
                f = request.files.get("pcap")
                if not f or not f.filename:
                    raise ValueError("Choose a .pcap file.")
                tmp = os.path.join(DATA, "uploads", secrets.token_hex(8) + ".pcap")
                f.save(tmp)
                try:
                    pk = packets.read_pcap(tmp)
                finally:
                    os.remove(tmp)
            if not pk:
                raise ValueError("No IPv4 packets found in the capture.")
            result = packets.analyze(pk)
            with db.conn() as c:
                result["new"] = save_alerts(c, "packet", result["alerts"])
            audit("packet-analysis", f"{len(pk)} packets, {len(result['alerts'])} alerts")
        except (ValueError, RuntimeError) as ex:
            flash(str(ex), "error")
    return render_template("packets.html", result=result)


@app.route("/intel", methods=["GET", "POST"])
@login_required
def intel_page():
    r_ip = r_url = None
    ip_in = request.values.get("ip", "")
    if request.method == "POST" or ip_in:
        try:
            if request.form.get("action") == "url":
                r_url = intel.analyze_url(request.form.get("url", ""))
                if request.form.get("fetch"):
                    try:
                        r_url["fetched"] = intel.fetch_url(r_url["url"])
                    except ValueError as ex:
                        r_url["fetch_error"] = str(ex)
                audit("url-check", r_url["host"])
            elif ip_in:
                r_ip = intel.check_ip(ip_in)
                audit("ip-check", r_ip["ip"])
        except ValueError as ex:
            flash(str(ex), "error")
    return render_template("intel.html", r_ip=r_ip, r_url=r_url, ip_in=ip_in)


# ---------------------------------------------------------------- alerts / cases / reports
def _alert_query():
    where, args = ["1=1"], []
    for col, key in (("severity", "severity"), ("status", "status"), ("module", "module"), ("kind", "kind")):
        v = request.args.get(key)
        if v:
            where.append(f"{col}=?")
            args.append(v)
    if request.args.get("ip"):
        where.append("ip LIKE ?")
        args.append(request.args["ip"].strip() + "%")
    return " AND ".join(where), args


@app.route("/alerts")
@login_required
def alerts():
    w, a = _alert_query()
    with db.conn() as c:
        rows = c.execute(f"SELECT * FROM alerts WHERE {w} ORDER BY id DESC LIMIT 300", a).fetchall()
        modules = [r[0] for r in c.execute("SELECT DISTINCT module FROM alerts")]
    return render_template("alerts.html", rows=rows, modules=modules, f=request.args)


@app.route("/alerts/<int:aid>", methods=["POST"])
@login_required
def alert_update(aid):
    st, notes = request.form.get("status"), request.form.get("notes", "")[:2000]
    if st not in STATUSES:
        abort(400)
    with db.conn() as c:
        c.execute("UPDATE alerts SET status=?, notes=? WHERE id=?", (st, notes, aid))
    audit("alert-update", f"#{aid} -> {st}")
    return redirect(request.form.get("back") if (request.form.get("back") or "").startswith("/") else url_for("alerts"))


@app.route("/alerts/export.csv")
@login_required
def alerts_csv():
    w, a = _alert_query()
    with db.conn() as c:
        rows = c.execute(f"SELECT * FROM alerts WHERE {w} ORDER BY id DESC", a).fetchall()
    return Response(report.alerts_csv(rows), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=cyber-soc-alerts.csv"})


@app.route("/report.pdf")
@login_required
def report_pdf():
    with db.conn() as c:
        rows = c.execute("SELECT * FROM alerts WHERE status NOT IN ('False Positive') "
                         "ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, id DESC LIMIT 200").fetchall()
        risk = correlate.risk_table(c)
    audit("report-pdf")
    return Response(report.incident_pdf(rows, risk, session["user"]), mimetype="application/pdf",
                    headers={"Content-Disposition": "attachment; filename=cyber-soc-incident-report.pdf"})


@app.route("/ip/<ip>")
@login_required
def ip_profile(ip):
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        abort(404)
    with db.conn() as c:
        rows = c.execute("SELECT * FROM alerts WHERE ip=? ORDER BY id DESC", (ip,)).fetchall()
        risk = next((r for r in correlate.risk_table(c) if r["ip"] == ip), None)
        geo = c.execute("SELECT * FROM geo WHERE ip=?", (ip,)).fetchone()
    return render_template("ip.html", ip=ip, rows=rows, risk=risk, geo=geo)


# ---------------------------------------------------------------- live monitor
@app.route("/monitor", methods=["GET", "POST"])
@login_required
def monitor_page():
    if request.method == "POST":
        if session.get("role") not in ("admin", "analyst"):
            abort(403)
        path = request.form.get("path", "").strip()
        if request.form.get("op") == "add":
            if not os.path.isfile(path):
                flash("File not found on this machine.", "error")
            elif not os.access(path, os.R_OK):
                flash("File is not readable by this process (try running with sufficient permissions).", "error")
            else:
                with db.conn() as c:
                    c.execute("INSERT OR REPLACE INTO monitors VALUES(?,?,?)",
                              (path, 1 if request.form.get("from_start") else 0, db.now()))
                monitor.start(path, bool(request.form.get("from_start")))
                audit("monitor-start", path)
        elif request.form.get("op") == "remove":
            monitor.stop(path)
            with db.conn() as c:
                c.execute("DELETE FROM monitors WHERE path=?", (path,))
            audit("monitor-stop", path)
        return redirect(url_for("monitor_page"))
    return render_template("monitor.html", mons=monitor.status())


# ---------------------------------------------------------------- users / audit
@app.route("/users", methods=["GET", "POST"])
@login_required
@admin_required
def users():
    if request.method == "POST":
        uid, op = request.form.get("id", type=int), request.form.get("op")
        with db.conn() as c:
            row = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not row or row["username"] == session["user"]:
                flash("You cannot change your own account here.", "error")
            elif op == "delete":
                c.execute("DELETE FROM users WHERE id=?", (uid,))
            elif op in ("admin", "analyst"):
                c.execute("UPDATE users SET role=? WHERE id=?", (op, uid))
        return redirect(url_for("users"))
    with db.conn() as c:
        rows = c.execute("SELECT id,username,role,created FROM users ORDER BY id").fetchall()
        logs_ = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 40").fetchall()
    return render_template("users.html", rows=rows, audit=logs_)


@app.route("/password", methods=["GET", "POST"])
@login_required
def password():
    if request.method == "POST":
        with db.conn() as c:
            row = c.execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
            new = request.form.get("new", "")
            if not check_password_hash(row["pw_hash"], request.form.get("old", "")):
                flash("Current password is wrong.", "error")
            elif not strong(new):
                flash("New password needs 8+ characters with upper, lower, digit and special character.", "error")
            else:
                c.execute("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(new), row["id"]))
                audit("password-change")
                flash("Password changed.", "ok")
    return render_template("password.html")


if __name__ == "__main__":
    monitor.restore()
    app.run(host=os.environ.get("SOC_HOST", "127.0.0.1"), port=int(os.environ.get("SOC_PORT", "5000")),
            debug=os.environ.get("SOC_DEBUG") == "1")
