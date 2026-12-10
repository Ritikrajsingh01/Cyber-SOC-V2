"""SQLite storage: users, alerts (with case status), geo cache, monitors, audit log."""
import hashlib
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime

DB_PATH = None
SEV_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'analyst', created TEXT);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, dedupe_key TEXT UNIQUE, created TEXT, event_ts TEXT,
  module TEXT, kind TEXT DEFAULT 'attack', ip TEXT, title TEXT, severity TEXT,
  technique TEXT, detail TEXT, status TEXT DEFAULT 'Open', notes TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(ip);
CREATE TABLE IF NOT EXISTS geo(ip TEXT PRIMARY KEY, country TEXT, city TEXT, lat REAL, lon REAL, isp TEXT, fetched TEXT);
CREATE TABLE IF NOT EXISTS monitors(path TEXT PRIMARY KEY, from_start INTEGER DEFAULT 0, created TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, user TEXT, action TEXT, detail TEXT);
"""


def now():
    return datetime.now().isoformat(timespec="seconds")


def init(path):
    global DB_PATH
    DB_PATH = path
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with conn() as c:
        c.executescript(SCHEMA)


@contextmanager
def conn():
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    try:
        yield c
        c.commit()
    finally:
        c.close()


def add_alert(c, module, ip, title, severity, technique, detail, kind="attack",
              event_ts=None, bucket=""):
    """Insert an alert, or update an existing duplicate (same module/ip/title/bucket).
    Returns (alert_id, changed) where changed is True for a new alert or a severity escalation."""
    key = hashlib.sha1(f"{module}|{ip}|{title}|{bucket}".encode()).hexdigest()
    row = c.execute("SELECT id, severity FROM alerts WHERE dedupe_key=?", (key,)).fetchone()
    alert = dict(module=module, ip=ip, title=title, severity=severity, technique=technique,
                 detail=detail, kind=kind)
    if row:
        escalated = SEV_RANK[severity] > SEV_RANK[row["severity"]]
        c.execute("UPDATE alerts SET detail=?, severity=? WHERE id=?",
                  (detail, severity if escalated else row["severity"], row["id"]))
        if escalated and severity in ("High", "Critical"):
            _notify(alert)
        return row["id"], escalated
    cur = c.execute(
        "INSERT INTO alerts(dedupe_key,created,event_ts,module,kind,ip,title,severity,technique,detail)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        (key, now(), event_ts, module, kind, ip, title, severity, technique, detail))
    if severity in ("High", "Critical") and kind == "attack":
        _notify(alert)
    return cur.lastrowid, True


def _notify(alert):
    try:
        import notify
        notify.send(alert)
    except Exception:
        pass


def audit(user, action, detail=""):
    with conn() as c:
        c.execute("INSERT INTO audit(ts,user,action,detail) VALUES(?,?,?,?)",
                  (now(), user, action, detail[:500]))
