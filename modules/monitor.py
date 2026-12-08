"""Real-time log monitoring: follows log files (like `tail -f`) and raises alerts as attacks happen."""
import os
import threading
import time
from collections import deque
from datetime import datetime, timedelta

import db
from modules import logparser, correlate

REGISTRY = {}
LOCK = threading.Lock()


class FileMonitor(threading.Thread):
    def __init__(self, path, from_start=False):
        super().__init__(daemon=True)
        self.path, self.from_start = path, from_start
        self.stop_flag = threading.Event()
        self.lines = self.alerts = 0
        self.error = None
        self.last_activity = None
        self.buffer = deque(maxlen=20000)

    def _process(self, lines):
        year = datetime.now().year
        for ln in lines:
            ev = logparser.parse_line(ln, 0, year)
            if ev:
                if ev["ts"] is None:
                    ev["ts"] = datetime.now()
                self.buffer.append(ev)
        cutoff = datetime.now() - timedelta(hours=1)
        while self.buffer and self.buffer[0]["ts"] < cutoff:
            self.buffer.popleft()
        new = 0
        with db.conn() as c:
            for a in logparser.detect(list(self.buffer)):
                _, changed = db.add_alert(c, "live-log", a["ip"], a["title"], a["severity"], a["technique"],
                                          a["detail"], event_ts=a.get("event_ts"), bucket=a.get("bucket", ""))
                new += 1 if changed else 0
            if new:
                correlate.correlate(c)
        self.alerts += new

    def run(self):
        try:
            f = open(self.path, "r", errors="replace")
        except OSError as ex:
            self.error = f"Cannot open file: {ex.strerror}"
            return
        with f:
            if not self.from_start:
                f.seek(0, os.SEEK_END)
            inode = os.fstat(f.fileno()).st_ino
            while not self.stop_flag.is_set():
                chunk = []
                for _ in range(5000):
                    line = f.readline()
                    if not line:
                        break
                    chunk.append(line)
                if chunk:
                    self.lines += len(chunk)
                    self.last_activity = db.now()
                    try:
                        self._process(chunk)
                    except Exception as ex:
                        self.error = f"Processing error: {ex}"
                    continue
                try:                                   # handle log rotation / truncation
                    st = os.stat(self.path)
                    if st.st_ino != inode or st.st_size < f.tell():
                        f.close()
                        f = open(self.path, "r", errors="replace")
                        inode = os.fstat(f.fileno()).st_ino
                except OSError:
                    pass
                self.stop_flag.wait(1.0)


def start(path, from_start=False):
    with LOCK:
        if path in REGISTRY and REGISTRY[path].is_alive():
            return REGISTRY[path]
        m = FileMonitor(path, from_start)
        REGISTRY[path] = m
        m.start()
        return m


def stop(path):
    with LOCK:
        m = REGISTRY.pop(path, None)
    if m:
        m.stop_flag.set()


def status():
    out = []
    with db.conn() as c:
        rows = c.execute("SELECT path, from_start FROM monitors ORDER BY path").fetchall()
    for r in rows:
        m = REGISTRY.get(r["path"])
        out.append({"path": r["path"], "running": bool(m and m.is_alive()), "lines": m.lines if m else 0,
                    "alerts": m.alerts if m else 0, "last": m.last_activity if m else None,
                    "error": m.error if m else None})
    return out


def restore():
    with db.conn() as c:
        for r in c.execute("SELECT path, from_start FROM monitors").fetchall():
            start(r["path"], bool(r["from_start"]))
