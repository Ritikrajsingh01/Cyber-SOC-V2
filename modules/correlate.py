"""Risk scoring per IP and cross-source correlation."""
import db

WEIGHT = {"Low": 5, "Medium": 15, "High": 30, "Critical": 50}


def level(score):
    return "Critical" if score >= 75 else "High" if score >= 50 else "Medium" if score >= 25 else "Low"


def risk_table(c, limit=None):
    rows = c.execute("""SELECT ip,module,severity,technique FROM alerts
                        WHERE kind='attack' AND module!='correlation' AND status NOT IN ('Closed','False Positive')""").fetchall()
    agg = {}
    for r in rows:
        a = agg.setdefault(r["ip"], {"ip": r["ip"], "score": 0, "alerts": 0, "modules": set(), "techniques": set(), "max": "Low"})
        a["score"] += WEIGHT.get(r["severity"], 5)
        a["alerts"] += 1
        a["modules"].add(r["module"])
        a["techniques"].add(r["technique"])
        if db.SEV_RANK[r["severity"]] > db.SEV_RANK[a["max"]]:
            a["max"] = r["severity"]
    out = []
    for a in agg.values():
        a["score"] = min(100, a["score"] + (20 if len(a["modules"]) >= 2 else 0))
        a["level"] = level(a["score"])
        a["modules"], a["techniques"] = sorted(a["modules"]), sorted(a["techniques"])
        out.append(a)
    out.sort(key=lambda x: -x["score"])
    return out[:limit] if limit else out


def correlate(c):
    """Raise a combined alert for every IP seen by 2+ different sources (log / packet / webapp / live)."""
    created = 0
    for a in risk_table(c):
        if len(a["modules"]) >= 2:
            sev = "Critical" if a["score"] >= 75 else "High"
            detail = (f"{a['ip']} appears in {len(a['modules'])} independent sources ({', '.join(a['modules'])}) "
                      f"with {a['alerts']} alerts. Risk score {a['score']}/100.")
            _, changed = db.add_alert(c, "correlation", a["ip"], "Coordinated attack across data sources", sev,
                                      "coordinated", detail, bucket="|".join(a["modules"]))
            created += 1 if changed else 0
    return created
