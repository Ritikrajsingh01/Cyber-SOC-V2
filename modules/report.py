"""PDF incident report and CSV export."""
import csv
import io
from collections import Counter
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

import mitre

SEV_COL = {"Critical": "#b91c1c", "High": "#ea580c", "Medium": "#ca8a04", "Low": "#2563eb"}


def _safe_csv(v):
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def alerts_csv(rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "created", "event_time", "module", "kind", "ip", "severity", "title",
                "mitre", "status", "detail", "notes"])
    for r in rows:
        w.writerow([_safe_csv(x) for x in (r["id"], r["created"], r["event_ts"], r["module"], r["kind"], r["ip"],
                                          r["severity"], r["title"], mitre.label(r["technique"]), r["status"],
                                          r["detail"], r["notes"])])
    return buf.getvalue()


def _p(text, style):
    return Paragraph(escape(str(text)), style)


def incident_pdf(alerts, risk, generated_by="analyst"):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=15 * mm, title="Cyber-SOC Incident Report")
    ss = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=ss["BodyText"], fontSize=8, leading=10)
    h2 = ss["Heading2"]
    el = [Paragraph("Cyber-SOC Incident Report", ss["Title"]),
          _p(f"Generated {datetime.now():%Y-%m-%d %H:%M} by {generated_by}", ss["BodyText"]), Spacer(1, 6)]

    att = [a for a in alerts if a["kind"] == "attack"]
    sev = Counter(a["severity"] for a in alerts)
    el += [Paragraph("1. Executive summary", h2),
           _p(f"{len(alerts)} alerts in scope ({len(att)} attack detections, {len(alerts) - len(att)} exposure findings). "
              f"Critical: {sev['Critical']}, High: {sev['High']}, Medium: {sev['Medium']}, Low: {sev['Low']}. "
              f"{len(risk)} distinct source IPs are scored; {sum(1 for r in risk if r['level'] in ('High', 'Critical'))} "
              f"of them are High/Critical risk.", ss["BodyText"])]

    el.append(Paragraph("2. Highest-risk source IPs", h2))
    data = [["IP", "Score", "Level", "Alerts", "Sources", "MITRE techniques"]]
    for r in risk[:12]:
        data.append([r["ip"], r["score"], r["level"], r["alerts"], ", ".join(r["modules"]),
                     Paragraph(escape(", ".join(mitre.info(t)["id"] for t in r["techniques"])), small)])
    if len(data) == 1:
        data.append(["No scored IPs", "", "", "", "", ""])
    t = Table(data, repeatRows=1, colWidths=[38 * mm, 16 * mm, 20 * mm, 16 * mm, 38 * mm, 52 * mm])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                           ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTSIZE", (0, 0), (-1, -1), 8),
                           ("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    el += [t, Spacer(1, 8), Paragraph("3. Alert details", h2)]

    for a in alerts[:60]:
        col = SEV_COL.get(a["severity"], "#000000")
        el.append(Paragraph(f'<font color="{col}"><b>[{a["severity"]}]</b></font> <b>{escape(a["title"])}</b> '
                            f'&mdash; {escape(a["ip"])} ({escape(a["module"])}, #{a["id"]}, {escape(a["status"])})', ss["BodyText"]))
        el.append(_p(f"MITRE ATT&CK: {mitre.label(a['technique'])} ({mitre.tactic(a['technique'])})", small))
        el.append(_p(a["detail"], small))
        el.append(Paragraph("<i>Recommended action:</i> " + escape(mitre.RECOMMEND.get(a["technique"], "Investigate.")), small))
        el.append(Spacer(1, 5))
    if len(alerts) > 60:
        el.append(_p(f"... and {len(alerts) - 60} more alerts (see the CSV export).", small))
    doc.build(el)
    return buf.getvalue()
