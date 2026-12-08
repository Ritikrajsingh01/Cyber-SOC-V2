"""Optional real-time notifications (Telegram and/or SMTP e-mail).
Configured only through environment variables; silently does nothing if unset."""
import os
import smtplib
import threading
from email.message import EmailMessage

import requests


def _text(a):
    return (f"[{a['severity']}] {a['title']}\nIP: {a['ip']}\nModule: {a['module']}\n{a['detail']}")[:3500]


def _telegram(msg):
    token, chat = os.environ.get("SOC_TELEGRAM_TOKEN"), os.environ.get("SOC_TELEGRAM_CHAT")
    if token and chat:
        requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                      json={"chat_id": chat, "text": msg}, timeout=8)


def _smtp(msg, subject):
    host, to = os.environ.get("SOC_SMTP_HOST"), os.environ.get("SOC_SMTP_TO")
    if not (host and to):
        return
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, os.environ.get("SOC_SMTP_FROM", "soc@localhost"), to
    m.set_content(msg)
    with smtplib.SMTP(host, int(os.environ.get("SOC_SMTP_PORT", "587")), timeout=10) as s:
        if os.environ.get("SOC_SMTP_TLS", "1") == "1":
            s.starttls()
        user = os.environ.get("SOC_SMTP_USER")
        if user:
            s.login(user, os.environ.get("SOC_SMTP_PASS", ""))
        s.send_message(m)


def send(alert):
    """Fire-and-forget; never raises into the caller."""
    def run():
        try:
            msg = _text(alert)
            _telegram(msg)
            _smtp(msg, f"[Cyber-SOC] {alert['severity']}: {alert['title']}")
        except Exception:
            pass
    threading.Thread(target=run, daemon=True).start()
