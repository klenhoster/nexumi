#!/usr/bin/env python3
"""
Nexumi notification integration (Telegram and/or SMTP email).
Wazuh runs: custom-nexumi <alert_file> <api_key> <hook_url>
Settings are read from /var/ossec/etc/nexumi.conf (see response/nexumi.conf.example).
"""
import configparser
import json
import smtplib
import sys
import urllib.parse
import urllib.request
from email.message import EmailMessage

CONF = "/var/ossec/etc/nexumi.conf"
ERR_LOG = "/var/ossec/logs/integrations.log"


def err(msg):
    try:
        with open(ERR_LOG, "a") as f:
            f.write(f"nexumi: {msg}\n")
    except OSError:
        pass


def build_text(alert):
    rule = alert.get("rule", {})
    data = alert.get("data", {})
    techniques = ", ".join(rule.get("mitre", {}).get("id", [])) or "n/a"
    src = data.get("srcip") or data.get("win", {}).get("eventdata", {}).get("ipAddress", "n/a")
    return (
        f"[Nexumi] {rule.get('description', 'alert')}\n"
        f"Level: {rule.get('level')}   Rule: {rule.get('id')}\n"
        f"Agent: {alert.get('agent', {}).get('name', 'n/a')}\n"
        f"Source IP: {src}\n"
        f"MITRE ATT&CK: {techniques}\n"
        f"Time: {alert.get('timestamp')}"
    )


def send_telegram(cfg, text):
    token, chat = cfg.get("token", ""), cfg.get("chat_id", "")
    if not token or not chat:
        return
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    body = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    urllib.request.urlopen(urllib.request.Request(url, data=body), timeout=10).read()


def send_email(cfg, text):
    if not cfg.get("host") or not cfg.get("to"):
        return
    m = EmailMessage()
    m["Subject"] = text.splitlines()[0][:120]
    m["From"] = cfg.get("from", cfg.get("user", "nexumi@localhost"))
    m["To"] = cfg["to"]
    m.set_content(text)
    with smtplib.SMTP(cfg["host"], int(cfg.get("port", 587)), timeout=15) as s:
        s.starttls()
        if cfg.get("user"):
            s.login(cfg["user"], cfg.get("password", ""))
        s.send_message(m)


def main():
    with open(sys.argv[1]) as f:
        alert = json.load(f)
    text = build_text(alert)
    parser = configparser.ConfigParser()
    parser.read(CONF)
    for name, fn in (("telegram", send_telegram), ("smtp", send_email)):
        if parser.has_section(name):
            try:
                fn(dict(parser[name]), text)
            except Exception as exc:  # never crash the manager's integratord
                err(f"{name} failed: {exc}")


if __name__ == "__main__":
    main()
