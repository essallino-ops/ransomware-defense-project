"""
alerts.py
Central place for firing alerts when something suspicious happens
(honeytoken access, WAF block, rate-limit trip).

Out of the box this just prints to the console/log so the system works
with zero configuration for a demo. In the README there are instructions
for plugging in a Telegram bot or SMTP email so alerts reach your phone
in a real deployment - that's a nice extension for the report.
"""

import os
import json
import urllib.request

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")


def send_alert(title, message):
    full_message = f"[ALERT] {title}\n{message}"
    print(full_message)

    if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
        _send_telegram(full_message)


def _send_telegram(text):
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        data = json.dumps({"chat_id": TELEGRAM_CHAT_ID, "text": text}).encode("utf-8")
        req = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"}
        )
        urllib.request.urlopen(req, timeout=5)
    except Exception as e:
        print(f"[alerts] Failed to send Telegram alert: {e}")
