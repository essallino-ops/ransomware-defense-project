"""
server_monitor/alerts.py
Alert delivery (console + optional Telegram), hardened (audit S8):
  - never blocks the HTTP request: Telegram is sent from a background thread
  - identical alerts are throttled (one per `cooldown` seconds per key)
  - the bot token is read from the environment and never printed
"""

import json
import logging
import os
import threading
import time
import urllib.request

log = logging.getLogger("server_monitor.alerts")


class Alerter:
    def __init__(self, cooldown=60, telegram_token=None, telegram_chat_id=None):
        self.cooldown = cooldown
        self.telegram_token = telegram_token if telegram_token is not None else os.environ.get("TELEGRAM_BOT_TOKEN")
        self.telegram_chat_id = telegram_chat_id if telegram_chat_id is not None else os.environ.get("TELEGRAM_CHAT_ID")
        self._last = {}
        self._lock = threading.Lock()
        self.sent = []  # kept (bounded) for tests / local status

    def send(self, title, message, key=None):
        key = key or title
        now = time.monotonic()
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < self.cooldown:
                return False
            self._last[key] = now
            if len(self._last) > 5000:
                self._last.clear()
            self.sent.append(title)
            del self.sent[:-100]
        log.warning("[ALERT] %s | %s", title, message.replace("\n", " | "))
        if self.telegram_token and self.telegram_chat_id:
            threading.Thread(target=self._telegram, args=(f"[ALERT] {title}\n{message}",), daemon=True).start()
        return True

    def _telegram(self, text):
        try:
            url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
            data = json.dumps({"chat_id": self.telegram_chat_id, "text": text[:3500]}).encode()
            req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=5).close()
        except Exception as e:  # do not leak the token in logs
            log.error("Telegram alert failed: %s", type(e).__name__)
