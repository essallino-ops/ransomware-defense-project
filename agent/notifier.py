"""
Windows pop-up notifications for critical detections.

Shows a Windows toast notification (via PowerShell + the built-in WinRT toast
API, no extra software). If that fails, falls back to a classic message box.
Throttled: at most one pop-up per `min_interval` seconds; alerts in between are
counted and summarised in the next pop-up, so an attack does not flood the screen.
"""

import base64
import os
import subprocess
import threading
import time
from xml.sax.saxutils import escape

APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"
CREATE_NO_WINDOW = 0x08000000

TITLES = {
    "mass_file_change": "Ransomware terdeteksi: banyak file berubah",
    "ransom_note_detected": "Ransomware terdeteksi: catatan tebusan",
    "canary_file_modified": "Ransomware terdeteksi: file umpan diubah",
    "defender_threat_detected": "Microsoft Defender menemukan ancaman",
}


def toast_script(title, message):
    xml = ("<toast duration='long'><visual><binding template='ToastGeneric'>"
           f"<text>{escape(title)}</text><text>{escape(message)}</text>"
           "</binding></visual><audio src='ms-winsoundevent:Notification.Looping.Alarm' loop='false'/></toast>")
    return (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime]"
        " | Out-Null;"
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType=WindowsRuntime] | Out-Null;"
        "$x = New-Object Windows.Data.Xml.Dom.XmlDocument;"
        f"$x.LoadXml('{xml.replace(chr(39), chr(39) * 2)}');"
        "$t = [Windows.UI.Notifications.ToastNotification]::new($x);"
        f"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{APP_ID}').Show($t)"
    )


def message_box(title, message):
    import ctypes
    MB_ICONWARNING, MB_SYSTEMMODAL, MB_SETFOREGROUND = 0x30, 0x1000, 0x10000
    ctypes.windll.user32.MessageBoxW(None, message, title, MB_ICONWARNING | MB_SYSTEMMODAL | MB_SETFOREGROUND)


class Notifier:
    def __init__(self, enabled=True, min_interval=60, runner=subprocess.run, fallback=message_box,
                 clock=time.monotonic, background=True):
        self.enabled = enabled
        self.min_interval = min_interval
        self.runner, self.fallback, self.clock, self.background = runner, fallback, clock, background
        self._last = -1e9
        self._suppressed = 0
        self._lock = threading.Lock()
        self.sent = []  # (title, message) - for status/tests

    def alert(self, event):
        """Called by the Detector for every critical event."""
        title = TITLES.get(event.get("event_type"), "Ancaman kritis terdeteksi")
        msg = event.get("message", "")[:180]
        return self.notify(title, msg + "\nBuka dashboard untuk detail. Putuskan perangkat dari jaringan bila perlu.")

    def notify(self, title, message, force=False):
        if not self.enabled:
            return False
        with self._lock:
            now = self.clock()
            if not force and now - self._last < self.min_interval:
                self._suppressed += 1
                return False
            if self._suppressed:
                message = f"{message}\n(+{self._suppressed} peringatan lain sejak notifikasi terakhir)"
                self._suppressed = 0
            self._last = now
            self.sent.append((title, message))
        if self.background:
            threading.Thread(target=self._show, args=(title, message), daemon=True).start()
        else:
            self._show(title, message)
        return True

    def _show(self, title, message):
        script = toast_script(title, message)
        encoded = base64.b64encode(script.encode("utf-16-le")).decode()
        try:
            r = self.runner(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                             "-EncodedCommand", encoded], capture_output=True, timeout=30,
                            creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
            ok = r.returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        print(f"[agent] notification {'shown' if ok else 'toast failed, using message box'}: {title}")
        if not ok and self.fallback:
            try:
                self.fallback(title, message)
            except Exception as e:
                print(f"[agent] message box failed: {e}")
