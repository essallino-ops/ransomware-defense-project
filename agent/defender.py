"""
Microsoft Defender integration - READ ONLY.

Every few minutes the agent reads (Get-MpComputerStatus, Get-MpPreference,
Get-MpThreatDetection, Get-MpThreat - all work without administrator rights):
  * protection status -> shown on the dashboard (device health)
  * new Defender detections -> event `defender_threat_detected`
  * real-time protection / antivirus turned off -> event `defender_protection_off`
It never changes any Defender setting and never starts or stops scans.
"""

import json
import os
import re
import subprocess
import time

from shared.events import new_event

QUERY = r"""
$ErrorActionPreference = 'SilentlyContinue'
$s = Get-MpComputerStatus
$p = Get-MpPreference
$threats = @{}
foreach ($t in @(Get-MpThreat)) { $threats["$($t.ThreatID)"] = @{ name = $t.ThreatName; severity = $t.SeverityID } }
$det = @(Get-MpThreatDetection | ForEach-Object { @{
  id = $_.DetectionID; threat_id = "$($_.ThreatID)"; at = $_.InitialDetectionTime.ToUniversalTime().ToString('o');
  process = $_.ProcessName; resources = @($_.Resources | Select-Object -First 5);
  action_success = $_.ActionSuccess; status = $_.ThreatStatusID } })
@{ available = [bool]$s;
   status = @{ am_service = $s.AMServiceEnabled; antivirus = $s.AntivirusEnabled; realtime = $s.RealTimeProtectionEnabled;
               behavior = $s.BehaviorMonitorEnabled; tamper = $s.IsTamperProtected; mode = "$($s.AMRunningMode)";
               signature_age_days = $s.AntivirusSignatureAge; quick_scan_age_days = $s.QuickScanAge;
               controlled_folder_access = $p.EnableControlledFolderAccess };
   threats = $threats; detections = $det } | ConvertTo-Json -Depth 5 -Compress
"""

CFA = {0: "off", 1: "on", 2: "audit", 3: "block_disk", 4: "audit_disk"}
SEVERITY = {5: "critical", 4: "high", 2: "medium", 1: "low"}


def run_query(runner=subprocess.run):
    r = runner(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", QUERY], capture_output=True,
               text=True, timeout=90, creationflags=0x08000000 if os.name == "nt" else 0)
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError(f"Defender query failed: {(r.stderr or '').strip()[:200]}")
    return json.loads(r.stdout)


def summarize(data):
    """Compact dict for the dashboard (device health)."""
    if not data or not data.get("available"):
        return {"available": False}
    s = data.get("status") or {}
    return {"available": True, "antivirus": s.get("antivirus"), "realtime_protection": s.get("realtime"),
            "behavior_monitor": s.get("behavior"), "tamper_protection": s.get("tamper"), "mode": s.get("mode"),
            "signature_age_days": s.get("signature_age_days"), "quick_scan_age_days": s.get("quick_scan_age_days"),
            "controlled_folder_access": CFA.get(s.get("controlled_folder_access"), s.get("controlled_folder_access")),
            "detections_total": len(data.get("detections") or [])}


def _epoch(iso):
    try:
        from datetime import datetime
        return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", iso).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


class DefenderMonitor:
    def __init__(self, queue, state_path, source="windows_agent", query=run_query, clock=time.time,
                 report_existing_hours=24, alert_sink=None):
        self.queue, self.state_path, self.source = queue, state_path, source
        self.query, self.clock, self.alert_sink = query, clock, alert_sink
        self.report_existing_hours = report_existing_hours
        self.summary = {"available": False}
        self.state = self._load()

    def _load(self):
        try:
            with open(self.state_path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {"seen": [], "initialized": False, "protection_ok": None}

    def _save(self):
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f)
        os.replace(tmp, self.state_path)

    def _emit(self, event_type, severity, message, details):
        ev = new_event(event_type, severity, self.source, message, details=details)
        self.queue.enqueue(ev)
        if self.alert_sink and severity == "critical":
            self.alert_sink(ev)
        return ev

    def poll(self):
        """Read Defender once; enqueue events for anything new. Returns the list of emitted events."""
        data = self.query()
        self.summary = summarize(data)
        emitted = []
        if not self.summary.get("available"):
            return emitted
        threats = data.get("threats") or {}
        seen = set(self.state.get("seen", []))
        first_run = not self.state.get("initialized")
        for d in data.get("detections") or []:
            did = d.get("id")
            if not did or did in seen:
                continue
            seen.add(did)
            at = _epoch(d.get("at"))
            if first_run and (at is None or self.clock() - at > self.report_existing_hours * 3600):
                continue  # old history: remember it, but do not raise alarms on install
            t = threats.get(str(d.get("threat_id"))) or {}
            sev = SEVERITY.get(t.get("severity"), "high")
            name = t.get("name") or f"ThreatID {d.get('threat_id')}"
            emitted.append(self._emit(
                "defender_threat_detected", sev, f"Microsoft Defender mendeteksi {name}",
                {"threat_name": name, "threat_id": d.get("threat_id"), "detected_at": d.get("at"),
                 "process": (d.get("process") or "")[:300], "resources": [str(r)[:300] for r in d.get("resources") or []][:5],
                 "action_success": d.get("action_success"), "status_id": d.get("status")}))
        ok = bool(self.summary.get("antivirus") and self.summary.get("realtime_protection"))
        if not ok and self.state.get("protection_ok") is not False:  # report only on the transition to "off"
            emitted.append(self._emit("defender_protection_off", "high",
                                      "Perlindungan real-time Microsoft Defender tidak aktif",
                                      {k: self.summary.get(k) for k in ("antivirus", "realtime_protection", "mode")}))
        self.state.update({"seen": sorted(seen)[-2000:], "initialized": True, "protection_ok": ok})
        self._save()
        return emitted

    def run(self, stop_event, interval_seconds=600):
        while not stop_event.is_set():
            try:
                self.poll()
            except Exception as e:
                print(f"[agent] Defender check failed: {type(e).__name__}: {e}")
            stop_event.wait(interval_seconds)
