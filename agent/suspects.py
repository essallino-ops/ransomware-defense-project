"""
Which program is behind a ransomware-like detection?  (Windows, read-only)

At the moment of a critical detection the agent collects TECHNICAL INDICATORS
about running programs - it never stops, kills or modifies any process:

  1. holds_files  - processes that still have one of the affected files open
                    (Windows Restart Manager API). Strong indicator.
  2. write_burst  - processes that wrote the most data in the last ~10 s
                    (GetProcessIoCounters sampled every few seconds).
  3. new_process  - processes started within the last 10 minutes.
  4. user_writable_location - program runs from Temp/Downloads/AppData/Desktop,
                    a typical place for malware (also for legitimate installers).

For each suspect: pid, name, full path, SHA-256 of the program file, start time,
bytes written, command line (when readable). This identifies a PROGRAM, not a
person; it is evidence for investigation (e.g. look the hash up on VirusTotal).
Only processes of the same user are fully visible without administrator rights.
"""

import ctypes
import hashlib
import os
import subprocess
import threading
import time
from collections import deque
from ctypes import wintypes

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TH32CS_SNAPPROCESS = 0x2
USER_WRITABLE_HINTS = ("\\appdata\\local\\temp\\", "\\downloads\\", "\\desktop\\", "\\appdata\\roaming\\", "\\temp\\")


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                                  "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class RM_UNIQUE_PROCESS(ctypes.Structure):
    _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", wintypes.FILETIME)]


class RM_PROCESS_INFO(ctypes.Structure):
    _fields_ = [("Process", RM_UNIQUE_PROCESS), ("strAppName", wintypes.WCHAR * 256),
                ("strServiceShortName", wintypes.WCHAR * 64), ("ApplicationType", ctypes.c_int),
                ("AppStatus", wintypes.ULONG), ("TSSessionId", wintypes.DWORD), ("bRestartable", wintypes.BOOL)]


def _filetime_to_epoch(ft):
    v = (ft.dwHighDateTime << 32) | ft.dwLowDateTime
    return v / 10_000_000 - 11644473600 if v else None


class WindowsProcessSource:
    """Thin ctypes wrapper; replaced by a fake in tests."""

    def __init__(self):
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k32.OpenProcess.restype = wintypes.HANDLE
        self.k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE

    def list_processes(self):
        snap = self.k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        out = []
        if snap in (None, wintypes.HANDLE(-1).value):
            return out
        try:
            e = PROCESSENTRY32W()
            e.dwSize = ctypes.sizeof(e)
            ok = self.k32.Process32FirstW(snap, ctypes.byref(e))
            while ok:
                out.append((e.th32ProcessID, e.szExeFile, e.th32ParentProcessID))
                ok = self.k32.Process32NextW(snap, ctypes.byref(e))
        finally:
            self.k32.CloseHandle(snap)
        return out

    def details(self, pid):
        """(exe_path, write_bytes, start_epoch) or None if not accessible."""
        h = self.k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return None
        try:
            buf = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(buf))
            path = buf.value if self.k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)) else None
            io = IO_COUNTERS()
            writes = io.WriteTransferCount if self.k32.GetProcessIoCounters(h, ctypes.byref(io)) else 0
            c, e, k, u = (wintypes.FILETIME() for _ in range(4))
            start = _filetime_to_epoch(c) if self.k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e),
                                                                       ctypes.byref(k), ctypes.byref(u)) else None
            return path, writes, start
        finally:
            self.k32.CloseHandle(h)

    def holders(self, paths):
        """PIDs of processes that have any of `paths` open (Restart Manager)."""
        paths = [p for p in paths if p and os.path.exists(p)][:50]
        if not paths:
            return set()
        rm = ctypes.WinDLL("rstrtmgr")
        session, key = wintypes.DWORD(), ctypes.create_unicode_buffer(64)
        if rm.RmStartSession(ctypes.byref(session), 0, key) != 0:
            return set()
        try:
            arr = (wintypes.LPCWSTR * len(paths))(*paths)
            if rm.RmRegisterResources(session, len(paths), arr, 0, None, 0, None) != 0:
                return set()
            needed, count, reasons = wintypes.UINT(0), wintypes.UINT(0), wintypes.DWORD()
            rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), None, ctypes.byref(reasons))
            if needed.value == 0:
                return set()
            info = (RM_PROCESS_INFO * needed.value)()
            count = wintypes.UINT(needed.value)
            if rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), info, ctypes.byref(reasons)) != 0:
                return set()
            return {info[i].Process.dwProcessId for i in range(count.value)}
        finally:
            rm.RmEndSession(session)

    def command_lines(self, pids):
        if not pids:
            return {}
        flt = " or ".join(f"ProcessId={int(p)}" for p in pids)
        try:
            r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                f"Get-CimInstance Win32_Process -Filter '{flt}' | ForEach-Object "
                                "{ \"$($_.ProcessId)`t$($_.CommandLine)\" }"],
                               capture_output=True, text=True, timeout=20, creationflags=0x08000000)
        except (OSError, subprocess.SubprocessError):
            return {}
        out = {}
        for line in r.stdout.splitlines():
            if "\t" in line:
                pid, cmd = line.split("\t", 1)
                if pid.strip().isdigit():
                    out[int(pid)] = cmd.strip()[:500]
        return out


def file_sha256(path, max_bytes=200 * 1024 * 1024):
    from agent.fim import open_shared
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        h = hashlib.sha256()
        with open_shared(path) as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


class SuspectFinder:
    IGNORE_NAMES = {"system", "idle", "registry", "memory compression", "smss.exe", "csrss.exe", "wininit.exe",
                    "services.exe", "lsass.exe", "svchost.exe", "msmpeng.exe", "searchindexer.exe", "explorer.exe"}

    def __init__(self, source=None, interval=3.0, window=12.0, clock=time.time, own_pids=None):
        self.source = source or WindowsProcessSource()
        self.interval, self.window, self.clock = interval, window, clock
        self.own_pids = set(own_pids or {os.getpid()})
        self.samples = deque(maxlen=int(window / interval) + 3)
        self._lock = threading.Lock()

    def sample(self):
        snap = {}
        for pid, name, _ppid in self.source.list_processes():
            if pid in (0, 4) or pid in self.own_pids:
                continue
            d = self.source.details(pid)
            if d:
                snap[pid] = (name, d[0], d[1], d[2])
        with self._lock:
            self.samples.append((self.clock(), snap))
        return snap

    def run_sampler(self, stop_event):
        while not stop_event.is_set():
            try:
                self.sample()
            except Exception as e:
                print(f"[agent] process sampler error: {e}")
            stop_event.wait(self.interval)

    def find(self, affected_paths=(), limit=5):
        now = self.clock()
        current = self.sample()
        with self._lock:
            older = [s for t, s in self.samples if now - t >= self.interval * 0.5 and now - t <= self.window]
        baseline = older[0] if older else {}
        try:
            holders = self.source.holders(list(affected_paths))
        except Exception:
            holders = set()
        rows = []
        for pid, (name, path, writes, start) in current.items():
            if name.lower() in self.IGNORE_NAMES and pid not in holders:
                continue
            prev = baseline.get(pid)
            is_new_in_window = prev is None or (prev[3] != start)
            delta = writes - prev[2] if prev and not is_new_in_window else writes
            reasons = []
            if pid in holders:
                reasons.append("holds_files")
            if delta > 0:
                reasons.append("write_burst")
            if start and now - start < 600:
                reasons.append("new_process")
            if path and any(h in path.lower() for h in USER_WRITABLE_HINTS):
                reasons.append("user_writable_location")
            if not ({"holds_files", "write_burst"} & set(reasons)):
                continue
            score = (1_000_000_000 if "holds_files" in reasons else 0) + delta \
                + (50_000_000 if "new_process" in reasons else 0) \
                + (10_000_000 if "user_writable_location" in reasons else 0)
            rows.append({"pid": pid, "name": name, "path": path, "bytes_written_recently": delta,
                         "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start)) if start else None,
                         "reasons": reasons, "_score": score})
        rows.sort(key=lambda r: r["_score"], reverse=True)
        top = rows[:limit]
        cmd = {}
        try:
            cmd = self.source.command_lines([r["pid"] for r in top])
        except Exception:
            pass
        for r in top:
            r.pop("_score")
            r["sha256"] = file_sha256(r["path"]) if r["path"] else None
            r["command_line"] = cmd.get(r["pid"])
        return top
