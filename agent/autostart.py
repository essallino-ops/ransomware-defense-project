"""Start the agent automatically when the current Windows user logs on.

Uses a per-user Windows Task Scheduler task (schtasks.exe). It runs with the
user's normal rights (LeastPrivilege) - no administrator account, no Windows
service, no change to any system-wide setting. Remove it at any time with
`python -m agent autostart remove` (or in Task Scheduler: Task Scheduler Library).

The task starts `pythonw.exe -m agent --data-dir <dir> run --log-file <dir>\\agent.log`
(no console window), waits 30 s after logon, restarts it up to 3 times if it
crashes, and never starts a second copy.
"""

import hashlib
import os
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape

TASK_PREFIX = "RDF Windows Agent"


def task_name(data_dir):
    """One task per agent data folder, so two agents on one PC don't collide."""
    h = hashlib.sha256(os.path.normcase(os.path.abspath(data_dir)).encode()).hexdigest()[:8]
    return f"{TASK_PREFIX} {h}"


def current_user():
    dom, user = os.environ.get("USERDOMAIN", ""), os.environ.get("USERNAME", "")
    if not user:
        raise RuntimeError("Cannot determine the current Windows user (USERNAME not set)")
    return f"{dom}\\{user}" if dom else user


def windowless_python(python_exe=None):
    exe = python_exe or sys.executable
    w = os.path.join(os.path.dirname(exe), "pythonw.exe")
    return w if os.path.exists(w) else exe


def build_task_xml(data_dir, project_root, python_exe, user):
    data_dir = os.path.abspath(data_dir)
    log_file = os.path.join(data_dir, "agent.log")
    args = f'-m agent --data-dir "{data_dir}" run --log-file "{log_file}"'
    e = escape
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Ransomware Defense &amp; Digital Forensics - Windows Agent (folder monitoring). Remove with: python -m agent autostart remove</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{e(user)}</UserId>
      <Delay>PT30S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{e(user)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
    <StartWhenAvailable>true</StartWhenAvailable>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{e(python_exe)}</Command>
      <Arguments>{e(args)}</Arguments>
      <WorkingDirectory>{e(os.path.abspath(project_root))}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _schtasks(args, runner):
    return runner(["schtasks.exe", *args], capture_output=True, text=True)


def install(data_dir, project_root, python_exe=None, runner=subprocess.run):
    name = task_name(data_dir)
    xml = build_task_xml(data_dir, project_root, windowless_python(python_exe), current_user())
    fd, path = tempfile.mkstemp(suffix=".xml", prefix="rdf_task_")
    try:
        with os.fdopen(fd, "w", encoding="utf-16") as f:
            f.write(xml)
        r = _schtasks(["/Create", "/TN", name, "/XML", path, "/F"], runner)
    finally:
        os.remove(path)
    if r.returncode != 0:
        raise RuntimeError(f"schtasks /Create failed: {(r.stderr or r.stdout).strip()}")
    return name


def remove(data_dir, runner=subprocess.run):
    name = task_name(data_dir)
    r = _schtasks(["/Delete", "/TN", name, "/F"], runner)
    if r.returncode != 0:
        raise RuntimeError(f"schtasks /Delete failed: {(r.stderr or r.stdout).strip()}")
    return name


def start_now(data_dir, runner=subprocess.run):
    r = _schtasks(["/Run", "/TN", task_name(data_dir)], runner)
    if r.returncode != 0:
        raise RuntimeError(f"schtasks /Run failed: {(r.stderr or r.stdout).strip()}")


def status(data_dir, runner=subprocess.run):
    """Returns None when the task does not exist, else a dict of the interesting fields."""
    r = _schtasks(["/Query", "/TN", task_name(data_dir), "/FO", "LIST", "/V"], runner)
    if r.returncode != 0:
        return None
    wanted = {"TaskName", "Status", "Last Run Time", "Last Result", "Next Run Time", "Task To Run", "Run As User"}
    out = {}
    for line in r.stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip() in wanted:
                out[k.strip()] = v.strip()
    return out
