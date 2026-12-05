"""Autostart (per-user Task Scheduler task), single-instance lock and log file.
schtasks.exe is replaced by a fake runner: these tests never register a real task."""
import os
import subprocess
import xml.etree.ElementTree as ET

import pytest

from agent import autostart
from agent.__main__ import _RotatingWriter, _single_instance_lock

NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}


class FakeSchtasks:
    def __init__(self, returncode=0, stdout=""):
        self.calls, self.xml, self.returncode, self.stdout = [], None, returncode, stdout

    def __call__(self, cmd, capture_output=True, text=True):
        self.calls.append(cmd)
        if "/XML" in cmd:
            with open(cmd[cmd.index("/XML") + 1], encoding="utf-16") as f:
                self.xml = f.read()
        return subprocess.CompletedProcess(cmd, self.returncode, self.stdout, "ERROR: denied" if self.returncode else "")


def test_task_xml_is_per_user_least_privilege(tmp_path, monkeypatch):
    monkeypatch.setenv("USERDOMAIN", "PC")
    monkeypatch.setenv("USERNAME", "budi")
    fake = FakeSchtasks()
    name = autostart.install(str(tmp_path / "agent data"), str(tmp_path), python_exe="C:/py/python.exe", runner=fake)
    assert name.startswith("RDF Windows Agent ")
    assert fake.calls[0][:3] == ["schtasks.exe", "/Create", "/TN"]
    root = ET.fromstring(fake.xml.split("?>", 1)[1])
    assert root.find("t:Principals/t:Principal/t:RunLevel", NS).text == "LeastPrivilege"
    assert root.find("t:Principals/t:Principal/t:UserId", NS).text == "PC\\budi"
    assert root.find("t:Triggers/t:LogonTrigger/t:UserId", NS).text == "PC\\budi"
    assert root.find("t:Settings/t:MultipleInstancesPolicy", NS).text == "IgnoreNew"
    args = root.find("t:Actions/t:Exec/t:Arguments", NS).text
    assert "-m agent --data-dir" in args and " run --log-file " in args and '"' in args  # quoted path with space


def test_task_name_is_stable_per_data_dir(tmp_path):
    a, b = autostart.task_name(str(tmp_path / "a")), autostart.task_name(str(tmp_path / "b"))
    assert a != b and a == autostart.task_name(str(tmp_path / "a"))


def test_install_failure_is_reported(tmp_path, monkeypatch):
    monkeypatch.setenv("USERNAME", "budi")
    with pytest.raises(RuntimeError, match="denied"):
        autostart.install(str(tmp_path), str(tmp_path), runner=FakeSchtasks(returncode=1))


def test_status_missing_and_present(tmp_path):
    assert autostart.status(str(tmp_path), runner=FakeSchtasks(returncode=1)) is None
    out = "TaskName: \\RDF Windows Agent x\nStatus: Running\nLast Result: 267009\nIgnored: y\n"
    st = autostart.status(str(tmp_path), runner=FakeSchtasks(stdout=out))
    assert st["Status"] == "Running" and "Ignored" not in st


def test_remove_calls_delete(tmp_path):
    fake = FakeSchtasks()
    autostart.remove(str(tmp_path), runner=fake)
    assert fake.calls[0][:2] == ["schtasks.exe", "/Delete"] and "/F" in fake.calls[0]


def test_single_instance_lock(tmp_path):
    first = _single_instance_lock(str(tmp_path))
    assert first is not None
    assert _single_instance_lock(str(tmp_path)) is None   # second agent refused
    first.close()
    again = _single_instance_lock(str(tmp_path))
    assert again is not None
    again.close()


def test_log_writer_rotates(tmp_path, monkeypatch):
    monkeypatch.setattr(_RotatingWriter, "MAX", 100)
    p = tmp_path / "agent.log"
    w = _RotatingWriter(str(p))
    for i in range(20):
        w.write(f"line {i:03d} ..........\n")
    w.f.close()
    assert os.path.exists(str(p) + ".1") and p.stat().st_size <= 200
