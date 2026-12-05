"""
agent/paths.py - which folders the agent is allowed to watch.

The agent only watches folders the user explicitly adds. Whole drives,
the Windows directory, Program Files, ProgramData, the whole user profile
and the AppData roots are refused: monitoring them would be noisy and slow
and would read files the platform has no need for. Specific sub-folders
(e.g. Documents\\Penting, D:\\Data\\Kantor) are fine.
"""

import os

_BLOCKED_TOP = {"windows", "program files", "program files (x86)", "programdata", "$recycle.bin",
                "system volume information", "recovery", "boot"}
_BLOCKED_ANY = {"$recycle.bin", "system volume information"}


class PathPolicyError(ValueError):
    pass


def _norm(p):
    return os.path.normcase(os.path.normpath(p))


def validate_watch_path(path):
    if not path:
        raise PathPolicyError("path is empty")
    full = os.path.abspath(os.path.expanduser(path))
    _drive, rest = os.path.splitdrive(full)
    parts = [p.lower() for p in rest.replace("\\", "/").split("/") if p]
    if not parts:
        raise PathPolicyError("watching a whole drive root is not allowed; choose a specific folder")
    if os.name == "nt" and parts[0] in _BLOCKED_TOP:
        raise PathPolicyError("Windows system / program folders are not allowed")
    if os.name != "nt" and parts[0] in ("etc", "usr", "bin", "sbin", "var", "proc", "sys", "dev", "boot", "lib"):
        raise PathPolicyError("system folders are not allowed")
    if any(p in _BLOCKED_ANY for p in parts):
        raise PathPolicyError("system folders are not allowed")
    home = os.path.abspath(os.path.expanduser("~"))
    forbidden = {_norm(home)} | {_norm(os.path.join(home, *x)) for x in
                                 [("AppData",), ("AppData", "Local"), ("AppData", "Roaming"), ("AppData", "LocalLow")]}
    if _norm(full) in forbidden:
        raise PathPolicyError("watching the whole user profile / AppData is not allowed; "
                              "choose a specific folder such as Documents\\Penting")
    if not os.path.isdir(full):
        raise PathPolicyError(f"not an existing folder: {full}")
    return full
