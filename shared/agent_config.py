"""
shared/agent_config.py
Configuration file + pairing logic shared by the Windows Agent and the
Server Monitor. The config is a JSON file in the agent's data directory;
the credential inside it is DPAPI-encrypted (see secretstore.py).
"""

import json
import os
import platform
import socket
from dataclasses import asdict, dataclass, field

from shared import secretstore
from shared.uploader import check_server_url

CONFIG_NAME = "agent_config.json"


@dataclass
class AgentConfig:
    server_url: str = ""
    device_id: str = ""
    agent_id: str = ""
    device_name: str = ""
    credential_protected: str = ""
    watch_paths: list = field(default_factory=list)
    verify_tls: bool = True
    # detection tuning
    mass_change_threshold: int = 10
    mass_change_window_seconds: int = 10
    entropy_threshold: float = 7.2
    max_hash_bytes: int = 50 * 1024 * 1024
    create_canary_files: bool = True
    # evidence: only attacker-created ransom notes (small text files) are ever uploaded
    collect_ransom_notes: bool = True
    ransom_note_max_bytes: int = 64 * 1024
    # queue
    queue_max_events: int = 50_000
    queue_retention_days: int = 30
    heartbeat_seconds: int = 60
    # versioned backup of good file versions (Windows agent; restore: python -m agent restore <folder>)
    backup_enabled: bool = True
    backup_quota_mb: int = 2048
    backup_max_file_mb: int = 50
    backup_keep_versions: int = 10
    backup_retention_days: int = 30
    # Windows pop-up notification on critical detections
    notify_enabled: bool = True
    notify_min_interval_seconds: int = 60
    # collect technical indicators about the program behind a critical detection (read-only)
    suspect_detection: bool = True
    # Microsoft Defender status/detections (read-only, never changes Defender settings)
    defender_enabled: bool = True
    defender_poll_minutes: int = 10

    @property
    def paired(self):
        return bool(self.credential_protected and self.agent_id)

    def credential(self):
        return secretstore.unprotect(self.credential_protected)


def config_path(data_dir):
    return os.path.join(data_dir, CONFIG_NAME)


def load_config(data_dir):
    path = config_path(data_dir)
    if not os.path.exists(path):
        return AgentConfig()
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    known = {k: v for k, v in raw.items() if k in AgentConfig.__dataclass_fields__}
    return AgentConfig(**known)


def save_config(data_dir, cfg):
    os.makedirs(data_dir, exist_ok=True)
    path = config_path(data_dir)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(asdict(cfg), f, indent=2)
    os.replace(tmp, path)
    secretstore.restrict_file(path)


ARCH_NAMES = {"amd64": "x64", "x86_64": "x64", "x64": "x64", "arm64": "ARM64", "aarch64": "ARM64",
              "x86": "x86", "i386": "x86", "i686": "x86", "armv7l": "ARM", "armv8l": "ARM"}


def _arch(machine):
    """AMD64/x86_64 is the generic 64-bit PC architecture (Intel or AMD) -> shown as 'x64' like Windows does."""
    return ARCH_NAMES.get((machine or "").lower(), machine or "?")


def os_description(system=None, release=None, version=None, machine=None, edition=None, linux_release=None,
                   mac_version=None):
    """Human-readable OS name, e.g. 'Windows 11 (build 26300, x64)' or 'Ubuntu 24.04.1 LTS (kernel 6.8.0, x64)'.
    All arguments default to what this machine reports (they are parameters so tests can fake any OS)."""
    system = system if system is not None else platform.system()
    release = release if release is not None else platform.release()
    machine = machine if machine is not None else platform.machine()
    arch = _arch(machine)
    if system == "Windows":
        version = version if version is not None else platform.version()      # e.g. 10.0.26300
        if edition is None:
            try:
                edition = platform.win32_edition() or ""
            except Exception:
                edition = ""
        parts = version.split(".")
        build = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
        if "server" in edition.lower():
            name = "Windows Server"
        elif release == "10" and build and build >= 22000:   # Windows 11 still reports version 10.0
            name = "Windows 11"
        else:
            name = f"Windows {release}"
        return f"{name} (build {build}, {arch})" if build else f"{name} ({arch})"
    if system == "Linux":
        if linux_release is None:
            try:
                linux_release = platform.freedesktop_os_release()   # reads /etc/os-release
            except (OSError, AttributeError):
                linux_release = {}
        distro = linux_release.get("PRETTY_NAME") or linux_release.get("NAME") or "Linux"
        kernel = (release or "").split("-")[0]
        return f"{distro} (kernel {kernel}, {arch})" if kernel else f"{distro} ({arch})"
    if system == "Darwin":
        mac_version = mac_version if mac_version is not None else platform.mac_ver()[0]
        return f"macOS {mac_version} ({arch})" if mac_version else f"macOS ({arch})"
    return f"{system} {release} ({arch})".strip()


def device_info(agent_version):
    """Minimal, non-personal host information sent at pairing and with every heartbeat."""
    try:
        os_name = os_description()
    except Exception:  # never let OS detection break pairing/heartbeats
        os_name = f"{platform.system()} {platform.release()} ({_arch(platform.machine())})"
    return {"hostname": socket.gethostname()[:255], "os": os_name[:255], "agent_version": agent_version}


def pair(data_dir, server_url, activation_code, agent_version, transport=None, verify_tls=True):
    server_url = check_server_url(server_url)
    if transport is None:
        import requests
        transport = requests.Session()
    kwargs = {"json": {"activation_code": activation_code, "device_info": device_info(agent_version)}, "timeout": 20}
    if verify_tls is not True:
        kwargs["verify"] = verify_tls
    resp = transport.post(server_url + "/api/v1/agent/pair", **kwargs)
    body = resp.json() if resp.status_code < 500 else {}
    if resp.status_code != 201:
        msg = (body.get("error") or {}).get("message", f"HTTP {resp.status_code}")
        raise RuntimeError(f"Pairing failed: {msg}")
    cfg = load_config(data_dir)
    cfg.server_url = server_url
    cfg.device_id = body["device_id"]
    cfg.agent_id = body["agent_id"]
    cfg.device_name = body.get("device_name", "")
    cfg.credential_protected = secretstore.protect(body["credential"])
    cfg.verify_tls = verify_tls
    save_config(data_dir, cfg)
    return cfg
