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


def device_info(agent_version):
    """Minimal, non-personal host information sent at pairing/heartbeat."""
    return {"hostname": socket.gethostname()[:255],
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})"[:255],
            "agent_version": agent_version}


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
