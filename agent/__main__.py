"""
Windows Agent command line.

    python -m agent pair --server https://your-dashboard --code ABCD-EFGH-JKLM
    python -m agent add-path "C:\\Users\\you\\Documents\\Penting"
    python -m agent remove-path "C:\\..."
    python -m agent run                 # monitor + sync (Ctrl+C to stop)
    python -m agent status              # config, queue size, last sync
    python -m agent sync                # upload queued events once and exit
    python -m agent stop                # ask a running agent to stop
    python -m agent autostart install   # start at Windows logon (per-user task)
    python -m agent autostart status
    python -m agent autostart remove
    python -m agent uninstall --yes     # stop and delete local agent data
    python -m agent backup-status       # how many file versions are backed up
    python -m agent restore "C:\\...\\Penting" [--before "2026-12-06 14:00"] [--to D:\\Pulih]
                                        # copy backed-up files into a NEW folder (never overwrites)
    python -m agent notify-test         # show a test pop-up notification
    python -m agent defender-status     # Microsoft Defender status (read-only)

The agent installs no Windows service and needs no administrator rights.
`autostart install` only adds a per-user Task Scheduler task (removable). Data lives in --data-dir (default: ./agent_data,
or the RDF_AGENT_DATA environment variable).
"""

import argparse
import json
import os
import shutil
import sys

from agent import VERSION
from agent.paths import PathPolicyError, validate_watch_path
from shared.agent_config import load_config, pair, save_config
from shared.queue import EventQueue

DEFAULT_DATA = os.environ.get("RDF_AGENT_DATA") or os.path.join(os.getcwd(), "agent_data")


def main(argv=None, prog="agent", source="windows_agent", default_data=DEFAULT_DATA):
    p = argparse.ArgumentParser(prog=f"python -m {prog}", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--data-dir", default=default_data)
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("pair", help="pair this device using a one-time activation code")
    sp.add_argument("--server", required=True)
    sp.add_argument("--code", required=True)
    sp.add_argument("--ca-bundle", help="custom CA file for a self-signed HTTPS dev server")
    for name in ("add-path", "remove-path"):
        sub.add_parser(name).add_argument("path")
    rp = sub.add_parser("run")
    rp.add_argument("--log-file", help="write output to this file (used by autostart; rotated at 5 MB)")
    ap = sub.add_parser("autostart", help="start the agent automatically at Windows logon (per-user task)")
    ap.add_argument("action", choices=["install", "remove", "status"])
    sub.add_parser("status")
    sub.add_parser("sync")
    sub.add_parser("stop")
    sub.add_parser("backup-status")
    rs = sub.add_parser("restore", help="restore backed-up versions of a watched folder into a NEW folder")
    rs.add_argument("folder", help="the watched folder whose files you want back")
    rs.add_argument("--before", help='local time "YYYY-MM-DD HH:MM": take the newest version saved before this '
                                     "(default: just before the last ransomware alert, else now)")
    rs.add_argument("--to", help="destination folder (default: <data-dir>/restored/<timestamp>/<folder name>)")
    sub.add_parser("notify-test")
    sub.add_parser("defender-status")
    su = sub.add_parser("uninstall")
    su.add_argument("--yes", action="store_true", help="confirm deletion of local agent data")
    args = p.parse_args(argv)
    d = os.path.abspath(args.data_dir)

    if args.cmd == "pair":
        ca = None
        if args.ca_bundle:
            ca = os.path.abspath(args.ca_bundle)  # absolute: autostart runs from another folder
            if not os.path.isfile(ca):
                print(f"CA file not found: {ca}")
                return 2
        try:
            cfg = pair(d, args.server.strip(), args.code.strip(), VERSION, verify_tls=ca or True)
        except Exception as e:  # show a clear message instead of a traceback
            print(f"Pairing gagal: {_pair_error_hint(e, args.server)}")
            return 2
        print(f"Paired as device '{cfg.device_name}' ({cfg.device_id}). Credential stored encrypted in {d}.")
        return 0

    cfg = load_config(d)
    if args.cmd == "add-path":
        try:
            path = validate_watch_path(args.path)
        except PathPolicyError as e:
            print(f"Refused: {e}")
            return 2
        if path not in cfg.watch_paths:
            cfg.watch_paths.append(path)
            save_config(d, cfg)
        print(f"Watching: {cfg.watch_paths}")
        return 0
    if args.cmd == "remove-path":
        full = os.path.abspath(args.path)
        cfg.watch_paths = [x for x in cfg.watch_paths if os.path.normcase(x) != os.path.normcase(full)]
        save_config(d, cfg)
        print(f"Watching: {cfg.watch_paths}")
        return 0
    if args.cmd == "status":
        q = EventQueue(os.path.join(d, "event_queue.db")).stats() if os.path.exists(d) else {}
        print(json.dumps({"version": VERSION, "data_dir": d, "paired": cfg.paired, "server": cfg.server_url,
                          "device_id": cfg.device_id, "device_name": cfg.device_name,
                          "watch_paths": cfg.watch_paths, "queue": q}, indent=2))
        return 0
    if args.cmd == "stop":
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "STOP"), "w").close()
        print("Stop requested. The running agent will exit within a few seconds.")
        return 0
    if args.cmd == "uninstall":
        if not args.yes:
            print(f"This deletes all local agent data in {d} (config, credential, unsent events, baseline).\n"
                  "Re-run with --yes to confirm. Revoke the device in the dashboard as well.")
            return 1
        if prog == "agent" and os.name == "nt":
            from agent import autostart
            if autostart.status(d) is not None:
                try:
                    print(f"Removed scheduled task '{autostart.remove(d)}'.")
                except RuntimeError as e:
                    print(e)
        if os.path.isdir(d):
            try:
                shutil.rmtree(d)
            except OSError as e:
                print(f"Could not delete {d}: {e}\nStop the agent first (python -m {prog} stop), then retry.")
                return 1
        print("Local agent data removed. Canary files (~rdf_canary_*.txt) in watched folders can be deleted manually.")
        return 0
    if args.cmd == "sync":
        from agent.runtime import AgentRuntime
        rt = AgentRuntime(d, source=source)
        print(json.dumps(rt.uploader.drain(), indent=2))
        return 0
    if args.cmd == "autostart":
        return _autostart(args.action, d, cfg, prog)
    if args.cmd in ("backup-status", "restore"):
        return _backup_cmd(args, d)
    if args.cmd == "notify-test":
        from agent.notifier import Notifier
        n = Notifier(background=False)
        n.notify("Uji notifikasi RDF", "Jika Anda melihat pesan ini, notifikasi peringatan ransomware berfungsi.",
                 force=True)
        print("Test notification sent (check the bottom-right corner of the screen).")
        return 0
    if args.cmd == "defender-status":
        from agent import defender
        try:
            data = defender.run_query()
        except (RuntimeError, ValueError, OSError) as e:
            print(f"Could not read Microsoft Defender status: {e}")
            return 1
        out = defender.summarize(data)
        out["recent_detections"] = [
            {"threat": (data.get("threats") or {}).get(str(x.get("threat_id")), {}).get("name"),
             "detected_at": x.get("at"), "action_success": x.get("action_success")}
            for x in (data.get("detections") or [])][-5:]
        print(json.dumps(out, indent=2))
        print("(read-only: this command never changes Defender settings)")
        return 0
    if args.cmd == "run":
        if args.log_file or sys.stdout is None:  # pythonw.exe has no console
            _redirect_output(args.log_file or os.path.join(d, "agent.log"))
        lock = _single_instance_lock(d)
        if lock is None:
            print(f"[agent] another agent is already running for {d}; exiting.")
            return 3
        from agent.runtime import AgentRuntime
        AgentRuntime(d, source=source).run()
        return 0
    return 1


def _backup_cmd(args, d):
    import time
    from datetime import datetime
    from agent.backup import VersionedBackup
    from agent.fim import Detector
    bdir = os.path.join(d, "backups")
    if not os.path.isdir(bdir):
        print("No backup yet. It is created automatically while the agent runs (backup_enabled=true).")
        return 1
    b = VersionedBackup(bdir)
    last_alert = b.meta("last_critical_at")
    if args.cmd == "backup-status":
        st = b.stats()
        st["last_critical_alert"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(last_alert))) \
            if last_alert else None
        st["backup_dir"] = bdir
        print(json.dumps(st, indent=2))
        return 0
    if args.before:
        try:
            before = datetime.strptime(args.before, "%Y-%m-%d %H:%M").timestamp()
        except ValueError:
            print('Use --before "YYYY-MM-DD HH:MM" (local time).')
            return 2
    elif last_alert:
        before = float(last_alert) - 1  # versions saved before the last ransomware alert
    else:
        before = time.time()
    dest = os.path.abspath(args.to) if args.to else os.path.join(
        d, "restored", time.strftime("%Y%m%d-%H%M%S"), os.path.basename(os.path.abspath(args.folder).rstrip("\\/")))
    if os.path.exists(dest) and os.listdir(dest):
        print(f"Refused: destination {dest} is not empty (restore never overwrites files).")
        return 2
    try:
        restored = b.restore(args.folder, dest, before=before,
                             skip=lambda rel: Detector.is_canary(rel))
    except ValueError as e:
        print(f"Refused: {e}")
        return 2
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(before))
    if not restored:
        print(f"No backed-up versions of {args.folder} from before {when}.")
        return 1
    print(f"Restored {len(restored)} file(s) (versions saved before {when}) into:\n  {dest}\n"
          "Check them, then copy what you need back yourself. Nothing in the original folder was changed.")
    return 0


def _pair_error_hint(e, server):
    """Plain-language explanation of a pairing failure."""
    name = type(e).__name__
    text = str(e)
    if isinstance(e, ValueError) and "https" in text:
        return (f"alamat dashboard '{server}' tidak valid. Harus diawali https://, "
                "contoh: https://P-BALAP:8443")
    if name == "SSLError":
        return ("sertifikat dashboard tidak dipercaya. Pakai --ca-bundle rdf-lan-ca.crt "
                "(file dari folder instance\\tls di laptop dashboard).")
    if name in ("ConnectionError", "ConnectTimeout", "ReadTimeout", "Timeout"):
        return (f"tidak bisa menghubungi {server}. Pastikan satu Wi-Fi dengan laptop dashboard, "
                "jendela 'RDF Dashboard HTTPS' menyala, dan alamatnya benar (coba IP, mis. https://192.168.1.9:8443).")
    if isinstance(e, RuntimeError):
        return f"{text.replace('Pairing failed: ', '')} Buat kode baru di dashboard (berlaku 30 menit, sekali pakai)."
    return f"{name}: {text[:300]}"


def _autostart(action, d, cfg, prog):
    from agent import autostart
    if prog != "agent":
        print("autostart is only available for the Windows Agent.")
        return 2
    if action == "status":
        st = autostart.status(d)
        print(json.dumps(st, indent=2) if st else "Autostart is not installed.")
        return 0
    if action == "remove":
        try:
            print(f"Removed scheduled task '{autostart.remove(d)}'. The agent will no longer start at logon "
                  f"(a running agent keeps running until 'python -m agent stop').")
        except RuntimeError as e:
            print(e)
            return 1
        return 0
    if not cfg.paired or not cfg.watch_paths:
        print("Pair the agent and add at least one folder (add-path) before enabling autostart.")
        return 2
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        name = autostart.install(d, root)
        autostart.start_now(d)
    except RuntimeError as e:
        print(e)
        return 1
    print(f"Installed per-user scheduled task '{name}' (runs at your logon, no admin rights) and started it now.\n"
          f"Log: {os.path.join(d, 'agent.log')}\nRemove with: python -m agent autostart remove")
    return 0


class _RotatingWriter:
    """Minimal line-buffered log writer, rotated to <file>.1 at 5 MB."""
    MAX = 5 * 1024 * 1024

    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._open()

    def _open(self):
        self.f = open(self.path, "a", encoding="utf-8", buffering=1)

    def write(self, s):
        if self.f.tell() > self.MAX:
            self.f.close()
            os.replace(self.path, self.path + ".1")
            self._open()
        return self.f.write(s)

    def flush(self):
        self.f.flush()


def _redirect_output(path):
    import time
    w = _RotatingWriter(path)
    sys.stdout = sys.stderr = w
    print(f"--- agent start {time.strftime('%Y-%m-%d %H:%M:%S')} (pid {os.getpid()}) ---")


def _single_instance_lock(d):
    """Hold an OS lock on <data_dir>/agent.lock for the life of the process; None if already held."""
    os.makedirs(d, exist_ok=True)
    f = open(os.path.join(d, "agent.lock"), "a+")
    try:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


if __name__ == "__main__":
    sys.exit(main())
