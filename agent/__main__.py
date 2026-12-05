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
    su = sub.add_parser("uninstall")
    su.add_argument("--yes", action="store_true", help="confirm deletion of local agent data")
    args = p.parse_args(argv)
    d = os.path.abspath(args.data_dir)

    if args.cmd == "pair":
        cfg = pair(d, args.server, args.code, VERSION, verify_tls=args.ca_bundle or True)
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
