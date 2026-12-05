"""
Windows Agent command line.

    python -m agent pair --server https://your-dashboard --code ABCD-EFGH-JKLM
    python -m agent add-path "C:\\Users\\you\\Documents\\Penting"
    python -m agent remove-path "C:\\..."
    python -m agent run                 # monitor + sync (Ctrl+C to stop)
    python -m agent status              # config, queue size, last sync
    python -m agent sync                # upload queued events once and exit
    python -m agent stop                # ask a running agent to stop
    python -m agent uninstall --yes     # stop and delete local agent data

The agent installs no Windows service, changes no system settings and needs
no administrator rights. Data lives in --data-dir (default: ./agent_data,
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
    sub.add_parser("run")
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
    if args.cmd == "run":
        from agent.runtime import AgentRuntime
        AgentRuntime(d, source=source).run()
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
