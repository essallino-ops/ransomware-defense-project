"""
Server Monitor command line (protected demo site + central API sync).

    python -m server_monitor pair --server https://your-dashboard --code ABCD-EFGH-JKLM
    python -m server_monitor add-path "C:\\inetpub\\wwwroot"     # optional: FIM on the web root
    python -m server_monitor run [--host 127.0.0.1 --port 8080]
    python -m server_monitor status | sync | stop | uninstall --yes

`run` serves the protected site with waitress (production WSGI server) and,
in background threads, uploads queued security events to the central API
and (if folders were added) monitors the web root for file tampering.
"""

import argparse
import os
import sys
import threading

from server_monitor import DEFAULTS, create_monitor_app

DATA = os.environ.get("MONITOR_DATA_DIR") or DEFAULTS["DATA_DIR"]


def run(data_dir, host, port):
    from waitress import serve
    from shared.agent_config import load_config
    from shared.uploader import Uploader
    from agent import VERSION
    from shared.agent_config import device_info

    app = create_monitor_app({"DATA_DIR": data_dir})
    ctx = app.extensions["monitor"]
    cfg = load_config(data_dir)
    stop = threading.Event()
    if cfg.paired:
        up = Uploader(ctx.queue, cfg.server_url, cfg.credential(), verify_tls=cfg.verify_tls)
        hb = lambda: {**device_info(VERSION), "health": {"component": "server_monitor", **ctx.store.stats(),  # noqa: E731
                                                         "queued_events": ctx.queue.stats()["queued"]}}
        threading.Thread(target=up.run_forever, args=(stop,), kwargs={"heartbeat_info": hb}, daemon=True).start()
        print(f"[server_monitor] syncing events to {cfg.server_url}")
    else:
        print("[server_monitor] not paired: events are queued locally until you run 'pair'")
    if cfg.watch_paths:
        from agent.fim import Baseline, Detector
        from agent.paths import validate_watch_path
        from agent.watcher import DetectorHandler
        from watchdog.observers import Observer
        det = Detector(cfg, ctx.queue, Baseline(os.path.join(data_dir, "baseline.db")), source="server_monitor")
        paths = [validate_watch_path(p) for p in cfg.watch_paths]
        print(f"[server_monitor] web-root FIM baseline: {det.build_baseline(paths)} files")
        obs = Observer()
        for p in paths:
            obs.schedule(DetectorHandler(det), p, recursive=True)
        obs.daemon = True
        obs.start()
    print(f"[server_monitor] protected site on http://{host}:{port}  (put HTTPS reverse proxy in front for production)")
    try:
        serve(app, host=host, port=port, threads=8)
    finally:
        stop.set()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "run":
        p = argparse.ArgumentParser(prog="python -m server_monitor run")
        p.add_argument("run")
        p.add_argument("--data-dir", default=DATA)
        p.add_argument("--host", default=os.environ.get("MONITOR_HOST", "127.0.0.1"))
        p.add_argument("--port", type=int, default=int(os.environ.get("MONITOR_PORT", 8080)))
        a = p.parse_args(argv)
        run(os.path.abspath(a.data_dir), a.host, a.port)
        return 0
    from agent.__main__ import main as agent_main
    return agent_main(argv, prog="server_monitor", source="server_monitor", default_data=DATA)


if __name__ == "__main__":
    sys.exit(main())
