"""
shared/uploader.py
Uploads queued events to the central API over HTTPS with the device's
unique credential, using batches, exponential backoff with jitter, and
acknowledgement-based deletion (see shared/queue.py).

Server contract (POST /api/v1/agent/events):
    request : {"events": [ ...event dicts... ]}
    response: {"accepted": [uid...], "duplicates": [uid...],
               "rejected": [{"event_uid": uid, "error": "..."}]}

The transport is pluggable (anything with a requests-like .post()) so the
automated tests can run the real uploader against the Flask test client and
simulate the network going down.
"""

import random
import threading
import time
from urllib.parse import urlparse

from shared.events import utcnow

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class CredentialRejected(Exception):
    """The server says our credential is invalid/revoked (401/403)."""


def check_server_url(url, allow_insecure_localhost=True):
    """Only HTTPS is allowed, except plain HTTP to this machine for development."""
    p = urlparse(url)
    if p.scheme == "https" and p.hostname:
        return url.rstrip("/")
    if p.scheme == "http" and allow_insecure_localhost and p.hostname in LOCAL_HOSTS:
        return url.rstrip("/")
    raise ValueError("server URL must use https:// (http:// is only allowed for localhost)")


class Uploader:
    def __init__(self, queue, server_url, credential, transport=None, batch_size=100,
                 base_delay=2.0, max_delay=300.0, timeout=15, verify_tls=True):
        self.queue = queue
        self.server_url = check_server_url(server_url)
        self.credential = credential
        if transport is None:
            import requests
            transport = requests.Session()
        self.transport = transport
        self.batch_size = batch_size
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.consecutive_failures = 0
        self.credential_rejected = False

    # ------------------------------------------------------------ helpers
    def _headers(self):
        return {"Authorization": f"Bearer {self.credential}", "Content-Type": "application/json"}

    def _post(self, path, payload):
        kwargs = {"json": payload, "headers": self._headers(), "timeout": self.timeout}
        if self.verify_tls is not True:
            kwargs["verify"] = self.verify_tls
        return self.transport.post(self.server_url + path, **kwargs)

    def next_delay(self):
        """Exponential backoff with full jitter, capped at max_delay."""
        if self.consecutive_failures == 0:
            return 0.0
        exp = min(self.max_delay, self.base_delay * (2 ** (self.consecutive_failures - 1)))
        return random.uniform(exp / 2, exp)

    # --------------------------------------------------------------- sync
    def sync_once(self):
        """Send one batch. Returns a dict describing what happened."""
        if self.credential_rejected:
            return {"status": "auth_failed", "sent": 0}
        batch = self.queue.fetch_batch(self.batch_size)
        if not batch:
            return {"status": "idle", "sent": 0}
        uids = [e["event_uid"] for e in batch]
        try:
            resp = self._post("/api/v1/agent/events", {"events": batch})
        except Exception as e:  # network down, DNS failure, TLS error...
            return self._fail(uids, f"offline: {type(e).__name__}", "offline")

        if resp.status_code in (401, 403):
            self.credential_rejected = True
            self.queue.set_state("last_sync_status", "auth_failed")
            raise CredentialRejected(f"server rejected the device credential (HTTP {resp.status_code})")
        if resp.status_code == 429 or resp.status_code >= 500:
            return self._fail(uids, f"HTTP {resp.status_code}", "server_error")
        if resp.status_code != 200:
            return self._fail(uids, f"HTTP {resp.status_code}", "client_error")

        body = resp.json()
        acked = list(body.get("accepted", [])) + list(body.get("duplicates", []))
        acked = [u for u in acked if u in set(uids)]  # only ack what we actually sent
        self.queue.ack(acked)
        for item in body.get("rejected", []):
            if item.get("event_uid") in uids:
                self.queue.dead_letter(item["event_uid"], item.get("error", "rejected"))
        self.consecutive_failures = 0
        self.queue.set_state("last_sync_ok", utcnow().isoformat())
        self.queue.set_state("last_sync_status", "ok")
        return {"status": "ok", "sent": len(batch), "acked": len(acked),
                "rejected": len(body.get("rejected", []))}

    def _fail(self, uids, error, status):
        self.consecutive_failures += 1
        delay = self.next_delay()
        self.queue.mark_retry(uids, delay, error)
        self.queue.set_state("last_sync_status", status)
        return {"status": status, "sent": 0, "retry_in": round(delay, 1), "error": error}

    def drain(self, max_batches=50):
        """Send batches until the queue is empty or a failure happens."""
        results = []
        for _ in range(max_batches):
            r = self.sync_once()
            results.append(r)
            if r["status"] != "ok":
                break
        return results

    def heartbeat(self, info):
        try:
            resp = self._post("/api/v1/agent/heartbeat", info)
        except Exception:
            return False
        if resp.status_code in (401, 403):
            self.credential_rejected = True
            raise CredentialRejected(f"server rejected the device credential (HTTP {resp.status_code})")
        return resp.status_code == 200

    def run_forever(self, stop_event: threading.Event, idle_interval=5.0,
                    heartbeat_interval=60.0, heartbeat_info=None):
        last_hb = 0.0
        while not stop_event.is_set():
            try:
                if heartbeat_info and time.monotonic() - last_hb > heartbeat_interval:
                    self.heartbeat(heartbeat_info())
                    last_hb = time.monotonic()
                r = self.sync_once()
            except CredentialRejected as e:
                print(f"[uploader] {e}. Uploading stopped; events stay queued locally.")
                return
            wait = idle_interval if r["status"] in ("idle",) else (
                0.2 if r["status"] == "ok" else r.get("retry_in", idle_interval))
            stop_event.wait(max(wait, 0.2))
