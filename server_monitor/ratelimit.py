"""
server_monitor/ratelimit.py
Bounded in-memory sliding-window rate limiter (fixes audit S7/S8).

  - memory is capped: at most `max_tracked` IPs are remembered (LRU)
  - each IP keeps at most `max_requests + 1` timestamps
  - `should_alert()` throttles alerts to one per IP per `alert_cooldown`

Still per-process: for several servers/workers use a shared store
(e.g. Redis) - documented as a known limitation.
"""

import threading
import time
from collections import OrderedDict, deque


class RateLimiter:
    def __init__(self, max_requests=60, window_seconds=10, max_tracked=10_000, alert_cooldown=300):
        self.max_requests = max_requests
        self.window = window_seconds
        self.max_tracked = max_tracked
        self.alert_cooldown = alert_cooldown
        self._hits = OrderedDict()
        self._alerted = OrderedDict()
        self._lock = threading.Lock()

    def hit(self, key, now=None):
        """Record a request. Returns True if the key is over the limit."""
        now = now if now is not None else time.monotonic()
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                q = deque(maxlen=self.max_requests + 1)
                self._hits[key] = q
                if len(self._hits) > self.max_tracked:
                    self._hits.popitem(last=False)
            else:
                self._hits.move_to_end(key)
            start = now - self.window
            while q and q[0] < start:
                q.popleft()
            q.append(now)
            return len(q) > self.max_requests

    def should_alert(self, key, now=None):
        now = now if now is not None else time.monotonic()
        with self._lock:
            last = self._alerted.get(key)
            if last is not None and now - last < self.alert_cooldown:
                return False
            self._alerted[key] = now
            self._alerted.move_to_end(key)
            if len(self._alerted) > self.max_tracked:
                self._alerted.popitem(last=False)
            return True

    def tracked(self):
        return len(self._hits)
