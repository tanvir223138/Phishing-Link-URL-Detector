# cache_utils.py
"""
Lightweight TTL (time-to-live) cache used to stabilize network-dependent
security checks (WHOIS, crt.sh, DNS, live page fetches, etc.).

WHY THIS EXISTS:
Several checks in security_checks.py / detector.py hit live external
services (crt.sh, WHOIS, the target website itself) on every single
analysis. Those calls occasionally time out or behave differently between
two back-to-back requests for the *same* URL (slow server, rate limiting,
a page that loads a form asynchronously, etc.). Because the risk score is
built by summing many small signals, one flaky signal flipping between
"present" and "absent" is enough to move the same link from "Safe" to
"Suspicious" (or back) between two scans a few seconds apart, which is
exactly the inconsistent-history behavior observed in history.json
(the same URL alternating between score 20 and 40).

Caching each network-dependent function's result for a short TTL means a
given URL/domain will resolve to the *same* underlying evidence for the
whole cache window, so repeated scans of the same link give the same
verdict. Once the TTL expires, a fresh check is made (so real changes to
a site are still eventually detected).
"""

import time
import threading

DEFAULT_TTL = 300  # seconds


class TTLCache:
    def __init__(self, ttl=DEFAULT_TTL):
        self.ttl = ttl
        self._store = {}
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            item = self._store.get(key)
            if not item:
                return None, False
            value, expires_at = item
            if time.time() > expires_at:
                del self._store[key]
                return None, False
            return value, True

    def set(self, key, value):
        with self._lock:
            self._store[key] = (value, time.time() + self.ttl)

    def clear(self):
        with self._lock:
            self._store.clear()


def ttl_cache(ttl=DEFAULT_TTL):
    """
    Decorator that caches a function's return value per input arguments
    for `ttl` seconds. Use on functions that call out to the network so
    that repeated lookups for the same URL/domain within the TTL window
    return an identical result instead of re-querying a possibly-flaky
    external service.
    """
    def decorator(func):
        store = TTLCache(ttl)

        def wrapper(*args, **kwargs):
            key = (args, tuple(sorted(kwargs.items())))
            cached, hit = store.get(key)
            if hit:
                return cached
            result = func(*args, **kwargs)
            store.set(key, result)
            return result

        wrapper.cache = store  # exposed in case a route wants to force-clear it
        return wrapper

    return decorator
