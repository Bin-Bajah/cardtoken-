"""Sliding-window rate limit per endpoint and caller. A limit of 0 is off."""
import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, limits: dict, window: float = 60.0, clock=time.monotonic):
        self.limits, self.window, self.clock = limits, window, clock
        self.calls: dict = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, endpoint: str, caller: str) -> bool:
        limit = self.limits[endpoint]
        if not limit:
            return True
        with self.lock:
            seen, now = self.calls[endpoint, caller], self.clock()
            while seen and now - seen[0] >= self.window:
                seen.popleft()
            if len(seen) >= limit:
                return False
            seen.append(now)
            return True
