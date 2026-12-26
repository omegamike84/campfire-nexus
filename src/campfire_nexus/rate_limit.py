"""Lightweight in-memory sliding-window rate limiter for Campfire Nexus."""

from __future__ import annotations

import ipaddress
import math
import time
from collections import OrderedDict, deque
from threading import Lock

from fastapi import HTTPException, Request, status

_EVICT_MIN_INTERVAL_SECONDS = 5.0


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with LRU eviction."""

    def __init__(self, *, max_keys: int = 16_384) -> None:
        self._lock = Lock()
        self._buckets: OrderedDict[str, tuple[deque[float], float]] = OrderedDict()
        self._max_keys = max_keys
        self._last_evict_monotonic: float = 0.0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._last_evict_monotonic = 0.0

    def _evict_stale(self, now: float) -> None:
        stale_keys = [
            key
            for key, (hits, bucket_window) in self._buckets.items()
            if not hits or hits[-1] <= (now - bucket_window)
        ]
        for key in stale_keys:
            self._buckets.pop(key, None)
        while len(self._buckets) >= self._max_keys:
            self._buckets.popitem(last=False)

    def check(self, key: str, *, limit: int, window_seconds: float) -> None:
        if limit <= 0 or window_seconds <= 0:
            return
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            entry = self._buckets.get(key)
            if entry is None:
                if len(self._buckets) >= self._max_keys:
                    if (
                        self._last_evict_monotonic == 0.0
                        or (now - self._last_evict_monotonic) >= _EVICT_MIN_INTERVAL_SECONDS
                    ):
                        self._last_evict_monotonic = now
                        self._evict_stale(now)
                    else:
                        self._buckets.popitem(last=False)
                hits: deque[float] = deque()
                self._buckets[key] = (hits, window_seconds)
            else:
                hits, existing_window = entry
                if existing_window != window_seconds:
                    self._buckets[key] = (hits, window_seconds)
                self._buckets.move_to_end(key)
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= limit:
                retry_after = max(1, math.ceil(hits[0] + window_seconds - now))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="rate_limit_exceeded",
                    headers={"Retry-After": str(retry_after)},
                )
            hits.append(now)


def extract_client_key(request: Request, *, trust_proxy_headers: bool = False) -> str:
    """Return a bounded client identifier for rate limiting without storing IPs."""
    if trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            candidate = xff.split(",")[0].strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
    if request.client and request.client.host:
        return request.client.host
    return "unknown"
