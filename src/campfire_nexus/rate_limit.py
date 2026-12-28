"""Lightweight in-memory sliding-window rate limiter for Campfire Nexus."""

from __future__ import annotations

import ipaddress
import math
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from threading import Lock

from fastapi import HTTPException, Request, status

_EVICT_MIN_INTERVAL_SECONDS = 5.0
DAILY_WINDOW_SECONDS = 86_400.0


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with LRU eviction."""

    def __init__(
        self,
        *,
        max_keys: int = 16_384,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._lock = Lock()
        self._buckets: OrderedDict[str, tuple[deque[float], float]] = OrderedDict()
        self._max_keys = max_keys
        self._now_fn: Callable[[], float] = now_fn if now_fn is not None else time.monotonic
        self._last_evict_time: float | None = None

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._last_evict_time = None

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

    def check(
        self,
        key: str,
        *,
        limit: int,
        window_seconds: float,
        detail: str = "rate_limit_exceeded",
    ) -> None:
        if limit <= 0 or window_seconds <= 0:
            return
        now = float(self._now_fn())
        cutoff = now - window_seconds
        with self._lock:
            entry = self._buckets.get(key)
            if entry is None:
                if len(self._buckets) >= self._max_keys:
                    if (
                        self._last_evict_time is None
                        or (now - self._last_evict_time) >= _EVICT_MIN_INTERVAL_SECONDS
                    ):
                        self._last_evict_time = now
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
                    detail=detail,
                    headers={"Retry-After": str(retry_after)},
                )
            hits.append(now)


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_ip(raw: str) -> IPAddress | None:
    try:
        ip = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_trusted_proxy(ip: IPAddress, trusted_networks: tuple[IPNetwork, ...]) -> bool:
    return any(ip.version == net.version and ip in net for net in trusted_networks)


def _format_client_key(ip: IPAddress) -> str:
    if isinstance(ip, ipaddress.IPv6Address):
        # Bucket IPv6 addresses by /64 prefix to prevent trivial rotation across interface IDs.
        # IPv4-mapped IPv6 addresses are already unwrapped to IPv4Address by _parse_ip.
        return str(ipaddress.IPv6Network((ip, 64), strict=False))
    return str(ip)


def extract_client_key(
    request: Request,
    *,
    trusted_proxy_cidrs: tuple[IPNetwork, ...] = (),
    trust_proxy_headers: bool = False,
) -> str:
    """Return a bounded client identifier for rate limiting without storing IPs.

    IPv6 addresses are bucketed by ``/64`` network prefix to prevent quota bypass via
    interface-ID rotation. ``X-Forwarded-For`` is ignored unless ``request.client.host``
    falls inside an explicitly configured ``trusted_proxy_cidrs`` entry. When trusted,
    walks hops from right to left and returns the first (rightmost) non-trusted-proxy IP
    so client-supplied leftmost entries cannot spoof rate-limit buckets.
    """
    del trust_proxy_headers  # Legacy flag; explicit trusted_proxy_cidrs is required.
    peer_raw = request.client.host if (request.client and request.client.host) else ""
    if not peer_raw:
        return "unknown"
    peer_ip = _parse_ip(peer_raw)
    if peer_ip is None:
        return peer_raw
    if trusted_proxy_cidrs and _is_trusted_proxy(peer_ip, trusted_proxy_cidrs):
        xff_values = request.headers.getlist("x-forwarded-for")
        if xff_values:
            raw_hops = ",".join(xff_values).split(",")
            for hop in reversed(raw_hops):
                candidate = hop.strip()
                if not candidate:
                    continue
                hop_ip = _parse_ip(candidate)
                if hop_ip is None:
                    # Malformed hop stops rightward trust walk; fall back to peer IP.
                    return _format_client_key(peer_ip)
                if not _is_trusted_proxy(hop_ip, trusted_proxy_cidrs):
                    return _format_client_key(hop_ip)
    return _format_client_key(peer_ip)
