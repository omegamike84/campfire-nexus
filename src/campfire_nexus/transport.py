"""SSRF-hardened, DNS-pinned outbound HTTP transport for Nexus ownership callbacks."""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any, Final, Protocol
from urllib.parse import urlsplit

import httpcore
import httpx

from campfire_nexus.ssrf import (
    SsrfValidationError,
    validate_and_resolve_callback_url,
)

NEXUS_CALLBACK_TIMEOUT_SECONDS: Final[float] = 8.0
NEXUS_CALLBACK_MAX_RESPONSE_BYTES: Final[int] = 512 * 1024  # 512 KiB hard cap


class NexusTransportError(RuntimeError):
    """Raised when an outbound domain-verification callback fails."""


@dataclass(frozen=True, slots=True)
class NexusHttpResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes
    resolved_ips: tuple[str, ...] = ()


class NexusHttpClientProtocol(Protocol):
    """Injectable protocol for callback HTTP calls (enables live ASGITransport tests)."""

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = NEXUS_CALLBACK_TIMEOUT_SECONDS,
        max_bytes: int = NEXUS_CALLBACK_MAX_RESPONSE_BYTES,
    ) -> NexusHttpResponse: ...

    async def post(
        self,
        url: str,
        *,
        content: bytes = b"",
        headers: dict[str, str] | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = NEXUS_CALLBACK_TIMEOUT_SECONDS,
        max_bytes: int = NEXUS_CALLBACK_MAX_RESPONSE_BYTES,
    ) -> NexusHttpResponse: ...


class _HttpCoreAsyncByteStream(httpx.AsyncByteStream):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class _PinnedAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    """Connects TCP strictly to pre-validated IPs to eliminate DNS-rebinding TOCTOU."""

    def __init__(self, expected_host: str, pinned_ips: tuple[str, ...]) -> None:
        self._expected_host = expected_host.strip().lower().strip("[]").rstrip(".")
        self._pinned_ips = pinned_ips
        self._delegate = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any | None = None,
    ) -> httpcore.AsyncNetworkStream:
        norm_host = host.strip().lower().strip("[]").rstrip(".")
        if norm_host != self._expected_host:
            raise httpcore.ConnectError(
                f"DNS-pinning guard refused unexpected host {host!r}"
            )
        if not self._pinned_ips:
            raise httpcore.ConnectError(
                f"DNS-pinning guard has no validated IP addresses for {host!r}"
            )
        last_exc: Exception | None = None
        for ip in self._pinned_ips:
            try:
                return await self._delegate.connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Unix sockets are forbidden by SSRF policy")

    async def sleep(self, seconds: float) -> None:
        await self._delegate.sleep(seconds)


_SHARED_SSL_CONTEXT: ssl.SSLContext | None = None


def _get_shared_ssl_context() -> ssl.SSLContext:
    global _SHARED_SSL_CONTEXT
    if _SHARED_SSL_CONTEXT is None:
        _SHARED_SSL_CONTEXT = httpx.create_ssl_context(verify=True)
    return _SHARED_SSL_CONTEXT


class _PinnedAsyncTransport(httpx.AsyncBaseTransport):
    """httpx transport pinning connections to resolved IPs while preserving Host/SNI."""

    def __init__(self, expected_host: str, pinned_ips: tuple[str, ...]) -> None:
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=_get_shared_ssl_context(),
            network_backend=_PinnedAsyncNetworkBackend(expected_host, pinned_ips),
            retries=0,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,  # type: ignore[arg-type]
            extensions=request.extensions,
        )
        try:
            resp = await self._pool.handle_async_request(req)
        except httpcore.TimeoutException as exc:
            raise httpx.TimeoutException(str(exc), request=request) from exc
        except httpcore.NetworkError as exc:
            raise httpx.ConnectError(str(exc), request=request) from exc
        except httpcore.ProtocolError as exc:
            raise httpx.RemoteProtocolError(str(exc), request=request) from exc
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_HttpCoreAsyncByteStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


async def _read_bounded_body(resp: httpx.Response, max_bytes: int) -> bytes:
    buf = bytearray()
    async for chunk in resp.aiter_bytes():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise NexusTransportError(
                f"Callback response exceeded {max_bytes} byte limit"
            )
    return bytes(buf)


class HttpNexusCallbackClient:
    """Production outbound callback client using DNS-pinned transport & zero redirects."""

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = NEXUS_CALLBACK_TIMEOUT_SECONDS,
        max_bytes: int = NEXUS_CALLBACK_MAX_RESPONSE_BYTES,
    ) -> NexusHttpResponse:
        try:
            normalized_url, resolved_ips = await asyncio.to_thread(
                validate_and_resolve_callback_url,
                url,
                allowlist=allowlist,
                resolve_dns=True,
            )
        except SsrfValidationError as exc:
            raise NexusTransportError(f"SSRF guard rejected URL: {exc}") from exc

        parsed = urlsplit(normalized_url)
        hostname = parsed.hostname or ""
        transport = _PinnedAsyncTransport(hostname, resolved_ips)
        bounded_timeout = min(max(float(timeout), 0.5), NEXUS_CALLBACK_TIMEOUT_SECONDS)
        bounded_max = min(max(int(max_bytes), 1024), NEXUS_CALLBACK_MAX_RESPONSE_BYTES)

        try:
            async with (
                asyncio.timeout(bounded_timeout),
                httpx.AsyncClient(
                    transport=transport,
                    follow_redirects=False,
                    timeout=bounded_timeout,
                    trust_env=False,
                ) as client,
                client.stream("GET", normalized_url, headers=headers) as resp,
            ):
                body = await _read_bounded_body(resp, bounded_max)
                return NexusHttpResponse(
                    status_code=resp.status_code,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    content=body,
                    resolved_ips=resolved_ips,
                )
        except TimeoutError as exc:
            raise NexusTransportError("Callback HTTP request timed out") from exc
        except httpx.HTTPError as exc:
            raise NexusTransportError(
                f"Callback HTTP request failed: {type(exc).__name__}"
            ) from exc
        finally:
            await transport.aclose()

    async def post(
        self,
        url: str,
        *,
        content: bytes = b"",
        headers: dict[str, str] | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = NEXUS_CALLBACK_TIMEOUT_SECONDS,
        max_bytes: int = NEXUS_CALLBACK_MAX_RESPONSE_BYTES,
    ) -> NexusHttpResponse:
        try:
            normalized_url, resolved_ips = await asyncio.to_thread(
                validate_and_resolve_callback_url,
                url,
                allowlist=allowlist,
                resolve_dns=True,
            )
        except SsrfValidationError as exc:
            raise NexusTransportError(f"SSRF guard rejected URL: {exc}") from exc

        parsed = urlsplit(normalized_url)
        hostname = parsed.hostname or ""
        transport = _PinnedAsyncTransport(hostname, resolved_ips)
        bounded_timeout = min(max(float(timeout), 0.5), NEXUS_CALLBACK_TIMEOUT_SECONDS)
        bounded_max = min(max(int(max_bytes), 1024), NEXUS_CALLBACK_MAX_RESPONSE_BYTES)

        try:
            async with (
                asyncio.timeout(bounded_timeout),
                httpx.AsyncClient(
                    transport=transport,
                    follow_redirects=False,
                    timeout=bounded_timeout,
                    trust_env=False,
                ) as client,
                client.stream("POST", normalized_url, headers=headers, content=content) as resp,
            ):
                body = await _read_bounded_body(resp, bounded_max)
                return NexusHttpResponse(
                    status_code=resp.status_code,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    content=body,
                    resolved_ips=resolved_ips,
                )
        except TimeoutError as exc:
            raise NexusTransportError("Mesh sync HTTP request timed out") from exc
        except httpx.HTTPError as exc:
            raise NexusTransportError(
                f"Mesh sync HTTP request failed: {type(exc).__name__}"
            ) from exc
        finally:
            await transport.aclose()
