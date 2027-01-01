"""Strict SSRF validation and DNS resolution for Campfire Nexus callbacks."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterable
from urllib.parse import urlsplit, urlunsplit

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_NAT64_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_USE_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")
_TEREDO_NETWORK = ipaddress.ip_network("2001:0000::/32")
_OBFUSCATED_IPV4_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
_CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


class SsrfValidationError(ValueError):
    """Raised when a callback URL violates SSRF security policy."""


def normalize_hostname(host: str) -> str:
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.rstrip(".")


def _normalize_allowlist(allowlist: Iterable[str]) -> set[str]:
    return {normalize_hostname(item) for item in allowlist if normalize_hostname(item)}


def _has_control_or_whitespace(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def _unwrap_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
        if addr.teredo is not None:
            return addr.teredo[1]
        if addr in _NAT64_NETWORK:
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def _check_ip_allowed(
    raw_addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
) -> None:
    if isinstance(raw_addr, ipaddress.IPv6Address):
        if raw_addr in _NAT64_NETWORK:
            raise SsrfValidationError(f"Callback IP {raw_addr} is blocked (NAT64)")
        if raw_addr in _NAT64_LOCAL_USE_NETWORK:
            raise SsrfValidationError(f"Callback IP {raw_addr} is blocked (NAT64 local-use)")
        if raw_addr in _TEREDO_NETWORK:
            raise SsrfValidationError(f"Callback IP {raw_addr} is blocked (Teredo)")
    addr = _unwrap_ip(raw_addr)
    if addr in _CLOUD_METADATA_IPS:
        raise SsrfValidationError(f"Callback IP {addr} is blocked (cloud metadata)")
    if addr.is_link_local:
        raise SsrfValidationError(f"Callback IP {addr} is blocked (link-local)")
    if addr.is_multicast:
        raise SsrfValidationError(f"Callback IP {addr} is blocked (multicast)")
    if addr.is_unspecified:
        raise SsrfValidationError(f"Callback IP {addr} is blocked (unspecified)")
    if addr.is_reserved:
        raise SsrfValidationError(f"Callback IP {addr} is blocked (reserved)")

    if not allow_private:
        if addr.is_loopback:
            raise SsrfValidationError(f"Callback IP {addr} is blocked (loopback)")
        if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
            raise SsrfValidationError(f"Callback IP {addr} is blocked (CGNAT)")
        if addr.is_private:
            raise SsrfValidationError(f"Callback IP {addr} is blocked (private network)")


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse POSIX inet_aton-style obfuscated IPv4 literals (decimal, octal, hex, short)."""
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    if not all(_OBFUSCATED_IPV4_PART_RE.fullmatch(part) for part in parts):
        return None

    values: list[int] = []
    for part in parts:
        if part.startswith(("0x", "0X")):
            values.append(int(part, 16))
        elif len(part) > 1 and part.startswith("0"):
            values.append(int(part, 8))
        else:
            values.append(int(part, 10))

    if len(values) == 1:
        if not (0 <= values[0] <= 0xFFFFFFFF):
            return None
        packed = values[0]
    elif len(values) == 2:
        if not (0 <= values[0] <= 0xFF and 0 <= values[1] <= 0xFFFFFF):
            return None
        packed = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if not (0 <= values[0] <= 0xFF and 0 <= values[1] <= 0xFF and 0 <= values[2] <= 0xFFFF):
            return None
        packed = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if not all(0 <= val <= 0xFF for val in values):
            return None
        packed = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]

    return ipaddress.IPv4Address(packed)


def _parse_literal_ip(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if "%" in host:
        raise SsrfValidationError("Callback IP zone identifiers (%) are blocked")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return _parse_obfuscated_ipv4(host)


def is_host_allowlisted(host: str, allowlist: Iterable[str]) -> bool:
    norm_host = normalize_hostname(host)
    return bool(norm_host and norm_host in _normalize_allowlist(allowlist))


def ip_to_subnet_prefix(ip_text: str) -> str | None:
    """Map an IPv4 address to its ``/24`` prefix or an IPv6 address to its ``/48`` prefix."""
    cleaned = (ip_text or "").strip()
    if not cleaned:
        return None
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        return None
    try:
        parsed = _parse_literal_ip(cleaned)
    except SsrfValidationError:
        return None
    if parsed is None:
        return None
    addr = _unwrap_ip(parsed)
    mask = 24 if isinstance(addr, ipaddress.IPv4Address) else 48
    return str(ipaddress.ip_network(f"{addr}/{mask}", strict=False))


def validate_and_resolve_callback_url(
    url: str,
    *,
    allowlist: Iterable[str] = (),
    resolve_dns: bool = True,
    allow_query: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """Validate an outbound Nexus callback URL and return ``(normalized_url, resolved_ips)``.

    - Enforces ``https://`` unless hostname is explicitly listed in ``allowlist``.
    - Forbids userinfo (``@``), fragments (``#``), control chars, whitespace, and ``%`` zones.
    - Forbids query strings unless ``allow_query=True``.
    - Blocks loopback, private, CGNAT (``100.64.0.0/10``), link-local, multicast, reserved,
      unspecified, NAT64 (``64:ff9b::/96``, ``64:ff9b:1::/48``), Teredo (``2001:0000::/32``),
      and cloud metadata IPs on both literal (including obfuscated IPv4, IPv4-mapped IPv6,
      and ``sixtofour``) and resolved DNS answers.
    - Link-local, NAT64, Teredo, and cloud metadata IPs remain blocked even when allowlisted.
    """
    if not isinstance(url, str):
        raise SsrfValidationError("Callback URL must be a string")
    raw = url.strip()
    if not raw:
        raise SsrfValidationError("Callback URL cannot be empty")
    if _has_control_or_whitespace(raw):
        raise SsrfValidationError("Callback URL must not contain control characters or whitespace")
    if "#" in raw:
        raise SsrfValidationError("Callback URL must not contain fragments (#)")

    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise SsrfValidationError("Callback URL is malformed") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SsrfValidationError("Callback URL must use https:// (or allowlisted http://)")
    if parsed.fragment:
        raise SsrfValidationError("Callback URL must not contain fragments (#)")
    if parsed.query and not allow_query:
        raise SsrfValidationError("Callback URL must not contain query parameters")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SsrfValidationError("Callback URL must not contain userinfo credentials")

    raw_host = parsed.hostname
    if not raw_host:
        raise SsrfValidationError("Callback URL must specify a hostname")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SsrfValidationError("Callback URL contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SsrfValidationError("Callback URL port must be between 1 and 65535")

    if "%" in raw_host:
        raise SsrfValidationError("Callback URL must not contain zone identifiers (%)")
    norm_host = normalize_hostname(raw_host)
    if not norm_host:
        raise SsrfValidationError("Callback URL must specify a valid hostname")
    if "%" in norm_host:
        raise SsrfValidationError("Callback URL must not contain zone identifiers (%)")

    is_allowlisted = norm_host in _normalize_allowlist(allowlist)
    if scheme == "http" and not is_allowlisted:
        raise SsrfValidationError(
            "Plaintext http:// callback URLs are forbidden except for allowlisted hosts"
        )

    resolved_ips: list[str] = []
    literal_ip = _parse_literal_ip(norm_host)
    if literal_ip is not None:
        unwrapped = _unwrap_ip(literal_ip)
        if unwrapped in _CLOUD_METADATA_IPS:
            raise SsrfValidationError(f"Callback IP {unwrapped} is blocked (cloud metadata)")
        _check_ip_allowed(literal_ip, allow_private=is_allowlisted)
        formatted_host = (
            f"[{literal_ip}]"
            if isinstance(literal_ip, ipaddress.IPv6Address)
            else str(literal_ip)
        )
        resolved_ips.append(str(unwrapped))
    else:
        is_localhost = norm_host == "localhost" or norm_host.endswith(".localhost")
        if is_localhost and not is_allowlisted:
            raise SsrfValidationError("Callback hostname 'localhost' is blocked")
        if resolve_dns:
            lookup_port = port if port is not None else (443 if scheme == "https" else 80)
            try:
                infos = socket.getaddrinfo(norm_host, lookup_port, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise SsrfValidationError(
                    f"Could not resolve callback hostname '{norm_host}'"
                ) from exc
            if not infos:
                raise SsrfValidationError(
                    f"Callback hostname '{norm_host}' resolved to no addresses"
                )
            seen_ips: set[str] = set()
            for info in infos:
                sockaddr = info[4]
                if not sockaddr:
                    continue
                ip_text = str(sockaddr[0])
                if "%" in ip_text:
                    raise SsrfValidationError(
                        "Callback DNS response contained a zone identifier (%)"
                    )
                resolved_ip = _parse_literal_ip(ip_text)
                if resolved_ip is None:
                    raise SsrfValidationError(
                        f"Callback hostname '{norm_host}' resolved to an invalid IP"
                    )
                _check_ip_allowed(resolved_ip, allow_private=is_allowlisted)
                canon = str(_unwrap_ip(resolved_ip))
                if canon not in seen_ips:
                    seen_ips.add(canon)
                    resolved_ips.append(canon)
            if not resolved_ips:
                raise SsrfValidationError(
                    f"Callback hostname '{norm_host}' resolved to no valid addresses"
                )
        formatted_host = norm_host

    netloc = f"{formatted_host}:{port}" if port is not None else formatted_host
    normalized = urlunsplit((scheme, netloc, parsed.path, parsed.query, ""))
    return normalized, tuple(resolved_ips)
