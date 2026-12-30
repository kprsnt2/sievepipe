"""SSRF/DNS-rebinding guards, streaming decompression byte cap, and Streamable HTTP host guards (RT-02, RT-10)."""

from __future__ import annotations

import hmac
import ipaddress
import socket
import urllib.parse
import zlib
from dataclasses import dataclass
from typing import Callable, Iterable

from .sanitize import validate_header_value

DEFAULT_MAX_RAW_BYTES = 8 * 1024 * 1024  # 8 MB

# Additional non-unicast IPv4 ranges explicitly blocked alongside Python ipaddress checks.
_BLOCKED_V4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),  # link-local / cloud metadata
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),  # multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # reserved
)

_BLOCKED_V6_NETS = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # local NAT64
    ipaddress.IPv6Network("100::/64"),  # discard
    ipaddress.IPv6Network("2001:db8::/32"),  # documentation
    ipaddress.IPv6Network("2001::/32"),  # Teredo
    ipaddress.IPv6Network("2002::/16"),  # 6to4
    ipaddress.IPv6Network("fc00::/7"),  # ULA
    ipaddress.IPv6Network("fe80::/10"),  # link-local
    ipaddress.IPv6Network("ff00::/8"),  # multicast
)


class SSRFError(ValueError):
    """Raised when a URL, DNS record, IP, or redirect violates unicast allowlist policy."""


class PayloadTooLargeError(ValueError):
    """Raised when a streaming or decompressed payload exceeds max_raw_upstream_bytes."""


@dataclass(frozen=True)
class PinnedTarget:
    hostname: str
    port: int
    address: str
    family: int  # socket.AF_INET or socket.AF_INET6


def is_public_unicast_ip(ip_str: str) -> tuple[bool, str]:
    """Strict allowlist check: unwrap IPv4-mapped IPv6 and allow global unicast only (RT-02)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, f"Unparseable IP address: {ip_str!r}"

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        # Unwrap ::ffff:127.0.0.1 / ::ffff:169.254.169.254 / etc.
        ip = ip.ipv4_mapped

    if isinstance(ip, ipaddress.IPv4Address):
        for net in _BLOCKED_V4_NETS:
            if ip in net:
                return False, f"Blocked non-unicast IPv4 {ip} (matched {net})"
        if not ip.is_global:
            return False, f"Blocked non-global IPv4 {ip}"
        return True, "unicast"

    # IPv6
    for net in _BLOCKED_V6_NETS:
        if ip in net:
            return False, f"Blocked non-unicast IPv6 {ip} (matched {net})"
    if not ip.is_global:
        return False, f"Blocked non-global IPv6 {ip}"
    return True, "unicast"


def resolve_and_pin_target(
    url: str,
    *,
    resolver: Callable[..., list[tuple]] | None = None,
    allow_private_network: bool = False,
    require_https: bool = True,
) -> PinnedTarget:
    """Validate URL + ALL DNS records and return pinned {address, family} for socket connect (RT-02).

    Prevents DNS rebinding (TOCTOU) when caller connects to `target.address`/`target.family`
    while passing `server_hostname=target.hostname` for TLS SNI and `Host: target.hostname`.
    """
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise SSRFError(f"Unsupported URL scheme: {scheme!r}")
    if require_https and scheme != "https" and not allow_private_network:
        raise SSRFError(f"Remote upstream URLs must use https:// (got {scheme}://).")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFError("Credentials embedded in URL are forbidden.")
    hostname = parsed.hostname
    if not hostname:
        raise SSRFError("Missing hostname in URL.")
    validate_header_value("Host", hostname)
    port = parsed.port or (443 if scheme == "https" else 80)

    # Check literal IP first without hitting DNS.
    try:
        ipaddress.ip_address(hostname)
        records = [(socket.AF_INET6 if ":" in hostname else socket.AF_INET, socket.SOCK_STREAM, 0, "", (hostname, port))]
    except ValueError:
        fn = resolver or socket.getaddrinfo
        try:
            records = fn(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SSRFError(f"DNS lookup failed for {hostname!r}: {exc}") from exc

    if not records:
        raise SSRFError(f"DNS returned zero records for {hostname!r}.")

    pinned: PinnedTarget | None = None
    for family, _socktype, _proto, _canon, sockaddr in records:
        addr = sockaddr[0]
        if not allow_private_network:
            ok, reason = is_public_unicast_ip(addr)
            if not ok:
                raise SSRFError(f"SSRF blocked for {hostname!r} -> {addr}: {reason}")
        if pinned is None:
            pinned = PinnedTarget(hostname=hostname, port=port, address=addr, family=family)

    assert pinned is not None
    return pinned


def check_redirect_allowed(current_url: str, location: str, *, allow_private_network: bool = False, resolver=None) -> PinnedTarget:
    """Block 3xx redirects by default; if explicitly inspected, validate resolved target."""
    if not allow_private_network:
        raise SSRFError(f"HTTP redirect to {location!r} blocked (follow_redirects=false).")
    target_url = urllib.parse.urljoin(current_url, location)
    return resolve_and_pin_target(target_url, resolver=resolver, allow_private_network=allow_private_network)


def read_bounded_stream(
    chunks: Iterable[bytes],
    *,
    content_encoding: str | None = None,
    max_decompressed_bytes: int = DEFAULT_MAX_RAW_BYTES,
) -> bytes:
    """Read raw or gzip/deflate stream enforcing byte cap on the DECOMPRESSED stream (RT-10)."""
    enc = (content_encoding or "identity").strip().lower()
    if enc in ("", "identity"):
        decomp = None
    elif enc == "gzip":
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif enc == "deflate":
        decomp = zlib.decompressobj(zlib.MAX_WBITS)
    else:
        raise PayloadTooLargeError(f"Unsupported or disallowed Content-Encoding: {enc!r} (use identity/gzip/deflate).")

    buf = bytearray()
    for chunk in chunks:
        if not chunk:
            continue
        if decomp is None:
            if len(buf) + len(chunk) > max_decompressed_bytes:
                raise PayloadTooLargeError(f"Stream exceeded {max_decompressed_bytes} bytes limit.")
            buf.extend(chunk)
        else:
            # Decompress incrementally with max_length so a 10 KB bomb NEVER expands past cap in RAM!
            remaining = max_decompressed_bytes - len(buf) + 1
            data = decomp.decompress(chunk, max_length=remaining)
            buf.extend(data)
            if len(buf) > max_decompressed_bytes:
                raise PayloadTooLargeError(
                    f"Decompressed stream exceeded {max_decompressed_bytes} bytes limit (decompression bomb aborted)."
                )
            while decomp.unconsumed_tail:
                remaining = max_decompressed_bytes - len(buf) + 1
                more = decomp.decompress(decomp.unconsumed_tail, max_length=remaining)
                if not more:
                    break
                buf.extend(more)
                if len(buf) > max_decompressed_bytes:
                    raise PayloadTooLargeError(
                        f"Decompressed stream exceeded {max_decompressed_bytes} bytes limit (decompression bomb aborted)."
                    )
    if decomp is not None:
        tail = decomp.flush()
        if len(buf) + len(tail) > max_decompressed_bytes:
            raise PayloadTooLargeError(f"Decompressed stream tail exceeded {max_decompressed_bytes} bytes limit.")
        buf.extend(tail)
    return bytes(buf)


def validate_gateway_http_request(
    *,
    headers: dict[str, str],
    expected_host: str,
    bearer_token: str,
    allowed_origins: set[str] | None = None,
) -> tuple[bool, int, str]:
    """Validate Host, Origin, CRLF, and per-instance Bearer token for localhost Streamable HTTP (RT-02)."""
    norm: dict[str, str] = {}
    for k, v in headers.items():
        try:
            validate_header_value(k, v)
        except ValueError as exc:
            return False, 400, str(exc)
        norm[k.lower()] = v

    host = norm.get("host", "").strip().lower()
    allowed_hosts = {expected_host.lower()}
    if expected_host.startswith("127.0.0.1:"):
        allowed_hosts.add("localhost:" + expected_host.split(":", 1)[1])
    if host not in allowed_hosts:
        return False, 403, f"Invalid Host header {host!r} (DNS-rebinding protection)."

    origin = norm.get("origin")
    if origin is not None:
        origin_clean = origin.strip().lower()
        ok_origins = {o.lower() for o in (allowed_origins or set())}
        ok_origins.update({f"http://{h}" for h in allowed_hosts})
        if origin_clean not in ok_origins:
            return False, 403, f"Disallowed Origin header {origin!r} (CSRF protection)."

    auth = norm.get("authorization", "")
    expected_auth = f"Bearer {bearer_token}"
    if not hmac.compare_digest(auth.encode("utf-8"), expected_auth.encode("utf-8")):
        return False, 401, "Missing or invalid per-instance bearer token."

    return True, 200, "ok"
