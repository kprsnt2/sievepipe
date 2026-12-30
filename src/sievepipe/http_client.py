"""Pinned-socket Streamable HTTP MCP client (pure Python stdlib, RT-02 & RT-10 safe).

Security invariants:
- Resolves URL & validates ALL DNS records once via `resolve_and_pin_target`.
- Connects the raw TCP socket directly to `(pinned.address, pinned.port)` with `pinned.family`
  (zero second DNS lookup -> eliminates DNS-rebinding TOCTOU).
- Wraps TLS sockets with `server_hostname=pinned.hostname` (preserves SNI & cert verification)
  and sends explicit `Host` header matching the hostname.
- `follow_redirects` is strictly False: every 3xx response raises `SSRFError`.
- Validates every outgoing header name/value against CR/LF/NUL injection (`validate_header_value`).
- Streams response bodies through `read_bounded_stream` enforcing the byte cap on the
  DECOMPRESSED payload (prevents gzip/deflate bombs).
- Redacts secrets in all raised error messages.
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import urllib.parse
from typing import Any, Callable, Iterable

from . import __version__
from .guards import (
    DEFAULT_MAX_RAW_BYTES,
    PayloadTooLargeError,
    PinnedTarget,
    SSRFError,
    read_bounded_stream,
    resolve_and_pin_target,
)
from .sanitize import redact_secrets, validate_header_value

DEFAULT_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-03-26", "2024-11-05")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_READ_CHUNK_BYTES = 16_384
_MAX_LIST_PAGES = 20


def _format_host_header(hostname: str, port: int, scheme: str) -> str:
    bare = hostname.strip("[]")
    display = f"[{bare}]" if ":" in bare else bare
    default_port = 443 if scheme == "https" else 80
    return display if port == default_port else f"{display}:{port}"


def _open_pinned_tcp_socket(pinned: PinnedTarget, timeout: float | None) -> socket.socket:
    sock = socket.socket(pinned.family, socket.SOCK_STREAM)
    try:
        if timeout is not None:
            sock.settimeout(timeout)
        sock.connect((pinned.address, pinned.port))
        return sock
    except BaseException:
        sock.close()
        raise


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection subclass that connects strictly to a pre-validated PinnedTarget."""

    def __init__(
        self,
        pinned: PinnedTarget,
        *,
        timeout: float = 20.0,
        socket_opener: Callable[[PinnedTarget, float | None], socket.socket] = _open_pinned_tcp_socket,
    ) -> None:
        super().__init__(pinned.hostname, pinned.port, timeout=timeout)
        self._pinned = pinned
        self._socket_opener = socket_opener

    def connect(self) -> None:
        self.sock = self._socket_opener(self._pinned, self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection subclass that pins socket IP/family while preserving TLS SNI & hostname verify."""

    def __init__(
        self,
        pinned: PinnedTarget,
        *,
        timeout: float = 20.0,
        context: ssl.SSLContext | None = None,
        socket_opener: Callable[[PinnedTarget, float | None], socket.socket] = _open_pinned_tcp_socket,
    ) -> None:
        ssl_ctx = context if context is not None else ssl.create_default_context()
        super().__init__(pinned.hostname, pinned.port, timeout=timeout, context=ssl_ctx)
        self._pinned = pinned
        self._socket_opener = socket_opener

    def connect(self) -> None:
        raw_sock = self._socket_opener(self._pinned, self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._pinned.hostname)
        except BaseException:
            raw_sock.close()
            raise


def parse_sse_jsonrpc(body: bytes, *, expected_id: int | None = None) -> list[dict[str, Any]]:
    """Parse SSE `text/event-stream` JSON-RPC payloads, ignoring comments/keep-alives."""
    text = body.decode("utf-8", errors="replace")
    events: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        payload = "\n".join(data_lines).strip()
        data_lines.clear()
        if not payload:
            return
        try:
            parsed = json.loads(payload)
        except ValueError:
            return
        if isinstance(parsed, dict):
            events.append(parsed)
        elif isinstance(parsed, list):
            events.extend(item for item in parsed if isinstance(item, dict))

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if line == "":
            _flush()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    _flush()

    if expected_id is not None:
        matched = [ev for ev in events if ev.get("id") == expected_id]
        if matched:
            return matched
    return events


def _iter_response_chunks(resp: Any, chunk_size: int = _READ_CHUNK_BYTES) -> Iterable[bytes]:
    while True:
        chunk = resp.read(chunk_size)
        if not chunk:
            break
        yield chunk


def normalize_mcp_call_result(result: dict[str, Any]) -> dict[str, Any]:
    """Convert upstream MCP `tools/call` result into SievePipe's handler return dict."""
    structured = result.get("structuredContent")
    content = result.get("content")
    text_parts: list[str] = []
    if isinstance(content, list):
        for blk in content:
            if not isinstance(blk, dict):
                continue
            btype = blk.get("type")
            if btype == "text" and isinstance(blk.get("text"), str):
                text_parts.append(blk["text"])
            elif btype == "resource" and isinstance(blk.get("resource"), dict):
                res_txt = blk["resource"].get("text")
                if isinstance(res_txt, str):
                    text_parts.append(res_txt)
            else:
                text_parts.append(json.dumps(blk, ensure_ascii=False))
    raw_text = "\n".join(text_parts) if text_parts else None
    out: dict[str, Any] = {
        "isError": bool(result.get("isError", False)),
    }
    if raw_text is not None:
        out["text"] = raw_text
    if structured is not None:
        out["structuredContent"] = structured
    return out


class StreamableHttpError(RuntimeError):
    """Raised on HTTP transport, protocol, or upstream JSON-RPC errors."""


class PinnedStreamableHttpClient:
    """Stateless/session-aware Streamable HTTP MCP client enforcing pinned sockets & byte caps."""

    def __init__(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout_s: float = 20.0,
        max_response_bytes: int = DEFAULT_MAX_RAW_BYTES,
        allow_private_network: bool = False,
        require_https: bool = True,
        protocol_versions: tuple[str, ...] = DEFAULT_PROTOCOL_VERSIONS,
        resolver: Callable[..., list[tuple]] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        socket_opener: Callable[[PinnedTarget, float | None], socket.socket] = _open_pinned_tcp_socket,
        connection_factory: Callable[[PinnedTarget, str, float], Any] | None = None,
        secret_values: list[str] | None = None,
        client_name: str = "sievepipe",
        client_version: str = __version__,
    ) -> None:
        self.url = url
        if any(c in url for c in ("\r", "\n", "\x00")):
            raise SSRFError("URL injection blocked (CR/LF/NUL detected).")
        parsed = urllib.parse.urlparse(url)
        self.scheme = (parsed.scheme or "").lower()
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        self.request_target = path

        # Validate custom headers immediately (RT-02 CRLF guard).
        self.custom_headers: dict[str, str] = {}
        for k, v in (headers or {}).items():
            validate_header_value(k, v)
            self.custom_headers[k] = v

        self.timeout_s = float(timeout_s)
        self.max_response_bytes = int(max_response_bytes)
        self.allow_private_network = bool(allow_private_network)
        self.require_https = bool(require_https)
        self.protocol_versions = tuple(protocol_versions)
        self._resolver = resolver
        self._ssl_context = ssl_context
        self._socket_opener = socket_opener
        self._connection_factory = connection_factory
        self._secret_values = list(secret_values or [])
        self._client_name = client_name
        self._client_version = client_version

        self.session_id: str | None = None
        self.negotiated_protocol: str | None = None
        self.server_info: dict[str, Any] = {}
        self.server_capabilities: dict[str, Any] = {}
        self.last_pinned: PinnedTarget | None = None
        self._next_id = 1

    def _redact(self, msg: str) -> str:
        secrets_list = list(self._secret_values)
        for k, v in self.custom_headers.items():
            if k.lower() in ("authorization", "x-api-key", "api-key") and len(v) >= 6:
                secrets_list.append(v)
        return redact_secrets(msg, secrets_list)

    def _alloc_id(self) -> int:
        rid = self._next_id
        self._next_id += 1
        return rid

    def _resolve_pin(self) -> PinnedTarget:
        pinned = resolve_and_pin_target(
            self.url,
            resolver=self._resolver,
            allow_private_network=self.allow_private_network,
            require_https=self.require_https,
        )
        self.last_pinned = pinned
        return pinned

    def _make_connection(self, pinned: PinnedTarget) -> Any:
        if self._connection_factory is not None:
            return self._connection_factory(pinned, self.scheme, self.timeout_s)
        if self.scheme == "https":
            return PinnedHTTPSConnection(
                pinned,
                timeout=self.timeout_s,
                context=self._ssl_context,
                socket_opener=self._socket_opener,
            )
        return PinnedHTTPConnection(
            pinned,
            timeout=self.timeout_s,
            socket_opener=self._socket_opener,
        )

    def _build_headers(self, pinned: PinnedTarget, body_len: int) -> dict[str, str]:
        hdrs: dict[str, str] = {
            "Host": _format_host_header(pinned.hostname, pinned.port, self.scheme),
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Accept-Encoding": "gzip, deflate, identity",
            "Content-Length": str(body_len),
            "Connection": "close",
            "User-Agent": f"{self._client_name}/{self._client_version}",
        }
        if self.session_id:
            validate_header_value("mcp-session-id", self.session_id)
            hdrs["mcp-session-id"] = self.session_id
        if self.negotiated_protocol:
            validate_header_value("mcp-protocol-version", self.negotiated_protocol)
            hdrs["mcp-protocol-version"] = self.negotiated_protocol
        for k, v in self.custom_headers.items():
            validate_header_value(k, v)
            # Disallow caller overriding framing headers unexpectedly.
            if k.lower() in ("host", "content-length", "transfer-encoding"):
                continue
            hdrs[k] = v
        for k, v in hdrs.items():
            validate_header_value(k, v)
        return hdrs

    def post_jsonrpc(
        self,
        payload: dict[str, Any],
        *,
        is_notification: bool = False,
    ) -> dict[str, Any] | None:
        """Send one JSON-RPC 2.0 POST over a pinned socket with strict redirect & size guards."""
        pinned = self._resolve_pin()
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = self._build_headers(pinned, len(body_bytes))
        expected_id = None if is_notification else payload.get("id")

        conn = self._make_connection(pinned)
        try:
            conn.putrequest("POST", self.request_target, skip_host=True, skip_accept_encoding=True)
            for k, v in headers.items():
                conn.putheader(k, v)
            conn.endheaders(body_bytes)

            resp = conn.getresponse()
            status = int(resp.status)
            if status in _REDIRECT_STATUSES:
                loc = resp.getheader("Location") or ""
                raise SSRFError(f"HTTP redirect ({status}) to {loc!r} blocked (follow_redirects=false).")

            sid = resp.getheader("mcp-session-id") or resp.getheader("Mcp-Session-Id")
            if sid:
                validate_header_value("mcp-session-id", sid)
                self.session_id = sid.strip()

            content_encoding = (resp.getheader("Content-Encoding") or "identity").strip().lower()
            content_length_hdr = resp.getheader("Content-Length")
            if content_length_hdr and content_encoding in ("", "identity"):
                try:
                    cl = int(content_length_hdr)
                except ValueError:
                    cl = 0
                if cl > self.max_response_bytes:
                    raise PayloadTooLargeError(
                        f"Content-Length {cl} exceeds max_response_bytes={self.max_response_bytes}."
                    )

            raw_body = read_bounded_stream(
                _iter_response_chunks(resp),
                content_encoding=content_encoding,
                max_decompressed_bytes=self.max_response_bytes,
            )

            if is_notification and status in (200, 202, 204):
                return None
            if status == 202 and not raw_body.strip():
                return None
            if status < 200 or status >= 300:
                snippet = raw_body[:300].decode("utf-8", errors="replace")
                raise StreamableHttpError(self._redact(f"Upstream HTTP {status}: {snippet}"))

            content_type = (resp.getheader("Content-Type") or "").lower()
            if "text/event-stream" in content_type:
                events = parse_sse_jsonrpc(raw_body, expected_id=expected_id)
                if not events:
                    if is_notification:
                        return None
                    raise StreamableHttpError("SSE response contained zero valid JSON-RPC messages.")
                msg = events[0]
            else:
                if not raw_body.strip():
                    if is_notification:
                        return None
                    raise StreamableHttpError("Upstream returned empty JSON-RPC body.")
                try:
                    msg = json.loads(raw_body.decode("utf-8"))
                except ValueError as exc:
                    raise StreamableHttpError(self._redact(f"Invalid JSON from upstream: {exc}")) from exc
                if isinstance(msg, list):
                    matched = [m for m in msg if isinstance(m, dict) and m.get("id") == expected_id]
                    if not matched:
                        raise StreamableHttpError("JSON-RPC batch response missing matching id.")
                    msg = matched[0]
                if not isinstance(msg, dict):
                    raise StreamableHttpError("Upstream JSON-RPC message is not an object.")

            if "error" in msg and msg["error"] is not None:
                err = msg["error"]
                raise StreamableHttpError(
                    self._redact(f"Upstream JSON-RPC error {err.get('code')}: {err.get('message')}")
                )
            return msg
        except (SSRFError, PayloadTooLargeError, StreamableHttpError):
            raise
        except Exception as exc:
            raise StreamableHttpError(self._redact(f"HTTP transport error: {exc}")) from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def initialize(self) -> dict[str, Any]:
        """Negotiate MCP protocolVersion and send notifications/initialized."""
        last_exc: Exception | None = None
        for ver in self.protocol_versions:
            req = {
                "jsonrpc": "2.0",
                "id": self._alloc_id(),
                "method": "initialize",
                "params": {
                    "protocolVersion": ver,
                    "capabilities": {},
                    "clientInfo": {"name": self._client_name, "version": self._client_version},
                },
            }
            try:
                resp = self.post_jsonrpc(req)
            except (SSRFError, PayloadTooLargeError):
                raise
            except StreamableHttpError as exc:
                last_exc = exc
                continue
            result = (resp or {}).get("result") or {}
            self.negotiated_protocol = result.get("protocolVersion") or ver
            self.server_info = result.get("serverInfo") or {}
            self.server_capabilities = result.get("capabilities") or {}
            try:
                self.post_jsonrpc(
                    {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                    is_notification=True,
                )
            except StreamableHttpError:
                # Some stateless servers ignore or return 405/400 on notifications; keep session usable.
                pass
            return result
        raise StreamableHttpError(self._redact(f"MCP initialize negotiation failed: {last_exc}"))

    def ping(self) -> dict[str, Any]:
        resp = self.post_jsonrpc({"jsonrpc": "2.0", "id": self._alloc_id(), "method": "ping", "params": {}})
        return (resp or {}).get("result") or {}

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        for _ in range(_MAX_LIST_PAGES):
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            resp = self.post_jsonrpc(
                {"jsonrpc": "2.0", "id": self._alloc_id(), "method": "tools/list", "params": params}
            )
            result = (resp or {}).get("result") or {}
            page_tools = result.get("tools") or []
            if isinstance(page_tools, list):
                tools.extend(t for t in page_tools if isinstance(t, dict))
            next_cursor = result.get("nextCursor")
            if not next_cursor or next_cursor in seen_cursors:
                break
            seen_cursors.add(str(next_cursor))
            cursor = str(next_cursor)
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self.post_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": self._alloc_id(),
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}},
            }
        )
        result = (resp or {}).get("result") or {}
        if result.get("isError"):
            norm = normalize_mcp_call_result(result)
            raise StreamableHttpError(self._redact(f"Tool '{name}' returned error: {norm.get('text', '')[:300]}"))
        return normalize_mcp_call_result(result)

    def close(self) -> None:
        # Stateless per-request sockets are always closed in finally blocks.
        self.session_id = None

    def __enter__(self) -> "PinnedStreamableHttpClient":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()
