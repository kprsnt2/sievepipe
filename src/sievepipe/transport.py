"""Minimal zero-infra stdio JSON-RPC 2.0 loop & Streamable HTTP host guards (RT-02)."""

from __future__ import annotations

import json
import secrets
import sys
from typing import Any

from . import __version__
from .gateway import SievePipeGateway
from .guards import validate_gateway_http_request


def handle_jsonrpc_message(
    gateway: SievePipeGateway,
    msg: dict[str, Any],
    *,
    session_id: str = "stdio",
    client_caps: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request/notification dict and return response dict (or None for notification)."""
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if req_id is None:
        # Notification (e.g. notifications/initialized)
        return None

    if method == "initialize":
        mode, instr = gateway.finalize_catalog()
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "sievepipe", "version": __version__},
                "instructions": f"[mode={mode}]\n{instr}" if instr else f"[mode={mode}]",
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": gateway.list_tools()}}
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        res = gateway.call_gateway_tool(name, args, session_id=session_id, client_caps=client_caps)
        return {"jsonrpc": "2.0", "id": req_id, "result": res}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(gateway: SievePipeGateway) -> None:
    """Line-delimited JSON-RPC 2.0 stdio transport."""
    session_id = "stdio_" + secrets.token_hex(8)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_jsonrpc_message(gateway, msg, session_id=session_id)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


class StreamableHttpGuard:
    """Loopback Streamable HTTP guard wrapper enforcing Host, Origin, CRLF, and per-instance Bearer token (RT-02)."""

    def __init__(self, gateway: SievePipeGateway, *, host: str = "127.0.0.1", port: int = 8795, allowed_origins: set[str] | None = None) -> None:
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError(f"Gateway Streamable HTTP must bind loopback only by default (got {host!r}).")
        self.gateway = gateway
        self.host = host
        self.port = port
        self.expected_host = f"{host}:{port}"
        self.bearer_token = secrets.token_urlsafe(32)
        self.allowed_origins = set(allowed_origins or set())

    def handle_post(self, headers: dict[str, str], body: bytes, *, session_id: str = "http") -> tuple[int, dict[str, Any]]:
        ok, status, reason = validate_gateway_http_request(
            headers=headers,
            expected_host=self.expected_host,
            bearer_token=self.bearer_token,
            allowed_origins=self.allowed_origins,
        )
        if not ok:
            return status, {"error": {"code": "HTTP_GUARD_BLOCKED", "message": reason}}
        try:
            msg = json.loads(body.decode("utf-8"))
        except ValueError as exc:
            return 400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
        resp = handle_jsonrpc_message(self.gateway, msg, session_id=session_id)
        return (200, resp) if resp is not None else (202, {})
