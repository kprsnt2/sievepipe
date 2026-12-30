"""Minimal zero-infra stdio JSON-RPC 2.0 loop & Streamable HTTP host guards (RT-02)."""

from __future__ import annotations

from collections import deque
import json
import secrets
import sys
from typing import Any, TextIO

from . import __version__
from .gateway import ElicitationCallback, SievePipeGateway
from .guards import validate_gateway_http_request

_VALID_ELICITATION_ACTIONS = frozenset({"accept", "decline", "cancel"})


def handle_jsonrpc_message(
    gateway: SievePipeGateway,
    msg: dict[str, Any],
    *,
    session_id: str = "stdio",
    client_caps: dict[str, Any] | None = None,
    elicitation_fn: ElicitationCallback | None = None,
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
        res = gateway.call_gateway_tool(
            name,
            args,
            session_id=session_id,
            client_caps=client_caps,
            elicitation_fn=elicitation_fn,
        )
        return {"jsonrpc": "2.0", "id": req_id, "result": res}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _build_elicitation_request(req_id: str, prompt: dict[str, Any]) -> dict[str, Any]:
    verified_header = prompt.get("verified_header") if isinstance(prompt, dict) else {}
    untrusted_note = prompt.get("untrusted_model_note") if isinstance(prompt, dict) else ""
    message = json.dumps(verified_header, ensure_ascii=False)
    if untrusted_note:
        message = f"{message}\n{untrusted_note}"
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "elicitation/create",
        "params": {
            "mode": "form",
            "message": message,
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "confirm": {
                        "type": "boolean",
                        "title": "Approve this write action?",
                    }
                },
                "required": ["confirm"],
            },
        },
    }


def serve_stdio(
    gateway: SievePipeGateway,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> None:
    """Line-delimited JSON-RPC 2.0 stdio transport with bidirectional form elicitation."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    session_id = "stdio_" + secrets.token_hex(8)
    client_caps: dict[str, Any] | None = None
    pending_messages: deque[dict[str, Any]] = deque()
    elicit_seq = 0
    eof_reached = False

    def _write_json(obj: dict[str, Any]) -> None:
        out_stream.write(json.dumps(obj, ensure_ascii=False) + "\n")
        out_stream.flush()

    def _stdio_elicitation(prompt: dict[str, Any]) -> dict[str, Any]:
        nonlocal elicit_seq, eof_reached
        elicit_seq += 1
        req_id = f"sievepipe-elicit-{elicit_seq}"
        _write_json(_build_elicitation_request(req_id, prompt))

        while True:
            raw_line = in_stream.readline()
            if raw_line == "":
                eof_reached = True
                return {"action": "cancel", "reason": "eof"}
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                incoming = json.loads(stripped)
            except ValueError:
                return {"action": "cancel", "reason": "malformed_response"}
            if not isinstance(incoming, dict):
                return {"action": "cancel", "reason": "malformed_response"}

            if incoming.get("id") == req_id:
                if "error" in incoming:
                    return {"action": "cancel", "reason": "error_response"}
                result = incoming.get("result")
                if not isinstance(result, dict):
                    return {"action": "cancel", "reason": "invalid_result"}
                action = result.get("action")
                if action not in _VALID_ELICITATION_ACTIONS:
                    return {"action": "cancel", "reason": "invalid_action"}
                return result

            # Buffer interleaved requests/notifications; ignore mismatched stale responses.
            if "method" in incoming and "result" not in incoming and "error" not in incoming:
                pending_messages.append(incoming)

    while True:
        if pending_messages:
            msg = pending_messages.popleft()
        else:
            if eof_reached:
                break
            line = in_stream.readline()
            if line == "":
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError as exc:
                _write_json({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
                continue
            if not isinstance(msg, dict):
                _write_json({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected JSON object."}})
                continue

        if msg.get("method") == "initialize" and msg.get("id") is not None:
            params = msg.get("params")
            caps = params.get("capabilities") if isinstance(params, dict) else None
            client_caps = caps if isinstance(caps, dict) else None

        resp = handle_jsonrpc_message(
            gateway,
            msg,
            session_id=session_id,
            client_caps=client_caps,
            elicitation_fn=_stdio_elicitation,
        )
        if resp is not None:
            _write_json(resp)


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
