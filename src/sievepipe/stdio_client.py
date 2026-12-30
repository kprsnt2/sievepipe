"""Stdio MCP upstream client (pure Python stdlib, Windows-safe, clean shutdown)."""

from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import threading
import time
from collections import deque
from typing import Any

from . import __version__
from .http_client import DEFAULT_PROTOCOL_VERSIONS, normalize_mcp_call_result
from .sanitize import redact_secrets

_MAX_LIST_PAGES = 20
_MAX_STDERR_LINES = 50


class StdioClientError(RuntimeError):
    """Raised on stdio subprocess startup, framing, timeout, or JSON-RPC errors."""


class StdioUpstreamClient:
    """Line-delimited JSON-RPC 2.0 client managing one local stdio MCP server subprocess."""

    def __init__(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        timeout_s: float = 20.0,
        max_line_bytes: int = 8 * 1024 * 1024,
        protocol_versions: tuple[str, ...] = DEFAULT_PROTOCOL_VERSIONS,
        secret_values: list[str] | None = None,
        client_name: str = "sievepipe",
        client_version: str = __version__,
    ) -> None:
        self.command = command
        self.args = list(args or [])
        self.env = dict(env) if env is not None else None
        self.cwd = cwd
        self.timeout_s = float(timeout_s)
        self.max_line_bytes = int(max_line_bytes)
        self.protocol_versions = tuple(protocol_versions)
        self._secret_values = list(secret_values or [])
        self._client_name = client_name
        self._client_version = client_version

        self._proc: subprocess.Popen[str] | None = None
        self._inbox: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._stderr_tail: deque[str] = deque(maxlen=_MAX_STDERR_LINES)
        self._reader_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._next_id = 1
        self.negotiated_protocol: str | None = None
        self.server_info: dict[str, Any] = {}
        self.server_capabilities: dict[str, Any] = {}

    def _redact(self, msg: str) -> str:
        secrets_list = list(self._secret_values)
        if self.env:
            for k, v in self.env.items():
                if any(tok in k.upper() for tok in ("TOKEN", "KEY", "SECRET", "PASS")) and len(v) >= 6:
                    secrets_list.append(v)
        return redact_secrets(msg, secrets_list)

    def _resolve_command(self) -> str:
        if os.path.isfile(self.command):
            return self.command
        resolved = shutil.which(self.command)
        if resolved:
            return resolved
        raise StdioClientError(f"Command not found on PATH: {self.command!r}")

    def start(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        exe = self._resolve_command()
        full_env = os.environ.copy()
        if self.env:
            full_env.update(self.env)
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            self._proc = subprocess.Popen(
                [exe, *self.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                cwd=self.cwd,
                env=full_env,
                shell=False,
                creationflags=creationflags,
            )
        except OSError as exc:
            raise StdioClientError(self._redact(f"Failed to start {exe!r}: {exc}")) from exc

        proc = self._proc

        def _read_stdout() -> None:
            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    if len(line.encode("utf-8", errors="replace")) > self.max_line_bytes:
                        self._inbox.put(
                            {
                                "error": {
                                    "code": -32000,
                                    "message": f"Upstream stdio line exceeded max_line_bytes={self.max_line_bytes}",
                                }
                            }
                        )
                        continue
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        msg = json.loads(s)
                    except ValueError:
                        continue
                    if isinstance(msg, dict):
                        self._inbox.put(msg)
            finally:
                self._inbox.put(None)

        def _read_stderr() -> None:
            assert proc.stderr is not None
            for line in proc.stderr:
                self._stderr_tail.append(line.rstrip("\r\n"))

        self._reader_thread = threading.Thread(target=_read_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=_read_stderr, daemon=True)
        self._reader_thread.start()
        self._stderr_thread.start()

    @property
    def stderr_summary(self) -> str:
        return self._redact("\n".join(self._stderr_tail))

    def _alloc_id(self) -> int:
        rid = self._next_id
        self._next_id += 1
        return rid

    def _send(self, payload: dict[str, Any]) -> None:
        self.start()
        assert self._proc is not None and self._proc.stdin is not None
        if self._proc.poll() is not None:
            raise StdioClientError(
                self._redact(f"Upstream exited early (code={self._proc.returncode}): {self.stderr_summary}")
            )
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        try:
            self._proc.stdin.write(line)
            self._proc.stdin.flush()
        except OSError as exc:
            raise StdioClientError(self._redact(f"Failed writing to upstream stdin: {exc}")) from exc

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            rid = self._alloc_id()
            self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
            deadline = time.monotonic() + self.timeout_s
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise StdioClientError(self._redact(f"Timeout ({self.timeout_s}s) waiting for '{method}'"))
                try:
                    msg = self._inbox.get(timeout=remaining)
                except queue.Empty as exc:
                    raise StdioClientError(self._redact(f"Timeout ({self.timeout_s}s) waiting for '{method}'")) from exc
                if msg is None:
                    rc = self._proc.returncode if self._proc else None
                    raise StdioClientError(
                        self._redact(f"Upstream closed stdout (code={rc}) during '{method}': {self.stderr_summary}")
                    )
                if "id" not in msg:
                    # Server notification — ignore while awaiting response.
                    continue
                if msg.get("id") != rid:
                    continue
                if "error" in msg and msg["error"] is not None:
                    err = msg["error"]
                    raise StdioClientError(
                        self._redact(f"Upstream JSON-RPC error {err.get('code')}: {err.get('message')}")
                    )
                return msg.get("result") or {}

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        with self._lock:
            self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def initialize(self) -> dict[str, Any]:
        last_exc: Exception | None = None
        for ver in self.protocol_versions:
            try:
                result = self.request(
                    "initialize",
                    {
                        "protocolVersion": ver,
                        "capabilities": {},
                        "clientInfo": {"name": self._client_name, "version": self._client_version},
                    },
                )
            except StdioClientError as exc:
                last_exc = exc
                if self._proc is None or self._proc.poll() is not None:
                    raise
                continue
            self.negotiated_protocol = result.get("protocolVersion") or ver
            self.server_info = result.get("serverInfo") or {}
            self.server_capabilities = result.get("capabilities") or {}
            self.notify("notifications/initialized", {})
            return result
        raise StdioClientError(self._redact(f"Stdio MCP initialize failed: {last_exc}"))

    def ping(self) -> dict[str, Any]:
        return self.request("ping", {})

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        seen: set[str] = set()
        for _ in range(_MAX_LIST_PAGES):
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            result = self.request("tools/list", params)
            page = result.get("tools") or []
            if isinstance(page, list):
                tools.extend(t for t in page if isinstance(t, dict))
            next_cursor = result.get("nextCursor")
            if not next_cursor or next_cursor in seen:
                break
            seen.add(str(next_cursor))
            cursor = str(next_cursor)
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        result = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        if result.get("isError"):
            norm = normalize_mcp_call_result(result)
            raise StdioClientError(self._redact(f"Tool '{name}' returned error: {norm.get('text', '')[:300]}"))
        return normalize_mcp_call_result(result)

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3.0)
            except (subprocess.TimeoutExpired, OSError):
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except OSError:
                    pass
        for stream in (proc.stdout, proc.stderr):
            if stream and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass

    def __enter__(self) -> "StdioUpstreamClient":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()
