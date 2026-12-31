#!/usr/bin/env python3
"""Hardened isolated subprocess Python worker for the `sandbox-codegen` arm.

Security controls (pure Python stdlib, Windows 11 SAC-safe, zero native binaries):
  - Executed via `python -I -S -B sandbox_worker.py` in a fresh temp cwd
  - Minimal scrubbed environment (no user secrets/tokens)
  - AST allowlist: only pure data modules; blocks dangerous builtins & dunder attrs
  - Wall-clock timeout enforced by parent process
  - Bounded stdout/stderr & IPC call budget enforced by parent process

Protocol (NDJSON over stdin/stdout):
  1. Worker prints: {"op":"ready"}
  2. Parent sends:  {"op":"exec","code":"...","max_calls":12}
  3. Worker may call mcp_call(tool_name, arguments=None):
       Worker prints: {"op":"call","name":...,"args":...}
       Parent sends:  {"op":"call_result","is_error":bool,"text":str,"data":any}
  4. Worker prints: {"op":"done","ok":bool,"output":any,"calls":int,"error":str|null}
"""

from __future__ import annotations

import ast
import collections
import datetime
import decimal
import functools
import itertools
import json
import math
import operator
import re
import statistics
import sys
import traceback
from typing import Any

_ALLOWED_IMPORTS = frozenset({
    "json",
    "re",
    "math",
    "collections",
    "statistics",
    "itertools",
    "datetime",
    "decimal",
    "operator",
    "functools",
})

_BLOCKED_NAMES = frozenset({
    "open",
    "exec",
    "eval",
    "compile",
    "__import__",
    "getattr",
    "setattr",
    "delattr",
    "hasattr",
    "globals",
    "locals",
    "vars",
    "input",
    "breakpoint",
    "help",
    "dir",
    "type",
    "object",
    "memoryview",
    "bytearray",
    "classmethod",
    "staticmethod",
    "property",
    "super",
    "exit",
    "quit",
})

_SAFE_BUILTINS: dict[str, Any] = {
    "abs": abs,
    "all": all,
    "any": any,
    "bool": bool,
    "dict": dict,
    "enumerate": enumerate,
    "filter": filter,
    "float": float,
    "frozenset": frozenset,
    "int": int,
    "isinstance": isinstance,
    "len": len,
    "list": list,
    "map": map,
    "max": max,
    "min": min,
    "range": range,
    "reversed": reversed,
    "round": round,
    "set": set,
    "slice": slice,
    "sorted": sorted,
    "str": str,
    "sum": sum,
    "tuple": tuple,
    "zip": zip,
    "True": True,
    "False": False,
    "None": None,
    "Exception": Exception,
    "ValueError": ValueError,
    "KeyError": KeyError,
    "TypeError": TypeError,
    "IndexError": IndexError,
    "ZeroDivisionError": ZeroDivisionError,
}

_SAFE_MODULES: dict[str, Any] = {
    "json": json,
    "re": re,
    "math": math,
    "collections": collections,
    "statistics": statistics,
    "itertools": itertools,
    "datetime": datetime,
    "decimal": decimal,
    "operator": operator,
    "functools": functools,
}


class SandboxASTError(ValueError):
    """Raised when user script violates the sandbox AST policy."""


def validate_code_ast(code: str) -> ast.Module:
    if not isinstance(code, str) or not code.strip():
        raise SandboxASTError("Empty code snippet")
    if len(code) > 24_000:
        raise SandboxASTError(f"Code exceeds 24,000-char limit ({len(code)})")
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        raise SandboxASTError(f"SyntaxError line {exc.lineno}: {exc.msg}") from exc

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in _ALLOWED_IMPORTS:
                    raise SandboxASTError(f"Import disallowed: '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if node.level > 0 or root not in _ALLOWED_IMPORTS:
                raise SandboxASTError(f"ImportFrom disallowed: '{node.module}'")
        elif isinstance(node, ast.Name):
            if node.id in _BLOCKED_NAMES:
                raise SandboxASTError(f"Name disallowed: '{node.id}'")
            if node.id.startswith("__") and node.id.endswith("__"):
                raise SandboxASTError(f"Dunder name disallowed: '{node.id}'")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") or node.attr.endswith("__"):
                raise SandboxASTError(f"Dunder attribute disallowed: '{node.attr}'")
            if node.attr in ("gi_frame", "gi_code", "cr_frame", "f_globals", "f_locals", "f_builtins", "tb_frame"):
                raise SandboxASTError(f"Frame attribute disallowed: '{node.attr}'")
        elif isinstance(node, (ast.AsyncFunctionDef, ast.AsyncFor, ast.AsyncWith, ast.Await, ast.With, ast.Global, ast.Nonlocal)):
            raise SandboxASTError(f"Syntax disallowed in sandbox: {type(node).__name__}")
    return tree


def _send(obj: dict[str, Any]) -> None:
    line = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _safe_import(name: str, globals_: Any = None, locals_: Any = None, fromlist: Any = (), level: int = 0) -> Any:
    if level != 0:
        raise ImportError("Relative imports disallowed")
    root = name.split(".")[0]
    if root not in _SAFE_MODULES:
        raise ImportError(f"Module '{name}' disallowed in sandbox")
    return _SAFE_MODULES[root]


def _main() -> int:
    _send({"op": "ready"})
    raw_cmd = sys.stdin.readline()
    if not raw_cmd:
        return 1
    try:
        cmd = json.loads(raw_cmd)
    except ValueError as exc:
        _send({"op": "done", "ok": False, "output": None, "calls": 0, "error": f"Bad command JSON: {exc}"})
        return 0

    code = cmd.get("code", "")
    max_calls = int(cmd.get("max_calls", 12))
    call_count = 0

    try:
        tree = validate_code_ast(code)
    except SandboxASTError as exc:
        _send({"op": "done", "ok": False, "output": None, "calls": 0, "error": f"ASTBlocked: {exc}"})
        return 0

    def mcp_call(name: str, arguments: dict[str, Any] | None = None) -> Any:
        nonlocal call_count
        call_count += 1
        if call_count > max_calls:
            raise RuntimeError(f"Tool call budget exceeded (max {max_calls})")
        _send({"op": "call", "name": str(name), "args": arguments or {}})
        reply_line = sys.stdin.readline()
        if not reply_line:
            raise RuntimeError("IPC closed by host")
        reply = json.loads(reply_line)
        if reply.get("is_error"):
            raise RuntimeError(f"Tool error ({name}): {reply.get('text', '')[:300]}")
        if "data" in reply and reply["data"] is not None:
            return reply["data"]
        txt = reply.get("text", "")
        try:
            return json.loads(txt)
        except ValueError:
            return txt

    sandbox_builtins = dict(_SAFE_BUILTINS)
    sandbox_builtins["__import__"] = _safe_import
    env: dict[str, Any] = {
        "__builtins__": sandbox_builtins,
        "mcp_call": mcp_call,
        "result": None,
        **_SAFE_MODULES,
    }

    try:
        compiled = compile(tree, "<sandbox>", "exec")
        exec(compiled, env, env)
        out = env.get("result")
        # Ensure JSON serializability
        serialized = json.dumps(out, separators=(",", ":"), ensure_ascii=False, default=str)
        if len(serialized.encode("utf-8")) > 56_000:
            _send({
                "op": "done",
                "ok": False,
                "output": None,
                "calls": call_count,
                "error": f"OutputTooLarge: serialized result {len(serialized)} chars exceeds 56 KB cap",
            })
            return 0
        _send({"op": "done", "ok": True, "output": json.loads(serialized), "calls": call_count, "error": None})
    except Exception as exc:
        tb_last = traceback.format_exception_only(type(exc), exc)[-1].strip()
        _send({"op": "done", "ok": False, "output": None, "calls": call_count, "error": tb_last[:500]})
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
