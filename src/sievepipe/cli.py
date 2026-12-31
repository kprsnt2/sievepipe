"""Runnable stdio MCP server CLI & multi-server config loader (`python -m sievepipe servers.json`)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable

from .dsl import DSLError, validate_safe_regex
from .gateway import GatewayConfig, SievePipeGateway
from .http_client import PinnedStreamableHttpClient
from .ifc import (
    CANARY_BUFFER_MAX_BYTES,
    OUTBOUND_CONCAT_MAX_BYTES,
    compile_egress_contracts,
    validate_ifc_mode,
)
from .policy import (
    PolicyConfigError,
    WriteGrant,
    validate_auto_approve_writes,
    validate_exclude_patterns,
)
from .retrieval import validate_retrieval_mode
from .stdio_client import StdioUpstreamClient
from .transport import serve_stdio

UpstreamClient = PinnedStreamableHttpClient | StdioUpstreamClient

_UNRESOLVED_ENV_RE = re.compile(r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|%[A-Za-z_][A-Za-z0-9_]*%)$")
_WRITE_GRANT_KEYS = frozenset({
    "id",
    "tool",
    "arg_schema",
    "max_calls_per_session",
    "ttl_s",
    "require_idempotency_key",
    "allow_tainted_args",
})


def load_servers_config(path: str | Path) -> dict[str, Any]:
    cfg_path = Path(path)
    data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("Config JSON root must be an object.")
    servers = data.get("mcpServers")
    if servers is None or not isinstance(servers, dict):
        raise ValueError("Config must contain an object 'mcpServers'.")
    return data


def _expand_env_vars(mapping: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (mapping or {}).items():
        if not isinstance(v, str):
            continue
        out[str(k)] = os.path.expandvars(v)
    return out


def _parse_write_grants(raw: Any) -> list[WriteGrant]:
    """Validate and instantiate scoped WriteGrant rules from config (fail-closed)."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise PolicyConfigError("'write_grants' must be a list of grant objects.")
    grants: list[WriteGrant] = []
    seen_ids: set[str] = set()
    seen_tools: set[str] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise PolicyConfigError(f"write_grants[{idx}] must be an object.")
        unknown = set(item.keys()) - _WRITE_GRANT_KEYS
        if unknown:
            raise PolicyConfigError(f"write_grants[{idx}] contains unsupported keys: {sorted(unknown)}.")
        gid = item.get("id")
        tool = item.get("tool")
        if not isinstance(gid, str) or not gid.strip():
            raise PolicyConfigError(f"write_grants[{idx}].id must be a non-empty string.")
        if not isinstance(tool, str) or not tool.strip():
            raise PolicyConfigError(f"write_grants[{idx}].tool must be a non-empty exact server.tool string.")
        gid = gid.strip()
        tool = tool.strip()
        if gid in seen_ids:
            raise PolicyConfigError(f"Duplicate write_grant id: {gid!r}.")
        if tool in seen_tools:
            raise PolicyConfigError(f"Duplicate write_grant tool: {tool!r}.")

        arg_schema = item.get("arg_schema", {})
        if not isinstance(arg_schema, dict):
            raise PolicyConfigError(f"write_grant '{gid}' arg_schema must be an object.")

        max_calls = item.get("max_calls_per_session", 1)
        if isinstance(max_calls, bool) or not isinstance(max_calls, int):
            raise PolicyConfigError(f"write_grant '{gid}' max_calls_per_session must be an integer.")

        ttl_s = item.get("ttl_s", 300)
        if isinstance(ttl_s, bool) or not isinstance(ttl_s, int):
            raise PolicyConfigError(f"write_grant '{gid}' ttl_s must be an integer.")

        req_idemp = item.get("require_idempotency_key", True)
        if not isinstance(req_idemp, bool):
            raise PolicyConfigError(f"write_grant '{gid}' require_idempotency_key must be a boolean.")

        allow_tainted = item.get("allow_tainted_args", False)
        if not isinstance(allow_tainted, bool):
            raise PolicyConfigError(f"write_grant '{gid}' allow_tainted_args must be a boolean.")

        grant = WriteGrant(
            id=gid,
            tool=tool,
            arg_schema=arg_schema,
            max_calls_per_session=max_calls,
            ttl_s=ttl_s,
            require_idempotency_key=req_idemp,
            allow_tainted_args=allow_tainted,
        )
        seen_ids.add(gid)
        seen_tools.add(tool)
        grants.append(grant)
    return grants


def _parse_grant_hmac_secret(raw: Any) -> bytes | None:
    """Expand env vars in grant_hmac_secret and encode UTF-8 (fail closed on unset ${VAR})."""
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        raise PolicyConfigError("'grant_hmac_secret' must be a string.")
    expanded = os.path.expandvars(raw)
    if not expanded:
        return None
    if _UNRESOLVED_ENV_RE.match(expanded):
        raise PolicyConfigError(
            f"'grant_hmac_secret' references an unset environment variable: {expanded!r}."
        )
    return expanded.encode("utf-8")


def _parse_secret_values(raw: Any) -> list[str]:
    """Validate secret_values list[str] and expand environment variables."""
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise PolicyConfigError("'secret_values' must be a list of strings.")
    out: list[str] = []
    for item in raw:
        expanded = os.path.expandvars(item)
        if expanded:
            out.append(expanded)
    return out


def _parse_taint_safe_params(raw: Any) -> dict[str, dict[str, str]]:
    """Validate taint_safe_params mapping tool -> {param: safe_regex}."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyConfigError("'taint_safe_params' must be an object mapping tool -> {param: regex}.")
    out: dict[str, dict[str, str]] = {}
    for tool_name, param_map in raw.items():
        if not isinstance(tool_name, str) or not isinstance(param_map, dict):
            raise PolicyConfigError(
                f"taint_safe_params[{tool_name!r}] must map string param names to regex strings."
            )
        cleaned_map: dict[str, str] = {}
        for param_name, pattern in param_map.items():
            if not isinstance(param_name, str) or not isinstance(pattern, str):
                raise PolicyConfigError(
                    f"taint_safe_params[{tool_name!r}] entries must be string -> string regex pairs."
                )
            try:
                validate_safe_regex(pattern)
            except DSLError as exc:
                raise PolicyConfigError(
                    f"taint_safe_params[{tool_name!r}][{param_name!r}] rejected unsafe regex: {exc.message}"
                ) from exc
            cleaned_map[param_name] = pattern
        out[tool_name] = cleaned_map
    return out


def default_client_factory(server_name: str, spec: dict[str, Any]) -> Any:
    """Create a PinnedStreamableHttpClient (for `url`) or StdioUpstreamClient (for `command`)."""
    timeout_s = float(spec.get("timeout_s", 20.0))
    if "url" in spec:
        headers = _expand_env_vars(spec.get("headers"))
        return PinnedStreamableHttpClient(
            str(spec["url"]),
            headers=headers,
            timeout_s=timeout_s,
            max_response_bytes=int(spec.get("max_response_bytes", 8 * 1024 * 1024)),
            allow_private_network=bool(spec.get("allow_private_network", False)),
            require_https=bool(spec.get("require_https", True)),
        )
    if "command" in spec:
        env = _expand_env_vars(spec.get("env")) if spec.get("env") else None
        args = [str(a) for a in (spec.get("args") or [])]
        return StdioUpstreamClient(
            str(spec["command"]),
            args=args,
            env=env,
            cwd=spec.get("cwd"),
            timeout_s=timeout_s,
        )
    raise ValueError(f"Server '{server_name}' must specify either 'url' or 'command'.")


def build_gateway_from_config(
    config: dict[str, Any],
    *,
    client_factory: Callable[[str, dict[str, Any]], Any] = default_client_factory,
    pin_store_override: Path | None = None,
    pin_mode_override: str | None = None,
    private_preview_mode_override: str | None = None,
    ifc_mode_override: str | None = None,
    retrieval_mode_override: str | None = None,
    config_dir: Path | None = None,
) -> tuple[SievePipeGateway, list[Any], dict[str, Any]]:
    """Connect upstream MCP servers sequentially, register tools, persist pins, and finalize catalog."""
    sp = config.get("sievepipe") or {}
    if not isinstance(sp, dict):
        raise ValueError("'sievepipe' config section must be an object.")

    # Fail-closed validation (RT-05, S14).
    validate_auto_approve_writes(sp.get("auto_approve_writes"))
    deny = validate_exclude_patterns(sp.get("deny"))
    raw_server_deny = sp.get("server_deny") or {}
    if not isinstance(raw_server_deny, dict):
        raise ValueError("'server_deny' must be an object mapping server -> list[str].")
    server_deny = {str(k): validate_exclude_patterns(v) for k, v in raw_server_deny.items()}
    write_grants = _parse_write_grants(sp.get("write_grants"))
    grant_hmac_secret = _parse_grant_hmac_secret(sp.get("grant_hmac_secret"))
    secret_values = _parse_secret_values(sp.get("secret_values"))
    taint_safe_params = _parse_taint_safe_params(sp.get("taint_safe_params"))

    raw_ifc_mode = ifc_mode_override if ifc_mode_override is not None else sp.get("ifc_mode", "handle_only")
    if not isinstance(raw_ifc_mode, str):
        raise PolicyConfigError("'ifc_mode' must be a string ('handle_only' or 'layered').")
    try:
        ifc_mode = validate_ifc_mode(raw_ifc_mode)
    except ValueError as exc:
        raise PolicyConfigError(str(exc)) from exc

    raw_retrieval_mode = (
        retrieval_mode_override if retrieval_mode_override is not None else sp.get("retrieval_mode", "bm25")
    )
    if not isinstance(raw_retrieval_mode, str):
        raise PolicyConfigError("'retrieval_mode' must be a string ('bm25' or 'bm25f_char_tags').")
    try:
        retrieval_mode = validate_retrieval_mode(raw_retrieval_mode)
    except ValueError as exc:
        raise PolicyConfigError(str(exc)) from exc

    raw_egress_contracts = sp.get("egress_contracts")
    if raw_egress_contracts is None:
        egress_contracts: dict[str, dict[str, Any]] = {}
    else:
        try:
            compile_egress_contracts(raw_egress_contracts)
        except ValueError as exc:
            raise PolicyConfigError(str(exc)) from exc
        egress_contracts = raw_egress_contracts

    raw_canary_max = sp.get("canary_buffer_max_bytes", CANARY_BUFFER_MAX_BYTES)
    if isinstance(raw_canary_max, bool) or not isinstance(raw_canary_max, int):
        raise PolicyConfigError("'canary_buffer_max_bytes' must be an integer.")
    raw_outbound_max = sp.get("outbound_concat_max_bytes", OUTBOUND_CONCAT_MAX_BYTES)
    if isinstance(raw_outbound_max, bool) or not isinstance(raw_outbound_max, int):
        raise PolicyConfigError("'outbound_concat_max_bytes' must be an integer.")

    pin_path: Path | None = pin_store_override
    if pin_path is None and sp.get("pin_store_path"):
        p = Path(str(sp["pin_store_path"]))
        pin_path = p if p.is_absolute() or config_dir is None else (config_dir / p)

    gw_cfg = GatewayConfig(
        response_token_budget=int(sp.get("response_token_budget", 1_800)),
        names_budget=int(sp.get("names_budget", 3_000)),
        pin_mode=str(pin_mode_override or sp.get("pin_mode", "tofu_pin")),
        pin_store_path=pin_path,
        trusted_ro_servers=set(sp.get("trusted_ro_servers") or []),
        deny=deny,
        server_deny=server_deny,
        allow_read=list(sp.get("allow_read") or []),
        require_confirm=list(sp.get("require_confirm") or []),
        confidential_tools=dict(sp.get("confidential_tools") or {}),
        taint_safe_params=taint_safe_params,
        write_grants=write_grants,
        grant_hmac_secret=grant_hmac_secret,
        verb_lint_enabled=bool(sp.get("verb_lint_enabled", True)),
        private_preview_mode=str(private_preview_mode_override or sp.get("private_preview_mode", "warn_redacted")),
        ifc_mode=ifc_mode,
        egress_contracts=egress_contracts,
        canary_buffer_max_bytes=raw_canary_max,
        outbound_concat_max_bytes=raw_outbound_max,
        retrieval_mode=retrieval_mode,
        secret_values=secret_values,
    )
    gateway = SievePipeGateway(gw_cfg)

    clients: list[Any] = []
    server_stats: dict[str, dict[str, Any]] = {}
    mcp_servers = config.get("mcpServers") or {}

    try:
        for sname, spec in mcp_servers.items():
            if not isinstance(spec, dict) or spec.get("disabled"):
                continue
            t0 = time.perf_counter()
            client = client_factory(str(sname), spec)
            clients.append(client)
            init_res = client.initialize()
            raw_tools = client.list_tools()
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

            registered = 0
            quarantined = 0
            for tool in raw_tools:
                tname = tool.get("name", "")

                def _make_handler(cli: Any, orig_name: str):
                    def _handler(_qname: str, call_args: dict[str, Any]) -> dict[str, Any]:
                        return cli.call_tool(orig_name, call_args)

                    return _handler

                entry = gateway.register_tool(
                    server=str(sname),
                    name=str(tname),
                    description=str(tool.get("description") or ""),
                    input_schema=tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {},
                    output_schema=tool.get("outputSchema") if isinstance(tool.get("outputSchema"), dict) else None,
                    title=str(tool.get("title") or ""),
                    annotations=tool.get("annotations") if isinstance(tool.get("annotations"), dict) else None,
                    handler=_make_handler(client, str(tname)),
                )
                if entry is None or entry.pin.pin_status == "quarantined":
                    quarantined += 1
                else:
                    registered += 1

            server_stats[str(sname)] = {
                "transport": "streamable_http" if "url" in spec else "stdio",
                "protocol": getattr(client, "negotiated_protocol", None) or init_res.get("protocolVersion"),
                "serverInfo": init_res.get("serverInfo") or {},
                "tools_discovered": len(raw_tools),
                "tools_registered": registered,
                "tools_quarantined": quarantined,
                "startup_ms": elapsed_ms,
                "pinned_address": getattr(getattr(client, "last_pinned", None), "address", None),
            }

        mode, _instr = gateway.finalize_catalog()
        gateway.pins.save()
        stats = {
            "discovery_mode": mode,
            "retrieval_mode": gateway.config.retrieval_mode,
            "ifc_mode": gateway.config.ifc_mode,
            "egress_contracts_count": len(gateway.config.egress_contracts),
            "servers": server_stats,
            "total_tools": len(gateway.catalog.entries),
            "total_quarantined": len(gateway.catalog.quarantined),
            "pin_store_path": str(pin_path) if pin_path else None,
        }
        return gateway, clients, stats
    except BaseException:
        close_clients(clients)
        raise


def close_clients(clients: list[Any]) -> None:
    for cli in reversed(clients):
        try:
            cli.close()
        except Exception:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sievepipe",
        description="SievePipe v0.6 stdio MCP gateway over pinned Streamable HTTP & stdio upstreams.",
    )
    parser.add_argument("config", help="Path to servers.json (Claude Code / MCP mcpServers format)")
    parser.add_argument("--pins", default=None, help="Override pin store JSON path")
    parser.add_argument(
        "--mode",
        choices=("tofu_pin", "strict_opt_in"),
        default=None,
        help="Override pin mode",
    )
    parser.add_argument(
        "--private-preview-mode",
        choices=("warn_redacted", "handle_only"),
        default=None,
        help="Preview policy for 'private' handles (default: warn_redacted)",
    )
    parser.add_argument(
        "--ifc-mode",
        choices=("handle_only", "layered"),
        default=None,
        help="IFC enforcement mode (default: handle_only; layered enables ambient taint, egress contracts, caps, canary heuristic)",
    )
    parser.add_argument(
        "--retrieval-mode",
        choices=("bm25", "bm25f_char_tags"),
        default=None,
        help="Tool discovery retrieval backend (default: bm25; bm25f_char_tags adds pure-stdlib char 3-5g + capability tags)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Connect, verify pins, print JSON summary, and exit cleanly without serving stdio.",
    )
    args = parser.parse_args(argv)

    cfg_path = Path(args.config)
    config = load_servers_config(cfg_path)
    pin_override = Path(args.pins) if args.pins else None

    clients: list[Any] = []
    try:
        gateway, clients, stats = build_gateway_from_config(
            config,
            pin_store_override=pin_override,
            pin_mode_override=args.mode,
            private_preview_mode_override=args.private_preview_mode,
            ifc_mode_override=args.ifc_mode,
            retrieval_mode_override=args.retrieval_mode,
            config_dir=cfg_path.parent,
        )
        if args.check:
            sys.stdout.write(json.dumps(stats, indent=2, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            return 0
        sys.stderr.write(
            f"[sievepipe] ready: mode={stats['discovery_mode']} "
            f"tools={stats['total_tools']} quarantined={stats['total_quarantined']}\n"
        )
        sys.stderr.flush()
        serve_stdio(gateway)
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        close_clients(clients)


if __name__ == "__main__":
    raise SystemExit(main())
