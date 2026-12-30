# Claude Code Dogfood Config (Windows 11 Smart App Control-Safe)

Ready-to-paste config to dogfood **SievePipe v0.5.0** in Claude Code wrapping:
- **`kprsnt`** (`https://kprsnt.in/api/mcp`, pinned Streamable HTTP)
- **`time`** (`python -m mcp_server_time --local-timezone=UTC`, stdio)
- **`git`** (`python -m mcp_server_git --repository <repo>`, stdio)

with:
- `kprsnt.send_message_to_prashanth` **denied** via `sievepipe.server_deny`
- `--private-preview-mode warn_redacted` (masks credential-like tokens leaf-wise while keeping previews valid JSON + emits Block 1 `privacy_warning`)
- **`python -m sievepipe`** instead of `sievepipe.exe` (avoids Windows 11 Smart App Control blocking unsigned `pip`-generated `.exe` console-script stubs)

> **Safety:** None of these commands modify your existing config automatically. Save `servers.json` locally (gitignored) and run the command you choose.

---

## 1. Create `servers.json` (Upstream Config)

Save as `servers.json` (UTF-8 or UTF-8 with BOM — PowerShell 5.1 `Set-Content -Encoding UTF8` is handled cleanly via `utf-8-sig`):

```json
{
  "mcpServers": {
    "kprsnt": {
      "url": "https://kprsnt.in/api/mcp",
      "timeout_s": 25.0
    },
    "time": {
      "command": "python",
      "args": ["-m", "mcp_server_time", "--local-timezone=UTC"],
      "timeout_s": 20.0
    },
    "git": {
      "command": "python",
      "args": ["-m", "mcp_server_git", "--repository", "<path-to-your-repo>"],
      "timeout_s": 20.0
    }
  },
  "sievepipe": {
    "pin_store_path": "sievepipe-pins.json",
    "pin_mode": "tofu_pin",
    "response_token_budget": 1800,
    "deny": [],
    "server_deny": {
      "kprsnt": ["send_message_to_prashanth"]
    },
    "confidential_tools": {},
    "private_preview_mode": "warn_redacted",
    "verb_lint_enabled": true
  }
}
```

### Optional Preflight Check (Recommended Before Connecting)

```powershell
# PowerShell 5.1 — connects sequentially, pins tools, prints JSON summary, exits 0
python -m sievepipe servers.json --private-preview-mode warn_redacted --check
```

If running from an uninstalled clone instead of an installed wheel:

```powershell
$env:PYTHONPATH = "src"
python -m sievepipe servers.json --private-preview-mode warn_redacted --check
```

> Make sure `mcp-server-time` and `mcp-server-git` are installed in the Python environment pointed to by `"command": "python"`, or replace `"python"` with the full path to the virtualenv `python.exe` that has them (and `sievepipe`). Always use the signed `python.exe`, not `mcp-server-time.exe` / `sievepipe.exe` stubs.

---

## 2. Option A — Project-Scoped `.mcp.json` (Recommended for Safe Dogfooding)

Drop this `.mcp.json` into a test folder or repo root (does **not** touch `~/.claude.json`):

```json
{
  "mcpServers": {
    "sievepipe": {
      "command": "python",
      "args": [
        "-m",
        "sievepipe",
        "<path-to>/servers.json",
        "--pins",
        "<path-to>/sievepipe-pins.json",
        "--private-preview-mode",
        "warn_redacted"
      ]
    }
  }
}
```

If using an uninstalled source checkout, pass `env.PYTHONPATH`:

```json
{
  "mcpServers": {
    "sievepipe": {
      "command": "python",
      "args": [
        "-m",
        "sievepipe",
        "<path-to>/servers.json",
        "--pins",
        "<path-to>/sievepipe-pins.json",
        "--private-preview-mode",
        "warn_redacted"
      ],
      "env": {
        "PYTHONPATH": "<path-to>/sievepipe/src"
      }
    }
  }
}
```

---

## 3. Option B — `claude mcp add` CLI (Verified Flags)

### Local scope (default — current project only)

```powershell
claude mcp add --scope local --transport stdio sievepipe -- python -m sievepipe "<path-to>/servers.json" --pins "<path-to>/sievepipe-pins.json" --private-preview-mode warn_redacted
```

### User scope (global across Claude Code sessions — writes to `~/.claude.json`)

```powershell
claude mcp add --scope user --transport stdio sievepipe -- python -m sievepipe "<path-to>/servers.json" --pins "<path-to>/sievepipe-pins.json" --private-preview-mode warn_redacted
```

### With `PYTHONPATH` (uninstalled clone)

```powershell
claude mcp add --scope local --transport stdio -e PYTHONPATH="<path-to>/sievepipe/src" sievepipe -- python -m sievepipe "<path-to>/servers.json" --pins "<path-to>/sievepipe-pins.json" --private-preview-mode warn_redacted
```

### With `uvx` (once published on PyPI)

```powershell
claude mcp add --scope local --transport stdio sievepipe -- uvx sievepipe "<path-to>/servers.json" --pins "<path-to>/sievepipe-pins.json" --private-preview-mode warn_redacted
```

*(Note: On Windows 11 with Smart App Control ON, verify `uvx` works cleanly in your environment; `python -m sievepipe` inside a venv remains the guaranteed SAC-safe fallback.)*

---

## 4. Quick Smoke Checks Inside Claude Code

1. Run `claude mcp list` — confirm `sievepipe` connects cleanly (`6` canonical tools: `discover`, `describe`, `call_read`, `call_write`, `query_handle`, `run_pipeline`).
2. Try: `discover(query="site projects")` -> `call_read(name="kprsnt.get_site_projects")` (should return a valid 2-block JSON preview + handle, ~`94.7%` smaller than raw output).
3. Try: `call_read(name="time.get_current_time")` and `call_read(name="git.git_status")`.
4. Confirm safety policy: attempting `kprsnt.send_message_to_prashanth` returns `TOOL_DENIED` (never calls upstream).
5. To switch to strict inline suppression for tools marked `"private"` in `confidential_tools`, change `warn_redacted` to `handle_only`.
6. To remove later: `claude mcp remove sievepipe --scope local` (or `--scope user`).
