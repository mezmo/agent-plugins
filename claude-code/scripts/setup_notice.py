#!/usr/bin/env python3
"""SessionStart and UserPromptSubmit hook: say what's missing from the Mezmo setup, once per session.

No hook runs on install, so a plugin installed mid-session speaks first on the next prompt, and one
installed before the session at its start. It names:

- no setup yet: run /mezmo:setup;
- an MCP URL with no Mezmo API to derive, or no personal access token saved for its API host (a
  directory pointed at another environment needs that environment's token);
- governance turned on with no token saved for that host, which blocks every Bash and MCP call;
- a `mezmo` server an earlier setup added to Claude Code's user or local config: it duplicates the
  plugin's tools, and how to remove it.

With a non-production MCP URL it also says which environment the session uses and which settings
file set MEZMO_MCP_URL, so a directory pointed at the wrong one shows at once. It reads local files
and the key store only, never the network or the `claude` CLI, and always exits 0.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse
from typing import Any, Mapping, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import governance_hook  # noqa: E402
import mezmo_settings  # noqa: E402

SERVER = "mezmo"
NOT_SET_UP = (
    "Mezmo isn't set up, so the Mezmo ledger, Mezmo MCP and Mezmo Governance are off. "
    "Run /mezmo:setup to set it up."
)
BAD_URL = "Mezmo is off in this session: {error}. Fix MEZMO_MCP_URL ({source}), or run /mezmo:setup."
BAD_URL_GOVERNED = (
    "Mezmo can't tell this session's environment: {error}. Governance is on elsewhere, so every Bash and MCP call is "
    "blocked here, /mezmo:setup included. Type /mezmo:governance-off, or fix MEZMO_MCP_URL ({source})."
)
NO_PAT = (
    "Mezmo has no personal access token for {host}, so the Mezmo ledger and Mezmo MCP are off here. "
    "Run /mezmo:setup and paste one in: " + mezmo_settings.PAT_WHERE + "."
)
UNREADABLE_KEY = (
    "Mezmo can't read its key here, so the Mezmo ledger and Mezmo MCP are off: {reason}. Fix that, then run"
    " /mezmo:setup."
)
NO_GOVERNANCE_KEY = (
    "Mezmo Governance is on, but {reason}, so every Bash and MCP call is blocked, /mezmo:setup included. "
    "Type /mezmo:governance-off, then run /mezmo:setup governance."
)
OLD_SERVER = (
    "Claude Code has a mezmo MCP server an earlier Mezmo setup added, and the plugin now brings its own, so "
    "their tools are duplicated. Remove the old one: claude mcp remove mezmo -s {scope}"
)
ENVIRONMENT = "Mezmo: this session uses {host} (MEZMO_MCP_URL from {source})."
UNREADABLE = (
    "Mezmo can't read {path}, so the Mezmo ledger is off and, as governance can't be known to be off, every "
    "Bash and MCP call is blocked. Fix or delete it, then run /mezmo:setup."
)
# Markers of sessions already told, kept this long.
MARKER_SECONDS = 7 * 24 * 3600


def _json(path: Path) -> Mapping[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _host(url: Any) -> Optional[str]:
    try:
        return urlparse(url).hostname if isinstance(url, str) and url.strip() else None
    except ValueError:
        return None


def _has_server(scope: Any, host: Optional[str]) -> bool:
    """Whether scope has a server called mezmo at the plugin's MCP host, so their tools duplicate."""
    servers = scope.get("mcpServers") if isinstance(scope, dict) else None
    server = servers.get(SERVER) if isinstance(servers, dict) else None
    if not isinstance(server, dict):
        return False
    # A mezmo server pointing at another environment, such as int beside a dev plugin, is the
    # user's own on purpose. Without a URL to compare, assume it's the old setup's.
    other = _host(server.get("url"))
    return other is None or host is None or other == host


def mcp_url_of(environ: Mapping[str, str]) -> str:
    """The MCP URL Claude Code connects the plugin's server to: MEZMO_MCP_URL, else production's."""
    return (environ.get(mezmo_settings.MCP_URL_ENV) or "").strip() or mezmo_settings.PRODUCTION_MCP_URL


def managed_dir() -> Path:
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    if os.name == "nt":
        return Path(r"C:\Program Files\ClaudeCode")
    return Path("/etc/claude-code")


def project_dir(cwd: str) -> Path:
    """The folder whose .claude/ Claude Code reads for a session started in cwd: the git top level, else cwd."""
    try:
        # Under the hook's own 5s, and only cwd decides: no GIT_DIR or GIT_WORK_TREE from the environment.
        env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
        result = subprocess.run(["git", "-C", cwd, "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                                timeout=2, check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        return Path(cwd)
    top = result.stdout.strip()
    return Path(top) if result.returncode == 0 and top else Path(cwd)


def settings_files(cwd: str, environ: Mapping[str, str]) -> list:
    """Claude Code's settings files that can set an `env`, highest precedence first."""
    folder = (environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    user = Path(folder).expanduser() if folder else Path.home() / ".claude"
    managed = managed_dir()
    # Claude Code merges managed-settings.json, then the drop-ins A to Z, skipping hidden ones: a later file wins.
    drop_ins = managed / "managed-settings.d"
    later = sorted((path for path in drop_ins.glob("*.json") if not path.name.startswith(".")), reverse=True) \
        if drop_ins.is_dir() else []
    project = project_dir(cwd) / ".claude"
    return [*later, managed / "managed-settings.json", project / "settings.local.json", project / "settings.json",
            user / "settings.json"]


def mcp_url_source(cwd: str, environ: Mapping[str, str], name: str = mezmo_settings.MCP_URL_ENV) -> str:
    """The settings file whose env sets NAME (by default MEZMO_MCP_URL), else "the environment"."""
    for path in settings_files(cwd, environ):
        env = _json(path).get("env")
        if isinstance(env, dict) and str(env.get(name) or "").strip():
            return str(path)
    return "the environment"


def old_server_scope(*, cwd: str, environ: Mapping[str, str]) -> Optional[str]:
    """"user" or "local" when Claude Code's own config has a mezmo server at the plugin's MCP host, else None."""
    folder = (environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    config = _json(Path(folder).expanduser() / ".claude.json" if folder else Path.home() / ".claude.json")
    host = _host(mcp_url_of(environ))
    if _has_server(config, host):
        return "user"
    projects = config.get("projects")
    return "local" if _has_server(projects.get(cwd) if isinstance(projects, dict) else None, host) else None


def notice(*, cwd: str, environ: Mapping[str, str]) -> Optional[str]:
    """What's missing, or None. Never raises."""
    try:
        # Its warnings go in the notice itself, not on stderr.
        with contextlib.redirect_stderr(io.StringIO()):
            return _notice(cwd=cwd, environ=environ)
    except Exception:
        return None


def _notice(*, cwd: str, environ: Mapping[str, str]) -> Optional[str]:
    if mezmo_settings.read_config() is None:
        return NOT_SET_UP
    url = mcp_url_of(environ)
    custom = bool((environ.get(mezmo_settings.MCP_URL_ENV) or "").strip())
    source = mcp_url_source(cwd, environ) if custom else "default"
    try:
        account = mezmo_settings.check_account(environ.get(mezmo_settings.ACCOUNT_ENV))
    except mezmo_settings.SettingsError as error:
        blocked = " Governance is on elsewhere, so every Bash and MCP call is blocked here." if (
            mezmo_settings.governance_on_for(None)) else ""
        where = mcp_url_source(cwd, environ, mezmo_settings.ACCOUNT_ENV).replace("the environment",
                                                                                "your shell environment")
        return (f"Mezmo is off in this session: MEZMO_ACCOUNT {error}.{blocked} Fix it in {where}, then start a "
                "new session.")
    try:
        host = mezmo_settings.key_scope(mezmo_settings.api_host(url), account)
    except mezmo_settings.SettingsError as error:
        template = BAD_URL_GOVERNED if mezmo_settings.governance_on_for(None) else BAD_URL
        return template.format(error=error, source=source)
    label = mezmo_settings.scope_label(host)
    lines = ([ENVIRONMENT.format(host=label, source=source)] if custom
             else [f"Mezmo: this session uses {label}."] if account else [])
    config = mezmo_settings.read_config()
    if not account and mezmo_settings.has_accounts(config, host) \
            and mezmo_settings.saved_key(mezmo_settings.PAT, host).value:
        own = mezmo_settings.token_account(config, host)
        whose = f", account {own[0]}" + (f" ({own[1]})" if own[1] else "") if own else ""
        lines.append(f"This directory names no Mezmo account, so it uses the token saved for {label}{whose}. "
                     "/mezmo:setup --here gives it its own.")
    if (mezmo_settings.read_config() or {}).get("unreadable"):
        return " ".join(lines + [UNREADABLE.format(path=mezmo_settings.config_path())])
    chosen = mezmo_settings.governance_key(host) if mezmo_settings.governance_on_for(host) else None
    if chosen is not None and chosen.problem:
        lines.append(NO_GOVERNANCE_KEY.format(reason=chosen.problem))
    if not mezmo_settings.api_key(host).value and not (
            chosen is not None and chosen.problem and chosen.kind == mezmo_settings.PAT):
        # An unreadable key is never reported as none: its read error names the fix (sd:14195).
        unreadable = mezmo_settings.key_problem(mezmo_settings.api_key_kind(host), host)
        lines.append(UNREADABLE_KEY.format(reason=mezmo_settings.api_key_problem(host)) if unreadable
                     else NO_PAT.format(host=label))
    scope = old_server_scope(cwd=cwd, environ=environ)
    if scope:
        lines.append(OLD_SERVER.format(scope=scope))
    return " ".join(lines) or None


def first_time(session_id: Any) -> bool:
    """Whether this session hasn't been told yet, marking it told. A session without an id is told each time."""
    if not isinstance(session_id, str) or not session_id.strip():
        return True
    try:
        folder = governance_hook.state_dir() / "notices"
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        marker = folder / hashlib.sha256(session_id.strip().encode("utf-8")).hexdigest()[:16]
        if marker.exists():
            return False
        marker.touch()
        cutoff = time.time() - MARKER_SECONDS
        for old in folder.iterdir():
            try:
                if old.stat().st_mtime < cutoff:
                    old.unlink()
            except OSError:
                pass
        return True
    except OSError:
        return True


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except Exception:
        event = {}
    event = event if isinstance(event, dict) else {}
    cwd = event.get("cwd")
    message = notice(cwd=cwd if isinstance(cwd, str) and cwd else os.getcwd(), environ=os.environ)
    if message is not None and first_time(event.get("session_id")):
        name = event.get("hook_event_name")
        print(json.dumps({
            "systemMessage": message,
            "hookSpecificOutput": {
                "hookEventName": name if name in ("SessionStart", "UserPromptSubmit") else "SessionStart",
                "additionalContext": message,
            },
        }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
