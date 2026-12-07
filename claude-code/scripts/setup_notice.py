#!/usr/bin/env python3
"""SessionStart and UserPromptSubmit hook: say what's missing from the Mezmo setup, once per session.

Installing the plugin with a key turns on governance, the ledger and Mezmo MCP (the plugin brings
the `mezmo` server), with no restart. No hook runs on install, so a plugin installed mid-session
speaks first on the next prompt, and one installed before the session at its start. It names:

- no key: governance, the ledger and Mezmo MCP are all off, and how to add it;
- a key only in settings (managed or the settings file's env), which the plugin's MCP server can't
  use: how to give the plugin the key, unless a `mezmo` server of the user's own already works;
- a `mezmo` server an earlier setup added to Claude Code's user or local config: it duplicates the
  plugin's tools, and how to remove it;
- a Mezmo API URL other than production with the MCP URL still production's: the key would go to
  production's MCP, so how to set the right one;
- a key the hooks use unlike the key Mezmo MCP sends: governance and the ledger
  then act as one service account and MCP as another, so make them the same. It names the
  settings, never a key.
- MEZMO_* variables that override the key or a URL saved in the plugin's options, by name only.

It says nothing when governance is turned off in the plugin options (and no key is set), when Mezmo
MCP is turned off (its URL saved as `off`), or when nothing is missing. It reads local files only, never the network or the `claude` CLI, and always
exits 0.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse
from typing import Any, List, Mapping, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import governance_hook  # noqa: E402
import ledger  # noqa: E402
import mcp_config  # noqa: E402

SERVER = "mezmo"
NO_KEY = (
    "Mezmo is installed but has no service key, so Mezmo Governance, the Mezmo ledger and Mezmo MCP are off. "
    "Run /plugin configure mezmo@mezmo to add it, then /reload-plugins."
)
OLD_SERVER = (
    "Claude Code has a mezmo MCP server an earlier Mezmo setup added, and the plugin now brings its own, so "
    "their tools are duplicated. Remove the old one: claude mcp remove mezmo -s {scope}"
)
NO_PLUGIN_KEY = (
    "Mezmo's key comes from your settings, not the plugin's options, so the plugin's Mezmo MCP server can't "
    "connect. Add the key with /plugin configure mezmo@mezmo, then /reload-plugins."
)
OTHER_API = (
    "Mezmo MCP points at production, but your Mezmo API URL is {api}. Set that environment's MCP URL with "
    "/plugin configure mezmo@mezmo, then /reload-plugins."
)
KEY_MISMATCH = (
    "Mezmo Governance and the Mezmo ledger use {hook}, but Mezmo MCP uses {mcp}, and the two keys "
    "differ, so they act as different service accounts. Make them the same key."
)
PLUGIN_OPTION = "the plugin's service key (/plugin configure mezmo@mezmo)"
OVERRIDE = (
    "{names} in your environment override the plugin's saved Mezmo key or URL. If that isn't meant for this "
    "folder, set each to \"\" in the env of its .claude/settings.local.json, or unset it in your shell, then "
    "start a new session."
)
MCP_URL_OPTION = "CLAUDE_PLUGIN_OPTION_MCP_URL"
# Override the mcp_url option and the key the MCP server connects with, so one directory can use
# another environment's MCP server. The key is bare: plugin.json adds the Bearer scheme.
MCP_URL_ENV = "MEZMO_MCP_URL"
MCP_KEY_ENV = "MEZMO_MCP_KEY"
PRODUCTION_API_HOST = "api.mezmo.com"
PRODUCTION_MCP_HOST = "mcp.mezmo.com"
PRODUCTION_MCP_URL = "https://mcp.mezmo.com/mcp"
# Read by the hooks or the plugin's MCP server in place of the key saved in the plugin's options.
KEY_OVERRIDES = governance_hook.KEY_ENVS + (ledger.LEDGER_KEY_ENV, MCP_KEY_ENV)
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
    """The MCP URL Claude Code connects the plugin's server to: MEZMO_MCP_URL, else the option."""
    return (governance_hook.resolve_env(MCP_URL_ENV, environ) or "").strip() or (governance_hook.resolve_env(MCP_URL_OPTION, environ) or "").strip()


def old_server_scope(*, cwd: str, environ: Mapping[str, str]) -> Optional[str]:
    """"user" or "local" when Claude Code's own config has a mezmo server at the plugin's MCP host, else None."""
    folder = (environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    config = _json(Path(folder).expanduser() / ".claude.json" if folder else Path.home() / ".claude.json")
    host = _host(mcp_url_of(environ)) or PRODUCTION_MCP_HOST
    if _has_server(config, host):
        return "user"
    projects = config.get("projects")
    return "local" if _has_server(projects.get(cwd) if isinstance(projects, dict) else None, host) else None


def key_mismatch(*, environ: Mapping[str, str], plugin_key: Optional[str]) -> Optional[str]:
    """KEY_MISMATCH when the key the hooks use and the key Mezmo MCP sends differ, else None.

    The hooks take MEZMO_GOVERNANCE_ACCESS_KEY, then MEZMO_GOVERNANCE_TOKEN, else the plugin
    option; the MCP server takes MEZMO_MCP_KEY, else the option. Both are compared without the
    whitespace and Token/Bearer prefix clean_key drops. A key clean_key refuses, such as one with
    a space inside, can't be compared, so it says nothing.
    """
    env_name = next((name for name in governance_hook.KEY_ENVS if (governance_hook.resolve_env(name, environ) or "").strip()), None)
    hook_key = governance_hook.resolve_env(env_name, environ) if env_name else plugin_key
    mcp_env = (governance_hook.resolve_env(MCP_KEY_ENV, environ) or "").strip()
    mcp_key = mcp_env or plugin_key
    if not hook_key or not mcp_key:
        return None
    try:
        if mcp_config.clean_key(hook_key) == mcp_config.clean_key(mcp_key):
            return None
    except ValueError:
        return None
    return KEY_MISMATCH.format(
        hook=f"the key in {env_name}" if env_name else PLUGIN_OPTION,
        mcp=f"the key in {MCP_KEY_ENV}" if mcp_env else PLUGIN_OPTION,
    )


def read_as(name: str, value: Any) -> Optional[str]:
    """`value` of the variable `name` as its reader uses it, or None when the reader takes it as unset.

    The plugin's MCP server substitutes MEZMO_MCP_KEY and MEZMO_MCP_URL as written, unset only when
    empty, and its header is "Bearer " plus the key. The hooks strip whitespace and take an empty
    value as unset; they send a key as `Token <key>` unless it names its scheme, and use a URL as
    given, so a trailing slash is another endpoint.
    """
    if not isinstance(value, str):
        return None
    if name in (MCP_KEY_ENV, MCP_URL_ENV):
        return value or None
    value = value.strip()
    if not value:
        return None
    return governance_hook.authorization_header(key=value) if name in KEY_OVERRIDES else value


def overrides(environ: Mapping[str, str], *, key: str, api: str, mcp_url: str) -> List[str]:
    """The MEZMO_* variables set to something other than the plugin's saved key, API URL or MCP URL.

    Each is compared with what its reader would use from the saved option (read_as), so a value
    that only looks the same, such as "Bearer <key>" in MEZMO_MCP_KEY, is named.
    """
    api = api.rstrip("/")
    saved = {name: key for name in KEY_OVERRIDES}
    saved[governance_hook.URL_ENV] = api + governance_hook.GOVERNANCE_PATH
    saved[ledger.LEDGER_URL_ENV] = api + ledger.LEDGER_PATH
    saved[MCP_URL_ENV] = mcp_url
    found = []
    for name in sorted(saved):
        value = read_as(name, governance_hook.resolve_env(name, environ))
        if value is not None and value != read_as(name, saved[name]):
            found.append(name)
    return found


def override_warning(names: Sequence[str]) -> Optional[str]:
    """Names the overriding variables, never their values, and how to drop them; None for none."""
    if not names:
        return None
    listed = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    return OVERRIDE.format(names=listed)


def _environment_overrides(environ: Mapping[str, str], *, named: str = "") -> Optional[str]:
    """The warning for variables overriding the plugin's options; None when it has no saved key.

    A key variable the notice before it already names, as KEY_MISMATCH does, is left out, so
    each variable is named once.
    """
    key = (governance_hook.resolve_env(governance_hook.KEY_OPTION, environ) or "").strip()
    if not key or key.lower() == governance_hook.REMOVED_KEY:
        return None
    # The options as written: the MCP server substitutes them raw, and read_as strips for the hooks.
    found = overrides(
        environ, key=governance_hook.resolve_env(governance_hook.KEY_OPTION, environ) or "",
        api=(governance_hook.resolve_env(governance_hook.API_URL_OPTION, environ) or "").strip() or governance_hook.DEFAULT_API_URL,
        mcp_url=environ.get(MCP_URL_OPTION) or PRODUCTION_MCP_URL,
    )
    return override_warning([name for name in found if f"the key in {name}," not in named])


def notice(*, cwd: str, environ: Mapping[str, str]) -> Optional[str]:
    """What's missing, then any variable overriding the plugin's options, or None. Never raises."""
    try:
        missing = _missing(cwd=cwd, environ=environ)
        found = [missing, _environment_overrides(environ, named=missing or "")]
        return " ".join(message for message in found if message) or None
    except Exception:  # noqa: BLE001
        return None


def _missing(*, cwd: str, environ: Mapping[str, str]) -> Optional[str]:
    """What's missing from the setup, or None."""
    plugin_key = governance_hook.option_key()
    if governance_hook.load_config() is None and plugin_key is None:
        enabled = (governance_hook.resolve_env(governance_hook.ENABLED_OPTION, environ) or "").strip().lower()
        # Turned off on purpose, as the plugin options allow: say nothing.
        return None if enabled in governance_hook.FALSE_VALUES else NO_KEY
    mcp_url = mcp_url_of(environ)
    if mcp_url.lower() == "off":
        return None
    scope = old_server_scope(cwd=cwd, environ=environ)
    if plugin_key is None and not (governance_hook.resolve_env(MCP_KEY_ENV, environ) or "").strip():
        # The key is in settings: a mezmo server of the user's own is then the one that works.
        return None if scope else NO_PLUGIN_KEY
    if scope:
        return OLD_SERVER.format(scope=scope)
    api = (governance_hook.resolve_env(governance_hook.API_URL_OPTION, environ) or "").strip()
    # _host reads a URL urlparse cannot, such as an unclosed IPv6 bracket, as no host, not a crash.
    mcp_host = _host(mcp_url) if mcp_url else PRODUCTION_MCP_HOST
    if api and _host(api) not in (None, PRODUCTION_API_HOST) and mcp_host == PRODUCTION_MCP_HOST:
        return OTHER_API.format(api=api.rstrip("/"))
    return key_mismatch(environ=environ, plugin_key=plugin_key)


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
    except Exception:  # noqa: BLE001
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
