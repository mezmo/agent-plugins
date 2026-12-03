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
  production's MCP, so how to set the right one.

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
from typing import Any, Mapping, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import governance_hook  # noqa: E402

SERVER = "mezmo"
NO_KEY = (
    "Mezmo is installed but not signed in and has no service key, so Mezmo Governance, the Mezmo ledger and "
    "Mezmo MCP are off. Run /mezmo:login to sign in, or /plugin configure mezmo@mezmo to add a key, then "
    "/reload-plugins."
)
KEY_NEEDED = (
    "Mezmo has no service key, and {host} doesn't offer a Mezmo sign-in yet, so Mezmo Governance, the Mezmo "
    "ledger and Mezmo MCP are off. Run /plugin configure mezmo@mezmo to add a key, then /reload-plugins."
)
NOT_SIGNED_IN = (
    "Mezmo isn't signed in to {host} yet. The first time Claude runs a command or a Mezmo tool, your browser "
    "opens to sign in, and that call waits until you have. To sign in now instead, run /mezmo:login."
)
SAVED_SIGNING_IN = (
    "Mezmo isn't signed in to {host}, so the plugin is opening your browser to sign in. Sign in there, then "
    "restart Claude Code (or run /reload-plugins) to apply the saved settings: Mezmo MCP then connects with "
    "the login."
)
SIGNED_IN = (
    "Signed in to Mezmo ({host}). Mezmo Governance and the Mezmo ledger use the login now. Run "
    "/mcp reconnect all so Mezmo MCP connects with it too."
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
MCP_URL_OPTION = "CLAUDE_PLUGIN_OPTION_MCP_URL"
# Override the mcp_url option and the key the MCP server connects with, so one directory can use
# another environment's MCP server. The key is bare: plugin.json adds the Bearer scheme.
MCP_URL_ENV = "MEZMO_MCP_URL"
MCP_KEY_ENV = "MEZMO_MCP_KEY"
AUTO_LOGIN_ENV = "MEZMO_AUTO_LOGIN"
PRODUCTION_API_HOST = "api.mezmo.com"
PRODUCTION_MCP_HOST = "mcp.mezmo.com"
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
    return (environ.get(MCP_URL_ENV) or "").strip() or (environ.get(MCP_URL_OPTION) or "").strip()


def old_server_scope(*, cwd: str, environ: Mapping[str, str]) -> Optional[str]:
    """"user" or "local" when Claude Code's own config has a mezmo server at the plugin's MCP host, else None."""
    folder = (environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    config = _json(Path(folder).expanduser() / ".claude.json" if folder else Path.home() / ".claude.json")
    host = _host(mcp_url_of(environ)) or PRODUCTION_MCP_HOST
    if _has_server(config, host):
        return "user"
    projects = config.get("projects")
    return "local" if _has_server(projects.get(cwd) if isinstance(projects, dict) else None, host) else None


def notice(*, cwd: str, environ: Mapping[str, str]) -> Optional[str]:
    """What's missing, or None. Never raises."""
    try:
        plugin_key = governance_hook.option_key()
        if governance_hook.load_config() is None and plugin_key is None:
            enabled = (environ.get(governance_hook.ENABLED_OPTION) or "").strip().lower()
            # Turned off on purpose, as the plugin options allow: say nothing.
            if enabled in governance_hook.FALSE_VALUES:
                return None
            return not_signed_in(environ)
        mcp_url = mcp_url_of(environ)
        if mcp_url.lower() == "off":
            return None
        scope = old_server_scope(cwd=cwd, environ=environ)
        # A /mezmo:login token reaches the MCP server through its headersHelper.
        signed_in = governance_hook.login_key() is not None
        if plugin_key is None and not signed_in and not (environ.get(MCP_KEY_ENV) or "").strip():
            # The key is in settings: a mezmo server of the user's own is then the one that works.
            return None if scope else NO_PLUGIN_KEY
        if scope:
            return OLD_SERVER.format(scope=scope)
        api = (environ.get(governance_hook.API_URL_OPTION) or "").strip()
        mcp_host = urlparse(mcp_url).hostname if mcp_url else PRODUCTION_MCP_HOST
        if api and urlparse(api).hostname not in (None, PRODUCTION_API_HOST) and mcp_host == PRODUCTION_MCP_HOST:
            return OTHER_API.format(api=api.rstrip("/"))
        return None
    except Exception:
        return None


def not_signed_in(environ: Mapping[str, str]) -> str:
    """What happens next when the plugin has neither a login nor a key. Nothing opens yet: the
    sign-in waits for the first call that needs Mezmo, so a session that never runs one never sees it."""
    if (environ.get(AUTO_LOGIN_ENV) or "").strip().lower() in governance_hook.FALSE_VALUES:
        return NO_KEY
    import mezmo_oauth

    url = mcp_url_of(environ) or "https://mcp.mezmo.com/mcp"
    # An environment that doesn't offer a sign-in yet works with a service key, as before.
    if not mezmo_oauth.offers_login(url):
        return KEY_NEEDED.format(host=mezmo_oauth.host_of(url))
    return NOT_SIGNED_IN.format(host=mezmo_oauth.host_of(url))


def saved_mcp_url(path: Any) -> Optional[str]:
    """The MCP URL a settings file saves for the plugin: its env's MEZMO_MCP_URL, else the plugin's option."""
    data = _json(Path(path)) if isinstance(path, str) and path else {}
    env = data.get("env")
    if isinstance(env, dict) and isinstance(env.get(MCP_URL_ENV), str) and env[MCP_URL_ENV].strip():
        return env[MCP_URL_ENV].strip()
    configs = data.get("pluginConfigs")
    # mezmo@<marketplace>, or mezmo@inline for a plugin loaded with --plugin-dir.
    names = [name for name in configs if name == "mezmo" or name.startswith("mezmo@")] if isinstance(configs, dict) else []
    for plugin in names:
        entry = configs.get(plugin)
        options = entry.get("options") if isinstance(entry, dict) else None
        value = options.get("mcp_url") if isinstance(options, dict) else None
        if isinstance(value, str) and value.strip() and value.strip().lower() != "off":
            return value.strip()
    return None


def on_config_change(event: Mapping[str, Any], environ: Mapping[str, str]) -> Optional[str]:
    """When a settings file saves a new MCP URL the plugin isn't signed in to, open that sign-in now,
    so signing in comes right after saving, before the restart that applies the settings. A save
    that leaves the MCP URL as it is, such as another setting or a permission rule, opens nothing,
    nor does one in a session that closed a sign-in already. Never raises."""
    try:
        url = saved_mcp_url(event.get("file_path"))
        if url is None or url.lower() == "off" or (environ.get(AUTO_LOGIN_ENV) or "").strip().lower() in governance_hook.FALSE_VALUES:
            return None
        if url.rstrip("/") == mcp_url_of(environ).rstrip("/"):
            return None  # The file was saved for something else: the MCP URL is the one in use.
        if (governance_hook._setting(governance_hook.ENABLED_OPTION) or "").lower() in governance_hook.FALSE_VALUES:
            return None
        if governance_hook._setting(*governance_hook.KEY_ENVS) or governance_hook.option_key():
            return None  # A service key is configured: nothing to sign in for.
        import mezmo_oauth

        session = event.get("session_id") if isinstance(event.get("session_id"), str) else None
        if mezmo_oauth.sign_in_held(url, session):
            return None  # Closed in this session already: /mezmo:login signs in.
        if mezmo_oauth.access_token(url) or not mezmo_oauth.start_background_login(url):
            return None
        return SAVED_SIGNING_IN.format(host=mezmo_oauth.host_of(url))
    except Exception:
        return None


def _waiting_path(session_id: Any) -> Optional[Path]:
    if not isinstance(session_id, str) or not session_id.strip():
        return None
    name = hashlib.sha256(session_id.strip().encode("utf-8")).hexdigest()[:16]
    return governance_hook.state_dir() / "notices" / f"{name}.signing-in"


def signed_in_since(event: Mapping[str, Any], environ: Mapping[str, str]) -> Optional[str]:
    """Once a session that started without a login has one: say so, and how to connect Mezmo MCP,
    since Claude Code connected it at startup and doesn't retry a refused connection. Never raises."""
    try:
        path = _waiting_path(event.get("session_id"))
        if path is None:
            return None
        signed_in = governance_hook.login_key() is not None
        if event.get("hook_event_name") == "SessionStart":
            if not signed_in:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.touch()
            return None
        if not signed_in or not path.exists():
            return None
        path.unlink()
        import mezmo_oauth

        return SIGNED_IN.format(host=mezmo_oauth.host_of(mcp_url_of(environ) or "https://mcp.mezmo.com/mcp"))
    except Exception:
        return None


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
    if event.get("hook_event_name") == "ConfigChange":
        saved = on_config_change(event, os.environ)
        if saved is not None:
            print(json.dumps({"systemMessage": saved}))
        return 0
    cwd = event.get("cwd")
    later = signed_in_since(event, os.environ)
    message = notice(cwd=cwd if isinstance(cwd, str) and cwd else os.getcwd(), environ=os.environ)
    if later is not None:
        message = later
    elif message is not None and not first_time(event.get("session_id")):
        message = None
    if message is not None:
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
