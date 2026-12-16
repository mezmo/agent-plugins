#!/usr/bin/env python3
"""The Mezmo Ledger and saved settings for the Cursor, Copilot, Antigravity, Windsurf, Goose and Droid hooks.

`./mezmo-governance setup <agent>` copies this file beside the agent's mezmo_governance_hook.py, with Codex's
mezmo_ledger_hook.py and mezmo_settings.py. The hook imports it when it is there; without it the hook is as before:
no Ledger, and MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN decide governance.

- Saved settings: with neither variable set and ~/.mezmo/config.json there, the hook reads what setup saved, as the
  Codex hooks do (mezmo_settings.py): governance on or off for the API host of MEZMO_MCP_URL (else production), and
  the key setup recorded for it. Either variable set keeps the variables' path.
- Ledger: the hook records `started` or `not_run` at its gate and `ran` or `failed` after the call. The event and
  the send are Codex's (mezmo_ledger_hook.ledger_event and send_ledger_events); only the application name differs,
  mezmo-<agent>-plugin. Output is kept only for the tools keep_output_for names.
- A Ledger failure never blocks a tool call: record() never raises, and waits for its send at most
  LEDGER_SECONDS plus a margin. An event that is not sent is dropped, never saved for retry: until audit-service
  takes these application names it refuses them, and Codex's retry file would fill with refusals.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path
from typing import Any, Mapping, Optional

# The files beside this one: Python puts a script's own folder first only without PYTHONSAFEPATH.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import mezmo_settings  # noqa: E402

# Every client but Codex reads its MCP URL from MEZMO_MCP_URL, else production (mezmo_settings.mcp_url).
CLIENT = "agent"
# Either one set keeps the hook on the variables, as before setup.
ENV_NAMES = ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN")
# The socket timeout of the Ledger send; record() waits LEDGER_MARGIN_SECONDS longer at most.
LEDGER_SECONDS = 2.0
LEDGER_MARGIN_SECONDS = 0.5
# What tells record() a response was given: None is a response too.
NO_RESPONSE = object()


def application(agent: str) -> str:
    """The Ledger application name of an agent's hook: mezmo-cursor-plugin for cursor."""
    return f"mezmo-{agent}-plugin"


def saved_settings() -> bool:
    """Whether governance follows what setup saved: neither variable is set, and config.json is there."""
    if any(os.environ.get(name, "").strip() for name in ENV_NAMES):
        return False
    return mezmo_settings.read_config() is not None


def governance_on() -> bool:
    """Whether setup turned governance on for this environment. An unreadable config.json is on: it fails closed."""
    return mezmo_settings.governance_enabled(CLIENT)


def governing() -> bool:
    """Whether Mezmo Governance decides this hook's calls: the variables' path, or saved settings with it on."""
    return not saved_settings() or governance_on()


def governance_url() -> str:
    """The authorize URL for the saved settings' environment. Raises SettingsError for a bad MCP URL."""
    return mezmo_settings.governance_url(CLIENT)


def governance_authorization() -> str:
    """The Authorization value of the key setup recorded for governance. Raises SettingsError, naming the cause and
    never the key, when it is not saved or can't be read: the hook then blocks the call."""
    found = mezmo_settings.governance_key(mezmo_settings.client_scope(CLIENT))
    if found.problem or not found.key.value:
        raise mezmo_settings.SettingsError(found.problem or "no key is saved for Mezmo Governance; run setup again")
    return mezmo_settings.authorization(found.key.value)


def ledger_config() -> Optional[Any]:
    """Codex's LedgerConfig for the saved settings' environment, or None when the Ledger is off or has no usable key."""
    import mezmo_ledger_hook

    if not mezmo_settings.ledger_enabled():
        return None
    try:
        url = mezmo_settings.ledger_url(CLIENT)
        key = mezmo_settings.api_key(mezmo_settings.client_scope(CLIENT)).value
    except mezmo_settings.SettingsError:
        return None
    if not key or not (key.isascii() and key.isprintable()):
        return None
    return mezmo_ledger_hook.LedgerConfig(key, url)


def ledger_event(hook_input: Mapping[str, Any], kind: str, *, response: Any = NO_RESPONSE,
                 reason: Optional[str] = None, outcome: Optional[str] = None,
                 decided: Optional[bool] = None) -> Optional[dict]:
    """The event Codex's hook would send for this call, named for the hook's own agent. None when the Ledger is
    off or the call has no identity. `response` is the tool's result as the agent sent it."""
    import mezmo_ledger_hook

    config = ledger_config()
    if config is None:
        return None
    governed = governing() if decided is None else decided
    # Codex's module reads both at call time: the name, and whether governance decided the call, which Codex
    # reads from its own settings.
    mezmo_ledger_hook.LEDGER_APPLICATION = application(mezmo_ledger_hook.AGENT)
    mezmo_ledger_hook.governance_configured = lambda: governed
    event_input = dict(hook_input)
    event_input.pop("tool_response", None)
    if response is not NO_RESPONSE:
        event_input["tool_response"] = response
    return mezmo_ledger_hook.ledger_event(
        config=config, decided=governed, hook_input=event_input, kind=kind, outcome=outcome, reason=reason,
    )


def send(event: Mapping[str, Any]) -> None:
    """Send one event, waiting LEDGER_SECONDS plus the margin at most. Never raises."""
    import mezmo_ledger_hook

    config = ledger_config()
    if config is None:
        return

    def work() -> None:
        try:
            mezmo_ledger_hook.send_ledger_events(
                config=config, events=[event], ledger_http=mezmo_ledger_hook.post_ledger_events,
                timeout=LEDGER_SECONDS,
            )
        except Exception:  # noqa: BLE001 - a Ledger failure never blocks the call
            return

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(LEDGER_SECONDS + LEDGER_MARGIN_SECONDS)


def record(hook_input: Mapping[str, Any], kind: str, **details: Any) -> None:
    """Record one tool call event in the Mezmo Ledger. Never raises: the Ledger never blocks a tool call."""
    try:
        event = ledger_event(hook_input, kind, **details)
        if event is not None:
            send(event)
    except Exception:  # noqa: BLE001 - a Ledger failure never blocks the call
        return
