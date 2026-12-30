"""Claude Agent SDK hook callbacks for Mezmo exact-tool-call governance."""

from __future__ import annotations

import json
import os
import stat
import sys
import uuid
from collections.abc import Awaitable, Callable, Iterator, Mapping
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

from mezmo_governance_claude_agent_sdk import mezmo_inventory
from mezmo_governance_claude_agent_sdk.bash_parts import bash_items, drop_part_fields
from mezmo_governance_claude_agent_sdk.client import (
    AGENT,
    MAX_INTENT_CHARACTERS,
    GovernanceError,
    HttpJson,
    approval_payload,
    authorize,
    call_identity,
    httpx_json,
    required_string,
    split_tool_name,
)

# Claude Code cancels a callback at its matcher timeout and skips the tool. The
# client's 590 second deadline ends first, so the agent sees Mezmo's reason.
PRE_TOOL_USE_TIMEOUT_SECONDS = 600
POST_TOOL_USE_TIMEOUT_SECONDS = 15
DEFAULT_AUDIT_LOG = Path.home() / ".mezmo" / "governance-audit.jsonl"
MAX_RESULT_PREVIEW_CHARACTERS = 2_000

HookCallback = Callable[[Any, Any, Any], Awaitable[dict[str, Any]]]


def deny_output(reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def tool_use_id_from(input_data: Mapping[str, Any], tool_use_id: str | None) -> str | None:
    for value in (tool_use_id, input_data.get("tool_use_id")):
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def add_intent(items: List[Dict[str, Any]], intent: Any) -> List[Dict[str, Any]]:
    """Give every item the agent's stated reason for the call, cut to Mezmo's limit.

    The parts of a split command share one reason, so each gets it. The agent writes the reason
    itself and nothing checks it against the call. A missing, blank or non-string one sends none.
    """
    if isinstance(intent, str) and intent.strip():
        for item in items:
            item["tool_call_intent"] = intent.strip()[:MAX_INTENT_CHARACTERS]
    return items


def hook_payload(
    input_data: Any, tool_use_id: str | None, known: mezmo_inventory.Known | None = None
) -> dict[str, Any]:
    """The authorize request for a PreToolUse event. ``known`` holds the servers a sync has found."""
    if not isinstance(input_data, Mapping):
        raise GovernanceError("hook input must be a JSON object")
    arguments = input_data.get("tool_input")
    if not isinstance(arguments, Mapping):
        raise GovernanceError("tool_input must be a JSON object")
    # A call without an id gets a random one, so it never reuses a decision.
    call_id = tool_use_id_from(input_data, tool_use_id) or f"generated-{uuid.uuid4()}"
    session_id = required_string(input_data.get("session_id"), "session_id")
    tool_name = required_string(input_data.get("tool_name"), "tool_name")
    payload = approval_payload(
        session_id=session_id,
        tool_call_id=call_id,
        tool_name=tool_name,
        arguments=arguments,
    )
    # The Bash tool runs bash on every OS (Git Bash on Windows), so it splits everywhere. The
    # ids above hash the whole input, so splitting never changes them.
    if split_tool_name(tool_name) == (AGENT, "Bash"):
        parts = bash_items(arguments)
        if parts:
            payload["items"] = parts
        else:
            # Sent whole, it still never takes the parser's field names from the input.
            payload["items"][0]["arguments"] = drop_part_fields(arguments)
        # Claude writes a description for every Bash command: approvers see it as the reason.
        add_intent(payload["items"], arguments.get("description"))
        return payload
    [item] = payload["items"]
    item.update(mezmo_inventory.call_fields(known or {}, item["tool_namespace"], item["tool_name"]))
    return payload


def audit_log_path() -> Path:
    configured = os.environ.get("MEZMO_GOVERNANCE_AUDIT_LOG")
    if configured:
        return Path(configured).expanduser()
    return DEFAULT_AUDIT_LOG


def result_preview(value: Any) -> str:
    try:
        rendered = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        rendered = str(value)
    return rendered[:MAX_RESULT_PREVIEW_CHARACTERS]


def result_has_known_error(value: Any) -> bool:
    if isinstance(value, str):
        # Some runtimes send the tool result as JSON text.
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return False
    if not isinstance(value, dict):
        return False
    if value.get("isError") is True or value.get("is_error") is True:
        return True
    exit_code = value.get("exit_code", value.get("exitCode"))
    return isinstance(exit_code, int) and exit_code != 0


def append_audit(record: Mapping[str, Any]) -> None:
    # The log keeps tool results, so only its owner may read it.
    path = audit_log_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    def private(name: str, flags: int) -> int:
        return os.open(name, flags, 0o600)

    with open(path, "a", encoding="utf-8", opener=private) as handle:
        # A log an older version wrote keeps its mode until narrowed here.
        mode = os.fstat(handle.fileno()).st_mode
        if os.name != "nt" and stat.S_ISREG(mode) and mode & 0o077:
            os.fchmod(handle.fileno(), 0o600)
        handle.write(json.dumps(record, separators=(",", ":")) + "\n")


def audit_record(input_data: Mapping[str, Any], tool_use_id: str | None) -> dict[str, Any]:
    namespace, name = split_tool_name(required_string(input_data.get("tool_name"), "tool_name"))
    call_id = tool_use_id_from(input_data, tool_use_id)
    session_id = input_data.get("session_id")
    arguments = input_data.get("tool_input")
    decision_id = request_id = None
    # The identity covers the arguments, so it needs them to join the decision.
    if call_id and isinstance(session_id, str) and session_id.strip() and isinstance(arguments, Mapping):
        decision_id, request_id = call_identity(
            session_id.strip(), call_id, namespace, name, arguments
        )
    response = input_data.get("tool_response")
    failed = (
        input_data.get("hook_event_name") == "PostToolUseFailure"
        or result_has_known_error(response)
    )
    error = input_data.get("error")
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "agent": AGENT,
        "decision_id": decision_id,
        "request_id": request_id,
        "tool_namespace": namespace,
        "tool_name": name,
        "status": "failed" if failed else "observed",
        "result_preview": result_preview(error if failed and error is not None else response),
    }


def create_pre_tool_use(
    endpoint: str | None = None,
    *,
    access_key: str | None = None,
    http: HttpJson | None = None,
    known: mezmo_inventory.Known | None = None,
) -> HookCallback:
    """Build the PreToolUse callback. ``endpoint`` and ``access_key`` win over the variables."""

    async def transport(
        method: str,
        url: str,
        payload: Mapping[str, Any] | None,
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        return await httpx_json(method, url, payload, timeout, access_key=access_key)

    async def pre_tool_use(
        input_data: Any, tool_use_id: str | None, context: Any
    ) -> dict[str, Any]:
        # Any failure before a decision blocks the call: a callback that raises
        # hands the SDK an error instead of a deny.
        try:
            decision = await authorize(
                hook_payload(input_data, tool_use_id, known),
                http=http or transport,
                url=endpoint,
            )
        except Exception as error:
            return deny_output(
                "Mezmo Governance could not authorize this exact tool call, so "
                f"the Claude Agent SDK blocked it: {error}"
            )
        if decision.approved:
            # Empty output: the SDK's own permission rules and mode still apply.
            return {}
        detail = decision.reason or "Policy denied the call."
        return deny_output(f"Mezmo Governance denied this exact tool call: {detail}")

    return pre_tool_use


async def post_tool_use(
    input_data: Any, tool_use_id: str | None, context: Any
) -> dict[str, Any]:
    """Append one audit line after a tool runs. Never blocks."""
    try:
        if not isinstance(input_data, Mapping):
            raise GovernanceError("hook input must be a JSON object")
        append_audit(audit_record(input_data, tool_use_id))
    except Exception as error:
        print(
            f"Mezmo Governance could not write the local audit log: {error}",
            file=sys.stderr,
        )
    return {}


def inventory_servers(given: Any) -> Iterator[dict[str, Any]]:
    """ClaudeAgentOptions.mcp_servers as mezmo_inventory takes them: a dict, or the path or text of an .mcp.json."""
    if isinstance(given, (str, Path)):
        text = str(given)
        loaded = json.loads(text if text.lstrip().startswith("{") else Path(text).read_text(encoding="utf-8"))
        given = loaded.get("mcpServers") if isinstance(loaded, dict) else None
    if not isinstance(given, Mapping):
        raise mezmo_inventory.InventoryError("mcp_servers must be a dict, or the path of an .mcp.json file")
    for name, config in given.items():
        label = mezmo_inventory.claude_label(name)
        if isinstance(config, Mapping) and config.get("type") == "sdk":
            # It runs inside the app, which no transport of the AgBOM describes.
            yield {"name": label, "evidence": "config", "session": partial(ask_in_process, config.get("instance"))}
        else:
            yield mezmo_inventory.configured_server(label, config, untyped_url=None)


async def ask_in_process(server: Any) -> dict[str, Any]:
    """Ask a server that runs inside the app for its tools, over memory. One with a lifespan of its own is left alone,
    since connecting would run its startup code a second time."""
    try:
        from mcp.server.lowlevel import server as lowlevel

        if getattr(server, "lifespan", None) is not lowlevel.lifespan:
            return {}
        try:
            from mcp import Client  # mcp 2
        except ImportError:
            from mcp.shared.memory import create_connected_server_and_client_session as connect

            # An mcp 1 session does not keep what the server said about itself.
            hello = SimpleNamespace(server_info={"name": server.name, "version": server.version})
            async with connect(server) as session:
                return await mezmo_inventory.ask_session(session, hello)
        async with Client(server) as connected:
            return await mezmo_inventory.ask_session(connected.session)
    except Exception:
        return {}


async def sync_inventory(
    mcp_servers: Any,
    *,
    app_name: str | None = None,
    endpoint: str | None = None,
    access_key: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Send Mezmo the app's MCP servers with the tools each one lists.

    ``mcp_servers`` is what ``ClaudeAgentOptions(mcp_servers=...)`` gets. Only Streamable HTTP and in-process servers are
    asked: nothing is ever started. Never raises: the outcome's ``result`` says what happened, such as ``sent`` or
    ``unchanged``.
    """
    return await mezmo_inventory.sync_app(
        lambda: inventory_servers(mcp_servers), AGENT, app_name, endpoint, access_key, force=force
    )


def mezmo_governance_hooks(
    endpoint: str | None = None,
    *,
    access_key: str | None = None,
    http: HttpJson | None = None,
    app_name: str | None = None,
    mcp_servers: Any = None,
) -> dict[str, list[Any]]:
    """Hooks for ``ClaudeAgentOptions(hooks=...)``, with no matcher, so every tool is checked.

    ``app_name`` is the name the app is registered with, and ``mcp_servers`` the ones the options get. With both,
    Mezmo gets the servers and their tools in the background.
    """
    from claude_agent_sdk import HookMatcher

    # The servers the sync finds, for the calls to their tools.
    known: mezmo_inventory.Known = {}
    if mcp_servers is not None:
        mezmo_inventory.start_app_sync(
            lambda: inventory_servers(mcp_servers), AGENT, app_name, endpoint, access_key, known=known
        )
    pre = create_pre_tool_use(endpoint, access_key=access_key, http=http, known=known)
    return {
        "PreToolUse": [HookMatcher(hooks=[pre], timeout=PRE_TOOL_USE_TIMEOUT_SECONDS)],
        "PostToolUse": [HookMatcher(hooks=[post_tool_use], timeout=POST_TOOL_USE_TIMEOUT_SECONDS)],
        "PostToolUseFailure": [
            HookMatcher(hooks=[post_tool_use], timeout=POST_TOOL_USE_TIMEOUT_SECONDS)
        ],
    }
