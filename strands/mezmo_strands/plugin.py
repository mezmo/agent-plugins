"""Native Strands plugin for Mezmo Governance and Ledger."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from functools import partial
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from strands.middleware import ExecuteToolStage
from strands.plugins import Plugin
from strands.tools.mcp import MCPAgentTool, MCPClient
from strands.types.events import ToolResultEvent

from . import client
from .catalog import CatalogSyncReceipt, publish_catalog
from .investigation import (
    INVESTIGATION_ID,
    MAX_TOOL_CHARACTERS,
    UNRECORDED_TOOLS,
    WRITE_TOOLS,
    AgentSession,
    UnknownCall,
    call_access,
    call_target,
    recorded_text,
    result_text,
)

LOG = logging.getLogger(__name__)
VERSION = "0.2.0"
# The application name on Ledger events, mezmo-<agent>-plugin as in the other plugins.
LEDGER_APPLICATION = "mezmo-strands-plugin"
DEFAULT_MCP_URL = "https://mcp.mezmo.com/mcp"
AUDIT_TIMEOUT = 3.0


def _api_base(url: str) -> str:
    """Derive both authenticated destinations from one trusted endpoint.

    Any https://mcp.<domain> is a deployment, as in the Claude Code and Codex plugins.
    """
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ValueError("Invalid Mezmo MCP URL") from None
    if not host or parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError("Use a Mezmo MCP URL without credentials, a query, or a fragment")
    labels = host.split(".")
    if client.is_loopback(host) and parts.scheme in ("http", "https"):
        api_host = host
    elif parts.scheme == "https" and len(labels) >= 3 and labels[0] == "mcp" and "" not in labels:
        api_host = ".".join(["api", *labels[1:]])
    else:
        raise ValueError(
            "Use an HTTPS Mezmo MCP URL whose host starts with mcp., such as "
            f"{DEFAULT_MCP_URL}, or a loopback URL for tests"
        )
    netloc = f"[{api_host}]" if ":" in api_host else api_host
    if port is not None:
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, "", "", ""))


@dataclass(frozen=True)
class _Call:
    """One execution attempt, as every Ledger event about it names it."""

    session_id: str
    call_id: str
    decision_id: str | None
    namespace: str
    name: str
    investigation_id: str | None
    target: str
    # The arguments as text, or None when they are not to be recorded.
    arguments: str | None


class MezmoStrands(Plugin):
    """Add to Agent(plugins=[...]). Governance and Ledger are independently opt-in."""

    name = "mezmo-strands"

    def __init__(
        self,
        *,
        mcp_url: str = DEFAULT_MCP_URL,
        governance_token: str | None = None,
        ledger_token: str | None = None,
        investigation_id: str | None = None,
        tool_namespaces: Mapping[str, str] | None = None,
        mezmo_mcp: MCPClient | None = None,
        record_arguments: bool = False,
        keep_output_for: Iterable[str] = (),
    ) -> None:
        """``mezmo_mcp`` is the agent's own client for the Mezmo MCP server: the plugin follows the
        investigation its tools open. ``record_arguments`` sends every tool's arguments to Ledger, and
        ``keep_output_for`` the results of the tools it names, as names or patterns such as ``get_*``."""
        if governance_token is None and ledger_token is None:
            raise ValueError("Configure a Mezmo Governance token, a Ledger token, or both")
        # Validate explicitly supplied tokens so an empty token never falls back to ambient settings.
        for name, value in (("Governance", governance_token), ("Ledger", ledger_token)):
            if value is not None and (not value.strip() or not value.isascii() or not value.isprintable()):
                raise ValueError(f"{name} token must be one non-empty line of printable ASCII")
        if investigation_id is not None and not INVESTIGATION_ID.fullmatch(investigation_id):
            raise ValueError("investigation_id must be 24 lowercase hexadecimal characters")
        # Only this connection's replies are trusted, so a tool of the same name elsewhere changes nothing.
        if mezmo_mcp is not None and not isinstance(mezmo_mcp, MCPClient):
            raise ValueError("mezmo_mcp must be the Strands MCPClient the agent uses for the Mezmo MCP server")
        if isinstance(keep_output_for, str):
            raise ValueError("keep_output_for must be a list of tool names or patterns")
        self._base = _api_base(mcp_url)
        self._governance_token = governance_token
        self._ledger_token = ledger_token
        self._investigation_id = investigation_id
        self._namespaces = dict(tool_namespaces or {})
        self._mezmo_mcp = mezmo_mcp
        self._record_arguments = record_arguments
        self._keep_output_for = tuple(keep_output_for)
        super().__init__()

    @classmethod
    def from_env(cls, *, governance: bool = False, ledger: bool = False, **kwargs) -> MezmoStrands:
        """The flags are explicit; enabling a capability requires its own credential."""
        if not (governance or ledger):
            raise ValueError("Enable governance=True, ledger=True, or both")
        return cls(
            mcp_url=os.environ.get("MEZMO_MCP_URL", DEFAULT_MCP_URL),
            governance_token=os.environ["MEZMO_GOVERNANCE_TOKEN"] if governance else None,
            ledger_token=os.environ["MEZMO_PERSONAL_ACCESS_TOKEN"] if ledger else None,
            **kwargs,
        )

    def init_agent(self, agent) -> None:
        session = AgentSession(self._investigation_id)

        async def wrap(context, next_fn):
            async for event in self._execute(session, context, next_fn):
                yield event

        # Register after other execution wrappers so the policy sees the actual selected tool
        # and its inputs, including any changes by hooks or wrapping middleware.
        agent.add_middleware(ExecuteToolStage, wrap)

    def _mezmo_tool(self, tool) -> str | None:
        """The Mezmo MCP server's own name for this tool, or None for any other tool."""
        if self._mezmo_mcp is not None and isinstance(tool, MCPAgentTool) and tool.mcp_client is self._mezmo_mcp:
            return tool.mcp_tool.name
        return None

    def _tool_namespace(self, tool_name: str, tool) -> str:
        return self._namespaces.get(tool_name, "mezmo" if self._mezmo_tool(tool) else client.AGENT)

    async def sync_catalog(self, agent) -> CatalogSyncReceipt:
        """Publish registered MCP tools without invoking them. Call after tool discovery."""
        if self._governance_token is None:
            raise ValueError("Catalog sync requires the registered agent's Governance service credential")
        return await publish_catalog(
            base_url=self._base, token=self._governance_token,
            agent=agent, tool_namespace=self._tool_namespace,
        )

    async def _execute(self, session: AgentSession, context, next_fn):
        use = context.tool_use
        requested = use["name"]
        name = context.tool.tool_name if context.tool is not None else requested
        namespace = self._tool_namespace(name, context.tool)
        mezmo_tool = self._mezmo_tool(context.tool)
        # The call belongs to the investigation held when it starts, whatever runs beside it.
        investigation_id = session.investigation_id
        # Give each execution attempt its own decision and audit pair, even if Strands retries
        # the same model tool ID. The client's poll requests keep this attempt's decision ID.
        attempt = f"{use['toolUseId']}:{uuid.uuid4().hex}"
        call_id = str(uuid.uuid4())
        decision_id = None
        problem = None
        cited = []
        if mezmo_tool == "add_investigation_finding":
            try:
                # Before the policy, so nobody is asked to approve a call that can't go out.
                cited = session.cited(use["input"])
            except UnknownCall as error:
                problem = str(error)
        if problem is None and self._governance_token is not None:
            try:
                # Use the same snapshot for the policy request and execution. Strands direct
                # calls can inject Python-only objects; a governed call must be JSON data.
                args = json.loads(json.dumps(use["input"], allow_nan=False))
                if not isinstance(args, dict):
                    raise ValueError("Tool arguments must be a JSON object")
                payload = client.approval_payload(
                    session_id=session.id, tool_call_id=attempt,
                    tool_name=name, tool_namespace=namespace, arguments=args,
                )
                payload["origin"] = {"kind": "strands_middleware", "reason": "execute_tool"}
                if investigation_id is not None:
                    payload["scope"]["investigation_id"] = investigation_id
                decision_id = call_id = payload["decision_id"]
                decision = await client.authorize(
                    payload,
                    http=partial(client.httpx_json, access_key=self._governance_token),
                    url=self._base + "/governance/workflow/authorize",
                )
                if not decision.approved:
                    problem = "Mezmo Governance denied this tool call."
                else:
                    context = context.replace(tool_use={**use, "input": args})
            except Exception:
                # Do not send policy bodies or tool arguments back into the prompt or audit log.
                problem = "Mezmo Governance could not authorize this tool call. It did not run."

        if problem is None and context.cancel_signal.is_set():
            problem = "Strands cancelled this tool call before execution."

        # Mezmo's own tools are recorded in full: what they take and return is Mezmo's already.
        arguments = context.tool_use["input"] if self._record_arguments or mezmo_tool else None
        call = _Call(
            session_id=session.id, call_id=call_id, decision_id=decision_id, namespace=namespace, name=name,
            investigation_id=investigation_id, target=call_target(arguments),
            arguments=None if arguments is None else recorded_text(arguments),
        )
        recorded = self._ledger_token is not None and mezmo_tool not in UNRECORDED_TOOLS

        async def record(outcome, **details):
            if recorded:
                await self._audit(call, outcome, **details)

        def refusal(text):
            return ToolResultEvent({"toolUseId": use["toolUseId"], "status": "error", "content": [{"text": text}]})

        if problem is not None:
            await record("not_run")
            yield refusal(problem)
            return

        await record("started")
        if context.cancel_signal.is_set():
            await record("not_run")
            yield refusal("Strands cancelled this tool call before execution.")
            return
        if mezmo_tool in WRITE_TOOLS and isinstance(context.tool_use["input"], Mapping):
            # After the policy and the record, which both keep the call as the model made it.
            sent = session.write_input(mezmo_tool, context.tool_use["input"], call_id, cited)
            context = context.replace(tool_use={**context.tool_use, "input": sent})
        keep_output = mezmo_tool is not None or any(fnmatchcase(name, kept) for kept in self._keep_output_for)
        started = time.monotonic()
        async for event in next_fn(context):
            if isinstance(event, ToolResultEvent):
                duration = time.monotonic() - started
                succeeded = not event.exception and event.tool_result.get("status") == "success"
                output = result_text(event.tool_result) if keep_output else None
                ended_at = datetime.now(timezone.utc).isoformat()
                filed_under = investigation_id
                if mezmo_tool is not None:
                    session.apply_reply(mezmo_tool, event.tool_result)
                    if mezmo_tool in ("open_investigation", "reopen_investigation"):
                        # The call that opens an investigation is the first one filed under it.
                        filed_under = session.investigation_id
                await record(
                    "ran" if succeeded else "failed", duration=duration, investigation_id=filed_under,
                    output=output, timestamp=ended_at,
                )
                # Only findings sent through mezmo_mcp can cite a call, and only one Ledger records.
                if (
                    self._mezmo_mcp is not None and recorded and investigation_id is not None
                    and mezmo_tool not in WRITE_TOOLS
                ):
                    number = session.number({
                        "call_id": call_id, "tool": f"{namespace}.{name}"[:MAX_TOOL_CHARACTERS],
                        "arguments": call.arguments or "", "output": output, "time": ended_at,
                    })
                    content = [*(event.tool_result.get("content") or []), {"text": f"Ledger call {number}."}]
                    event = ToolResultEvent({**event.tool_result, "content": content}, event.exception)
            yield event
        # If interrupted before a result, leave the start unconfirmed, not falsely completed.

    async def _audit(
        self, call: _Call, outcome: str, *, duration: float | None = None, output: str | None = None,
        timestamp: str | None = None, **changed: Any,
    ) -> None:
        extra = {
            "access": call_access(call.name), "agent": client.AGENT, "tool_name": call.name,
            "tool_namespace": call.namespace, "target": call.target,
            "session_id": call.session_id, "call_id": call.call_id, "intent_source": "none",
            "entry_key": f"{call.call_id}:{'start' if outcome == 'started' else 'end'}",
        }
        if call.decision_id is not None:
            extra["decision_id"] = call.decision_id
        # A refused call has no start, so its one event says what it would have done.
        if call.arguments is not None and outcome in ("started", "not_run"):
            extra["arguments"] = call.arguments
        if outcome in ("ran", "failed"):
            extra["exit_status"] = 0 if outcome == "ran" else 1
        if output is not None:
            extra["output"] = output
        if duration is not None:
            extra["duration_ms"] = round(duration * 1000, 2)
        event = {
            "actor": {"type": "agent", "pk": f"{client.AGENT}:{call.session_id}"},
            "application": {"name": LEDGER_APPLICATION, "version": VERSION},
            # Mezmo shows this as the service the call touched.
            "entity_id": call.target, "entity_type": "tool_call",
            "event": f"agent.tool_call.{outcome}", "message": f"{call.name}: {outcome}",
            "internal": False, "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
            "extra": extra,
        }
        investigation_id = changed.get("investigation_id", call.investigation_id)
        if investigation_id is not None:
            event["investigation_id"] = investigation_id

        async def send():
            async with httpx.AsyncClient(timeout=AUDIT_TIMEOUT, follow_redirects=False, trust_env=False) as http:
                return await http.post(
                    self._base + "/v1/audit/events", json=[event],
                    headers={"Authorization": client.authorization_header(self._ledger_token)},
                )

        try:
            response = await asyncio.wait_for(send(), AUDIT_TIMEOUT)
            if response.status_code == 207:
                confirmed = any(
                    isinstance(item, dict) and item.get("index") == 0
                    and item.get("status") in {"accepted", "duplicate"}
                    for item in response.json().get("events", [])
                )
            else:
                confirmed = 200 <= response.status_code < 300
            if not confirmed:
                LOG.warning("Mezmo Ledger did not accept %s for %s (HTTP %s)", outcome, call.call_id, response.status_code)
        except Exception:
            LOG.warning("Mezmo Ledger did not confirm %s for %s", outcome, call.call_id)
