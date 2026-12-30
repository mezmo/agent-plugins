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
from weakref import WeakKeyDictionary

import httpx
from strands.hooks import MessageAddedEvent
from strands.middleware import ExecuteToolStage
from strands.plugins import Plugin
from strands.tools.mcp import MCPAgentTool, MCPClient
from strands.types.events import ToolResultEvent

from . import client, mezmo_inventory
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
from .outbox import Outbox, sort_reply
from .references import read_references

LOG = logging.getLogger(__name__)
VERSION = "0.3.0"
# The application name on Ledger events, mezmo-<agent>-plugin as in the other plugins.
LEDGER_APPLICATION = "mezmo-strands-plugin"
DEFAULT_MCP_URL = "https://mcp.mezmo.com/mcp"
AUDIT_TIMEOUT = 3.0
LEDGER_HTTP: dict[str, Any] = {"timeout": AUDIT_TIMEOUT, "follow_redirects": False, "trust_env": False}
MAX_MESSAGE_CHARACTERS = 200
MAX_STEP_CHARACTERS = 2000
# How a call's last message ends. Its first only names the call, which Mezmo shows as what it was for.
ENDINGS = {"failed": ": failed", "not_run": ": not run", "ran": ": ok"}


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


def _ask_client(source: MCPClient) -> dict[str, Any]:
    """What an MCP client's server lists, unfiltered and under its own names. Never connects one."""
    try:
        session = source._background_thread_session
        if session is None:
            return {}
        asked = source._invoke_on_background_thread(mezmo_inventory.ask_session(session))
        return asked.result(mezmo_inventory.SERVER_SECONDS + 1)
    except Exception:
        # Another version of Strands keeps its session elsewhere: the public listing has every tool too.
        try:
            tools, token = [], None
            while True:
                page = source.list_tools_sync(token, prefix="", tool_filters={})
                tools += [item.mcp_tool.model_dump(mode="json", by_alias=True, exclude_unset=True) for item in page]
                token = page.pagination_token
                if not token or len(tools) > mezmo_inventory.MAX_TOOLS:
                    return {"status": "connected", "evidence": "handshake", "tools": tools}
        except Exception:
            return {"status": "failed"}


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
    # The Insights and Memory records the agent had read when it made the call.
    references: list[dict[str, Any]]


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
        record_steps: bool = False,
        app_name: str | None = None,
    ) -> None:
        """``mezmo_mcp`` is the agent's own client for the Mezmo MCP server: the plugin follows the
        investigation its tools open. ``record_arguments`` sends every tool's arguments to Ledger, and
        ``keep_output_for`` the results of the tools it names, as names or patterns such as ``get_*``.
        ``record_steps`` sends what the agent writes while it holds an investigation. ``app_name`` is the
        name the app is registered with: with it and a Governance token, Mezmo gets each agent's MCP
        servers and tools in the background."""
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
        self._record_steps = record_steps
        self._app_name = app_name
        # For each MCP client a sync has asked: what that sync found, and the client's label in it.
        self._asked: WeakKeyDictionary[MCPClient, tuple[mezmo_inventory.Known, str]] = WeakKeyDictionary()
        self._outbox = Outbox(self._post_again)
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

    def flush(self, timeout: float = 3.0) -> bool:
        """Send the Ledger events that did not get through now, for up to ``timeout`` seconds. Returns whether none is
        left. They are sent in the background anyway: call this only before the process is frozen or killed, and in
        async code as ``await asyncio.to_thread(mezmo.flush)``, since it blocks."""
        return self._outbox.flush(timeout)

    def init_agent(self, agent) -> None:
        session = AgentSession(self._investigation_id)

        async def wrap(context, next_fn):
            async for event in self._execute(session, context, next_fn):
                yield event

        # Register after other execution wrappers so the policy sees the actual selected tool
        # and its inputs, including any changes by hooks or wrapping middleware.
        agent.add_middleware(ExecuteToolStage, wrap)

        if self._record_steps and self._ledger_token is not None:
            async def said(event: MessageAddedEvent) -> None:
                await self._audit_step(session, event.agent.state, event.message)

            agent.add_hook(said, MessageAddedEvent)

        if self._governance_token is not None and not mezmo_inventory.switched_off():
            try:
                # In a daemon thread: the MCP clients answer on event loops of their own.
                known: mezmo_inventory.Known = {}
                mezmo_inventory.sync(
                    lambda: self._inventory_servers(agent, known), **self._inventory_target(), known=known
                )
            except mezmo_inventory.InventoryError:
                pass  # The app's name isn't known.

    def _inventory_target(self) -> dict[str, str]:
        return mezmo_inventory.app_target(
            client.AGENT, self._app_name, self._base + mezmo_inventory.AUTHORIZE_PATH, self._governance_token
        )

    async def sync_inventory(self, agent, *, force: bool = False) -> dict[str, Any]:
        """Send Mezmo the agent's MCP servers with the tools each one lists. Call after tool discovery.

        Only connected clients are asked: nothing is ever started. Never raises: the outcome's
        ``result`` says what happened, such as ``sent`` or ``unchanged``. It needs the name the app is
        registered with, from ``app_name`` or MEZMO_GOVERNANCE_APP_NAME.
        """
        if self._governance_token is None:
            return {"result": "failed", "reason": "there is no Governance token"}
        try:
            target = self._inventory_target()
        except mezmo_inventory.InventoryError as error:
            return {"result": "failed", "reason": str(error)}
        known: mezmo_inventory.Known = {}
        return await asyncio.to_thread(
            mezmo_inventory.sync, lambda: self._inventory_servers(agent, known), **target, background=False,
            force=force, known=known,
        ) or {}

    def _inventory_servers(self, agent, known: mezmo_inventory.Known) -> list[dict[str, Any]]:
        """One server for each MCP client behind the agent's tools, asked on the client's own thread."""
        registry = agent.tool_registry
        by_client: dict[int, tuple[MCPClient, set[str]]] = {}
        for name, registered in {**registry.registry, **registry.dynamic_tools}.items():
            if isinstance(registered, MCPAgentTool):
                source = registered.mcp_client
                namespaces = by_client.setdefault(id(source), (source, set()))[1]
                namespaces.add(self._tool_namespace(name, registered))
        servers: list[dict[str, Any]] = []
        for source, namespaces in by_client.values():
            answer = _ask_client(source)
            # What the calls carry as tool_namespace, unless they carry only the agent's own name.
            own = sorted(namespaces - {client.AGENT})
            info = answer.get("server_info") or {}
            label = own[0] if own else source.client_name or info.get("name") or "mcp"
            taken = {server["name"] for server in servers}
            unique = next(name for name in (label, *(f"{label}-{n}" for n in range(2, len(servers) + 3))) if name not in taken)
            servers.append({"evidence": "config", **answer, "name": unique})
            self._asked[source] = (known, unique)
        return servers

    def _known_server(self, tool) -> dict[str, Any]:
        """An MCP tool's server and the digest of its definition, once a sync has found them."""
        if not isinstance(tool, MCPAgentTool) or tool.mcp_client not in self._asked:
            return {}
        known, label = self._asked[tool.mcp_client]
        return mezmo_inventory.call_fields(known, label, mezmo_inventory.normalized_tool_name(tool.mcp_tool.name))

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
        session.restore(context.agent.state)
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
                    mcp_tool=isinstance(context.tool, MCPAgentTool),
                )
                payload["origin"] = {"kind": "strands_middleware", "reason": "execute_tool"}
                payload["items"][0].update(self._known_server(context.tool))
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
            arguments=None if arguments is None else recorded_text(arguments), references=session.references,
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
                # The read itself does not carry what it read; the calls after it do.
                read = read_references(
                    context.tool.mcp_tool.name, use["input"], event.tool_result, ended_at
                ) if recorded and isinstance(context.tool, MCPAgentTool) else []
                session.add_references(read)
                changed = bool(read) or session.investigation_id != investigation_id
                # Only findings sent through mezmo_mcp can cite a call, and only one Ledger records.
                if (
                    self._mezmo_mcp is not None and recorded and investigation_id is not None
                    and mezmo_tool not in WRITE_TOOLS
                ):
                    number = session.number({
                        "call_id": call_id, "tool": f"{namespace}.{name}"[:MAX_TOOL_CHARACTERS],
                        "arguments": call.arguments or "", "output": output, "time": ended_at,
                    }, context.agent.messages)
                    changed = True
                    content = [*(event.tool_result.get("content") or []), {"text": f"Ledger call {number}."}]
                    event = ToolResultEvent({**event.tool_result, "content": content}, event.exception)
                if changed:
                    session.save(context.agent.state)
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
        if call.references:
            extra["references"] = call.references
        if output is not None:
            extra["output"] = output
        if duration is not None:
            extra["duration_ms"] = round(duration * 1000, 2)
        await self._send(
            session_id=call.session_id, event=f"agent.tool_call.{outcome}", entity_type="tool_call",
            # Mezmo shows this as the service the call touched.
            entity_id=call.target, extra=extra,
            message=f"{call.namespace}.{call.name}"[:MAX_MESSAGE_CHARACTERS] + ENDINGS.get(outcome, ""),
            investigation_id=changed.get("investigation_id", call.investigation_id), timestamp=timestamp,
        )

    async def _audit_step(self, session: AgentSession, state, message) -> None:
        """Record what the agent wrote, and not its reasoning, while it holds an investigation."""
        session.restore(state)
        texts = [block["text"].strip() for block in message["content"] if block.get("text", "").strip()]
        if message["role"] != "assistant" or not texts or session.investigation_id is None:
            return
        text = recorded_text("\n\n".join(texts))[:MAX_STEP_CHARACTERS]
        await self._send(
            session_id=session.id, event="agent.session.step", entity_type="agent_step", entity_id=session.id,
            message=" ".join(text.split())[:MAX_MESSAGE_CHARACTERS],
            extra={"agent": client.AGENT, "session_id": session.id, "step_id": str(uuid.uuid4()), "text": text},
            investigation_id=session.investigation_id,
        )

    async def _send(
        self, *, session_id: str, event: str, entity_type: str, entity_id: str, message: str,
        extra: dict[str, Any], investigation_id: str | None, timestamp: str | None = None,
    ) -> None:
        """Send one Ledger event. A failure is logged and never reaches the agent, and is tried again if that can help."""
        record = {
            "actor": {"type": "agent", "pk": f"{client.AGENT}:{session_id}"},
            "application": {"name": LEDGER_APPLICATION, "version": VERSION},
            "entity_id": entity_id, "entity_type": entity_type, "event": event, "message": message,
            "internal": False, "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
            "extra": extra,
        }
        if investigation_id is not None:
            record["investigation_id"] = investigation_id
        about = extra.get("call_id", session_id)

        async def send():
            async with httpx.AsyncClient(**LEDGER_HTTP) as http:
                return await http.post(**self._ledger_request([record]))

        try:
            try:
                response = await asyncio.wait_for(send(), AUDIT_TIMEOUT)
            except (httpx.TransportError, asyncio.TimeoutError):
                # Ledger may have it. It shows two copies as one call or step, and a lost one as a gap.
                LOG.warning("Mezmo Ledger did not confirm %s for %s. It will be sent again", event, about)
                self._outbox.keep(record, None)
                return
            again, refused = sort_reply(response, [record])
            if again:
                LOG.warning("Mezmo Ledger did not accept %s for %s (HTTP %s). It will be sent again",
                            event, about, response.status_code)
                self._outbox.keep(record, response)
            elif refused:
                LOG.warning("Mezmo Ledger did not accept %s for %s (HTTP %s). It is lost",
                            event, about, response.status_code)
        except Exception:
            LOG.warning("Mezmo Ledger could not be sent %s for %s. It is lost", event, about)

    def _ledger_request(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "url": self._base + "/v1/audit/events", "json": events,
            "headers": {"Authorization": client.authorization_header(self._ledger_token)},
        }

    def _post_again(self, events: list[dict[str, Any]]) -> httpx.Response | None:
        """Send events from the outbox's thread. None when there was no answer."""
        try:
            with httpx.Client(**LEDGER_HTTP) as http:
                return http.post(**self._ledger_request(events))
        except Exception:
            return None
