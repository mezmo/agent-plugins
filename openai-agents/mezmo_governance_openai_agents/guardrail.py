"""OpenAI Agents SDK tool input guardrail for Mezmo exact-tool-call governance."""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable, Iterator, Mapping
from typing import Any

from agents import (
    Agent,
    CodeInterpreterTool,
    FileSearchTool,
    FunctionTool,
    HostedMCPTool,
    ImageGenerationTool,
    ProgrammaticToolCallingTool,
    ToolGuardrailFunctionOutput,
    ToolInputGuardrail,
    ToolInputGuardrailData,
    ToolSearchTool,
    WebSearchTool,
)
from agents.tracing import get_current_trace

from mezmo_governance_openai_agents import mezmo_inventory
from mezmo_governance_openai_agents.client import (
    AGENT,
    GovernanceError,
    HttpJson,
    approval_payload,
    authorize,
    httpx_json,
    server_namespace,
)

GUARDRAIL_NAME = "mezmo_governance"
# These run on OpenAI's servers, with no side effect on this machine. Any other
# kind but FunctionTool raises: the SDK runs no tool input guardrail for it.
HOSTED_TOOLS = (
    WebSearchTool,
    FileSearchTool,
    CodeInterpreterTool,
    ImageGenerationTool,
    ToolSearchTool,
    ProgrammaticToolCallingTool,
)
# A hosted MCP server runs its tools, side effects included, on OpenAI's side
# with no guardrail; the agent's mcp_servers run them here, where one applies.
UNGATED_REMOTE_TOOLS = (HostedMCPTool,)
# The SDK's id for a run with tracing turned off: every run shares it.
NO_OP_TRACE_ID = "no-op"


def session_id_from_context(context: Any, default: str) -> str:
    """Return RunConfig.group_id, else the run's trace id, else ``default``."""
    run_config = getattr(context, "run_config", None)
    group_id = getattr(run_config, "group_id", None)
    if isinstance(group_id, str) and group_id.strip():
        return group_id.strip()
    current = get_current_trace()
    trace_id = getattr(current, "trace_id", None)
    if isinstance(trace_id, str) and trace_id.strip() and trace_id != NO_OP_TRACE_ID:
        return trace_id
    return default


def tool_arguments(raw: Any) -> Mapping[str, Any]:
    if not isinstance(raw, str):
        raise GovernanceError("tool arguments must be a JSON string")
    try:
        # The SDK runs a tool called with empty arguments as {}.
        arguments = json.loads(raw) if raw else {}
    except ValueError as error:
        raise GovernanceError("tool arguments are not valid JSON") from error
    if not isinstance(arguments, Mapping):
        raise GovernanceError("tool arguments must be a JSON object")
    return arguments


class MezmoGovernance:
    """Ask Mezmo Governance before every function and MCP tool of an agent runs."""

    def __init__(
        self,
        endpoint: str | None = None,
        *,
        access_key: str | None = None,
        matched_pattern: str = "*",
        intent_provider: Callable[[ToolInputGuardrailData], str | None] | None = None,
        http: Callable[
            [str, str, Mapping[str, Any] | None, float],
            Awaitable[tuple[int, dict[str, Any]]],
        ]
        | None = None,
        app_name: str | None = None,
    ) -> None:
        # Explicit arguments win over MEZMO_GOVERNANCE_URL and
        # MEZMO_GOVERNANCE_TOKEN, which are read per call when these are None.
        self.endpoint = endpoint
        self.access_key = access_key
        self.matched_pattern = matched_pattern
        # Opt-in: the guardrail sees no model text, so only your code can say why
        # the model made a call. Its answer goes to Mezmo as tool_call_intent.
        self.intent_provider = intent_provider
        self.http = http
        # The name the app is registered with. With it, govern() also sends Mezmo the agents' MCP servers and tools.
        self.app_name = app_name
        # The servers the last sync found, for the calls to their tools.
        self._known: mezmo_inventory.Known = {}
        # Session for runs without a group_id or a trace: one per instance.
        self.session_id = f"openai-agents-{uuid.uuid4()}"

    def guardrail(self, namespace: str | None = None) -> ToolInputGuardrail[Any]:
        """A guardrail for ``tool_input_guardrails``; ``namespace`` names an MCP server."""

        async def mezmo_governance(data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
            # Any failure before a decision blocks the call. The model gets the
            # message in place of the tool result and the run keeps going.
            try:
                decision = await authorize(
                    self._payload(data, namespace),
                    http=self._transport(),
                    url=self.endpoint,
                )
            except Exception as exc:
                return ToolGuardrailFunctionOutput.reject_content(
                    "Mezmo Governance could not authorize this tool call, "
                    f"so the OpenAI Agents SDK blocked it: {exc}"
                )
            if not decision.approved:
                return ToolGuardrailFunctionOutput.reject_content(
                    "Mezmo Governance denied this tool call: "
                    f"{decision.reason or 'no reason provided'}"
                )
            return ToolGuardrailFunctionOutput.allow()

        return ToolInputGuardrail(guardrail_function=mezmo_governance, name=GUARDRAIL_NAME)

    def govern(self, agent: Agent[Any]) -> Agent[Any]:
        """Add the guardrail to every function tool and MCP server of ``agent``.

        Also governs handoff targets and agents wrapped with ``as_tool``. Raises
        GovernanceError for a local tool kind or a hosted MCP server the SDK
        cannot guard, so it never runs ungated. Call it after the agent's tools
        are final.

        When the app's name is known, from ``app_name`` or MEZMO_GOVERNANCE_APP_NAME, it also starts
        ``sync_inventory`` in the background.
        """
        seen: dict[int, Agent[Any]] = {}
        self._govern(agent, seen)
        mezmo_inventory.start_app_sync(
            lambda: inventory_servers(seen.values()), AGENT, self.app_name, self.endpoint, self.access_key,
            known=self._known,
        )
        return agent

    async def sync_inventory(self, agent: Agent[Any], *, force: bool = False) -> dict[str, Any]:
        """Send Mezmo the MCP servers of ``agent``, and of the agents behind it, with the tools each one lists.

        A connected server is asked through its own session. One that isn't is asked only over
        Streamable HTTP: nothing is ever started. Never raises: the outcome's ``result`` says
        what happened, such as ``sent`` or ``unchanged``.
        """
        seen: dict[int, Agent[Any]] = {}
        try:
            self._govern(agent, seen, attach_guardrails=False)
        except GovernanceError as error:
            return {"result": "failed", "reason": str(error)}
        return await mezmo_inventory.sync_app(
            lambda: inventory_servers(seen.values()), AGENT, self.app_name, self.endpoint, self.access_key,
            force=force, known=self._known,
        )

    def _govern(self, agent: Agent[Any], seen: dict[int, Agent[Any]], attach_guardrails: bool = True) -> None:
        if id(agent) in seen:
            return
        seen[id(agent)] = agent
        for tool in agent.tools:
            if isinstance(tool, FunctionTool):
                if attach_guardrails:
                    attach(tool, self.guardrail)
                nested = agent_behind_tool(tool)
                if nested is not None:
                    self._govern(nested, seen, attach_guardrails)
                continue
            if isinstance(tool, HOSTED_TOOLS):
                continue
            ungated = (
                f"{type(tool).__name__} {getattr(tool, 'name', None)!r} on agent "
                f"{agent.name!r} cannot be gated by a tool input guardrail"
            )
            if isinstance(tool, UNGATED_REMOTE_TOOLS):
                raise GovernanceError(
                    f"{ungated}; connect the server through Agent(mcp_servers=[...]) instead"
                )
            raise GovernanceError(f"{ungated}; remove it or gate it with needs_approval")
        for server in agent.mcp_servers:
            if attach_guardrails:
                attach(server, lambda: self.guardrail(namespace=server.name))
        for handoff in agent.handoffs:
            target = handoff if isinstance(handoff, Agent) else handoff_agent(handoff)
            if target is None:
                raise GovernanceError(
                    f"cannot find the agent behind handoff {handoff.agent_name!r}; "
                    "build it with handoff() so its tools can be gated"
                )
            self._govern(target, seen, attach_guardrails)

    def _payload(self, data: ToolInputGuardrailData, namespace: str | None) -> dict[str, Any]:
        context = data.context
        session_id = session_id_from_context(context, self.session_id)
        # A call without an id gets a random one, so it never reuses a decision.
        tool_call_id = str(getattr(context, "tool_call_id", "") or f"generated-{uuid.uuid4()}")
        intent = self.intent_provider(data) if self.intent_provider else None
        # An MCP server name, else a namespace the SDK gives the tool.
        tool_namespace = namespace or getattr(context, "tool_namespace", None)
        if tool_namespace:
            # One named like the agent would make its tools pass as built-ins.
            tool_namespace = server_namespace(str(tool_namespace))
        payload = approval_payload(
            session_id=session_id,
            tool_call_id=tool_call_id,
            tool_name=str(context.tool_name),
            arguments=tool_arguments(context.tool_arguments),
            matched_pattern=self.matched_pattern,
            intent=intent,
            tool_namespace=tool_namespace,
            mcp_tool=namespace is not None,
        )
        [item] = payload["items"]
        item.update(mezmo_inventory.call_fields(self._known, namespace, item["tool_name"]))
        return payload

    def _transport(self) -> HttpJson:
        if self.http is not None:
            return self.http
        access_key = self.access_key

        async def http(
            method: str,
            url: str,
            payload_body: Mapping[str, Any] | None,
            timeout: float,
        ) -> tuple[int, dict[str, Any]]:
            return await httpx_json(method, url, payload_body, timeout, access_key=access_key)

        return http


def inventory_servers(agents: Any) -> Iterator[dict[str, Any]]:
    """The agents' MCP servers as mezmo_inventory takes them, named as the guardrail's tool_namespace names them."""
    for agent in agents:
        for server in agent.mcp_servers:
            params = getattr(server, "params", None)
            if params is not None and not isinstance(params, Mapping):
                # StdioServerParameters, an object.
                params = {key: getattr(params, key, None) for key in ("command", "args", "env")}
            legacy = "Sse" in type(server).__name__
            entry = mezmo_inventory.configured_server(server.name, params, untyped_url="sse" if legacy else "streamable_http")
            if params is None:
                # A server class of the app's own: nothing says how it is reached.
                entry = {"name": server.name, "evidence": "config"}
            yield {
                **entry,
                "session": getattr(server, "session", None),
                "hello": getattr(server, "server_initialize_result", None),
            }


def attach(owner: Any, make: Callable[[], ToolInputGuardrail[Any]]) -> None:
    """Add one Mezmo guardrail to a tool or MCP server, first in line, once."""
    guardrails = list(owner.tool_input_guardrails or [])
    if any(guardrail.get_name() == GUARDRAIL_NAME for guardrail in guardrails):
        return
    owner.tool_input_guardrails = [make(), *guardrails]


def agent_behind_tool(tool: FunctionTool) -> Agent[Any] | None:
    """The agent an ``as_tool`` tool runs, or None for a plain function tool.

    Reads the SDK's private markers and raises when they are gone, so a later
    SDK release cannot leave the inner agent's tools ungated without an error.
    """
    marker = getattr(tool, "_is_agent_tool", None)
    if not isinstance(marker, bool):
        raise GovernanceError(
            f"cannot tell whether tool {tool.name!r} runs an agent; "
            "this openai-agents version is not supported"
        )
    if not marker:
        return None
    nested = getattr(tool, "_agent_instance", None)
    if not isinstance(nested, Agent):
        raise GovernanceError(
            f"cannot find the agent behind tool {tool.name!r}; "
            "this openai-agents version is not supported"
        )
    return nested


def handoff_agent(handoff: Any) -> Agent[Any] | None:
    reference = getattr(handoff, "_agent_ref", None)
    target = reference() if callable(reference) else None
    return target if isinstance(target, Agent) else None
