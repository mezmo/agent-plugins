"""Native Strands plugin for Mezmo Governance and Ledger."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from functools import partial
from urllib.parse import urlsplit, urlunsplit

import httpx
from strands.middleware import ExecuteToolStage
from strands.plugins import Plugin
from strands.types.events import ToolResultEvent

from . import client
from .catalog import CatalogSyncReceipt, publish_catalog

LOG = logging.getLogger(__name__)
VERSION = "0.1.0"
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
    ) -> None:
        if governance_token is None and ledger_token is None:
            raise ValueError("Configure a Mezmo Governance token, a Ledger token, or both")
        # Validate explicitly supplied tokens so an empty token never falls back to ambient settings.
        for name, value in (("Governance", governance_token), ("Ledger", ledger_token)):
            if value is not None and (not value.strip() or not value.isascii() or not value.isprintable()):
                raise ValueError(f"{name} token must be one non-empty line of printable ASCII")
        if investigation_id is not None and not re.fullmatch(r"[0-9a-f]{24}", investigation_id):
            raise ValueError("investigation_id must be 24 lowercase hexadecimal characters")
        self._base = _api_base(mcp_url)
        self._governance_token = governance_token
        self._ledger_token = ledger_token
        self._investigation_id = investigation_id
        self._namespaces = dict(tool_namespaces or {})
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
        session = "strands-" + uuid.uuid4().hex

        async def wrap(context, next_fn):
            async for event in self._execute(session, context, next_fn):
                yield event

        # Register after other execution wrappers so the policy sees the actual selected tool
        # and its inputs, including any changes by hooks or wrapping middleware.
        agent.add_middleware(ExecuteToolStage, wrap)

    def _tool_namespace(self, tool_name: str) -> str:
        return self._namespaces.get(tool_name, "strands")

    async def sync_catalog(self, agent) -> CatalogSyncReceipt:
        """Publish registered MCP tools without invoking them. Call after tool discovery."""
        if self._governance_token is None:
            raise ValueError("Catalog sync requires the registered agent's Governance service credential")
        return await publish_catalog(
            base_url=self._base, token=self._governance_token,
            agent=agent, tool_namespace=self._tool_namespace,
        )

    async def _execute(self, session, context, next_fn):
        use = context.tool_use
        requested = use["name"]
        name = context.tool.tool_name if context.tool is not None else requested
        namespace = self._tool_namespace(name)
        # Give each execution attempt its own decision and audit pair, even if Strands retries
        # the same model tool ID. The client's poll requests keep this attempt's decision ID.
        attempt = f"{use['toolUseId']}:{uuid.uuid4().hex}"
        call_id = str(uuid.uuid4())
        decision_id = None
        problem = None
        if self._governance_token is not None:
            try:
                # Use the same snapshot for the policy request and execution. Strands direct
                # calls can inject Python-only objects; a governed call must be JSON data.
                args = json.loads(json.dumps(use["input"], allow_nan=False))
                if not isinstance(args, dict):
                    raise ValueError("Tool arguments must be a JSON object")
                payload = client.approval_payload(
                    session_id=session, tool_call_id=attempt,
                    tool_name=name, tool_namespace=namespace, arguments=args,
                )
                payload["origin"] = {"kind": "strands_middleware", "reason": "execute_tool"}
                if self._investigation_id is not None:
                    payload["scope"]["investigation_id"] = self._investigation_id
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

        async def record(outcome, duration=None):
            await self._audit(
                session=session, call_id=call_id, decision_id=decision_id,
                namespace=namespace, name=name, outcome=outcome, duration=duration,
            )

        if problem is not None:
            await record("not_run")
            yield ToolResultEvent(
                {"toolUseId": use["toolUseId"], "status": "error", "content": [{"text": problem}]}
            )
            return

        await record("started")
        if context.cancel_signal.is_set():
            await record("not_run")
            yield ToolResultEvent({
                "toolUseId": use["toolUseId"], "status": "error",
                "content": [{"text": "Strands cancelled this tool call before execution."}],
            })
            return
        started = time.monotonic()
        async for event in next_fn(context):
            if isinstance(event, ToolResultEvent):
                succeeded = not event.exception and event.tool_result.get("status") == "success"
                await record("ran" if succeeded else "failed", time.monotonic() - started)
            yield event
        # If interrupted before a result, leave the start unconfirmed, not falsely completed.

    async def _audit(self, *, session, call_id, decision_id, namespace, name, outcome, duration):
        if self._ledger_token is None:
            return
        extra = {
            "agent": "strands", "tool_name": name, "tool_namespace": namespace,
            "session_id": session, "call_id": call_id, "intent_source": "none",
            "entry_key": f"{call_id}:{'start' if outcome == 'started' else 'end'}",
        }
        if decision_id is not None:
            extra["decision_id"] = decision_id
        if duration is not None:
            extra["duration_ms"] = round(duration * 1000, 2)
        event = {
            "actor": {"type": "agent", "pk": f"strands:{session}"},
            "application": {"name": LEDGER_APPLICATION, "version": VERSION},
            "entity_id": name, "entity_type": "tool_call",
            "event": f"agent.tool_call.{outcome}", "message": f"{name}: {outcome}",
            "internal": False, "timestamp": datetime.now(timezone.utc).isoformat(),
            "extra": extra,
        }
        if self._investigation_id is not None:
            event["investigation_id"] = self._investigation_id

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
                LOG.warning("Mezmo Ledger did not accept %s for %s (HTTP %s)", outcome, call_id, response.status_code)
        except Exception:
            LOG.warning("Mezmo Ledger did not confirm %s for %s", outcome, call_id)
