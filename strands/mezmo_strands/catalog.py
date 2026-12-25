"""Build and publish an MCP inventory using Mezmo's v1 catalog contract."""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx
from strands.tools.mcp import MCPAgentTool

from .client import authorization_header

_CATALOG_PATH = "/v3/governance/catalog"
_CATALOG_TIMEOUT = 10.0
_MAX_SERVERS = 100
_MAX_TOOLS_PER_SERVER = 1000
_MAX_NAME = 128
_MAX_DESCRIPTION = 8192
_MAX_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class CatalogSyncReceipt:
    """The submitted snapshot was accepted, not yet verified by a catalog read."""

    event_id: str
    submitted_servers: int
    submitted_tools: int


class CatalogSyncError(RuntimeError):
    """Mezmo did not confirm acceptance of the catalog snapshot."""


def _name(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > _MAX_NAME:
        raise ValueError("Catalog tool and namespace names must be nonblank and at most 128 characters")
    return value


def _inventory(agent, tool_namespace):
    # Match Strands' execution-time precedence when dynamic/static tools share a name.
    registry = agent.tool_registry
    visible_names = sorted(agent.tool_names)
    by_namespace = {}
    owners = {}
    for tool_name in visible_names:
        tool = registry.dynamic_tools.get(tool_name)
        if tool is None:
            tool = registry.registry.get(tool_name)
        if not isinstance(tool, MCPAgentTool):
            continue
        name = _name(tool.tool_name)
        namespace = _name(tool_namespace(name, tool))
        if namespace in owners and owners[namespace] is not tool.mcp_client:
            raise ValueError(
                "Multiple MCP servers share a policy namespace; set distinct tool_namespaces before syncing"
            )
        owners[namespace] = tool.mcp_client
        spec = tool.tool_spec
        schema = spec.get("inputSchema", {}).get("json")
        if not isinstance(schema, dict):
            raise ValueError("Catalog tools must declare an object-valued JSON Schema")
        # The receiver groups by server.name; its tool object does not accept namespace.
        entry = {"name": name, "input_schema": schema}
        description = spec.get("description")
        if isinstance(description, str) and description:
            entry["description"] = description[:_MAX_DESCRIPTION]
        by_namespace.setdefault(namespace, []).append(entry)

    if not by_namespace:
        raise ValueError("No MCP tools are registered; attach and discover them before syncing")
    if len(by_namespace) > _MAX_SERVERS or any(len(tools) > _MAX_TOOLS_PER_SERVER for tools in by_namespace.values()):
        raise ValueError("The MCP inventory exceeds the Governance catalog size limits")
    # The registered tools were discovered successfully. This is not a connection health check.
    return [
        {"name": namespace, "status": "connected", "tools": tools}
        for namespace, tools in sorted(by_namespace.items())
    ]


async def publish_catalog(*, base_url: str, token: str, agent, tool_namespace) -> CatalogSyncReceipt:
    servers = _inventory(agent, tool_namespace)
    event_id = str(uuid.uuid4())
    # The service resolves the registered agent from the credential, not an agent ID in the body.
    envelope = {
        "event": "mcp_catalog",
        "version": "1",
        "event_id": event_id,
        "emitted_at": datetime.now(timezone.utc).isoformat(),
        "agent": {"mcp_servers": servers},
    }
    body = json.dumps(envelope, separators=(",", ":"), allow_nan=False).encode()
    if len(body) > _MAX_BYTES:
        raise ValueError("The MCP inventory exceeds the Governance catalog request size limit")

    async def send():
        async with httpx.AsyncClient(timeout=_CATALOG_TIMEOUT, follow_redirects=False, trust_env=False) as http:
            return await http.post(
                base_url + _CATALOG_PATH,
                content=body,
                headers={"Authorization": authorization_header(token), "Content-Type": "application/json"},
            )

    try:
        reply = await asyncio.wait_for(send(), _CATALOG_TIMEOUT)
    # Python 3.10 raises a distinct asyncio.TimeoutError from wait_for.
    except (httpx.HTTPError, asyncio.TimeoutError, TimeoutError):
        raise CatalogSyncError("Could not reach the Mezmo Governance catalog") from None
    if reply.status_code != 202:
        raise CatalogSyncError(f"Mezmo Governance catalog refused the inventory (HTTP {reply.status_code})")
    return CatalogSyncReceipt(event_id, len(servers), sum(len(server["tools"]) for server in servers))
