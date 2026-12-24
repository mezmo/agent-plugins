"""References to the Mezmo Insights and Memory records an agent has read.

Later Ledger events carry them, so Ledger can show what the agent knew when it acted. They are the
references the Claude Code plugin gives (tool_references and merge_references in
claude-code/scripts/ledger.py): ids only, never a tool's arguments or output.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

# The Mezmo MCP server's Insights reads, matched by name on any MCP server.
INSIGHTS_TOOLS = frozenset({
    "find_degraded_service_edges",
    "find_log_patterns",
    "find_metric_analysis_anomalies",
    "get_log_dimension_changes",
    "get_log_overview",
    "get_log_pattern_series",
    "get_metric_analysis_overview",
    "get_metric_analysis_series_values",
    "get_service_failure_rates",
    "get_service_failures",
    "get_service_graph",
    "get_trace_spans",
    "list_failed_traces",
    "list_metric_analysis_series",
    "list_service_latency_summaries",
})
MEMORY_BRIEF_TOOL = "mezmo_memory_brief"
MAX_REFERENCES = 20
# The fields an Insights reference takes its id from. The first one the reply has wins.
_ID_FIELDS = ("template_id", "edge_key", "trace_id")
_MAX_ID_CHARACTERS = 128
_MAX_REPLY_CHARACTERS = 1_000_000
_MAX_VALUES = 10_000
_MAX_VERSION = 2**53 - 1


def reply_object(result: Mapping[str, Any]) -> dict[str, Any]:
    """The JSON object a tool replied with, or {} when it failed or gave none."""
    if result.get("status") != "success":
        return {}
    reply = result.get("structuredContent")
    if not isinstance(reply, dict):
        text = next((block["text"] for block in result.get("content") or [] if "text" in block), None)
        try:
            reply = json.loads(text) if len(text) <= _MAX_REPLY_CHARACTERS else None
        except (RecursionError, TypeError, ValueError):
            return {}
    return reply if isinstance(reply, dict) else {}


def _id(value: Any) -> str | None:
    text = value.strip() if isinstance(value, str) else ""
    return text if 0 < len(text) <= _MAX_ID_CHARACTERS else None


def _reference(item: Any) -> dict[str, Any] | None:
    """`item` with only a reference's own fields, or None when it is not a valid one."""
    if not isinstance(item, dict):
        return None
    if item.get("type") == "memory":
        record, version = _id(item.get("record")), item.get("version")
        if record is None or type(version) is not int or not 0 <= version <= _MAX_VERSION:
            return None
        return {"record": record, "type": "memory", "version": version}
    if item.get("type") == "insights":
        fields = {name: _id(item.get(name)) for name in ("id", "read_at", "tool")}
        return None if None in fields.values() else {**fields, "type": "insights"}
    return None


def _insights_id(reply: Mapping[str, Any]) -> str | None:
    """The first id in a reply, read depth first, for the first of _ID_FIELDS it has."""
    found: dict[str, str] = {}
    stack: list[tuple[str | None, Any]] = [(None, reply)]
    for _ in range(_MAX_VALUES):
        if not stack or _ID_FIELDS[0] in found:
            break
        key, value = stack.pop()
        text = _id(value) if key in _ID_FIELDS and key not in found else None
        if text is not None:
            found[key] = text
        if isinstance(value, dict):
            stack.extend(reversed(value.items()))
        elif isinstance(value, list):
            stack.extend((None, item) for item in reversed(value))
    return next((found[field] for field in _ID_FIELDS if field in found), None)


def read_references(
    tool: str, arguments: Any, result: Mapping[str, Any], read_at: str
) -> list[dict[str, Any]]:
    """The references an MCP tool's successful call gives, or [] for any other tool."""
    if result.get("status") != "success":
        return []
    if tool == MEMORY_BRIEF_TOOL:
        records = reply_object(result).get("records")
        entries = [
            entry for record in (records[:MAX_REFERENCES] if isinstance(records, list) else [])
            if isinstance(record, dict) for entry in (record, record.get("remediation")) if isinstance(entry, dict)
        ]
        items = [{"record": e.get("record_id"), "type": "memory", "version": e.get("version")} for e in entries]
    elif tool in INSIGHTS_TOOLS:
        reference_id = _insights_id(reply_object(result))
        if reference_id is None:
            # Nothing in the reply names it, so the call itself does.
            call = [tool, arguments if isinstance(arguments, dict) else {}]
            try:
                text = json.dumps(call, default=str, separators=(",", ":"), sort_keys=True)
            except (RecursionError, TypeError, ValueError):
                return []
            reference_id = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
        items = [{"id": reference_id, "read_at": read_at, "tool": tool, "type": "insights"}]
    else:
        return []
    return [reference for item in items if (reference := _reference(item)) is not None]


def merge_references(existing: Any, new: Sequence[Any]) -> list[dict[str, Any]]:
    """The valid references of both, newest last: each once, at its last place, and the last MAX_REFERENCES."""
    kept: dict[tuple[Any, ...], dict[str, Any]] = {}
    for item in [*(existing if isinstance(existing, list) else []), *new]:
        reference = _reference(item)
        if reference is None:
            continue
        identity = tuple(reference[name] for name in (
            ("type", "record", "version") if reference["type"] == "memory" else ("type", "tool", "id")))
        kept.pop(identity, None)
        kept[identity] = reference
    return list(kept.values())[-MAX_REFERENCES:]
