"""The Mezmo investigation an agent session holds, and the calls its findings can cite.

The field names, limits and replies are those of the Mezmo MCP server's investigation tools, which
the Claude Code and Codex plugins use the same way.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import uuid
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from strands.agent.state import AgentState

from .client import AGENT
from .references import merge_references, reply_object

LOG = logging.getLogger(__name__)

INVESTIGATION_ID = re.compile(r"[0-9a-f]{24}")
# The investigation tools that change the record. The plugin adds the session to their input.
WRITE_TOOLS = frozenset({
    "add_investigation_finding", "close_investigation", "open_investigation", "reopen_investigation",
})
# Reads of the record itself, which Ledger does not record.
UNRECORDED_TOOLS = frozenset({"get_investigation", "list_investigations", "list_ledger_entries"})
# A reply from one of these with state closed means the investigation is closed, by whoever closed it.
CLOSING_TOOLS = frozenset({"add_investigation_finding", "close_investigation", "get_investigation"})
# The fields the plugin sets on those calls. The tools hide them from the model, which can still send them.
PLUGIN_FIELDS = ("calls", "session", "via_call_id")
# The investigation service refuses longer text in a cited call.
MAX_TEXT_CHARACTERS = 4096
MAX_TOOL_CHARACTERS = 200
# A long-running agent keeps only its latest calls to cite.
MAX_KEPT_CALLS = 500
# The key in the agent's state, which Strands saves and restores with the conversation.
STATE_KEY = "mezmo_strands"
# Session stores rewrite the state as it changes, so only the latest calls that fit are saved.
MAX_SAVED_CHARACTERS = 100_000
_SESSION_ID = re.compile(r"strands-[0-9a-f]{32}")
_NUMBERED = re.compile(r"Ledger call ([0-9]{1,9})\.")

INVESTIGATION_PROMPT = """\
When you work on an incident, keep its Mezmo investigation up to date:
1. Before other work, call open_investigation with the incident's PagerDuty, Jira, Slack or web link as \
`reference`. If it answers that a title is required, none is open: call it again with the same reference and a \
one-line `title`.
2. Unless you just created it, call get_investigation and read its findings and activity. Build on that work, and \
do not repeat it.
3. Inside the investigation, each tool result ends with its number, such as "Ledger call 14." When you establish \
something, call add_investigation_finding and list in `cites` the numbers of the calls whose results show it. Cite \
only numbers you were given.
4. Call close_investigation only when the incident is over, not when only your part is done.
"""


def _is_investigation_id(value: Any) -> bool:
    return isinstance(value, str) and INVESTIGATION_ID.fullmatch(value) is not None


class UnknownCall(ValueError):
    """A finding cites a call number this session did not give."""


def recorded_text(value: Any) -> str:
    """`value` as text for Ledger, cut to what Mezmo takes. Non-strings become compact JSON."""
    if not isinstance(value, str):
        # A direct Strands call can pass Python objects: name their type, never their contents.
        # Recording never stops the call, so neither does a value JSON has no form for.
        try:
            value = json.dumps(
                value, default=lambda item: f"<{type(item).__name__}>", ensure_ascii=False,
                separators=(",", ":"), sort_keys=True,
            )
        except (RecursionError, TypeError, ValueError):
            value = f"<{type(value).__name__}>"
    return value[:MAX_TEXT_CHARACTERS].encode("utf-8", "replace").decode("utf-8")


def result_text(result: Mapping[str, Any]) -> str:
    """A tool result's text and JSON blocks, for Ledger. Images and documents are left out."""
    return recorded_text("\n".join(
        recorded_text(block["text"] if "text" in block else block["json"])
        for block in result.get("content") or [] if "text" in block or "json" in block
    ))


# call_target and call_access give a call the target and access the Claude Code plugin gives it
# (resolve_target in claude-code/scripts/ledger.py), so one service's calls are filed together.
_PLAIN_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_READ_WORDS = frozenset({"describe", "fetch", "find", "get", "list", "query", "read", "search", "show", "watch"})
_WRITE_WORDS = frozenset({"apply", "create", "delete", "patch", "restart", "rollback", "scale", "undo", "update"})


def _plain_name(value: Any) -> str | None:
    name = value.strip().lower() if isinstance(value, str) else ""
    return name if _PLAIN_NAME.fullmatch(name) and not name.isdigit() else None


def call_target(arguments: Any) -> str:
    """The `<service>/<env>` a call's arguments name, else "unknown". An env not given is prod."""
    if not isinstance(arguments, Mapping):
        return "unknown"
    service = _plain_name(arguments.get("service")) or _plain_name(arguments.get("service_name"))
    given = next((arguments[key] for key in ("env", "environment", "namespace")
                  if arguments.get(key) not in (None, "")), "prod")
    env = _plain_name(given)
    return f"{service}/{env}" if service and env else "unknown"


def call_access(name: str) -> str:
    """Whether a tool's name says it reads or writes."""
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name)
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", spaced)
    words = [word.lower() for word in re.split(r"[^A-Za-z0-9]+", spaced) if word]
    if words and words[0] in _READ_WORDS:
        return "read"
    return "write" if _WRITE_WORDS.intersection(words) else "read"


def _highest_number(messages: Iterable[Mapping[str, Any]]) -> int:
    """The highest call number a conversation already shows the model."""
    last_texts = (
        content[-1].get("text", "") for message in messages for block in message["content"]
        if (content := block.get("toolResult", {}).get("content"))
    )
    return max((int(found[1]) for text in last_texts if (found := _NUMBERED.fullmatch(text))), default=0)


class AgentSession:
    """One agent's id in Mezmo, the investigation it holds, its numbered calls and what it has read.

    It is kept in memory, and in the agent's state so that a restored conversation goes on with it.
    """

    def __init__(self, investigation_id: str | None = None) -> None:
        self.id = "strands-" + uuid.uuid4().hex
        self.investigation_id = investigation_id
        # The application chose it, so no tool reply changes it.
        self._fixed = investigation_id is not None
        self._calls: dict[int, dict[str, Any]] = {}
        self._last_number = 0
        self.references: list[dict[str, Any]] = []
        # The agent's state as last seen.
        self._state: AgentState | None = None
        # Strands runs background tool calls on a thread of their own.
        self._lock = threading.Lock()

    def restore(self, state: AgentState) -> None:
        """Hold what is saved in the agent's state, and nothing else, whenever the agent got another state.

        Called before each use: a session manager, a loaded snapshot and an agent used as a tool all replace the
        state after the plugin is set up, the last two also between calls.
        """
        with self._lock:
            if state is self._state:
                return
            self._state = state
            saved = state.get(STATE_KEY)
            session_id = saved.get("session_id") if isinstance(saved, dict) else None
            if isinstance(session_id, str) and _SESSION_ID.fullmatch(session_id):
                self.id = session_id
            else:
                saved = {}
            if not self._fixed:
                held = saved.get("investigation_id")
                self.investigation_id = held if _is_investigation_id(held) else None
            calls, last = saved.get("calls"), saved.get("last_number")
            self._calls = {
                call["number"]: call["copy"] for call in (calls if isinstance(calls, list) else [])
                if isinstance(call, dict) and type(call.get("number")) is int and isinstance(call.get("copy"), dict)
            }
            self._last_number = max([last if type(last) is int else 0, *self._calls])
            self.references = merge_references(saved.get("references"), [])

    def save(self, state: AgentState) -> None:
        """Keep the session in the agent's state, with the latest calls that fit."""
        with self._lock:
            calls: list[dict[str, Any]] = []
            size = 0
            for number, copy in reversed(self._calls.items()):
                size += sum(len(value) for value in copy.values() if isinstance(value, str))
                if size > MAX_SAVED_CHARACTERS:
                    break
                calls.insert(0, {"number": number, "copy": copy})
            state.set(STATE_KEY, {
                "session_id": self.id, "investigation_id": None if self._fixed else self.investigation_id,
                "last_number": self._last_number, "calls": calls, "references": self.references,
            })

    def apply_reply(self, tool: str, result: Mapping[str, Any]) -> None:
        """Hold or let go of an investigation, as this Mezmo tool's reply says."""
        if self._fixed:
            return
        reply = reply_object(result)
        investigation_id = reply.get("investigation_id")
        opened = (tool == "open_investigation" and reply.get("result") in ("created", "joined")) or (
            tool == "reopen_investigation" and reply.get("state") == "open"
        )
        if opened:
            # Governance refuses a request with an id of another shape.
            if _is_investigation_id(investigation_id):
                self.investigation_id = investigation_id
            else:
                LOG.warning("Mezmo %s gave no investigation id the plugin can use", tool)
        elif tool in CLOSING_TOOLS and reply.get("state") == "closed" and investigation_id == self.investigation_id:
            self.investigation_id = None

    def add_references(self, read: Sequence[dict[str, Any]]) -> None:
        """Keep what the agent has read, for the calls after it."""
        with self._lock:
            self.references = merge_references(self.references, read)

    def number(self, copy: Mapping[str, Any], messages: Iterable[Mapping[str, Any]]) -> int:
        """Keep a copy of a call that ended, and return the number a finding cites it by.

        A number the conversation already has is never given again, or a finding could cite the wrong call.
        """
        with self._lock:
            self._last_number = max(self._last_number, _highest_number(messages)) + 1
            self._calls[self._last_number] = dict(copy)
            if len(self._calls) > MAX_KEPT_CALLS:
                del self._calls[min(self._calls)]
            return self._last_number

    def cited(self, arguments: Any) -> list[dict[str, Any]]:
        """Copies of the calls a finding cites, in its order. Raises UnknownCall for any other number."""
        cites = arguments.get("cites") if isinstance(arguments, Mapping) else None
        numbers: list[int] = []
        with self._lock:
            for number in cites if isinstance(cites, list) else [cites] if cites else []:
                if type(number) is not int or number not in self._calls or number in numbers:
                    raise UnknownCall(
                        f"Ledger call {recorded_text(number)[:20]} is not one of this session's numbered calls, or is "
                        "cited twice. Cite only numbers given after a call, or leave them out."
                    )
                numbers.append(number)
            return [self._calls[number] for number in numbers]

    def write_input(
        self, tool: str, arguments: Mapping[str, Any], call_id: str, calls: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """The input to send for one of WRITE_TOOLS: the model's, with the plugin's own fields. `calls` are the
        copies a finding cites, sent in place of their numbers."""
        sent = {key: value for key, value in arguments.items() if key not in PLUGIN_FIELDS}
        sent["session"] = {"agent": AGENT, "session_id": self.id}
        if tool == "add_investigation_finding":
            sent.pop("cites", None)
            if calls:
                sent["calls"] = calls
            sent["via_call_id"] = call_id
        return sent
