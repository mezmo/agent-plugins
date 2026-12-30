#!/usr/bin/env python3
"""Codex PreToolUse / PostToolUse hook for Mezmo Governance.

Off unless Mezmo setup turned it on: until then it allows every call and records nothing, and before
setup has run at all it says so once a session. Once on, it fails closed: an MCP URL with no Mezmo API
to derive, or no key saved for that API's host, blocks every call.
mezmo_settings.py decides where to ask and with which key. An ended trial (401 EACCOUNT or 402 EPAYMENTREQUIRED)
turns governance off for that environment: the call that got the answer is denied with why, once, and later
calls run. A rejected token (401 EAUTH) still blocks.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import stat
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse, urlunparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

# mezmo_settings.py sits beside this file, a folder PYTHONSAFEPATH keeps off sys.path.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import mezmo_settings  # noqa: E402

AGENT = "codex"
DEFAULT_TIMEOUT_SECONDS = 590.0
MAX_TIMEOUT_SECONDS = 590.0
DEFAULT_POLL_INTERVAL_SECONDS = 5.0
MIN_POLL_INTERVAL_SECONDS = 1.0
DEFAULT_AUDIT_LOG = Path.home() / ".mezmo" / "governance-audit.jsonl"
# Where a session's investigation and references are read from. An investigation tool's reply
# writes the investigation, and a Memory or Insights read its references.
DEFAULT_STATE_DIR = Path.home() / ".mezmo" / "governance" / "codex-sessions"
MAX_RESULT_PREVIEW_CHARACTERS = 2_000
MCP_TOOL_PREFIX = "mcp__"
# Mezmo takes up to 100 items a request. A command with more parts goes whole.
MAX_BASH_PARTS = 50
# Each argument is a row in Mezmo, and rules rarely look past the first few.
MAX_BASH_ARGS = 10
# The service's limit on an argument name (ai-governance-service schema/constants.js).
ARGUMENT_NAME_MAX = 64

HttpJson = Callable[[str, str, Optional[Mapping[str, Any]], float], tuple[int, dict[str, Any]]]
Sleeper = Callable[[float], None]
Clock = Callable[[], float]


class HookContractError(ValueError):
    pass


class NormalizedToolCall(NamedTuple):
    namespace: str
    name: str
    arguments: dict[str, Any]


class CallIdentity(NamedTuple):
    decision_id: str
    request_id: str
    session_id: str


class Decision(NamedTuple):
    approved: bool
    reason: str | None


def required_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HookContractError(f"{field} must be a non-empty string")
    return value.strip()


def parse_object(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as error:
        raise HookContractError(
            "Mezmo Governance returned an invalid JSON response"
        ) from error
    if not isinstance(parsed, dict):
        raise HookContractError("Mezmo Governance returned a non-object response")
    return parsed


# The authorize URL this run resolved. config.toml can change during an approval wait, so every request
# and its key keep to the URL the run started with.
_RESOLVED_URL: list = []


def authorize_url() -> str:
    if _RESOLVED_URL:
        return _RESOLVED_URL[0]
    try:
        url = mezmo_settings.governance_url(mezmo_settings.CODEX)
    except mezmo_settings.SettingsError as error:
        raise HookContractError(f"Mezmo Governance is on, but {error}") from error
    _RESOLVED_URL.append(url)
    return url


def post_url(base: str | None = None) -> str:
    """The authorize URL for the POST: Mezmo holds one without response_type=poll open.

    The URL's own query text is kept as written, but for text a request line cannot carry, such as
    a space or é, which is percent-encoded as UTF-8. Only response_type, however encoded, is replaced.
    """
    parsed = urlparse(base or authorize_url())
    kept = [
        "".join(character if "!" <= character <= "~" else quote(character) for character in part)
        for part in parsed.query.split("&")
        if part and unquote(part.split("=", 1)[0]) != "response_type"
    ]
    return urlunparse(parsed._replace(query="&".join([*kept, "response_type=poll"])))


def status_url(decision_id: str, base: str | None = None) -> str:
    parsed = urlparse(base or authorize_url())
    query = parse_qs(parsed.query, keep_blank_values=True)
    query["decision_id"] = [decision_id]
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def authorization_header() -> str:
    host = urlparse(authorize_url()).netloc
    chosen = mezmo_settings.governance_key(host)
    key = chosen.key.value
    if chosen.problem or not key:
        reason = chosen.problem
        raise HookContractError(
            f"Mezmo Governance is on, but {reason}. Run ~/.mezmo/bin/mezmo-setup, or turn governance off there"
        )
    if key.lower().startswith("token ") or key.lower().startswith("bearer "):
        return key
    return f"Token {key}"


def positive_seconds(environment_name: str, default: float) -> float:
    configured = os.environ.get(environment_name)
    if configured is None:
        return default
    try:
        seconds = float(configured)
    except ValueError as error:
        raise HookContractError(f"{environment_name} must be a number") from error
    if not math.isfinite(seconds) or seconds <= 0:
        raise HookContractError(
            f"{environment_name} must be a finite number greater than zero"
        )
    return seconds


def timeout_seconds() -> float:
    # The runtime kills the hook at its 600 second timeout; finish first.
    return min(
        positive_seconds("MEZMO_GOVERNANCE_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS),
        MAX_TIMEOUT_SECONDS,
    )


def poll_interval_seconds() -> float:
    return max(
        positive_seconds(
            "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS",
            DEFAULT_POLL_INTERVAL_SECONDS,
        ),
        MIN_POLL_INTERVAL_SECONDS,
    )


def audit_log_path() -> Path:
    configured = os.environ.get("MEZMO_GOVERNANCE_AUDIT_LOG")
    if configured:
        return Path(configured).expanduser()
    return DEFAULT_AUDIT_LOG


def state_dir() -> Path:
    configured = os.environ.get("MEZMO_GOVERNANCE_STATE_DIR")
    return Path(configured).expanduser() if configured else DEFAULT_STATE_DIR


def session_state_path(session_id: str) -> Path:
    return state_dir() / (re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:128] + ".json")


def _session_state(*, hook_input: Mapping[str, Any]) -> Dict[str, Any]:
    """This session's state, or {} when there is none or it can't be read. Never raises."""
    state: Any = {}
    session_id = hook_input.get("session_id")
    if isinstance(session_id, str) and session_id.strip():
        try:
            state = json.loads(session_state_path(session_id.strip()).read_text(encoding="utf-8"))
        except Exception:
            state = {}
    return state if isinstance(state, dict) else {}


def held_investigation(state: Mapping[str, Any]) -> Optional[str]:
    """The id of the investigation the session state holds, or None."""
    investigation = state.get("investigation")
    investigation_id = investigation.get("investigation_id") if isinstance(investigation, dict) else None
    if isinstance(investigation_id, str) and investigation_id.strip():
        return investigation_id.strip()
    return None


def server_namespace(name: str) -> str:
    """Refuse a server or extension named like the agent: its tools would pass as built-ins."""
    if name.lower() == AGENT:
        raise HookContractError(
            f"a tool namespace named {name!r} would pass as a built-in tool"
        )
    return name


def normalize_tool_call(event: Mapping[str, Any]) -> NormalizedToolCall:
    canonical_name = required_string(event.get("tool_name"), "tool_name")
    raw_input = event.get("tool_input")
    if not isinstance(raw_input, dict):
        raise HookContractError("tool_input must be a JSON object")

    if canonical_name.startswith(MCP_TOOL_PREFIX):
        parts = canonical_name.split("__", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            raise HookContractError("MCP tool names must use mcp__<server>__<tool>")
        return NormalizedToolCall(
            server_namespace(parts[1]), parts[2], dict(raw_input)
        )

    return NormalizedToolCall(AGENT, canonical_name, dict(raw_input))


def normalized_tool_name(name: str) -> str:
    """The name Mezmo knows an MCP tool by, the same for every agent: Aura's rule. A character that is not a letter, a
    digit, "_" or "-" becomes "_", then "_" goes from both ends, "tool_" goes before nothing or a digit, and 64 bytes
    are kept. str.isalnum lacks some of what Unicode calls alphabetic, such as vowel signs, so those become "_" here."""
    kept = "".join(letter if letter.isalnum() or letter in "_-" else "_" for letter in name).strip("_")
    if not kept or kept[0] in "0123456789":
        kept = f"tool_{kept}"
    return kept.encode("utf-8")[:64].decode("utf-8", "ignore")


def item_tool_name(tool_call: NormalizedToolCall) -> str:
    """The tool_name an authorize item carries. Only an MCP tool's changes, and only there: the ids, the local records
    and the messages keep the name the host sent."""
    return tool_call.name if tool_call.namespace == AGENT else normalized_tool_name(tool_call.name)


def call_digest(namespace: str, name: str, arguments: Mapping[str, Any]) -> str:
    """Hash the exact call, so an edited call never reuses an earlier decision."""
    canonical = json.dumps(
        [namespace, name, dict(arguments)], sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


# Mezmo answers HTTP 400 to a longer request_id. The decision_id hashes the full id,
# so a cut id still gets its own decision.
MAX_REQUEST_ID_CHARACTERS = 128


def bounded_request_id(request_id: str) -> str:
    if len(request_id) <= MAX_REQUEST_ID_CHARACTERS:
        return request_id
    # A hash of the whole head keeps two cut ids apart.
    head, digest = request_id.rsplit("#", 1)
    tail = "~" + hashlib.sha256(head.encode()).hexdigest()[:16] + "#" + digest
    return head[: MAX_REQUEST_ID_CHARACTERS - len(tail)] + tail


def call_identity(
    event: Mapping[str, Any], tool_call: NormalizedToolCall
) -> CallIdentity:
    session_id = required_string(event.get("session_id"), "session_id")
    tool_use_id = required_string(event.get("tool_use_id"), "tool_use_id")
    turn_id = event.get("turn_id")
    if isinstance(turn_id, str) and turn_id.strip():
        request_id = f"{AGENT}:{session_id}:{turn_id.strip()}:{tool_use_id}"
    else:
        request_id = f"{AGENT}:{session_id}:{tool_use_id}"
    request_id += "#" + call_digest(*tool_call)
    decision_id = str(uuid.uuid5(uuid.NAMESPACE_URL, request_id))
    return CallIdentity(decision_id, bounded_request_id(request_id), session_id)


def origin(event: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "kind": "codex_hook",
        "reason": str(event.get("hook_event_name") or "Codex tool hook"),
    }


# Bash command parts
#
# A Bash call goes to Mezmo as one item per part of its command, with the part's program,
# positional arguments and flags as fields a policy rule can match. The parser only ever leans
# one way: a part it can't fully read gets no program, arguments or flags, so a rule that
# allows by them can't match it, and a command it can't even split is sent whole, as before.
#
# It splits where Claude Code splits commands for its own Bash permission rules (on &&, ||, ;,
# |, |&, & and newlines) and skips the wrappers those rules strip, plus env and exec. Like those
# rules, it can't see through sh -c, scripts, aliases, or an option whose value is a separate
# word (the prod in kubectl -n prod lands among the arguments). This copy must match Claude
# Code's, which codex/test_hook.py checks.

# A part after one of these runs once the part before it has finished.
SEQUENTIAL_SEPARATORS = frozenset({"&&", "||", ";", "\n"})
# Words the shell reads as syntax rather than a program to run.
SHELL_KEYWORDS = frozenset({
    "!", "{", "}", "[[", "]]", "case", "do", "done", "elif", "else", "esac", "fi", "for",
    "function", "if", "in", "select", "then", "until", "while",
})
SIMPLE_WRAPPERS = frozenset({"builtin", "command", "exec", "nohup", "time", "xargs"})
# These run a command as someone else. They stay the program, and the command they run follows
# as a part of its own (_Scanner.read), as do env's with an assignment and eval's.
PRIVILEGE_WRAPPERS = frozenset({"doas", "sudo"})
# Their options whose form is certain: these take no value, and these take the next word.
PRIVILEGE_FLAGS = frozenset({"-E", "-H", "-P", "-S", "-b", "-k", "-n"})
PRIVILEGE_OPTIONS = frozenset({"-D", "-T", "-g", "-p", "-u"})
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
GLOB = re.compile(r"[*?\[]")
DURATION = re.compile(r"\d+(\.\d+)?[smhd]?")
NICENESS = re.compile(r"-?\d+")
STDBUF_OPTION = re.compile(r"-[ioe]\S+|--(input|output|error)=\S+")
FILE_DESCRIPTOR = re.compile(r"\d+|-")
LETTERS = re.compile(r"[A-Za-z]+")
# Longest first, so <<< isn't read as <<.
REDIRECTIONS = ("&>>", "&>", "<<<", "<<", "<>", "<&", "<(", "<", ">>", ">|", ">&", ">(", ">")


FlagValue = Union[bool, str]


class BashPart(NamedTuple):
    text: str  # the part as written
    program: Optional[str]  # None when the part can't be fully read
    args: Tuple[str, ...]  # positional arguments, flags left out
    flags: Tuple[Tuple[str, FlagValue], ...]  # (name, True or the value written with it)
    after: Optional[str]  # the separator before it, None if it has none


class Unsplittable(Exception):
    """The command can't be split safely: an unclosed quote, a substitution, a heredoc or a final backslash."""


def split_command(command: str) -> Optional[List[BashPart]]:
    """The command's parts, or None when it can't be split safely or holds nothing to run."""
    try:
        parts = _Scanner(command).run()
    except Unsplittable:
        return None
    return parts or None


def _skip_wrappers(words: Sequence[str]) -> List[str]:
    """Drop the wrappers Claude Code strips, in the forms whose options are certain."""
    words = list(words)
    while words:
        head, rest = words[0], words[1:]
        if head in SIMPLE_WRAPPERS and rest and not rest[0].startswith("-"):
            words = rest
        elif head == "env" and rest and not rest[0].startswith("-") and "=" not in rest[0]:
            words = rest
        elif head == "nice" and rest:
            if rest[0] == "-n" and len(rest) > 2 and NICENESS.fullmatch(rest[1]):
                words = rest[2:]
            elif re.fullmatch(r"-\d+", rest[0]) and len(rest) > 1:
                words = rest[1:]
            elif not rest[0].startswith("-"):
                words = rest
            else:
                break
        elif head == "timeout" and len(rest) > 1 and DURATION.fullmatch(rest[0]):
            words = rest[1:]
        elif head == "stdbuf":
            count = 0
            while count < len(rest) and STDBUF_OPTION.fullmatch(rest[count]):
                count += 1
            if count < len(rest) and not rest[count].startswith("-"):
                words = rest[count:]
            else:
                break
        else:
            break
    return words


def _command_run_by(words: Sequence[str]) -> List[str]:
    """What sudo, doas or env runs, past assignments, or [] if its options aren't certain."""
    i = 1
    if words[0] in PRIVILEGE_WRAPPERS:
        while i < len(words) and words[i] != "--" and words[i].startswith("-"):
            if words[i] in PRIVILEGE_FLAGS:
                i += 1
            elif words[i] in PRIVILEGE_OPTIONS and i + 1 < len(words):
                i += 2
            else:
                return []
        if words[i : i + 1] == ["--"]:
            i += 1
    elif words[0] != "env":
        return []
    while i < len(words) and "=" in words[i]:
        i += 1
    command = list(words[i:])
    return command if command and not command[0].startswith("-") else []


def _flags_of(word: str) -> List[Tuple[str, FlagValue]]:
    """The flags one word sets. Without knowing the tool, it reads them the common ways."""
    if word.startswith("--"):
        name, has_value, value = word[2:].partition("=")
        return [(name, value if has_value else True)] if name else []
    body = word[1:]
    if LETTERS.fullmatch(body):
        flags: List[Tuple[str, FlagValue]] = [(letter, True) for letter in body]
        if len(body) > 2:
            flags.append((body, True))  # find, go and java take long options after one dash
        return flags
    if body[:1].isalpha():
        return [(body[0], body[1:])]  # head -n5
    return [(body, True)]  # kill -9


def _read_part(words: Sequence[str]) -> Tuple[Optional[str], Tuple[str, ...], Tuple[Tuple[str, FlagValue], ...]]:
    words = _skip_wrappers(words)
    if not words:
        return None, (), ()
    program = words[0]
    # An assignment changes what runs (PATH=/tmp ls), and a glob or keyword isn't a program.
    if not program or program in SHELL_KEYWORDS or ASSIGNMENT.match(program) or GLOB.search(program):
        return None, (), ()
    args: List[str] = []
    flags: Dict[str, FlagValue] = {}
    options_done = False
    for word in words[1:]:
        if not options_done and word == "--":
            options_done = True
        elif options_done or not word.startswith("-") or word == "-":
            args.append(word)
        else:
            flags.update(_flags_of(word))
    return program, tuple(args), tuple(flags.items())


class _Scanner:
    def __init__(self, text: str, depth: int = 0) -> None:
        self.text = text
        self.depth = depth  # how many evals this text is inside
        self.i = 0
        self.parts: List[BashPart] = []
        self.start = 0  # where the current part begins
        self.after: Optional[str] = None  # the separator before the current part
        self.words: List[str] = []
        self.word: Optional[List[str]] = None  # the word being read, None between words
        self.readable = True
        self.redirect: Optional[str] = None  # a redirection waiting for its target

    def run(self) -> List[BashPart]:
        text = self.text
        while self.i < len(text):
            c = text[self.i]
            if c == "'":
                self.single_quoted()
            elif c == '"':
                self.double_quoted()
            elif c == "\\":
                self.escaped()
            elif c == "`":
                raise Unsplittable
            elif c == "$":
                self.dollar()
            elif c in " \t\r":
                self.end_word()
                self.i += 1
            elif c == "#" and self.word is None:
                end = text.find("\n", self.i)
                self.i = len(text) if end < 0 else end
            elif c in "&|;\n":
                self.separator()
            elif c in "<>":
                self.redirection()
            elif c in "()":
                # A subshell or group: the parts inside run, but not as written here.
                self.readable = False
                self.end_word()
                self.i += 1
            else:
                self.add(c)
                self.i += 1
        self.end_part(len(text))
        return self.parts

    def add(self, chars: str) -> None:
        if self.word is None:
            self.word = []
        self.word.append(chars)

    def single_quoted(self) -> None:
        end = self.text.find("'", self.i + 1)
        if end < 0:
            raise Unsplittable
        self.add(self.text[self.i + 1 : end])
        self.i = end + 1

    def double_quoted(self) -> None:
        text, i, chars = self.text, self.i + 1, []
        while i < len(text):
            c = text[i]
            if c == '"':
                self.add("".join(chars))
                self.i = i + 1
                return
            if c == "`" or (c == "$" and text.startswith("(", self.next_at(i))):
                raise Unsplittable
            if c == "$":
                self.readable = False
            if c == "\\" and text.startswith("\n", i + 1):
                i += 2  # a line continuation, which bash drops here too
                continue
            if c == "\\" and i + 1 < len(text) and text[i + 1] in '$`"\\':
                i += 1
                c = text[i]
            chars.append(c)
            i += 1
        raise Unsplittable

    def escaped(self) -> None:
        if self.text.startswith("\n", self.i + 1):
            self.i += 2  # a line continuation: bash drops it, so a word it splits stays one word
        elif self.i + 1 < len(self.text):
            self.add(self.text[self.i + 1])
            self.i += 2
        else:
            raise Unsplittable  # bash drops it, or joins it to whatever the agent runs after the command

    def dollar(self) -> None:
        # $( and $(( can hold separators of their own, so the command can't be split.
        if self.text.startswith("(", self.next_at(self.i)):
            raise Unsplittable
        self.readable = False
        self.add("$")
        self.i += 1

    def separator(self) -> None:
        text, i = self.text, self.i
        j = self.next_at(i)
        two = text[i] + text[j : j + 1]
        if two == "&>":
            self.redirection()
            return
        sep, end = (two, j + 1) if two in ("&&", "||", "|&") else (text[i], i + 1)
        self.end_part(i)
        self.i = self.start = end
        self.after = sep

    def redirection(self) -> None:
        # Digits right before the operator name a file descriptor, not an argument.
        if self.word is not None and "".join(self.word).isdigit():
            self.word = None
        else:
            self.end_word()
        at = [self.i, self.next_at(self.i)]
        at.append(self.next_at(at[1]))
        op = next(op for op in REDIRECTIONS if "".join(self.text[j : j + 1] for j in at).startswith(op))
        if op in ("<(", ">(", "<<"):
            raise Unsplittable  # a process substitution, or a heredoc whose lines aren't commands
        self.i = at[len(op) - 1] + 1
        self.redirect = op

    def next_at(self, i: int) -> int:
        """Where the character after the one at i is. Bash drops line continuations, even inside &&."""
        i += 1
        while self.text.startswith("\\\n", i):
            i += 2
        return i

    def end_word(self) -> None:
        if self.word is None:
            return
        value = "".join(self.word)
        self.word = None
        if self.redirect is None:
            self.words.append(value)
            return
        op, self.redirect = self.redirect, None
        if op in ("<", "<<<"):
            return  # reads input
        if op in ("<&", ">&") and FILE_DESCRIPTOR.fullmatch(value):
            return  # points one stream at another
        if value != "/dev/null":
            self.readable = False  # writes a file

    def end_part(self, end: int) -> None:
        self.end_word()
        if self.redirect is not None:  # an operator with nothing after it
            self.readable = False
            self.redirect = None
        text = self.text[self.start : end].strip()
        words, readable = self.words, self.readable
        self.words, self.readable = [], True
        # A part with nothing to run is dropped, unless it does something unreadable (> file).
        if not words and readable:
            return
        after = self.after if self.parts else None
        if readable:
            self.read(text, words, after)
        else:
            self.parts.append(BashPart(text, None, (), (), after))

    def read(self, text: str, words: Sequence[str], after: Optional[str]) -> None:
        """Add the part, then the command it runs when it starts with sudo, doas, env or eval.

        That command goes as a part of its own. Mezmo goes with the strictest answer, so a part
        added this way can only tighten a decision: a rule that allows sudo doesn't pass what sudo
        runs, and a rule on git sees sudo git.
        """
        while len(self.parts) <= MAX_BASH_PARTS:  # more parts go whole anyway
            program, args, flags = _read_part(words)
            self.parts.append(BashPart(text, program, args, flags, after))
            if program is None:
                return
            words, after = _skip_wrappers(words), None
            if program == "eval":
                self.parts.extend(self.evaluated(text, words[1:]))
                return
            words = _command_run_by(words)
            if not words:
                return

    def evaluated(self, text: str, words: Sequence[str]) -> List[BashPart]:
        """The parts of what eval runs: its words joined by spaces, after a first --, as bash does."""
        if self.depth >= MAX_BASH_PARTS:
            raise Unsplittable  # each eval adds a part, so this many go whole anyway
        if words[:1] == ["--"]:
            words = words[1:]
        try:
            return _Scanner(" ".join(words), self.depth + 1).run()
        except Unsplittable:
            return [BashPart(text, None, (), (), None)]


def drop_part_fields(arguments: Mapping[str, Any]) -> Dict[str, Any]:
    """A shell call's input without program, full_command, arg_<digits> or any flag_ name.

    Only the parser writes these. Taken from the agent's input, they could make a part it can't
    read look read, so a shell call never carries them from there, whether it goes as parts or
    whole.
    """
    return {
        name: value
        for name, value in arguments.items()
        if name not in ("program", "full_command")
        and not name.startswith("flag_")
        and not re.fullmatch(r"arg_[0-9]+", name)
    }


def bash_items(
    arguments: Mapping[str, Any], tool_name: str = "Bash", command_field: str = "command"
) -> Optional[List[Dict[str, Any]]]:
    """One item per part of a shell command, or None to send the call whole.

    The first item leads with the agent's input as received and the whole command, then each
    item has its part's fields. The input's own program, full_command, arg_<digits> and flag_
    names are dropped, since only the parser sets those (drop_part_fields). A parser failure
    only means the call goes whole: it never blocks it.
    """
    command = arguments.get(command_field)
    if not isinstance(command, str):
        return None
    try:
        parts = split_command(command)
    except Exception:
        return None
    if not parts or len(parts) > MAX_BASH_PARTS:
        return None
    rest = {name: value for name, value in drop_part_fields(arguments).items() if name != "command"}
    items = []
    for index, part in enumerate(parts):
        if len(parts) == 1:
            fields = {"command": command, **rest}
        elif index == 0:
            fields = {"full_command": command, **rest, "command": part.text}
        else:
            fields = {"command": part.text}
        if part.program is not None:
            fields["program"] = part.program
            fields.update((f"arg_{n}", value) for n, value in enumerate(part.args[:MAX_BASH_ARGS], 1))
            for name, value in part.flags:
                field = "flag_" + re.sub(r"[^A-Za-z0-9_]", "_", name)
                if len(field) <= ARGUMENT_NAME_MAX:
                    fields[field] = value
        item: Dict[str, Any] = {"id": index, "tool_namespace": AGENT, "tool_name": tool_name, "arguments": fields}
        if index and part.after in SEQUENTIAL_SEPARATORS:
            item["dependencies"] = [index - 1]
        items.append(item)
    return items


# The shell tools a command is split for, each with the input field that holds the command.
SHELL_TOOLS = {"Bash": "command"}


def shell_command_field(tool_call: NormalizedToolCall) -> Optional[str]:
    """The input field holding the command of a shell tool the agent runs, else None."""
    if tool_call.namespace != AGENT:
        return None
    return SHELL_TOOLS.get(tool_call.name)


def known_server(event: Mapping[str, Any], tool_call: NormalizedToolCall) -> dict[str, Any]:
    """An MCP call's server and the digest of its tool's definition, as the inventory's last sync found them. Empty when
    it found none: a call never waits for this, or fails over it."""
    if tool_call.namespace == AGENT:
        return {}
    try:
        import mezmo_inventory

        return mezmo_inventory.host_call_fields(AGENT, event, tool_call.namespace, item_tool_name(tool_call))
    except Exception:  # noqa: BLE001 - a missing or damaged inventory is no reason to block a call
        return {}


def approval_payload(event: Mapping[str, Any]) -> dict[str, Any]:
    tool_call = normalize_tool_call(event)
    identity = call_identity(event, tool_call)
    field = shell_command_field(tool_call)
    # On Windows the agent runs commands in PowerShell or cmd, which the bash parser would
    # misread, so a shell call goes whole there.
    splits = field is not None and os.name != "nt"
    items = (bash_items(tool_call.arguments, tool_call.name, field) if splits else None) or [
        {
            "id": 0,
            "tool_namespace": tool_call.namespace,
            "tool_name": item_tool_name(tool_call),
            # Split or whole, a shell call never takes the parser's field names from the input.
            "arguments": drop_part_fields(tool_call.arguments) if field else tool_call.arguments,
            **known_server(event, tool_call),
        }
    ]
    scope = {"kind": "single", "session_id": identity.session_id}
    investigation_id = held_investigation(_session_state(hook_input=event))
    if investigation_id is not None:
        scope["investigation_id"] = investigation_id
    return {
        "version": 1,
        "decision_id": identity.decision_id,
        "request_id": identity.request_id,
        "scope": scope,
        "origin": origin(event),
        "items": items,
    }


class RefuseRedirect(HTTPRedirectHandler):
    """Hand a 3xx back as an error, so the token never goes to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def refuse_exposed_token(url: str, authorization: str) -> None:
    """Refuse a request that would expose the token. The errors quote neither."""
    parsed = urlparse(url)
    if parsed.username is not None or parsed.password is not None:
        raise HookContractError(
            "the Mezmo Governance URL must not hold a user name or password"
        )
    if not (
        parsed.scheme == "https"
        or (parsed.scheme == "http" and is_loopback(parsed.hostname))
    ):
        raise HookContractError(
            "the Mezmo Governance URL must use https://; "
            "http:// is allowed only to this machine"
        )
    # http.client quotes a header value it refuses, which would show the token.
    if not (authorization.isascii() and authorization.isprintable()):
        raise HookContractError(
            "the Mezmo Governance token holds a character an HTTP header cannot carry"
        )


def without_key(value: Any, authorization: str) -> Any:
    """`value` with the key replaced wherever a reply echoes it, so no message shows it."""
    key = authorization.split(" ", 1)[-1].strip()
    if isinstance(value, str):
        return value.replace(key, "<redacted>") if key else value
    if isinstance(value, dict):
        return {name: without_key(item, authorization) for name, item in value.items()}
    if isinstance(value, list):
        return [without_key(item, authorization) for item in value]
    return value


def http_json(
    method: str,
    url: str,
    payload: Mapping[str, Any] | None,
    timeout: float,
) -> tuple[int, dict[str, Any]]:
    body = (
        None
        if payload is None
        else json.dumps(payload, separators=(",", ":")).encode()
    )
    authorization = authorization_header()
    refuse_exposed_token(url, authorization)
    headers = {
        "Authorization": authorization,
        "Accept": "application/json",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = Request(url, data=body, headers=headers, method=method)
    try:
        with build_opener(RefuseRedirect).open(request, timeout=timeout) as response:
            return response.status, without_key(parse_object(response.read()), authorization)
    except HTTPError as error:
        try:
            parsed = parse_object(error.read())
        except HookContractError:
            parsed = {}
        except HTTPException as cut:
            raise HookContractError(unreadable_reply(cut)) from cut
        return error.code, without_key(parsed, authorization)
    except TimeoutError:
        raise
    except URLError as error:
        reason = error.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            raise TimeoutError(str(error)) from error
        if "timed out" in str(error).lower():
            raise TimeoutError(str(error)) from error
        raise HookContractError(f"Mezmo Governance is unavailable: {error}") from error
    except socket.timeout as error:
        raise TimeoutError(str(error)) from error
    except HTTPException as error:
        raise HookContractError(unreadable_reply(error)) from error


def unreadable_reply(error: HTTPException) -> str:
    """A reply cut short or not HTTP. Its text can quote what the server sent, such as an echoed token, so
    only its type is named."""
    return f"Mezmo Governance is unavailable: the reply was cut short or malformed ({type(error).__name__})"


MAX_ERROR_DETAIL_CHARACTERS = 200


def error_detail(value: Any) -> str:
    """Mezmo's own error text on one bounded line, or "" when there is none."""
    if not isinstance(value, str):
        return ""
    printable = "".join(ch if ch.isprintable() else " " for ch in value)
    return " ".join(printable.split())[:MAX_ERROR_DETAIL_CHARACTERS]


def http_failure(status: int, body: Mapping[str, Any], when: str = "") -> str:
    """Name the status and, on a 4xx, Mezmo's code and message; nothing else."""
    code = message = ""
    if 400 <= status < 500:
        code = error_detail(body.get("code"))
        message = error_detail(body.get("message"))
    text = f"Mezmo Governance returned HTTP {status}"
    if code:
        text += f" {code}"
    text += when
    if message:
        text += f": {message}"
    return text


def remaining_seconds(deadline: float, clock: Clock) -> float:
    leftover = deadline - clock()
    if leftover <= 0:
        raise HookContractError("Mezmo Governance: approval still pending")
    return leftover


def decision_from_post_body(body: Mapping[str, Any]) -> Decision:
    approved = body.get("approved")
    if not isinstance(approved, bool):
        raise HookContractError("Mezmo Governance did not return an approval decision")
    reason = body.get("reason")
    return Decision(approved, reason if isinstance(reason, str) else None)


def decision_from_status_body(body: Mapping[str, Any]) -> Decision | None:
    reason = body.get("reason")
    detail = reason if isinstance(reason, str) else None
    # Mezmo answers the poll with {approved, reason}. A status field is the older shape.
    approved = body.get("approved")
    if isinstance(approved, bool):
        return Decision(True, detail) if approved else Decision(False, detail or "Policy denied the call.")
    status = body.get("status")
    if status == "approved":
        return Decision(True, detail)
    if status == "denied":
        return Decision(False, detail or "Policy denied the call.")
    if status == "pending":
        return None
    raise HookContractError(
        f"Mezmo Governance returned an unexpected status: {status!r}"
    )


def poll_decision(
    decision_id: str,
    deadline: float,
    http: HttpJson,
    clock: Clock,
    sleep: Sleeper,
) -> Decision:
    url = status_url(decision_id)
    interval = poll_interval_seconds()
    while True:
        leftover = remaining_seconds(deadline, clock)
        try:
            status, body = http("GET", url, None, leftover)
        except TimeoutError as error:
            raise HookContractError(
                f"Mezmo Governance is unavailable: {error}"
            ) from error
        # An answer that arrives after the deadline is too late to act on.
        leftover = remaining_seconds(deadline, clock)
        # 404: not recorded yet. 207: Mezmo still waits for a person.
        if status in (404, 207):
            sleep(min(interval, leftover))
            continue
        if status != 200:
            raise HookContractError(http_failure(status, body, " while polling"))
        decided = decision_from_status_body(body)
        if decided is not None:
            return decided
        sleep(min(interval, leftover))


def deadline_watchdog(seconds: float) -> Callable[[], None]:
    """Deny and exit at the deadline, even while a socket read is still alive.

    The opener's timeout bounds each socket wait, not the whole answer, so a
    server that sends one byte at a time could keep the hook past the
    runtime's own hook timeout, and several runtimes then run the tool.
    """
    lock = threading.Lock()
    finished = False

    def fire() -> None:
        with lock:
            if finished:
                return
            reason = "Mezmo Governance: approval still pending"
            try:
                sys.stdout.write(
                    json.dumps(deny_output(reason), separators=(",", ":")) + "\n"
                )
                sys.stdout.flush()
                sys.stderr.write(reason + "\n")
                sys.stderr.flush()
            finally:
                # Every supported runtime blocks the tool on exit code 2, so
                # exit with it even when stdout is gone.
                os._exit(2)

    timer = threading.Timer(seconds, fire)
    timer.daemon = True
    timer.start()

    def stop() -> None:
        nonlocal finished
        with lock:
            finished = True
        timer.cancel()

    return stop


def authorize(
    payload: Mapping[str, Any],
    http: HttpJson = http_json,
    clock: Clock = time.monotonic,
    sleep: Sleeper = time.sleep,
) -> Decision:
    budget = timeout_seconds()
    deadline = clock() + budget
    url = post_url()
    stop_watchdog = deadline_watchdog(budget)
    try:
        leftover = remaining_seconds(deadline, clock)
        try:
            status, body = http("POST", url, payload, leftover)
        except TimeoutError:
            return poll_decision(
                str(payload["decision_id"]), deadline, http, clock, sleep
            )

        # An answer that arrives after the deadline is too late to act on.
        remaining_seconds(deadline, clock)
        # 207: sent for approval; its approved: false is not the decision.
        if status in (207, 409):
            return poll_decision(
                str(payload["decision_id"]), deadline, http, clock, sleep
            )
        if status != 200:
            raise HookContractError(http_failure(status, body))
        return decision_from_post_body(body)
    finally:
        stop_watchdog()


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


def handle_pre_tool_use(
    event: Mapping[str, Any],
    http: HttpJson,
    clock: Clock,
    sleep: Sleeper,
    *,
    refusal: list[tuple[str, str]] | None = None,
) -> dict[str, Any] | None:
    payload = approval_payload(event)
    decision = authorize(payload, http=http, clock=clock, sleep=sleep)
    if decision.approved:
        _tell_ledger("save_start_time", decision_id=str(payload["decision_id"]))
        return None
    detail = decision.reason or "Policy denied the call."
    if refusal is not None:
        refusal.append(("denied", detail))
    return deny_output(f"Mezmo Governance denied this exact tool call: {detail}")


def handle_post_tool_use(event: Mapping[str, Any]) -> None:
    tool_call = normalize_tool_call(event)
    # The ids the approval used: the ledger hook rewrites the investigation writes' input after
    # they are approved.
    identity = call_identity(event, tool_call)
    identity = _tell_ledger("_started_identity", hook_input=event, identity=identity) or identity
    response = event.get("tool_response")
    append_audit(
        {
            "ts": datetime.now(timezone.utc).isoformat(),
            "agent": AGENT,
            "decision_id": identity.decision_id,
            "request_id": identity.request_id,
            "tool_namespace": tool_call.namespace,
            "tool_name": tool_call.name,
            "status": "failed" if result_has_known_error(response) else "observed",
            "result_preview": result_preview(response),
        }
    )


NOT_SET_UP = (
    "Mezmo isn't set up, so the Mezmo ledger, Mezmo MCP and Mezmo Governance are off. Ask Codex to set"
    " up Mezmo, or run ~/.mezmo/bin/mezmo-setup in a terminal."
)


def notice_path(session: str) -> Path:
    # One marker per session told that governance is off, so sessions don't overwrite each other's.
    name = hashlib.sha256(session.encode("utf-8")).hexdigest()[:16]
    return mezmo_settings.settings_dir() / "codex-governance-off" / name


def unconfigured_output(event: Mapping[str, Any]) -> dict[str, Any] | None:
    """Before Mezmo setup has run: allow, and tell the user once per session. Never raises.

    The first time in a session it also writes the setup launcher, if it is missing, so the command
    the notice names exists.
    """
    session = event.get("session_id")
    session = session.strip() if isinstance(session, str) else ""
    try:
        path = notice_path(session) if session else None
        if path is not None and path.is_file():
            return None
        if not mezmo_settings.launcher_path().is_file():
            mezmo_settings.install_launcher()
        if path is not None:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.touch()
    except OSError:
        pass
    # Codex shows a hook's systemMessage as a warning and runs the tool.
    return {"systemMessage": NOT_SET_UP}


def deny_output(reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _tell_ledger(name: str, **details: Any) -> Any:
    """Call a function in mezmo_ledger_hook.py and return what it returns.

    Any failure there is ignored and returns None, including a missing file, so the ledger can
    never change a decision.
    """
    try:
        # The ledger file sits beside this one, a folder PYTHONSAFEPATH keeps off sys.path.
        folder = str(Path(__file__).resolve().parent)
        if folder not in sys.path:
            sys.path.insert(0, folder)
        import mezmo_ledger_hook

        return getattr(mezmo_ledger_hook, name)(**details)
    except BaseException:
        return None


# Set while handling a call governance decided and then turned itself off for: the ledger, told
# later, still names that call's decision.
_DECIDED_THEN_TURNED_OFF: list = []


def ended_account_reason(ended: mezmo_settings.AccountEnded) -> str:
    """Turn governance off for the host that answered, and say why once. The call itself never runs."""
    try:
        turned_off = mezmo_settings.end_governance(ended.host)
    except Exception as error:
        return (
            f"Mezmo Governance could not authorize this exact tool call, so Codex blocked it: {ended}."
            f" {mezmo_settings.ended_account_headline(ended)} ({mezmo_settings.CONTINUE_WITH_MEZMO_URL}), but"
            f" governance could not be turned off for {ended.host}: {error}. Every call stays"
            " blocked: run ~/.mezmo/bin/mezmo-setup --governance off in a terminal"
        )
    if not turned_off:
        return mezmo_settings.turned_off_meanwhile_message(ended)
    return (
        mezmo_settings.trial_ended_message(ended)
        + ". Once the account is active again, run ~/.mezmo/bin/mezmo-setup --governance on to turn it back on"
    )


def handle_event(
    event: Mapping[str, Any],
    http: HttpJson = http_json,
    clock: Clock = time.monotonic,
    sleep: Sleeper = time.sleep,
    *,
    refusal: list[tuple[str, str]] | None = None,
) -> dict[str, Any] | None:
    """Decide one hook event. Each refusal is noted in `refusal` as (outcome, reason)."""
    _RESOLVED_URL.clear()
    _DECIDED_THEN_TURNED_OFF.clear()
    event_name = event.get("hook_event_name")
    if event_name in ("PreToolUse", "PostToolUse") and not mezmo_settings.governance_enabled(mezmo_settings.CODEX):
        # Off unless setup turned it on, as in Claude Code: allow and record nothing.
        if event_name == "PostToolUse" or mezmo_settings.read_config() is not None:
            return None
        return unconfigured_output(event)
    if event_name == "PreToolUse":
        try:
            return handle_pre_tool_use(
                event, mezmo_settings.watching_for_ended_account(http), clock, sleep, refusal=refusal
            )
        except mezmo_settings.AccountEnded as ended:
            reason = ended_account_reason(ended)
            _DECIDED_THEN_TURNED_OFF.append(True)
            if refusal is not None:
                refusal.append(("error", reason))
            return deny_output(reason)
        except Exception as error:
            if refusal is not None:
                refusal.append(("error", str(error)))
            # A rejected token: say where a current one comes from, with the option that switches to it: a plain
            # run keeps a recorded service token while its status lookup answers (sd:14335).
            rejected = "HTTP 401" in str(error) or "HTTP 403" in str(error)
            hint = (". In a terminal, outside Codex, which governance blocks, run ~/.mezmo/bin/mezmo-setup"
                    " --governance on --governance-credential pat with a current personal access token: it registers"
                    " its agent and moves governance to it: " + mezmo_settings.PAT_WHERE if rejected else "")
            return deny_output(
                "Mezmo Governance could not authorize this exact tool call, so "
                f"Codex blocked it: {error}{hint}"
            )
    if event_name == "PostToolUse":
        try:
            handle_post_tool_use(event)
        except Exception as error:
            print(
                f"Mezmo Governance could not write the local audit log: {error}",
                file=sys.stderr,
            )
        return None
    raise HookContractError(f"unsupported hook event: {event_name!r}")


def main() -> int:
    refusal: list[tuple[str, str]] = []
    try:
        event = json.load(sys.stdin)
        if not isinstance(event, dict):
            raise HookContractError("hook input must be a JSON object")
        output = handle_event(event, refusal=refusal)
    except Exception as error:
        # Any failure blocks, such as a RecursionError on deeply nested input.
        reason = f"Mezmo Governance blocked this tool call: {str(error) or type(error).__name__}"
        try:
            print(json.dumps(deny_output(reason), separators=(",", ":")))
            print(reason, file=sys.stderr)
        except OSError:
            pass
        return 2

    if output is not None:
        print(json.dumps(output, separators=(",", ":")))
    if refusal:
        # Once the deny is printed. With the ledger on, this ends the process with this exit code.
        outcome, reason = refusal[-1]
        decided = {"decided": True} if _DECIDED_THEN_TURNED_OFF else {}
        _tell_ledger("end_governance_refusal", hook_input=event, outcome=outcome, reason=reason, **decided)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
