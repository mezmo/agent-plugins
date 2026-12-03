#!/usr/bin/env python3
"""Claude Code PreToolUse / PostToolUse hook for Mezmo Governance.

Before each Bash or MCP tool call, ask Mezmo Governance whether this exact call may run, and
block it when the answer is no. Ported from the Claude Code adapter in the Mezmo Governance
plugins repo, with these changes:

- Only Bash and MCP tool calls go to Mezmo Governance, minus the Claude desktop app's own
  servers (ccd_session, ccd_turn and the like). hooks/hooks.json matches the same calls, so
  other tools don't start the hook at all.
- A Bash call goes as one item per part of its command (split_command), each with its
  program and positional arguments as fields a policy rule can match.
- When auto mode's classifier blocks one of these calls (PermissionDenied), the hook counts it
  and logs it locally. Mezmo isn't asked: the call already didn't run.
- Off until configured: with no access key, the hook allows every call and records
  nothing, unless MEZMO_GOVERNANCE_REQUIRED=1, which denies instead. Once configured it
  fails closed, as the adapter does.
- Configuration comes from MEZMO_GOVERNANCE_* environment variables (managed settings) or,
  failing that, from the plugin's options, which Claude Code exports to plugin hooks as
  CLAUDE_PLUGIN_OPTION_API_URL and CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY. The authorize URL
  is the API URL plus GOVERNANCE_PATH.
- The service answers HTTP 207 while a person decides, with {approved, reason} on both the
  POST and the status GET. 207 means pending, whatever `approved` says. The adapter's
  {status: ...} poll body is still accepted.
- Deny messages carry the service's error code and message on a 4xx, one line each, plus a fixed
  local hint.
- Each session's counts, pending decisions and last result, never the tool's arguments, go to
  ~/.mezmo/governance/sessions/<session id>.json, for the status mod and /mezmo:test.
- Ledger: `ledger_hook.py`, registered beside this hook, records each call. This hook only
  tells it (`ledger.record_governance_refusal`) when governance refuses a call.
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
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, NamedTuple, Optional, Sequence, Tuple, Union
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse, urlunparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

AGENT = "claude_code"
DEFAULT_API_URL = "https://api.mezmo.com"
GOVERNANCE_PATH = "/governance/workflow/authorize"
DEFAULT_URL = DEFAULT_API_URL + GOVERNANCE_PATH
DEFAULT_TIMEOUT_SECONDS = 590.0
# hooks.json gives the hook 600 seconds; deny before Claude Code stops it.
MAX_TIMEOUT_SECONDS = 590.0
DEFAULT_POLL_INTERVAL_SECONDS = 5.0
MIN_POLL_INTERVAL_SECONDS = 1.0
DEFAULT_AUDIT_LOG = Path.home() / ".mezmo" / "governance-audit.jsonl"
# One status file per session, which the plugin's status mod reads. The mod finds it by
# $HOME and its session id, so the path must stay in step with hooks/governance.ts.
DEFAULT_STATE_DIR = Path.home() / ".mezmo" / "governance" / "sessions"
STATE_RETENTION_SECONDS = 7 * 24 * 3600
MAX_RESULT_PREVIEW_CHARACTERS = 2_000
MAX_DETAIL_CHARACTERS = 300
MCP_TOOL_PREFIX = "mcp__"
# The built-in tools Mezmo Governance decides. Every other built-in is left alone.
GOVERNED_BUILT_IN_TOOLS = frozenset({"Bash"})
# MCP servers the Claude desktop app adds for its own sessions, panes and task list. Exact
# names, not a ccd_ prefix, so a server merely named like one is still governed.
CLAUDE_APP_SERVERS = frozenset({
    "ccd_connectors", "ccd_directory", "ccd_host", "ccd_pr", "ccd_session", "ccd_session_mgmt",
    "ccd_settings", "ccd_sidebar", "ccd_turn", "ccd_view", "ccd_window",
})
# Mezmo takes up to 100 items a request. A command with more parts goes whole, as before.
MAX_BASH_PARTS = 50
# Each argument is a row in Mezmo, and rules rarely look past the first few.
MAX_BASH_ARGS = 10
# The service's rule for argument names (ai-governance-service schema/constants.js).
ARGUMENT_NAME = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
ARGUMENT_NAME_MAX = 64

URL_ENV = "MEZMO_GOVERNANCE_URL"
KEY_ENVS = ("MEZMO_GOVERNANCE_ACCESS_KEY", "MEZMO_GOVERNANCE_TOKEN")
REQUIRED_ENV = "MEZMO_GOVERNANCE_REQUIRED"
API_URL_OPTION = "CLAUDE_PLUGIN_OPTION_API_URL"
KEY_OPTION = "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY"
ENABLED_OPTION = "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ENABLED"
# Claude Code can't unset a sensitive option, so /mezmo:remove overwrites the key with this.
REMOVED_KEY = "off"
FALSE_VALUES = ("0", "false", "no", "off")

ERROR_HINTS = {
    # A session that outlives a reinstall of the plugin keeps sending a key that's gone, so name both fixes.
    401: (
        "Mezmo rejected the governance access key or login. If you sign in, run /mezmo:login. If the "
        "plugin was just reinstalled or its settings changed, run /reload-plugins or start a new "
        "session. Otherwise run /mezmo:setup governance with a current key"
    ),
    402: "the Mezmo plan doesn't include governance",
    "ENOAGENT": "no agent is registered for this access key",
    "EAGENTINACTIVE": "the agent for this access key is inactive",
    "EPOLICYUNASSIGNED": "the agent for this access key has no policy",
}

HttpJson = Callable[[str, str, Optional[Mapping[str, Any]], float], Tuple[int, Dict[str, Any]]]
Sleeper = Callable[[float], None]
Clock = Callable[[], float]


class HookContractError(ValueError):
    pass


class ApprovalExpired(HookContractError):
    """A person was asked, and nobody decided before the deadline."""


class Config(NamedTuple):
    url: str
    access_key: str
    # "login" when access_key is the Mezmo login's token, else "key".
    source: str = "key"


class NormalizedToolCall(NamedTuple):
    namespace: str
    name: str
    arguments: Dict[str, Any]


class CallIdentity(NamedTuple):
    decision_id: str
    request_id: str
    session_id: str


class Decision(NamedTuple):
    approved: bool
    reason: Optional[str]


def _setting(*names: str) -> Optional[str]:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


# The settings one governance check uses from start to finish: its URL and key are read once, so a
# refresh that fails part way can't pair one environment's URL with another's key.
_pinned: Optional[Config] = None


def load_config(strict: bool = True, lasting: bool = False) -> Optional[Config]:
    """The governance settings, or None when no access key is configured.

    An environment key (managed or user settings) wins, then the /mezmo:login token for this
    environment, then the key in the plugin options. The login and the option count only while the
    plugin's governance switch is on, and the option only when it isn't the placeholder remove
    leaves.

    The login goes only to its own environment's API (see login_config). With `strict`, a login
    that's kept but can't be used now raises mezmo_oauth.LoginUnavailable, unless the options hold
    a key to use instead, so governance denies rather than letting calls through unchecked. With
    `lasting`, a login token is refreshed first unless it's good for the whole governance wait.
    """
    if _pinned is not None:
        return _pinned
    key = _setting(*KEY_ENVS)
    if key is not None:
        return Config(_setting(URL_ENV) or api_url() + GOVERNANCE_PATH, key)
    if (_setting(ENABLED_OPTION) or "").lower() in FALSE_VALUES:
        return None
    fallback = option_key()
    login = login_config(URL_ENV, GOVERNANCE_PATH, strict=strict and fallback is None, lasting=lasting)
    if login is not None:
        return Config(login[0], login[1], "login")
    if fallback is None:
        return None
    return Config(_setting(URL_ENV) or api_url() + GOVERNANCE_PATH, fallback)


def login_config(url_env: str, path: str, strict: bool = False, lasting: bool = False) -> Optional[Tuple[str, str]]:
    """(URL, `Bearer <token>`) to send with the Mezmo login, or None.

    The URL is `url_env`'s, else the plugin's API URL option, else the MCP URL's own API host
    (api.use.dev.mezmo.it beside mcp.use.dev.mezmo.it), plus `path`. The login is used only when
    that URL is its own environment's API host, so a token is never sent to another environment;
    with Mezmo MCP off (`off`) there's no login at all. `strict` as in load_config.
    """
    import mezmo_oauth

    found = login_destination(url_env, path)
    if found is None:
        return None
    mcp, url = found
    try:
        least = timeout_seconds() + mezmo_oauth.REFRESH_MARGIN_SECONDS if lasting else mezmo_oauth.REFRESH_MARGIN_SECONDS
        token = mezmo_oauth.access_token(mcp, strict=strict, min_seconds=least)
    except mezmo_oauth.LoginUnavailable:
        raise
    except Exception:
        return None
    return (url, f"Bearer {token}") if token else None


def login_destination(url_env: str, path: str) -> Optional[Tuple[str, str]]:
    """(MCP URL, URL) when a Mezmo login may be sent to `url_env`'s URL, else the API URL option's,
    else the MCP URL's own API host, plus `path`: only when that is the login's own environment."""
    try:
        import mezmo_oauth

        mcp = mezmo_oauth.mcp_url()
        api_host = mezmo_oauth.api_host_for(mcp) if mcp else None
        if not api_host:
            return None
        url = _setting(url_env) or (_setting(API_URL_OPTION) or f"https://{api_host}").rstrip("/") + path
        return (mcp, url) if mezmo_oauth.serves(mcp, url) else None
    except Exception:
        return None


def login_key() -> Optional[str]:
    """`Bearer <token>` from /mezmo:login for the MCP URL's environment, or None when not signed in.
    For telling whether the plugin is signed in; what to send where is login_config's."""
    try:
        import mezmo_oauth

        token = mezmo_oauth.access_token()
    except Exception:
        return None
    return f"Bearer {token}" if token else None


def api_url() -> str:
    """The Mezmo API URL for a key: the plugin option, else production, with no trailing slash.

    Only the login takes its API host from the MCP URL (login_config). A service key keeps going
    where it did before the login existed, so pointing MCP at another environment never sends a
    key there by itself.
    """
    configured = _setting(API_URL_OPTION)
    return configured.rstrip("/") if configured else DEFAULT_API_URL


def option_key() -> Optional[str]:
    """The key in the plugin options, or None when it is unset or the placeholder remove leaves."""
    key = _setting(KEY_OPTION)
    return None if key is None or key.lower() == REMOVED_KEY else key


def governance_required() -> bool:
    return (_setting(REQUIRED_ENV) or "").lower() in ("1", "true", "yes")


def required_config() -> Config:
    config = load_config()
    if config is None:
        raise HookContractError(
            "Mezmo Governance is required but not configured. Run /mezmo:setup, or ask your "
            "administrator for the governance access key."
        )
    return config


def required_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HookContractError(f"{field} must be a non-empty string")
    return value.strip()


def parse_object(raw: bytes) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as error:
        raise HookContractError("Mezmo Governance returned an invalid JSON response") from error
    if not isinstance(parsed, dict):
        raise HookContractError("Mezmo Governance returned a non-object response")
    return parsed


def authorize_url() -> str:
    return required_config().url


def post_url(base: Optional[str] = None) -> str:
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


def status_url(decision_id: str, base: Optional[str] = None) -> str:
    parsed = urlparse(base or authorize_url())
    query = parse_qs(parsed.query, keep_blank_values=True)
    query["decision_id"] = [decision_id]
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def authorization_header(*, key: str) -> str:
    """The Authorization value for a Mezmo key: `Token <key>`, or the key itself when it names its scheme."""
    if key.lower().startswith("token ") or key.lower().startswith("bearer "):
        return key
    return f"Token {key}"


def positive_seconds(environment_name: str, default: float) -> float:
    configured = os.environ.get(environment_name)
    if configured is None:
        return default
    try:
        value = float(configured)
    except ValueError as error:
        raise HookContractError(f"{environment_name} must be a number") from error
    if not math.isfinite(value) or value <= 0:
        raise HookContractError(f"{environment_name} must be a finite number greater than zero")
    return value


def timeout_seconds() -> float:
    return min(positive_seconds("MEZMO_GOVERNANCE_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS), MAX_TIMEOUT_SECONDS)


def poll_interval_seconds() -> float:
    return max(
        positive_seconds("MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS", DEFAULT_POLL_INTERVAL_SECONDS),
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


# Claude Code names a plugin's MCP server plugin_<plugin>_<server> in its tool names. This plugin's
# own server is Mezmo MCP, so its calls keep the namespace a user-scope server called mezmo had.
OWN_MCP_SERVERS = {"plugin_mezmo_mezmo": "mezmo"}


def server_namespace(name: str) -> str:
    """Refuse a server or extension named like the agent: its tools would pass as built-ins."""
    if name.lower() == AGENT:
        raise HookContractError(f"a tool namespace named {name!r} would pass as a built-in tool")
    return OWN_MCP_SERVERS.get(name, name)


def normalize_tool_call(event: Mapping[str, Any]) -> NormalizedToolCall:
    canonical_name = required_string(event.get("tool_name"), "tool_name")
    raw_input = event.get("tool_input")
    if not isinstance(raw_input, dict):
        raise HookContractError("tool_input must be a JSON object")
    if canonical_name.startswith(MCP_TOOL_PREFIX):
        parts = canonical_name.split("__", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            raise HookContractError("MCP tool names must use mcp__<server>__<tool>")
        return NormalizedToolCall(server_namespace(parts[1]), parts[2], dict(raw_input))
    return NormalizedToolCall(AGENT, canonical_name, dict(raw_input))


def call_digest(namespace: str, name: str, arguments: Mapping[str, Any]) -> str:
    """Hash the exact call, so an edited call never reuses an earlier decision."""
    canonical = json.dumps([namespace, name, dict(arguments)], sort_keys=True, separators=(",", ":"))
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


def call_identity(event: Mapping[str, Any]) -> CallIdentity:
    session_id = required_string(event.get("session_id"), "session_id")
    tool_use_id = required_string(event.get("tool_use_id"), "tool_use_id")
    turn_id = event.get("turn_id")
    if isinstance(turn_id, str) and turn_id.strip():
        request_id = f"{AGENT}:{session_id}:{turn_id.strip()}:{tool_use_id}"
    else:
        request_id = f"{AGENT}:{session_id}:{tool_use_id}"
    request_id += "#" + call_digest(*normalize_tool_call(event))
    decision_id = str(uuid.uuid5(uuid.NAMESPACE_URL, request_id))
    return CallIdentity(decision_id, bounded_request_id(request_id), session_id)


def origin(event: Mapping[str, Any]) -> Dict[str, Any]:
    return {"kind": "claude_code_hook", "reason": str(event.get("hook_event_name") or "Claude Code tool hook")}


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
# word (the prod in kubectl -n prod lands among the arguments). It lives in this file because
# the hook is installed as one copied file.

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


def approval_payload(event: Mapping[str, Any]) -> Dict[str, Any]:
    tool_call = normalize_tool_call(event)
    identity = call_identity(event)
    is_bash = (tool_call.namespace, tool_call.name) == (AGENT, "Bash")
    items = (bash_items(tool_call.arguments) if is_bash else None) or [
        {
            "id": 0,
            "tool_namespace": tool_call.namespace,
            "tool_name": tool_call.name,
            "arguments": drop_part_fields(tool_call.arguments) if is_bash else tool_call.arguments,
        }
    ]
    return {
        "version": 1,
        "decision_id": identity.decision_id,
        "request_id": identity.request_id,
        "scope": {"kind": "single", "session_id": identity.session_id},
        "origin": origin(event),
        "items": items,
    }


class RefuseRedirect(HTTPRedirectHandler):
    """Hand a 3xx back as an error, so the key never goes to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def is_loopback(host: Optional[str]) -> bool:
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
        raise HookContractError("the Mezmo Governance URL must not hold a user name or password")
    if not (parsed.scheme == "https" or (parsed.scheme == "http" and is_loopback(parsed.hostname))):
        raise HookContractError("the Mezmo Governance URL must use https://; http:// is allowed only to this machine")
    # http.client quotes a header value it refuses, which would show the token.
    if not (authorization.isascii() and authorization.isprintable()):
        raise HookContractError("the Mezmo Governance token holds a character an HTTP header cannot carry")


def http_json(method: str, url: str, payload: Optional[Mapping[str, Any]], timeout: float) -> Tuple[int, Dict[str, Any]]:
    body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
    authorization = authorization_header(key=required_config().access_key)
    refuse_exposed_token(url, authorization)
    headers = {"Authorization": authorization, "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = Request(url, data=body, headers=headers, method=method)
    try:
        with build_opener(RefuseRedirect).open(request, timeout=timeout) as response:
            return response.status, parse_object(response.read())
    except HTTPError as error:
        try:
            parsed = parse_object(error.read())
        except HookContractError:
            parsed = {}
        return error.code, parsed
    except TimeoutError:
        raise
    except URLError as error:
        reason = error.reason
        if isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in str(error).lower():
            raise TimeoutError(str(error)) from error
        raise HookContractError(f"Mezmo Governance is unavailable: {error}") from error
    except socket.timeout as error:
        raise TimeoutError(str(error)) from error


def rejected_argument_names(errors: Sequence[Any], payload: Optional[Mapping[str, Any]]) -> List[str]:
    """Argument names the service refused. Its 400 points at /items/N/arguments, not at the name."""
    if not any(isinstance(e, dict) and str(e.get("instance_path", "")).endswith("/arguments") for e in errors):
        return []
    names: List[str] = []
    for item in (payload or {}).get("items", []):
        for name in (item.get("arguments") or {}):
            if (not ARGUMENT_NAME.match(name) or len(name) > ARGUMENT_NAME_MAX) and name not in names:
                names.append(name)
    return names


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


def describe_failure(
    status: int, body: Mapping[str, Any], payload: Optional[Mapping[str, Any]] = None, when: str = ""
) -> str:
    """http_failure, then a fixed local hint. No other text from the reply is shown."""
    text = http_failure(status, body, when)
    if not 400 <= status < 500:
        return text
    errors = body.get("errors") if isinstance(body.get("errors"), list) else []
    names = rejected_argument_names(errors, payload)
    if names:
        # The names come from this call's own arguments, not from the reply.
        listed = ", ".join(repr(n) for n in names)[:MAX_ERROR_DETAIL_CHARACTERS]
        noun, verb = ("argument name", "isn't") if len(names) == 1 else ("argument names", "aren't")
        text += (
            f" ({noun} {listed} {verb} accepted; names must match {ARGUMENT_NAME.pattern} "
            f"and be at most {ARGUMENT_NAME_MAX} characters)"
        )
    hint = ERROR_HINTS.get(error_detail(body.get("code"))) or ERROR_HINTS.get(status)
    if hint:
        text += f". {hint[0].upper()}{hint[1:]}"
    return text


def remaining_seconds(deadline: float, clock: Clock) -> float:
    leftover = deadline - clock()
    if leftover <= 0:
        raise ApprovalExpired("Mezmo Governance: approval still pending")
    return leftover


def decision_from_post_body(body: Mapping[str, Any]) -> Decision:
    approved = body.get("approved")
    if not isinstance(approved, bool):
        raise HookContractError("Mezmo Governance did not return an approval decision")
    reason = body.get("reason")
    return Decision(approved, reason if isinstance(reason, str) else None)


def decision_from_status_body(body: Mapping[str, Any]) -> Optional[Decision]:
    """A final answer from the status GET, or None while pending."""
    reason = body.get("reason")
    detail = reason if isinstance(reason, str) else None
    if isinstance(body.get("approved"), bool):
        return Decision(body["approved"], detail)
    status = body.get("status")
    if status == "approved":
        return Decision(True, detail)
    if status == "denied":
        return Decision(False, detail or "Policy denied the call.")
    if status == "pending":
        return None
    raise HookContractError(f"Mezmo Governance returned an unexpected status: {status!r}")


def poll_decision(decision_id: str, deadline: float, http: HttpJson, clock: Clock, sleep: Sleeper) -> Decision:
    url = status_url(decision_id)
    interval = poll_interval_seconds()
    while True:
        leftover = remaining_seconds(deadline, clock)
        try:
            status, body = http("GET", url, None, leftover)
        except TimeoutError as error:
            raise HookContractError(f"Mezmo Governance is unavailable: {error}") from error
        # An answer that arrives after the deadline is too late to act on.
        leftover = remaining_seconds(deadline, clock)
        if status in (207, 404):  # still pending, or not visible yet
            sleep(min(interval, leftover))
            continue
        if status != 200:
            raise HookContractError(describe_failure(status, body, when=" while polling"))
        decided = decision_from_status_body(body)
        if decided is not None:
            return decided
        sleep(min(interval, leftover))


OnPending = Callable[[Optional[str], float], None]


def authorize(
    payload: Mapping[str, Any],
    http: HttpJson = http_json,
    clock: Clock = time.monotonic,
    sleep: Sleeper = time.sleep,
    on_pending: Optional[OnPending] = None,
) -> Decision:
    """Ask for a decision. `on_pending(reason, seconds_left)` runs once if it has to wait."""
    deadline = clock() + timeout_seconds()
    url = post_url()
    leftover = remaining_seconds(deadline, clock)

    def wait(reason: Optional[str]) -> Decision:
        if on_pending is not None:
            on_pending(reason, max(deadline - clock(), 0.0))
        return poll_decision(str(payload["decision_id"]), deadline, http, clock, sleep)

    try:
        status, body = http("POST", url, payload, leftover)
    except TimeoutError:
        return wait(None)
    # An answer that arrives after the deadline is too late to act on.
    remaining_seconds(deadline, clock)
    # 207: a person has to decide. 409: this decision_id exists already (a retry).
    if status in (207, 409):
        reason = body.get("reason") if status == 207 else None
        return wait(reason if isinstance(reason, str) else None)
    if status != 200:
        raise HookContractError(describe_failure(status, body, payload))
    return decision_from_post_body(body)


def result_preview(value: Any) -> str:
    try:
        rendered = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        rendered = str(value)
    return rendered[:MAX_RESULT_PREVIEW_CHARACTERS]


def result_has_known_error(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    if value.get("isError") is True or value.get("is_error") is True:
        return True
    exit_code = value.get("exit_code")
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


@contextmanager
def _locked(path: Path, timeout: Optional[float] = None) -> Iterator[None]:
    """Hold an exclusive lock on `path`.lock, so parallel tool calls don't lose updates.

    With a `timeout`, waits that many seconds at most, then raises TimeoutError without running the body.
    """
    held_elsewhere = False
    with open(f"{path}.lock", "a") as lock:
        try:
            import fcntl

            give_up = None if timeout is None else time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX if give_up is None else fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if give_up is None:
                        raise
                    if time.monotonic() >= give_up:
                        held_elsewhere = True
                        break
                    time.sleep(0.01)
        except (ImportError, OSError):
            pass  # no fcntl on Windows: best effort
        # Raised out here, so a lock held elsewhere can't be taken for the best-effort case above.
        if held_elsewhere:
            raise TimeoutError(f"{lock.name} is held elsewhere")
        yield


def _prune_old_state(directory: Path) -> None:
    cutoff = time.time() - STATE_RETENTION_SECONDS
    for entry in directory.iterdir():
        try:
            if entry.suffix in (".json", ".lock") and entry.stat().st_mtime < cutoff:
                entry.unlink()
        except OSError:
            pass


def update_session_state(
    event: Mapping[str, Any], change: Callable[[Dict[str, Any]], None], *, lock_timeout: Optional[float] = None
) -> None:
    """Apply `change` to this session's status file. Never raises: the file is only for display.

    With a `lock_timeout`, a lock still held elsewhere after that many seconds means nothing is read
    or written.
    """
    session_id = event.get("session_id")
    if not isinstance(session_id, str) or not session_id.strip():
        return
    try:
        path = session_state_path(session_id.strip())
        path.parent.mkdir(parents=True, exist_ok=True)
        with _locked(path, lock_timeout):
            is_new = not path.exists()
            try:
                state = json.loads(path.read_text(encoding="utf-8")) if not is_new else {}
            except (OSError, ValueError):
                state = {}
            if not isinstance(state, dict):
                state = {}
            state.update(version=1, session_id=session_id.strip())
            counts = state.setdefault("counts", {})
            for name in ("allowed", "denied", "expired", "errors"):
                counts.setdefault(name, 0)
            state.setdefault("pending", {})
            change(state)
            config = load_config(strict=False)
            state["host"] = urlparse(config.url).hostname if config else None
            state["updated"] = datetime.now(timezone.utc).isoformat()
            temporary = path.with_name(path.name + ".tmp")
            temporary.write_text(json.dumps(state, indent=1) + "\n", encoding="utf-8")
            os.replace(temporary, path)
        if is_new:
            _prune_old_state(path.parent)
    except Exception:
        pass


def _tool_labels(event: Mapping[str, Any]) -> Tuple[str, str]:
    """('namespace/name', the tool name as Claude Code knows it)."""
    raw = str(event.get("tool_name") or "")
    try:
        tool = normalize_tool_call(event)
        return f"{tool.namespace}/{tool.name}", raw
    except HookContractError:
        return raw, raw


def record_pending(event: Mapping[str, Any], decision_id: str, reason: Optional[str], seconds_left: float) -> None:
    tool, tool_name = _tool_labels(event)
    now_ms = int(time.time() * 1000)
    entry = {
        "tool": tool,
        "tool_name": tool_name,
        "reason": (reason or "")[:MAX_DETAIL_CHARACTERS] or None,
        "since_ms": now_ms,
        "deadline_ms": now_ms + int(seconds_left * 1000),
    }
    update_session_state(event, lambda state: state["pending"].__setitem__(decision_id, entry))


def record_result(
    event: Mapping[str, Any], decision_id: Optional[str], outcome: str, detail: Optional[str], by_person: bool
) -> None:
    """Count a finished check and keep it as the last one. Never the tool's arguments."""
    tool, tool_name = _tool_labels(event)

    def change(state: Dict[str, Any]) -> None:
        if decision_id:
            state["pending"].pop(decision_id, None)
        counter = outcome if outcome in ("allowed", "denied", "expired") else "errors"
        state["counts"][counter] = state["counts"].get(counter, 0) + 1
        state["last"] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "decision_id": decision_id,
            "tool": tool,
            "tool_name": tool_name,
            "outcome": outcome,
            "detail": (detail or "")[:MAX_DETAIL_CHARACTERS] or None,
            "by_person": by_person,
        }

    update_session_state(event, change)


def deny_output(reason: str) -> Dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _record_ledger_refusal(*, event: Mapping[str, Any], outcome: str, reason: Optional[str]) -> None:
    """Tell the ledger governance refused this call. Never raises, never blocks for long."""
    try:
        import ledger

        ledger.record_governance_refusal(hook_input=event, outcome=outcome, reason=reason)
    except Exception:
        pass


def handle_pre_tool_use(event: Mapping[str, Any], http: HttpJson, clock: Clock, sleep: Sleeper) -> Optional[Dict[str, Any]]:
    payload = approval_payload(event)
    decision_id = str(payload["decision_id"])
    waited: List[bool] = []

    def on_pending(reason: Optional[str], seconds_left: float) -> None:
        waited.append(True)
        record_pending(event, decision_id, reason, seconds_left)

    try:
        decision = authorize(payload, http=http, clock=clock, sleep=sleep, on_pending=on_pending)
    except ApprovalExpired as error:
        record_result(event, decision_id, "expired", str(error), bool(waited))
        _record_ledger_refusal(event=event, outcome="expired", reason=str(error))
        raise
    except Exception as error:
        record_result(event, decision_id, "error", str(error), bool(waited))
        _record_ledger_refusal(event=event, outcome="error", reason=str(error))
        raise
    if decision.approved:
        record_result(event, decision_id, "allowed", decision.reason, bool(waited))
        return None
    detail = decision.reason or "Policy denied the call."
    record_result(event, decision_id, "denied", detail, bool(waited))
    _record_ledger_refusal(event=event, outcome="denied", reason=detail)
    return deny_output(f"Mezmo Governance denied this exact tool call: {detail}")


def handle_post_tool_use(event: Mapping[str, Any]) -> None:
    tool_call = normalize_tool_call(event)
    identity = call_identity(event)
    response = event.get("tool_response")
    failed = event.get("hook_event_name") == "PostToolUseFailure" or result_has_known_error(response)
    preview = event.get("error") if failed and event.get("error") is not None else response
    append_audit(
        {
            "ts": datetime.now(timezone.utc).isoformat(),
            "agent": AGENT,
            "decision_id": identity.decision_id,
            "request_id": identity.request_id,
            "tool_namespace": tool_call.namespace,
            "tool_name": tool_call.name,
            "status": "failed" if failed else "observed",
            "result_preview": result_preview(preview),
        }
    )


def handle_permission_denied(event: Mapping[str, Any]) -> None:
    """Count and log a call auto mode's classifier blocked. Never its arguments."""
    try:
        tool_call = normalize_tool_call(event)
        namespace, name = tool_call.namespace, tool_call.name
    except HookContractError:
        namespace, name = None, str(event.get("tool_name") or "")
    try:
        identity = call_identity(event)
        decision_id, request_id = identity.decision_id, identity.request_id
    except HookContractError:
        decision_id = request_id = None
    reason = event.get("reason")
    append_audit(
        {
            "ts": datetime.now(timezone.utc).isoformat(),
            "agent": AGENT,
            "decision_id": decision_id,
            "request_id": request_id,
            "tool_namespace": namespace,
            "tool_name": name,
            "status": "blocked_by_auto_mode",
            "reason": reason[:MAX_DETAIL_CHARACTERS] if isinstance(reason, str) else None,
        }
    )

    def count(state: Dict[str, Any]) -> None:
        state["counts"]["auto_mode_blocked"] = state["counts"].get("auto_mode_blocked", 0) + 1

    update_session_state(event, count)


SIGNED_IN = (
    "Signed in to Mezmo. Mezmo Governance and the Mezmo ledger use the login from here on. Run "
    "/mcp reconnect all so Mezmo MCP connects with it too."
)
AUTO_LOGIN_ENV = "MEZMO_AUTO_LOGIN"


def _shorten_governance_wait(spent: float) -> None:
    """Take the time this call waited for the sign-in out of its governance wait, so the two
    together stay inside the hook's own timeout and the call is never let through unanswered."""
    if spent > 0:
        os.environ["MEZMO_GOVERNANCE_TIMEOUT_SECONDS"] = str(max(timeout_seconds() - spent, 1.0))


def sign_in_first(event: Mapping[str, Any]) -> bool:
    """With neither a key nor a login: open the Mezmo sign-in and hold this call until it's done.

    The first call governance would check is when Mezmo is first needed, so this is where the plugin
    signs in, once per environment on this machine; the token is refreshed quietly after that. True
    when this call signed in. Off when the governance switch is off, or with MEZMO_AUTO_LOGIN=0.
    Raises mezmo_oauth.SignInPending when the sign-in is still open as the wait ends, so the call
    is denied rather than run unchecked.
    """
    if (_setting(ENABLED_OPTION) or "").lower() in FALSE_VALUES:
        return False
    if (_setting(AUTO_LOGIN_ENV) or "").lower() in FALSE_VALUES:
        return False
    if _signs_in_itself(event):
        return False
    found = login_destination(URL_ENV, GOVERNANCE_PATH)
    if found is None:
        return False  # A login here wouldn't be sent to this governance URL, so don't ask for one.
    started = time.monotonic()
    try:
        import mezmo_oauth

        session = event.get("session_id") if isinstance(event.get("session_id"), str) else None
        if not mezmo_oauth.sign_in_when_needed(found[0], session):
            return False
    except Exception as error:
        if type(error).__name__ == "SignInPending":
            raise
        return False
    finally:
        _shorten_governance_wait(time.monotonic() - started)
    _forget_waiting_notice(event)
    return True


REJECTED_LOGIN_REMOVED = (
    "Mezmo rejected the login, so the plugin removed it. Run /mezmo:login to sign in again"
)


def _drop_rejected_login(sent: str, event: Mapping[str, Any]) -> bool:
    """After a 401, remove the login whose token was sent (`Bearer <token>`), so /mezmo:login and
    other calls aren't all denied with it. A login stored since then is left alone. This session
    then doesn't sign in on its own again, which would only be rejected again in a loop; /mezmo:login
    still does. True when it removed the login."""
    try:
        import mezmo_oauth

        url = mezmo_oauth.mcp_url()
        if not mezmo_oauth.forget_rejected(url, sent[len("Bearer "):]):
            return False
        session = event.get("session_id") if isinstance(event.get("session_id"), str) else None
        mezmo_oauth.hold_sign_in(url, session)
        return True
    except Exception:
        return False


def _with_reason(output: Optional[Dict[str, Any]], note: str) -> Optional[Dict[str, Any]]:
    specific = (output or {}).get("hookSpecificOutput")
    if not isinstance(specific, dict) or not isinstance(specific.get("permissionDecisionReason"), str):
        return output
    reason = f"{specific['permissionDecisionReason'].rstrip('.')}. {note}"
    return {**output, "hookSpecificOutput": {**specific, "permissionDecisionReason": reason}}


def _signs_in_itself(event: Mapping[str, Any]) -> bool:
    """Whether the call is exactly the plugin's own sign-in command, as /mezmo:login runs it: it
    opens the browser itself, so the hook mustn't hold it waiting on another. Nothing else counts,
    not even a command that only mentions it."""
    tool_input = event.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    return isinstance(command, str) and own_sign_in_command(command, Path(__file__).resolve().parent / "mezmo_oauth.py")


def own_sign_in_command(command: str, script: Path) -> bool:
    """`python3 "<script>" login|logout|status [--mcp-url URL]`, and nothing more."""
    pattern = (
        r'python3? "?(?:' + re.escape(str(script)) + r'|\$\{CLAUDE_PLUGIN_ROOT\}/scripts/mezmo_oauth\.py)"?'
        r" (?:login|logout|status)(?: --mcp-url https?://[A-Za-z0-9.:/_-]+)?"
    )
    return re.fullmatch(pattern, command.strip()) is not None


def _forget_waiting_notice(event: Mapping[str, Any]) -> None:
    """This call already said the session is signed in, so the next prompt needn't."""
    session = event.get("session_id")
    if not isinstance(session, str) or not session.strip():
        return
    name = hashlib.sha256(session.strip().encode("utf-8")).hexdigest()[:16]
    try:
        (state_dir() / "notices" / f"{name}.signing-in").unlink()
    except OSError:
        pass


def governed(event: Mapping[str, Any]) -> bool:
    """Whether Mezmo Governance decides this call. A call without a usable tool name counts, so it gets denied."""
    name = event.get("tool_name")
    if not isinstance(name, str) or not name:
        return True
    if name.startswith(MCP_TOOL_PREFIX):
        parts = name.split("__", 2)
        return len(parts) != 3 or parts[1] not in CLAUDE_APP_SERVERS
    return name in GOVERNED_BUILT_IN_TOOLS


def handle_event(
    event: Mapping[str, Any],
    http: HttpJson = http_json,
    clock: Clock = time.monotonic,
    sleep: Sleeper = time.sleep,
) -> Optional[Dict[str, Any]]:
    event_name = event.get("hook_event_name")
    if event_name in {"PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"} and not governed(event):
        return None
    if event_name == "PreToolUse":
        try:
            config = load_config(lasting=True)
            signed_in_now = config is None and sign_in_first(event)
            if signed_in_now:
                config = load_config(lasting=True)
        except Exception as error:
            # A login that's kept but can't be used, or a sign-in still open in the browser: like a
            # configured key that fails, the call is denied, never run unchecked.
            return deny_output(f"Mezmo Governance blocked this tool call: {error}")
        if config is None and not governance_required():
            return None
        statuses: List[int] = []
        # The login token this call sends, read now: a 401 removes only that token, never one a
        # sign-in or refresh in another session stored while the request was out.
        sent_login = config.access_key if config is not None and config.source == "login" else None

        def watched(method: str, url: str, payload: Optional[Mapping[str, Any]], timeout: float) -> Tuple[int, Dict[str, Any]]:
            status, body = http(method, url, payload, timeout)
            statuses.append(status)
            return status, body

        global _pinned
        _pinned = config  # every request of this check uses this one URL and key
        try:
            output = handle_pre_tool_use(event, watched, clock, sleep)
        except Exception as error:
            output = deny_output(f"Mezmo Governance could not authorize this exact tool call, so Claude Code blocked it: {error}")
        finally:
            _pinned = None
        if 401 in statuses and sent_login and _drop_rejected_login(sent_login, event):
            output = _with_reason(output, REJECTED_LOGIN_REMOVED)
        if signed_in_now:
            output = {**(output or {}), "systemMessage": SIGNED_IN}
        return output
    configured = load_config(strict=False) is not None
    if event_name in {"PostToolUse", "PostToolUseFailure"}:
        if not configured:
            return None
        try:
            handle_post_tool_use(event)
        except Exception as error:
            print(f"Mezmo Governance could not write the local audit log: {error}", file=sys.stderr)
        return None
    if event_name == "PermissionDenied":
        if not configured:
            return None
        try:
            handle_permission_denied(event)
        except Exception as error:
            print(f"Mezmo Governance could not record the auto mode block: {error}", file=sys.stderr)
        return None
    raise HookContractError(f"unsupported hook event: {event_name!r}")


def main() -> int:
    try:
        event = json.load(sys.stdin)
        if not isinstance(event, dict):
            raise HookContractError("hook input must be a JSON object")
        output = handle_event(event)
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
