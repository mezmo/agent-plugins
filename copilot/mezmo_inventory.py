#!/usr/bin/env python3
"""Tell Mezmo Governance which MCP servers an agent has and which tools they list: its AgBOM.

    python3 mezmo_inventory.py cursor            # a session-start hook: returns at once, syncs in the background
    python3 mezmo_inventory.py cursor --now      # sync every server, stdio ones too, and print what happened
    python3 mezmo_inventory.py --migrate 0       # move the database to a version, down or up; the next sync moves it up

sync() is the call for code that already knows its servers. A server's tools come from the caller when it holds the
listing, else from asking the server itself when it is a Streamable HTTP one, else they are left out and only the
configuration is reported. A stdio server is started, asked and stopped: by "--now", and by a session for one it has
no current tools of. No other command a configuration names is ever run. Mezmo is never sent a header, a key, an
environment value, a command's arguments, or a URL's user name or query.

What a sync finds is kept in a SQLite database, ~/.mezmo/inventory/inventory.db. It says which servers changed and have
to be sent, which are due to be read again, and, for the authorize calls, which server a tool belongs to and the digest
of its definition: host_call_fields() reads it in a hook, and an app's calls use call_fields() from memory. It can be
deleted at any time: the next sync reads and sends everything again.

Nothing here reaches the agent: every failure ends as an outcome that is returned, and as send_error in the database.

The file is the same, byte for byte, in every Python adapter: change every copy together. It runs on Python 3.9 with
the standard library alone.
"""

from __future__ import annotations

import getpass
import hashlib
import ipaddress
import json
import math
import os
import queue
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import uuid
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, NamedTuple, Optional, Sequence, Tuple, Union
from urllib.error import HTTPError
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

AGBOM_VERSION = "0.1.0"
IDENTITY_SPEC = 1
CLIENT_VERSION = "1.0.0"
AUTHORIZE_PATH = "/governance/workflow/authorize"
AGENT_PATH = "/v3/governance/agent"

# What Mezmo takes in one request.
MAX_TOOLS = 1000
MAX_NAME = 512
MAX_VERSION = 255
MAX_URL = 2048
MAX_DESCRIPTION = 8192
MAX_BODY = 1_000_000

RESEND_SECONDS = 24 * 60 * 60
# How old a server's tools can be before a sync reads them again. A remote server can change them at any time; a stdio one
# costs a start.
STALE_SECONDS = 60 * 60
STDIO_STALE_SECONDS = 24 * 60 * 60
# As long as Mezmo keeps a server no one reports.
FORGET_SECONDS = 30 * 24 * 60 * 60
WRITE_SECONDS = 5.0
# A tool call waits for the database at most this long.
READ_SECONDS = 0.2
MEZMO_SECONDS = 15.0
SERVER_SECONDS = 10.0
# The background process ends itself after this, whatever it is waiting for.
RUN_SECONDS = 240.0
SERVERS_AT_ONCE = 16
# Starting a stdio server can mean downloading it first. The whole of it stays under the two minutes a host gives a
# command.
STDIO_SECONDS = 30.0
HELPER_SECONDS = 10.0  # A headers command, as long as Claude Code gives one.
STDIO_TOTAL_SECONDS = 90.0
STDIO_AT_ONCE = 8
STOP_SECONDS = 2.0
# How long a session's sync leaves the agent to start its own copy of a stdio server, so that one gets the port or lock
# only one of them can have.
HEAD_START_SECONDS = 60.0
MAX_REPLY = 10 * 1024 * 1024
MAX_PAGES = 50

Server = Dict[str, Any]
Http = Callable[[str, str, Mapping[str, Any], str], Tuple[int, Dict[str, Any]]]
Servers = Union[Iterable[Server], Callable[[], Iterable[Server]]]


class InventoryError(ValueError):
    """Why something can't be read or sent. The text never holds a key or a header."""


# --- digests: RFC 8785 JSON, then SHA-256 ----------------------------------------------------------


def _number(value: Any) -> str:
    """A number as JavaScript prints it, which is what RFC 8785 asks for. Integers past 2^53 become doubles."""
    try:
        number = float(value)
    except OverflowError:
        raise InventoryError("a number is too large for JSON") from None
    if not math.isfinite(number):
        raise InventoryError("a number is not finite")
    if number == 0:
        return "0"
    sign = "-" if number < 0 else ""
    mantissa, _, exponent = repr(abs(number)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    fraction = "" if fraction == "0" else fraction
    digits = (whole + fraction).lstrip("0")
    # The value is 0.<digits> times ten to the power point.
    point = len(whole) + int(exponent or 0) - (len(whole + fraction) - len(digits))
    digits = digits.rstrip("0")
    if len(digits) <= point <= 21:
        return sign + digits + "0" * (point - len(digits))
    if 0 < point <= 21:
        return f"{sign}{digits[:point]}.{digits[point:]}"
    if -6 < point <= 0:
        return f"{sign}0.{'0' * -point}{digits}"
    power = point - 1
    body = digits[0] + (f".{digits[1:]}" if len(digits) > 1 else "")
    return f"{sign}{body}e{'+' if power > 0 else '-'}{abs(power)}"


def _utf16(text: str) -> bytes:
    try:
        return text.encode("utf-16-be")
    except UnicodeEncodeError:
        raise InventoryError("text holds half of a surrogate pair") from None


def _text(value: str) -> str:
    _utf16(value)
    return json.dumps(value, ensure_ascii=False)


def canonical(value: Any) -> str:
    """value as RFC 8785 canonical JSON. Raises InventoryError for what JSON can't carry."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _text(value)
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise InventoryError("an object key is not text")
        return "{" + ",".join(f"{_text(key)}:{canonical(value[key])}" for key in sorted(value, key=_utf16)) + "}"
    raise InventoryError(f"{type(value).__name__} is not JSON")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


DEFINITION_FIELDS = (
    ("title", "title"),
    ("description", "description"),
    ("input_schema", "inputSchema"),
    ("output_schema", "outputSchema"),
    ("annotations", "annotations"),
)


def tool_definition(tool: Mapping[str, Any]) -> Dict[str, Any]:
    """What an MCP tool's digest covers: its definition as the server sent it, without its name."""
    return {ours: tool[theirs] for ours, theirs in DEFINITION_FIELDS if tool.get(theirs) is not None}


def normalized_tool_name(name: str) -> str:
    """The name Mezmo knows an MCP tool by, the same for every agent: Aura's rule. A character that is not a letter, a
    digit, "_" or "-" becomes "_", then "_" goes from both ends, "tool_" goes before nothing or a digit, and 64 bytes
    are kept. str.isalnum lacks some of what Unicode calls alphabetic, such as vowel signs, so those become "_" here."""
    kept = "".join(letter if letter.isalnum() or letter in "_-" else "_" for letter in name).strip("_")
    if not kept or kept[0] in "0123456789":
        kept = f"tool_{kept}"
    return kept.encode("utf-8")[:64].decode("utf-8", "ignore")


def listing_digest(tools: Iterable[Tuple[str, str]]) -> str:
    """The digest of a server's whole listing, from each tool's normalized name and its digest."""
    return digest(sorted(([name, value] for name, value in tools), key=lambda pair: (_utf16(pair[0]), pair[1])))


def _wrapped(value: str) -> Dict[str, str]:
    return {"algorithm": "sha-256", "value": value}


class Listing(NamedTuple):
    """What a server listed, by its own tool names. Two of them can share one normalized name."""

    digests: Dict[str, str]
    definitions: Dict[str, Dict[str, Any]]


def read_listing(tools: Any) -> Optional[Listing]:
    """The digests of the tools a server listed, or None when the listing can't be reported whole. A listing is one
    fact: leaving out a tool Mezmo can't take would report a listing the server never gave."""
    if not isinstance(tools, (list, tuple)) or len(tools) > MAX_TOOLS:
        return None
    digests: Dict[str, str] = {}
    definitions: Dict[str, Dict[str, Any]] = {}
    try:
        for tool in tools:
            name = tool.get("name") if isinstance(tool, Mapping) else None
            if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME or name in digests:
                return None
            canonical(name)  # Raises for a name that JSON text can't hold.
            definitions[name] = tool_definition(tool)
            digests[name] = digest(definitions[name])
    except (InventoryError, RecursionError):
        return None
    return Listing(digests, definitions)


# --- what a configuration may say about a server (ADR-101) -----------------------------------------

REMOTE = re.compile(r"[Hh][Tt][Tt][Pp][Ss]?://([^/?#]*)([^?#]*)")
UNPRINTABLE = re.compile(r"[\x00-\x20\x7f\\]")
KEY_CHAR = "[A-Za-z0-9_=+-]"
# A hex key or digest, a base64 SHA-256 or longer, or 24 characters with both cases and a digit, as in a JWT.
SECRET = re.compile("[0-9A-Fa-f]{32,}|[A-Za-z0-9+/]{43}="
                    f"|(?<!{KEY_CHAR})(?={KEY_CHAR}*[a-z])(?={KEY_CHAR}*[A-Z])(?={KEY_CHAR}*[0-9]){KEY_CHAR}{{24,}}")
BLANKS = "".join(map(chr, range(0x21)))


def looks_secret(segment: str) -> bool:
    return bool(SECRET.search(unquote(segment)))


def redact_url(url: Any, secrets: Iterable[str] = ()) -> Optional[str]:
    """url without its user name, password, query and fragment, and with a path segment that holds what looks like a
    credential, or one of secrets, replaced by *. None when it is not a URL Mezmo can take."""
    if not isinstance(url, str):
        return None
    url = url.strip(BLANKS)
    found = REMOTE.match(url)
    if UNPRINTABLE.search(url) or not found:
        return None
    host = found.group(1).rpartition("@")[2]
    known = [secret for secret in secrets if secret]
    path = "/".join("*" if looks_secret(part) or any(secret in part for secret in known) else part
                    for part in found.group(2).split("/"))
    redacted = f"{url[:url.index('://')]}://{host}{path}"
    return redacted if host and len(redacted) <= MAX_URL else None


NPM_NAME = r"(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*"
PACKAGE_SHAPES = {
    "npm": re.compile(rf"(?:{NPM_NAME}@npm:)?{NPM_NAME}(?:@[A-Za-z0-9._+~^<>=|*-]+)?", re.IGNORECASE),
    "pypi": re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9._,-]+\])?"
                       r"(?:(?:@|[=<>!~]=?=?)[A-Za-z0-9._+!*-]+)?"),
    "nuget": re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*(?:@[A-Za-z0-9._+*-]+)?"),
    "oci": re.compile(r"(?:[a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9]+(?:[._/-]+[a-z0-9]+)*"
                      r"(?::[A-Za-z0-9_][A-Za-z0-9._-]*)?(?:@sha256:[a-f0-9]{64})?"),
}

VERSION_SHAPE = re.compile(r"[A-Za-z0-9._+*\[\](),-]{1,255}")


class Launcher(NamedTuple):
    type: str
    package: Tuple[str, ...] = ()
    version: Tuple[str, ...] = ()
    registry: Tuple[str, ...] = ()
    value: Tuple[str, ...] = ()
    boolean: Tuple[str, ...] = ()
    registry_env: Tuple[str, ...] = ()
    options_after: bool = False


NPX = Launcher(
    "npm", package=("-p", "--package"), registry=("--registry",), value=("--cache", "--prefix", "--loglevel"),
    boolean=("-y", "--yes", "-q", "--quiet", "--silent", "--prefer-offline", "--prefer-online", "--offline"),
    registry_env=("npm_config_registry", "NPM_CONFIG_REGISTRY"),
)
UVX = Launcher(
    "pypi", package=("--from",),
    registry=("--index", "--index-url", "-i", "--default-index", "--extra-index-url", "-f", "--find-links"),
    value=("-p", "--python", "--with", "--directory", "--project", "--cache-dir", "--prerelease", "--resolution"),
    boolean=("-q", "--quiet", "-v", "--verbose", "-n", "--no-cache", "--isolated", "--refresh", "--offline",
             "--native-tls", "--no-progress", "--no-config", "--no-index"),
    registry_env=("UV_INDEX", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS"),
)
BUNX = Launcher("npm", package=("-p", "--package"), registry=("--registry",),
                boolean=("--bun", "--no-install", "--silent", "--verbose"),
                registry_env=(*NPX.registry_env, "BUN_CONFIG_REGISTRY"))
PNPM = Launcher("npm", package=("--package",), registry=("--registry",),
                boolean=("-s", "--silent", "-c", "--shell-mode"), registry_env=NPX.registry_env)
DNX = Launcher(
    "nuget", version=("--version",), registry=("--source", "-s", "--add-source", "--configfile"),
    value=("--verbosity", "-v", "--framework"),
    boolean=("-y", "--yes", "--prerelease", "--interactive", "--allow-roll-forward", "--no-http-cache",
             "--ignore-failed-sources", "--disable-parallel"),
    options_after=True,
)
DOCKER = Launcher(
    "oci",
    value=("-e", "--env", "--env-file", "-p", "--publish", "-v", "--volume", "--mount", "--name", "--network", "--net",
           "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform", "--pull", "-l", "--label", "-m", "--memory",
           "--cpus", "--add-host", "-h", "--hostname", "--cap-add", "--cap-drop", "--security-opt", "--tmpfs", "--gpus",
           "--restart", "--ulimit", "--shm-size", "--pids-limit", "--log-driver", "--log-opt", "--dns"),
    boolean=("-i", "--interactive", "-t", "--tty", "--rm", "--init", "--read-only", "--privileged", "-q", "--quiet"),
)
LAUNCHERS: Dict[Tuple[str, ...], Launcher] = {
    ("npx",): NPX,
    ("bunx",): BUNX,
    ("bun", "x"): BUNX,
    ("pnpm", "dlx"): PNPM,
    ("pnpx",): PNPM,
    ("yarn", "dlx"): Launcher("npm", package=("-p", "--package"), boolean=("-q", "--quiet"),
                              registry_env=("YARN_NPM_REGISTRY_SERVER",)),
    ("uvx",): UVX,
    ("uv", "tool", "run"): UVX,
    ("pipx", "run"): Launcher(
        "pypi", package=("--spec",), registry=("--index-url", "-i", "--pip-args"), value=("--python",),
        boolean=("--no-cache", "-q", "--quiet", "-v", "--verbose", "--system-site-packages"),
        registry_env=("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"),
    ),
    ("dnx",): DNX,
    ("dotnet", "dnx"): DNX,
    ("docker", "run"): DOCKER,
    ("podman", "run"): DOCKER,
}


SHELLS = ("sh", "bash", "dash", "zsh")
SHELL_COMMAND = re.compile(r"-[a-z]*c")
SHELL_SYNTAX = re.compile(r"[;&|<>()$`]")
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


def _program(command: str) -> str:
    return re.sub(r"\.(?:exe|cmd|bat)$", "", re.split(r"[/\\]", command.strip())[-1].lower())


def unwrapped(command: str, args: Any = (), env: Any = None) -> Tuple[str, List[str], Dict[str, Any]]:
    """The command that `env`, `cmd /c` or a shell's `-c` runs, with its arguments and the variables set for it. A
    command that is none of those is returned as it is."""
    words = [command, *(word for word in args if isinstance(word, str))] if isinstance(args, (list, tuple)) else [command]
    variables = dict(env) if isinstance(env, Mapping) else {}
    while words:
        program = _program(words[0])
        if program == "env":
            words = words[1:]
        elif program == "cmd" and len(words) > 1 and words[1].lower() == "/c":
            words = words[2:]
        elif program in SHELLS:
            at = 1
            while at < len(words) and words[at].startswith("-") and not SHELL_COMMAND.fullmatch(words[at]):
                at += 1
            if at + 1 >= len(words) or not SHELL_COMMAND.fullmatch(words[at]) or re.search(r"[\r\n]", words[at + 1].strip()):
                break
            try:
                words = shlex.split(words[at + 1])
            except ValueError:
                break
        else:
            break
        while words and (words[0] == "exec" or ASSIGNMENT.match(words[0])):
            name, _, value = words.pop(0).partition("=")
            variables[name] = value
    return (words[0], words[1:], variables) if words else ("", [], variables)


def read_launch(command: Any, args: Any = (), env: Any = None) -> Optional[Dict[str, str]]:
    """What a stdio server's command says about the package it runs: the program's name alone, unless every word up to
    the package is one the launcher's grammar knows. The arguments themselves are never returned."""
    if not isinstance(command, str) or not command.strip():
        return None
    executable = _program(command)
    # A command holding its own arguments is one program name to the host, and could hold a key.
    if not executable or len(executable) > MAX_NAME or re.search(r"\s", executable):
        return None
    inner, words, variables = unwrapped(command, args, env)
    program = _program(inner)
    for prefix, launcher in LAUNCHERS.items():
        if (program, *words[:len(prefix) - 1]) == prefix:
            found = _read_package(launcher, words[len(prefix) - 1:], variables)
            # What a wrapper runs can end in the shell's own syntax: `npx pkg@1; other`.
            if found and (program == executable or not SHELL_SYNTAX.search(found["package"])):
                return {"executable": program, **found}
    return {"executable": executable}


def _read_package(launcher: Launcher, words: Sequence[str], env: Mapping[str, Any]) -> Dict[str, str]:
    package: Optional[str] = None
    version: Optional[str] = None
    custom = any(env.get(name) for name in launcher.registry_env)
    named = False
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == "--":
            if package is None and index < len(words):
                package = words[index]
            break
        if not word.startswith("-") or word == "-":
            if package is None:
                package = word
                if not launcher.options_after:
                    break
                continue
            if named:
                break  # The package came from an option, so this is the program it runs.
            return {}
        option, equals, value = word.partition("=")
        if option in launcher.boolean and not equals:
            continue
        if re.fullmatch(r"-[A-Za-z]{2,}", word) and all(f"-{letter}" in launcher.boolean for letter in word[1:]):
            continue
        if option not in launcher.package + launcher.version + launcher.registry + launcher.value:
            return {}
        if not equals:
            if index >= len(words):
                return {}
            value = words[index]
            index += 1
        if option in launcher.package:
            if package is not None:
                return {}
            package, named = value, True
        elif option in launcher.version:
            version = value
        elif option in launcher.registry:
            custom = True
    if package is None or len(package) > MAX_NAME or not PACKAGE_SHAPES[launcher.type].fullmatch(package):
        return {}
    found = {"type": launcher.type, "package": package}
    if version is not None:
        if not VERSION_SHAPE.fullmatch(version):
            return {}
        found["version"] = version
    if custom:
        found["registry"] = "custom"
    return found



def installed_version(launch: Mapping[str, str], command: Any, args: Any = (), env: Any = None) -> Optional[str]:
    """The version of its package npx last ran, which is the real one behind `pkg@latest` or no version at all. npx
    keeps each spec it was given in a folder of its cache named by the spec's hash. Nothing is started or looked up."""
    package = launch.get("package")
    if launch.get("executable") != "npx" or not package:
        return None
    _, words, own = unwrapped(command, args, env)
    if any(word.partition("=")[0] in ("--cache", "--prefix") for word in words):
        return None  # Another cache than the one read here.
    cache = next((str(place[key]) for place in (own, os.environ) for key in ("npm_config_cache", "NPM_CONFIG_CACHE")
                  if place.get(key)), None)
    if cache is None:
        local = os.environ.get("LOCALAPPDATA") if os.name == "nt" else None
        cache = os.path.join(local, "npm-cache") if local else os.path.join(os.path.expanduser("~"), ".npm")
    name = re.sub(r"(?<=.)@.*$", "", package)
    folder = hashlib.sha512(package.encode()).hexdigest()[:16]
    version = _load_json(Path(cache, "_npx", folder, "node_modules", name, "package.json")).get("version")
    return version if isinstance(version, str) and VERSION_SHAPE.fullmatch(version) else None


# --- asking a Streamable HTTP server for its tools ------------------------------------------------

LEGACY_PROTOCOL = "2025-06-18"
# The revision with no handshake: a server that refuses initialize may speak only this one.
STATELESS_PROTOCOL = "2026-07-28"
CLIENT_INFO = {"name": "mezmo-inventory", "version": CLIENT_VERSION}


class Refused(InventoryError):
    def __init__(self, status: int, oauth: bool = False) -> None:
        super().__init__(f"HTTP {status}")
        self.status = status
        self.oauth = oauth


class RpcError(InventoryError):
    pass


class RefuseRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _origin(url: str) -> Tuple[str, Optional[str], Optional[int]]:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or {"http": 80, "https": 443}.get(parts.scheme)


def _parse(text: Any) -> Any:
    def refuse(word: str) -> None:
        raise ValueError(f"{word} is not JSON")

    return json.loads(text, parse_constant=refuse)


class Session:
    """One short conversation with an MCP server. It only ever lists tools."""

    def request(self, method: str, params: Mapping[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError

    def notify(self, method: str) -> None:
        raise NotImplementedError

    def speak(self, protocol: str) -> None:
        """Called with the protocol version the server chose."""

    def tools(self, extra: Mapping[str, Any]) -> Tuple[List[Any], Dict[str, Any]]:
        listed: List[Any] = []
        first: Dict[str, Any] = {}
        cursor: Optional[str] = None
        for _ in range(MAX_PAGES):
            page = self.request("tools/list", {**extra, **({"cursor": cursor} if cursor else {})})
            first = first or page
            if not isinstance(page.get("tools"), list):
                raise InventoryError("the reply lists no tools")
            listed += page.get("tools")
            following = page.get("nextCursor")
            if not following:
                return listed, first
            if not isinstance(following, str) or following == cursor or len(listed) > MAX_TOOLS:
                break
            cursor = following
        raise InventoryError("the listing does not end")


def _result(message: Mapping[str, Any]) -> Dict[str, Any]:
    if isinstance(message.get("error"), Mapping):
        raise RpcError("the server answered with an error")
    result = message.get("result")
    if not isinstance(result, dict):
        raise InventoryError("the reply has no result")
    return result


class McpSession(Session):
    """A Session with a Streamable HTTP server."""

    def __init__(self, url: str, headers: Mapping[str, str], seconds: float) -> None:
        parts = urlsplit(url)
        if parts.username is not None:
            # urllib takes no user name in a URL, and the host decides what it means: don't guess.
            raise InventoryError("the URL holds a user name")
        for name, value in headers.items():
            if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) or re.search(r"[\r\n\0]", value):
                raise InventoryError("a header can't be sent")
        self.url = url
        self.headers = dict(headers)
        self.deadline = time.monotonic() + seconds
        self.next_id = 0

    def _left(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the server took too long")
        return left

    def _open(self, method: str, body: Optional[bytes]) -> Any:
        for _ in range(4):
            request = Request(self.url, data=body, method=method, headers={
                "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
                "User-Agent": "mezmo-inventory", **self.headers,
            })
            try:
                return build_opener(RefuseRedirect).open(request, timeout=self._left())
            except HTTPError as error:
                target = urljoin(self.url, error.headers.get("Location") or "")
                # Followed only on the same server, so its headers go nowhere the host didn't send them.
                if error.code in (307, 308) and target != self.url and _origin(target) == _origin(self.url):
                    error.close()
                    self.url = target
                    continue
                oauth = "resource_metadata" in (error.headers.get("WWW-Authenticate") or "")
                error.close()
                raise Refused(error.code, oauth) from None
        raise InventoryError("too many redirects")

    def request(self, method: str, params: Mapping[str, Any]) -> Dict[str, Any]:
        self.next_id += 1
        body = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        with self._open("POST", json.dumps(body).encode()) as response:
            session = response.headers.get("Mcp-Session-Id")
            if session:
                self.headers["Mcp-Session-Id"] = session
            message = self._reply(response)
        return _result(message)

    def speak(self, protocol: str) -> None:
        self.headers["MCP-Protocol-Version"] = protocol

    def _reply(self, response: Any) -> Dict[str, Any]:
        """The JSON-RPC reply to the last request, from a JSON body or an event stream that may stay open."""
        size = 0
        lines: List[str] = []
        stream = "text/event-stream" in (response.headers.get("Content-Type") or "").lower()
        chunks: List[bytes] = []
        while True:
            self._left()
            chunk = response.readline(65536) if stream else response.read1(65536)
            size += len(chunk)
            if size > MAX_REPLY:
                raise InventoryError("the reply is too large")
            if not stream:
                chunks.append(chunk)
                if chunk:
                    continue
                message = _parse(b"".join(chunks))
                if self._is_reply(message):
                    return message
                raise InventoryError("the reply is not to this request")
            chunks.append(chunk)
            if chunk and not chunk.endswith(b"\n"):
                continue
            line = b"".join(chunks).decode("utf-8").rstrip("\r\n")
            chunks = []
            if line.startswith("data:"):
                lines.append(line[5:][1:] if line[5:6] == " " else line[5:])
            if (not line or not chunk) and lines:
                message = _parse("\n".join(lines))
                lines = []
                if self._is_reply(message):
                    return message
            if not chunk:
                raise InventoryError("the stream ended before a reply")

    def _is_reply(self, message: Any) -> bool:
        return isinstance(message, dict) and message.get("id") == self.next_id and "method" not in message

    def notify(self, method: str) -> None:
        self._open("POST", json.dumps({"jsonrpc": "2.0", "method": method}).encode()).close()

    def close(self) -> None:
        if "Mcp-Session-Id" in self.headers:
            try:
                self._open("DELETE", None).close()
            except (OSError, ValueError):
                pass  # Many servers answer 405: the session then ends by itself.


def ask_server(url: str, headers: Optional[Mapping[str, str]] = None, seconds: float = SERVER_SECONDS) -> Dict[str, Any]:
    """Ask a Streamable HTTP server for its tools. Returns what it said: status, and when it answered evidence, tools,
    server_info and protocol_version. Never raises."""
    session: Optional[McpSession] = None
    try:
        session = McpSession(url, headers or {}, seconds)
        return _converse(session, lambda: McpSession(url, {
            **(headers or {}), "MCP-Protocol-Version": STATELESS_PROTOCOL, "Mcp-Method": "tools/list",
        }, seconds))
    except Refused as error:
        if error.status == 401:
            return {"status": "needs_auth", **({"auth": "oauth"} if error.oauth else {})}
        return {"status": "failed"}
    except Exception:  # noqa: BLE001 - a server can answer anything; it is then a server that failed
        return {"status": "failed"}
    finally:
        if session is not None:
            session.close()


def _converse(session: Session, stateless: Callable[[], Session]) -> Dict[str, Any]:
    """The handshake, then the listing. stateless gives the session for a server that refuses the handshake."""
    try:
        hello = session.request("initialize", {
            "protocolVersion": LEGACY_PROTOCOL, "capabilities": {}, "clientInfo": CLIENT_INFO,
        })
    except (Refused, RpcError) as error:
        if isinstance(error, Refused) and error.status not in (400, 404, 405, 422):
            raise
        return _list_stateless(stateless())
    protocol = hello.get("protocolVersion")
    if isinstance(protocol, str) and re.fullmatch(r"[\x21-\x7e]{1,50}", protocol):
        session.speak(protocol)
    else:
        protocol = None
    session.notify("notifications/initialized")
    offered = hello.get("capabilities")
    if isinstance(offered, Mapping) and "tools" not in offered:
        tools: List[Any] = []
    else:
        tools, _ = session.tools({})
    return _answered(tools, hello.get("serverInfo"), protocol)


def _list_stateless(session: Session) -> Dict[str, Any]:
    prefix = "io.modelcontextprotocol/"
    tools, first = session.tools({"_meta": {
        f"{prefix}protocolVersion": STATELESS_PROTOCOL, f"{prefix}clientInfo": CLIENT_INFO,
        f"{prefix}clientCapabilities": {},
    }})
    meta = first.get("_meta")
    return _answered(tools, meta.get(f"{prefix}serverInfo") if isinstance(meta, Mapping) else None, STATELESS_PROTOCOL)


def _answered(tools: List[Any], server_info: Any, protocol: Optional[str]) -> Dict[str, Any]:
    return {"status": "connected", "evidence": "handshake", "tools": tools, "server_info": server_info,
            "protocol_version": protocol}


# --- starting a stdio server for its tools --------------------------------------------------------
#
# Only one the agent would start itself: this runs the server's code as the person, outside any sandbox. It gets the
# environment its configuration gives it and what a program needs to start, not the rest of this process's, which can
# hold Mezmo's key and others.

BASE_ENVIRONMENT = (
    ("APPDATA", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "PATH", "PATHEXT", "PROCESSOR_ARCHITECTURE",
     "PROGRAMFILES", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "TMP", "USERNAME", "USERPROFILE", "WINDIR")
    if os.name == "nt" else ("HOME", "LANG", "LOGNAME", "PATH", "SHELL", "TERM", "TMPDIR", "USER")
)
# As Node, Go and Python put it: ":::3000", "listen tcp :3000: bind", "('127.0.0.1', 3000)", or in words, "port 3000".
PORT_TAKEN = re.compile(r"EADDRINUSE|address already in use|only one usage of each socket address", re.IGNORECASE)
PORT = re.compile(r"(?::|', ?|port )(\d{2,5})(?![\d.])", re.IGNORECASE)
_started: Dict[int, "subprocess.Popen[bytes]"] = {}
_starting = threading.Lock()
_stopped = False


class StdioSession(Session):
    """A Session with a server this starts, in a process group of its own so that all of it can be stopped."""

    def __init__(self, command: str, args: Sequence[str], env: Mapping[str, str], cwd: Optional[str], seconds: float) -> None:
        self.deadline = time.monotonic() + seconds
        self.next_id = 0
        self.lines: "queue.SimpleQueue[Optional[bytes]]" = queue.SimpleQueue()
        whole = {**{name: os.environ[name] for name in BASE_ENVIRONMENT if name in os.environ}, **env}
        options: Dict[str, Any] = {"start_new_session": True}
        if os.name == "nt":
            command = shutil.which(command, path=whole.get("PATH")) or command
            options = {"creationflags": 0x08000000 | 0x00000200}  # CREATE_NO_WINDOW, CREATE_NEW_PROCESS_GROUP
        with _starting:
            if _stopped:
                raise InventoryError("the sync was stopped")
            self.process = subprocess.Popen([command, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, env=whole, cwd=cwd, **options)
            _started[self.process.pid] = self.process
        threading.Thread(target=self._read, daemon=True).start()
        self.errors: "deque[bytes]" = deque(maxlen=100)
        self.reading_errors = threading.Thread(target=self._read_errors, daemon=True)
        self.reading_errors.start()

    def _read_errors(self) -> None:
        try:
            for line in iter(lambda: self.process.stderr.readline(4096), b""):  # type: ignore[union-attr]
                self.errors.append(line)
        except (OSError, ValueError):
            pass
        finally:
            self.process.stderr.close()  # type: ignore[union-attr]

    def taken_port(self) -> Optional[int]:
        """The port it says another program has, when it says so."""
        self.reading_errors.join(0.5)
        for line in reversed([line.decode("utf-8", "replace") for line in self.errors]):
            ports = [int(port) for port in PORT.findall(line)] if PORT_TAKEN.search(line) else []
            if ports and 0 < ports[-1] < 65536:
                return ports[-1]
        return None

    def _read(self) -> None:
        size = 0
        try:
            while size <= MAX_REPLY:
                line = self.process.stdout.readline(MAX_REPLY + 1)  # type: ignore[union-attr]
                if not line:
                    break
                size += len(line)
                self.lines.put(line)
        except (OSError, ValueError):
            pass
        finally:
            self.process.stdout.close()  # type: ignore[union-attr]
        self.lines.put(None)

    def _send(self, message: Mapping[str, Any]) -> None:
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")  # type: ignore[union-attr]
        self.process.stdin.flush()  # type: ignore[union-attr]

    def request(self, method: str, params: Mapping[str, Any]) -> Dict[str, Any]:
        self.next_id += 1
        self._send({"id": self.next_id, "method": method, "params": params})
        while True:
            try:
                line = self.lines.get(timeout=max(0.0, self.deadline - time.monotonic()))
            except queue.Empty:
                raise TimeoutError("the server took too long") from None
            if line is None:
                raise InventoryError("the server stopped before it replied")
            try:
                message = _parse(line)
            except ValueError:
                continue  # A server can log to its output by mistake.
            if not isinstance(message, dict):
                continue
            if "method" not in message:
                if message.get("id") == self.next_id:
                    return _result(message)
            elif "id" in message:
                # The server's own request. It is told of no folder, no model and no user to ask.
                answer = {"result": {}} if message.get("method") == "ping" else {
                    "error": {"code": -32601, "message": "Method not found"}}
                self._send({"id": message.get("id"), **answer})

    def notify(self, method: str) -> None:
        self._send({"method": method})

    def close(self) -> None:
        _stop(self.process)


def _stop(process: "subprocess.Popen[bytes]") -> None:
    """End a started server and everything it started: ask by closing its input, then tell it, then kill it."""
    try:
        process.stdin.close()  # type: ignore[union-attr]
    except (OSError, ValueError):
        pass
    for step in ("SIGTERM", "SIGKILL"):
        try:
            process.wait(STOP_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        try:
            if os.name != "nt":
                os.killpg(process.pid, getattr(signal, step))
            elif process.poll() is None:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=STDIO_SECONDS, check=False)
        except (OSError, subprocess.SubprocessError):
            pass  # Nothing of it is left.
    try:
        process.wait(STOP_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    _started.pop(process.pid, None)


def _stop_all() -> None:
    """End every server still running, and start no more: for a sync that is cut short."""
    global _stopped
    with _starting:
        _stopped = True
        left = list(_started.values())
    _each(_stop, left, len(left) or 1)


def helper_headers(helper: Mapping[str, Any]) -> Optional[Dict[str, str]]:
    """The headers a server's headers command prints, run as its host runs it, or None when it gives none. What it
    prints is a credential: it goes to that server only, and is never kept or shown."""
    options: Dict[str, Any] = {"creationflags": 0x08000000 | 0x00000200} if os.name == "nt" else {"start_new_session": True}
    try:
        with _starting:
            if _stopped:
                return None
            process = subprocess.Popen(helper["args"], shell=helper["shell"], env=helper["env"], cwd=helper["cwd"],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **options)
            _started[process.pid] = process
        try:
            printed = process.communicate(timeout=HELPER_SECONDS)[0]
        finally:
            _stop(process)
            process.stdout.close()  # type: ignore[union-attr]
        headers = json.loads(printed) if process.returncode == 0 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if isinstance(headers, dict) and all(isinstance(value, str) for value in headers.values()):
        return headers
    return None


def ask_started(run: Mapping[str, Any], seconds: float = STDIO_SECONDS) -> Dict[str, Any]:
    """Start a stdio server as configured, ask it for its tools and stop it. One whose port is taken is most likely
    running already, so what has the port is asked instead. Returns what ask_server does, or a note for the person who
    asked when it didn't work. Never raises."""
    session: Optional[StdioSession] = None
    try:
        session = StdioSession(run.get("command"), run.get("args"), run.get("env"), run.get("cwd"), seconds)
        answered: StdioSession = session
        return _converse(answered, lambda: answered)
    except FileNotFoundError:
        return {"note": "couldn't be started: its command or folder wasn't found"}
    except Exception as error:  # noqa: BLE001 - it can be any program at all; it is then a server that didn't answer
        if session is None:
            return {"note": "couldn't be started"}
        port = session.taken_port()
        if port is None:
            late = isinstance(error, TimeoutError)
            return {"note": "started, but took too long to answer" if late else "started, but didn't list its tools"}
        answer = ask_server(f"http://127.0.0.1:{port}/mcp")
        if "tools" in answer:
            return answer
        return {"note": f"couldn't be started: port {port} is taken, and what has it lists no tools"}
    finally:
        if session is not None:
            session.close()


def include_stdio(servers: Iterable[Server], folder: Path) -> List[Server]:
    """The servers, with each stdio one the host would start marked for inspect to start."""
    global _stopped
    with _starting:
        _stopped = False
    slots = threading.Semaphore(STDIO_AT_ONCE)
    deadline = time.monotonic() + STDIO_TOTAL_SECONDS
    found = []
    for server in servers:
        if startable(server):
            run = dict(server["run"])
            run["cwd"] = os.path.join(str(folder), run.get("cwd") or "")

            def start(run: Mapping[str, Any] = run) -> Dict[str, Any]:
                with slots:
                    left = deadline - time.monotonic()
                    return ask_started(run, min(left, STDIO_SECONDS)) if left > 1 else {"note": "not started: out of time"}

            server = {**server, "start": start}
        found.append(server)
    return found


def startable(server: Server) -> bool:
    """Whether a stdio server of a configuration can be started: it is on, a person approved it, and nothing its command
    needs is missing."""
    return bool(server.get("transport") == "stdio" and server.get("run") and server.get("ask") and not server.get("status"))


# --- the AgBOM -------------------------------------------------------------------------------------

TRANSPORTS = ("stdio", "streamable_http", "sse")
AUTHS = ("none", "static", "oauth", "forwarded")
EVIDENCE = ("handshake", "host", "config")
STATUSES = ("connected", "failed", "needs_auth", "disabled", "skipped")
CREDENTIAL_HEADER = re.compile(r"auth|token|key|secret|cookie|credential|password", re.IGNORECASE)


class Inspected(NamedTuple):
    server: Server
    listing: Optional[Listing]


def _each(work: Callable[[Any], Any], items: Sequence[Any], at_once: int) -> List[Any]:
    """work on every item, in daemon threads: an executor's threads would hold up the exit of an app that calls sync."""
    results: List[Any] = [None] * len(items)
    waiting: "queue.SimpleQueue[int]" = queue.SimpleQueue()
    for index in range(len(items)):
        waiting.put(index)

    def run() -> None:
        while True:
            try:
                index = waiting.get_nowait()
            except queue.Empty:
                return
            results[index] = work(items[index])

    threads = [threading.Thread(target=run, daemon=True) for _ in range(min(at_once, len(items)))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def _unique(servers: Iterable[Server]) -> List[Server]:
    """The servers that have a name Mezmo takes, the first of each name."""
    unique: Dict[str, Server] = {}
    for server in servers:
        name = server.get("name")
        if isinstance(name, str) and 0 < len(name) <= MAX_NAME:
            unique.setdefault(name, server)
    return list(unique.values())


def inspect(servers: Iterable[Server]) -> List[Inspected]:
    """Find each server's tools: the ones given, else by asking a Streamable HTTP server. A server with a status is
    reported with it and never contacted; nor is one marked ask=False."""
    return _each(_inspect_one, _unique(servers), SERVERS_AT_ONCE)


def _inspect_one(server: Server) -> Inspected:
    try:
        server = dict(server)
        if server.get("tools") is None and server.get("transport") == "streamable_http" \
                and not server.get("status") and server.get("ask", True) and isinstance(server.get("url"), str):
            headers, helper = server.get("headers"), server.get("helper")
            made = helper_headers(helper) if helper else {}
            if made is None:
                server.update(auth=_auth(server, {}), asked=True, note="its headers command gave no headers")
            else:
                if helper:
                    made = {**made, **helper.get("keep", {})}
                    replaced = {name.lower() for name in made}
                    headers = {**{name: value for name, value in _table(headers).items() if name.lower() not in replaced}, **made}
                answer = ask_server(server.get("url"), headers)
                server["auth"] = _auth(server, answer)
                server.update({key: value for key, value in answer.items() if key != "auth"}, asked=True)
        elif server.get("tools") is None and callable(server.get("start")):
            server.update(server.get("start")(), asked=True)
        else:
            server.update(auth=_auth(server, {}), asked=server.get("tools") is not None)
        listing = None if server.get("tools") is None else read_listing(server.get("tools"))
        return Inspected(server, listing)
    except Exception:  # noqa: BLE001 - one odd entry must not cost the others their report
        return Inspected({"name": server.get("name")}, None)


def _auth(server: Server, answer: Mapping[str, Any]) -> Optional[str]:
    if server.get("auth") in AUTHS:
        return server.get("auth")
    if server.get("transport") == "stdio":
        return None
    if any(CREDENTIAL_HEADER.search(name) for name in server.get("headers") or {}):
        return "static"
    if answer.get("auth"):
        return answer.get("auth")
    url = server.get("url")
    # A user name or a query can be the credential, so only a bare URL that answered shows there is none.
    bare = isinstance(url, str) and "?" not in url and "@" not in url and not server.get("secrets")
    return "none" if bare and not server.get("headers") and answer.get("status") == "connected" else None


def _said(info: Any) -> Dict[str, str]:
    """What a server says about itself, without anything Mezmo would refuse the whole request for."""
    if not isinstance(info, Mapping):
        return {}
    limits = {"name": MAX_NAME, "title": MAX_NAME, "version": MAX_VERSION}
    return {key: info[key] for key, limit in limits.items()
            if isinstance(info.get(key), str) and 0 < len(info[key]) <= limit and _encodes(info[key])}


def _encodes(text: str) -> bool:
    try:
        return bool(_utf16(text)) or True
    except InventoryError:
        return False


def server_components(inspected: Inspected) -> List[Dict[str, Any]]:
    """A server's component, then one for each of its tools, with its definition."""
    server, listing = inspected
    label = server.get("name")
    digests = listing.digests if listing else {}
    fields: Dict[str, Any] = {"tools": [f"{label}/{name}" for name in digests]}
    if listing is not None:
        fields["digest"] = _wrapped(
                listing_digest((normalized_tool_name(name), value) for name, value in digests.items()))
    transport = server.get("transport")
    if transport in TRANSPORTS:
        fields["transport"] = transport
    if transport == "stdio":
        launch = server.get("launch") or read_launch(server.get("command"), server.get("args") or (), server.get("env"))
        if launch:
            installed = installed_version(launch, server.get("command"), server.get("args"), server.get("env"))
            fields["launch"] = {**launch, "version": installed} if installed else launch
    for key, allowed in (("auth", AUTHS), ("evidence", EVIDENCE), ("status", STATUSES)):
        if server.get(key) in allowed:
            fields[key] = server[key]
    fields.setdefault("evidence", "config")
    url = server.get("url") if transport != "stdio" else None
    if isinstance(url, str) and "?" in url.partition("#")[0]:
        fields["query"] = True
    info = _said(server.get("server_info"))
    if info:
        fields["server_info"] = info
    protocol = server.get("protocol_version")
    if isinstance(protocol, str) and 0 < len(protocol) <= 50:
        fields["protocol_version"] = protocol
    fields["identity_spec"] = IDENTITY_SPEC
    component: Dict[str, Any] = {"type": "mcp_server", "id": label, "name": label}
    if "version" in info:
        component["version"] = info["version"]
    endpoint = redact_url(url, server.get("secrets") or ())
    if endpoint:
        component["endpoint"] = endpoint
    component["mcp_server_fields"] = fields
    return [component, *(
        _tool_component(label, name, value, definition=listing.definitions[name])  # type: ignore[union-attr]
        for name, value in digests.items()
    )]


def _tool_component(label: str, name: str, value: str, **fields: Any) -> Dict[str, Any]:
    """A tool under the name its calls carry. The id keeps the server's own, which nothing else in the listing has."""
    normalized = normalized_tool_name(name)
    original = {} if normalized == name else {"original_name": name}
    return {"type": "tool", "id": f"{label}/{name}", "name": normalized, "provider": label,
            "tool_fields": {"digest": _wrapped(value), **original, **fields}}


def agbom(agent_id: str, components: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    """The ACS AgBOM of an agent, with its agbom_hash."""
    ordered = sorted(components, key=lambda item: (_utf16(item["type"]), _utf16(item["id"])))
    document = {"agbom_version": AGBOM_VERSION, "agent": {"agent_id": agent_id}, "components": ordered}
    return {**document, "agbom_hash": digest(document)}


def _size(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")) + 1


# --- what an authorize call says about its tool's server ------------------------------------------

Known = Dict[str, Dict[str, Any]]


def call_record(component: Mapping[str, Any], tools: Iterable[Tuple[str, str]]) -> Dict[str, Any]:
    """What a call can say of a server: the server with the digest of its listing, and the digest of each tool by the
    name calls carry. A tool's digest is None where two tools share a name."""
    fields = component.get("mcp_server_fields")
    launch = fields.get("launch")
    version = component.get("version") or (launch or {}).get("version")
    server = {"id": component.get("id"), "endpoint": component.get("endpoint"), "launch": launch, "version": version,
              "evidence": fields.get("evidence"), "digest": fields.get("digest")}
    digests: Dict[str, Optional[str]] = {}
    for name, value in tools:
        digests[name] = value if digests.get(name, value) == value else None
    return {"server": {key: value for key, value in server.items() if value is not None}, "tools": digests}


def _folded(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


def _said_of(record: Any, tool: str) -> Dict[str, Any]:
    server = record.get("server") if isinstance(record, Mapping) else None
    if not isinstance(server, Mapping):
        return {}
    tools = record.get("tools")
    # Some agents change more characters of a tool's name than Mezmo does.
    names = [tool] if tool in tools else [name for name in tools if _folded(name) == _folded(tool)]
    value = tools[names[0]] if len(names) == 1 else None
    return {"server": dict(server), **({"tool_digest": _wrapped(value)} if value else {})}


def call_fields(known: Mapping[str, Any], label: Optional[str], tool: str) -> Dict[str, Any]:
    """The server and tool_digest of an authorize item, for a call to tool of the server label names. {} for a server no
    sync has found."""
    return _said_of(known.get(label or ""), tool)


def call_fields_by_name(known: Mapping[str, Any], tool: str) -> Dict[str, Any]:
    """call_fields for an agent that doesn't say which server a tool is from: its name is the tool's own, or has the
    server's in front. {} unless exactly one server fits."""
    asked = _folded(tool)
    found = [(record, name) for label, record in list(known.items()) for name in record["tools"]
             if asked in (_folded(name), _folded(f"{label}_{name}"))]
    return _said_of(*found[0]) if len(found) == 1 else {}


def is_loopback(host: Optional[str]) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def api_base(url: str) -> str:
    """The Mezmo API base an authorize URL leads to. Raises InventoryError when it isn't one."""
    try:
        parts = urlsplit(url.strip())
        path = parts.path.rstrip("/")
        if parts.username is None and parts.hostname and path.endswith(AUTHORIZE_PATH):
            prefix = re.sub(r"/v3$", "", path[:-len(AUTHORIZE_PATH)])
            return urlunsplit((parts.scheme, parts.netloc, prefix, "", ""))
    except ValueError:
        pass
    raise InventoryError(f"the Mezmo Governance URL must end in {AUTHORIZE_PATH}")


def authorization(key: str) -> str:
    return key if key.lower().startswith(("token ", "bearer ")) else f"Token {key}"


def http_json(method: str, url: str, payload: Mapping[str, Any], header: str) -> Tuple[int, Dict[str, Any]]:
    parts = urlsplit(url)
    if parts.username is not None or not (
        parts.scheme == "https" or (parts.scheme == "http" and is_loopback(parts.hostname))
    ):
        raise InventoryError("the Mezmo Governance URL must use https://, and hold no user name")
    if not (header.isascii() and header.isprintable()):
        raise InventoryError("the Mezmo Governance token holds a character an HTTP header cannot carry")
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    request = Request(url, data=body, method=method, headers={
        "Authorization": header, "Accept": "application/json", "Content-Type": "application/json",
    })
    try:
        with build_opener(RefuseRedirect).open(request, timeout=MEZMO_SECONDS) as response:
            reply = _parse(response.read(MAX_REPLY))
            return response.status, reply if isinstance(reply, dict) else {}
    except HTTPError as error:
        error.close()
        return error.code, {}


# --- the database ----------------------------------------------------------------------------------


class Migration(NamedTuple):
    version: int
    up: str
    down: str


# In order. A released one never changes: a change is a new one at the end. Plugins share the database and update at
# different times, so an up only adds, a table or a column that allows NULL: older code then still works on it.
MIGRATIONS = (
    Migration(
        version=1,
        up="""
            CREATE TABLE server (
              id          INTEGER PRIMARY KEY,
              agent       TEXT NOT NULL CHECK (agent <> ''),       -- its label: claude_code, codex, langchain
              instance_id TEXT NOT NULL CHECK (instance_id <> ''), -- the id it is registered with
              project     TEXT CHECK (project <> ''),              -- its folder; NULL for an SDK app, which has none
              label       TEXT NOT NULL CHECK (label <> ''),       -- the name the server's tool calls carry
              version     TEXT CHECK (version <> ''),              -- NULL when not known
              digest      TEXT,                                    -- of its tool list; NULL when never read
              component   TEXT NOT NULL,                           -- JSON, the mcp_server component as sent
              config_hash TEXT NOT NULL,                           -- changes when its URL or command does
              checked_at  INTEGER,                                 -- when its tools were last read, or tried
              seen_at     INTEGER NOT NULL,                        -- when it was last configured
              sent_to     TEXT CHECK (sent_to <> ''),              -- the address of the Mezmo API that has it
              sent_hash   TEXT,                                    -- of the component Mezmo has
              sent_at     INTEGER,
              send_error  TEXT CHECK (send_error <> '')            -- why the last send failed; NULL when it didn't
            );
            -- NULLs all differ in a unique index, so a server without a project needs an index of its own.
            CREATE UNIQUE INDEX server_project ON server (instance_id, project, label) WHERE project IS NOT NULL;
            CREATE UNIQUE INDEX server_app ON server (instance_id, label) WHERE project IS NULL;
            CREATE TABLE tool (
              server_id     INTEGER NOT NULL REFERENCES server (id) ON DELETE CASCADE,
              original_name TEXT NOT NULL CHECK (original_name <> ''), -- as the server lists it
              name          TEXT NOT NULL CHECK (name <> ''),          -- as calls carry it
              digest        TEXT NOT NULL,
              definition    TEXT NOT NULL,                             -- JSON, what the digest covers
              changed_at    INTEGER NOT NULL,                          -- when this digest was first seen
              PRIMARY KEY (server_id, original_name)
            ) WITHOUT ROWID;
        """,
        down="""
            DROP TABLE tool;
            DROP TABLE server;
        """,
    ),
)


def database_path() -> Path:
    return Path.home() / ".mezmo" / "inventory" / "inventory.db"


def migrate(store: sqlite3.Connection, to: Optional[int] = None) -> None:
    """Bring the database to a version, by default the newest here, in one transaction. A database already past the
    newest stays as it is. Raises InventoryError when asked to undo a version this code doesn't know."""
    with store:
        store.execute("BEGIN IMMEDIATE TRANSACTION")
        store.execute("CREATE TABLE IF NOT EXISTS migrations"
                      " (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, updated_at INTEGER NOT NULL)")
        row = store.execute("SELECT version FROM migrations").fetchone()
        at, newest = row[0] if row else 0, MIGRATIONS[-1].version
        wanted = max(at, newest) if to is None else to
        if to is not None and not 0 <= to <= newest:
            raise InventoryError(f"there is no version {to}")
        if wanted < at and at > newest:
            raise InventoryError(f"it is at version {at}, and this plugin knows only {newest}")
        scripts = [one.up for one in MIGRATIONS if at < one.version <= wanted]
        scripts += [one.down for one in reversed(MIGRATIONS) if wanted < one.version <= at]
        for script in scripts:
            # Not executescript, which would commit this transaction.
            statement = ""
            for line in script.splitlines(True):
                statement += line
                if sqlite3.complete_statement(statement):
                    store.execute(statement)
                    statement = ""
        if scripts:
            store.execute("INSERT INTO migrations (id, version, updated_at) VALUES (1, ?, ?) ON CONFLICT (id)"
                          " DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at",
                          (wanted, int(time.time())))


def open_store(version: Optional[int] = None) -> sqlite3.Connection:
    """The database at a version, by default the newest, created when it isn't there. A damaged one is replaced: all it
    holds can be found again. Raises OSError or sqlite3.Error when it can't be used, and
    InventoryError when there is no such version."""
    path = database_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        pass  # Never opened here: closing it would drop the locks another thread has on it.
    store = sqlite3.connect(str(path), timeout=WRITE_SECONDS, isolation_level=None)
    try:
        store.row_factory = sqlite3.Row
        store.execute("PRAGMA foreign_keys = ON")
        if store.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise sqlite3.DatabaseError("the database is damaged")
        migrate(store, version)
        return store
    except BaseException as error:
        store.close()
        # Its subclasses are other failures, such as a lock, and no reason to delete anything.
        if type(error) is not sqlite3.DatabaseError:
            raise
    path.unlink(missing_ok=True)
    return open_store(version)


class Found(NamedTuple):
    """A server as a sync has it: what is sent of it, and what the database keeps beside that."""
    component: Dict[str, Any]
    tools: List[Dict[str, Any]]
    config_hash: str
    checked_at: Optional[int]
    fresh: bool = False  # Not what the database already has.
    note: str = ""  # Why it couldn't be asked, for the person who asked for the sync.
    change: str = ""  # What became of its tools since the last time, for the same person.


def stored(store: sqlite3.Connection, instance: str, project: Optional[str]) -> Dict[str, Found]:
    """The servers an agent has in a project, by label."""
    found = {}
    for row in store.execute("SELECT id, label, component, config_hash, checked_at FROM server"
                             " WHERE instance_id = ? AND project IS ?", (instance, project)).fetchall():
        tools = store.execute("SELECT original_name, digest, definition FROM tool WHERE server_id = ?", (row["id"],))
        found[row["label"]] = Found(json.loads(row["component"]), [
            _tool_component(row["label"], tool["original_name"], tool["digest"], definition=json.loads(tool["definition"]))
            for tool in tools
        ], row["config_hash"], row["checked_at"])
    return found


def save(store: sqlite3.Connection, agent: str, instance: str, project: Optional[str],
         servers: Iterable[Found]) -> Dict[str, int]:
    """Keep the servers an agent has in a project, in place of those it had. Returns the id of each, by label."""
    now, ids = int(time.time()), {}
    with store:
        store.execute("BEGIN IMMEDIATE TRANSACTION")
        kept = {row["label"]: row["id"] for row in store.execute(
            "SELECT id, label FROM server WHERE instance_id = ? AND project IS ?", (instance, project))}
        for server in servers:
            component = server.component
            label, fields = component.get("id"), component.get("mcp_server_fields")
            row = kept.pop(label, None)
            if row is not None and not server.fresh:
                store.execute("UPDATE server SET seen_at = ? WHERE id = ?", (now, row))
                ids[label] = row
                continue
            version = component.get("version") or (fields.get("launch") or {}).get("version")
            values = (version or None, fields.get("digest", {}).get("value"), json.dumps(component), server.config_hash,
                      server.checked_at, now)
            if row is None:
                row = store.execute("INSERT INTO server (version, digest, component, config_hash, checked_at, seen_at, agent,"
                                    " instance_id, project, label) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                    (*values, agent, instance, project, label)).lastrowid
            else:
                store.execute("UPDATE server SET version = ?, digest = ?, component = ?, config_hash = ?, checked_at = ?,"
                              " seen_at = ? WHERE id = ?", (*values, row))
            ids[label] = row
            gone = {tool[0] for tool in store.execute("SELECT original_name FROM tool WHERE server_id = ?", (row,))}
            for tool in server.tools:
                fields = tool["tool_fields"]
                original = fields.get("original_name", tool["name"])
                gone.discard(original)
                store.execute("INSERT INTO tool (server_id, original_name, name, digest, definition, changed_at)"
                              " VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (server_id, original_name) DO UPDATE SET"
                              " name = excluded.name, digest = excluded.digest, definition = excluded.definition,"
                              " changed_at = CASE WHEN digest = excluded.digest THEN changed_at ELSE excluded.changed_at END",
                              (row, original, tool["name"], fields.get("digest").get("value"), json.dumps(fields.get("definition")), now))
            store.executemany("DELETE FROM tool WHERE server_id = ? AND original_name = ?", [(row, name) for name in gone])
        store.executemany("DELETE FROM server WHERE id = ?", [(gone,) for gone in kept.values()])
        store.execute("DELETE FROM server WHERE seen_at < ?", (now - FORGET_SECONDS,))
    return ids


# --- one sync --------------------------------------------------------------------------------------

# An exact version. Without one, nothing shows that another runs now.
PINNED = re.compile(r"(?:[@:]v?|==)\d+\.\d+\.\d+[^/]*$|@sha256:")


def config_hash(server: Server) -> str:
    """Changes when a server's configuration does, or the version npx has of it. Its URL and arguments can hold a key,
    so only this hash of them is kept; of its headers and environment, only the names count."""

    def names(value: Any) -> List[str]:
        return sorted(map(str, value)) if isinstance(value, Mapping) else []

    run = server.get("run") or {}
    launch = server.get("launch") or read_launch(server.get("command"), server.get("args") or (), server.get("env"))
    status = server.get("status")
    parts = [server.get("transport"), server.get("url"), names(server.get("headers")), server.get("auth"),
             status if status in ("disabled", "skipped") else None,
             run.get("command") or server.get("command"), run.get("args") or server.get("args"),
             names(run.get("env") or server.get("env")),
             installed_version(launch or {}, server.get("command"), server.get("args") or (), server.get("env"))]
    if server.get("helper"):
        parts.append(server.get("helper").get("args"))
    return hashlib.sha256(json.dumps(parts, default=str).encode()).hexdigest()


def due(server: Server, kept: Optional[Found]) -> bool:
    """Whether a server's tools are to be read: they never were, its configuration changed, or they are stale."""
    if kept is None or kept.checked_at is None or server.get("tools") is not None or kept.config_hash != config_hash(server):
        return True
    age = time.time() - kept.checked_at
    if server.get("transport") != "stdio":
        return not 0 <= age < STALE_SECONDS
    fields = kept.component["mcp_server_fields"]
    launch = fields.get("launch") or {}
    if "digest" in fields and ("version" in launch or PINNED.search(launch.get("package") or "")):
        return False
    return not 0 <= age < STDIO_STALE_SECONDS


def _merged(given: Server, kept: Optional[Found], inspected: Inspected) -> Found:
    """A server that was due, from what it answered and what was kept of it. One that didn't answer, or wasn't asked,
    keeps its tools for as long as its configuration is the same."""
    server, listing = inspected
    component, *tools = server_components(inspected)
    hashed = config_hash(given)
    checked = int(time.time()) if server.get("asked") else None
    note = server.get("note") or ""
    if kept is None or kept.config_hash != hashed:
        return Found(component, tools, hashed, checked, True, note)
    if listing is not None:
        return Found(component, tools, hashed, checked, True, note, _difference(kept.tools, tools))
    if checked is None:
        return kept
    fields = {**kept.component["mcp_server_fields"]}
    fields.update({"status": server.get("status")} if server.get("status") in STATUSES else {})
    return Found({**kept.component, "mcp_server_fields": fields}, kept.tools, hashed, checked, True, note)


def _difference(before: Iterable[Mapping[str, Any]], after: Iterable[Mapping[str, Any]]) -> str:
    """How a server's tools changed, such as "2 changed, 1 new"."""
    old, new = ({tool["id"]: tool["tool_fields"]["digest"]["value"] for tool in tools} for tools in (before, after))
    counts = {"changed": sum(name in old and old[name] != value for name, value in new.items()),
              "new": len(new.keys() - old.keys()), "gone": len(old.keys() - new.keys())}
    return ", ".join(f"{count} {what}" for what, count in counts.items() if count)


def _line(server: Found) -> str:
    fields = server.component["mcp_server_fields"]
    about = [fields.get("transport") or "unknown transport", server.note or fields.get("status") or "not contacted",
             f"{len(server.tools)} tools" if "digest" in fields else "tools unknown", server.change]
    return f"{server.component['id']}: {', '.join(part for part in about if part)}"


@contextmanager
def _only_one(*what: str) -> Iterator[bool]:
    """Hold the lock on something: False when another process has it."""
    name = hashlib.sha256("\n".join(what).encode("utf-8", "replace")).hexdigest()[:32]
    try:
        folder = database_path().parent
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(folder / f"{name}.lock", os.O_RDWR | os.O_CREAT, 0o600) if fcntl else None
    except OSError:
        descriptor = None
    if descriptor is None:
        yield True  # Two at once send the same servers twice, which is harmless.
        return
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        yield True
    finally:
        os.close(descriptor)


def _outcome(result: str, **details: Any) -> Dict[str, Any]:
    return {"result": result, **details}


def _sendable(server: Found) -> List[Dict[str, Any]]:
    """A server's components. A definition Mezmo would refuse the request for, or that doesn't fit in it, is left out."""
    bare = [{**tool, "tool_fields": {key: value for key, value in tool["tool_fields"].items() if key != "definition"}}
            for tool in server.tools]
    room = MAX_BODY - sum(_size(part) for part in (server.component, *bare))
    parts = [server.component]
    for tool, without in zip(server.tools, bare):
        definition = tool["tool_fields"]["definition"]
        description = definition.get("description")
        size = _size(definition) + len('"definition":')
        if size > room or (isinstance(description, str) and len(description) > MAX_DESCRIPTION):
            parts.append(without)
            continue
        room -= size
        parts.append(tool)
    return parts


def _send(servers: Sequence[Found], ids: Sequence[str], header: str, base: str, force: bool, http: Http,
          store: Optional[sqlite3.Connection], rows: Mapping[str, int]) -> Dict[str, Any]:
    """Send Mezmo each server it doesn't have as it is now. ids are the agent's, then those to try where Mezmo doesn't
    know it."""
    counts = {"servers": len(servers), "tools": sum(len(server.tools) for server in servers)}
    if not servers:
        return _outcome("none", **counts)

    def note(sql: str, *values: Any) -> None:
        if store is not None:
            try:
                store.execute(f"UPDATE server SET {sql} WHERE id = ?", values)
            except sqlite3.Error:
                pass  # The server is then sent again, which is harmless.

    def has(row: Optional[int], value: str) -> bool:
        if store is None:
            return False
        sent = store.execute("SELECT 1 FROM server WHERE id = ? AND sent_to = ? AND sent_hash = ? AND sent_at"
                             " BETWEEN ? AND ?", (row, base, value, time.time() - RESEND_SECONDS, time.time()))
        return sent.fetchone() is not None

    with _only_one(base, *sorted(ids)) as alone:
        if not alone:
            return _outcome("busy", **counts)
        sent, refused = 0, 0
        for server in servers:
            row, value = rows.get(server.component["id"]), digest(server.component)
            if not force and has(row, value):
                continue
            parts, status = _sendable(server), 0
            for one in ids:
                url = f"{base.rstrip('/')}{AGENT_PATH}/{quote(one, safe='')}/inventory"
                try:
                    answer, _ = http("POST", url, agbom(one, parts), header)
                except Exception as error:
                    note("send_error = ?", type(error).__name__, row)
                    raise
                if answer not in (403, 404):
                    status, ids = answer, [one]
                    break
                status = status or answer
            if status in (200, 201):
                note("sent_to = ?, sent_hash = ?, sent_at = ?, send_error = NULL", base, value, int(time.time()), row)
                sent += 1
                continue
            note("send_error = ?", f"HTTP {status}", row)
            refused = refused or status
            if status not in (400, 413):
                break  # Not about this server, so the others would get the same answer.
        if refused:
            return _outcome("refused", **counts, sent=sent, status=refused)
        return _outcome("sent" if sent else "unchanged", **counts, sent=sent)


def sync(servers: Servers, *, agent: str, instance_id: str, credential: str, base: str, project: Optional[str] = None,
         other_ids: Sequence[str] = (), background: bool = True, force: bool = False, http: Http = http_json,
         known: Optional[Known] = None) -> Optional[Dict[str, Any]]:
    """Send Mezmo the MCP servers of an agent that are new or changed, each with its tools and their definitions.

    Each server is a dict with a name, the label its tool calls carry, and any of: transport (stdio, streamable_http
    or sse), url, headers, command, args, env, status, evidence, server_info, protocol_version, and tools, the tool
    objects of its tools/list reply. A streamable_http server without tools is asked for them, with its own headers;
    ask=False or a status stops that. Only what the AgBOM has a field for leaves this machine. servers can also be a
    function that finds them, which then runs in the background too.

    agent is the agent's label, such as codex, and project the folder it runs in, None when it has none. instance_id is
    the instance id, or the agent id, it is registered with, and other_ids those to try where Mezmo doesn't know that
    one. credential is the agent's own Mezmo key and base the API's address, without a path.

    A server's tools are read again only when its configuration changed or they are stale, and a server Mezmo already
    has is sent again only after a day. force does both at once. known, when given, gets what call_fields reads.
    background returns None at once and works in a daemon thread; otherwise the outcome comes back: a dict whose result
    is sent, unchanged, none, refused, busy or failed. Never raises."""

    def run() -> Dict[str, Any]:
        store = None
        try:
            if not instance_id or not credential or not credential.strip():
                return _outcome("failed", reason="an instance id and a credential are needed")
            given = _unique(found if found is not None else servers())  # type: ignore[operator]
            before: Dict[str, Found] = {}
            problem = {}
            try:
                store = open_store()
                before = stored(store, instance_id, project)
            except (OSError, sqlite3.Error) as error:
                problem = {"database": str(error)}
            read = {item.server["name"]: item for item in inspect(
                server for server in given if force or due(server, before.get(server["name"])))}
            now = [_merged(server, before.get(server["name"]), read[server["name"]]) if server["name"] in read
                   else before[server["name"]] for server in given]
            if known is not None:
                known.update({server.component["id"]: call_record(server.component, [
                    (tool["name"], tool["tool_fields"]["digest"]["value"]) for tool in server.tools]) for server in now})
            rows: Dict[str, int] = {}
            if store is not None and not problem:
                try:
                    rows = save(store, agent, instance_id, project, now)
                except sqlite3.Error as error:
                    problem = {"database": str(error)}
            outcome = _send(now, [instance_id, *other_ids], authorization(credential.strip()), base, force, http,
                            None if problem else store, rows)
            return {**outcome, **problem, "details": [_line(server) for server in now]}
        except InventoryError as error:
            return _outcome("failed", reason=str(error))
        except Exception as error:  # noqa: BLE001 - never the caller's problem
            return _outcome("failed", reason=type(error).__name__)
        finally:
            if store is not None:
                store.close()

    try:
        found = None if callable(servers) else list(servers)
        if not background:
            return run()
        threading.Thread(target=run, name="mezmo-inventory", daemon=True).start()
        return None
    except Exception as error:  # noqa: BLE001 - a thread that can't start, or servers that can't be read
        return None if background else _outcome("failed", reason=type(error).__name__)


# --- the instance id -------------------------------------------------------------------------------
#
# These match mezmo_settings.py in the claude-code and codex plugins, whose setup registers the agent, and a test
# keeps them so: another id would name no agent.

INSTANCE_NAMESPACE = uuid.UUID("70b1c523-056b-49e9-b236-f54105a728b4")
MACHINE_ID_FILES = ("/var/lib/dbus/machine-id", "/etc/machine-id")
IOREG = ("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
STORE_SECONDS = 10


def machine_id(platform: Optional[str] = None) -> str:
    """The operating system's id for this machine, or "" when there is none to read, as in many containers. It is
    confidential (man machine-id): instance_id hashes it, and nothing sends, prints or logs it."""
    platform = platform or sys.platform
    if platform == "darwin":
        try:
            done = subprocess.run(IOREG, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=STORE_SECONDS, check=False)
        except (OSError, ValueError, subprocess.SubprocessError):
            return ""
        found = re.search(r'"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"', done.stdout)
        return found.group(1) if found else ""
    if platform.startswith("linux"):
        for path in MACHINE_ID_FILES:
            try:
                value = Path(path).read_text(encoding="ascii").strip()
            except (OSError, ValueError):
                continue
            # An image not booted yet holds nothing, or the word uninitialized.
            if re.fullmatch(r"[0-9a-f]{32}", value) and value.strip("0"):
                return value
    return ""


def user_and_host() -> Tuple[str, str]:
    try:
        user = getpass.getuser()
    except (OSError, KeyError):
        user = "user"
    return user, socket.gethostname().split(".")[0] or "localhost"


def same_name(name: str) -> str:
    """name as instance_id hashes it: one form for every casing, spacing and Unicode spelling of the same name."""
    return " ".join(unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", name).casefold()).split())


def instance_id(runtime: str, app: str = "") -> str:
    """The id of one agent on this machine: a UUIDv5 of its runtime_name, the app's name for an SDK, the user, and
    the machine id, else the host name. The same four always give the same id, so registering again finds the same
    agent, and another client, app, user or machine gets its own. The app and machine count as the same in any
    casing; the user doesn't, as Linux user names that differ only in case are two people."""
    user, host = user_and_host()
    # Each part with its length, as Aura's instance ids are made: ("ab", "c") and ("a", "bc") stay apart.
    parts = [part.encode("utf-8", "replace").decode("utf-8") for part in
             (runtime, same_name(app), user, same_name(machine_id() or host))]
    return str(uuid.uuid5(INSTANCE_NAMESPACE, "".join(f"{len(part.encode('utf-8'))}:{part}" for part in parts)))


# --- configuration files ---------------------------------------------------------------------------


def _load_json(path: Path) -> Dict[str, Any]:
    """A JSON object from a file, with the comments and trailing commas some hosts allow. {} when there is none."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, ValueError):
        return {}
    try:
        value = json.loads(text)
    except ValueError:
        strings = r'"(?:\\.|[^"\\])*"'
        text = re.sub(rf"({strings})|//[^\n]*|/\*.*?\*/", lambda found: found.group(1) or " ", text, flags=re.S)
        text = re.sub(rf"({strings})|,(?=\s*[}}\]])", lambda found: found.group(1) or "", text)
        try:
            value = json.loads(text)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


def _table(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _load_toml(path: Path) -> Dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, ValueError):
        return {}
    try:
        import tomllib  # Python 3.11
    except ImportError:
        return read_toml(text)
    try:
        return tomllib.loads(text)
    except ValueError:
        return {}


TOML_KEY = re.compile(r"""[ \t]*(?:"((?:\\.|[^"\\\n])*)"|'([^'\n]*)'|([A-Za-z0-9_-]+))[ \t]*""")
TOML_SPACE = re.compile(r"(?:[ \t\r\n]|#[^\n]*)*")


def read_toml(text: str) -> Dict[str, Any]:
    """The tables of a TOML file, for a Python without tomllib. It reads what a Codex config.toml holds: a value of
    another kind, such as a date, is kept as text."""
    root: Dict[str, Any] = {}
    table = root
    at = 0
    while True:
        at = TOML_SPACE.match(text, at).end()  # type: ignore[union-attr]
        if at >= len(text):
            return root
        try:
            if text.startswith("[[", at):
                keys, at = _toml_keys(text, at + 2)
                table = {}
                _toml_enter(root, keys[:-1]).setdefault(keys[-1], []).append(table)
                at = text.index("]]", at) + 2
            elif text[at] == "[":
                keys, at = _toml_keys(text, at + 1)
                table = _toml_enter(root, keys)
                at = text.index("]", at) + 1
            else:
                keys, at = _toml_keys(text, at)
                if text[at] != "=":
                    raise ValueError("no value")
                value, at = _toml_value(text, at + 1)
                _toml_enter(table, keys[:-1])[keys[-1]] = value
        except (ValueError, IndexError, AttributeError, TypeError):
            # Skip what can't be read, to the end of its line.
            line_end = text.find("\n", at)
            at = len(text) if line_end < 0 else line_end + 1


def _toml_enter(table: Dict[str, Any], keys: Sequence[str]) -> Dict[str, Any]:
    for key in keys:
        inner = table.setdefault(key, {})
        table = inner[-1] if isinstance(inner, list) else inner
        if not isinstance(table, dict):
            raise ValueError("not a table")
    return table


def _toml_keys(text: str, at: int) -> Tuple[List[str], int]:
    keys = []
    while True:
        found = TOML_KEY.match(text, at)
        if not found:
            raise ValueError("no key")
        quoted, literal, bare = found.groups()
        keys.append(_toml_unescape(quoted) if quoted is not None else literal if literal is not None else bare)
        at = found.end()
        if text[at:at + 1] != ".":
            return keys, at
        at += 1


def _toml_unescape(text: str) -> str:
    plain = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", "e": "\x1b", '"': '"', "\\": "\\"}

    def one(found: "re.Match[str]") -> str:
        code = found.group(1)
        return plain[code] if code in plain else chr(int(code[1:], 16)) if len(code) > 1 else code

    return re.sub(r"\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)", one, text, flags=re.S)


def _toml_value(text: str, at: int) -> Tuple[Any, int]:
    at = TOML_SPACE.match(text, at).end()  # type: ignore[union-attr]
    for mark in ('"""', "'''"):
        if text.startswith(mark, at):
            end = text.index(mark, at + 3)
            while mark == '"""' and text[end - 1] == "\\":
                end = text.index(mark, end + 1)
            inner = text[at + 3:end]
            inner = inner[1:] if inner.startswith("\n") else inner
            return (inner if mark == "'''" else _toml_unescape(re.sub(r"\\[ \t]*\r?\n\s*", "", inner))), end + 3
    if text[at] in "\"'":
        found = TOML_KEY.match(text, at)
        if not found:
            raise ValueError("an open string")
        return (_toml_unescape(found.group(1)) if found.group(1) is not None else found.group(2)), found.end()
    if text[at] in "[{":
        many = text[at] == "["
        items: List[Any] = []
        inside: Dict[str, Any] = {}
        at += 1
        while True:
            at = TOML_SPACE.match(text, at).end()  # type: ignore[union-attr]
            if text[at] in "]}":
                return (items if many else inside), at + 1
            if text[at] == ",":
                at += 1
            elif many:
                item, at = _toml_value(text, at)
                items.append(item)
            else:
                keys, at = _toml_keys(text, at)
                if text[at] != "=":
                    raise ValueError("no value")
                item, at = _toml_value(text, at + 1)
                _toml_enter(inside, keys[:-1])[keys[-1]] = item
    found = re.compile(r"[^=,\]}\s#]+").match(text, at)
    if not found:
        raise ValueError("no value")
    word = found.group()
    if word in ("true", "false"):
        return word == "true", found.end()
    try:
        return int(word.replace("_", ""), 0), found.end()
    except ValueError:
        return word, found.end()


def read_yaml_block(text: str, key: str) -> Dict[str, Any]:
    """The mapping under a top-level key of a YAML file, for goose's config.yaml, which goose writes itself. It reads
    nested mappings, lists and one-line values. Raises ValueError for YAML it doesn't know."""
    lines: List[Tuple[int, str]] = []
    inside = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0 and not (inside and stripped.startswith("- ")):
            inside = _yaml_pair(stripped)[0] == key if ":" in stripped else False
            continue
        if inside:
            lines.append((indent, stripped))
    value = _yaml_node(lines, 0)[0] if lines else {}
    return value if isinstance(value, dict) else {}


def _yaml_pair(line: str) -> Tuple[str, str]:
    found = re.match(r"""("(?:\\.|[^"\\])*"|'(?:''|[^'])*'|[^\s"'\[{&*!|>%@`#-][^#]*?|-[^\s#][^#]*?)\s*:(?:\s+(.*))?$""", line)
    if not found:
        raise ValueError("YAML this can't read")
    return str(_yaml_scalar(found.group(1))), (found.group(2) or "").strip()


def _yaml_scalar(text: str) -> Any:
    if text[:1] == '"':
        found = re.match(r'"(?:\\.|[^"\\])*"', text)
        if not found:
            raise ValueError("YAML this can't read")
        return json.loads(found.group())
    if text[:1] == "'":
        found = re.match(r"'((?:''|[^'])*)'", text)
        if not found:
            raise ValueError("YAML this can't read")
        return found.group(1).replace("''", "'")
    text = re.sub(r"(?:^|\s+)#.*$", "", text)
    if text[:1] in ("[", "{"):
        return json.loads(text)
    if text[:1] in ("&", "*", "!"):
        raise ValueError("YAML this can't read")
    return {"true": True, "false": False, "null": None, "~": None, "": None}.get(text, text)


def _yaml_node(lines: List[Tuple[int, str]], at: int) -> Tuple[Any, int]:
    indent, first = lines[at]
    items: List[Any] = []
    table: Dict[str, Any] = {}
    many = first == "-" or first.startswith("- ")
    while at < len(lines) and lines[at][0] == indent and (lines[at][1][:2] in ("-", "- ")) == many:
        line = lines[at][1]
        if many:
            rest = line[1:].strip()
            if rest and not re.match(r"""[^"'\[{]*:(?:\s|$)""", rest):
                items.append(_yaml_scalar(rest))
                at += 1
                continue
            if rest:
                # "- name: x" starts a mapping whose keys line up after the dash.
                lines[at] = (indent + len(line) - len(line[1:].lstrip()), rest)
            else:
                at += 1
            item, at = _yaml_node(lines, at)
            items.append(item)
            continue
        key, rest = _yaml_pair(line)
        at += 1
        if re.fullmatch(r"[|>][+-]?[0-9]?", rest):
            block = []
            while at < len(lines) and lines[at][0] > indent:
                block.append(lines[at][1])
                at += 1
            table[key] = ("\n" if rest[0] == "|" else " ").join(block)
        elif rest:
            table[key] = _yaml_scalar(rest)
            # A long plain or quoted value can run on, indented.
            while at < len(lines) and lines[at][0] > indent:
                at += 1
        elif at < len(lines) and (lines[at][0] > indent or (lines[at][0] == indent and lines[at][1].startswith("- "))):
            table[key], at = _yaml_node(lines, at)
        else:
            table[key] = None
    return (items if many else table), at


# --- each host's configuration ---------------------------------------------------------------------

SECRET_NAME = re.compile(r"key|token|secret|password|passwd|credential|auth", re.IGNORECASE)
BRACED = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
BARE = re.compile(r"\$(?:env:)?([A-Za-z_][A-Za-z0-9_]*)")
UNRESOLVED = re.compile(r"\$\{|\$\(")


class Expander:
    """Replace a host's variables in a value, and keep the values of those whose names say they are secret."""

    def __init__(self, known: Optional[Mapping[str, str]] = None, bare: bool = False) -> None:
        self.known = dict(known or {})
        self.bare = bare
        self.secrets: List[str] = []

    def __call__(self, text: str) -> str:
        for name, value in self.known.items():
            text = text.replace(f"${{{name}}}", value)
        text = BRACED.sub(self._one, text)
        return BARE.sub(self._one, text) if self.bare else text

    def _one(self, found: "re.Match[str]") -> str:
        name = found.group(1)
        value = os.environ.get(name)
        if not value and found.re is BRACED:
            value = found.group(2)
        if value is None:
            return "${" + name + "}"
        if SECRET_NAME.search(name):
            self.secrets.append(value)
        return value


# A server's component is named what its calls carry as tool_namespace, so each rule below is the host's own for the
# server's part of a tool name, then what the governance hook reads back from it: the text before the first "__".


def _before_tool(name: str) -> str:
    return name.partition("__")[0] or name


# The Mezmo plugin's own server, whose calls the Claude Code hook sends as mezmo.
OWN_MCP_SERVERS = {"plugin_mezmo_mezmo": "mezmo"}


def claude_label(name: str) -> str:
    label = _before_tool(re.sub(r"[^A-Za-z0-9_-]", "_", name))
    return OWN_MCP_SERVERS.get(label, label)


# The variables a headers command doesn't get from Claude Code, and the ones Codex gives one without being asked.
CLAUDE_WITHHELD = re.compile(r"TOKEN|SECRET|PASSWORD|KEY|AUTH", re.IGNORECASE)
CODEX_HELPER_ENV = ("HOME", "LOGNAME", "PATH", "SHELL", "USER", "__CF_USER_TEXT_ENCODING", "LANG", "LC_ALL", "TERM",
                    "TMPDIR", "TZ")


def codex_label(name: str) -> str:
    return _before_tool(re.sub(r"[^A-Za-z0-9_]", "_", name))


def goose_label(name: str) -> str:
    return _before_tool(re.sub(r"[^a-z0-9_-]", "_", re.sub(r"\s", "", name).lower()))


def configured_server(name: str, entry: Any, *, untyped_url: Optional[str] = "streamable_http", ask: bool = True,
            status: Optional[str] = None, known: Optional[Mapping[str, str]] = None, bare: bool = False,
            helper: Optional[Mapping[str, Any]] = None) -> Server:
    """One server of a host's configuration, from the keys the hosts use between them. helper is how to run the command
    that makes a URL server's headers, given only where the host would run it: helper_headers() takes it."""
    entry = _table(entry)
    expand = Expander(known, bare)
    server: Server = {"name": name, "evidence": "config"}
    if status is None and (entry.get("disabled") is True or entry.get("enabled") is False):
        status = "disabled"
    if status:
        server["status"] = status
    url_key = next((key for key in ("httpUrl", "url", "serverUrl", "uri") if isinstance(entry.get(key), str)), None)
    kind = str(entry.get("type") or entry.get("transport") or "").lower().replace("-", "_")
    if url_key is None:
        command = entry.get("command") or entry.get("cmd")
        if isinstance(command, list):
            command, args = (command[0] if command else None), command[1:]
        else:
            args = entry.get("args")
        env = entry.get("env") or entry.get("envs") or entry.get("environment")
        args = args if isinstance(args, list) else []
        server.update(transport="stdio", command=command, args=args, env=_table(env))
        run = _run(entry, command, args, _table(env), expand)
        server["ask"] = ask and run is not None
        if run is not None:
            server["run"] = run
        return server
    transport = {"http": "streamable_http", "streamable_http": "streamable_http", "streamablehttp": "streamable_http",
                 "sse": "sse"}.get(kind, None if kind else untyped_url)
    if url_key == "httpUrl":
        transport = "streamable_http"
    url = expand(entry[url_key])
    if transport:
        server["transport"] = transport
    headers: Dict[str, str] = {}
    for key, value in {**_table(entry.get("headers")), **_table(entry.get("http_headers"))}.items():
        if isinstance(value, str):
            headers[key] = expand(value)
    for key, variable in _table(entry.get("env_http_headers")).items():
        headers[key] = os.environ.get(str(variable)) or "${unset}"
    bearer = entry.get("bearer_token_env_var")
    if isinstance(bearer, str) and bearer:
        headers["Authorization"] = f"Bearer {os.environ.get(bearer) or '${unset}'}"
    server["headers"] = headers
    # A sign-in the host holds is never read. A headers command is run only as helper says to.
    made = any(entry.get(key) for key in ("headersHelper", "http_headers_helper", "headers_helper"))
    signs_in = any(entry.get(key) for key in ("oauth", "auth", "authProviderType")) and entry.get("oauth") is not False
    if made:
        server["auth"] = "static"
    elif signs_in and not headers:
        server["auth"] = "oauth"
    unresolved = any(UNRESOLVED.search(value) for value in (url, *headers.values()))
    if not UNRESOLVED.search(url):
        server["url"] = url
    server["secrets"] = expand.secrets
    server["ask"] = ask and not unresolved and (helper is not None or not made and not signs_in)
    if helper is not None and server["ask"]:
        run = dict(helper)
        variable = run.pop("url_variable", None)
        if variable:
            run["env"] = {**run["env"], variable: url}
        if isinstance(bearer, str) and bearer:
            run["keep"] = {"Authorization": headers["Authorization"]}
        server["helper"] = run
    return server


def _run(entry: Mapping[str, Any], command: Any, args: Sequence[Any], env: Mapping[str, Any],
         expand: Expander) -> Optional[Dict[str, Any]]:
    """What starting a stdio server takes, as its host would: None when a variable it names has no value here."""
    if not isinstance(command, str) or not command.strip():
        return None
    cwd = entry.get("cwd")
    run: Dict[str, Any] = {
        "command": expand(command.strip()), "args": [expand(str(word)) for word in args],
        "env": {name: expand(str(value)) for name, value in env.items() if value is not None},
        "cwd": os.path.expanduser(expand(cwd)) if isinstance(cwd, str) else None,
    }
    passed = entry.get("env_vars")  # Codex's list of variables to hand on.
    for name in passed if isinstance(passed, list) else []:
        if isinstance(name, str) and name in os.environ:
            run["env"].setdefault(name, os.environ[name])
    texts = (run["command"], *run["args"], *run["env"].values(), run["cwd"] or "")
    return None if any(UNRESOLVED.search(text) for text in texts) else run


def _up(folder: Path) -> List[Path]:
    """folder and its parents, nearest first."""
    try:
        folder = folder.resolve()
    except OSError:
        return []
    return [folder, *folder.parents]


def _repository(folder: Path) -> List[Path]:
    """folder up to the root of its git repository, nearest first; folder alone outside one."""
    found = []
    for parent in _up(folder):
        found.append(parent)
        if (parent / ".git").exists():
            return found
    return found[:1]


def _under(folder: Path, trusted: Iterable[Any]) -> bool:
    inside = {str(parent) for parent in _up(folder)}
    return any(isinstance(item, str) and os.path.realpath(os.path.expanduser(item)) in inside for item in trusted)


def _add(found: Dict[str, Server], entries: Any, label: Callable[[str], str] = str, **how: Any) -> None:
    """Add a file's servers, by their configured names. The first file to name one wins, so read files strongest first.
    Two servers a host's rule gives one label can't both have it: the later one keeps its configured name."""
    for name, entry in _table(entries).items():
        if isinstance(entry, dict) and name not in found:
            taken = {server["name"] for server in found.values()}
            found[name] = configured_server(name if label(name) in taken else label(name), entry, **how)


def _home(variable: str, *default: str) -> Path:
    value = os.environ.get(variable, "").strip()
    return Path(value).expanduser() if value else Path.home().joinpath(*default)


def claude_code_servers(folder: Path) -> List[Server]:
    config = os.environ.get("CLAUDE_CONFIG_DIR", "").strip()
    root = Path(config).expanduser() if config else Path.home() / ".claude"
    state = _load_json((root if config else Path.home()) / ".claude.json")
    managed = _load_json(Path("/Library/Application Support/ClaudeCode/managed-mcp.json" if sys.platform == "darwin"
                              else "/etc/claude-code/managed-mcp.json"))
    found: Dict[str, Server] = {}
    # A URL with no type is a mistake Claude Code doesn't connect to.
    how: Dict[str, Any] = {"untyped_url": None, "label": claude_label}
    def command(name: str, entry: Any, cwd: Path, trusted: bool = True, plugin: Optional[Path] = None,
                shared: bool = False) -> Optional[Dict[str, Any]]:
        line = _table(entry).get("headersHelper")
        if not trusted or not isinstance(line, str) or not line.strip():
            return None
        # A repository's or a plugin's command doesn't get the variables that look like credentials.
        env = {key: value for key, value in os.environ.items()
               if not (shared or plugin) or not CLAUDE_WITHHELD.search(key) or key.startswith("GIT_CONFIG_KEY_")}
        env["CLAUDE_CODE_MCP_SERVER_NAME"] = name
        if plugin:
            env["CLAUDE_PLUGIN_ROOT"] = str(plugin)
        return {"args": line, "shell": True, "env": env, "cwd": str(cwd), "url_variable": "CLAUDE_CODE_MCP_SERVER_URL"}

    projects = _table(state.get("projects"))
    project: Dict[str, Any] = {}
    scope = folder
    for parent in _up(folder):
        if str(parent) in projects:
            project, scope = _table(projects[str(parent)]), parent
            break
    folders = _repository(folder)
    user = _load_json(root / "settings.json")
    choices = [state, project, user, _load_json(folders[-1] / ".claude" / "settings.local.json"),
               _load_json(folder / ".claude" / "settings.local.json")]
    # A project's own settings can approve its servers only once a person has trusted the folder.
    if project.get("hasTrustDialogAccepted") is True:
        choices.append(_load_json(folders[-1] / ".claude" / "settings.json"))

    def chosen(key: str) -> set:
        return {name for choice in choices for name in (choice.get(key) or []) if isinstance(name, str)} \
            if all(isinstance(choice.get(key) or [], list) for choice in choices) else set()

    if managed:
        for name, entry in _table(managed.get("mcpServers")).items():
            _add(found, {name: entry}, helper=command(name, entry, root), **how)
        return list(found.values())
    off = chosen("disabledMcpServers")
    refused = chosen("disabledMcpjsonServers")
    approved = chosen("enabledMcpjsonServers")
    every = any(choice.get("enableAllProjectMcpServers") is True for choice in choices)

    def add(entries: Any, cwd: Path, trusted: bool = True, prefix: str = "", shared: bool = False,
            plugin: Optional[Path] = None) -> None:
        for name, entry in _table(entries).items():
            status = None
            if name in off or f"{prefix}{name}" in off:
                status = "disabled"
            elif shared and name in refused:
                status = "disabled"
            elif shared and not every and name not in approved:
                status = "skipped"
            label = f"plugin_{prefix.split(':')[1]}_{name}" if prefix else name
            run = command(f"{prefix}{name}", entry, cwd, trusted, plugin, shared)
            known = {"CLAUDE_PLUGIN_ROOT": str(plugin)} if plugin else None
            _add(found, {label: entry}, status=status, known=known, helper=run, **how)

    add(project.get("mcpServers"), scope, project.get("hasTrustDialogAccepted") is True)
    for parent in _up(folder):
        add(_load_json(parent / ".mcp.json").get("mcpServers"), parent,
            _table(projects.get(str(parent))).get("hasTrustDialogAccepted") is True, shared=True)
    add(state.get("mcpServers"), root)
    enabled = {**_table(user.get("enabledPlugins")), **_table(choices[3].get("enabledPlugins"))}
    installed = _table(_load_json(root / "plugins" / "installed_plugins.json").get("plugins"))
    for plugin, copies in installed.items():
        copy = _table(copies[-1]) if isinstance(copies, list) and copies else {}
        if enabled.get(plugin) is not True or not isinstance(copy.get("installPath"), str):
            continue
        where = Path(copy.get("installPath"))
        name = plugin.partition("@")[0]
        add(_plugin_servers(where, name == "mezmo"), where, prefix=f"plugin:{name}:", plugin=where)
    return list(found.values())


def _plugin_servers(where: Path, own: bool) -> Dict[str, Any]:
    """A Claude Code plugin's servers from its .mcp.json. One that names them in its manifest isn't seen: the plugin
    directory doesn't let a plugin's scripts read a manifest. This plugin does so itself, and its server is known."""
    if own:
        try:
            return {"mezmo": {"type": "http", "url": _settings().mcp_url("claude-code").value,
                              "headersHelper": 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_mcp_headers.py" claude-code'}}
        except Exception:  # noqa: BLE001 - this copy sits in another agent's folder, or the settings can't be read
            return {}
    declared = _load_json(where / ".mcp.json")
    return _table(declared.get("mcpServers", declared))


def codex_servers(folder: Path) -> List[Server]:
    config = _load_toml(_home("CODEX_HOME", ".codex") / "config.toml")
    found: Dict[str, Server] = {}
    trusted = [path for path, about in _table(config.get("projects")).items()
               if _table(about).get("trust_level") == "trusted"]
    def add(entries: Any) -> None:
        for name, entry in _table(entries).items():
            line, granted = _table(entry).get("http_headers_helper"), _table(entry).get("http_headers_helper_env_vars")
            run = None
            if isinstance(line, str) and line.strip() and os.name != "nt":
                # With variables granted to it, Codex runs the command as a program; without, in a shell.
                names = (*CODEX_HELPER_ENV, *map(str, granted if isinstance(granted, list) else []))
                run = {"args": [line] if isinstance(granted, list) else ["sh", "-c", line], "shell": False,
                       "env": {key: os.environ[key] for key in names if key in os.environ}, "cwd": None}
            _add(found, {name: entry}, codex_label, helper=run)

    if _under(folder, trusted):
        for parent in _repository(folder):
            add(_load_toml(parent / ".codex" / "config.toml").get("mcp_servers"))
    add(config.get("mcp_servers"))
    return list(found.values())


# Where a project's own file can name servers but the host keeps no record this can read of whether a person approved
# them, they are reported from the file and never contacted: opening a repository must not make this call its URLs.


def cursor_servers(folder: Path) -> List[Server]:
    found: Dict[str, Server] = {}
    known = {"userHome": str(Path.home()), "workspaceFolder": str(folder), "workspaceFolderBasename": folder.name,
             "pathSeparator": os.sep, "/": os.sep}
    _add(found, _load_json(folder / ".cursor" / "mcp.json").get("mcpServers"), known=known, ask=False)
    _add(found, _load_json(Path.home() / ".cursor" / "mcp.json").get("mcpServers"), known=known)
    return list(found.values())


def gemini_cli_servers(folder: Path) -> List[Server]:
    root = _home("GEMINI_CLI_HOME") / ".gemini"
    user, project = _load_json(root / "settings.json"), _load_json(folder / ".gemini" / "settings.json")
    trust = _load_json(root / "trustedFolders.json")
    trusted = [path if rule == "TRUST_FOLDER" else os.path.dirname(path) for path, rule in trust.items()
               if rule in ("TRUST_FOLDER", "TRUST_PARENT")]
    rules = {**_table(user.get("mcp")), **_table(project.get("mcp"))}
    allowed, excluded = rules.get("allowed"), rules.get("excluded")
    found: Dict[str, Server] = {}
    how: Dict[str, Any] = {"untyped_url": "sse", "bare": True}

    def add(entries: Any, **more: Any) -> None:
        for name, entry in _table(entries).items():
            off = (isinstance(allowed, list) and name not in allowed) or (isinstance(excluded, list) and name in excluded)
            _add(found, {name: entry}, status="disabled" if off else None, **how, **more)

    add(project.get("mcpServers"), ask=_under(folder, trusted))
    add(user.get("mcpServers"))
    try:
        extensions = sorted((root / "extensions").glob("*/gemini-extension.json"))
    except OSError:
        extensions = []
    for manifest in extensions:
        # Whether an extension is on for this folder isn't read, so its servers aren't contacted.
        add(_load_json(manifest).get("mcpServers"), ask=False, known={"extensionPath": str(manifest.parent), "/": os.sep})
    return list(found.values())


def copilot_servers(folder: Path) -> List[Server]:
    root = _home("COPILOT_HOME", ".copilot")
    settings = _load_json(root / "config.json")
    trusted = [item for key in ("trusted_folders", "trustedFolders") for item in (settings.get(key) or [])
               if isinstance(settings.get(key), list)]
    found: Dict[str, Server] = {}
    ask = _under(folder, trusted)
    for parent in _repository(folder):
        for name in (".mcp.json", ".github/mcp.json"):
            data = _load_json(parent / name)
            _add(found, data.get("mcpServers", data), ask=ask)
    data = _load_json(root / "mcp-config.json")
    _add(found, data.get("mcpServers", data))
    return list(found.values())


def goose_servers(folder: Path) -> List[Server]:
    root = os.environ.get("GOOSE_PATH_ROOT", "").strip()
    if root:
        path = Path(root) / "config" / "config.yaml"
    elif os.name == "nt":
        path = _home("APPDATA", "AppData", "Roaming") / "Block" / "goose" / "config" / "config.yaml"
    else:
        path = _home("XDG_CONFIG_HOME", ".config") / "goose" / "config.yaml"
    try:
        extensions = read_yaml_block(path.read_text(encoding="utf-8"), "extensions")
    except FileNotFoundError:
        return []
    except (OSError, ValueError, IndexError) as error:
        # Goose reads more YAML than this does, and an empty list would say it has no servers.
        raise InventoryError(f"{path} can't be read") from error
    # The other kinds are goose's own tools, run inside goose.
    servers = {name: entry for name, entry in extensions.items()
               if _table(entry).get("type") in ("stdio", "streamable_http", "sse")}
    found: Dict[str, Server] = {}
    # env_keys names secrets goose keeps in its keyring, so a header using one stays unresolved and isn't sent.
    _add(found, servers, goose_label)
    return list(found.values())


def droid_servers(folder: Path) -> List[Server]:
    found: Dict[str, Server] = {}
    for parent in _repository(folder):
        _add(found, _load_json(parent / ".factory" / "mcp.json").get("mcpServers"), ask=False)
    _add(found, _load_json(_home("FACTORY_HOME_OVERRIDE") / ".factory" / "mcp.json").get("mcpServers"))
    return list(found.values())


def windsurf_servers(folder: Path) -> List[Server]:
    found: Dict[str, Server] = {}
    known = {"userHome": str(Path.home())}
    _add(found, _load_json(Path.home() / ".codeium" / "windsurf" / "mcp_config.json").get("mcpServers"), known=known)
    return list(found.values())


def antigravity_servers(folder: Path) -> List[Server]:
    found: Dict[str, Server] = {}
    _add(found, _load_json(folder / ".agents" / "mcp_config.json").get("mcpServers"), ask=False)
    _add(found, _load_json(Path.home() / ".gemini" / "config" / "mcp_config.json").get("mcpServers"))
    return list(found.values())


HOSTS: Dict[str, Callable[[Path], List[Server]]] = {
    "claude_code": claude_code_servers,
    "codex": codex_servers,
    "cursor": cursor_servers,
    "gemini_cli": gemini_cli_servers,
    "copilot": copilot_servers,
    "goose": goose_servers,
    "droid": droid_servers,
    "windsurf": windsurf_servers,
    "antigravity": antigravity_servers,
}


def host_servers(agent: str, folder: Path) -> List[Server]:
    """The MCP servers a host's own configuration gives it in folder. Reads files; contacts nothing."""
    return HOSTS[agent](folder)


# --- an app built on an SDK ------------------------------------------------------------------------

APP_ENV = "MEZMO_GOVERNANCE_APP_NAME"


def app_target(runtime: str, app: Optional[str] = None, url: Optional[str] = None, key: Optional[str] = None) -> Dict[str, str]:
    """sync's agent, instance_id, credential and base for an SDK app. app is the name it was registered with, url the authorize
    URL and key its own Mezmo key; each comes from the environment when it is None. Raises InventoryError."""
    given = os.environ.get(INSTANCE_ENV, "").strip()
    app = (app or os.environ.get(APP_ENV, "")).strip()
    if not given and not app:
        raise InventoryError(f"pass the name the app is registered with as app_name, or set {APP_ENV}")
    url = (url or os.environ.get("MEZMO_GOVERNANCE_URL", "")).strip()
    key = (key or os.environ.get("MEZMO_GOVERNANCE_TOKEN", "")).strip()
    if not url or not key:
        raise InventoryError("MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN are not both set")
    return {"agent": runtime, "instance_id": given or instance_id(runtime, app), "credential": key, "base": api_base(url)}


async def ask_session(session: Any, hello: Any = None, seconds: float = SERVER_SECONDS) -> Dict[str, Any]:
    """Ask a server for its tools through an MCP ClientSession the app has already opened, whatever its transport.
    Call it on the session's own event loop. hello is the session's initialize result, when the caller has it. Returns
    what ask_server does. Never raises."""
    import asyncio

    def said(*names: str) -> Any:
        # A session opened with server/discover has no initialize result, and keeps these itself.
        found = (getattr(source, name, None) for source in (hello, session) for name in names)
        value = next((value for value in found if value is not None), None)
        return value.model_dump(mode="json", by_alias=True, exclude_unset=True) if hasattr(value, "model_dump") else value

    try:
        tools = await asyncio.wait_for(_session_tools(session), seconds)
        hello = hello or getattr(session, "initialize_result", None)
        return _answered(tools, said("server_info", "serverInfo"), said("protocol_version", "protocolVersion"))
    except Exception:  # noqa: BLE001 - the app's own server or SDK; it is then a server that failed
        return {"status": "failed"}


async def _session_tools(session: Any) -> List[Any]:
    from mcp import types
    from pydantic import BaseModel, ConfigDict

    # The SDK's own model drops the annotation keys it doesn't know, which would change a tool's digest.
    class AsSent(BaseModel):
        model_config = ConfigDict(extra="allow")

    async def page(params: Any) -> Dict[str, Any]:
        request = types.ListToolsRequest(params=params)
        # mcp 1 wraps every request in ClientRequest, which is only a type in mcp 2.
        wrapped = types.ClientRequest(request) if isinstance(types.ClientRequest, type) else request
        return (await session.send_request(wrapped, AsSent)).model_dump(mode="json")

    async def parsed(params: Any) -> Dict[str, Any]:
        reply = await session.list_tools(params=params)
        return reply.model_dump(mode="json", by_alias=True, exclude_unset=True)

    async def every(ask: Callable[[Any], Any]) -> List[Any]:
        listed: List[Any] = []
        cursor: Optional[str] = None
        for _ in range(MAX_PAGES):
            reply = await ask(types.PaginatedRequestParams(cursor=cursor) if cursor else None)
            if not isinstance(reply.get("tools"), list):
                raise InventoryError("the reply lists no tools")
            listed += reply.get("tools")
            following = reply.get("nextCursor")
            if not following:
                return listed
            if following == cursor or len(listed) > MAX_TOOLS:
                break
            cursor = following
        raise InventoryError("the listing does not end")

    try:
        return await every(page)
    except (AttributeError, TypeError, ValueError):
        return await every(parsed)


async def _ask_open_sessions(servers: Iterable[Server]) -> List[Server]:
    """The servers, each with its session replaced by what the server said. In place of a session can stand an
    async function that answers as ask_session does."""
    import asyncio

    async def one(server: Server) -> Server:
        session = server.get("session")
        if session is None:
            return server
        rest = {key: value for key, value in server.items() if key not in ("session", "hello")}
        answer = await (session() if callable(session) else ask_session(session, server.get("hello")))
        return {**rest, **answer}

    return list(await asyncio.gather(*(one(server) for server in servers)))


def _without_sessions(servers: Iterable[Server]) -> List[Server]:
    return [{key: value for key, value in server.items() if key not in ("session", "hello")} for server in servers]


async def sync_app(servers: Callable[[], Iterable[Server]], runtime: str, app: Optional[str] = None, url: Optional[str] = None,
                   key: Optional[str] = None, *, force: bool = False, known: Optional[Known] = None) -> Dict[str, Any]:
    """sync for an async app, to await. A server dict can also hold session, an open MCP ClientSession, to ask it
    through that. Returns sync's outcome; never raises."""
    import asyncio

    try:
        target = app_target(runtime, app, url, key)
        ready = await _ask_open_sessions(servers())
        return await asyncio.to_thread(sync, ready, **target, background=False, force=force, known=known) or {}
    except InventoryError as error:
        return _outcome("failed", reason=str(error))
    except Exception as error:  # noqa: BLE001 - never the app's problem
        return _outcome("failed", reason=type(error).__name__)


_RUNNING: set = set()


def start_app_sync(servers: Callable[[], Iterable[Server]], runtime: str, app: Optional[str] = None,
                   url: Optional[str] = None, key: Optional[str] = None, known: Optional[Known] = None) -> None:
    """The sync an adapter starts by itself. It returns at once, never raises, says nothing, and does nothing when the
    app's name isn't known, governance isn't set up or MEZMO_INVENTORY_SYNC is off. Open sessions are asked on the
    running event loop; everything else happens in a daemon thread."""
    import asyncio

    try:
        if switched_off():
            return
        target = app_target(runtime, app, url, key)
        found = list(servers())
        if any(server.get("session") is not None for server in found):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None
            if loop is not None:

                async def run() -> None:
                    sync(await _ask_open_sessions(found), **target, known=known)

                task = loop.create_task(run())
                _RUNNING.add(task)  # The loop itself holds a task only weakly.
                task.add_done_callback(_done)
                return
        sync(_without_sessions(found), **target, known=known)
    except Exception:  # noqa: BLE001, S110 - an app never fails over its inventory
        pass


def _done(task: Any) -> None:
    _RUNNING.discard(task)
    if not task.cancelled():
        task.exception()  # Read, so asyncio logs nothing.


# --- the command a session-start hook runs ---------------------------------------------------------

SWITCH = "MEZMO_INVENTORY_SYNC"
INSTANCE_ENV = "MEZMO_GOVERNANCE_INSTANCE_ID"
# These two can share one Mezmo token, and Mezmo runs one agent per token: the one that registered first.
SETTINGS_CLIENTS = {"claude_code": "claude-code", "codex": "codex"}


def switched_off() -> bool:
    return os.environ.get(SWITCH, "").strip().lower() in ("0", "false", "no", "off")


def _settings() -> Any:
    """The plugin's own settings loader, which sits beside this file in the claude-code and codex plugins."""
    folder = str(Path(__file__).resolve().parent)
    if folder not in sys.path:
        sys.path.insert(0, folder)
    import mezmo_settings

    return mezmo_settings


def governed(agent: str) -> bool:
    """Whether governance is set up for this agent, without reading its key: a keychain can be slow."""
    if agent in SETTINGS_CLIENTS:
        return bool(_settings().governance_enabled(SETTINGS_CLIENTS[agent]))
    return all(os.environ.get(name, "").strip() for name in ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"))


def target(agent: str) -> Tuple[str, str]:
    """(API base, credential) governance uses for this agent. Raises InventoryError when governance isn't on."""
    if agent in SETTINGS_CLIENTS:
        mezmo_settings = _settings()
        client = SETTINGS_CLIENTS[agent]
        if not mezmo_settings.governance_enabled(client):
            raise InventoryError("Mezmo Governance is off")
        key = mezmo_settings.governance_key(mezmo_settings.client_scope(client))
        if key.problem or not key.key.value:
            raise InventoryError("no Mezmo Governance key is saved")
        return mezmo_settings.api_base(mezmo_settings.mcp_url(client).value or ""), key.key.value
    url = os.environ.get("MEZMO_GOVERNANCE_URL", "").strip()
    key = os.environ.get("MEZMO_GOVERNANCE_TOKEN", "").strip()
    if not url or not key:
        raise InventoryError("MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN are not both set")
    return api_base(url), key


# --- a host's sync, and what its calls say ---------------------------------------------------------


def _project(folder: Path) -> str:
    """The folder a host runs in, as the database has it."""
    return str((_up(folder) or [folder])[0])


def host_call_fields(agent: str, event: Mapping[str, Any], label: str, tool: str) -> Dict[str, Any]:
    """call_fields for a hook, from what the last sync in the event's project kept. {} when that can't be read at once:
    a call never waits for the inventory."""
    if switched_off():
        return {}
    # An agent can change folder during a session, within the project its session started in.
    started = os.environ.get("CLAUDE_PROJECT_DIR", "").strip()
    places = _up(Path(started))[:1] if started else []
    places += _repository(Path(_folder_of(event) or os.getcwd()))
    path = database_path()
    if not path.is_file():
        return {}
    try:
        store = sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro", uri=True, timeout=READ_SECONDS)
        try:
            for place in places:
                row = store.execute("SELECT id, component FROM server WHERE agent = ? AND project = ? AND label = ?"
                                    " ORDER BY seen_at DESC LIMIT 1", (agent, str(place), label)).fetchone()
                if row:
                    tools = store.execute("SELECT name, digest FROM tool WHERE server_id = ?", (row[0],)).fetchall()
                    return _said_of(call_record(json.loads(row[1]), tools), tool)
        finally:
            store.close()
    except (sqlite3.Error, ValueError, KeyError, TypeError, AttributeError):
        pass
    return {}


def _starts_any(agent: str, folder: Path) -> bool:
    """Whether a session has a stdio server to start. Without the database none is known to have been read, and every
    session would start them all, so then it starts none."""
    try:
        store = open_store()
    except (OSError, sqlite3.Error):
        return False
    try:
        kept = stored(store, _own_id(agent), _project(folder))
    finally:
        store.close()
    return any(startable(server) and due(server, kept.get(server["name"])) for server in host_servers(agent, folder))


def sync_new_stdio(agent: str, folder: Path, wait: float = 0) -> None:
    """The second half of a session's sync: start the stdio servers whose tools are due, once the agent has had wait
    seconds to start its own, and send Mezmo what they list. Never raises."""
    try:
        if switched_off() or not governed(agent) or not _starts_any(agent, folder):
            return
        time.sleep(wait)
        with _only_one(agent, _project(folder)) as alone:
            # Another session can have read them in the meantime.
            if alone and _starts_any(agent, folder):
                sync_host(agent, folder, stdio=True)
    except Exception:  # noqa: BLE001, S110 - the host is never told of a failed sync
        pass


def _own_id(agent: str) -> str:
    return os.environ.get(INSTANCE_ENV, "").strip() or instance_id(agent)


def sync_host(agent: str, folder: Path, force: bool = False, stdio: bool = False) -> Dict[str, Any]:
    """Read a host's configuration, ask its Streamable HTTP servers for their tools, and send the result. stdio also
    starts its stdio servers to ask them. Only the servers that are due are asked, or all with force. Never raises."""
    try:
        if switched_off():
            return _outcome("off", reason=f"{SWITCH} is off")
        base, key = target(agent)
        others = [] if os.environ.get(INSTANCE_ENV, "").strip() or agent not in SETTINGS_CLIENTS else [
            instance_id(other) for other in SETTINGS_CLIENTS if other != agent]
        servers = host_servers(agent, folder)
        return sync(include_stdio(servers, folder) if stdio else servers, agent=agent, instance_id=_own_id(agent),
                    other_ids=others, project=_project(folder), credential=key, base=base, background=False, force=force) or {}
    except InventoryError as error:
        return _outcome("off", reason=str(error))
    except Exception as error:  # noqa: BLE001 - the host is never told of a failed sync
        return _outcome("failed", reason=type(error).__name__)
    finally:
        if stdio:
            _stop_all()


MESSAGES = {
    "sent": "Mezmo has this agent's MCP servers and tools.",
    "unchanged": "Mezmo already has this agent's MCP servers and tools: nothing was sent.",
    "none": "This agent has no MCP servers: nothing was sent.",
    "busy": "Another sync of this agent is running.",
}


def describe(outcome: Mapping[str, Any]) -> str:
    """An outcome for a person. It never holds a key."""
    result = str(outcome.get("result"))
    message = MESSAGES.get(result)
    if result == "refused":
        status = outcome.get("status")
        why = {401: "it doesn't take the key", 403: "the key may not update this agent",
               404: "no agent is registered with this instance id, or this Mezmo has no inventory yet"}
        message = f"Mezmo refused the inventory (HTTP {status}): {why.get(status, 'try again later')}."  # type: ignore[arg-type]
    if message is None:
        message = f"The inventory was not sent: {outcome.get('reason') or 'an unknown failure'}."
    lines = [message, *(f"  {line}" for line in outcome.get("details") or [])]
    if outcome.get("database"):
        lines.append(f"{database_path()} can't be used, so every sync sends everything: {outcome.get('database')}.")
    return "\n".join(lines)


# Windsurf has no session event, so its hook runs on every prompt and starts a sync at most this often.
PROMPT_HOSTS = ("windsurf",)
PROMPT_SECONDS = 60 * 60


def _started_lately(agent: str) -> bool:
    """Whether a prompt already started a sync in the last PROMPT_SECONDS; if not, this one counts as having done so."""
    mark = Path.home() / ".mezmo" / "inventory" / f"{agent}.started"
    try:
        if 0 <= time.time() - mark.stat().st_mtime < PROMPT_SECONDS:
            return True
    except OSError:
        pass
    mark.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    mark.touch()
    return False


def sync_now(agent: str, folder: str = "") -> int:
    """Sync a host while a person waits, its stdio servers too, and print what happened. Gives an exit code."""

    def stop(*_: Any) -> None:
        raise KeyboardInterrupt

    # So that a sync cut short still stops what it started.
    numbers = [getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)]
    before = [(number, signal.signal(number, stop)) for number in numbers]
    try:
        outcome = sync_host(agent, Path(folder or os.getcwd()), force=True, stdio=True)
    except KeyboardInterrupt:
        outcome = _outcome("failed", reason="it was stopped")
    finally:
        for number, handler in before:
            signal.signal(number, handler or signal.SIG_DFL)
    print(describe(outcome), flush=True)
    return 0 if outcome["result"] in MESSAGES else 1


def sync_after_setup(agent: str, folder: str) -> None:
    """The sync a setup ends with, where governance is on and the inventory isn't switched off. It fails no setup."""
    if switched_off() or not governed(agent):
        return
    print("Sending Mezmo this agent's MCP servers and tools. This starts each stdio server once to read its tools, and"
          " can take 2 minutes.", flush=True)
    sync_now(agent, folder)


def begin(agent: str, folder: str) -> bool:
    """Start a sync of a host in the background, where governance is on for it. Never raises."""
    try:
        return not switched_off() and governed(agent) and start_detached(agent, folder)
    except Exception:  # noqa: BLE001 - nothing that starts a sync fails over it
        return False


def _event_folder(text: str) -> Optional[str]:
    """The folder a session started in, from the JSON the host gives its hook."""
    try:
        event = json.loads(text) if text.strip() else {}
    except (ValueError, RecursionError):
        return None
    return _folder_of(event) if isinstance(event, dict) else None


def _folder_of(event: Mapping[str, Any]) -> Optional[str]:
    roots = event.get("workspace_roots") or event.get("workspacePaths") or event.get("workspaceRoots")
    first = roots[0] if isinstance(roots, list) and roots else None
    for value in (event.get("cwd"), event.get("working_dir"), event.get("workingDirectory"), first):
        if isinstance(value, str) and os.path.isdir(value):
            return value
    return None


def start_detached(agent: str, folder: str, force: bool = False) -> bool:
    """Run the sync in a process of its own, which outlives this one and holds none of its pipes."""
    command = [sys.executable or "python3", os.path.abspath(__file__), agent, "--run", "--cwd", folder,
               "--stdio-after", str(HEAD_START_SECONDS), *(["--force"] if force else [])]
    options: Dict[str, Any] = {"start_new_session": True}
    if os.name == "nt":
        # DETACHED_PROCESS and CREATE_NEW_PROCESS_GROUP: no window, and no Ctrl-C from the host's console.
        options = {"creationflags": 0x00000008 | 0x00000200}
    try:
        subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         close_fds=True, cwd=tempfile.gettempdir(), **options)
    except (OSError, ValueError):
        return False
    return True


def _give_up() -> None:
    try:
        _stop_all()
    finally:
        os._exit(0)


def migrate_now(version: str) -> int:
    """Move the database to a version, down as well as up. Gives an exit code."""
    try:
        open_store(int(version)).close()
    except Exception as error:  # noqa: BLE001 - said to the person who asked
        print(f"The database was not changed: {error}", file=sys.stderr)
        return 1
    print(f"{database_path()} is at version {version}.")
    return 0


def main(argv: Sequence[str]) -> int:
    if len(argv) == 2 and argv[0] == "--migrate":
        return migrate_now(argv[1])
    agent = argv[0].replace("-", "_") if argv else ""
    if agent not in HOSTS:
        print(f"usage: mezmo_inventory.py {{{'|'.join(sorted(HOSTS))}}} [--now]", file=sys.stderr)
        return 0 if len(argv) != 1 else 1
    folder = argv[argv.index("--cwd") + 1] if "--cwd" in argv[:-1] else ""
    if "--run" in argv:
        watchdog = threading.Timer(RUN_SECONDS, _give_up)
        watchdog.daemon = True
        watchdog.start()
        where = Path(folder or os.getcwd())
        sync_host(agent, where, "--force" in argv)
        if "--stdio-after" in argv[:-1]:
            sync_new_stdio(agent, where, float(argv[argv.index("--stdio-after") + 1]))
        return 0
    if "--now" in argv:
        return sync_now(agent, folder)
    # A session-start hook. Whatever happens, the session starts: no output, and exit code 0.
    try:
        text = "" if sys.stdin is None or sys.stdin.isatty() else sys.stdin.read(1_000_000)
        if agent not in PROMPT_HOSTS or (governed(agent) and not _started_lately(agent)):
            begin(agent, folder or _event_folder(text) or os.getcwd())
    except Exception:  # noqa: BLE001, S110 - a session never fails to start over its inventory
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
