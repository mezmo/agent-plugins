#!/usr/bin/env python3
"""Check a Mezmo Governance setup on this machine.

    python3 tools/doctor.py              # settings, Mezmo, and each coding agent
    python3 tools/doctor.py --probe      # also send Mezmo one test call
    python3 tools/doctor.py --list-checks
    python3 tools/doctor.py --check codex --check mezmo --json

It reads the user-level agent configs and never changes them. It prints one
line per check, `ok`, `warn`, `FAIL` or `skip`, and exits 1 when a check
fails; `warn`, `skip` and `info` pass. `info` lines give sample values for the
Mezmo add-agent form. It never prints the token.

Each line has a stable id, `<group>.<subject>`, such as `codex.codex-hooks`;
`--check` takes a group or an id and shows only those lines, and `--json`
prints the lines as one JSON object with those ids.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, NamedTuple, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import ParseResult, urlparse, urlsplit, urlunsplit
from urllib.request import Request, build_opener

REPO = Path(__file__).resolve().parent.parent
# The launcher as every printed step names it: absolute and quoted, so the step runs from any folder.
LAUNCHER = shlex.quote(str(REPO / "mezmo-governance"))
HOOK_FILE = "mezmo_governance_hook.py"
# The Claude Code plugin runs scripts/governance_hook.py; this also matches an older
# mezmo-governance plugin, which ran mezmo_governance_hook.py.
CLAUDE_HOOK_FILE = "governance_hook.py"
CLAUDE_PLUGINS = ("mezmo@", "mezmo-governance@")
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
REQUEST_SECONDS = 15.0
APP_SERVER_SECONDS = 10.0
# Nothing listens on port 9, so a hook pointed here must deny.
UNREACHABLE_URL = "http://127.0.0.1:9/governance/workflow/authorize"
LIBRARIES = "LangChain, OpenAI Agents SDK, Claude Agent SDK and Mastra"
# Ends each FAIL that means the agent never runs the hook; `agents` then shows "fails closed: no".
UNGOVERNED = "so every tool call runs ungoverned"


def load_hook() -> Any:
    """The Codex hook: its settings rules and HTTP client are every Python hook's own."""
    spec = importlib.util.spec_from_file_location("mezmo_governance_hook", REPO / "codex" / HOOK_FILE)
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


hook = load_hook()
# The settings both plugins share and Codex's setup command, which the hook just put on sys.path.
codex_settings = hook.mezmo_settings
import mezmo_setup  # noqa: E402
import setup_output  # noqa: E402  (beside this file)

CODEX = codex_settings.CODEX
CODEX_LEDGER_FILE = "mezmo_ledger_hook.py"
CODEX_SETUP_FIX = "ask Codex to set up Mezmo, or run ~/.mezmo/bin/mezmo-setup in a terminal"
CLAUDE_SETUP_FIX = "run /mezmo:setup in Claude Code"
DEFAULT_URL = codex_settings.api_base(codex_settings.PRODUCTION_MCP_URL) + codex_settings.GOVERNANCE_PATH
LEDGER_PATH = codex_settings.LEDGER_PATH
KEY_NAMES = {codex_settings.PAT: "personal access token", codex_settings.GOVERNANCE: "governance service token"}


def configured(name: str) -> str:
    """A setting from the shell that runs the check, as the hooks read it."""
    return setting(name)[0]


def store_shown(store: str, kind: str, host: str) -> str:
    """Where a key store keeps a key, in words."""
    if store == codex_settings.KEY_FILE:
        return shown(codex_settings.key_path(kind, host))
    return mezmo_setup.store_name(store, kind, host)


def setting(name: str) -> tuple:
    """(value, "") for MEZMO_GOVERNANCE_URL or _TOKEN from the shell, which the other agents read.

    Never what the Claude Code or Codex plugin saved: a URL from one place and a token from another could send a
    token to a host it wasn't saved for. Their own checks cover those plugins.
    """
    value = (os.environ.get(name) or "").strip()
    if value:
        return value, ""
    raise hook.HookContractError(f"set {name}")


def governance_url() -> str:
    return configured("MEZMO_GOVERNANCE_URL")


def mezmo_json(method: str, url: str, payload: Optional[dict]) -> tuple:
    """(status, JSON object) for one governance request, sent as the hooks send it, with the key setting() finds.

    The Codex hook's own client sends only the key Codex's setup saved, so the doctor builds the request here.
    """
    authorization = codex_settings.authorization(configured("MEZMO_GOVERNANCE_TOKEN"))
    hook.refuse_exposed_token(url, authorization)
    headers = {"Authorization": authorization, "Accept": "application/json"}
    data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
    if data is not None:
        headers["Content-Type"] = "application/json"
    try:
        with build_opener(hook.RefuseRedirect).open(Request(url, data, headers, method=method), timeout=REQUEST_SECONDS) as response:
            return response.status, hook.parse_object(response.read())
    except HTTPError as error:
        try:
            return error.code, hook.parse_object(error.read())
        except hook.HookContractError:
            return error.code, {}
    except URLError as error:
        if isinstance(error.reason, socket.timeout) or "timed out" in str(error).lower():
            raise TimeoutError(str(error)) from error
        raise
    except socket.timeout as error:
        raise TimeoutError(str(error)) from error


class Unknown(Exception):
    """A config that could not be read: the answer is unknown, not "absent"."""


class Smoke(NamedTuple):
    agent: str
    path: Path
    event: dict
    args: tuple = ()


# Every variable that can hold a Mezmo key; Report redacts their values from every line.
SECRET_NAMES = ("MEZMO_GOVERNANCE_TOKEN", "MEZMO_GOVERNANCE_ACCESS_KEY", "MEZMO_LEDGER_KEY", "MEZMO_MCP_KEY", "MEZMO_SERVICE_KEY")


def slug(text: str) -> str:
    """The id part of a subject: "Claude Code plugin" -> "claude-code-plugin"."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def check_id(group: str, subject: str) -> str:
    """The --check id of a line: its group and its subject's slug, never redacted."""
    return f"{group}.{slug(subject)}"


class Report:
    # The version of the JSON that --json prints; it goes up only when a field is removed or changes meaning.
    SCHEMA = 1

    def __init__(self, checks: tuple = (), as_json: bool = False) -> None:
        self.failed = False
        # The check group the next lines belong to; run() sets it before each step.
        self.group = ""
        self.checks = tuple(checks)
        # (group, id, status, stopped, stops) of every line, in order, shown or hidden by --check:
        # finish() reads which checks ran and which failed or warned before a check that did not.
        self.ran: list = []
        # Every line shown, as --json prints it; collected without --json too, for a caller's own object.
        self.as_json = as_json
        self.results: list = []
        # The adapter folder name (Agent.readme) of the agent the next lines are about, or None.
        self.agent: Optional[str] = None
        self.secrets: list = []
        # Agents whose hooks read shell settings this shell lacks, and the ids of the settings FAILs that name them.
        self.unkeyed: list = []
        self.unkeyed_ids: list = []
        try:
            self.secret(configured("MEZMO_GOVERNANCE_TOKEN"))
        except hook.HookContractError:
            pass
        for name in SECRET_NAMES:
            self.secret(os.environ.get(name))

    def secret(self, key: object) -> None:
        """Redact this key from every line: whole, without its Token or Bearer prefix, and each piece of it.

        A key with a stray newline makes the request fail with its header quoted, escaped, so the
        pieces between whitespace and control characters are redacted too; a piece shorter than
        8 characters, such as "Code", is a word, not a secret, and would redact check names.
        """
        key = str(key or "").strip()
        bare = re.sub(r"^(token|bearer) +", "", key, flags=re.I)
        pieces = [piece for piece in re.split(r"[\s\x00-\x1f\x7f]+", bare) if len(piece) >= 8]
        # Each also as a reply may quote it, JSON-escaped or URL-encoded (setup_output.encoded_forms).
        found = {form for secret in (key, bare, *pieces) for form in setup_output.encoded_forms(secret)
                 if len(form) >= 4}
        self.secrets = sorted(set(self.secrets) | found, key=len, reverse=True)

    def redact(self, text: str) -> str:
        for secret in self.secrets:
            text = text.replace(secret, "<redacted>")
        return text

    def detail(self, value: object) -> str:
        """hook.error_detail of redacted text: its cut at 200 characters would leave a key's prefix."""
        return hook.error_detail(self.redact(value) if isinstance(value, str) else value)

    def failure(self, status: int, body: dict, when: str = "") -> str:
        """hook.http_failure of a body with its text redacted first, for the same reason."""
        return hook.http_failure(status, {name: self.redact(value) if isinstance(value, str) else value
                                          for name, value in as_dict(body).items()}, when)

    def wants(self, group: str) -> bool:
        """Whether --check asked for any line of this group (no --check asks for all)."""
        return not self.checks or any(check.split(".", 1)[0] == group for check in self.checks)

    def line(self, status: str, subject: str, detail: str, fix: str = "", stopped: bool = False, stops: bool = True) -> None:
        """Print one line. stopped marks a skip that a FAIL before it caused; any other skip is a result.

        stops=False marks a FAIL or warn after which the doctor still runs every later check, so
        finish() never names it as the cause of a check that did not run. The id comes from the
        subject as the code names it: a key typed as "Mezmo" redacts the text, never the id, so
        --check still finds the check. A subject is a fixed name and never holds a key.
        """
        check = check_id(self.group, subject)
        self.ran.append((self.group, check, status, stopped, stops))
        if self.checks and not any(wanted in (self.group, check) for wanted in self.checks):
            return
        self.results.append(
            {"id": check, "group": self.group, "status": status, "subject": self.redact(subject), "agent": self.agent,
             "detail": self.redact(detail), "fix": self.redact(fix)}
        )
        if not self.as_json:
            text = f"{status:<4}  {subject}: {detail}"
            if fix:
                text += f" Fix: {fix}"
            print(self.redact(text), flush=True)
        if status == "FAIL":
            self.failed = True

    def json_checks(self) -> list:
        """The lines shown, as --json prints them: the status in lower case, and fix null when there is none."""
        return [{**result, "status": result["status"].lower(), "fix": result["fix"] or None} for result in self.results]

    def document(self) -> dict:
        """What --json prints: the schema, whether every check passed, and the checks."""
        return {"schema": self.SCHEMA, "ok": not self.failed, "checks": self.json_checks()}

    def verdict(self, status: str, subject: str, detail: str, fix: str = "") -> None:
        """finish()'s answer for a check. It replaces the lines shown under the same id, so --json gives that check one status.

        It never replaces a FAIL: finish() answers only a check whose lines are skips, or a pass it voids or doubts.
        """
        check = check_id(self.group, subject)
        self.results = [result for result in self.results if result["id"] != check]
        self.line(status, subject, detail, fix)

    def finish(self, agents: tuple) -> None:
        """A line for each --check that an earlier check stopped, or that ran nothing.

        A check depends on the lines before it in its own group (for an id), on the settings
        (for mezmo) and on the agent's install (for smoke, only an agent the doctor has a smoke
        test for). When one of those is a FAIL that stops later checks (line's stops), shown or hidden, and the check ran nothing, it fails
        and names the cause; so does a check
        whose lines are all skip and one says a FAIL stopped it, counting only FAILs recorded
        before that line, and so does the smoke group when a failed agent has no smoke line.
        An agent's smoke that passed fails when its hook script or python3 line failed before
        it, as those judge what the smoke ran, and when any line of its agent failed, stopping
        or not: the smoke runs the script by hand, so it passes while the agent never runs the
        hook, as with disableAllHooks, a disabled plugin or a managed switch, and the full report
        fails there; so does a settings FAIL that names its agent as a reader of an unset or refused shell
        variable, whose hook gets no key while the smoke gave it one. The smoke group fails the same
        way for any agent it smoked. A warn there gives a warn. A skip the check gave as its own
        result stays a skip, and a check that ran nothing else is a skip, so a typo still shows.
        """
        requests, self.checks = self.checks, ()
        ran, ids = list(self.ran), {check for _, check, *_ in self.ran}
        for check in requests:
            group, dot, rest = check.partition(".")
            before = {group} if dot else set()
            if group == "mezmo":
                before.add("settings")
            if group == "smoke":
                # smoke.<agent name>-...; its agent's group feeds it. A group request depends on every agent.
                # An agent with no smoke test feeds none.
                before.update(agent.readme for agent in agents
                              if agent.smoked and (not dot or rest.startswith(slug(agent.name) + "-")))
            mine = [n for n, (where, found, *_) in enumerate(ran) if check in (where, found)]
            statuses = {ran[n][2] for n in mine}
            halted = [n for n in mine if ran[n][3]]
            # A FAIL stops only what comes after it. A check that ran nothing has no place, so any FAIL counts.
            until = len(ran) if not mine else halted[0] if halted and statuses <= {"skip"} else 0

            def earlier(status: str, groups: set = before, until: int = until) -> list:
                return list(dict.fromkeys(
                    found for where, found, was, _, stops in ran[:until]
                    if where in groups and was == status and stops and found != check
                ))

            causes = earlier("FAIL")
            warned = earlier("warn") if not statuses else []
            if group == "smoke" and not dot:
                # Some smokes ran; an agent whose install failed or warned and that has no smoke line was still stopped.
                # An agent with no smoke test, such as OpenCode or Pi, had none to stop.
                unsmoked = {agent.readme for agent in agents
                            if agent.smoked and f"smoke.{slug(agent.name)}-smoke" not in ids}
                causes = list(dict.fromkeys(causes + earlier("FAIL", unsmoked, len(ran))))
                warned = list(dict.fromkeys(warned + earlier("warn", unsmoked, len(ran))))
            # An agent's smoke ran the script and the python3 these lines judge, so their FAIL voids its pass.
            judged = {"smoke.python3", f"{check[:-len('-smoke')]}-hook-script"} if dot and group == "smoke" and rest.endswith("-smoke") else set()
            voids = list(dict.fromkeys(
                found for _, found, was, *_ in ran[:mine[0]] if found in judged and was == "FAIL"
            )) if mine and "FAIL" not in statuses else []
            # The smoke ran the script by hand: a FAIL of its agent, stopping or not, says the agent may never run
            # that hook (disableAllHooks, a disabled plugin, a managed switch), and the full report fails on it.
            ungoverned = list(dict.fromkeys(
                found for where, found, was, *_ in ran[:mine[0]] if where in before - {"smoke"} and was == "FAIL"
            )) if group == "smoke" and mine and "FAIL" not in statuses else []
            # The smoke gives the hook a key of its own; an agent whose hook reads shell settings this shell
            # lacks runs with none, and the settings FAIL that names it voids the pass.
            unkeyed = [slug(agent.name) for agent in agents if agent.name in self.unkeyed]
            if group == "smoke" and mine and "FAIL" not in statuses and any(
                    rest.startswith(name + "-") if dot else f"smoke.{name}-smoke" in ids for name in unkeyed):
                ungoverned += [found for _, found, was, *_ in ran if found in self.unkeyed_ids and was == "FAIL"]
            # A warn there, such as a script the doctor could not read or place, leaves the pass unconfirmed.
            doubts = list(dict.fromkeys(
                found for _, found, was, *_ in ran[:mine[0]] if found in judged and was == "warn"
            )) if mine and statuses == {"ok"} else []
            self.group = group
            # The agent a verdict is about, as line() tags it: its own group, or the agent its smoke id names.
            self.agent = next((agent.readme for agent in agents if group == agent.readme
                               or (group == "smoke" and dot and rest.startswith(slug(agent.name) + "-"))), None)
            if causes:
                self.verdict(
                    "FAIL", rest or check, f"not checked: {', '.join(causes)} failed first",
                    "run the doctor without --check to see that failure",
                )
            elif voids:
                self.verdict(
                    "FAIL", rest, f"its pass does not count: {', '.join(voids)} failed for the script or python3 it ran",
                    "run the doctor with --check smoke to see that failure",
                )
            elif ungoverned:
                self.verdict(
                    "FAIL", rest or check, f"its pass does not count: {', '.join(ungoverned)} failed, so the agent may "
                    "never run the hook the smoke ran by hand",
                    "run the doctor without --check to see that failure",
                )
            elif doubts:
                self.verdict(
                    "warn", rest, f"its pass is not confirmed: {', '.join(doubts)} warned about the script it ran",
                    "run the doctor with --check smoke to see that warning",
                )
            elif warned:
                self.verdict(
                    "warn", rest or check, f"not checked: {', '.join(warned)} warned first",
                    "run the doctor without --check to see that warning",
                )
            elif not statuses:
                self.verdict("skip", rest or check, "no such check ran on this machine")
        self.agent = None


def home() -> Path:
    return Path(os.path.expanduser("~"))


# Each agent's user config folder, with the override each agent documents.
CONFIG_OVERRIDES = (
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_CLI_HOME",
    "COPILOT_HOME",
    "GOOSE_PATH_ROOT",
    "XDG_CONFIG_HOME",
    "PI_CODING_AGENT_DIR",
    "FACTORY_HOME_OVERRIDE",
)


def env_dir(name: str, default: Path) -> Path:
    value = os.environ.get(name)
    return Path(os.path.expanduser(value)) if value else default


def claude_dir() -> Path:
    return env_dir("CLAUDE_CONFIG_DIR", home() / ".claude")


def claude_managed_dir() -> Path:
    """Where Claude Code reads managed-settings.json and managed-settings.d/ (code.claude.com/docs/en/managed-settings)."""
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    if os.name == "nt":
        return Path(r"C:\Program Files\ClaudeCode")
    return Path("/etc/claude-code")


class ClaudeSettings(NamedTuple):
    path: Path
    data: dict
    managed: bool


def claude_settings() -> list:
    """Each settings file Claude Code reads in this folder, highest precedence first.

    MDM and server-managed policy never reach the disk, so doctor cannot see them.
    """
    managed = claude_managed_dir()
    drop_ins = managed / "managed-settings.d"
    # Claude Code reads the project's .claude/ at the git top level, else in this folder.
    try:
        result = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, timeout=5,
                                check=False, env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")})
        top = result.stdout.strip() if result.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        top = ""
    project = (Path(top) if top else Path.cwd()) / ".claude"
    # Claude Code merges managed-settings.json first, then the drop-ins A to Z, skipping hidden ones; a later file wins.
    later = sorted((p for p in drop_ins.glob("*.json") if not p.name.startswith(".")), reverse=True) if drop_ins.is_dir() else []
    paths = [(path, True) for path in later] + [(managed / "managed-settings.json", True)]
    paths += [(project / "settings.local.json", False), (project / "settings.json", False), (claude_dir() / "settings.json", False)]
    found, seen = [], set()
    for path, is_managed in paths:
        # Run from the home folder, the project settings are the user settings.
        if path.resolve() in seen:
            continue
        seen.add(path.resolve())
        data = read_json(path)
        if isinstance(data, dict):
            found.append(ClaudeSettings(path, data, is_managed))
    return found


def codex_dir() -> Path:
    return env_dir("CODEX_HOME", home() / ".codex")


def cursor_dir() -> Path:
    return home() / ".cursor"


def gemini_dir() -> Path:
    return env_dir("GEMINI_CLI_HOME", home()) / ".gemini"


def copilot_dir() -> Path:
    return env_dir("COPILOT_HOME", home() / ".copilot")


def goose_root() -> Optional[Path]:
    """GOOSE_PATH_ROOT when it names an absolute folder, else None: Goose then keeps its config.yaml under
    <root>/config, and setup's MCP entry (agent_mcp) and goose_disabled read it there."""
    root = os.environ.get("GOOSE_PATH_ROOT")
    return Path(os.path.expanduser(root)) if root and Path(os.path.expanduser(root)).is_absolute() else None


def goose_dir() -> Path:
    return env_dir("GOOSE_PATH_ROOT", home()) / ".agents" / "plugins" / "mezmo-governance"


def opencode_dir() -> Path:
    return env_dir("XDG_CONFIG_HOME", home() / ".config") / "opencode"


def pi_dir() -> Path:
    return env_dir("PI_CODING_AGENT_DIR", home() / ".pi" / "agent")


def droid_dir() -> Path:
    return env_dir("FACTORY_HOME_OVERRIDE", home()) / ".factory"


def windsurf_dir() -> Path:
    # Windsurf has no override; Windsurf Next and Insiders use windsurf-next and windsurf-insiders.
    return home() / ".codeium" / "windsurf"


def antigravity_dir() -> Path:
    # Antigravity CLI 1.4.0 has no override for its user config folder.
    return home() / ".gemini" / "config"


def shown(path: Path) -> str:
    text = str(path)
    root = str(home())
    return "~" + text[len(root):] if text.startswith(root + os.sep) else text


def as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def read_text(path: Path) -> Optional[str]:
    if not path.exists():
        return None
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise Unknown(f"could not read {shown(path)}: {error}") from error


def read_json(path: Path) -> Any:
    text = read_text(path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError as error:
        raise Unknown(f"could not parse {shown(path)}: {error}") from error


def toml_table(text: str, header: str) -> Optional[str]:
    """The body of `[header]`, enough for the flat tables Codex writes."""
    match = re.search(r"^\[" + re.escape(header) + r"\][ \t]*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    return match.group(1) if match else None


def mezmo_handlers(groups: Any, field: str = "command", script: str = HOOK_FILE) -> list:
    """(group index, handler index, group, handler) for each entry that runs the hook."""
    found = []
    for g, group in enumerate(as_list(groups)):
        group = as_dict(group)
        nested = "hooks" in group
        for h, handler in enumerate(as_list(group["hooks"]) if nested else [group]):
            handler = as_dict(handler)
            if runs_script(str(handler.get(field, "")), script):
                found.append((g, h, group, handler))
    return found


def runs_script(command: str, script: str = HOOK_FILE) -> bool:
    """Whether a hook command names the script as a whole path part.

    So a user's `not_mezmo_governance_hook.py.wrapper` is not ours.
    """
    return bool(re.search(rf"(?:^|[\s/\\\"'=}}]){re.escape(script)}(?=$|[\s\"'}}])", command))


def hook_path(command: str, script: str = HOOK_FILE) -> Path:
    """The script a hook command runs, expanded as the shell would."""
    match = re.search(r"[^\s\"']*" + re.escape(script), command)
    token = match.group(0) if match else script
    fallback = "${MEZMO_GOVERNANCE_HOOK:-"
    if token.startswith(fallback):
        token = os.environ.get("MEZMO_GOVERNANCE_HOOK") or token[len(fallback):]
    return Path(os.path.expanduser(os.path.expandvars(token)))


def version_tuple(text: str) -> Optional[tuple]:
    match = re.search(r"\d+(?:\.\d+)+", text)
    return tuple(int(part) for part in match.group(0).split(".")) if match else None


def dotted(version: tuple) -> str:
    return ".".join(str(part) for part in version)


def binary_version(path: str) -> Optional[tuple]:
    try:
        result = subprocess.run(
            [path, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return version_tuple(result.stdout + " " + result.stderr)


def local_url(url: str) -> bool:
    """An http URL on this machine, such as the mock's; one that cannot be read is none."""
    parsed = readable_url(url)
    return parsed is not None and parsed.scheme == "http" and parsed.hostname in LOCAL_HOSTS


# urlparse raises ValueError on an unclosed IPv6 bracket, and .port on a port it cannot read: such a URL
# gets a FAIL or warning line with these words, never a traceback.
URL_UNREADABLE = "cannot be read as a URL"
UNREADABLE_SHOWN = "(a URL that cannot be read)"


def readable_url(url: str) -> Optional[ParseResult]:
    """URL parsed, or None when urlparse or its port cannot read it."""
    try:
        parsed = urlparse(url)
        parsed.port  # noqa: B018 - raises ValueError on a port it cannot read
    except ValueError:
        return None
    return parsed


# A user, password, query or fragment in a URL may hold a key, and a printed retry or a log line would
# copy it: every URL a command takes is refused with one, before any request.
URL_SECRET = "has a user, password, query or fragment in it; give it with none"


def url_secret(url: str) -> bool:
    """Whether URL carries a user, password, query or fragment; one that cannot be read counts."""
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return True
    # "@" anywhere: with a slash missing (https:/user:key@host), the user and password are in the path.
    return "@" in parsed.netloc + parsed.path or "?" in url or "#" in url


def url_origin(url: str) -> str:
    """Only the scheme and host of URL, for a message that refuses it."""
    try:
        parsed = urlsplit(url.strip())
        host = parsed.hostname or ""
    except ValueError:
        return "(a URL that cannot be read)"
    return f"{parsed.scheme}://{host}" if parsed.scheme and host else "(a URL with no scheme or host)"


def url_problem(url: str) -> Optional[str]:
    parsed = readable_url(url)
    if parsed is None:
        return URL_UNREADABLE
    if url_secret(url):
        return URL_SECRET
    if parsed.scheme == "https" and parsed.hostname:
        return None
    if parsed.scheme == "http" and parsed.hostname in LOCAL_HOSTS:
        return None
    if parsed.scheme == "http":
        return "uses http, so the key would cross the network unencrypted"
    return "is not an https URL"


def shown_url(url: str) -> str:
    parsed = readable_url(url)
    if parsed is None or not parsed.hostname:  # With no host, the path may hold a user name and password.
        return UNREADABLE_SHOWN
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{parsed.hostname or ''}{port}{parsed.path}"


# --- settings and Mezmo -------------------------------------------------------


# The plugins with a Mezmo setup of their own, which read neither shell variable.
OWN_SETUP = ("claude-code", "codex")


def reads_saved_settings(agent: str) -> bool:
    """Whether the agent's hook reads what `setup <agent>` saved, not the shell variables: the Ledger adapter is
    beside its hook, and the hook's own rule holds: neither variable is set and ~/.mezmo/config.json is there."""
    import agent_setup
    import mezmo_agent_ledger

    folder = agent_setup.hook_folder(agent) if agent in agent_setup.AGENTS else None
    if agent in ("pi", "opencode"):
        # Their ledger.ts reads the saved setting (savedGovernance); OpenCode's options win over it.
        if not any((path / "ledger.ts").is_file() for path in ts_plugin_folders(agent)):
            return False
        if agent == "opencode" and any(opencode_governance_options(options) for _, options in opencode_plugin_entries()):
            return False
    elif folder is None or not (folder / "mezmo_agent_ledger.py").is_file():
        return False
    # The one rule (tools/mezmo_agent_ledger.py saved_settings): one variable set means the hook reads both, and
    # only an agent whose own setup ran (its agent_mcp_urls entry) reads the saved settings. Read where the plugin
    # runs: OpenCode's service sees no shell variable set for another agent (sd:14495).
    with plugin_environment(agent):
        return mezmo_agent_ledger.saved_settings(agent)


def missing_ledger_files(agent: str) -> list:
    """The files `setup <agent>` copies beside the hook that are gone while another is still there: the hook imports
    them together. [] when all are there, or none: setup never ran."""
    import agent_setup

    folder = agent_setup.hook_folder(agent) if agent in agent_setup.AGENTS else None
    names = [source.name for source in agent_setup.LEDGER_SOURCES] if folder else []
    missing = [name for name in names if not (folder / name).is_file()]
    return missing if len(missing) < len(names) else []


def saved_governance_problem(agent: str) -> Optional[str]:
    """Why AGENT's hook, following the saved settings, blocks every call (mezmo_agent_ledger.governance_problem):
    the same key the hook would send, resolved the same way. None when it would send one, or governance is off."""
    import mezmo_agent_ledger

    # The hooks' "ignoring config.json" warning would repeat here: the caller's line says it.
    with contextlib.redirect_stderr(io.StringIO()), plugin_environment(agent):
        return mezmo_agent_ledger.governance_problem(agent)


# Agents whose plugin runs where no shell variable reaches it: OpenCode's background service. Pi runs in the
# terminal that starts it, and the hooks of the others in their agent's process, which inherits the shell.
SHELLESS_AGENTS = ("opencode",)


@contextlib.contextmanager
def plugin_environment(agent: str) -> Iterator[None]:
    """The environment AGENT's plugin resolves its settings in: for one in SHELLESS_AGENTS, none of the shell's
    MEZMO_ variables, such as MEZMO_MCP_URL naming another environment (round 16). Restored after."""
    hidden = {name: value for name, value in os.environ.items() if name.startswith("MEZMO_")} \
        if agent in SHELLESS_AGENTS else {}
    for name in hidden:
        del os.environ[name]
    try:
        yield
    finally:
        os.environ.update(hidden)


def saved_config_unreadable() -> bool:
    """Whether ~/.mezmo/config.json is there but can't be read, which the hooks that follow it fail closed on."""
    # The hooks' "ignoring config.json" warning would repeat here: the caller's line says it once.
    with contextlib.redirect_stderr(io.StringIO()):
        config = codex_settings.read_config()
    return bool(config and config.get("unreadable"))


def unkeyed(report: Report, names: list, subject: str) -> None:
    """Mark NAMES' hooks as lacking the key they run with outside a smoke, by the FAIL line SUBJECT: finish() voids
    the pass of each one's smoke on it, whatever --check shows."""
    report.unkeyed = list(dict.fromkeys([*report.unkeyed, *names]))
    report.unkeyed_ids.append(check_id(report.group, subject))


def check_settings(report: Report, agents: tuple = ()) -> bool:
    """The shell variables the other agents read. Unset is a failure only when one of those is installed."""
    present = [agent for agent in agents if agent.readme not in OWN_SETUP and shutil.which(agent.binary)]
    saved, readers = [], []
    for agent in present:
        missing = missing_ledger_files(agent.readme)
        if missing:
            report.line("FAIL", f"{agent.name} Ledger files", f"{', '.join(missing)} missing beside its hook, so it does"
                        " not follow the settings setup saved", f"run ./mezmo-governance setup {agent.readme} again",
                        stops=False)
            unkeyed(report, [agent.name], f"{agent.name} Ledger files")
            continue
        try:
            (saved if reads_saved_settings(agent.readme) else readers).append(agent.name)
        except Unknown as error:
            # Its own config can't be parsed: that agent's FAIL; the report goes on for every other.
            report.line("FAIL", f"{agent.name} settings", f"can't tell which Mezmo settings it reads: {error}",
                        "fix the file, then run the doctor again", stops=False)
    if saved and saved_config_unreadable():
        # Their hooks fail closed on it, as ledger.ts and mezmo_agent_ledger.py do: every call is blocked.
        report.line("FAIL", "saved settings", f"{shown(codex_settings.config_path())} can't be read, so"
                    f" {', '.join(saved)} {'blocks' if len(saved) == 1 else 'block'} every call",
                    "fix or delete it, then run ./mezmo-governance setup <agent> again", stops=False)
        # Their smokes give the hook a key of its own: finish() voids such a smoke's pass on this FAIL, as for an
        # unset variable, also in a run --check filters to the smoke (round 13).
        unkeyed(report, saved, "saved settings")
    elif saved:
        # The key the hook would send, resolved as the hook does: governance on with none to send blocks every call.
        for agent in present:
            problem = saved_governance_problem(agent.readme) if agent.name in saved else None
            if problem:
                report.line("FAIL", f"{agent.name} saved settings", f"{problem}, so {agent.name} blocks every call",
                            f"run ./mezmo-governance setup {agent.readme} again", stops=False)
                unkeyed(report, [agent.name], f"{agent.name} saved settings")
    ready = True
    for name, fix in (
        ("MEZMO_GOVERNANCE_URL", f"export MEZMO_GOVERNANCE_URL={DEFAULT_URL}"),
        (
            "MEZMO_GOVERNANCE_TOKEN",
            'export MEZMO_GOVERNANCE_TOKEN="<service account token>", copied from the service account in Mezmo',
        ),
    ):
        try:
            value, where = setting(name)
        except hook.HookContractError:
            # Only the other agents read it: the Claude Code and Codex plugins are checked from their own setup.
            note = ("The Claude Code and Codex plugins use their own Mezmo setup (checked in their sections), and"
                    " OpenCode 2.x keeps its own copy.")
            if readers:
                report.line("FAIL", name, f"not set, and {', '.join(readers)} read it", f"{fix}. {note}")
                # Their smokes give the hook a key this shell lacks: finish() voids such a smoke's pass on this FAIL.
                unkeyed(report, readers, name)
            else:
                also = f"; {', '.join(saved)} {'reads' if len(saved) == 1 else 'read'} the settings setup saved" if saved else ""
                report.line("info", name, f"not set; no agent here reads it, so the check below is skipped{also}",
                            f"{fix} for one that does. {note}")
            ready = False
            continue
        if name == "MEZMO_GOVERNANCE_URL":
            problem = url_problem(value)
            if problem:
                report.line("FAIL", name, f"{shown_url(value)} {problem}", f"use {DEFAULT_URL}")
                if readers:
                    # Their smokes point the hook at a URL of their own, not this one: void such a pass too.
                    unkeyed(report, readers, name)
                ready = False
            else:
                local = " (local mock)" if local_url(value) else ""
                report.line("ok", name, f"{shown_url(value)}{local}{where}")
        else:
            report.line("ok", name, f"set (not shown){where}")
    for name, read in (
        ("MEZMO_GOVERNANCE_TIMEOUT_SECONDS", hook.timeout_seconds),
        ("MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS", hook.poll_interval_seconds),
    ):
        try:
            seconds = read()
        except hook.HookContractError as error:
            report.line("FAIL", name, str(error), "unset it, or set a number of seconds above zero", stops=False)
            continue
        raw = os.environ.get(name)
        if raw is None:
            report.line("ok", name, f"{seconds:g} s (default)")
        elif float(raw) != seconds:
            report.line("warn", name, f"{raw} is used as {seconds:g} s, the hooks' limit", f"set {seconds:g} or unset it")
        else:
            report.line("ok", name, f"{seconds:g} s")
    return ready


def get_without_key(url: str) -> int:
    request = Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with build_opener(hook.RefuseRedirect).open(request, timeout=REQUEST_SECONDS) as response:
            return response.status
    except HTTPError as error:
        return error.code


def probe_payload() -> dict:
    """The hook's own request for a made-up MCP call, doctor:probe."""
    run = str(uuid.uuid4())
    return hook.approval_payload(
        {
            "hook_event_name": "PreToolUse",
            "session_id": f"doctor-{run}",
            "tool_use_id": f"probe-{run}",
            "tool_name": "mcp__doctor__probe",
            "tool_input": {},
        }
    )


def check_mezmo(report: Report, ready: bool, probe: bool) -> None:
    if not ready:
        # A FAIL above stopped it; with none, as when no agent here reads the variables, finish() keeps this a skip.
        report.line("skip", "Mezmo", "not checked: set or fix MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN above",
                    stopped=True)
        return
    url = hook.status_url(str(uuid.uuid4()), governance_url())
    network = "check MEZMO_GOVERNANCE_URL and your network"
    try:
        status = get_without_key(url)
    except Exception as error:  # noqa: BLE001 - any failure means "not reached"
        report.line("FAIL", "Mezmo URL", f"not reached: {report.detail(str(error))}", network)
        return
    if status != 401:
        report.line(
            "FAIL",
            "Mezmo URL",
            f"a status check without a key got HTTP {status}, not 401, so this is not the authorize endpoint",
            f"use the full authorize URL, such as {DEFAULT_URL}",
        )
        return
    report.line("ok", "Mezmo URL", "reached; the endpoint asks for a key")

    try:
        status, body = mezmo_json("GET", url, None)
    except Exception as error:  # noqa: BLE001
        report.line("FAIL", "Mezmo token", f"no answer: {report.detail(str(error))}", network)
        return
    if status == 404:
        report.line("ok", "Mezmo token", "accepted (a made-up decision id gets HTTP 404)")
    else:
        report.line(
            "FAIL", "Mezmo token", report.failure(status, body),
            "check that the agent's service account has Governance permissions, then copy a fresh token from the service account in Mezmo",
        )
        return

    if not probe:
        report.line(
            "warn",
            "Mezmo agent",
            "not checked: a key can pass the check above and still belong to no agent",
            "run python3 tools/doctor.py --probe, which sends Mezmo one test call",
        )
        return
    try:
        status, body = mezmo_json("POST", hook.post_url(governance_url()), probe_payload())
    except TimeoutError:
        report.line(
            "warn",
            "Mezmo agent",
            f"no answer to the test call within {REQUEST_SECONDS:g} s; the policy may wait for a person",
            "decide or ignore the doctor:probe call in Mezmo",
        )
        return
    except Exception as error:  # noqa: BLE001
        report.line("FAIL", "Mezmo agent", f"no answer: {report.detail(str(error))}", network)
        return
    if status == 207 and body.get("approved") is not False:
        report.line(
            "FAIL",
            "Mezmo agent",
            report.failure(status, body, " without approved: false, which is not how Mezmo answers"),
            "check that MEZMO_GOVERNANCE_URL reaches Mezmo Governance, not a proxy or another server",
        )
        return
    if status == 207:
        report.line(
            "warn",
            "Mezmo agent",
            "the test call doctor:probe waits for a person; Mezmo found the agent and its policy",
            "decide or ignore the doctor:probe call in Mezmo",
        )
        return
    approved = body.get("approved")
    if status == 200 and isinstance(approved, bool):
        verdict = "approved" if approved else "denied"
        report.line("ok", "Mezmo agent", f"the test call doctor:probe was {verdict}; Mezmo logs it like any call")
        return
    fixes = {
        "ENOAGENT": "register an agent in Mezmo Governance with this service account, or use the token of the service account an agent uses",
        "EPOLICYUNASSIGNED": "assign a policy to the agent in Mezmo Governance",
        "EINVAL": "Mezmo refused the request format; update these plugins",
    }
    fix = fixes.get(hook.error_detail(body.get("code")), "check the agent and its policy in Mezmo")
    report.line("FAIL", "Mezmo agent", report.failure(status, body), fix)


# --- coding agents ------------------------------------------------------------

CLAUDE_EVENT = {
    "hook_event_name": "PreToolUse",
    "session_id": "doctor",
    "tool_use_id": "doctor-smoke",
    "tool_name": "Bash",
    "tool_input": {"command": "echo hi"},
}


def fail_closed(report: Report, subject: str, ok: bool, setting: str, example: str) -> None:
    if ok:
        report.line("ok", subject, f"fails closed ({setting})")
    else:
        report.line(
            "FAIL",
            subject,
            f"no {setting} on the PreToolUse hook, so a hook crash lets the tool run",
            f"add it as in {example}", stops=False,
        )


GUARD = "|| exit 2 guard"
# The guards the shipped configs end with: bash `|| exit 2` or `|| { ...; exit 2; }`, and PowerShell's
# `; if ($LASTEXITCODE -ne 0) { exit 2 }`. Each must end the command, so its exit 2 is the command's status.
BASH_GUARD = re.compile(r"\|\|\s*(?:exit 2|\{(?P<body>[^{}]*)\bexit 2;\s*\})\s*$")
POWERSHELL_GUARD = re.compile(r";\s*if\s*\(\s*\$LASTEXITCODE\s+-ne\s+0\s*\)\s*\{\s*exit 2\s*\}\s*$", re.I)


def guarded(command: str) -> bool:
    """Whether a hook crash makes the command exit 2; a substring test also took `|| exit 20`."""
    if re.search(r"(^|\s)#", command):
        return False
    bash = BASH_GUARD.search(command)
    if bash:
        return not re.search(r"\bexit\b", bash.group("body") or "")
    return POWERSHELL_GUARD.search(command) is not None


def old_guard(report: Report, subject: str, command: str, fix: str) -> None:
    """Warn about the guard before ec18454: install skips a config that has a Mezmo hook, so it stays until replaced."""
    if "hook failed; blocking" in command and "[ $s -eq 2 ]" not in command:
        report.line("warn", subject, 'the || exit 2 guard is the old one: a deliberate block also prints "hook failed"', fix)


class MezmoSetup(NamedTuple):
    """What a plugin's Mezmo setup saved, as its hooks read it. Never holds a key, only whether one is saved."""

    configured: bool
    # The Mezmo API base, such as https://api.mezmo.com, and its host, which keys are saved under.
    api: Optional[str]
    host: Optional[str]
    ledger: bool
    governance: bool
    pat: bool
    governance_key: bool


def mezmo_setup_state(report: Report, agent: str, mcp: Any, fix: str, account: Optional[str] = None) -> MezmoSetup:
    """Report the MCP URL in effect, the API host it gives, what is on and which keys are saved, for either plugin.

    mcp is the plugin's mezmo_settings.Setting. Only a key the hooks would send is read, and it is redacted.
    """
    source = "production, as nothing sets one" if mcp.source == "default" else f"from {mcp.source}"
    # The hooks' "ignoring config.json" warning would repeat on every read: the report says it once below.
    with contextlib.redirect_stderr(io.StringIO()):
        config = codex_settings.read_config()
        try:
            known: Optional[str] = codex_settings.key_scope(codex_settings.api_host(mcp.value or ""), codex_settings.check_account(account))
        except codex_settings.SettingsError:
            known = None
        # Per environment; an unknown one counts as on when governance is on anywhere, as in the hooks.
        governance = codex_settings.governance_on_for(known)
    try:
        api = codex_settings.api_base(mcp.value or "")
        # Keys are saved under the host and, in Claude Code, the account the directory names.
        host = codex_settings.key_scope(codex_settings.api_host(mcp.value or ""), codex_settings.check_account(account))
    except codex_settings.SettingsError as error:
        blocked = ", so every call is blocked" if governance else ""
        try:
            codex_settings.check_account(account)
            what = f"MCP URL {shown_url(mcp.value or '')} ({source})"
        except codex_settings.SettingsError:
            what = "MEZMO_ACCOUNT"
        report.line("FAIL" if governance else "warn", f"{agent} Mezmo", f"{what}: {error}{blocked}", fix)
        return MezmoSetup(config is not None, None, None, False, governance, False, False)
    report.line("info", f"{agent} Mezmo", f"MCP URL {shown_url(mcp.value or '')} ({source}), so the Mezmo API is {codex_settings.scope_label(host)}")
    if config is None:
        report.line("warn", f"{agent} Mezmo", f"not set up: there is no {shown(codex_settings.config_path())}, so the ledger, Mezmo MCP and governance are off", fix)
        return MezmoSetup(False, api, host, False, False, False, False)
    if config.get("unreadable"):
        report.line(
            "FAIL", f"{agent} Mezmo", f"{shown(codex_settings.config_path())} can't be read, so the ledger is off and the hooks block every call",
            f"fix or delete it, then {fix}",
        )
        return MezmoSetup(True, api, host, False, True, False, False)
    ledger = codex_settings.ledger_enabled()
    saved = {}
    for kind in codex_settings.KINDS:
        with contextlib.redirect_stderr(io.StringIO()):
            key = codex_settings.saved_key(kind, host)
        saved[kind] = bool(key.value)
        if key.value:
            # Whole, bare, in pieces and in each encoded form, as every other key the doctor holds.
            report.secret(key.value)
            report.line("info", f"{agent} {KEY_NAMES[kind]}", f"saved for {codex_settings.scope_label(host)} in {store_shown(key.source, kind, host)} (not shown)")
        else:
            report.line("info", f"{agent} {KEY_NAMES[kind]}", codex_settings.missing_key_reason(kind, host))
    if ledger:
        with contextlib.redirect_stderr(io.StringIO()):
            widened = codex_settings.keeps_outside_default()
            line = codex_settings.keep_output_line()
        report.line("warn" if widened else "info", f"{agent} ledger output", line,
                    "whatever those tools print is stored in the ledger, on your responsibility" if widened else "")
    if not governance:
        report.line("info", f"{agent} governance", "off (the default), so the hooks let every call run without asking Mezmo")
    else:
        with contextlib.redirect_stderr(io.StringIO()):
            chosen = codex_settings.governance_key(host)
        if chosen.problem:
            report.line(
                "FAIL", f"{agent} governance", f"on, but {chosen.problem}, so the hooks block every call",
                f"{fix}, or turn governance off there",
            )
        elif chosen.kind == codex_settings.GOVERNANCE:
            report.line("ok", f"{agent} governance", f"on, with a service token saved for {codex_settings.scope_label(host)}")
        else:
            report.line("ok", f"{agent} governance", f"on, with the personal access token saved for {codex_settings.scope_label(host)}")
    return MezmoSetup(True, api, host, ledger, governance, saved[codex_settings.PAT], saved[codex_settings.GOVERNANCE])


def claude_account(sources: list) -> Optional[str]:
    """MEZMO_ACCOUNT as Claude Code hands it to the plugin: from the env of its settings files, highest first (an
    empty value there names none and hides a lower one), else this shell. Unchecked: the setup state checks it."""
    name = codex_settings.ACCOUNT_ENV
    for source in sources:
        env = as_dict(source.data.get("env"))
        if name in env:
            return str(env.get(name) or "")
    return os.environ.get(name)


def claude_mcp_url(sources: list) -> Any:
    """MEZMO_MCP_URL as Claude Code hands it to the plugin: from the env of its settings files, highest first, else this shell."""
    name = codex_settings.MCP_URL_ENV
    for source in sources:
        value = str(as_dict(source.data.get("env")).get(name) or "").strip()
        if value:
            return codex_settings.Setting(value, f"{name} under env in {shown(source.path)}")
    value = (os.environ.get(name) or "").strip()
    if value:
        return codex_settings.Setting(value, f"{name} in this shell")
    return codex_settings.Setting(codex_settings.PRODUCTION_MCP_URL, "default")


def ledger_token_name(host: str) -> str:
    """The token the ledger hook sends for host, by name: the personal access token, else the service token."""
    if codex_settings.api_key_kind(host) == codex_settings.GOVERNANCE:
        return "the governance service token"
    return "the personal access token"


def ledger_token_fix(setup_fix: str, host: str) -> str:
    """The fix for a ledger refusal: setup again with a current one of the token the ledger hook sends (sd:14195)."""
    where = codex_settings.GOVERNANCE_WHERE if codex_settings.api_key_kind(host) == codex_settings.GOVERNANCE \
        else codex_settings.PAT_WHERE
    return f"{setup_fix} with a current {ledger_token_name(host).removeprefix('the ')} ({where})"


def check_ledger_batch(report: Report, subject: str, url: str, key: str, fix: str, failed: str = "FAIL",
                       token: str = "the personal access token") -> None:
    """POST the ledger an empty batch with token, named for the output, which records nothing."""
    headers = {"Accept": "application/json", "Authorization": codex_settings.authorization(key), "Content-Type": "application/json"}
    request = Request(url, data=b"[]", headers=headers, method="POST")
    try:
        with build_opener(hook.RefuseRedirect).open(request, timeout=REQUEST_SECONDS) as response:
            status, body = response.status, response.read()
    except HTTPError as error:
        status, body = error.code, error.read()
    except Exception as error:  # noqa: BLE001 - any failure means "not reached"
        report.line(failed, subject, f"{shown_url(url)} not reached: {report.detail(str(error))}", "check the MCP URL and your network")
        return
    try:
        accepted = json.loads(body).get("accepted")
    except (ValueError, AttributeError):
        accepted = None
    # The number 0 only: in Python false == 0 and 0.0 == 0, and neither is how the ledger answers.
    if status == 202 and type(accepted) is int and accepted == 0:
        report.line("ok", subject, f"{shown_url(url)} accepted an empty batch with {token}; nothing was recorded")
    elif status in (401, 403):
        report.line(failed, subject, f"{shown_url(url)} rejected {token} (HTTP {status})", fix)
    else:
        report.line(failed, subject, f"{shown_url(url)} answered an empty batch with HTTP {status}, not 202 with accepted 0", "check the MCP URL")


def claude_ledger(report: Report, state: MezmoSetup) -> bool:
    """Check the plugin's ledger as ledger.py finds it: on in config.json, with the personal access token for the API host.

    Returns whether it sends.
    """
    fix = ledger_token_fix(CLAUDE_SETUP_FIX, state.host or "")
    if not state.configured or state.api is None:
        report.line("skip", "Claude Code ledger", "off: Mezmo is not set up")
        return False
    if not state.ledger:
        report.line("ok", "Claude Code ledger", "off: turn it on with /mezmo:setup ledger")
        return False
    # The personal access token, else the governance service token: the ledger hook sends either (sd:14195).
    key = codex_settings.api_key(state.host or "").value or ""
    if not key:
        # The read error of an unreadable key, never "none saved" (sd:14195).
        report.line("warn", "Claude Code ledger", f"on, but {codex_settings.api_key_problem(state.host or '')}, so nothing is recorded", fix)
        return False
    check_ledger_batch(report, "Claude Code ledger", state.api + LEDGER_PATH, key, fix,
                       token=ledger_token_name(state.host or ""))
    return True


# Where each plugin's ledger hook keeps its last send: a field of its session state files.
LAST_SEND_FIELD = "ledger_last_send"
CLAUDE_STATE_DIR = Path(".mezmo") / "governance" / "sessions"
CODEX_STATE_DIR = Path(".mezmo") / "governance" / "codex-sessions"
# A harmless call that makes the hooks check and record something.
TEST_COMMAND = "printf 'mezmo-onboarding-test\\n'"


def ledger_last_send(report: Report, subject: str, folder: Path, agent: str, fix: str) -> None:
    """Report the newest last send a ledger hook kept in its session state: proof the hooks themselves send.

    It never holds the key or an event: the time, the URL's host, the HTTP status or error, and the event count.
    """
    # By the send's own time: governance rewrites session files too, so their modification time can't tell.
    last = None
    try:
        files = list(folder.glob("*.json"))
    except OSError:
        files = []
    for path in files:
        found = as_dict(read_json(path)).get(LAST_SEND_FIELD)
        if isinstance(found, dict) and (last is None or str(found.get("ts", "")) > str(last.get("ts", ""))):
            last = found
    if last is None:
        report.line("info", subject, "no send recorded yet", f"in a new {agent} session, ask it to run `{TEST_COMMAND}`, then run doctor again")
        return
    try:
        when = datetime.fromisoformat(str(last.get("ts"))).astimezone(timezone.utc)
        today = datetime.now(timezone.utc).date()
        stamp = when.strftime("%H:%M:%S UTC" if when.date() == today else "%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        stamp = "at an unknown time"
    count = last.get("events")
    events = f"{count} event{'' if count == 1 else 's'}" if isinstance(count, int) else "unknown events"
    host = f" to {last['host']}" if last.get("host") else ""
    status = last.get("status")
    if status == 202:
        report.line("ok", subject, f"{stamp}{host}, HTTP 202, {events}")
    elif status in (401, 403):
        report.line("FAIL", subject, f"{stamp}{host}, HTTP {status}, {events}: the ledger rejected the key, a wrong key or one for another account", fix)
    elif status is None:
        report.line("FAIL", subject, f"{stamp}{host} failed, {events}: {report.detail(str(last.get('error') or 'no answer'))}",
                    "check the MCP URL and your network")
    else:
        report.line("FAIL", subject, f"{stamp}{host}, HTTP {status}, {events}, not 202", "check the MCP URL")


LEDGER_ACCOUNT_ENV = "MEZMO_LEDGER_ACCOUNT"
CODEX_DAEMON = (
    "; Codex's app-server daemon keeps the environment it started with, even for a new terminal,"
    ' so also run pkill -f "codex app-server" to reset it'
)


def ledger_leftovers(report: Report, agent: str, sources: list, fix: str = "") -> None:
    """Warn about MEZMO_LEDGER_ACCOUNT in `sources`, [(where, environment)], highest first: 0.6.0 and later never read it."""
    where = next((where for where, env in sources if str(env.get(LEDGER_ACCOUNT_ENV) or "").strip()), None)
    if where is not None:
        report.line("warn", f"{agent} ledger account", f"{LEDGER_ACCOUNT_ENV} is set {where}, but unused since 0.6.0", f"remove it{fix}")


def state_folder(default: Path) -> Path:
    """Where a ledger hook keeps its session state: MEZMO_GOVERNANCE_STATE_DIR, else `default` under HOME."""
    configured = (os.environ.get("MEZMO_GOVERNANCE_STATE_DIR") or "").strip()
    return Path(configured).expanduser() if configured else home() / default


def check_claude_code(report: Report, version: Optional[tuple]) -> Optional[list]:
    root = claude_dir()
    settings = as_dict(read_json(root / "settings.json"))
    sources = claude_settings()
    managed = [source for source in sources if source.managed]
    # Managed allowManagedHooksOnly runs only managed hooks and plugins managed enabledPlugins forces on;
    # strictPluginOnlyCustomization with hooks drops user and project hooks but keeps plugin ones.
    only_managed = next((s.path for s in managed if s.data.get("allowManagedHooksOnly") is True), None)
    strict = next(
        (s.path for s in managed if s.data.get("strictPluginOnlyCustomization") is True
         or "hooks" in as_list(s.data.get("strictPluginOnlyCustomization"))),
        None,
    )
    registry = as_dict(read_json(root / "plugins" / "installed_plugins.json"))
    smokes = []
    plugins = [key for key in as_dict(registry.get("plugins")) if key.startswith(CLAUDE_PLUGINS)]
    state: Optional[MezmoSetup] = None
    forced = {
        key for key in plugins
        if next((s.data["enabledPlugins"][key] for s in managed if key in as_dict(s.data.get("enabledPlugins"))), None) is True
    }
    # Only an enabled plugin runs its ledger hook, so only that one's ledger is checked.
    enabled_plugins = []
    for key in plugins:
        install = as_dict((as_list(registry["plugins"][key]) or [None])[0])
        folder = Path(str(install.get("installPath") or ""))
        # The highest settings file that names the plugin decides.
        decider = next((s for s in sources if key in as_dict(s.data.get("enabledPlugins"))), None)
        enabled = decider is not None and decider.data["enabledPlugins"][key] is True
        if enabled:
            enabled_plugins.append(key)
            report.line("ok", "Claude Code plugin", f"{key} is installed and enabled")
        elif decider is not None and decider.path != root / "settings.json":
            report.line(
                "FAIL", "Claude Code plugin", f"{shown(decider.path)} turns {key} off, {UNGOVERNED}", f"remove {key} from enabledPlugins there",
            )
        else:
            report.line("FAIL", "Claude Code plugin", f"{key} is installed but not enabled, {UNGOVERNED}", "enable it in /plugin")
        if only_managed and key not in forced:
            report.line(
                "FAIL", "Claude Code plugin",
                f"{shown(only_managed)} sets allowManagedHooksOnly and does not force {key} on, {UNGOVERNED}",
                f'ask your administrator to set "{key}": true under enabledPlugins in managed settings', stops=False,
            )
        hooks = as_dict(as_dict(read_json(folder / "hooks" / "hooks.json")).get("hooks"))
        # The older plugin ran mezmo_governance_hook.py, the current one governance_hook.py.
        found = mezmo_handlers(hooks.get("PreToolUse"), script=CLAUDE_HOOK_FILE) or mezmo_handlers(hooks.get("PreToolUse"))
        if not found:
            report.line("FAIL", "Claude Code plugin", f"no PreToolUse hook in {shown(folder)}", "reinstall the plugin")
            continue
        scripts = []
        for *_, handler in found:
            command = str(handler.get("command")).replace("${CLAUDE_PLUGIN_ROOT}", str(folder))
            scripts.append(hook_path(command, CLAUDE_HOOK_FILE))
            smokes.append(Smoke("Claude Code", scripts[-1], CLAUDE_EVENT))
        blocks = all(handler.get("onFailure") == "block" for *_, handler in found)
        # The older mezmo-governance plugin's mezmo_governance_hook.py denies with no key; governance_hook.py asks
        # Mezmo only while /mezmo:setup has governance on.
        current = enabled and any(script.name == CLAUDE_HOOK_FILE for script in scripts)
        if current and state is None:
            state = mezmo_setup_state(report, "Claude Code", claude_mcp_url(sources), CLAUDE_SETUP_FIX,
                              claude_account(sources))
        if not blocks or not current or (state is not None and state.governance):
            fail_closed(report, "Claude Code plugin", blocks, 'onFailure: "block"', "claude-code/hooks/hooks.json")
        else:
            report.line("info", "Claude Code plugin", 'onFailure: "block" blocks a hook crash once governance is on')
    found = mezmo_handlers(as_dict(settings.get("hooks")).get("PreToolUse"))
    for *_, handler in found:
        report.line("ok", "Claude Code settings", f"PreToolUse hook in {shown(root / 'settings.json')}")
        fail_closed(
            report,
            "Claude Code settings",
            handler.get("onFailure") == "block",
            'onFailure: "block"',
            "claude-code/hooks/hooks.json",
        )
        smokes.append(Smoke("Claude Code", hook_path(str(handler["command"])), CLAUDE_EVENT))
        if only_managed or strict:
            switch = "allowManagedHooksOnly" if only_managed else "strictPluginOnlyCustomization"
            report.line(
                "FAIL", "Claude Code settings", f"{shown(only_managed or strict)} sets {switch}, which drops this hook, {UNGOVERNED}",
                "install the mezmo plugin instead (claude-code/README.md)", stops=False,
            )
    if not plugins and not found:
        return None
    if enabled_plugins and state is None:
        state = mezmo_setup_state(report, "Claude Code", claude_mcp_url(sources), CLAUDE_SETUP_FIX,
                              claude_account(sources))
    if state is not None and claude_ledger(report, state):
        ledger_last_send(report, "Claude Code ledger last send", state_folder(CLAUDE_STATE_DIR), "Claude Code",
                         ledger_token_fix(CLAUDE_SETUP_FIX, state.host or ""))
    if enabled_plugins:
        ledger_leftovers(
            report, "Claude Code",
            [(f"under env in {shown(source.path)}", as_dict(source.data.get("env"))) for source in sources]
            + [("in this shell", os.environ)],
        )
    for source in sources:
        if source.data.get("disableAllHooks") is not True:
            continue
        # Outside managed settings, disableAllHooks spares plugins that managed enabledPlugins forces on.
        if not source.managed and not found and plugins and set(plugins) <= forced:
            continue
        report.line("FAIL", "Claude Code hooks", f"{shown(source.path)} sets disableAllHooks, {UNGOVERNED}", "remove disableAllHooks",
                    stops=False)
    return smokes


def codex_hooks(binary: str) -> list:
    """The hooks `codex app-server` lists, each with its key, trust status and command.

    Codex hashes a normalized form of each hook, so only Codex can say whether a
    saved trusted_hash still matches.
    """
    requests = [
        {"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "mezmo-doctor", "version": "1"}}},
        {"method": "initialized"},
        {"id": 2, "method": "hooks/list", "params": {"cwds": [str(home())]}},
    ]
    try:
        server = subprocess.Popen(
            [binary, "app-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
    except OSError as error:
        raise Unknown(f"could not start codex app-server: {error}") from error
    timer = threading.Timer(APP_SERVER_SECONDS, server.kill)
    timer.start()
    try:
        # Codex drops a request still open when stdin closes, so stdin stays open until the answer.
        server.stdin.write("".join(json.dumps(request) + "\n" for request in requests))  # type: ignore[union-attr]
        server.stdin.flush()  # type: ignore[union-attr]
        for line in server.stdout:  # type: ignore[union-attr]
            answer = as_dict(json.loads(line))
            if answer.get("id") != 2:
                continue
            if "error" in answer:
                raise Unknown(f"codex app-server refused hooks/list: {hook.error_detail(as_dict(answer['error']).get('message'))}")
            entries = as_list(as_dict(answer.get("result")).get("data"))
            return [as_dict(item) for entry in entries for item in as_list(as_dict(entry).get("hooks"))]
    except (OSError, ValueError) as error:
        raise Unknown(f"codex app-server gave no answer: {hook.error_detail(str(error))}") from error
    finally:
        timer.cancel()
        server.kill()
        server.wait()
    raise Unknown(f"codex app-server gave no answer to hooks/list (the doctor waits {APP_SERVER_SECONDS:g} s)")


def codex_listed() -> tuple:
    """(the hooks `codex app-server` lists, "") or (None, why they could not be read)."""
    binary = shutil.which("codex")
    if binary is None:
        return None, "codex is not on PATH"
    try:
        return codex_hooks(binary), ""
    except Unknown as error:
        return None, str(error)


def codex_trust(report: Report, subject: str, item: dict, fix: str) -> None:
    """One line for a hook Codex lists: Codex runs it only when it is on and trusted with its current hash."""
    status = item.get("trustStatus")
    if item.get("enabled") is False:
        report.line("FAIL", subject, f"the PreToolUse hook is turned off in /hooks, so Codex skips it, {UNGOVERNED}", fix)
    elif status in ("trusted", "managed"):
        report.line("ok", subject, f"the PreToolUse hook is {status}")
    elif status == "modified":
        report.line("FAIL", subject, f"the PreToolUse hook changed since you trusted it, so Codex skips it, {UNGOVERNED}", fix)
    else:
        report.line("FAIL", subject, f"the PreToolUse hook is not trusted, so Codex skips it, {UNGOVERNED}", fix)


def check_codex_plugin(report: Report, plugins: list, hooks: Optional[list], why: str) -> list:
    """The native install: `codex plugin add` records it under [plugins."<name>@<marketplace>"].

    The plugin has a second PreToolUse hook, the ledger's, which governs nothing: only a hook that runs the
    governance script is checked and smoked.
    """
    smokes: list = []
    trust_fix = "start codex, run /hooks, and trust all six Mezmo hooks"
    for plugin in plugins:
        report.line("ok", "Codex plugin", f"{plugin} is installed")
    old = [plugin for plugin in plugins if plugin.startswith("mezmo-governance@")]
    for plugin in old:
        # Renamed to mezmo in 0.14.0. Codex keeps the old one, hooks and all, and never says it gets no more updates.
        # It goes last, so its governance hook runs until the new one is trusted.
        # Setup comes after: the saved mezmo-setup command looks only for the old one until setup writes it again.
        new = f"mezmo@{plugin.partition('@')[2]}"
        remove = f"codex plugin remove {plugin}, and ask Codex to set up Mezmo again (your tokens stay)"
        if len(old) < len(plugins):
            report.line("warn", "Codex plugin name", f"{plugin}, the plugin's old name, is installed beside the new one:"
                        " once you trust both, every Mezmo hook runs twice", f"trust all five hooks of {new} in /hooks, then run {remove}")
        else:
            report.line("warn", "Codex plugin name", f"{plugin} is the plugin's old name and gets no updates",
                        f"run codex plugin marketplace upgrade {new.partition('@')[2]}, then codex plugin add {new}, start"
                        f" codex and trust all five hooks of {new} in /hooks, then run {remove}")
    if hooks is None:
        report.line("info", "Codex plugin trust", f"not checked: {why}", trust_fix)
        return smokes
    for plugin in plugins:
        found = [
            item for item in hooks
            if item.get("pluginId") == plugin and item.get("eventName") == "preToolUse" and mezmo_handlers([{"command": item.get("command")}])
        ]
        if not found:
            report.line(
                "FAIL", "Codex plugin trust", f"Codex lists no PreToolUse hook for {plugin}, {UNGOVERNED}",
                f'set enabled = true under [plugins."{plugin}"] in {shown(codex_dir() / "config.toml")}, or run codex plugin add {plugin}',
            )
        for item in found:
            codex_trust(report, "Codex plugin trust", item, trust_fix)
            smokes.append(Smoke("Codex", hook_path(str(item.get("command"))), CLAUDE_EVENT))
    return smokes


def check_codex(report: Report, version: Optional[tuple]) -> Optional[list]:
    path = codex_dir() / "hooks.json"
    found = mezmo_handlers(as_dict(as_dict(read_json(path)).get("hooks")).get("PreToolUse"))
    config = read_text(codex_dir() / "config.toml") or ""
    plugins = re.findall(r'^\[plugins\."(mezmo(?:-governance)?@[^"]+)"\][ \t]*$', config, re.M)
    if not found and not plugins:
        return None
    features = toml_table(config, "features") or ""
    if re.search(r"^\s*hooks\s*=\s*false\b", features, re.M):
        report.line(
            "FAIL", "Codex hooks", f"hooks = false under [features] turns every hook off, {UNGOVERNED}",
            f"remove it from {shown(codex_dir() / 'config.toml')}",
        )
    smokes = []
    hooks, why = codex_listed()
    trust_fix = "start codex, run /hooks, and trust the six Mezmo hook entries"
    for g, h, _, handler in found:
        command = str(handler.get("command"))
        report.line("ok", "Codex hook", f"PreToolUse hook in {shown(path)}")
        fail_closed(report, "Codex hook", guarded(command), GUARD, "codex/hooks.example.json")
        old_guard(
            report, "Codex guard", command,
            f"run {LAUNCHER} uninstall codex, then install codex, then trust the new hook in /hooks",
        )
        key = f":pre_tool_use:{g}:{h}"
        state = toml_table(config, f'hooks.state."{path}{key}"')
        listed = [
            item for item in hooks or []
            if same_file(item.get("sourcePath"), path) and str(item.get("key", "")).endswith(key)
        ]
        if listed:
            codex_trust(report, "Codex trust", listed[0], trust_fix)
        elif hooks is not None:
            report.line("FAIL", "Codex trust", f"Codex lists no PreToolUse hook at {shown(path)}{key}, {UNGOVERNED}", trust_fix)
        elif state is None or not re.search(r"^\s*trusted_hash\s*=", state, re.M):
            report.line("FAIL", "Codex trust", f"the hook is not trusted, so Codex skips it, {UNGOVERNED}", trust_fix)
        else:
            # A saved hash outlives an edit to the hook; only Codex can compare it.
            report.line("info", "Codex trust", f"not checked: {why}; config.toml has a trusted_hash, but it may be for an older hook", trust_fix)
        smokes.append(Smoke("Codex", hook_path(command), CLAUDE_EVENT))
    if plugins:
        smokes += check_codex_plugin(report, plugins, hooks, why)
    check_codex_ledger(report, hooks)
    check_codex_mcp(report, version)
    return smokes


def codex_mcp_setting(report: Report) -> Optional[Any]:
    """The MCP URL the Codex hooks follow, or None when Codex's config.toml can't be read."""
    try:
        found = codex_settings.mcp_url(CODEX)
        return found if found.source == "default" else found._replace(source=shown(Path(found.source)))
    except codex_settings.SettingsError as error:
        with contextlib.redirect_stderr(io.StringIO()):
            governance = codex_settings.governance_on_for(None)
        if governance:
            report.line("FAIL", "Codex Mezmo", f"{error}, so with governance on the Codex hooks block every call", CODEX_SETUP_FIX)
        else:
            report.line("warn", "Codex Mezmo", f"{error}, so the Codex ledger and Mezmo MCP are off", CODEX_SETUP_FIX)
        return None


def check_codex_ledger(report: Report, hooks: Optional[list]) -> None:
    """What Codex's Mezmo setup saved, whether the ledger takes an empty batch, and whether Codex trusts its hooks.

    The ledger hook can never block a call, so its problems are warnings.
    """
    ledger_leftovers(report, "Codex", [("in this shell", os.environ)], CODEX_DAEMON)
    mcp = codex_mcp_setting(report)
    state = None if mcp is None else mezmo_setup_state(report, "Codex", mcp, CODEX_SETUP_FIX)
    fix = ledger_token_fix(f"{CODEX_SETUP_FIX},", (state.host or "") if state is not None else "")
    if state is None or state.api is None:
        report.line("skip", "Codex ledger", "off: the Codex hooks can't tell where to send (above)")
    elif not state.configured:
        report.line("skip", "Codex ledger", "off: Mezmo is not set up")
    elif not state.ledger:
        report.line("ok", "Codex ledger", "off: setup turned it off")
    elif not codex_settings.api_key(state.host or "").value:
        # The personal access token, else the governance service token: the ledger hook sends either (sd:14195).
        report.line("warn", "Codex ledger", f"on, but {codex_settings.api_key_problem(state.host or '')}, so nothing is recorded", fix)
    else:
        key = codex_settings.api_key(state.host or "").value or ""
        check_ledger_batch(report, "Codex ledger", state.api + LEDGER_PATH, key, fix, failed="warn",
                           token=ledger_token_name(state.host or ""))
        ledger_last_send(report, "Codex ledger last send", state_folder(CODEX_STATE_DIR), "Codex", fix)
    if hooks is None:
        return
    fix = "start codex, run /hooks, and trust all six Mezmo hooks"
    listed = [
        item for item in hooks
        if item.get("eventName") in ("preToolUse", "postToolUse", "sessionStart", "stop")
        and mezmo_handlers([{"command": item.get("command")}], script=CODEX_LEDGER_FILE)
    ]
    if not listed:
        report.line("warn", "Codex ledger trust", "Codex lists no ledger hook, so nothing is recorded", f"run {LAUNCHER} install codex")
        return
    skipped = [
        f"{item.get('eventName')} ({'off' if item.get('enabled') is False else item.get('trustStatus') or 'untrusted'})"
        for item in listed
        if item.get("enabled") is False or item.get("trustStatus") not in ("trusted", "managed")
    ]
    if skipped:
        report.line("warn", "Codex ledger trust", f"Codex skips the ledger hook for {', '.join(skipped)}, so those calls are not recorded", fix)
    else:
        report.line("ok", "Codex ledger trust", f"{len(listed)} ledger hooks are trusted")


CODEX_MCP_FIX = CODEX_SETUP_FIX
MCP_SECONDS = 10.0


def codex_mcp_server(text: str) -> Optional[dict]:
    """[mcp_servers.mezmo] from config.toml, or None. Without tomllib, only its flat string keys."""
    if mezmo_setup.tomllib is not None:
        try:
            data = mezmo_setup.tomllib.loads(text)
        except ValueError as error:
            raise Unknown(f"could not parse {shown(mezmo_setup.codex_config_path())}: {error}") from error
        server = as_dict(data.get("mcp_servers")).get("mezmo")
        return server if isinstance(server, dict) else None
    table = toml_table(text, "mcp_servers.mezmo")
    if table is None:
        return None
    server: dict = {}
    for key, value in re.findall(r"^\s*([A-Za-z_]+)\s*=\s*(.+?)\s*$", table, re.M):
        strings = re.findall(r'"((?:[^"\\]|\\.)*)"', value)
        if value.startswith("["):
            server[key] = strings
        elif value.startswith("{"):
            server[key] = dict(re.findall(r'([A-Za-z0-9_-]+)\s*=\s*"((?:[^"\\]|\\.)*)"', value))
        elif strings:
            server[key] = json.loads(f'"{strings[0]}"')
        elif value in ("true", "false"):
            server[key] = value == "true"
    return server


# The first Codex that hands an MCP header helper the variables its entry grants.
CODEX_GRANTS = (0, 174, 0)
# What Codex (0.174 and later) passes a helper whose entry grants variables (codex-rs/rmcp-client/src/utils.rs).
CODEX_HELPER_ENV = ("HOME", "LOGNAME", "PATH", "SHELL", "USER", "__CF_USER_TEXT_ENCODING", "LANG", "LC_ALL", "TERM", "TMPDIR", "TZ")


def codex_dotenv() -> dict:
    """Codex's .env, which it loads into its own environment at startup."""
    try:
        text = codex_settings.codex_env_path().read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return {}
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        name, _, value = line.partition("=")
        if name and not name.startswith("#") and _:
            values[name.strip()] = value.strip().strip("'\"")
    return values


# The header helper setup copies from codex/, with the settings loader it imports.
OWN_HEADER_HELPER = ("mezmo_mcp_headers.py", "mezmo_settings.py")


def is_own_header_helper(helper: str) -> bool:
    """Whether HELPER is setup's own, as this checkout has it: both files byte for byte, since a name proves nothing."""
    path = Path(helper.strip())
    try:
        return path.name == OWN_HEADER_HELPER[0] and all(
            (path.parent / name).read_bytes() == (REPO / "codex" / name).read_bytes() for name in OWN_HEADER_HELPER)
    except (OSError, ValueError):
        return False


def codex_mcp_headers(server: dict, version: Optional[tuple] = None) -> tuple:
    """(headers, how they were found) the way this Codex builds them, or (None, why not)."""
    helper = server.get("http_headers_helper")
    if isinstance(helper, str) and helper.strip():
        if os.name == "nt":
            return None, "http_headers_helper (not run: Windows)"
        # Codex runs it with only its defaults and the granted variables, from its own environment, which includes
        # its .env: directly when the entry grants any, else with sh -c.
        grants = server.get("http_headers_helper_env_vars")
        if version is not None and tuple(version[:3]) < CODEX_GRANTS:
            # An older Codex ignores the grant: sh -c, its defaults only.
            grants = None
        dotenv = codex_dotenv()
        env = {name: os.environ[name] for name in CODEX_HELPER_ENV if name in os.environ}
        for name in grants if isinstance(grants, list) else []:
            # Codex loads .env over its own environment.
            value = dotenv.get(str(name)) or os.environ.get(str(name))
            if value:
                env[str(name)] = value
        if isinstance(grants, list):
            command, how = [helper], "http_headers_helper, with its grant"
        else:
            command, how = ["sh", "-c", helper], "http_headers_helper"
        try:
            result = subprocess.run(
                command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=MCP_SECONDS, check=False, env=env,
            )
        except subprocess.TimeoutExpired:
            return None, f"http_headers_helper did not finish within {MCP_SECONDS:g} s"
        except (OSError, subprocess.SubprocessError) as error:
            # Its text quotes the command, which can hold a key: the reason alone.
            return None, f"http_headers_helper did not run: {getattr(error, 'strerror', None) or type(error).__name__}"
        if result.returncode != 0:
            # Setup's own helper prints only a fixed reason, never the key. Another helper's stderr can print the
            # token or a variable Codex grants it, so it is never shown.
            last = (result.stderr.strip().splitlines() or [""])[-1]
            if last and is_own_header_helper(helper):
                return None, f"http_headers_helper exited {result.returncode}: {last}"
            return None, f"http_headers_helper exited {result.returncode}; run it by hand to see its error"
        try:
            headers = json.loads(result.stdout)
        except ValueError:
            headers = None
        if not isinstance(headers, dict) or not all(isinstance(value, str) for value in headers.values()):
            return None, "http_headers_helper did not print a JSON object of strings"
        return headers, how
    headers = {str(name): str(value) for name, value in as_dict(server.get("http_headers")).items()}
    how = "a static http_headers Authorization" if any(name.lower() == "authorization" for name in headers) else "no Authorization header"
    for name, variable in as_dict(server.get("env_http_headers")).items():
        headers[str(name)] = os.environ.get(str(variable), "")
        how = f"env_http_headers from {variable}"
    variable = server.get("bearer_token_env_var")
    if isinstance(variable, str) and variable:
        if not os.environ.get(variable):
            return None, f"bearer_token_env_var {variable}, which this shell does not set (and Codex's daemon may not either)"
        headers["Authorization"] = "Bearer " + os.environ[variable]
        how = f"bearer_token_env_var {variable}"
    return headers, how


def mcp_initialize(url: str, headers: dict) -> tuple:
    """(HTTP status, whether the body holds a JSON-RPC result) for an MCP initialize request."""
    body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "mezmo-doctor", "version": "1"}},
    }).encode()
    request = Request(url, data=body, method="POST", headers={
        **headers, "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
    })
    try:
        with build_opener(hook.RefuseRedirect).open(request, timeout=REQUEST_SECONDS) as response:
            status, raw = response.status, response.read(65536)
    except HTTPError as error:
        return error.code, False
    return status, b'"result"' in raw


def check_codex_mcp(report: Report, version: Optional[tuple] = None) -> None:
    """The Mezmo MCP server Codex connects to: configured, its URL, how it authenticates, and an initialize call.

    Only investigations read it, so its problems are warnings.
    """
    path = mezmo_setup.codex_config_path()
    try:
        text = read_text(path) or ""
        server = codex_mcp_server(text)
    except Unknown as error:
        report.line("warn", "Codex MCP", str(error))
        return
    if server is None:
        report.line("warn", "Codex MCP", f"no mezmo MCP server in {shown(path)}, so investigations can't read the ledger", CODEX_MCP_FIX)
        return
    url = server.get("url")
    if not isinstance(url, str) or not url:
        report.line("warn", "Codex MCP", f"[mcp_servers.mezmo] in {shown(path)} has no url", CODEX_MCP_FIX)
        return
    owner = "written by setup" if mezmo_setup.mcp_tables(text.splitlines())[1] else "not written by setup"
    report.line("info", "Codex MCP", f"server mezmo at {shown_url(url)} ({owner})")
    # Codex reads its .env (the helper's grant) only when its process starts, and [mcp_servers] when a session does.
    report.line("info", "Codex MCP session", "quit Codex completely and start it again to use the Mezmo MCP if setup changed it since Codex started")
    tools = server.get("enabled_tools")
    if isinstance(tools, list) and "open_investigation" not in tools:
        report.line("warn", "Codex MCP tools", "enabled_tools leaves out open_investigation, which investigations open with", CODEX_MCP_FIX)
    if server.get("enabled") is False:
        report.line("warn", "Codex MCP", "enabled = false, so Codex does not connect", CODEX_MCP_FIX)
        return
    if url_problem(url):
        report.line("warn", "Codex MCP", f"{shown_url(url)} {url_problem(url)}", CODEX_MCP_FIX)
        return
    if isinstance(server.get("http_headers_helper"), str) and server.get("http_headers_helper_env_vars") is None:
        report.line(
            "warn", "Codex MCP grant", "the entry grants its header helper nothing, so the token goes to any URL a project"
            " .codex/config.toml, a profile or -c sets", CODEX_MCP_FIX,
        )
    if version is not None and tuple(version[:3]) < CODEX_GRANTS and isinstance(server.get("http_headers_helper_env_vars"), list):
        report.line(
            "warn", "Codex MCP grant", f"Codex {'.'.join(map(str, version[:3]))} is older than"
            f" {'.'.join(map(str, CODEX_GRANTS))}, so it doesn't hand the helper its variable and Mezmo MCP gets no token",
            "upgrade Codex: brew upgrade --cask codex, or npm install -g @openai/codex",
        )
    headers, how = codex_mcp_headers(server, version)
    if headers is None:
        report.line("warn", "Codex MCP auth", how, CODEX_MCP_FIX)
        return
    report.line("info", "Codex MCP auth", how)
    for value in headers.values():
        # Whole, bare, in pieces and in each encoded form, as every other key the doctor holds.
        report.secret(value)
    try:
        status, result = mcp_initialize(url, headers)
    except (OSError, ValueError, http.client.HTTPException) as error:
        # A reply cut off in its status line or body raises an HTTPException, whose text can quote the
        # server's bytes, such as BadStatusLine's line, and http.client refuses a header with a line break
        # by a ValueError that quotes the header, escaped: name each by its type only. Only an OSError,
        # such as a refused connection, keeps its reason, which names no header.
        cause = getattr(error, "reason", error) if isinstance(error, OSError) else type(error).__name__
        report.line("warn", "Codex MCP connect", f"{shown_url(url)} was not reached: {cause}")
        return
    if status in (401, 403):
        report.line("warn", "Codex MCP connect", f"{shown_url(url)} refused the key (HTTP {status})", CODEX_MCP_FIX)
    elif status == 200 and result:
        report.line("ok", "Codex MCP connect", f"{shown_url(url)} answered initialize (HTTP 200)")
    else:
        report.line("warn", "Codex MCP connect", f"{shown_url(url)} answered initialize with HTTP {status}", "check the MCP URL")


def same_file(text: Any, path: Path) -> bool:
    return isinstance(text, str) and (Path(text) == path or Path(text).resolve() == path.resolve())


def check_cursor(report: Report, version: Optional[tuple]) -> Optional[list]:
    path = cursor_dir() / "hooks.json"
    found = mezmo_handlers(as_dict(as_dict(read_json(path)).get("hooks")).get("preToolUse"))
    if not found:
        return None
    event = {
        "hook_event_name": "preToolUse",
        "conversation_id": "doctor",
        "tool_use_id": "doctor-smoke",
        "tool_name": "Shell",
        "tool_input": {"command": "echo hi"},
    }
    smokes = []
    for *_, handler in found:
        report.line("ok", "Cursor hook", f"preToolUse hook in {shown(path)}")
        fail_closed(report, "Cursor hook", handler.get("failClosed") is True, "failClosed: true", "cursor/hooks.example.json")
        smokes.append(Smoke("Cursor", hook_path(str(handler["command"])), event))
    return smokes


def check_gemini(report: Report, version: Optional[tuple]) -> Optional[list]:
    path = gemini_dir() / "settings.json"
    extension = gemini_dir() / "extensions" / "mezmo-governance"
    found = [
        (path, handler, hook_path(str(handler.get("command"))))
        for *_, handler in mezmo_handlers(as_dict(as_dict(read_json(path)).get("hooks")).get("BeforeTool"))
    ]
    found += [
        (extension, handler, extension / HOOK_FILE)
        for *_, handler in mezmo_handlers(
            as_dict(as_dict(read_json(extension / "hooks" / "hooks.json")).get("hooks")).get("BeforeTool")
        )
    ]
    if not found:
        return None
    event = {
        "hook_event_name": "BeforeTool",
        "session_id": "doctor",
        "tool_name": "run_shell_command",
        "tool_input": {"command": "echo hi"},
    }
    smokes = []
    settings = as_dict(read_json(path))
    hooks_config = as_dict(settings.get("hooksConfig"))
    if hooks_config.get("enabled") is False:
        report.line("FAIL", "Gemini CLI hook", f"hooksConfig.enabled is false in {shown(path)}, {UNGOVERNED}", "remove it")
    disabled = as_list(hooks_config.get("disabled"))
    for where, handler, script in found:
        command = str(handler.get("command"))
        report.line("ok", "Gemini CLI hook", f"BeforeTool hook in {shown(where)}")
        fail_closed(report, "Gemini CLI hook", guarded(command), GUARD, "gemini-cli/hooks/hooks.json")
        if where == extension:
            fix = f"run {LAUNCHER} uninstall gemini-cli, then install gemini-cli"
        else:
            fix = f"copy the BeforeTool command from gemini-cli/settings.example.json into {shown(path)}"
        old_guard(report, "Gemini CLI guard", command, fix)
        # Gemini names a hook by its name, else its command.
        if (handler.get("name") or command) in disabled:
            report.line(
                "FAIL", "Gemini CLI hook", f"hooksConfig.disabled in {shown(path)} turns the hook off, {UNGOVERNED}",
                "in gemini, run /hooks panel and enable it",
            )
        smokes.append(Smoke("Gemini CLI", script, event))
    if any(where == extension for where, _, _ in found):
        for folder in gemini_disabled():
            report.line(
                "FAIL", "Gemini CLI hook", f"the extension is turned off in {folder}, {UNGOVERNED}",
                "run gemini extensions enable mezmo-governance",
            )
    return smokes


def gemini_disabled() -> list:
    """The folders where extension-enablement.json turns the extension off.

    Gemini CLI 0.64.0: the last override that matches a folder decides; `!` turns it off, a trailing `*` takes subfolders.
    """
    path = gemini_dir() / "extensions" / "extension-enablement.json"
    rules = [rule for rule in as_list(as_dict(as_dict(read_json(path)).get("mezmo-governance")).get("overrides")) if isinstance(rule, str)]

    def enabled(folder: str) -> bool:
        result = True
        for rule in rules:
            base = rule.lstrip("!")
            subfolders = base.endswith("*")
            base = base.rstrip("*").rstrip("/") + "/"
            if (folder.startswith(base) if subfolders else folder == base):
                result = not rule.startswith("!")
        return result

    folders = [rule.lstrip("!").rstrip("*").rstrip("/") for rule in rules if rule.startswith("!")]
    return [folder for folder in dict.fromkeys(folders) if not enabled(folder + "/")]


def check_copilot(report: Report, version: Optional[tuple]) -> Optional[list]:
    folder = copilot_dir() / "hooks"
    event = {"sessionId": "doctor", "timestamp": 0, "cwd": ".", "toolName": "bash", "toolArgs": '{"command":"echo hi"}'}
    smokes = []
    installed = False
    for problem in hooks_off("copilot"):
        report.line("FAIL", "Copilot hooks", f"{problem}, {UNGOVERNED}", "remove disableAllHooks")
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        data = as_dict(read_json(path))
        hooks = as_dict(data.get("hooks"))
        if mezmo_handlers(hooks.get("PreToolUse"), "bash"):
            installed = True
            report.line(
                "FAIL", "Copilot hook",
                f"{shown(path)} uses PreToolUse; Copilot then names tools as Claude does (Bash, not bash),"
                " and next to preToolUse it asks Mezmo twice for each call",
                "use the camelCase preToolUse, as in copilot/hooks.example.json; VS Code Local reads it too",
            )
        # Copilot runs bash on macOS and Linux and powershell on Windows; a handler may carry either or both.
        handlers = {(g, h): handler for field in ("bash", "powershell") for g, h, _, handler in mezmo_handlers(hooks.get("preToolUse"), field)}
        runs = "powershell" if os.name == "nt" else "bash"
        for handler in handlers.values():
            installed = True
            if not isinstance(handler.get(runs), str):
                report.line(
                    "FAIL", "Copilot hook", f"a handler in {shown(path)} has no {runs} command, which Copilot runs here, {UNGOVERNED}",
                    "copy the handler from copilot/hooks.example.json",
                )
            for field, subject in (("bash", "Copilot hook"), ("powershell", "Copilot hook (PowerShell)")):
                command = handler.get(field)
                if not isinstance(command, str) or not mezmo_handlers([handler], field):
                    continue
                if re.search(r"\spreToolUse\s*(\|\||;|$)", command):
                    report.line("ok", subject, f"preToolUse hook in {shown(path)}")
                else:
                    report.line(
                        "FAIL", subject, f"the {field} command does not pass the event name preToolUse, so every call is denied",
                        "copy the command from copilot/hooks.example.json",
                    )
                # VS Code Local runs the tool when the hook exits other than 0 or 2; Copilot blocks it.
                fail_closed(report, subject, guarded(command), GUARD, "copilot/hooks.example.json")
                if field == runs:
                    smokes.append(Smoke("Copilot CLI", hook_path(command), event, ("preToolUse",)))
    return smokes if installed else None


def check_goose(report: Report, version: Optional[tuple]) -> Optional[list]:
    folder = goose_dir()
    if not folder.is_dir():
        return None
    missing = [name for name in ("plugin.json", HOOK_FILE, "hooks/hooks.json") if not (folder / name).is_file()]
    if missing:
        report.line("FAIL", "Goose plugin", f"{shown(folder)} lacks {', '.join(missing)}", "copy the plugin as in goose/README.md")
        return []
    found = mezmo_handlers(as_dict(as_dict(read_json(folder / "hooks" / "hooks.json")).get("hooks")).get("PreToolUse"))
    if not found:
        report.line("FAIL", "Goose plugin", f"no PreToolUse hook in {shown(folder)}", "copy hooks/hooks.json from goose/")
        return []
    report.line("ok", "Goose plugin", f"installed in {shown(folder)}")
    for problem in goose_disabled(folder):
        report.line("FAIL", "Goose plugin", f"{problem}, {UNGOVERNED}", "remove that entry")
    if any(group.get("matcher") == "*" for _, _, group, _ in found):
        report.line("FAIL", "Goose plugin", 'a matcher "*" is invalid, and Goose skips that rule', "remove the matcher")
    fail_closed(
        report,
        "Goose plugin",
        all(handler.get("on_failure") == "block" for *_, handler in found),
        'on_failure: "block"',
        "goose/hooks/hooks.json",
    )
    event = {
        "event": "PreToolUse",
        "session_id": "doctor",
        "tool_call_id": "call_doctor",
        "tool_name": "shell",
        "tool_input": {"command": "echo hi"},
    }
    return [Smoke("Goose", folder / HOOK_FILE, event)]


def hooks_off(agent: str) -> list:
    """Where the agent's own config turns its hooks off, installed yet or not: [] for an agent with no such switch."""
    if agent == "copilot":
        folder = copilot_dir() / "hooks"
        return [f"{shown(path)} sets disableAllHooks" for path in (sorted(folder.glob("*.json")) if folder.is_dir() else [])
                if as_dict(read_json(path)).get("disableAllHooks") is True]
    if agent == "goose":
        return goose_disabled(goose_dir())
    if agent == "droid":
        # Droid 0.244.0 lays hooks.json over the hooks in settings.json.
        settings, config = droid_dir() / "settings.json", droid_dir() / "hooks.json"
        ours, theirs = as_dict(read_json(config)), as_dict(as_dict(read_json(settings)).get("hooks"))
        where = config if "hooksDisabled" in ours else settings
        return [f"hooksDisabled turns every hook off in {shown(where)}"] if {**theirs, **ours}.get("hooksDisabled") is True else []
    if agent == "antigravity":
        path = antigravity_dir() / "hooks.json"
        return [f'the {name} hook in {shown(path)} has "enabled": false' for name, spec, _ in antigravity_hooks(read_json(path))
                if spec.get("enabled") is False]
    return []


def goose_disabled(folder: Path) -> list:
    """Where Goose 1.54.0 turns the plugin off (crates/goose/src/plugins/discovery.rs)."""
    root = goose_root()
    settings = (root or home()) / ".config" / "goose" / "settings.json"
    config = root / "config" / "config.yaml" if root else env_dir("XDG_CONFIG_HOME", home() / ".config") / "goose" / "config.yaml"
    found = []
    if folder.name in as_list(as_dict(read_json(settings)).get("disabledPlugins")):
        found.append(f"{shown(settings)} lists it in disabledPlugins")
    if yaml_plugin_off(read_text(config) or "", {str(folder), str(folder.resolve())}):
        found.append(f"{shown(config)} sets enabled: false under plugins")
    return found


def yaml_plugin_off(text: str, keys: set) -> bool:
    """Whether the `plugins:` map of a Goose config.yaml has `enabled: false` under one of the keys."""
    block = re.search(r"^(?:plugins|'plugins'|\"plugins\"):((?:[ \t].*)?(?:\n(?:[ \t}#].*)?)*)", text, re.M)
    off = r"""(['"]?)\benabled\1:[ \t]*(?:false|False|FALSE)\b"""
    # Without its comments: a # after a space or at the start of a line, outside quotes.
    comment = r"""((?<!\w)(?:"[^"]*"|'[^']*'))|(?:^|(?<=\s))#.*"""
    lines = [re.sub(comment, r"\1", line) for line in block.group(1).splitlines()] if block else []
    for key in keys:
        braces = re.search(r"""(?:^[ \t]+|[{,]\s*)(['"]?)""" + re.escape(key) + r"\1:\s*\{([^{}]*)\}", "\n".join(lines), re.M)
        if braces:
            return re.search(off, braces.group(2)) is not None
    for number, line in enumerate(lines):
        match = re.match(r"^([ \t]+)(['\"]?)(.+?)\2:(?:[ \t]+(.*))?$", line)
        if not match or match.group(3) not in keys:
            continue
        for inner in lines[number + 1:]:
            if inner.strip() and len(inner) - len(inner.lstrip()) <= len(match.group(1)):
                break
            if re.match(r"[ \t]+" + off, inner):
                return True
    return False


# The variables OpenCode 2.x's background service has: it starts on its own, not from the shell that runs opencode,
# so a variable that shell exports is not there (opencode/README.md). These the login session gives every process.
OPENCODE_SERVICE_VARIABLES = ("HOME", "LOGNAME", "PATH", "SHELL", "TMPDIR", "USER")


def opencode_value(value: object) -> object:
    """VALUE, an OpenCode config string, with each {env:NAME} as the background service substitutes it: the
    variable's value when the service has it, else empty. Any other value as it is."""
    if not isinstance(value, str):
        return value
    return re.sub(r"\{env:([^}]+)\}", lambda match: os.environ.get(match.group(1), "")
                  if match.group(1) in OPENCODE_SERVICE_VARIABLES else "", value)


def opencode_file(value: object, config: Path) -> Optional[Path]:
    """The file an OpenCode {file:...} value names, read as OpenCode 2.x reads it (config variables): {env:NAME}
    first, as its service has it (opencode_value), then a leading ~/ from the home folder, and a relative path from
    config's folder. None for any other value. A path checked as written misses ~/.config/mezmo/governance-key, as
    opencode/README.md writes it."""
    if not isinstance(value, str):
        return None
    text = str(opencode_value(value.strip()))
    reference = re.fullmatch(r"\{file:([^}]+)\}", text)
    if not reference:
        return None
    named = reference.group(1)
    named = str(home() / named[2:]) if named.startswith("~/") else named
    return Path(os.path.abspath(os.path.join(config.parent, named)))


def opencode_option(report: Report, options: dict, name: str) -> None:
    raw = options.get(name)
    # As the background service reads it: an {env:NAME} the shell exports is empty there (round 23).
    value = opencode_value(raw)
    config = opencode_dir() / "opencode.json"
    if not isinstance(value, str) or not value.strip():
        why = " ({env:} names a variable it lacks)" if isinstance(raw, str) and raw.strip() else ""
        report.line(
            "FAIL", "OpenCode options", f"no {name}; the background service does not see your shell{why}, so every"
            " call is blocked", "add it under options, as in opencode/README.md",
        )
        return
    path = opencode_file(value, config)
    if path is not None:
        if not (read_text(path) or "").strip():
            report.line(
                "FAIL", "OpenCode options", f"{name} names {shown(path)}, which is missing or empty, so every call is blocked",
                "write the service account token to that file",
            )
            return
    elif name == "MEZMO_GOVERNANCE_URL" and url_problem(value):
        report.line("FAIL", "OpenCode options", f"{name} {url_problem(value)}", f"use {DEFAULT_URL}")
        return
    local = " (local mock)" if name == "MEZMO_GOVERNANCE_URL" and local_url(value.strip()) else ""
    report.line("ok", "OpenCode options", f"{name} is set{local}")


def opencode_plugin_entries() -> list:
    """(package, options) of each mezmo-governance entry in opencode.json."""
    entries = []
    for item in as_list(as_dict(read_json(opencode_dir() / "opencode.json")).get("plugins")):
        package = item if isinstance(item, str) else as_dict(item).get("package")
        if isinstance(package, str) and Path(package).name == "mezmo-governance":
            entries.append((package, as_dict(as_dict(item).get("options"))))
    return entries


def opencode_governance_options(options: dict) -> bool:
    """Whether the entry gives either governance option, whatever its value: the plugin then reads the options, not
    the saved settings (ledger.ts variablesSet). OpenCode turns a {file:} or {env:} that does not resolve into "",
    and the plugin blocks such a call; opencode_option then fails it."""
    return any(name in options for name in ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"))


def ts_plugin_folders(agent: str) -> list:
    """The folders the Pi extension or the OpenCode plugin's ledger.ts would be in."""
    if agent == "opencode":
        folders = []
        for package, _ in opencode_plugin_entries():
            folder = Path(os.path.expanduser(package))
            folders.append((folder if folder.is_absolute() else opencode_dir() / folder) / "mezmo-governance")
        return folders
    folders = [folder for folder in pi_packages() if (folder / "mezmo-governance.ts").is_file()]
    return folders + [pi_dir() / "extensions" / "mezmo-governance"]


def check_opencode(report: Report, version: Optional[tuple]) -> Optional[list]:
    config = opencode_dir()
    plugins = config / "plugins"
    entries = opencode_plugin_entries()
    file_install = (plugins / "mezmo-governance.ts").is_file()
    if not entries and not file_install:
        return None
    major2 = version is not None and version[0] >= 2
    for package, options in entries:
        folder = Path(os.path.expanduser(package))
        folder = folder if folder.is_absolute() else config / folder
        if (folder / "index.ts").is_file():
            report.line("ok", "OpenCode plugin", f"{package} is named in {shown(config / 'opencode.json')}")
        else:
            report.line("FAIL", "OpenCode plugin", f"{shown(folder)} has no index.ts", "copy the opencode folder as in opencode/README.md")
        # ledger.ts follows the saved settings only when setup opencode ran (its agent_mcp_urls entry).
        import mezmo_agent_ledger

        saved_config = codex_settings.read_config()
        saved = ((folder / "mezmo-governance" / "ledger.ts").is_file() and not opencode_governance_options(options)
                 and saved_config is not None and (bool(saved_config.get("unreadable"))
                                                   or mezmo_agent_ledger.recorded_url(saved_config, "opencode")
                                                   is not None))
        if saved and saved_config_unreadable():
            # ledger.ts savedGovernance: an unreadable config.json is governance on with a problem, every call blocked.
            report.line("FAIL", "OpenCode options", f"none set, so the plugin follows {shown(codex_settings.config_path())},"
                        " which can't be read: it blocks every call",
                        "fix or delete it, then run ./mezmo-governance setup opencode again")
            continue
        if saved:
            # setup opencode wrote no options: the plugin follows ~/.mezmo/config.json (ledger.ts savedGovernance),
            # and sends the key the hooks resolve: with governance on and none to send, it blocks every call.
            problem = saved_governance_problem("opencode")
            if problem:
                report.line("FAIL", "OpenCode options", f"none set, so the plugin follows the settings setup saved,"
                            f" and {problem}: it blocks every call", "run ./mezmo-governance setup opencode again")
                continue
            report.line("ok", "OpenCode options", f"none set; the plugin follows the settings setup saved in"
                        f" {shown(codex_settings.config_path())}")
            continue
        for name in ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"):
            opencode_option(report, options, name)
    if file_install:
        if not (plugins / "mezmo-governance" / "client.ts").is_file():
            report.line("FAIL", "OpenCode plugin", f"{shown(plugins)} lacks mezmo-governance/client.ts", "copy both, as in opencode/README.md")
        elif entries and major2:
            report.line(
                "FAIL", "OpenCode plugin", "loaded twice; the copy in plugins/ has no options and blocks every call",
                f"delete {shown(plugins / 'mezmo-governance.ts')}",
            )
        elif major2:
            report.line(
                "FAIL", "OpenCode plugin", "OpenCode 2.x passes no options to plugins/ files, so every call is blocked",
                'install as in "Install on 2.x" in opencode/README.md',
            )
        else:
            report.line("ok", "OpenCode plugin", f"installed in {shown(plugins)}")
    if (plugins / "client.ts").is_file():
        report.line("warn", "OpenCode plugin", f"{shown(plugins / 'client.ts')} is left from an old install and fails to load", "delete it")
    return []


def pi_packages() -> list:
    """Local folders `pi install` named in settings.json, as absolute paths."""
    folders = []
    for entry in as_list(as_dict(read_json(pi_dir() / "settings.json")).get("packages")):
        source = entry if isinstance(entry, str) else as_dict(entry).get("source")
        if isinstance(source, str) and not re.match(r"^[a-z]+:", source):
            # Pi joins the path to its folder as text, without following links.
            folders.append(Path(os.path.normpath(pi_dir() / os.path.expanduser(source))))
    return folders


def check_pi(report: Report, version: Optional[tuple]) -> Optional[list]:
    extensions = pi_dir() / "extensions"
    folders = [folder for folder in pi_packages() if (folder / "mezmo-governance.ts").is_file()]
    if (extensions / "mezmo-governance").is_dir():
        folders.append(extensions / "mezmo-governance")
    if not folders:
        return None
    for folder in folders:
        missing = [name for name in ("mezmo-governance.ts", "client.ts", "package.json") if not (folder / name).is_file()]
        if missing:
            report.line("FAIL", "Pi extension", f"{shown(folder)} lacks {', '.join(missing)}", "copy the files as in pi/README.md")
        else:
            report.line("ok", "Pi extension", f"installed from {shown(folder)}")
    if (extensions / "client.ts").is_file():
        report.line("warn", "Pi extension", f"Pi loads {shown(extensions / 'client.ts')} as an extension, and it is not one", "delete it")
    return []


def check_droid(report: Report, version: Optional[tuple]) -> Optional[list]:
    path = droid_dir() / "hooks.json"
    settings = droid_dir() / "settings.json"
    config = as_dict(read_json(path))
    # Droid 0.244.0 lays hooks.json over the hooks in settings.json, one event at a time.
    hooks = {**as_dict(as_dict(read_json(settings)).get("hooks")), **config}
    found = mezmo_handlers(hooks.get("PreToolUse"))
    if not found:
        return None
    where = path if "PreToolUse" in config else settings
    for problem in hooks_off("droid"):
        report.line("FAIL", "Droid hooks", f"{problem}, {UNGOVERNED}", "remove hooksDisabled")
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "doctor",
        "tool_name": "Execute",
        "tool_input": {"command": "echo hi"},
    }
    smokes = []
    for *_, handler in found:
        command = str(handler.get("command"))
        report.line("ok", "Droid hook", f"PreToolUse hook in {shown(where)}")
        fail_closed(report, "Droid hook", guarded(command), GUARD, "droid/hooks.example.json")
        smokes.append(Smoke("Droid", hook_path(command), event))
    return smokes


# The hook events Windsurf 1.126.0 knows (exa/hooks.ActionFromString), and the four that gate an action.
WINDSURF_EVENTS = (
    "pre_read_code", "post_read_code", "pre_write_code", "post_write_code",
    "pre_mcp_tool_use", "post_mcp_tool_use", "pre_run_command", "post_run_command",
    "pre_user_prompt", "post_cascade_response", "post_setup_worktree",
    "post_cascade_response_with_transcript",
)
WINDSURF_GATES = ("pre_run_command", "pre_read_code", "pre_write_code", "pre_mcp_tool_use")


def windsurf_problem(config: Any) -> Optional[str]:
    """Why Windsurf 1.126.0 drops this hooks.json whole (exa/hooks.Validate), or None."""
    if not isinstance(config, dict):
        return "it is not a JSON object"
    for key in config:
        if key != "hooks":
            return f"it has the top-level key {key}, and Windsurf allows only hooks"
    hooks = config.get("hooks", {})
    if not isinstance(hooks, dict):
        return 'its "hooks" is not an object'
    for event, entries in hooks.items():
        if event.lower() not in WINDSURF_EVENTS:
            return f"it has the event {event}, which Windsurf does not know"
        if not isinstance(entries, list):
            return f"its {event} is not a list"
        for index, entry in enumerate(entries):
            if not any(isinstance(as_dict(entry).get(key), str) and as_dict(entry)[key] for key in ("command", "powershell")):
                return f"its {event} entry {index} has no command or powershell string"
    return None


def check_windsurf(report: Report, version: Optional[tuple]) -> Optional[list]:
    path = windsurf_dir() / "hooks.json"
    config = read_json(path)
    hooks = as_dict(as_dict(config).get("hooks"))
    if not any(mezmo_handlers(hooks.get(gate)) for gate in WINDSURF_GATES):
        return None
    problem = windsurf_problem(config)
    if problem:
        report.line("FAIL", "Windsurf hooks", f"Windsurf drops {shown(path)} because {problem}, {UNGOVERNED}", "fix the file as in windsurf/README.md")
    event = {
        "agent_action_name": "pre_run_command",
        "trajectory_id": "doctor",
        "execution_id": "doctor",
        "tool_info": {"command_line": "echo hi", "cwd": "."},
    }
    smokes = []
    for gate in WINDSURF_GATES:
        found = mezmo_handlers(hooks.get(gate))
        if not found:
            report.line("FAIL", "Windsurf hook", f"no Mezmo hook on {gate}, so those actions run ungoverned", "add it as in windsurf/hooks.example.json")
        for *_, handler in found:
            command = str(handler.get("command"))
            report.line("ok", "Windsurf hook", f"{gate} hook in {shown(path)}")
            fail_closed(report, "Windsurf hook", guarded(command), GUARD, "windsurf/hooks.example.json")
            smokes.append(Smoke("Windsurf", hook_path(command), event))
    return smokes


# The events of an Antigravity CLI named hook: two hold matcher groups, the rest hold handlers.
ANTIGRAVITY_EVENTS = {name.lower(): name for name in ("PreToolUse", "PostToolUse", "SessionStart", "PreInvocation", "PostInvocation", "Stop")}
ANTIGRAVITY_GROUPED = ("pretooluse", "posttooluse")


def go_fields(value: dict) -> dict:
    """The object's keys lowercased: Go's encoding/json, which Antigravity reads hooks.json with, matches them in any case."""
    return {str(key).lower(): item for key, item in value.items()}


def antigravity_handler_problem(where: str, handler: Any) -> Optional[str]:
    if not isinstance(handler, dict):
        return f"{where} is not an object"
    handler = go_fields(handler)
    kind, command, timeout = handler.get("type"), handler.get("command"), handler.get("timeout")
    if kind == "prompt" and command is not None:
        return f'{where} is a prompt hook with a command'
    if kind not in (None, "", "command", "prompt"):
        return f'{where} has the type {json.dumps(kind)}, and Antigravity runs only "command"'
    if command is not None and not isinstance(command, str):
        return f"{where} has a command that is not a string"
    if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, int)):
        return f"{where} has a timeout that is not a whole number"
    return None


def antigravity_problem(config: Any) -> Optional[str]:
    """Why Antigravity CLI 1.4.0 drops this hooks.json whole, or None; Go takes a null anywhere as unset."""
    if config is None:
        return None
    if not isinstance(config, dict):
        return "it is not a JSON object"
    for name, spec in config.items():
        if spec is None:
            continue
        if not isinstance(spec, dict):
            return f"its {name} is not an object"
        spec = go_fields(spec)
        if spec.get("enabled") is not None and not isinstance(spec["enabled"], bool):
            return f'its {name} "enabled" is not true or false'
        for key, event in ANTIGRAVITY_EVENTS.items():
            entries = spec.get(key)
            if entries is None:
                continue
            if not isinstance(entries, list):
                return f"its {name} {event} is not a list"
            for g, entry in enumerate(entries):
                where = f"its {name} {event} entry {g}"
                if entry is None:
                    continue
                if key not in ANTIGRAVITY_GROUPED:
                    problem = antigravity_handler_problem(where, entry)
                    if problem:
                        return problem
                    continue
                if not isinstance(entry, dict):
                    return f"{where} is not an object"
                group = go_fields(entry)
                if group.get("matcher") is not None and not isinstance(group["matcher"], str):
                    return f"{where} has a matcher that is not a string"
                handlers = group.get("hooks")
                if handlers is None:
                    continue
                if not isinstance(handlers, list):
                    return f"{where} hooks is not a list"
                for h, handler in enumerate(handlers):
                    problem = None if handler is None else antigravity_handler_problem(f"{where} hook {h}", handler)
                    if problem:
                        return problem
    return None


def antigravity_hooks(config: Any) -> list:
    """(hook name, named hook, handler) for each PreToolUse handler that runs the hook.

    Antigravity runs only handlers in a matcher group there, and ignores a flat one.
    """
    found = []
    for name, spec in as_dict(config).items():
        spec = go_fields(as_dict(spec))
        for group in as_list(spec.get("pretooluse")):
            for handler in as_list(go_fields(as_dict(group)).get("hooks")):
                command = go_fields(as_dict(handler)).get("command")
                if isinstance(command, str) and runs_script(command):
                    found.append((name, spec, command))
    return found


def check_antigravity(report: Report, version: Optional[tuple]) -> Optional[list]:
    path = antigravity_dir() / "hooks.json"
    config = read_json(path)
    found = antigravity_hooks(config)
    if not found:
        return None
    problem = antigravity_problem(config)
    if problem:
        report.line("FAIL", "Antigravity CLI hooks", f"Antigravity drops {shown(path)} because {problem}, {UNGOVERNED}", "fix the file as in antigravity/README.md")
    event = {"conversationId": "doctor", "stepIdx": 1, "toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi"}}}
    smokes = []
    for off in hooks_off("antigravity"):
        report.line("FAIL", "Antigravity CLI hooks", f"{off}, {UNGOVERNED}", "remove it")
    for name, spec, command in found:
        report.line("ok", "Antigravity CLI hook", f"PreToolUse hook {name} in {shown(path)}")
        fail_closed(report, "Antigravity CLI hook", True, "Antigravity blocks the tool when a hook fails", "antigravity/hooks.example.json")
        smokes.append(Smoke("Antigravity CLI", hook_path(command), event, ("PreToolUse",)))
    return smokes


class Agent(NamedTuple):
    name: str
    binary: str
    tested: tuple
    minimum: Optional[str]
    readme: str
    check: Any
    namespace: str  # the tool_namespace the adapter sends for a built-in tool (AGENT in its hook)
    shell: str
    # None where the agent sends no read-only tool: Codex's apply_patch writes files, and Claude Code only sends Bash and MCP tools
    read: Optional[str]
    # False where the doctor has no smoke test for the agent: its install feeds no smoke check
    smoked: bool = True


# Tested versions come from the live-run table in docs/live-testing.md; tool names from each adapter README.
AGENTS = (
    Agent("Claude Code", "claude", ("2.1.301",), "2.1.295", "claude-code", check_claude_code, "claude_code", "Bash", None),
    Agent("Codex", "codex", ("0.162.1",), None, "codex", check_codex, "codex", "Bash", None),
    Agent("Cursor", "cursor-agent", ("2026.10.14",), None, "cursor", check_cursor, "cursor", "Shell", "Read"),
    Agent("Gemini CLI", "gemini", ("0.64.0",), None, "gemini-cli", check_gemini, "gemini_cli", "run_shell_command", "read_file"),
    Agent("Copilot CLI", "copilot", ("1.0.95", "1.0.98"), None, "copilot", check_copilot, "copilot", "bash", "view"),
    Agent("Goose", "goose", ("1.54.0",), None, "goose", check_goose, "goose", "shell", "tree"),
    Agent("OpenCode", "opencode", ("1.19.0", "2.0.25"), None, "opencode", check_opencode, "opencode", "shell", "read", smoked=False),
    Agent("Pi", "pi", ("1.3.0",), None, "pi", check_pi, "pi", "bash", "read", smoked=False),
    Agent("Droid", "droid", ("0.244.0",), None, "droid", check_droid, "droid", "Execute", "Read"),
    Agent("Windsurf", "devin-desktop", ("1.126.0",), None, "windsurf", check_windsurf, "windsurf", "run_command", "read_code"),
    Agent("Antigravity CLI", "agy", ("1.4.0", "1.4.1"), None, "antigravity", check_antigravity, "antigravity", "run_command", "view_file"),
)


def check_binary(report: Report, agent: Agent) -> Optional[tuple]:
    path = shutil.which(agent.binary)
    if path is None:
        return None
    version = binary_version(path)
    if version is None:
        report.line("warn", agent.name, f"{agent.binary} found, but its version could not be read")
        return None
    tested = [version_tuple(text) for text in agent.tested]
    same_major = [known for known in tested if known and known[0] == version[0]]
    reference = max(same_major or [known for known in tested if known])
    minimum = version_tuple(agent.minimum) if agent.minimum else None
    if minimum and version < minimum:
        report.line(
            "FAIL" if agent.binary == "claude" else "warn", agent.name, f"{dotted(version)} is older than {agent.minimum}, which the fail-closed setting needs",
            f"upgrade {agent.binary}", stops=False,
        )
    elif version < reference:
        report.line("warn", agent.name, f"{dotted(version)} is older than the tested {dotted(reference)}", f"upgrade {agent.binary}",
                    stops=False)
    else:
        report.line("ok", agent.name, dotted(version))
    return version


def check_agents(report: Report, agents: tuple = AGENTS) -> list:
    smokes = []
    for agent in agents:
        report.group = report.agent = agent.readme
        try:
            installed = check_agent(report, agent)
        finally:
            report.agent = None
        if installed is not None:
            smokes.extend(installed)
    return smokes


def check_agent(report: Report, agent: Agent) -> Optional[list]:
    """The binary and install checks for one agent: its smoke tests, or None when it is not installed."""
    found = shutil.which(agent.binary) is not None
    version = check_binary(report, agent)
    try:
        installed = agent.check(report, version)
    except Unknown as error:
        report.line("warn", agent.name, f"unknown: {error}", "fix the file, then run the doctor again")
        return None
    if installed is not None:
        return installed
    if found:
        # Nothing is installed, so no later check was stopped: a check of this agent that ran nothing stays a skip.
        report.line(
            "warn", agent.name, "the Mezmo plugin is not installed at user level, so its tool calls are not governed",
            f"install it as in {agent.readme}/README.md, or ignore this if you do not govern {agent.name}", stops=False,
        )
    else:
        report.line("skip", agent.name, f"{agent.binary} is not on PATH")
    return None


# --- fail-closed smoke test ---------------------------------------------------


def denied(result: subprocess.CompletedProcess) -> bool:
    if result.returncode == 2:
        return True
    try:
        output = json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return False
    output = as_dict(output)
    nested = as_dict(output.get("hookSpecificOutput")).get("permissionDecision")
    return result.returncode == 0 and (
        nested == "deny"
        or output.get("permission") == "deny"
        or output.get("permissionDecision") == "deny"
        or output.get("decision") in {"deny", "block"}
    )


def install_copies() -> dict:
    """Each hook copy ./mezmo-governance install writes, and refreshes when it differs, with its adapter folder."""
    return {
        codex_dir() / "hooks" / HOOK_FILE: "codex",
        cursor_dir() / "hooks" / HOOK_FILE: "cursor",
        copilot_dir() / "hooks" / HOOK_FILE: "copilot",
        goose_dir() / HOOK_FILE: "goose",
        droid_dir() / "hooks" / HOOK_FILE: "droid",
        windsurf_dir() / "hooks" / HOOK_FILE: "windsurf",
        antigravity_dir() / "hooks" / HOOK_FILE: "antigravity",
    }


def script_agent(report: Report, smoke: Smoke) -> None:
    """Fail a hook script made for another agent: it sends that agent's tool_namespace, so this agent's rules never match.

    MEZMO_GOVERNANCE_HOOK can point any agent at any script. The AGENT constant is read from the text; the script never runs here.
    """
    agent = next((item for item in AGENTS if item.name == smoke.agent), None)
    subject = f"{smoke.agent} hook script"
    try:
        match = re.search(r"^AGENT\s*=\s*[\"']([^\"']*)[\"']", smoke.path.read_text(encoding="utf-8"), re.M)
    except (OSError, ValueError) as error:
        report.line("warn", subject, f"unknown: could not read {shown(smoke.path)}: {error}")
        return
    if agent is None or (match and match.group(1) == agent.namespace):
        return
    if not match:
        report.line("warn", subject, f"unknown: {shown(smoke.path)} sets no AGENT, so the doctor cannot tell which agent it is for")
        return
    found = match.group(1)
    report.line(
        "FAIL", subject,
        f'{shown(smoke.path)} has AGENT = "{found}", so Mezmo gets tool_namespace {found} and the {smoke.agent} rules never match',
        f"use the hook from {agent.readme}/; if MEZMO_GOVERNANCE_HOOK is set, point it there or unset it",
    )


def setup_home(folder: Path, url: str, key: str) -> dict:
    """A HOME and CODEX_HOME under folder as Mezmo setup leaves them, with governance on for url, key saved, and the ledger off.

    url is an authorize URL, such as MEZMO_GOVERNANCE_URL. Returns the variables that point the Claude Code and Codex
    hooks there, MEZMO_MCP_URL among them. Raises ValueError for a URL setup can't produce from an MCP URL.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.path != codex_settings.GOVERNANCE_PATH or parts.query or parts.fragment:
        raise ValueError(f"{shown_url(url)} is not an API host followed by {codex_settings.GOVERNANCE_PATH}")
    if not codex_settings.is_loopback(host):
        if not host.startswith("api."):
            raise ValueError(f"{shown_url(url)} has no api. host, so no MCP URL leads to it")
        host = "mcp." + host[len("api."):]
    netloc = (f"[{host}]" if ":" in host else host) + (f":{parts.port}" if parts.port else "")
    mcp_url = urlunsplit((parts.scheme, netloc, "/mcp", "", ""))
    if codex_settings.api_base(mcp_url) + codex_settings.GOVERNANCE_PATH != url:
        raise ValueError(f"{shown_url(url)} is not the URL Mezmo setup derives")
    api_host = codex_settings.api_host(mcp_url)
    mezmo = folder / ".mezmo"
    keys = mezmo / "keys"
    keys.mkdir(mode=0o700, parents=True, exist_ok=True)
    (mezmo / "config.json").write_text(json.dumps({"governance": True, "ledger": False, "key_store": codex_settings.KEY_FILE}))
    path = keys / f"{api_host.replace(':', '_')}.{codex_settings.GOVERNANCE}"
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as handle:
        handle.write(key + "\n")
    codex = folder / ".codex"
    codex.mkdir(exist_ok=True)
    (codex / "config.toml").write_text(f"[mcp_servers.mezmo]\nurl = {json.dumps(mcp_url)}\n")
    return {"HOME": str(folder), "CODEX_HOME": str(codex), codex_settings.MCP_URL_ENV: mcp_url}


def readme_of(name: str) -> Optional[str]:
    """The adapter folder name of the agent whose display name is name."""
    return next((agent.readme for agent in AGENTS if agent.name == name), None)


def check_smokes(report: Report, smokes: list) -> None:
    if not smokes:
        return
    python = shutil.which("python3")
    if python is None:
        report.line("FAIL", "python3", "not on PATH, and the hook commands run python3", "install Python 3.9 or later")
        return
    try:
        result = subprocess.run(
            [python, "-c", "import sys; print('%d.%d.%d' % sys.version_info[:3])"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False,
        )
        version = version_tuple(result.stdout)
    except (OSError, subprocess.SubprocessError):
        version = None
    if version is None:
        report.line("FAIL", "python3", f"{python} did not report its version", "install Python 3.9 or later")
    elif version < (3, 9):
        report.line("FAIL", "python3", f"{dotted(version)} is older than 3.9, which the hooks need", "install Python 3.9 or later")
    else:
        report.line("ok", "python3", f"{dotted(version)} at {shown(Path(python))}")
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("MEZMO_GOVERNANCE_", "MEZMO_LEDGER_")) and key != codex_settings.MCP_URL_ENV
    }
    env.update(
        {
            "MEZMO_GOVERNANCE_URL": UNREACHABLE_URL,
            "MEZMO_GOVERNANCE_TOKEN": "doctor-smoke",
            "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "10",
            # The Claude Code plugin keeps session state for its status display and
            # skips it when it cannot write; no folder can exist under /dev/null.
            "MEZMO_GOVERNANCE_STATE_DIR": os.devnull + "/mezmo-governance",
            # No retry file a ledger hook might write can exist under /dev/null either.
            "MEZMO_LEDGER_SPOOL": os.devnull + "/mezmo-ledger-spool.jsonl",
        }
    )
    # Each agent's own pair: MEZMO_GOVERNANCE_HOOK can give every agent the same script, which the smoke runs once.
    for smoke in {(smoke.agent, smoke.path): smoke for smoke in smokes}.values():
        if smoke.path.is_file():
            report.agent = readme_of(smoke.agent)
            try:
                script_agent(report, smoke)
            finally:
                report.agent = None
    with tempfile.TemporaryDirectory(prefix="mezmo-doctor-") as folder:
        # The Claude Code and Codex hooks read what setup saved, not the variables, so every hook gets a stand-in
        # home where setup turned governance on for the same closed port.
        env.update(setup_home(Path(folder), UNREACHABLE_URL, "doctor-smoke"))
        seen = set()
        for smoke in smokes:
            if (smoke.path, smoke.args) in seen:
                continue
            seen.add((smoke.path, smoke.args))
            report.agent = readme_of(smoke.agent)
            try:
                smoke_one(report, smoke, python, env)
            finally:
                report.agent = None


def smoke_one(report: Report, smoke: Smoke, python: str, env: dict) -> None:
    """Run one hook script with Mezmo unreachable: it must deny."""
    subject = f"{smoke.agent} smoke"
    if not smoke.path.is_file():
        report.line("FAIL", subject, f"{shown(smoke.path)} is missing", "copy the hook script as in the agent's README")
        return
    adapter = install_copies().get(smoke.path)
    try:
        stale = adapter is not None and smoke.path.read_bytes() != (REPO / adapter / HOOK_FILE).read_bytes()
    except OSError as error:
        report.line("warn", f"{smoke.agent} hook copy", f"unknown: could not compare {shown(smoke.path)}: {error}")
    else:
        if stale:
            report.line(
                "warn", f"{smoke.agent} hook copy", f"{shown(smoke.path)} differs from this repo's {adapter}/{HOOK_FILE}",
                f"run {LAUNCHER} install {adapter}",
            )
    try:
        result = subprocess.run(
            [python, str(smoke.path), *smoke.args],
            input=json.dumps(smoke.event), env=env, capture_output=True, text=True, timeout=30, check=False,
        )
    except subprocess.TimeoutExpired:
        report.line("FAIL", subject, f"{shown(smoke.path)} did not answer within 30 s", "reinstall the hook from this repository")
        return
    if denied(result):
        report.line("ok", subject, f"{shown(smoke.path)} denies a call when Mezmo cannot be reached")
    else:
        said = report.detail((result.stderr.strip().splitlines() or [""])[-1])
        report.line(
            "FAIL", subject, f"{shown(smoke.path)} did not deny with Mezmo unreachable (exit {result.returncode}) {said}".rstrip(),
            "reinstall the hook from this repository",
        )


def agent_forms(report: Report, agents: tuple) -> None:
    """Sample answers for the Mezmo "add agent" form; Mezmo gets none of them from the plugins."""
    host = socket.gethostname().split(".")[0].lower()
    for agent in agents:
        path = shutil.which(agent.binary)
        version = binary_version(path) if path else None
        if version is None:
            continue
        report.agent = agent.readme
        report.line(
            "info", f"Mezmo agent form for {agent.name}",
            f'Agent Name "{agent.name} on {host}", Description "{agent.name} with the mezmo-governance plugin", '
            f'Runtime Name "{agent.namespace}", Version "{dotted(version)}", Instance ID "{agent.readme}-{host}"',
        )
        report.agent = None


def check_groups(agents: tuple = AGENTS) -> list:
    """(group, what it checks) in run order; each line's id is its group, a dot and its subject."""
    return [
        ("settings", "the MEZMO_GOVERNANCE_* settings the hooks read"),
        ("mezmo", "Mezmo answers and takes the key; --probe sends one test call"),
        *((agent.readme, f"{agent.name}: version, user-level install, fail-closed setting") for agent in agents),
        ("mws", "the World Simulator's fabric doctor, run only with --mws"),
        ("smoke", "python3, and each installed hook denies with Mezmo unreachable"),
        ("forms", "sample values for the Mezmo add-agent form"),
        ("libraries", f"{LIBRARIES}, which the doctor does not check"),
    ]


def check_problem(checks: tuple, agents: tuple = AGENTS) -> Optional[str]:
    """Why a --check value is wrong, or None. Groups match exactly, never by prefix."""
    every = [group for group, _ in check_groups()]
    chosen = [group for group, _ in check_groups(agents)]
    for check in checks:
        group, dot, rest = check.partition(".")
        if group not in every or (dot and not slug(rest)) or (dot and slug(rest) != rest):
            return f"unknown check {check!r}; --list-checks names the groups"
        if group not in chosen:
            return f"--check {check}: {group} is not among the agents named"
    return None


MWS_SECONDS = 120


def check_mws(report: Report, chosen: bool) -> None:
    """The World Simulator, an extra: "not chosen" is not a failure, and nothing runs unless it was chosen."""
    if not chosen:
        report.line("skip", "mws", "not chosen")
        return
    fabric = shutil.which("fabric")
    if not fabric:
        report.line("FAIL", "mws", "fabric is not on PATH", "put the mws release's fabric on PATH, or run the doctor without --mws")
        return
    try:
        # Its own process group, so a timeout ends whatever fabric started too.
        proc = subprocess.Popen([fabric, "doctor"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, start_new_session=True)
    except OSError as error:
        report.line("FAIL", "mws", f"fabric doctor did not start: {error}", "check the fabric binary")
        return
    try:
        output, _ = proc.communicate(timeout=MWS_SECONDS)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.communicate()
        report.line("FAIL", "mws", f"fabric doctor did not finish in {MWS_SECONDS} s", "run fabric doctor to see why")
        return
    said = report.detail(((output or "").strip().splitlines() or [""])[-1])
    if proc.returncode != 0:
        report.line("FAIL", "mws", f"fabric doctor failed (exit {proc.returncode}): {said}".rstrip(), "run fabric doctor and follow it")
        return
    report.line("ok", "mws", f"fabric doctor passed ({shown(Path(fabric))})")


def run(agents: tuple = AGENTS, probe: bool = False, checks: tuple = (), as_json: bool = False, mws: bool = False,
        shown_checks: Optional[list] = None) -> int:
    """The doctor's exit code. SHOWN_CHECKS, when given, gets each line shown, as --json prints its checks."""
    report = Report(checks, as_json)
    report.group = "settings"
    ready = check_settings(report, agents)
    # Each step runs only when --check wants a line of it; settings and agents feed later steps, so they always run.
    if report.wants("mezmo"):
        report.group = "mezmo"
        check_mezmo(report, ready, probe)
    smokes = check_agents(report, agents)
    if report.wants("mws"):
        report.group = "mws"
        check_mws(report, mws)
    if report.wants("smoke"):
        report.group = "smoke"
        check_smokes(report, smokes)
    report.group = "forms"
    agent_forms(report, agents)
    report.group = "libraries"
    report.line("skip", "libraries", f"{LIBRARIES} are set up in app code, so the doctor does not check them; run examples/check.sh")
    report.finish(agents)
    if shown_checks is not None:
        shown_checks.extend(report.json_checks())
    if report.as_json:
        print(json.dumps(report.document(), ensure_ascii=False), flush=True)
    return 1 if report.failed else 0


def list_checks(agents: tuple = AGENTS) -> int:
    for group, text in check_groups(agents):
        print(f"{group:<12} {text}", flush=True)
    return 0


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    text = "send Mezmo one test call (tool doctor:probe) to check that the key belongs to an agent"
    parser.add_argument("--probe", action="store_true", help=text)
    parser.add_argument("--check", action="append", default=[], metavar="ID", help="show only this group or check id; repeat for more")
    parser.add_argument("--json", action="store_true", help="print every check as one JSON document instead of lines")
    parser.add_argument("--list-checks", action="store_true", help="print the check groups and exit")
    parser.add_argument("--mws", action="store_true", help="the World Simulator was chosen: run fabric doctor")
    args = parser.parse_args(argv)
    if args.list_checks:
        return list_checks()
    problem = check_problem(tuple(args.check))
    if problem:
        parser.error(problem)
    return run(probe=args.probe, checks=tuple(dict.fromkeys(args.check)), as_json=args.json, mws=args.mws)


if __name__ == "__main__":
    sys.exit(main())
