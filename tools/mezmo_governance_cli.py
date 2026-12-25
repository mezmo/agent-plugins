#!/usr/bin/env python3
"""The `./mezmo-governance` command: install, check and try the plugins.

Run it through the `mezmo-governance` script at the repository root, which
finds Python 3.9 or later. It never writes the token into any file.
"""

from __future__ import annotations

import codecs
import http.client
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional, Sequence
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlparse, urlunparse
from urllib.request import Request, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parent))
import doctor  # noqa: E402
import mock_governance  # noqa: E402
import policy_rules  # noqa: E402
import setup_output  # noqa: E402
import agent_setup  # noqa: E402
from doctor import HOOK_FILE, LAUNCHER, REPO, as_dict, as_list, read_json, shown  # noqa: E402
from policy_rules import safe  # noqa: E402

LIBRARIES = (
    ("LangChain", "langchain/README.md"),
    ("OpenAI Agents SDK", "openai-agents/README.md"),
    ("Claude Agent SDK", "claude-agent-sdk/README.md"),
    ("Mastra", "mastra/README.md"),
)
# The libraries register takes, by folder: the name for people, and the Runtime Name, the AGENT its client sends.
SDK_RUNTIMES = {
    "langchain": ("LangChain", "langchain"),
    "openai-agents": ("OpenAI Agents SDK", "openai_agents"),
    "claude-agent-sdk": ("Claude Agent SDK", "claude_agent_sdk"),
    "mastra": ("Mastra", "mastra"),
    "strands": ("Strands", "strands"),
}
# Codex's second script: its own handler in each group records the call in the Mezmo ledger. The two scripts
# import each other, so it sits beside HOOK_FILE.
LEDGER_FILE = "mezmo_ledger_hook.py"
# Codex's setup command, the settings loader both hooks and setup import, and the key-file, MCP header and
# scan helpers setup uses, copied beside the hooks.
SETUP_FILES = ("mezmo_settings.py", "mezmo_setup.py", "mezmo_key_file.py", "mezmo_mcp_headers.py", "mezmo_scan.py")
# Codex scripts an older release copied and this one no longer ships: install and uninstall delete them.
RETIRED_FILES = ("ledger_investigation.py",)
# The mock denies each agent's shell tool and approves the rest.
SHELL_TOOLS = list(dict.fromkeys(agent.shell for agent in doctor.AGENTS))
SMOKE_KEY = "smoke-test"
CLI_SECONDS = 300
POLICY_URL = "https://api.mezmo.com/v3/governance"
ADMIN_KEY = "MEZMO_GOVERNANCE_ADMIN_KEY"
EXPERIMENTAL_APPLY = "MEZMO_EXPERIMENTAL=admin-policy-apply"
# setup codex's options, and whether each takes a value. The rest of the command line goes to mezmo_setup.py as it is.
SETUP_OPTIONS = {
    "--status": False, "--remove": False, "--no-ledger": False, "--keep-key": False, "--replace-mcp": False,
    "--delete-key-file": False, "--mcp-url": True, "--key-file": True, "--governance": True, "--governance-key-file": True,
    "--ledger": True, "--keep-output-for": True, "--skip-codex-check": False,
}


def smoke_ledger(scratch: Path) -> dict:
    """A smoke call is not one to record: the stand-in home has the ledger off, and anything a ledger hook would
    still keep for retry goes in the smoke's scratch folder."""
    return {"MEZMO_LEDGER_SPOOL": str(scratch / "ledger-spool.jsonl")}


def stand_in(scratch: Path, url: str, key: str) -> dict:
    """HOME, CODEX_HOME and MEZMO_MCP_URL for a stand-in home where Mezmo setup turned governance on for url, with key.

    The Claude Code and Codex hooks read only what setup saved, never MEZMO_GOVERNANCE_URL or _TOKEN, so the smoke
    points them there; its ledger is off. The other hooks read the variables and ignore it.
    """
    try:
        return doctor.setup_home(scratch / "home", url, key)
    except ValueError as error:
        raise Failure(f"{error}: the Claude Code and Codex hooks only follow a URL Mezmo setup derives from an MCP URL") from error
PAGE_LIMIT = 50  # the most policies Mezmo returns a page
# The starter rules policy apply adds, keyed by the agent's tool they list; an agent without that tool gets none.
STARTER = {
    "shell": {"recourse": "deny", "code": "FORBIDDEN_TOOL", "error_message": "Shell blocked by Mezmo policy"},
    "read": {"recourse": "allow"},
}

HELP = f"""\
Usage: ./mezmo-governance <command> [agent...] [options]

Commands:
  help                     show this text (also -h, --help, or no command)
  agents                   one line per agent: binary, version, installed, fails closed (also: status),
                           and the agent this shell runs in, or unknown; --json adds them as agents
  install <agent...>|--all add the Mezmo hook to each agent's user config; --dry-run shows the changes only
  uninstall <agent...>|--all
                           remove only what install added; --dry-run shows the changes only
  setup codex [option...]  set up Mezmo for the Codex plugin (codex/mezmo_setup.py): ask for the personal
                           access token and whether to turn governance on, check them, and save them
                           (keys in the OS key store); --status, --remove, --no-ledger, --mcp-url URL,
                           --governance on|off and the key-file options go to it as they are
  setup <agent> [option...]
                           set up Mezmo for cursor, copilot, antigravity, opencode, windsurf, goose, droid or pi:
                           ask for the personal access token at a hidden prompt, check it,
                           register the agent if you turn governance on, then save the token in the OS
                           key store, turn the Ledger on, install the hook and write the Mezmo MCP entry,
                           which names MEZMO_MCP_TOKEN, never the token; --preview lists each write
                           and writes nothing; --governance on|off; --mcp-url URL; --ledger on|off
                           or --no-ledger (else the saved Ledger switch stays, on when none is saved)
  register <agent>         register one agent in Mezmo for the personal access token in
                           MEZMO_GOVERNANCE_TOKEN, then send Mezmo one test call; each agent needs a token
                           of its own. Not for claude-code and codex, whose setup registers them.
                           --name NAME names the app, for a library only, which needs it:
                           {', '.join(SDK_RUNTIMES)}
  doctor [agent...]        check the settings, Mezmo and each agent; --probe sends Mezmo one test call;
                           --check GROUP|ID (repeatable) shows only those checks, --list-checks names
                           the groups, --json adds the lines shown as checks, --mws runs fabric doctor
                           when the World Simulator was chosen; warn and skip pass, FAIL exits 1
  mock [--deny PATTERN...] start a local stand-in for Mezmo and print the two export lines
  smoke [agent...] [--live]
                           run each installed hook against its own mock: one call denied, one approved;
                           --live sends the shell and read call to Mezmo and prints what the policy decided
  policy show              print the Mezmo agents, policies and rules, and which rule covers each
                           installed agent's shell and read tool
  policy apply [agent...]  add a deny rule for each shell tool and an allow rule for each read tool
                           that no rule covers; --yes writes them into a Mezmo draft and stops:
                           a person accepts the draft in Mezmo, as apply never publishes
  policy apply --rules FILE
                           print the plan for a rules file a person wrote: one Mezmo agent, its default
                           and rules. --yes --expect-revision REV (the plan prints it) writes it into a
                           draft on that revision and stops there; an agent with no policy is refused,
                           as apply never creates or assigns one. --drop ID
                           leaves out a conflicting rule; --channel ID picks an approval channel;
                           --no-channel holds calls with no notice
                           Both take --agent NAME|ID: the Mezmo agent whose policy applies to every
                           installed agent. Without it, the only Mezmo agent, else the one whose
                           Runtime Name is the agent's.

Output for agents:
  Every stop names what failed, what is needed and who can give it (FAIL, need, who, next).
  --json, on any command, makes stdout one JSON object and sends the rest to stderr: a stop
  has ok false, command, failed, needs, who, nextStep, userMessage; a success is ok true.
  agents, status and doctor add schema and their agents or checks, as the README lists them.
  install and setup first print, on stderr, what leaves this machine and why.

Agents: {', '.join(agent.readme for agent in doctor.AGENTS)}
  install --all picks every agent whose binary is on PATH; uninstall --all picks every installed agent.

Examples:
  ./mezmo-governance install claude-code --dry-run
  ./mezmo-governance install claude-code codex
  ./mezmo-governance setup codex
  ./mezmo-governance register cursor
  ./mezmo-governance register langchain --name billing-agent
  ./mezmo-governance doctor --probe
  ./mezmo-governance agents --json
  ./mezmo-governance smoke
  ./mezmo-governance smoke --live codex
  ./mezmo-governance mock --deny Bash
  ./mezmo-governance policy apply claude-code --yes
  ./mezmo-governance policy apply --rules starter.json

Settings:
  MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN come from the shell that starts the agent.
  The Claude Code and Codex plugins read neither: their Mezmo setup (/mezmo:setup, setup codex)
  saves ~/.mezmo/config.json and the keys for the API host of one MCP URL, and governance is off
  until it turns it on. OpenCode 2.x reads plugin options in opencode.json, with the key in a
  file. Install never writes the key.
  Config folders follow each agent's override: CLAUDE_CONFIG_DIR, CODEX_HOME, GEMINI_CLI_HOME,
  COPILOT_HOME, GOOSE_PATH_ROOT, XDG_CONFIG_HOME (OpenCode), PI_CODING_AGENT_DIR,
  FACTORY_HOME_OVERRIDE (Droid), else HOME.
  policy reads MEZMO_GOVERNANCE_ADMIN_KEY, or asks for it, and never MEZMO_GOVERNANCE_TOKEN: every
  governed agent can read that one. --url BASE sets the policy API, else it comes from
  MEZMO_GOVERNANCE_URL, else https://api.mezmo.com/v3/governance. Every command but agents,
  status and uninstall, which read no URL, refuses a --url, MEZMO_GOVERNANCE_URL or
  MEZMO_LEDGER_URL with a user, password, query or fragment in it.

Libraries ({', '.join(name for name, _ in LIBRARIES)}) are set up in app code: see each README.
`python3 tools/doctor.py` is the same check as `doctor`.
"""


class Usage(Exception):
    """A command given wrong. NEED, when set, says what to change; else the help shows it."""

    def __init__(self, message: str, need: Optional[str] = None) -> None:
        super().__init__(message)
        self.need = need


# The URL variables a command or its doctor reads.
URL_ENVS = ("MEZMO_GOVERNANCE_URL", "MEZMO_LEDGER_URL")
# Verbs that read no URL variable: a bad one, set for another tool, never stops them.
LOCAL_VERBS = ("agents", "status", "uninstall")


def url_inputs(url: Optional[str], label: str = "--url", envs: Sequence[str] = URL_ENVS) -> None:
    """Refuse, before any request, a --url (or LABEL) or URL variable with a user, password, query or
    fragment: a printed retry would copy it. The refusal names only its scheme and host."""
    given = [(label, url)] if url else []
    for label, value in given + [(name, os.environ.get(name) or "") for name in envs]:
        if value.strip() and doctor.url_secret(value):
            raise Usage(f"{label} {doctor.url_origin(value)} {doctor.URL_SECRET}",
                        f"{label} set to the URL with no user, password, query or fragment")


class Failure(Exception):
    """A step failed. NEED and WHO say what the agent needs to go on and who can give it."""

    def __init__(self, message: str, need: str = "", who: str = "", next_step: Optional[str] = None) -> None:
        super().__init__(message)
        self.need, self.who, self.next_step = need, who, next_step


class Step(NamedTuple):
    text: str
    files: tuple  # config files the step edits; each gets a backup first
    run: Callable[[], None]


# --- small file helpers -------------------------------------------------------


def backup(path: Path) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = path.with_name(f"{path.name}.mezmo-backup-{stamp}")
    count = 1
    while target.exists():
        count += 1
        target = path.with_name(f"{path.name}.mezmo-backup-{stamp}-{count}")
    shutil.copy2(path, target)
    return target


def write_json(path: Path, data: Any) -> None:
    """Write data as JSON in the file's own indent, line endings and final newline.

    json.dumps lays out every value again: a value the user kept on one line or aligned by hand comes out one item a line.
    """
    # Write through a symlink, so a config linked from elsewhere stays linked.
    path = path.resolve()
    indent, newline, ending = "  ", "\n", "\n"
    if path.is_file():
        text = path.read_bytes().decode("utf-8")
        found = re.search(r"\n([ \t]*)\S", text)
        indent, ending = (found.group(1) if found else None), text[len(text.rstrip()):]
        newline = "\r\n" if "\r\n" in text else "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".mezmo-partial")
    output = json.dumps(data, indent=indent, ensure_ascii=False).replace("\n", newline) + ending
    partial.write_bytes(output.encode("utf-8"))
    if path.is_file():
        # Keep the file's mode, such as 0600.
        shutil.copymode(path, partial)
    os.replace(partial, path)


def load_object(path: Path) -> dict:
    data = read_json(path)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise doctor.Unknown(f"{shown(path)} is not a JSON object")
    if not isinstance(data.get("hooks", {}), dict):
        # The merge could not add to it, and setup would find out after it saved the token.
        raise doctor.Unknown(f"{shown(path)}: hooks is not a JSON object")
    # json.loads keeps the last of two equal keys, and the rewrite would drop the others: refuse such a file.
    try:
        json.loads(doctor.read_text(path) or "{}", object_pairs_hook=doctor.codex_settings.no_duplicate_keys)
    except ValueError as error:
        raise doctor.Unknown(f"{shown(path)}: {error}; nothing was changed") from error
    return data


def copy_file(source: Path, target: Path) -> None:
    # Swap the file in whole: an agent may run the hook while it is being replaced.
    target = target.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".mezmo-partial")
    shutil.copy2(source, partial)
    os.replace(partial, target)


def differs(target: Path, content: bytes) -> bool:
    """Whether target is there but holds other content, as an install from an older release does."""
    try:
        return target.is_file() and target.read_bytes() != content
    except OSError as error:
        raise doctor.Unknown(f"could not read {shown(target)}: {error}") from error


def remove_file(path: Path, root: Path) -> None:
    """Delete the file, then each folder it leaves empty, up to the agent's folder."""
    if path.is_file():
        path.unlink()
    parent = path.parent
    while parent != root and root in parent.parents and parent.is_dir() and not any(parent.iterdir()):
        parent.rmdir()
        parent = parent.parent


def at(folder: Path, default: Path, text: str) -> str:
    """Example text with the default folder swapped for the one in use."""
    if folder == default:
        return text
    if any(char in str(folder) for char in '"$`\\'):
        raise Failure(f"{folder} holds a character the hook command cannot quote")
    return text.replace("$HOME/" + str(default.relative_to(doctor.home())), str(folder))


def run_cli(*args: str, env: Optional[dict] = None) -> None:
    print(f"      $ {' '.join((Path(args[0]).name,) + args[1:])}", flush=True)
    try:
        # No stdin: a CLI that stops to ask a question fails instead of waiting on the terminal.
        result = subprocess.run(list(args), stdin=subprocess.DEVNULL, env=env, timeout=CLI_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise Failure(f"{args[0]} did not run: {error}") from error
    if result.returncode != 0:
        raise Failure(f"{' '.join(args[:3])} exited {result.returncode}")


def need(binary: str) -> str:
    path = shutil.which(binary)
    if path is None:
        raise Failure(f"{binary} is not on PATH; install it first")
    return path


# --- hook entries in JSON configs ---------------------------------------------


def head(command: Any) -> str:
    """The command up to its guard: releases changed only the guard after ||, never the part that runs the script."""
    return str(command).split(" || ", 1)[0]


def commands_in(data: Any, field: str) -> list:
    """Every field value in the data, at any depth."""
    if isinstance(data, dict):
        found = [data[field]] if isinstance(data.get(field), str) else []
        return found + [command for value in data.values() for command in commands_in(value, field)]
    return [command for value in data for command in commands_in(value, field)] if isinstance(data, list) else []


def written(adapter: str, folder: Path, default: Path, field: str = "command") -> frozenset:
    """The head of each hook command install writes, in the folder in use, and as the README's manual steps write it."""
    raw = json.loads((REPO / adapter / "hooks.example.json").read_text(encoding="utf-8"))
    try:
        data = example(adapter, "hooks.example.json", folder, default)
    except Failure:
        data = {}  # install refuses such a folder, so it wrote no command there
    return frozenset(head(command) for command in commands_in(data, field) + commands_in(raw, field))


def runs_hook(handler: Any, field: str, heads: frozenset) -> bool:
    """Whether the handler runs a command install writes; a user's command that only names the script is not ours."""
    command = as_dict(handler).get(field)
    return isinstance(command, str) and head(command) in heads


def merged(config: dict, example: dict, field: str) -> dict:
    """The config plus the example's entries for each event that lacks them. Raises Unknown for an event that is
    no list: the entries would replace what it holds."""
    result = json.loads(json.dumps(config))
    for key, value in example.items():
        if key != "hooks":
            result.setdefault(key, value)
    hooks = result.setdefault("hooks", {})
    for event, groups in example["hooks"].items():
        if not doctor.mezmo_handlers(hooks.get(event), field):
            if not isinstance(hooks.get(event) or [], list):
                raise doctor.Unknown(f"hooks.{event} is not a list; make it one or remove it")
            hooks[event] = as_list(hooks.get(event)) + groups
    return result


def without_hook(config: dict, field: str, heads: frozenset) -> dict:
    """The config with every entry that runs the hook taken out.

    Codex keys hook trust by group index, so a removed group that has groups after it
    leaves an empty group in its place: the later groups keep their index and their trust.
    """
    result = json.loads(json.dumps(config))
    hooks = as_dict(result.get("hooks"))
    for event in list(hooks):
        kept = []
        for group in as_list(hooks[event]):
            if isinstance(group, dict) and isinstance(group.get("hooks"), list):
                inner = [handler for handler in group["hooks"] if not runs_hook(handler, field, heads)]
                if inner or not group["hooks"]:
                    kept.append({**group, "hooks": inner})
                else:
                    kept.append(None)
            elif not runs_hook(group, field, heads):
                kept.append(group)
        while kept and kept[-1] is None:
            kept.pop()
        kept = [{"hooks": []} if group is None else group for group in kept]
        if kept:
            hooks[event] = kept
        else:
            del hooks[event]
    if "hooks" in result and not hooks:
        del result["hooks"]
    return result


def moved_handlers(config: dict, field: str, heads: frozenset) -> list:
    """'<event> group <g> handler <h> (<command>)' for each other handler that without_hook moves up.

    Codex has no handler type that neither runs nor warns (codex-rs/hooks/src/engine/discovery.rs,
    rust-v0.163.0), so a Mezmo handler ahead of another in its group cannot leave a placeholder.
    """
    moved = []
    for event, groups in as_dict(config.get("hooks")).items():
        for g, group in enumerate(as_list(groups)):
            kept = 0
            for h, handler in enumerate(as_list(as_dict(group).get("hooks"))):
                if not runs_hook(handler, field, heads):
                    if kept != h:
                        moved.append(f"{event} group {g} handler {h} ({as_dict(handler).get(field)})")
                    kept += 1
    return moved


def merge_steps(path: Path, example: dict, events: tuple, field: str = "command") -> list:
    """A step to add the example's entries, unless every one of these events already runs the hook."""
    hooks = as_dict(load_object(path).get("hooks"))
    if all(doctor.mezmo_handlers(hooks.get(event), field) for event in events):
        return []
    try:
        merged(load_object(path), example, field)  # While planning: a refusal then changes nothing.
    except doctor.Unknown as error:
        raise doctor.Unknown(f"{shown(path)}: {error}") from error
    return [Step(f"add the Mezmo hook entries to {shown(path)}", (path,), lambda: write_json(path, merged(load_object(path), example, field)))]


def with_ledger(config: dict, example: dict) -> dict:
    """The Codex config plus the example's entries, and its ledger handler for each event an older release set up without one.

    Codex keys hook trust by group and handler index, so the ledger handler goes last in the group
    that holds the first governance handler: every handler there keeps its index and its trust.
    """
    # An event with no governance handler takes the example's whole group, less its ledger handler where the
    # event already runs the ledger hook.
    current = as_dict(config.get("hooks"))
    groups_to_add = {}
    for event, groups in example["hooks"].items():
        if doctor.mezmo_handlers(current.get(event), script=LEDGER_FILE):
            groups = [
                {**group, "hooks": [handler for handler in group["hooks"] if not doctor.mezmo_handlers([handler], script=LEDGER_FILE)]}
                for group in groups
            ]
            # Stop and SessionStart run only the ledger hook, so once it is there nothing is left to add.
            groups = [group for group in groups if group["hooks"]]
        if groups:
            groups_to_add[event] = groups
    result = merged(config, {**example, "hooks": groups_to_add}, "command")
    hooks = result["hooks"]
    for event, groups in example["hooks"].items():
        found = doctor.mezmo_handlers(hooks.get(event))
        if not found or doctor.mezmo_handlers(hooks.get(event), script=LEDGER_FILE):
            continue
        g, _, group, _ = found[0]
        if isinstance(group.get("hooks"), list):
            added = [handler for *_, handler in doctor.mezmo_handlers(groups, script=LEDGER_FILE)]
            hooks[event][g] = {**group, "hooks": group["hooks"] + added}
    return result


def ledger_steps(example: dict, path: Path) -> list:
    """A step to add the example's entries, unless every event already runs both the hook and the ledger hook."""
    config = load_object(path)
    if with_ledger(config, example) == config:
        return []
    hooks = as_dict(config.get("hooks"))
    # Only the ledger handlers are new to an install from before the ledger. Stop and SessionStart run only the ledger hook.
    governed = [event for event, groups in example["hooks"].items() if doctor.mezmo_handlers(groups)]
    kind = "ledger hook" if all(doctor.mezmo_handlers(hooks.get(event)) for event in governed) else "hook"
    return [Step(f"add the Mezmo {kind} entries to {shown(path)}", (path,), lambda: write_json(path, with_ledger(load_object(path), example)))]


def unmerge_steps(path: Path, heads: frozenset, field: str = "command", leftover: tuple = ()) -> list:
    config = load_object(path)
    if without_hook(config, field, heads) == config:
        return []

    def run() -> None:
        rest = without_hook(load_object(path), field, heads)
        if set(rest) <= set(leftover):
            path.unlink()
        else:
            write_json(path, rest)

    return [Step(f"remove the Mezmo hook entries from {shown(path)}", (path,), run)]


def hook_copy(source: Path, target: Path) -> Step:
    return Step(f"copy {source.relative_to(REPO)} to {shown(target)}", (), lambda: copy_file(source, target))


def hook_refresh(source: Path, target: Path) -> list:
    """A step to copy the file where it is missing, or to replace an installed copy that differs from this repository's file."""
    if not target.is_file():
        return [hook_copy(source, target)]
    if not differs(target, source.read_bytes()):
        return []
    return [Step(f"update {shown(target)} from {source.relative_to(REPO)}", (), lambda: copy_file(source, target))]


def hook_removal(target: Path, root: Path) -> list:
    return [Step(f"delete {shown(target)}", (), lambda: remove_file(target, root))] if target.is_file() else []


# --- each agent: is it installed, and the steps to install or remove it --------


class Installer(NamedTuple):
    installed: Callable[[], Optional[str]]
    install: Callable[[], list]
    uninstall: Callable[[], list]
    next: str


def example(adapter: str, name: str, folder: Path, default: Path) -> dict:
    return json.loads(at(folder, default, (REPO / adapter / name).read_text(encoding="utf-8")))


def file_hook_agent(
    adapter: str, folder: Callable[[], Path], event: str, next_step: str, trust_by_position: bool = False,
    default: str = "", gates: tuple = (), ledger: bool = False,
) -> Installer:
    """Codex, Cursor and Windsurf: a hook script plus entries merged into hooks.json; default is the folder under HOME.

    gates names each event that gates its own tools, where one event does not cover the others.
    ledger adds the ledger script and setup's files beside the hook script, and the ledger's handler to each
    event's group.
    """
    events = gates or (event,)
    scripts = (HOOK_FILE, LEDGER_FILE) if ledger else (HOOK_FILE,)
    copied = scripts + SETUP_FILES if ledger else scripts
    retired = RETIRED_FILES if ledger else ()

    def home_folder() -> Path:
        return doctor.home() / (default or f".{adapter}")

    def installed() -> Optional[str]:
        path = folder() / "hooks.json"
        hooks = as_dict(load_object(path).get("hooks"))
        return shown(path) if any(doctor.mezmo_handlers(hooks.get(name)) for name in events) else None

    def install() -> list:
        # The entries go last: a handler added before its script is there would run nothing.
        steps = [step for name in copied for step in hook_refresh(REPO / adapter / name, folder() / "hooks" / name)]
        steps += [step for name in retired for step in hook_removal(folder() / "hooks" / name, folder())]
        data = example(adapter, "hooks.example.json", folder(), home_folder())
        if ledger:
            return steps + ledger_steps(data, folder() / "hooks.json")
        # Every event the example names: an older install that ran only the pre-call one gains the endings.
        return steps + merge_steps(folder() / "hooks.json", data, tuple(as_dict(data.get("hooks"))))

    def uninstall() -> list:
        path = folder() / "hooks.json"
        heads = written(adapter, folder(), home_folder())
        moved = moved_handlers(load_object(path), "command", heads) if trust_by_position else []
        if moved:
            plural = "s" if ledger else ""
            raise Failure(
                f"removing the Mezmo handler{plural} from {shown(path)} would give a lower handler index to"
                f" {'; '.join(moved)}, and {adapter} would stop trusting them. Nothing changed. To finish by hand, delete each handler"
                f" that runs {' or '.join(scripts)} from {shown(path)}, run this command again to delete the hook script{plural},"
                f" then start {adapter}, run /hooks and trust the moved hooks again"
            )
        # TODO: the Codex scripts import each other, so Python leaves a __pycache__ folder beside them.
        # Uninstall must remove it too.
        return unmerge_steps(path, heads) + [
            step for name in copied + retired for step in hook_removal(folder() / "hooks" / name, folder())
        ]

    return Installer(installed, install, uninstall, next_step)


def copilot() -> Installer:
    def files() -> tuple:
        hooks = doctor.copilot_dir() / "hooks"
        return hooks / HOOK_FILE, hooks / "mezmo-governance.json"

    def installed() -> Optional[str]:
        script, config = files()
        return shown(config) if script.is_file() and config.is_file() else None

    def install() -> list:
        script, config = files()
        default = doctor.home() / ".copilot"
        data = example("copilot", "hooks.example.json", doctor.copilot_dir(), default)
        steps = hook_refresh(REPO / "copilot" / HOOK_FILE, script)
        if not config.is_file():
            return steps + [Step(f"write {shown(config)}", (), lambda: write_json(config, data))]
        heads = written("copilot", doctor.copilot_dir(), default, "bash")

        def fresh() -> dict:
            """The file with each handler install wrote replaced by this release's, and the user's own kept."""
            return merged(without_hook(load_object(config), "bash", heads), data, "bash")

        if fresh() != load_object(config):
            steps.append(Step(f"update {shown(config)} from copilot/hooks.example.json", (config,), lambda: write_json(config, fresh())))
        return steps

    def uninstall() -> list:
        script, config = files()
        heads = written("copilot", doctor.copilot_dir(), doctor.home() / ".copilot", "bash")
        # The file is install's own, so it goes once only its version is left; the user's own handlers stay.
        return unmerge_steps(config, heads, "bash", leftover=("version",)) + hook_removal(script, doctor.copilot_dir())

    return Installer(installed, install, uninstall, "")


def goose() -> Installer:
    files = ("plugin.json", HOOK_FILE, "hooks/hooks.json")

    def installed() -> Optional[str]:
        folder = doctor.goose_dir()
        hooks = as_dict(load_object(folder / "hooks" / "hooks.json").get("hooks"))
        complete = all((folder / name).is_file() for name in files)
        return shown(folder) if complete and doctor.mezmo_handlers(hooks.get("PreToolUse")) else None

    def install() -> list:
        if installed():
            return [step for name in files for step in hook_refresh(REPO / "goose" / name, doctor.goose_dir() / name)]
        # hooks.json goes last: until it is there, the plugin counts as not installed.
        return [hook_copy(REPO / "goose" / name, doctor.goose_dir() / name) for name in files]

    def uninstall() -> list:
        folder = doctor.goose_dir()
        return [step for name in reversed(files) for step in hook_removal(folder / name, folder.parent)]

    return Installer(installed, install, uninstall, "")


# True while `setup <agent>` runs install: the OpenCode entry then gets no governance options, so the plugin
# follows the settings setup saved (ledger.ts savedGovernance), as the Python hooks do.
FOR_SETUP = False


def install_options(options: dict, key_file: Path, config: Path) -> dict:
    """The entry's options without the two install writes when its key file is not there: with them OpenCode
    reads a token from a missing file and blocks every call; without them the plugin follows the saved settings.
    Both go, whatever the URL (install writes MEZMO_GOVERNANCE_URL's dev, EU or mock value too): a URL left
    alone is the variables' path with no token, and the plugin blocks every call (ledger.ts variablesSet). The
    token names key_file in any spelling OpenCode reads as it, such as opencode/README.md's ~/ (doctor.opencode_file)."""
    named = doctor.opencode_file(options.get("MEZMO_GOVERNANCE_TOKEN"), config)
    if named is None or named != Path(os.path.abspath(key_file)) or key_file.is_file():
        return options
    return {name: value for name, value in options.items()
            if name not in ("MEZMO_GOVERNANCE_TOKEN", "MEZMO_GOVERNANCE_URL")}


def ours(item: Any) -> bool:
    """Whether an opencode.json plugins entry names this plugin."""
    package = item if isinstance(item, str) else as_dict(item).get("package")
    return isinstance(package, str) and Path(package).name == "mezmo-governance"


def opencode() -> Installer:
    def paths() -> tuple:
        config = doctor.opencode_dir()
        key_file = doctor.env_dir("XDG_CONFIG_HOME", doctor.home() / ".config") / "mezmo" / "governance-key"
        return config / "opencode.json", config / "mezmo-governance", key_file

    def installed() -> Optional[str]:
        config, folder, _ = paths()
        entries = [item for item in as_list(load_object(config).get("plugins")) if ours(item)]
        return shown(config) if entries and (folder / "index.ts").is_file() else None

    def own_options(config: Path) -> list:
        """The options of each of this plugin's entries."""
        return [as_dict(as_dict(item).get("options")) for item in as_list(load_object(config).get("plugins"))
                if ours(item)]

    def settings_steps(config: Path, key_file: Path) -> list:
        """setup opencode: drop the options install wrote for a key file that is not there (install_options)."""
        before = own_options(config)
        after = [install_options(options, key_file, config) for options in before]
        if after == before:
            return []

        def drop() -> None:
            data = load_object(config)
            plugins = as_list(data.get("plugins"))
            data["plugins"] = [{**as_dict(item), "options": install_options(as_dict(as_dict(item).get("options")),
                                                                               key_file, config)}
                               if ours(item) and not isinstance(item, str) else item for item in plugins]
            for item in data["plugins"]:
                if ours(item) and isinstance(item, dict) and not item.get("options"):
                    del item["options"]
            write_json(config, data)

        return [Step(f"drop the governance options install wrote from {shown(config)}: {shown(key_file)} is not"
                     " there, so the plugin follows the settings setup saved", (config,), drop)]

    def install() -> list:
        if installed():
            source, folder = REPO / "opencode", paths()[1]
            steps = []
            for path in sorted(source.rglob("*")):
                target = folder / path.relative_to(source)
                if path.is_file() and not {"test", "node_modules", "README.md"} & set(path.relative_to(source).parts):
                    steps += hook_refresh(path, target)
            if FOR_SETUP:
                config, _, key_file = paths()
                steps += settings_steps(config, key_file)
            return steps
        version = doctor.binary_version(shutil.which("opencode") or "opencode")
        if version is not None and version[0] < 2:
            raise Failure("install does not handle OpenCode 1.x; follow 'Install on 1.x' in opencode/README.md")
        config, folder, key_file = paths()
        # An entry the user already has keeps its options, such as an EU URL, their own key file or a timeout.
        mine = next((as_dict(item) for item in as_list(load_object(config).get("plugins")) if ours(item)), {})
        options = {
            "MEZMO_GOVERNANCE_URL": os.environ.get("MEZMO_GOVERNANCE_URL") or doctor.DEFAULT_URL,
            "MEZMO_GOVERNANCE_TOKEN": f"{{file:{key_file}}}",
            **as_dict(mine.get("options")),
        }
        if FOR_SETUP:
            # setup opencode: only the person's own options; the plugin follows the settings setup saved.
            options = install_options(as_dict(mine.get("options")), key_file, config)
        url = str(options.get("MEZMO_GOVERNANCE_URL") or "")
        if url and doctor.local_url(url):
            print(
                f"warn  opencode: MEZMO_GOVERNANCE_URL {doctor.shown_url(url)} is a local mock, and opencode.json keeps it"
                " after the mock stops; set MEZMO_GOVERNANCE_URL in opencode.json to Mezmo's when you are done",
                flush=True,
            )
        entry = {**mine, "package": "./mezmo-governance", "options": options}
        if not options:
            entry = {key: value for key, value in entry.items() if key != "options"}

        def add_entry() -> None:
            data = load_object(config)
            plugins = as_list(data.get("plugins"))
            # The entry keeps its place in the list.
            first = next((index for index, item in enumerate(plugins) if ours(item)), len(plugins))
            data["plugins"] = plugins[:first] + [entry] + [item for item in plugins[first:] if not ours(item)]
            write_json(config, data)

        def copy() -> None:
            ignore = shutil.ignore_patterns("test", "node_modules", "README.md")
            shutil.copytree(REPO / "opencode", folder, ignore=ignore, dirs_exist_ok=True)

        named = (f"name it in {shown(config)}, URL {doctor.shown_url(url)}, key from {shown(key_file)}"
                 if "MEZMO_GOVERNANCE_TOKEN" in options else
                 f"name it in {shown(config)}; it follows the settings setup saved")
        return [
            Step(f"copy opencode/ to {shown(folder)}", (), copy),
            Step(named, (config,), add_entry),
        ]

    def uninstall() -> list:
        config, folder, _ = paths()
        steps = []
        data = load_object(config)
        if any(ours(item) for item in as_list(data.get("plugins"))):

            def remove_entry() -> None:
                rest = load_object(config)
                rest["plugins"] = [item for item in as_list(rest.get("plugins")) if not ours(item)]
                if not rest["plugins"]:
                    del rest["plugins"]
                if rest:
                    write_json(config, rest)
                else:
                    config.unlink()

            steps.append(Step(f"remove the mezmo-governance entry from {shown(config)}", (config,), remove_entry))
        if (folder / "index.ts").is_file():
            steps.append(Step(f"delete {shown(folder)}", (), lambda: shutil.rmtree(folder)))
        return steps

    _, _, key_file = paths()
    return Installer(
        installed,
        install,
        uninstall,
        f"Put the service account token in {shown(key_file)}, readable only by you:"
        f" (umask 077; printf '%s\\n' '<service account token>' > {shown(key_file)})",
    )


def claude_code() -> Installer:
    def files() -> tuple:
        root = doctor.claude_dir()
        return root / "settings.json", root / "plugins" / "installed_plugins.json", root / "plugins" / "known_marketplaces.json"

    def plugin_keys() -> list:
        registry = as_dict(load_object(files()[1]).get("plugins"))
        return [
            key
            for key, installs in registry.items()
            if key.startswith(doctor.CLAUDE_PLUGINS) and any(as_dict(item).get("scope") == "user" for item in as_list(installs))
        ]

    def installed() -> Optional[str]:
        keys = [key for key in plugin_keys() if key.startswith("mezmo@")]
        settings = load_object(files()[0])
        if keys:
            return f"plugin {keys[0]}"
        return shown(files()[0]) if doctor.mezmo_handlers(as_dict(settings.get("hooks")).get("PreToolUse")) else None

    def uninstall_steps(keys: list) -> list:
        return [
            Step(f"claude plugin uninstall {key} -s user", files(), lambda key=key: run_cli(need("claude"), "plugin", "uninstall", key, "-s", "user"))
            for key in keys
        ]

    def install() -> list:
        binary = need("claude")
        version = doctor.binary_version(binary)
        minimum = next(agent.minimum for agent in doctor.AGENTS if agent.binary == "claude")
        if version is None or version < doctor.version_tuple(minimum):
            raise Failure(f"Checked {binary}: version {doctor.dotted(version) if version else 'unknown'}. Claude Code {minimum}+ is required for fail-closed governance. Upgrade that CLI before installing; nothing changed.")
        if installed():
            return []
        # The older mezmo-governance plugin would check every call a second time.
        steps = uninstall_steps([key for key in plugin_keys() if key.startswith("mezmo-governance@")])
        if "mezmo" in load_object(files()[2]):
            args = ("plugin", "install", "mezmo@mezmo", "-s", "user")
        else:
            args = ("plugin", "install", "mezmo", "--marketplace", str(REPO), "-s", "user")
        return steps + [Step(f"claude {' '.join(args)}", files(), lambda: run_cli(need("claude"), *args))]

    def uninstall() -> list:
        steps = uninstall_steps(plugin_keys())
        source = as_dict(as_dict(load_object(files()[2]).get("mezmo")).get("source"))
        if source.get("path") == str(REPO):
            steps.append(Step("claude plugin marketplace remove mezmo", files(), lambda: run_cli(need("claude"), "plugin", "marketplace", "remove", "mezmo")))
        if steps:

            def tidy() -> None:
                # Claude Code leaves these two empty; drop them so the file matches what it was.
                settings = load_object(files()[0])
                left = {key: value for key, value in settings.items() if not (key in ("enabledPlugins", "extraKnownMarketplaces") and value == {})}
                if left != settings:
                    write_json(files()[0], left)

            steps.append(Step(f"drop empty enabledPlugins and extraKnownMarketplaces from {shown(files()[0])}", (), tidy))
        return steps

    return Installer(
        installed,
        install,
        uninstall,
        "In Claude Code run /mezmo:setup governance to keep the key in the system credential store,"
        " or export MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN in the shell that starts claude.",
    )


def gemini_cli() -> Installer:
    def extension() -> Path:
        return doctor.gemini_dir() / "extensions" / "mezmo-governance"

    def touched() -> tuple:
        return (doctor.gemini_dir() / "extensions" / "extension-enablement.json",)

    def installed() -> Optional[str]:
        if (extension() / "hooks" / "hooks.json").is_file():
            return shown(extension())
        settings = load_object(doctor.gemini_dir() / "settings.json")
        found = doctor.mezmo_handlers(as_dict(settings.get("hooks")).get("BeforeTool"))
        return shown(doctor.gemini_dir() / "settings.json") if found else None

    def install() -> list:
        if installed():
            return []
        args = ("extensions", "install", str(REPO / "gemini-cli"), "--consent", "--skip-settings")
        # Gemini asks to trust an untrusted source folder and waits even on /dev/null; with --consent
        # it also trusts the current folder unasked. This trusts both for this one command only.
        trust = {**os.environ, "GEMINI_CLI_TRUST_WORKSPACE": "true"}
        return [Step(f"gemini {' '.join(args)}", touched(), lambda: run_cli(need("gemini"), *args, env=trust))]

    def uninstall() -> list:
        if not extension().is_dir():
            return []
        return [Step("gemini extensions uninstall mezmo-governance", touched(), lambda: run_cli(need("gemini"), "extensions", "uninstall", "mezmo-governance"))]

    return Installer(installed, install, uninstall, "In gemini, run /hooks panel and check that both Mezmo hooks are listed and enabled.")


def pi() -> Installer:
    source = (REPO / "pi").resolve()

    def settings() -> Path:
        return doctor.pi_dir() / "settings.json"

    def installed() -> Optional[str]:
        if source in doctor.pi_packages():
            return f"package {shown(source)}"
        manual = doctor.pi_dir() / "extensions" / "mezmo-governance"
        return shown(manual) if manual.is_dir() else None

    def install() -> list:
        if installed():
            return []
        # Found while planning, so a dry run, and setup pi before its first write, refuse a missing Pi.
        binary = need("pi")
        return [Step(f"pi install {shown(source)}", (settings(),), lambda: run_cli(binary, "install", str(source)))]

    def uninstall() -> list:
        if source not in doctor.pi_packages():
            return []
        return [Step(f"pi remove {shown(source)}", (settings(),), lambda: run_cli(need("pi"), "remove", str(source)))]

    return Installer(installed, install, uninstall, "Pi loads the extension from this checkout, so keep the checkout where it is.")


def droid() -> Installer:
    """Like Codex, but Droid's hooks.json holds the events at its top level, with no "hooks" key."""

    def paths() -> tuple:
        return doctor.droid_dir() / "hooks.json", doctor.droid_dir() / "hooks" / HOOK_FILE

    def events(config: dict) -> dict:
        return {key: value for key, value in config.items() if isinstance(value, list)}

    def home_folder() -> Path:
        return doctor.home() / ".factory"

    def installed() -> Optional[str]:
        path, _ = paths()
        return shown(path) if doctor.mezmo_handlers(load_object(path).get("PreToolUse")) else None

    def hidden(data: dict) -> list:
        """The settings.json hook events a new hooks.json entry would stop Droid from reading."""
        path, _ = paths()
        settings = events(as_dict(load_object(doctor.droid_dir() / "settings.json").get("hooks")))
        config = load_object(path)
        # Droid 0.244.0 reads an event from hooks.json once hooks.json has it; its docs say
        # settings.json hooks are read only while hooks.json is absent.
        wanted = set(data) if path.is_file() else set(settings)
        return sorted(event for event in wanted & set(settings) if settings[event] and event not in config)

    def install() -> list:
        path, script = paths()
        source = REPO / "droid" / HOOK_FILE
        if installed():
            return hook_refresh(source, script)
        legacy = doctor.droid_dir() / "hooks" / "hooks.json"
        if not path.is_file() and legacy.is_file():
            raise Failure(
                f"Droid reads {shown(legacy)} only while {shown(path)} is absent, so a new {path.name} would turn its hooks off."
                f" Nothing changed. Start droid, run /hooks and save once to move it to {shown(path)}, then run this command again"
            )
        data = example("droid", "hooks.example.json", doctor.droid_dir(), home_folder())
        lost = hidden(data)
        if lost:
            raise Failure(
                f"{shown(doctor.droid_dir() / 'settings.json')} has {', '.join(lost)} hooks, which Droid stops reading once"
                f" {shown(path)} has those events. Nothing changed. Move them into {shown(path)}, then run this command again"
            )

        def add() -> None:
            config = load_object(path)
            write_json(path, {**config, **merged({"hooks": events(config)}, {"hooks": data}, "command")["hooks"]})

        return [hook_copy(source, script), Step(f"add the Mezmo hook entries to {shown(path)}", (path,), add)]

    def without(config: dict) -> dict:
        heads = written("droid", doctor.droid_dir(), home_folder())
        rest = as_dict(without_hook({"hooks": events(config)}, "command", heads).get("hooks"))
        return {key: rest.get(key, value) for key, value in config.items() if key in rest or not isinstance(value, list)}

    def uninstall() -> list:
        path, script = paths()
        steps = []
        if without(load_object(path)) != load_object(path):

            def run() -> None:
                rest = without(load_object(path))
                if rest:
                    write_json(path, rest)
                else:
                    path.unlink()

            steps.append(Step(f"remove the Mezmo hook entries from {shown(path)}", (path,), run))
        return steps + hook_removal(script, doctor.droid_dir())

    return Installer(installed, install, uninstall, "Start droid and run /hooks to check that both Mezmo hooks are listed: Droid reads hooks at startup.")


def windsurf() -> Installer:
    """Like Cursor, but Windsurf drops a hooks.json that fails its check whole, so install leaves such a file alone."""
    base = file_hook_agent(
        "windsurf", doctor.windsurf_dir, "pre_run_command",
        "Quit and start Windsurf, and trust each workspace: Windsurf loads no hooks in Restricted Mode.",
        default=".codeium/windsurf", gates=doctor.WINDSURF_GATES,
    )

    def install() -> list:
        if sys.platform == "win32":
            raise Failure(
                "Windows is not supported: Windsurf runs the hook command with PowerShell there, which cannot parse"
                " the || exit 2 guard, so a hook crash would let the action run. Nothing changed"
            )
        path = doctor.windsurf_dir() / "hooks.json"
        problem = doctor.windsurf_problem(doctor.read_json(path)) if path.exists() else None
        if problem:
            raise Failure(
                f"Windsurf drops {shown(path)} whole, and runs none of its hooks, because {problem}."
                " Nothing changed. Fix the file as in windsurf/README.md, then run this command again"
            )
        return base.install()

    return base._replace(install=install)


def antigravity() -> Installer:
    """A named hook in hooks.json; Antigravity CLI drops a file it cannot read whole, so install leaves such a file alone."""
    name = "mezmo-governance"

    def paths() -> tuple:
        return doctor.antigravity_dir() / "hooks.json", doctor.antigravity_dir() / "hooks" / HOOK_FILE

    def home_folder() -> Path:
        return doctor.home() / ".gemini" / "config"

    def installed() -> Optional[str]:
        path, _ = paths()
        return shown(path) if doctor.antigravity_hooks(load_object(path)) else None

    def install() -> list:
        path, script = paths()
        source = REPO / "antigravity" / HOOK_FILE
        config = load_object(path)
        problem = doctor.antigravity_problem(config)
        if problem:
            raise Failure(
                f"Antigravity CLI drops {shown(path)} whole, and runs none of its hooks, because {problem}."
                " Nothing changed. Fix the file as in antigravity/README.md, then run this command again"
            )
        if installed():
            return hook_refresh(source, script) + missing_events(path)
        if name in config:
            raise Failure(
                f"{shown(path)} already has a hook named {name}, and it does not run {HOOK_FILE}."
                f" Nothing changed. Rename or remove it, then run this command again"
            )
        data = example("antigravity", "hooks.example.json", doctor.antigravity_dir(), home_folder())

        def add() -> None:
            write_json(path, {**load_object(path), **data})

        return [hook_copy(source, script), Step(f"add the Mezmo hook entries to {shown(path)}", (path,), add)]

    def missing_events(path: Path) -> list:
        """A step to add the events the example's named hook has and an older install of it lacks (its endings)."""
        config = load_object(path)
        for name, spec in example("antigravity", "hooks.example.json", doctor.antigravity_dir(), home_folder()).items():
            ours = as_dict(config.get(name))
            present = doctor.go_fields(ours)  # Antigravity reads keys in any case: a second spelling replaces the first.
            lacking = {event: value for event, value in spec.items()
                       if not doctor.antigravity_hooks({name: {"PreToolUse": present.get(event.lower())}})}
            if lacking and doctor.antigravity_hooks({name: ours}):
                def add(name: str = name, lacking: dict = lacking) -> None:
                    current = load_object(path)
                    hook = as_dict(current.get(name))
                    for event, value in lacking.items():
                        key = next((key for key in reversed(hook) if key.lower() == event.lower()), event)
                        hook = {**hook, key: as_list(hook.get(key)) + value}
                    write_json(path, {**current, name: hook})

                return [Step(f"add the Mezmo hook's missing events to {shown(path)}", (path,), add)]
        return []

    def without(config: dict) -> dict:
        """The config with each handler that runs the hook taken out, and each named hook that held only those."""
        rest = {}
        heads = written("antigravity", doctor.antigravity_dir(), home_folder())
        for key, spec in config.items():
            if isinstance(spec, dict):
                events = {"hooks": {event: value for event, value in spec.items() if isinstance(value, list)}}
                left = without_hook(events, "command", heads)
                if left != events:
                    kept = as_dict(left.get("hooks"))
                    if not kept:
                        continue
                    spec = {event: kept.get(event, value) for event, value in spec.items() if event in kept or not isinstance(value, list)}
            rest[key] = spec
        return rest

    def uninstall() -> list:
        path, script = paths()
        steps = []
        if without(load_object(path)) != load_object(path):

            def run() -> None:
                rest = without(load_object(path))
                if rest:
                    write_json(path, rest)
                else:
                    path.unlink()

            steps.append(Step(f"remove the Mezmo hook entries from {shown(path)}", (path,), run))
        return steps + hook_removal(script, doctor.antigravity_dir())

    return Installer(installed, install, uninstall, "Run agy -p /hooks to check that mezmo-governance lists PreToolUse and PostToolUse.")


INSTALLERS = {
    "claude-code": claude_code(),
    "codex": file_hook_agent(
        "codex", doctor.codex_dir, "PreToolUse",
        "Start codex, run /hooks, and trust the six Mezmo hook entries, two for governance and four for the ledger:"
        f" Codex skips a hook until you trust it. Run {LAUNCHER} setup codex to set up Mezmo.",
        trust_by_position=True, ledger=True,
    ),
    # Cursor's own hooks.json may hold only its version, so uninstall keeps what is left: it cannot tell who wrote the file.
    "cursor": file_hook_agent("cursor", doctor.cursor_dir, "preToolUse", ""),
    "gemini-cli": gemini_cli(),
    "copilot": copilot(),
    "goose": goose(),
    "opencode": opencode(),
    "pi": pi(),
    "droid": droid(),
    "windsurf": windsurf(),
    "antigravity": antigravity(),
}
AGENTS = {agent.readme: agent for agent in doctor.AGENTS}


# --- commands -----------------------------------------------------------------


def pick(names: list, every: bool, verb: str) -> list:
    unknown = [name for name in names if name not in AGENTS]
    if unknown:
        raise Usage(f"unknown agent: {', '.join(unknown)}")
    if every and names:
        raise Usage(f"{verb}: name agents or pass --all, not both")
    if every:
        if verb == "uninstall":
            return [name for name in AGENTS if installed_at(name)]
        return [name for name, agent in AGENTS.items() if shutil.which(agent.binary)]
    return names or list(AGENTS)


def installed_at(name: str) -> Optional[str]:
    try:
        return INSTALLERS[name].installed()
    except doctor.Unknown:
        return "unknown"


def ledger_removal(name: str) -> list:
    """Delete the Ledger files `setup <agent>` copied beside the agent's hook; keep, and name, one it did not
    write or that changed since."""
    folder = agent_setup.hook_folder(name) if name in agent_setup.AGENTS else None
    if folder is None:
        return []
    try:
        mine, kept = agent_setup.ledger_files_to_delete(name)
    except OSError as error:
        raise Failure(f"could not tell which Ledger files setup wrote: {error}; nothing changed") from error
    for path in kept:
        print(f"keep  {shown(path)}: setup {name} did not write it, or it changed since", flush=True)
    return [step for path in mine for step in hook_removal(path, folder)]


def settings_removal(name: str) -> list:
    """The last step of an uninstall: take the agent out of the settings setup saved. None if it isn't in them."""
    settings = agent_setup.mezmo_settings
    if name not in settings.other_agents(settings.read_config()):
        return []

    def run() -> None:
        left = installed_at(name)
        if left:  # Without its settings, a hook or extension still there blocks every call.
            raise Failure(f"still installed at {left}, which uninstall did not remove, so its settings stay. Remove that")
        agent_setup.forget(name)

    return [Step(f"take {name} out of {shown(settings.config_path())}, once nothing of it is installed", (), run)]


def ledger_refresh(name: str) -> list:
    """A step to bring the Ledger copies setup NAME wrote up to this repository's, as the hook is: none before setup."""
    folder = agent_setup.hook_folder(name) if name in agent_setup.AGENTS else None
    if folder is None or not (folder / agent_setup.LEDGER_RECORD).is_file():
        return []
    if all((folder / source.name).is_file() and not differs(folder / source.name, source.read_bytes())
           for source in agent_setup.LEDGER_SOURCES):
        return []
    return [Step(f"update the Ledger copies in {shown(folder)}", (), lambda: agent_setup.copy_ledger_files(name))]


def mcp_note(verb: str, name: str) -> None:
    """After an uninstall, name the Mezmo MCP entry setup wrote, which stays: the agent still sends its token there."""
    path = agent_setup.agent_mcp.left_entry(name) if verb == "uninstall" else None
    if path:
        print(f"note  {name}: the mezmo MCP entry stays in {shown(path)}; delete it there to cut the agent off from the"
              " Mezmo MCP", flush=True)


def change(verb: str, names: list, dry_run: bool, hints: bool = True) -> int:
    """Install or uninstall each agent's hook. hints prints the closing next steps: setup prints its own."""
    failed = False
    for name in names:
        installer = INSTALLERS[name]
        try:
            steps = (installer.install() + ledger_refresh(name) if verb == "install"
                     else ledger_removal(name) + installer.uninstall() + settings_removal(name))
        except (doctor.Unknown, Failure) as error:
            print(f"FAIL  {name}: {error}", flush=True)
            failed = True
            continue
        if not steps:
            state = "already installed" if verb == "install" else "not installed"
            print(f"ok    {name}: {state}, nothing to change", flush=True)
            mcp_note(verb, name)
            continue
        print(f"{'plan' if dry_run else verb:<4}  {name}:", flush=True)
        saved: set = set()
        try:
            for step in steps:
                for path in step.files:
                    if path.is_file() and path not in saved:
                        saved.add(path)
                        if dry_run:
                            print(f"      would back up {shown(path)}", flush=True)
                        else:
                            print(f"      backup: {shown(backup(path))}", flush=True)
                print(f"      {'would ' if dry_run else ''}{step.text}", flush=True)
                if not dry_run:
                    step.run()
        except (OSError, doctor.Unknown, Failure) as error:
            print(f"FAIL  {name}: {error}; run the same command again to finish", flush=True)
            failed = True
            continue
        mcp_note(verb, name)
        if verb == "install" and installer.next and hints:
            # Not under setup <agent>: an install's next step sets the variables or options setup leaves out,
            # and OpenCode's puts the token on a command line.
            print(f"      next: {installer.next}", flush=True)
    if verb == "install" and hints:
        print(
            "Next: export MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN in the shell that starts the agent,"
            f" then run {LAUNCHER} doctor and {LAUNCHER} smoke.",
            flush=True,
        )
        print(
            "Libraries are set up in app code, not installed here: "
            + "; ".join(f"{library}: {readme}" for library, readme in LIBRARIES),
            flush=True,
        )
    return 1 if failed else 0


class Quiet(doctor.Report):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list = []

    # The same signature as doctor.Report.line: checks pass stopped= and stops= to any reporter.
    def line(self, status: str, subject: str, detail: str, fix: str = "", stopped: bool = False, stops: bool = True) -> None:
        self.lines.append((status, detail))
        if status == "FAIL":
            self.failed = True


# The variables each harness sets in the shell it runs commands in, with the exact value it sets; None takes any
# value but empty. From each harness's docs, read 2026-12-04. Codex, OpenCode, Pi, Droid, Windsurf and Antigravity
# document none. CLAUDE_PLUGIN_ROOT and CLAUDE_PROJECT_DIR are no signal: Codex, Cursor and Gemini set them too.
HARNESS_SIGNALS = (
    ("CLAUDECODE", "1", "claude-code"),
    ("GEMINI_CLI", "1", "gemini-cli"),
    # Cursor shows it in a snippet, not a reference page.
    ("CURSOR_AGENT", "1", "cursor"),
    ("AGENT", "goose", "goose"),
    ("GOOSE_TERMINAL", "1", "goose"),
    # Copilot's cloud agent only; the Copilot CLI sets none.
    ("COPILOT_AGENT_PROMPT", None, "copilot"),
)


def running_harness(env: Any) -> list:
    """The agents whose signal this environment carries, each once, in the order of AGENTS."""
    found = {
        name
        for variable, value, name in HARNESS_SIGNALS
        if (env.get(variable) == value if value is not None else bool((env.get(variable) or "").strip()))
    }
    return [name for name in AGENTS if name in found]


# The version of the JSON that agents --json prints; doctor --json prints doctor.Report.SCHEMA.
AGENTS_SCHEMA = 1


def agent_status(name: str) -> dict:
    """What agents shows for one agent, as values: the text line and the --json entry both come from it."""
    agent = AGENTS[name]
    path = shutil.which(agent.binary)
    version = doctor.binary_version(path) if path else None
    status = {
        "agent": name, "name": agent.name, "binary": agent.binary, "path": path,
        "version": doctor.dotted(version) if version else None,
        "installed": None, "installed_at": None, "fails_closed": None, "problems": 0, "error": None,
    }
    report = Quiet()
    try:
        agent.check(report, version)
        where = INSTALLERS[name].installed()
    except doctor.Unknown as error:
        status["error"] = str(error)
        status["problems"] = sum(level == "FAIL" for level, _ in report.lines)
        return status
    status["installed"] = bool(where)
    status["installed_at"] = where or None
    lines = report.lines
    if any(level == "FAIL" and ("lets the tool run" in detail or doctor.UNGOVERNED in detail) for level, detail in lines):
        closed: Optional[bool] = False
    elif any(level == "ok" and "fails closed" in detail for level, detail in lines):
        closed = True
    else:
        closed = None
    status["fails_closed"] = closed if where else None
    status["problems"] = sum(level == "FAIL" for level, _ in lines)
    return status


def agent_line(status: dict, here: Optional[str] = None) -> str:
    """The text line for one agent_status; HERE, the agent this shell runs in, gets a mark."""
    name = status["agent"]
    if status["path"]:
        binary = f"{status['binary']} {status['version'] or '?'}"
    else:
        binary = f"{status['binary']} not found"
    if status["error"] is not None:
        return f"{name:<12} {binary:<24} installed: unknown ({status['error']})"
    where = status["installed_at"]
    state = f"yes ({where})" if where else "no"
    if not where:
        closed = "-"
    else:
        closed = {True: "yes", False: "no", None: "n/a"}[status["fails_closed"]]
    problems = status["problems"]
    extra = f"  problems: {problems}, run {LAUNCHER} doctor {name}" if problems and where else ""
    mark = "  running here" if name == here else ""
    return f"{name:<12} {binary:<24} installed: {state}  fails closed: {closed}{extra}{mark}"


def agents(names: list, document: Optional[dict] = None) -> int:
    """One line per agent, then the agent this shell runs in. Under --json, DOCUMENT gets the same values:
    schema, agents (one agent_status each) and running_in, null when unknown."""
    running = running_harness(os.environ)
    here = running[0] if len(running) == 1 else None
    statuses = [agent_status(name) for name in names]
    for status in statuses:
        print(agent_line(status, here), flush=True)
    if here:
        print(f"running in: {here}", flush=True)
    else:
        claims = f"{', '.join(running)} all claim this session" if running else "no harness signal in this shell"
        print(f"running in: unknown ({claims}); ask the person which agent this is, then name it", flush=True)
    if document is not None:
        document.update({"schema": AGENTS_SCHEMA, "agents": statuses, "running_in": here})
    return 0


def fresh(event: dict, name: Optional[str] = None) -> dict:
    """The event with a new call id, and a new tool name when given."""
    result = {**event}
    for field in ("tool_use_id", "tool_call_id"):
        if field in result:
            result[field] = f"smoke-{uuid.uuid4()}"
    if name and "agent_action_name" in result:
        # A Windsurf event names its action, not a tool: any other tool is a file read.
        result.update(agent_action_name="pre_read_code", tool_info={"file_path": "README.md"})
    elif name and "toolCall" in result:
        result["toolCall"] = {**result["toolCall"], "name": name}
    elif name:
        result["toolName" if "toolName" in result else "tool_name"] = name
    return result


def plugin_files(name: str) -> list:
    """The installed OpenCode 2.x or Pi entry file, which the agent loads itself."""
    if name == "opencode":
        candidates = [doctor.opencode_dir() / "mezmo-governance" / "index.ts"]
    else:
        candidates = [folder / "mezmo-governance.ts" for folder in doctor.pi_packages()]
        candidates.append(doctor.pi_dir() / "extensions" / "mezmo-governance" / "mezmo-governance.ts")
    return [path for path in candidates if path.is_file()][:1]


def plugin_options(name: str, env: dict, live: bool) -> dict:
    """The options OpenCode passes the plugin: its opencode.json entry's, with each {file:...} read, as OpenCode reads them.

    The smoke's own timeout and audit log win, and against the mock its URL and token do too.
    """
    if name != "opencode":
        return {}
    config = doctor.opencode_dir() / "opencode.json"
    entry = next((item for item in as_list(load_object(config).get("plugins")) if ours(item)), None)
    forced = ["MEZMO_GOVERNANCE_TIMEOUT_SECONDS", "MEZMO_GOVERNANCE_AUDIT_LOG"]
    if not live:
        forced += ["MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"]
    options = {**as_dict(as_dict(entry).get("options")), **{key: env[key] for key in forced if key in env}}

    def read(match: re.Match) -> str:
        path = doctor.opencode_file(match.group(0), config)
        text = doctor.read_text(path) if path is not None else None
        if text is None:
            raise Failure(f"{shown(config)} names {{file:{match.group(1)}}}, which is missing")
        # A file read here holds a key, as setup writes it: a reply that echoes it is masked from every line.
        return setup_output.keep_secret(text.strip()) or ""

    def resolved(value: str) -> str:
        # As OpenCode's service reads it: {env:NAME} first (doctor.opencode_value), then each {file:...}
        # (doctor.opencode_file).
        value = str(doctor.opencode_value(value))
        return re.sub(r"\{file:([^}]+)\}", read, value)

    return {key: resolved(value) if isinstance(value, str) else value for key, value in options.items()}


def live_env(scratch: Path, names: Optional[list] = None) -> dict:
    """The user's environment for smoke --live: their URL and token, a 15 s limit unless they set one, a scratch audit log.

    Their ledger settings stay out, and the Claude Code and Codex hooks get a stand-in home with the ledger off:
    otherwise a hook that denies would record the smoke call in the real ledger. Only when names (all agents when None)
    include one of them: the other hooks take URLs setup can't derive.
    """
    env = {key: value for key, value in os.environ.items() if not key.startswith("MEZMO_LEDGER_")}
    env.update(smoke_ledger(scratch))
    for name in ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"):
        if not (env.get(name) or "").strip():
            raise Failure(f"set {name} in this shell, as for the hooks")
    if names is None or any(name in doctor.OWN_SETUP for name in names):
        env.update(stand_in(scratch, env["MEZMO_GOVERNANCE_URL"].strip(), env["MEZMO_GOVERNANCE_TOKEN"].strip()))
    else:
        # The other hooks read the variables for governance, but their Ledger reads ~/.mezmo (setup <agent>):
        # a home with no settings keeps the smoke calls out of the real Ledger.
        empty = scratch / "no-ledger-home"
        empty.mkdir(parents=True, exist_ok=True)
        env["HOME"] = str(empty)
    if not (env.get("MEZMO_GOVERNANCE_TIMEOUT_SECONDS") or "").strip():
        # A call held for approval then reports pending after 15 s, not 590.
        env["MEZMO_GOVERNANCE_TIMEOUT_SECONDS"] = "15"
    env["MEZMO_GOVERNANCE_AUDIT_LOG"] = str(scratch / "audit.jsonl")
    env["MEZMO_GOVERNANCE_STATE_DIR"] = str(scratch / "state")
    return env


def strings(value: Any) -> list:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        value = list(value.values())
    return [text for item in value for text in strings(item)] if isinstance(value, list) else []


DENIED = "denied this exact tool call: "


def hook_detail(text: str) -> str:
    """A hook's own text on one bounded line, masked first: the cut would leave a kept key's prefix unmasked."""
    return doctor.hook.error_detail(setup_output.mask(text))


def live_outcome(result: subprocess.CompletedProcess) -> tuple:
    """('allowed' | 'denied' | 'pending approval' | 'error', detail) from one hook or plugin run."""
    texts = []
    for line in (result.stdout + "\n" + result.stderr).splitlines():
        try:
            texts += strings(json.loads(line))
        except ValueError:
            texts.append(line)
    if any("approval still pending" in text for text in texts):
        return "pending approval", ""
    for text in texts:
        if DENIED in text:
            return "denied", hook_detail(text.split(DENIED, 1)[1])
    if result.returncode == 0 and not doctor.denied(result):
        return "allowed", ""
    return "error", hook_detail(next((text for text in reversed(texts) if text.strip()), "no output"))


class Stopped(Exception):
    """SIGTERM or SIGHUP during a smoke run: raised so its cleanup still runs."""


def _stop(signum: int, frame: Any) -> None:
    raise Stopped(signal.Signals(signum).name)


def smoke(names: list, live: bool = False) -> int:
    scratch = Path(tempfile.mkdtemp(prefix="mezmo-governance-smoke-"))
    server = None
    seconds = 30.0
    # A live run writes the user's token into scratch: a closed terminal or a kill must still delete it.
    previous = {sig: signal.signal(sig, _stop) for sig in (signal.SIGTERM, signal.SIGHUP)} if os.name == "posix" else {}
    try:
        if live:
            try:
                env = live_env(scratch, names)
            except Failure as error:
                print(f"FAIL  smoke --live: {error}", flush=True)
                return 1
            limit = env["MEZMO_GOVERNANCE_TIMEOUT_SECONDS"]
            try:
                seconds = float(limit) + 15
            except ValueError:
                pass
            print(f"live  Mezmo at {doctor.shown_url(env['MEZMO_GOVERNANCE_URL'])}; the policy decides each call, a held one waits {limit} s", flush=True)
        else:
            server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler(SHELL_TOOLS, []))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{server.server_port}{mock_governance.PATH}"
            # No ledger settings either: the call the mock denies is not one to record in the real ledger.
            env = {key: value for key, value in os.environ.items() if not key.startswith(("MEZMO_GOVERNANCE_", "MEZMO_LEDGER_"))}
            env.update(
                {
                    "MEZMO_GOVERNANCE_URL": url,
                    "MEZMO_GOVERNANCE_TOKEN": SMOKE_KEY,
                    "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "10",
                    # Keep the smoke calls out of the user's audit log and the plugin's status display.
                    "MEZMO_GOVERNANCE_AUDIT_LOG": str(scratch / "audit.jsonl"),
                    "MEZMO_GOVERNANCE_STATE_DIR": str(scratch / "state"),
                    **smoke_ledger(scratch),
                    **stand_in(scratch, url, SMOKE_KEY),
                }
            )
            print(f"mock  Mezmo stand-in on {url}, denies {', '.join(SHELL_TOOLS)}", flush=True)
        return smoke_calls(names, env, live, seconds)
    except Stopped as stopped:
        print(f"stopped by {stopped}", file=sys.stderr, flush=True)
        return 1
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        shutil.rmtree(scratch, ignore_errors=True)
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def smoke_calls(names: list, env: dict, live: bool, seconds: float) -> int:
    python = shutil.which("python3") or sys.executable
    failed = False
    tried = 0
    for name in names:
        agent = AGENTS[name]
        try:
            smokes = agent.check(Quiet(), doctor.binary_version(shutil.which(agent.binary) or agent.binary))
        except doctor.Unknown as error:
            print(f"FAIL  {name}: unknown: {error}", flush=True)
            failed = True
            continue
        if smokes is None:
            print(f"skip  {name}: not installed", flush=True)
            continue
        calls = []
        for item in {(smoke.path, smoke.args): smoke for smoke in smokes}.values():
            shell = item.event.get("tool_name") or item.event.get("toolName") or agent.shell

            def python_hook(tool: str, item: doctor.Smoke = item, shell: str = shell) -> subprocess.CompletedProcess:
                event = fresh(item.event, None if tool == shell else tool)
                return run([python, str(item.path), *item.args], json.dumps(event), env, item.path, seconds)

            calls.append((item.path, shell, python_hook))
        if not smokes:
            files = plugin_files(name)
            if not files:
                print(f"FAIL  {name}: no plugin entry file found; reinstall with {LAUNCHER} install {name}", flush=True)
                failed = True
                continue
            node = shutil.which("node")
            if node is None:
                print(f"FAIL  {name}: node is not on PATH, so the plugin could not be run", flush=True)
                failed = True
                continue
            try:
                options = json.dumps(plugin_options(name, env, live))
            except (doctor.Unknown, Failure) as error:
                print(f"FAIL  {name}: {error}", flush=True)
                failed = True
                continue
            for path in files:

                def plugin(tool: str, path: Path = path) -> subprocess.CompletedProcess:
                    driver = Path(__file__).resolve().with_name("smoke_plugin.ts")
                    return run([node, str(driver), name, str(path), tool], options, env, path, seconds)

                calls.append((path, "bash", plugin))
        for path, shell, call in calls:
            tried += 1
            if live:
                # The policy decides, so each call is reported, not judged; only a call with no decision fails.
                for tool in [tool for tool in (agent.shell, agent.read) if tool]:
                    outcome, detail = live_outcome(call(tool))
                    if outcome == "error":
                        failed = True
                        print(f"FAIL  {name}: {tool} reached no decision: {detail}", flush=True)
                    else:
                        print(f"live  {name}: {tool} {outcome}{': ' + detail if detail else ''} ({shown(path)})", flush=True)
                continue
            for tool, label, want in ((shell, "denied", True), ("Read", "approved", False)):
                result = call(tool)
                said = result.stdout + result.stderr
                if want:
                    ok = doctor.denied(result) and "mock policy" in said
                else:
                    ok = result.returncode == 0 and not doctor.denied(result)
                if ok:
                    print(f"ok    {name}: {tool} was {label} by the mock ({shown(path)})", flush=True)
                else:
                    failed = True
                    detail = hook_detail(said.strip().splitlines()[-1] if said.strip() else "no output")
                    print(f"FAIL  {name}: {tool} should be {label}, exit {result.returncode}: {detail}", flush=True)
    if not tried and not failed:
        print(f"FAIL  smoke: no installed hook to run; install one with {LAUNCHER} install <agent>", flush=True)
        return 1
    return 1 if failed else 0


def run(command: list, stdin: str, env: dict, script: Path, seconds: float = 30.0) -> subprocess.CompletedProcess:
    if not script.is_file():
        return subprocess.CompletedProcess(command, 1, "", f"{shown(script)} is missing")
    try:
        return subprocess.run(command, input=stdin, env=env, capture_output=True, text=True, timeout=seconds, check=False)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(command, 1, "", f"no answer within {seconds:g} s")


# --- policy: read the Mezmo policies, add starter rules -----------------------


# Whitespace or a control character in a key: past a Token or Bearer prefix, no key holds one.
KEY_BREAK = re.compile(r"[\s\x00-\x1f\x7f]")


def publish_key(show: str) -> str:
    """The key MEZMO_EXPERIMENTAL=admin-policy-apply publishes with: the private file's, else typed in a terminal."""
    file_env = doctor.codex_settings.EXPERIMENTAL_KEY_FILE_ENV
    need = f"{file_env} naming a file only you may read (chmod 600) that holds the admin key on one line"
    try:
        key = doctor.codex_settings.experimental_key_file() or ""
    except ValueError as error:
        raise Failure(f"{error}; nothing was sent", need=need, who=setup_output.WHO_YOU, next_step=show) from None
    if not key:
        # Asked only where getpass can hide it: never read from a redirect, or shown at a terminal that echoes.
        key = doctor.codex_settings.ask_hidden(f"admin key for {EXPERIMENTAL_APPLY} (a Mezmo key that may write"
                                               " policies; not shown): ") or ""
    if not key:
        raise Failure(
            f"{EXPERIMENTAL_APPLY} needs the admin key from {file_env} or typed in a terminal that hides it; it never reads"
            f" {ADMIN_KEY}, which a governed agent's shell may inherit. Nothing was sent",
            need=need,
            who=setup_output.WHO_YOU,
            next_step=show,
        )
    return key


def admin_key(show: str = "./mezmo-governance policy show", publish: bool = False) -> str:
    """The admin key; with none, the stop's next step reads it, then runs SHOW, the policy show for the --url given.
    With PUBLISH (MEZMO_EXPERIMENTAL=admin-policy-apply) the key comes only from the 0600 file
    MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE names, or a prompt in a terminal: never from MEZMO_GOVERNANCE_ADMIN_KEY,
    which a governed agent's shell may inherit."""
    if publish:
        key = publish_key(show)
    else:
        key = (os.environ.get(ADMIN_KEY) or "").strip()
        if not key:
            key = doctor.codex_settings.ask_hidden(f"{ADMIN_KEY} (a Mezmo key that may write policies; not shown): ") or ""
    # A reply may echo the key: every stop masks it from here on.
    setup_output.keep_secret(key)
    # urllib would refuse a line break with a ValueError quoting the header, key and all, and send a
    # tab or space: so, as codex setup does, any such key stops here, before any request.
    if KEY_BREAK.search(re.sub(r"^(token|bearer) +", "", key, flags=re.I)):
        raise Failure(
            f"{ADMIN_KEY} holds whitespace or a control character, such as a line break, so it is no key;"
            " nothing was sent",
            need=f"{ADMIN_KEY} set again, on one line, to a key that may write Governance policies",
            who=setup_output.WHO_YOU,
            next_step=f"read -rs {ADMIN_KEY} && export {ADMIN_KEY} && {show}",
        )
    if not key:
        raise Failure(
            f"set {ADMIN_KEY} to a Mezmo key that may read and write Governance policies."
            " policy uses it and never MEZMO_GOVERNANCE_TOKEN: every governed agent can read that token,"
            " and with policy rights an agent could remove its own rules",
            need=f"{ADMIN_KEY} set, in a plain terminal, to a key that may write Governance policies",
            who=setup_output.WHO_ADMIN,
            # A command to paste: read keeps the key off the screen and out of the shell history.
            next_step=f"read -rs {ADMIN_KEY} && export {ADMIN_KEY} && {show}",
        )
    return key


def policy_base(url: Optional[str]) -> str:
    """--url, else MEZMO_GOVERNANCE_URL with the authorize path swapped for the policy API's, else Mezmo's."""
    base = url or POLICY_URL
    hook_url = (os.environ.get("MEZMO_GOVERNANCE_URL") or "").strip()
    if not url and hook_url:
        parsed = doctor.readable_url(hook_url)
        if parsed is None:
            raise Failure(f"MEZMO_GOVERNANCE_URL {doctor.URL_UNREADABLE}; pass --url BASE")
        if not parsed.path.endswith(mock_governance.PATH):
            raise Failure(f"MEZMO_GOVERNANCE_URL {doctor.shown_url(hook_url)} does not end in {mock_governance.PATH}; pass --url BASE")
        path = parsed.path[: -len(mock_governance.PATH)] + mock_governance.API
        base = urlunparse(parsed._replace(path=path, query="", fragment=""))
    base = base.rstrip("/")
    problem = doctor.url_problem(base)
    if problem:
        raise Failure(f"{doctor.shown_url(base)} {problem}")
    return base


def api(what: str, key: str, method: str, url: str, body: Any = None) -> tuple:
    """(status, JSON body) of one policy API call. No answer raises Failure: the result is unknown."""
    data = None if body is None else json.dumps(body).encode()
    headers = {"Authorization": key if key.lower().startswith(("token ", "bearer ")) else f"Token {key}", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    path = urlparse(url).path
    # A reply cut off in its status line or body raises http.client.HTTPException, such as IncompleteRead, which is
    # no OSError: the call may have landed, so it is the same unknown result as no answer, on any status.
    lost = (OSError, ValueError, http.client.HTTPException)
    try:
        with build_opener(doctor.hook.RefuseRedirect).open(Request(url, data, headers, method=method), timeout=doctor.REQUEST_SECONDS) as response:
            status, raw = response.status, response.read()
    except HTTPError as error:
        try:
            status, raw = error.code, error.read()
        except lost as cut:
            raise Failure(f"{what}: {method} {path} got HTTP {error.code} with a cut-off body ({type(cut).__name__});"
                          " its result is unknown") from cut
    except lost as error:
        # An HTTPException's text can quote the server's bytes, such as BadStatusLine's line, and a ValueError
        # from building the request quotes the header, key and all: name each by its type only. Only an
        # OSError, such as a refused connection, keeps its text, which names no header.
        cause = str(error) if isinstance(error, OSError) else type(error).__name__
        raise Failure(f"{what}: {method} {path} got no answer ({cause}); its result is unknown") from error
    try:
        parsed = json.loads(raw) if raw.strip() else {}
    except ValueError:
        parsed = {}
    return status, as_dict(parsed)


def answer(call: tuple, want: int, what: str, detail: bool = True) -> dict:
    """The body of a wanted answer. Without detail, a failure names status and code only: a server's text can quote a value."""
    status, body = call
    if status != want:
        if not detail:
            raise Failure(policy_rules.checked_text(status, body, what))
        code = f" {body['code']}" if body.get("code") else ""
        raise Failure(f"{what}: HTTP {status}{code}: {body.get('message') or body.get('error') or 'no detail'}")
    return body


def next_page(body: dict, what: str) -> Optional[str]:
    """The next page's link, or None at the end. Only an absent or null next ends a list: a meta or page
    that is not an object, or a next that is not a non-empty string, may hide a later page."""
    meta = body.get("meta", {})
    page = meta.get("page", {}) if isinstance(meta, dict) else None
    link = page.get("next") if isinstance(page, dict) else ""
    if link is None or (isinstance(link, str) and link):
        return link
    raise Failure(f"{what}: the reply's meta.page is malformed, so the list may have another page")


def shaped_list(what: str, check: Callable[[str, Any], dict], items: list) -> list:
    """Every item of a list reply checked by its shape; one of another shape stops the run by its field."""
    try:
        return policy_rules.server_list(check, items)
    except policy_rules.Refused as error:
        raise Failure(f"{what}: {error}") from error


def listed(base: str, key: str, path: str, what: str, detail: bool = True) -> list:
    """Every item of a list, following meta.page.next. A link it cannot follow leaves the list unknown.

    A stop names our path, never the server's link or cursor: a link can carry a signed query, userinfo
    or a fragment, and a cursor is opaque."""
    items = []
    url = f"{base}{path}?limit={PAGE_LIMIT}" if path == "/policy" else base + path
    seen: set = set()
    while True:
        body = answer(api(what, key, "GET", url), 200, what, detail)
        if not isinstance(body.get("data"), list):
            raise Failure(f"{what}: the reply's data is not a list, so the list is unknown")
        items += body["data"]
        link = next_page(body, what)
        if link is None:
            return items
        try:
            after = parse_qs(urlparse(link).query).get("after")
        except ValueError:
            # Such as an unclosed bracket: by type only, as the link is a server's text.
            raise Failure(f"{what}: the next page link for {path} cannot be read as a URL,"
                          " so the list is incomplete") from None
        if not after:
            raise Failure(f"{what}: the next page link for {path} has no usable after cursor, so the list is incomplete")
        if after[0] in seen:
            raise Failure(f"{what}: the next page link for {path} repeats an earlier cursor, so the list is incomplete")
        seen.add(after[0])
        url = f"{base}{path}?limit={PAGE_LIMIT}&after={quote(after[0])}"


# Mezmo decides from every matching rule, the most restrictive first, in no list order.
RESTRICTIVE = ("allow", "approval_required", "deny")


def matches(condition: Any, value: str) -> bool:
    """Whether a tool or namespace condition matches; no condition matches every value."""
    if not condition:
        return True
    condition = as_dict(condition)
    op, want = condition.get("op", "eq"), condition.get("value")
    names = want if isinstance(want, list) else None
    return (
        (op == "eq" and want == value)
        or (op == "neq" and isinstance(want, str) and want != value)
        or (op == "in" and names is not None and value in names)
        or (op == "nin" and names is not None and value not in names)
    )


def rule_recourse(rule: Any) -> Any:
    """A stored rule's recourse: its definition holds it, and the wrapper need not repeat it."""
    return as_dict(as_dict(rule).get("definition")).get("recourse") or as_dict(rule).get("recourse")


def covering(rules: list, namespace: str, tool: str) -> Optional[dict]:
    """The rule that decides every call of the tool in the namespace: the most restrictive match without argument checks.

    A rule with argument checks decides only some calls, so it covers none.
    """
    def rank(rule: dict) -> int:
        recourse = rule_recourse(rule)
        # A recourse it does not know counts as the most restrictive, so it never hides a deny.
        return RESTRICTIVE.index(recourse) if recourse in RESTRICTIVE else len(RESTRICTIVE)

    found = []
    for rule in rules:
        definition = as_dict(as_dict(rule).get("definition"))
        if matches(definition.get("tool"), tool) and matches(definition.get("namespace"), namespace) and not definition.get("args"):
            found.append(rule)
    return max(found, key=rank, default=None)


def condition_text(condition: Any) -> str:
    condition = as_dict(condition)
    value = condition.get("value")
    return f"{safe(condition.get('op', 'eq'))} {safe(', '.join(map(str, value)) if isinstance(value, list) else value)}"


def rule_text(definition: dict) -> str:
    """'<recourse> <namespace or *> tool <op> <value>: <message>', from an authored rule; each server value safe."""
    space = as_dict(definition.get("namespace"))
    shown_space = "*" if not space else safe(space.get("value")) if space.get("op", "eq") == "eq" else condition_text(space)
    tool = condition_text(definition["tool"]) if definition.get("tool") else "*"
    checks = f" args {len(definition['args'])}" if definition.get("args") else ""
    return f"{safe(definition.get('recourse'))} {shown_space} tool {tool}{checks}: {safe(definition.get('error_message') or '-')}"


def kept_text(rule: Any) -> str:
    return f"{rule_text(as_dict(as_dict(rule).get('definition')))} (rule_id {safe(as_dict(rule).get('rule_id'))})"


def mezmo_agent(records: list, chosen: Optional[str]) -> Optional[dict]:
    """The Mezmo agent every installed agent maps to: --agent, else the only one; None maps by Runtime Name.

    Mezmo picks the policy from the token's service account, and every adapter may send one agent's token.
    """
    if chosen:
        found = [record for record in map(as_dict, records) if chosen in (record.get("name"), record.get("agent_id"))]
        if not found:
            raise Failure(f"no Mezmo agent has the name or agent_id {chosen}")
        if len(found) > 1:
            raise Failure(f"{len(found)} Mezmo agents are named {chosen}; pass its agent_id")
        return found[0]
    return as_dict(records[0]) if len(records) == 1 else None


def assigned(name: str, records: list, policies: list, fixed: Optional[dict]) -> tuple:
    """The policies the agent's token gets, from the fixed Mezmo agent or by Runtime Name, or ([], why not)."""
    runtime = AGENTS[name].namespace
    # An agent registered by hand may still have the folder name, such as claude-code, as its Runtime Name.
    matched = [fixed] if fixed else [record for record in map(as_dict, records) if record.get("runtime_name") in (runtime, name)]
    if not matched:
        return [], f"no Mezmo agent has Runtime Name {runtime}; pass --agent <name or agent_id>"
    ids = {str(record.get("policy_id")) for record in matched}
    found = [policy for policy in policies if str(as_dict(policy).get("policy_id")) in ids]
    return found, "" if found else f"Mezmo agent {safe(matched[0].get('name'))} has no policy that this key can read"


def starter_rules(rules: list, names: list) -> list:
    """The starter rules: one for each agent tool no rule covers yet, in the namespaces of the agents that have that tool.

    A rule naming several tools and several namespaces would match each tool in every namespace, such as view in claude_code.
    """
    added = []
    for kind, fields in STARTER.items():
        agents = [AGENTS[name] for name in names if getattr(AGENTS[name], kind)]
        agents = [agent for agent in agents if not covering(rules, agent.namespace, getattr(agent, kind))]
        for tool in dict.fromkeys(getattr(agent, kind) for agent in agents):
            spaces = list(dict.fromkeys(agent.namespace for agent in agents if getattr(agent, kind) == tool))
            added.append({**fields, "tool": {"op": "in", "value": [tool]}, "namespace": {"op": "in", "value": spaces}})
    return added


def draft_of(policy: dict) -> str:
    draft = policy.get("draft")
    return str((as_dict(draft).get("draft_id") if isinstance(draft, dict) else draft) or "")


def policy_show(records: list, policies: list, fixed: Optional[dict]) -> int:
    """Each value from the server goes through safe: a key-shaped run hidden, a control character escaped."""
    for record in map(as_dict, records):
        print(f"agent   {safe(record.get('name'))}  runtime {safe(record.get('runtime_name'))}"
              f"  policy {safe(record.get('policy_id') or '-')}", flush=True)
    if not records:
        print("agent   none in Mezmo", flush=True)
    for policy in map(as_dict, policies):
        draft = f", draft {safe(draft_of(policy))} open" if draft_of(policy) else ""
        print(f"policy  {safe(policy.get('name'))} ({safe(policy.get('policy_id'))}){draft}", flush=True)
        for rule in as_list(policy.get("rules")):
            print(f"  rule     {kept_text(rule)}", flush=True)
        default = as_dict(policy.get("default_action"))
        print(f"  default  {safe(default.get('recourse'))}: {safe(default.get('error_message') or '-')}", flush=True)
    for name in [name for name in AGENTS if installed_at(name)]:
        agent = AGENTS[name]
        found, why = assigned(name, records, policies, fixed)
        if not found:
            print(f"cover   {name}: {why}", flush=True)
        for policy in found:
            parts = []
            for kind in [kind for kind in STARTER if getattr(agent, kind)]:
                tool = getattr(agent, kind)
                rule = covering(as_list(policy.get("rules")), agent.namespace, tool)
                parts.append(f"{kind} {tool} " + (f"covered ({safe(rule_recourse(rule))}, rule_id {safe(rule.get('rule_id'))})"
                                                  if rule else "not covered"))
            print(f"cover   {name} in {safe(policy.get('name'))}: {'; '.join(parts)}", flush=True)
    return 0


def write_rules(base: str, key: str, policy: dict, names: list, show: str = "./mezmo-governance policy show",
                publish: bool = False) -> tuple:
    """Open a draft, write the kept rules plus the starter rules, check it holds them; on a failure, delete it.

    The run stops at the draft: a person accepts it in Mezmo, as an agent holding the key may not publish a
    policy (LOG-25744). Returns (added, kept, draft_id). The next run stops on the open draft.
    A reply that is no wanted status and no 4xx, such as a gateway's 502, is read back like no answer at all.
    PUBLISH, which only MEZMO_EXPERIMENTAL=admin-policy-apply sets, accepts the draft too, as apply did before.
    """
    http = rules_http(base, key)
    path = f"/policy/{quote(str(policy.get('policy_id')), safe='')}"
    root = base + path
    if draft_of(policy):
        raise Failure(f"draft {draft_of(policy)} is already open on this policy; finish or delete it in Mezmo, then run this again")
    status, body, lost = policy_rules.sent(http, "open a draft", "POST", f"{path}/draft", {})
    if not policy_rules.settled(status, (200, 201)):
        raise Failure(f"{policy_rules.unknown_text(status, body, lost, 'open a draft')}; its result is unknown, so a"
                      f" draft may be open. Run {show}, and delete an open draft in Mezmo before you run this again")
    body = as_dict(body)
    if status == 200:
        raise Failure(
            f"Mezmo handed back draft {as_dict(body.get('data')).get('draft_id')}, which was already open;"
            " finish or delete it in Mezmo, then run this again"
        )
    draft = as_dict(answer((status, body), 201, "open a draft").get("data"))
    draft_id = str(draft.get("draft_id") or "")
    if not draft_id:
        raise Failure("Mezmo opened a draft but sent no draft_id; finish or delete it in Mezmo")
    try:
        try:
            # The write replaces the draft's rules: a draft read wrong would drop every rule it kept.
            rules = policy_rules.server_content("data", draft).get("rules")
        except policy_rules.Refused as error:
            raise Failure(f"open a draft: {error}") from error
        # The write sends the draft's default action and name: one its reply leaves out is unknown, never none.
        missing = [field for field, kind in (("default_action", dict), ("name", str)) if not isinstance(draft.get(field), kind)
                   or not draft.get(field)]
        if missing:
            raise Failure(f"open a draft: Mezmo's reply shows no {' or '.join(missing)}, so the write would replace"
                          " the policy's unseen")
        kept = [{**as_dict(rule.get("definition")), "rule_id": rule.get("rule_id")} for rule in map(as_dict, rules)]
        added = starter_rules(rules, names)
        content = {"name": draft.get("name"), "default_action": draft.get("default_action"), "rules": kept + added}
        # Mezmo clears a description the write leaves out. A reply without one shows none, so the policy's
        # own, as the list read it, is kept, but only from a draft opened on the revision the list read: on a
        # later one the description may have changed since, and the write would replace it unseen.
        if "description" not in draft and draft.get("base_revision_id") != policy.get("revision_id"):
            raise Failure(f"draft {root}/draft/{quote(draft_id, safe='')} shows no description and opened on another"
                          " revision than the policy list read, so the write would replace its description unseen;"
                          " nothing was written. Run this again")
        description = draft["description"] if "description" in draft else policy.get("description")
        if description:
            content["description"] = description
        written = answer(api("write the draft", key, "PUT", f"{root}/draft/{quote(draft_id, safe='')}", content), 200,
                         "write the draft")
        try:
            # A 200 alone proves nothing: the draft must hold what the plan wrote before it is published.
            policy_rules.confirm_draft(http, path, draft_id, content, written)
        except policy_rules.Refused as error:
            raise Failure(str(error)) from error
    except Exception as error:
        # Any stop after the draft opened, an unexpected one too, deletes it: left open, it blocks every later apply.
        # Any reply to the delete, even none, is checked by a read-back: it alone says the draft and the policy now.
        policy_rules.sent(http, "delete the draft", "DELETE", f"{path}/draft/{quote(draft_id, safe='')}")
        parent = str(policy.get("revision_id") or "none")
        stop = error if isinstance(error, Failure) else policy_rules.unexpected("write the draft", error)
        raise Failure(f"{stop}; {policy_rules.standing(http, parent, path, draft_id, show)}") from error
    except BaseException:
        # Ctrl-C before the draft holds the rules: delete it too, then let the interrupt end the run.
        policy_rules.drop_draft(http, f"{path}/draft/{quote(draft_id, safe='')}")
        raise
    if publish:
        accept_draft(http, policy, path, draft_id, content, show)
    return added, kept, draft_id


def accept_draft(http: policy_rules.Http, policy: dict, path: str, draft_id: str, content: dict, show: str) -> None:
    """MEZMO_EXPERIMENTAL=admin-policy-apply: accept the draft that holds CONTENT. A refused accept deletes it; a
    Ctrl-C, or an answer that does not show the accept landed, leaves it, as the accept may have landed, and only
    the revision read-back certifies it."""
    parent = str(policy.get("revision_id") or "none")
    status, body, _ = policy_rules.sent(http, "accept the draft", "PATCH", path, {"draft_id": draft_id})
    # A 200 that shows no policy at the draft's revision holding the written content is read back like no
    # answer at all: the revision id alone does not show the rules Mezmo kept.
    unknown = not policy_rules.settled(status, (200,)) or (
        status == 200 and not policy_rules.published(body, draft_id, content, str(policy.get("policy_id"))))
    if not unknown:
        try:
            answer((status, as_dict(body)), 200, "accept the draft")
        except Failure as error:
            policy_rules.sent(http, "delete the draft", "DELETE", f"{path}/draft/{quote(draft_id, safe='')}")
            raise Failure(f"{error}; {policy_rules.standing(http, parent, path, draft_id, show)}") from error
        return
    try:
        policy_rules.settle_accept(http, parent, path, draft_id, content, show)
    except policy_rules.Refused as error:
        raise Failure(str(error)) from error
    except Exception as error:
        raise Failure(f"{policy_rules.unexpected('accept the draft', error)}; its result is unknown, and draft"
                      f" {draft_id} may be open or published. Run {show}") from error


def policy_apply(base: str, key: str, records: list, policies: list, fixed: Optional[dict], names: list, yes: bool,
                 show: str = "./mezmo-governance policy show", publish: bool = False) -> int:
    failed = False
    plans: dict = {}
    for name in names:
        found, why = assigned(name, records, policies, fixed)
        if not found:
            print(f"FAIL  {name}: {why}", flush=True)
            failed = True
        for policy in found:
            plans.setdefault(str(policy.get("policy_id")), (policy, []))[1].append(name)
    planned = False
    for policy, chosen in plans.values():
        rules = as_list(policy.get("rules"))
        added = starter_rules(rules, chosen)
        print(f"policy  {safe(policy.get('name'))} ({safe(policy.get('policy_id'))}) for {', '.join(chosen)}:", flush=True)
        for rule in rules:
            print(f"  keep     {kept_text(rule)}", flush=True)
        for rule in added:
            print(f"  {'add' if yes else 'would add':<8} {rule_text(rule)}", flush=True)
        if not added:
            print(f"ok    {safe(policy.get('name'))}: a rule covers each shell and read tool, nothing to add", flush=True)
            continue
        planned = True
        if not yes:
            continue
        try:
            added, kept, draft_id = write_rules(base, key, policy, chosen, show, publish)
        except Failure as error:
            # Its text can quote the server's reply: safe, as every other server value here.
            print(f"FAIL  {safe(policy.get('name'))}: {safe(error)}", flush=True)
            failed = True
            continue
        if publish:
            print(f"ok    {safe(policy.get('name'))}: {len(added)} rule{'' if len(added) == 1 else 's'} added, {len(kept)} kept;"
                  f" draft {policy_rules.safe(draft_id)} accepted {policy_rules.MARK}", flush=True)
            continue
        print(f"ok    {safe(policy.get('name'))}: {len(added)} rule{'' if len(added) == 1 else 's'} added, {len(kept)} kept;"
              f" draft {policy_rules.safe(draft_id)} holds them, unpublished: accept it in Mezmo to publish them, signed in as the person whose key"
              " ran this: only they can accept it", flush=True)
    if planned and not yes and publish:
        print(f"Nothing changed. Run again with --yes to write these rules into a Mezmo draft and accept it"
              f" {policy_rules.MARK}.", flush=True)
    elif planned and not yes:
        print("Nothing changed. Run again with --yes to write these rules into a Mezmo draft; a person accepts it"
              " in Mezmo.", flush=True)
    return 1 if failed else 0


# policy apply --rules takes these; --drop and --channel may repeat.
RULES_OPTIONS = ("--rules", "--expect-revision", "--drop", "--channel")


def policy_args(args: list) -> tuple:
    action = args.pop(0) if args else ""
    if action not in ("show", "apply"):
        raise Usage("policy: say show or apply")
    values: dict = {}
    extra = RULES_OPTIONS if action == "apply" else ()
    for option in ("--url", "--agent") + extra:
        while option in args:
            at = args.index(option)
            if at + 1 == len(args):
                raise Usage(f"policy: {option} needs a value")
            values.setdefault(option, []).append(args.pop(at + 1))
            args.pop(at)
            if option not in ("--drop", "--channel") and len(values[option]) > 1:
                raise Usage(f"policy: give {option} once")
    flags = [arg for arg in args if arg.startswith("-")]
    names = [arg for arg in args if not arg.startswith("-")]
    unknown = set(flags) - ({"--yes", "--no-channel"} if action == "apply" else set())
    if unknown:
        raise Usage(f"policy {action}: unknown option {' '.join(sorted(unknown))}")
    if action == "show" and names:
        raise Usage("policy show: takes no agent names")
    one = {option: values[option][0] for option in ("--url", "--agent", "--rules", "--expect-revision") if option in values}
    rules = {
        "path": one.get("--rules"), "expect": one.get("--expect-revision"), "drops": values.get("--drop", []),
        "channels": values.get("--channel", []), "no_channel": "--no-channel" in flags,
    }
    if not rules["path"]:
        if any(option in values for option in RULES_OPTIONS) or rules["no_channel"]:
            raise Usage("policy apply: --expect-revision, --drop, --channel and --no-channel go only with --rules")
    else:
        if names or "--agent" in one:
            raise Usage("policy apply --rules: the file names the agent; give no agent names and no --agent")
        if "--yes" in flags and not rules["expect"]:
            raise Usage("policy apply --rules: --yes needs --expect-revision, the revision the plan printed")
    pick(names, False, "policy")
    url_inputs(one.get("--url"))
    return action, names, "--yes" in flags, one.get("--url"), one.get("--agent"), rules


def rules_http(base: str, key: str) -> policy_rules.Http:
    """The admin key's calls as policy_rules takes them: paths under base, no answer raised as Refused."""
    def call(what: str, method: str, path: str, body: Any = None) -> tuple:
        try:
            return api(what, key, method, base + path, body)
        except Failure as error:
            raise policy_rules.Refused(str(error)) from error

    def every(path: str, what: str) -> list:
        try:
            return listed(base, key, path, what, detail=False)
        except Failure as error:
            raise policy_rules.Refused(str(error)) from error

    return policy_rules.Http(call, every)


def apply_rules(base: str, key: str, yes: bool, rules: dict, show: str = "./mezmo-governance policy show",
                publish: bool = False) -> int:
    try:
        # A file that does not read or parse is fixed here, not by a Mezmo admin: stop before any request.
        policy_rules.read_file(rules["path"])
    except policy_rules.Refused as error:
        setup_output.emit_stop(setup_output.Stop(
            policy_rules.masked(str(error)), "the rules file fixed, as the failure says, then policy apply --rules again",
            setup_output.WHO_YOU, None), "policy apply", False)
        return 1
    fails: list = []
    needs: list = []

    def out(line: str) -> None:
        line = policy_rules.masked(line)
        if line.startswith("FAIL  policy apply: "):
            fails.append(line[len("FAIL  policy apply: "):])
        print(line, flush=True)

    try:
        code = policy_rules.apply(
            base, rules["path"], rules_http(base, key), yes, rules["expect"], rules["channels"], rules["drops"],
            rules["no_channel"], out, show, needs.append, publish,
        )
        if code and needs:
            # The file, a flag or a new preview fixes it here: the default policy stop names a Mezmo admin.
            setup_output.emit_stop(setup_output.Stop("; ".join(fails) or "policy apply refused the plan", needs[0],
                                                     setup_output.WHO_YOU, None), "policy apply", False)
        return code
    except policy_rules.Refused as error:
        # The last mask on this path: no line may show a key-shaped run, from the file or a reply.
        print(policy_rules.masked(f"FAIL  policy apply: {error}"), flush=True)
        return 1


def policy(action: str, names: list, yes: bool, url: Optional[str], chosen_agent: Optional[str], rules: Optional[dict] = None) -> int:
    show = policy_show_line(url, chosen_agent)
    try:
        base = policy_base(url)
        # From here each stop's policy show pins the base this run read: without --url, MEZMO_GOVERNANCE_URL
        # may name another environment by the time a person runs it.
        pinned = url or base
        show = policy_show_line(pinned, chosen_agent)
        # MEZMO_EXPERIMENTAL=admin-policy-apply lets apply publish, create and assign, for a demo (MEZMOPM-24).
        try:
            publish = action == "apply" and doctor.codex_settings.experimental("admin-policy-apply")
        except ValueError as error:
            raise Failure(f"{error}; nothing was sent", need=f"{doctor.codex_settings.EXPERIMENTAL_ENV} unset, or set to"
                          " known flags only", who=setup_output.WHO_YOU, next_step=show) from None
        key = admin_key(show, publish)
        if rules and rules["path"]:
            return apply_rules(base, key, yes, rules, show, publish)
        records = shaped_list("read agents", policy_rules.server_agent, listed(base, key, "/agent", "read agents"))
        policies = shaped_list("read policies", policy_rules.server_policy, listed(base, key, "/policy", "read policies"))
        fixed = mezmo_agent(records, chosen_agent)
        if action == "show":
            return policy_show(records, policies, fixed)
        chosen = names or [name for name in AGENTS if installed_at(name)]
        if not chosen:
            print("ok    policy apply: no agent is installed; name the agents to add rules for", flush=True)
            return 0
        return policy_apply(base, key, records, policies, fixed, chosen, yes, show, publish)
    except Failure as error:
        setup_output.emit_stop(policy_stop(error, show), f"policy {action}", False)
        return 1


# --- register -----------------------------------------------------------------


def register_args(args: list) -> tuple:
    """(agent, the app's name or None) from the words after `register`. Raises Usage."""
    app, names, rest = None, [], list(args)
    while rest:
        word = rest.pop(0)
        option, equals, value = word.partition("=")
        if option == "--name":
            if app is not None:
                raise Usage("register: give --name once")
            if not equals and not rest:
                raise Usage("register: --name needs a value")
            app = (value if equals else rest.pop(0)).strip()
            if not app or len(app) > 100 or not app.isprintable():
                raise Usage("register: --name takes 1 to 100 printable characters")
            if app.startswith("-"):
                # Most likely the next option: registering it as the name would use up the token.
                raise Usage("register: --name takes a name that does not start with -")
        elif word.startswith("-"):
            raise Usage(f"register: unknown option {option}")
        else:
            names.append(word)
    if len(names) != 1:
        raise Usage("register: name one agent; each needs a personal access token of its own")
    name = names[0]
    if name in ("claude-code", "codex"):
        setup = "/mezmo:setup governance in Claude Code" if name == "claude-code" else command_line("setup", "codex")
        raise Usage(f"register: {name}'s own setup registers its agent: {setup}")
    if name not in AGENTS and name not in SDK_RUNTIMES:
        raise Usage(f"unknown agent: {name}")
    if name in SDK_RUNTIMES and not app:
        raise Usage(f"register {name}: pass --name, the app's name, which tells it from other {SDK_RUNTIMES[name][0]} apps here")
    if name in AGENTS and app:
        raise Usage(f"register {name}: --name is for a library's app; {name} is named for your user and this machine")
    url_inputs(None)
    return name, app


def register_words(text: str) -> str:
    """A message connect_agent shares with Claude Code's and Codex's setup, naming register as what to run again."""
    return re.sub(r"\b([Rr])un setup again", r"\1un register again", text)


def register_line(name: str, app: Optional[str]) -> str:
    return command_line("register", name, *(("--name", app) if app else ()))


def run_register(name: str, app: Optional[str]) -> int:
    try:
        return register(name, app)
    except Failure as error:
        # No answer from Mezmo carries no need of its own: running it again finds an agent that did get registered.
        setup_output.emit_stop(setup_output.Stop(str(error), error.need or "Mezmo reachable at MEZMO_GOVERNANCE_URL",
                                                 error.who or setup_output.WHO_YOU,
                                                 error.next_step or register_line(name, app)), "register", False)
        return 1


def register(name: str, app: Optional[str]) -> int:
    """Register the agent with the token its plugin sends, as Claude Code's and Codex's setup do."""
    again = register_line(name, app)
    settings = doctor.codex_settings
    token = (os.environ.get("MEZMO_GOVERNANCE_TOKEN") or "").strip()
    if not (os.environ.get("MEZMO_GOVERNANCE_URL") or "").strip() or not token:
        raise Failure("register needs MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN, the two the plugin reads",
                      need=f"both exported, the token a personal access token made for {name} alone",
                      who=setup_output.WHO_YOU, next_step=again)
    if KEY_BREAK.search(re.sub(r"^(token|bearer) +", "", token, flags=re.I)):
        raise Failure("MEZMO_GOVERNANCE_TOKEN holds whitespace or a control character, so it is no token; nothing was sent",
                      need="MEZMO_GOVERNANCE_TOKEN set again, on one line", who=setup_output.WHO_YOU, next_step=again)
    try:
        base = policy_base(None)[: -len(mock_governance.API)]
    except Failure as error:
        # policy_base's own advice is policy's --url, which register does not take.
        raise Failure(str(error).partition("; pass --url")[0], need="MEZMO_GOVERNANCE_URL set to the URL the plugin sends calls to",
                      who=setup_output.WHO_YOU, next_step=again) from None
    label, runtime = SDK_RUNTIMES[name] if name in SDK_RUNTIMES else (AGENTS[name].name, AGENTS[name].namespace)
    identity = settings.agent_identity(label, runtime, app or "")
    replies: list = []

    def send(method: str, url: str, payload: Optional[dict]) -> tuple:
        status, body = api("register", token, method, url, payload)
        if (method, url) == ("POST", base + settings.AGENT_PATH):
            replies.append(status)
        return status, body

    probe = doctor.probe_payload()
    result = settings.connect_agent(send, base, probe, runtime, identity)
    if not result.ok:
        for line in settings.admin_request(result, urlparse(base).netloc, identity):
            print(register_words(line), flush=True)
        raise Failure(f"register {name}: {register_words(result.detail)}",
                      need="the cause above fixed. The token must be a personal access token, not a service account's,"
                           " with access_token:read, agent:write, service_account:read and workflow:read",
                      who=setup_output.WHO_ADMIN if result.admin_ask else setup_output.WHO_YOU, next_step=again)
    if replies == [409]:
        # Newest first, so the test call just made is on the first page.
        recent = f"{base}{mock_governance.API}/workflow?tool_name={quote(probe['items'][0]['tool_name'])}&limit=50"
        same_agent(name, identity[1], probe["decision_id"], send("GET", recent, None), again)
        print(f"ok    {name}: already registered for this personal access token, and Mezmo Governance answered its test call", flush=True)
    else:
        print(f"ok    {name}: {result.detail}", flush=True)
    print(f"      Runtime Name {runtime}, Instance ID {identity[1]}", flush=True)
    return 0


def same_agent(name: str, instance_id: str, decision_id: str, reply: tuple, again: str) -> None:
    """Raise Failure unless REPLY, Mezmo's latest decisions, shows this agent made the test call. Mezmo answers 409
    both when the token runs this agent and when it runs another, whose policy would then decide this one's calls,
    and the test call passes either way. Only the decision's own record names the agent the token runs."""
    status, body = reply
    decisions = body.get("data") if status == 200 and isinstance(body.get("data"), list) else []
    ran = next((as_dict(item.get("agent")) for item in map(as_dict, decisions) if item.get("decision_id") == decision_id), {})
    if ran.get("instance_id") == instance_id:
        return
    if ran.get("instance_id"):
        raise Failure(f"register {name}: this personal access token already runs another agent, {safe(ran.get('name'))};"
                      " a token runs only one",
                      need=f"MEZMO_GOVERNANCE_TOKEN set to {name}'s own personal access token, or a new one made for it alone",
                      who=setup_output.WHO_YOU, next_step=again)
    why = f"Mezmo refused its decision list (HTTP {status})" if status != 200 else "its decision list doesn't show the test call's agent"
    raise Failure(f"register {name}: unresolved: Mezmo already has an agent for this token or instance id, and {why},"
                  f" so the token may run another agent than {name}",
                  need=f"a personal access token with the workflow:read permission too, the one {name} was registered with",
                  who=setup_output.WHO_YOU, next_step=again)


def doctor_checks(args: list) -> tuple:
    """(the other args, each --check value): --check takes the next word, which is not an agent name."""
    rest, checks = [], []
    words = iter(args)
    for arg in words:
        if arg == "--check":
            value = next(words, None)
            if value is None:
                raise Usage("doctor: --check needs a group or check id")
            checks.append(value)
        elif arg.startswith("--check="):
            checks.append(arg[len("--check="):])
        else:
            rest.append(arg)
    return rest, checks


def command_line(*words: str) -> str:
    """A launcher line a person can paste from any folder, each word quoted for the shell."""
    return " ".join([LAUNCHER, *(shlex.quote(word) for word in words)])


def policy_show_line(url: Optional[str], agent: Optional[str]) -> str:
    """policy show against the server and agent the failed policy command named: without them it reads another."""
    return command_line("policy", "show", *(["--url", url] if url else []), *(["--agent", agent] if agent else []))


def setup_pairs(options: Sequence[str]) -> list:
    """The options after `setup codex` as (name, words) pairs, a value kept with its option (SETUP_OPTIONS)."""
    pairs, i = [], 0
    while i < len(options):
        name = options[i].split("=", 1)[0]
        takes = SETUP_OPTIONS.get(name, False) and "=" not in options[i] and i + 1 < len(options)
        pairs.append((name, list(options[i:i + 2] if takes else options[i:i + 1])))
        i += 2 if takes else 1
    return pairs


# The options that read a key from a file: a retry with the keys saved drops them, as the file may be gone.
KEY_FILE_OPTIONS = ("--key-file", "--governance-key-file", "--delete-key-file")
# What a retry names in place of a key file --delete-key-file deleted, for the person to write again.
KEY_FILE_AGAIN = "FILE"
REFILL = (f"; --delete-key-file deleted the key files: write each key the next step names with {KEY_FILE_AGAIN}"
          f" to a new file and give its path in place of {KEY_FILE_AGAIN}")


def setup_line(options: Sequence[str], keep_key: bool) -> str:
    """setup codex again with every option given, value and all: --no-ledger left out would save the ledger as on.
    Only --keep-key is the retry's own: there once the keys are saved, gone when none is saved so a run can ask for one.
    With --keep-key, --key-file goes: setup takes --keep-key or --key-file, never both. --governance-key-file always
    stays: without it, a run whose service token was not saved could turn governance on with the personal access
    token, whose agent's policy may differ from the service token's. A key
    file --delete-key-file deleted is never named: its option takes KEY_FILE_AGAIN, as a run with no file would take
    an older saved key off a terminal."""
    pairs = setup_pairs(options)
    deleted = any(name == "--delete-key-file" for name, _ in pairs)
    drop = {"--keep-key", *(("--key-file",) if keep_key else ())}
    files = [name for name, _ in pairs if name in ("--key-file", "--governance-key-file") and name not in drop]
    if not files:
        drop.add("--delete-key-file")  # setup refuses it with no key file to delete
    given = []
    for name, words in pairs:
        if name not in drop:
            given += [name, KEY_FILE_AGAIN] if deleted and name in files else words
    return command_line("setup", "codex", *given, *(["--keep-key"] if keep_key else []))


def with_refill(stop: setup_output.Stop) -> setup_output.Stop:
    """STOP, its need saying what to give in place of KEY_FILE_AGAIN when its next step names it."""
    if stop.next_step and f" {KEY_FILE_AGAIN} " in f"{stop.next_step} " and KEY_FILE_AGAIN not in stop.need:
        return stop._replace(need=stop.need + REFILL)
    return stop


def json_default(verb: str, args: Sequence[str] = ()) -> setup_output.Stop:
    """What a --json stop says when the command printed only FAIL lines: those lines are what failed. The
    next step is a command a person can paste, with every option in ARGS, the words as given, that changes
    what it does: the same command again, or the doctor for the agents ARGS named."""
    if verb == "policy":
        try:
            parsed = policy_args(list(args))
        except Usage:
            parsed = ("", [], False, None, None, None)
        url = parsed[3]
        try:
            # The base the run reads, from the same MEZMO_GOVERNANCE_URL, as policy pins it in each stop.
            url = url or policy_base(url)
        except (Failure, ValueError):
            pass  # the run stops on that URL itself, and its own stop names the show
        return policy_stop(Failure("policy failed"), policy_show_line(url, parsed[4]))
    if verb == "mock":
        return setup_output.Stop("mock stopped; its error is on stderr", "the mock's options corrected, as its help shows",
                                 setup_output.WHO_YOU, command_line("mock", "--help"))
    if verb == "setup":
        options = list(args[1:] if args[:1] == ["codex"] else args)
        # An explicit --keep-key stays: without it the retry would ask for a key the user chose not to give.
        keep = "--keep-key" in options
        plain = any(option in options for option in ("--remove", "--status")) or keep
        need = "the cause the FAIL line names fixed" if plain else ASK_FOR_KEY
        return with_refill(setup_output.Stop("setup codex failed; its FAIL line is on stderr", need, setup_output.WHO_YOU,
                                             setup_line(options, keep)))
    if verb in ("install", "uninstall", "doctor", "register"):
        again = command_line(verb, *args)
    else:
        # The doctor takes the agent names, not the command's own options: --all or --live would stop it.
        again = command_line("doctor", *(arg for arg in args if not arg.startswith("-")))
    return setup_output.Stop(f"{verb} failed", "each FAIL line on stderr fixed, as it says", setup_output.WHO_YOU, again)


def policy_stop(error: Failure, show: str = "./mezmo-governance policy show") -> setup_output.Stop:
    """A policy stop: unless the failure says otherwise, the cause it names is for an admin to fix."""
    return setup_output.Stop(
        str(error),
        error.need or "the cause above fixed in Mezmo Governance",
        error.who or setup_output.WHO_ADMIN,
        error.next_step or show,
    )


SECRET_ENVS = (ADMIN_KEY, "MEZMO_GOVERNANCE_TOKEN", "MEZMO_GOVERNANCE_ACCESS_KEY", "MEZMO_LEDGER_KEY")

FLAGS = {
    "agents": set(),
    "status": set(),
    "install": {"--all", "--dry-run"},
    "uninstall": {"--all", "--dry-run"},
    "doctor": {"--probe", "--list-checks", "--mws"},
    "smoke": {"--live"},
}


def setup_args(args: list) -> list:
    """The options after `setup codex`, checked against SETUP_OPTIONS. Raises Usage."""
    if not args or args[0] != "codex":
        raise Usage(f"setup: codex, {', '.join(agent_setup.AGENTS)} have a setup command:"
                    f" {command_line('setup', 'codex')}")
    options = args[1:]
    i = 0
    while i < len(options):
        name, given = options[i].split("=", 1)[0], "=" in options[i]
        if name not in SETUP_OPTIONS:
            raise Usage(f"setup codex: unknown {'option' if name.startswith('-') else 'argument'} {name}")
        if SETUP_OPTIONS[name] and not given:
            if i + 1 == len(options):
                raise Usage(f"setup codex: {name} needs a value")
            i += 1
        elif given and not SETUP_OPTIONS[name]:
            raise Usage(f"setup codex: {name} takes no value")
        if name == "--mcp-url":
            # Setup refuses it too, but the retry and Ctrl-C lines are built from argv: refuse it first.
            # Setup reads no URL variable, so only the option is checked.
            url_inputs(options[i].split("=", 1)[1] if given else options[i], "--mcp-url", ())
        i += 1
    return options
def mock_main(args: list) -> int:
    """The mock, its option errors as an exit code: argparse exits, and --json still prints its object."""
    try:
        return mock_governance.main(args)
    except SystemExit as error:
        return error.code if isinstance(error.code, int) else 1


def interrupted(command: str, again: str) -> setup_output.Stop:
    """A --json stop for Ctrl-C: a step the command started may be half done, so the next step runs it again."""
    return setup_output.Stop(f"{command} was stopped by Ctrl-C before it finished", "the command run again to the end",
                             setup_output.WHO_YOU, again)


def run_json(command: str, handler: Callable[[], int], default: setup_output.Stop, again: str, extra: Optional[dict] = None) -> int:
    """setup_output.run_json, and one stop object when Ctrl-C ends the command."""
    try:
        return setup_output.run_json(command, handler, default, extra)
    except KeyboardInterrupt:
        stop = interrupted(command, again)
        # setup codex's retry may name FILE for a key file its child deleted: the need says what to give.
        setup_output.emit_stop(with_refill(stop) if command == "setup codex" else stop, command, True)
        return 130


def main(argv: Optional[list] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    # --json may come first, as in ./mezmo-governance --json help.
    if args[:1] == ["--json"]:
        args = args[1:] + ["--json"]
    verb = args.pop(0) if args and args[0] != "--json" else "help"
    if verb in ("help", "-h", "--help"):
        if "--json" in args:
            return run_json("help", lambda: print(HELP, end="") or 0, json_default("help"), command_line("help"))
        print(HELP, end="")
        return 0
    if verb == "mock":
        if "--json" in args:
            rest = [arg for arg in args if arg != "--json"]
            return run_json("mock", lambda: mock_main(rest), json_default("mock"), command_line("mock", *rest))
        return mock_governance.main(args)
    # Every command takes --json: a stop is then one JSON object on stdout, with nextStep and userMessage.
    as_json = "--json" in args
    # The shell's keys: a stop that quotes a reply or a hook masks them.
    for name in SECRET_ENVS:
        setup_output.keep_secret(os.environ.get(name))
    args = [arg for arg in args if arg != "--json"]
    # The command as given, for a stop's next step: parsing below takes options out of args.
    given = list(args)
    again = command_line(verb, *given)
    if verb == "setup" and not (given[:1] and given[0] in agent_setup.AGENTS):
        # Ctrl-C ends setup's child too, whose finally block deletes the key files: what is saved is unknown,
        # so the retry is built as for a failure with no FAIL line, a deleted file named as FILE.
        again = setup_line(given[1:], "--keep-key" in given)
    checks: list = []
    # Fields a command adds to its --json object, such as the doctor's checks.
    extra: dict = {}
    try:
        if verb == "doctor":
            args, checks = doctor_checks(args)
        if verb == "setup" and args[:1] and args[0] in agent_setup.AGENTS:
            # setup <agent> for the agents other than Codex and Claude Code: tools/agent_setup.py.
            flags, chosen = args[1:], args[:1]
            try:
                parsed_setup = agent_setup.parse(flags)
            except ValueError as error:
                raise Usage(str(error)) from error
            # As setup codex does: the retry line is built from argv, so refuse a URL holding a secret first.
            # Setup reads MEZMO_MCP_URL too, and its next steps name the URL in use.
            url_inputs(parsed_setup.mcp_url, "--mcp-url", (agent_setup.mezmo_settings.MCP_URL_ENV,))
        elif verb == "setup":
            # The options go to codex/mezmo_setup.py as they are, values and all.
            flags, chosen = setup_args(args), ["codex"]
        elif verb == "policy":
            parsed = policy_args(args)
        elif verb == "register":
            registering = register_args(args)
        else:
            if verb not in FLAGS:
                raise Usage(f"unknown command: {verb}")
            if verb not in LOCAL_VERBS:
                url_inputs(None)
            flags = [arg for arg in args if arg.startswith("-")]
            names = [arg for arg in args if not arg.startswith("-")]
            if set(flags) - FLAGS[verb]:
                raise Usage(f"{verb}: unknown option {' '.join(sorted(set(flags) - FLAGS[verb]))}")
            if verb in ("install", "uninstall") and not names and "--all" not in flags:
                raise Usage(f"{verb}: name at least one agent, or pass --all")
            chosen = pick(names, "--all" in flags, verb)
            if verb == "doctor":
                problem = doctor.check_problem(tuple(checks), tuple(AGENTS[name] for name in chosen))
                if problem:
                    raise Usage(f"doctor: {problem}")
    except Usage as error:
        stop = setup_output.Stop(str(error), error.need or "the command corrected, as the launcher's help shows",
                                 setup_output.WHO_YOU, None if error.need else command_line("help"))
        if as_json:
            setup_output.emit_stop(stop, verb, True)
            return 2
        print(f"mezmo-governance: {error}\n", file=sys.stderr)
        setup_output.emit_stop(stop, verb, False, sys.stderr)
        print(file=sys.stderr)
        print(HELP, end="", file=sys.stderr)
        return 2
    if verb == "setup" and chosen and chosen[0] in agent_setup.AGENTS:
        # On stderr, so --json stdout stays one object: what this agent's hook sends, before setup turns it on.
        setup_output.emit_notice(label=agent_setup.LABELS[chosen[0]], ledger_off=agent_setup.command(
            chosen[0], parsed_setup._replace(ledger=False)))
    elif verb in ("install", "setup"):
        setup_output.emit_notice()  # on stderr, so --json stdout stays one object
    if verb == "policy":
        command, handler = f"policy {parsed[0]}", lambda: policy(*parsed)
    elif verb == "register":
        command, handler = verb, lambda: run_register(*registering)
    else:
        command = f"setup {chosen[0]}" if verb == "setup" else verb
        handler = lambda: run_verb(verb, chosen, flags, checks, extra if as_json else None)  # noqa: E731
    if as_json:
        # Progress goes to stderr: stdout is one object, the stop or ok, whatever the command prints.
        default = json_default(verb, given)
        if verb == "setup" and chosen != ["codex"]:
            default = setup_output.Stop(f"{command} failed; its FAIL line is on stderr", "the cause the FAIL line names"
                                        " fixed", setup_output.WHO_YOU, again)
        return run_json(command, handler, default, again, extra)
    return setup_output.run_text(handler)


# The setup's line once the keys and settings are saved (codex/mezmo_setup.py): a later step's failure leaves them.
KEY_SAVED = ("saved the keys for ",)
# Its FAIL when the token was saved and a later store failed: --keep-key uses that token too.
TOKEN_SAVED = "Only the personal access token was saved"
# Its FAIL when config.json could not be written: in a run given key files, both keys were stored first.
SETTINGS_UNSAVED = "The previous settings are unchanged."
GOVERNANCE_AGAIN = ("the cause the FAIL line names fixed; the personal access token is saved, and --keep-key uses it;"
                    " the governance service token is not: give it again with --governance-key-file FILE, or at the"
                    " terminal setup asks in")
# Its FAIL for --keep-key with no key saved: the retry drops --keep-key so the run asks for one.
NO_KEY_TO_KEEP = "FAIL  no personal access token is saved for "
ASK_FOR_KEY = "setup codex run again in a plain terminal, where it can ask for the personal access token"
# Its FAIL with no terminal and no key given: only for that one does a plain terminal fix the run.
NO_KEY_TO_ASK = "no personal access token to save for "


# How much of the setup's output setup_codex reads at once: a shorter read means the setup paused.
CHUNK = 4096


def key_in(path: str) -> Optional[str]:
    """The key in a key file, as codex/mezmo_setup.py reads it, or None: the setup itself reports a file it cannot read."""
    try:
        # Non-blocking, and only a regular file: opening a pipe would wait for a writer before the setup can refuse it.
        with open(path, "rb", opener=lambda name, flags: os.open(name, flags | getattr(os, "O_NONBLOCK", 0))) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            return stream.read(16385).decode("utf-8").strip() or None
    except (OSError, UnicodeError):
        return None


def setup_codex(flags: list, as_json: bool) -> int:
    """Run codex/mezmo_setup.py. In the user's terminal: the key is typed into getpass, never passed as an argument.

    Under --json its output still reaches stderr as it comes, and its FAIL lines make the stop.
    """
    command = [sys.executable, str(REPO / "codex" / "mezmo_setup.py"), *flags]
    if not as_json:
        return subprocess.call(command)
    # Its output goes on to stderr, which the agent reads: each line masked, the key files' keys too.
    for name, words in setup_pairs(flags):
        if name in ("--key-file", "--governance-key-file"):
            setup_output.keep_secret(key_in(words[1] if len(words) == 2 else words[0].partition("=")[2]))
    # Unbuffered, so a prompt shows before the setup waits for its answer.
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={**os.environ, "PYTHONUNBUFFERED": "1"})
    out = setup_output.Capture(sys.stderr)
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    texts = []
    with process:
        assert process.stdout is not None
        for chunk in iter(lambda: os.read(process.stdout.fileno(), CHUNK), b""):
            texts.append(decoder.decode(chunk))
            out.write(texts[-1])
            if len(chunk) < CHUNK:
                # The setup paused, as at a prompt: show the line so far, masked.
                out.flush_partial()
    texts.append(decoder.decode(b"", final=True))
    out.write(texts[-1])
    out.close_line()
    if process.returncode:
        stop = setup_stop("".join(texts), flags)
        setup_output.emit_stop(stop, "setup codex", False, sys.stdout)
    return process.returncode


def setup_stop(output: str, flags: Sequence[str] = ()) -> setup_output.Stop:
    """The stop for a failed setup codex: its FAIL lines name the stage; a key it saved is kept by the next run.
    FLAGS, the options given, go into the retry: it is built from them, never from the output."""
    # At a terminal, input() writes its prompt with no newline, so a FAIL can follow a prompt on its line.
    lines = [line[line.find("FAIL  "):] if "FAIL  " in line else line for line in output.splitlines()]
    fails = [line[len("FAIL  "):].strip() for line in lines if line.startswith("FAIL  ")]
    stop = json_default("setup", ["codex", *flags])
    stop = stop._replace(failed="; ".join(fails) or stop.failed)
    if any(TOKEN_SAVED in fail for fail in fails):
        # The token is saved and the governance token is not: a retry must take it again, never an older one.
        return with_refill(stop._replace(need=GOVERNANCE_AGAIN,
                                         next_step=setup_line(flags, True)))
    given_files = any(name in ("--key-file", "--governance-key-file") for name, _ in setup_pairs(flags))
    if any(line.startswith(KEY_SAVED) for line in lines) or (given_files and any(SETTINGS_UNSAVED in f for f in fails)):
        return with_refill(stop._replace(
            need="the cause the FAIL line names fixed; the keys are saved, and --keep-key uses them",
            next_step=setup_line(flags, True)))
    if any(line.startswith(NO_KEY_TO_KEEP) for line in lines):
        return with_refill(stop._replace(need=ASK_FOR_KEY, next_step=setup_line(flags, False)))
    if fails and not any(fail.startswith(NO_KEY_TO_ASK) for fail in fails):
        # Only a run with no terminal to ask at is fixed by a run at one: any other FAIL comes back on a
        # retry, there too, until its cause is fixed.
        return with_refill(stop._replace(need="the cause the FAIL line names fixed"))
    return stop


def run_verb(verb: str, chosen: list, flags: list, checks: Sequence[str] = (), extra: Optional[dict] = None) -> int:
    if verb in ("agents", "status"):
        return agents(chosen, extra)
    if verb == "setup" and chosen != ["codex"]:
        global FOR_SETUP
        FOR_SETUP = True
        try:
            return agent_setup.run(chosen[0], flags, lambda dry_run: change("install", chosen, dry_run, hints=False))
        finally:
            FOR_SETUP = False
    if verb == "setup":
        return setup_codex(flags, extra is not None)
    if verb == "doctor":
        if "--list-checks" in flags:
            return doctor.list_checks(tuple(AGENTS[name] for name in chosen))
        # Under --json the doctor's lines join the one object as its checks, beside the stop or ok.
        if extra is not None:
            extra["schema"] = doctor.Report.SCHEMA
        shown = extra.setdefault("checks", []) if extra is not None else None
        return doctor.run(tuple(AGENTS[name] for name in chosen), "--probe" in flags, tuple(dict.fromkeys(checks)),
                          mws="--mws" in flags, shown_checks=shown)
    if verb == "smoke":
        return smoke(chosen, "--live" in flags)
    if not chosen:
        print(f"ok    {verb} --all: no agent {'binary on PATH' if verb == 'install' else 'is installed'}", flush=True)
        return 0
    return change(verb, chosen, "--dry-run" in flags)


if __name__ == "__main__":
    sys.exit(main())
