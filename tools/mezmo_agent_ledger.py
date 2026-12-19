#!/usr/bin/env python3
"""The Mezmo Ledger and saved settings for the Cursor, Copilot, Antigravity, Windsurf, Goose and Droid hooks.

`./mezmo-governance setup <agent>` copies this file beside the agent's mezmo_governance_hook.py, with Codex's
mezmo_ledger_hook.py and mezmo_settings.py. The hook imports it when it is there; without it the hook is as before:
no Ledger, and MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN decide governance.

- Saved settings: with neither variable set and ~/.mezmo/config.json there, the hook reads what setup saved, as the
  Codex hooks do (mezmo_settings.py): governance on or off for the API host of the MCP URL (mcp_url), and the key
  setup recorded for it. Either variable set keeps the variables' path.
- Ledger: the hook records `started` or `not_run` at its gate and `ran` or `failed` after the call. The event and
  the send are Codex's (mezmo_ledger_hook.ledger_event and send_ledger_events); only the application name differs,
  mezmo-<agent>-plugin. Output is kept only for the tools keep_output_for names.
- A Ledger failure never blocks a tool call: record() never raises, and waits for its send at most
  LEDGER_SECONDS plus a margin. An event that is not sent is dropped, never saved for retry: until audit-service
  takes these application names it refuses them, and Codex's retry file would fill with refusals.
- One id per call: the gate passes the identity its governance request used, so `started` or `not_run` carries
  the decision's id. Most of these agents give a call no id that the pre and post hooks share, and their hooks then
  make a fresh one per run, so a repeated identical call never reuses an earlier decision. For those, `started`
  leaves its identity in ~/.mezmo/ledger-calls/<agent>/, keyed by the session and the call's digest, and the
  `ran` or `failed` of the same call takes the oldest one (os.unlink decides between two takers). One left by a
  call that never ended is deleted after a day. A missing or unreadable one gives the ending a fresh id.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

# The files beside this one: Python puts a script's own folder first only without PYTHONSAFEPATH.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import mezmo_settings  # noqa: E402

# Every client but Codex reads its MCP URL from MEZMO_MCP_URL, else production (mezmo_settings.mcp_url).
CLIENT = "agent"
# The MCP URL setup <agent> used, per agent, in config.json: an agent started from the Dock, or OpenCode's service,
# gets no shell variables, so MEZMO_MCP_URL alone would read a dev or EU setup as production. Per agent: setting up
# a second agent for another environment must not move the first.
RECORDED_URLS = "agent_mcp_urls"
# Either one set keeps the hook on the variables, as before setup.
ENV_NAMES = ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN")
# The socket timeout of the Ledger send; record() waits LEDGER_MARGIN_SECONDS longer at most.
LEDGER_SECONDS = 2.0
LEDGER_MARGIN_SECONDS = 0.5
# Marks that the hook gave no response. None means the same: the agent sent no result.
NO_RESPONSE = object()
# A started call's identity waits this long for its ending, then is deleted.
PAIR_SECONDS = 24 * 3600
STARTS = ("started",)
ENDINGS = ("ran", "failed")


def application(agent: str) -> str:
    """The Ledger application name of an agent's hook: mezmo-cursor-plugin for cursor."""
    return f"mezmo-{agent}-plugin"


def saved_settings(agent: Optional[str] = None) -> bool:
    """Whether governance follows what setup saved: neither variable is set, and setup <agent> ran for AGENT, this
    hook's agent by default (its RECORDED_URLS entry): another agent's setup is no consent for this one, whose hook
    then does what it did before setup. An unreadable config.json can't say: it is followed, and fails closed."""
    if any(os.environ.get(name, "").strip() for name in ENV_NAMES):
        return False
    config = mezmo_settings.read_config()
    if config is None:
        return False
    return bool(config.get("unreadable")) or recorded_url(config, agent or hook_agent()) is not None


def hook_agent() -> str:
    """The agent whose hook imported this module, as mezmo_ledger_hook reads it: the hook beside this file."""
    import mezmo_governance_hook

    return str(mezmo_governance_hook.AGENT)


def recorded_url(config: Mapping[str, Any], agent: str) -> Optional[str]:
    """The MCP URL setup <agent> recorded for AGENT, or None."""
    urls = config.get(RECORDED_URLS)
    found = urls.get(agent) if isinstance(urls, dict) else None
    return found.strip() if isinstance(found, str) and found.strip() else None


def mcp_url(agent: Optional[str] = None) -> str:
    """The MCP URL this hook's environment comes from: MEZMO_MCP_URL, else the one setup recorded for AGENT, this
    hook's agent by default (RECORDED_URLS). Raises SettingsError with neither: config.json can't be read, or setup
    never ran for this agent; governance then blocks and the Ledger sends nothing."""
    given = os.environ.get(mezmo_settings.MCP_URL_ENV, "").strip()
    config = mezmo_settings.read_config()
    readable = isinstance(config, dict) and not config.get("unreadable")
    recorded = recorded_url(config, agent or hook_agent()) if readable else None
    if recorded is None:
        raise mezmo_settings.SettingsError(f"{mezmo_settings.config_path()} can't be read, or holds no setup for this"
                                           " agent; run ./mezmo-governance setup <agent> again")
    return given or recorded


DEFAULT_PORTS = {"https": 443, "http": 80}


def host_key(url: str) -> str:
    """The API host keys and switches are saved under for an MCP URL: lowercase, no user, and no port where it is
    the scheme's default, as a URL parser gives it, so ledger.ts (new URL().host) reads the same key:
    https://mcp.mezmo.com:443/mcp is api.mezmo.com. Raises SettingsError for a bad MCP URL (api_base)."""
    return api_host_key(mezmo_settings.api_base(url))


def api_host_key(url: str) -> str:
    """host_key for a URL already on the API host, such as the governance URL a hook resolved."""
    base = urlsplit(url)
    netloc = base.netloc.rpartition("@")[2].lower()
    if base.port is not None and base.port == DEFAULT_PORTS.get(base.scheme):
        netloc = netloc.rpartition(":")[0]
    return netloc


def scope(agent: Optional[str] = None, url: Optional[str] = None) -> str:
    """The key scope of this hook's environment, or of the API URL `url` when given: the key goes with the host
    it is sent to. Raises SettingsError as mcp_url does, or for a bad MCP URL."""
    return mezmo_settings.key_scope(api_host_key(url) if url else host_key(mcp_url(agent)))


def governance_on(agent: Optional[str] = None) -> bool:
    """Whether setup turned governance on for this environment. An unreadable config.json is on: it fails closed
    (governance_on_for(None))."""
    try:
        host: Optional[str] = scope(agent)
    except mezmo_settings.SettingsError:
        host = None
    return mezmo_settings.governance_on_for(host)


def governing() -> bool:
    """Whether Mezmo Governance decides this hook's calls: the variables' path, or saved settings with it on."""
    return not saved_settings() or governance_on()


# The MCP URL this hook run's governance and Ledger requests use, read once: setup can save another URL during an
# approval wait, and the call's events must go where its approval went.
_RUN_URL: list = []


# The MCP URL a call's start was sent to, as its ending's hook run took it from the pair file.
_STARTED_URL: list = []


def run_mcp_url() -> str:
    """mcp_url(), read once per hook run. Raises SettingsError as mcp_url does, and reads again next time."""
    if not _RUN_URL:
        _RUN_URL.append(mcp_url())
    return _RUN_URL[0]


def governance_url() -> str:
    """The authorize URL for the saved settings' environment. Raises SettingsError for a bad MCP URL."""
    return mezmo_settings.api_base(run_mcp_url()) + mezmo_settings.GOVERNANCE_PATH


def governance_authorization(agent: Optional[str] = None, url: Optional[str] = None) -> str:
    """The Authorization value of the key setup recorded for governance: for `url`, the authorize URL the hook
    sends it to, when given. Raises SettingsError, naming the cause and never the key, when it is not saved or
    can't be read: the hook then blocks the call."""
    found = mezmo_settings.governance_key(scope(agent, url))
    if found.problem or not found.key.value:
        raise mezmo_settings.SettingsError(found.problem or "no key is saved for Mezmo Governance; run setup again")
    return mezmo_settings.authorization(found.key.value)


def governance_problem(agent: str) -> Optional[str]:
    """Why AGENT's hook, following the saved settings, blocks every call: governance is on and the key it would
    send can't be had. None when governance is off or the key is there. The doctor reports it; never the key."""
    if not governance_on(agent):
        return None
    try:
        governance_authorization(agent)
    except mezmo_settings.SettingsError as error:
        return str(error)
    return None


def ledger_config(mcp: Optional[str] = None) -> Optional[Any]:
    """Codex's LedgerConfig for the saved settings' environment, or for the MCP URL `mcp` when given; None when the
    Ledger is off or has no usable key."""
    import mezmo_ledger_hook

    if not mezmo_settings.ledger_enabled():
        return None
    try:
        # One read of the MCP URL for both: the key goes with the host it is sent to.
        url = mezmo_settings.api_base(mcp or run_mcp_url()) + mezmo_settings.LEDGER_PATH
        key = mezmo_settings.api_key(scope(url=url)).value
    except mezmo_settings.SettingsError:
        return None
    if not key or not (key.isascii() and key.isprintable()):
        return None
    return mezmo_ledger_hook.LedgerConfig(key, url)


def pairs_dir(agent: str) -> Path:
    return mezmo_settings.settings_dir() / "ledger-calls" / agent


# The name leave_identity gives a started call's identity: its pair_key, the time in nanoseconds and the pid.
# The cleanup and take_identity touch only names of this form.
PAIR_FILE = re.compile(r"[0-9a-f]{32}\.[0-9]{20}\.[0-9]+")


def pair_key(identity: Any) -> str:
    """The session and the call's digest (the request id's tail): what a call's pre and post hooks both see."""
    digest = identity.request_id.rsplit("#", 1)[-1]
    return hashlib.sha256(f"{identity.session_id}\0{digest}".encode()).hexdigest()[:32]


def leave_identity(agent: str, identity: Any, key: Optional[str] = None) -> None:
    """Keep a started call's identity for its ending, and delete ones no ending took within PAIR_SECONDS."""
    folder = pairs_dir(agent)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    now = time.time()
    for old in folder.iterdir():
        try:
            # Only a file of the name below: anything else there, a person's note or folder, stays.
            found = old.lstat()
            if PAIR_FILE.fullmatch(old.name) and stat.S_ISREG(found.st_mode) and now - found.st_mtime > PAIR_SECONDS:
                old.unlink()
        except OSError:
            continue
    name = f"{key or pair_key(identity)}.{time.time_ns():020d}.{os.getpid()}"
    try:
        url: Optional[str] = run_mcp_url()
    except mezmo_settings.SettingsError:
        url = None
    text = json.dumps({"decision_id": identity.decision_id, "request_id": identity.request_id, "mcp_url": url})
    descriptor = os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def take_identity(agent: str, identity: Any, key: Optional[str] = None) -> Optional[Any]:
    """The identity the oldest started run of this call left, removed so no other ending takes it, else None."""
    folder = pairs_dir(agent)
    key = key or pair_key(identity)
    try:
        names = sorted(name for name in os.listdir(folder) if name.startswith(key + ".") and PAIR_FILE.fullmatch(name))
    except OSError:
        return None
    for name in names:
        try:
            found = json.loads((folder / name).read_text(encoding="utf-8"))
            (folder / name).unlink()
        except (OSError, ValueError):
            continue
        if isinstance(found, dict) and all(isinstance(found.get(k), str) for k in ("decision_id", "request_id")):
            if isinstance(found.get("mcp_url"), str):
                _STARTED_URL[:] = [found["mcp_url"]]
            return identity._replace(decision_id=found["decision_id"], request_id=found["request_id"])
    return None


def one_identity(module: Any, kind: str, given: Optional[Mapping[str, Any]]) -> Any:
    """The call_identity the event uses: the gate's own (`given`, its governance payload), the one a started run
    left for an ending, else the hook's. Records a started one when the hook would make another next run."""
    made = module.call_identity

    def identity(hook_input: Mapping[str, Any], tool: Any) -> Any:
        found = made(hook_input, tool)
        if given:
            found = found._replace(decision_id=str(given["decision_id"]), request_id=str(given["request_id"]))
        # Paired even when the agent gives the call its own id, so the ending also takes the start's
        # destination; then by that id, so two identical calls never take each other's.
        own = made(hook_input, tool)
        key = None
        if own.request_id == made(hook_input, tool).request_id:
            key = hashlib.sha256(f"{own.session_id}\0{own.request_id}".encode()).hexdigest()[:32]
        try:
            if kind in STARTS:
                leave_identity(module.AGENT, found, key)
            elif kind in ENDINGS:
                return take_identity(module.AGENT, found, key) or found
        except OSError:
            pass
        return found

    return identity


def shell_command(namespace: str, name: str, arguments: Mapping[str, Any]) -> Optional[str]:
    """The command of a call to the agent's own shell tool, else None. The tool and the field holding its command
    are the ones the hook splits for governance (its SHELL_TOOLS), such as Cursor's Shell command, Windsurf's
    run_command command_line or Antigravity's run_command CommandLine."""
    import mezmo_governance_hook

    find = getattr(mezmo_governance_hook, "shell_command_field", None)
    if find is None:
        return None
    field = find(mezmo_governance_hook.NormalizedToolCall(namespace, name, dict(arguments)))
    command = arguments.get(field) if field else None
    return command if isinstance(command, str) else None


def as_shell(module: Any) -> tuple:
    """Codex's resolve_target and call_intent, reading the agent's shell tool as Codex reads Bash: Codex's own
    read only a tool named Bash with a command field, so another agent's shell write was a read of no target.
    The event keeps the tool's own name."""
    resolve, intent = module.resolve_target, module.call_intent

    def resolve_target(namespace: str, name: str, arguments: Mapping[str, Any]) -> Any:
        command = shell_command(namespace, name, arguments)
        if command is None:
            return resolve(namespace, name, arguments)
        return resolve(module.AGENT, "Bash", {"command": command})

    def call_intent(tool: Any) -> str:
        command = shell_command(tool.namespace, tool.name, tool.arguments)
        return intent(tool if command is None else tool._replace(arguments={"command": command}))

    return resolve_target, call_intent


def ledger_event(hook_input: Mapping[str, Any], kind: str, *, response: Any = NO_RESPONSE,
                 reason: Optional[str] = None, outcome: Optional[str] = None,
                 decided: Optional[bool] = None, identity: Optional[Mapping[str, Any]] = None,
                 config: Optional[Any] = None) -> Optional[dict]:
    """The event Codex's hook would send for this call, named for the hook's own agent. None when the Ledger is
    off or the call has no identity. `response` is the tool's result as the agent sent it; `identity`, the gate's
    governance payload, gives the event its decision's id."""
    import mezmo_ledger_hook

    config = config or ledger_config()
    if config is None:
        return None
    governed = governing() if decided is None else decided
    # Codex's module reads both at call time: the name, and whether governance decided the call, which Codex
    # reads from its own settings.
    mezmo_ledger_hook.LEDGER_APPLICATION = application(mezmo_ledger_hook.AGENT)
    mezmo_ledger_hook.governance_configured = lambda: governed
    event_input = dict(hook_input)
    event_input.pop("tool_response", None)
    # None is no result: the agent sent none, and the Ledger would keep it as the output "null".
    if response is not NO_RESPONSE and response is not None:
        event_input["tool_response"] = response
    made = mezmo_ledger_hook.call_identity
    resolve, intent = mezmo_ledger_hook.resolve_target, mezmo_ledger_hook.call_intent
    mezmo_ledger_hook.call_identity = one_identity(mezmo_ledger_hook, kind, identity)
    mezmo_ledger_hook.resolve_target, mezmo_ledger_hook.call_intent = as_shell(mezmo_ledger_hook)
    try:
        return mezmo_ledger_hook.ledger_event(
            config=config, decided=governed, hook_input=event_input, kind=kind, outcome=outcome, reason=reason,
        )
    finally:
        mezmo_ledger_hook.call_identity = made
        mezmo_ledger_hook.resolve_target, mezmo_ledger_hook.call_intent = resolve, intent


def send(event: Mapping[str, Any], config: Optional[Any] = None) -> None:
    """Send one event to `config`, the one it was built with, waiting LEDGER_SECONDS plus the margin at most.
    Never raises."""
    import mezmo_ledger_hook

    config = config or ledger_config()
    if config is None:
        return

    def work() -> None:
        try:
            mezmo_ledger_hook.send_ledger_events(
                config=config, events=[event], ledger_http=mezmo_ledger_hook.post_ledger_events,
                timeout=LEDGER_SECONDS,
            )
        except Exception:  # noqa: BLE001 - a Ledger failure never blocks the call
            return

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(LEDGER_SECONDS + LEDGER_MARGIN_SECONDS)


def record(hook_input: Mapping[str, Any], kind: str, **details: Any) -> None:
    """Record one tool call event in the Mezmo Ledger. Never raises: the Ledger never blocks a tool call."""
    try:
        # One read of the settings for the event and its send.
        config = ledger_config()
        if config is None:
            if kind in STARTS and not mezmo_settings.ledger_enabled():
                return
            # Nothing goes to this host, but a start still leaves its destination and an ending still takes its
            # start's: its output never goes to a host saved meanwhile, and no later call takes a stale start.
            import mezmo_ledger_hook

            event = ledger_event(hook_input, kind, config=mezmo_ledger_hook.LedgerConfig("unsent", "unsent"),
                                 **details)
            config = ledger_config(_STARTED_URL[0]) if kind in ENDINGS and _STARTED_URL else None
            if event is not None and config is not None:
                send(event, config)
            return
        event = ledger_event(hook_input, kind, config=config, **details)
        if event is not None and _STARTED_URL and _STARTED_URL[0] != run_mcp_url():
            # Setup saved another URL since the call started: its ending goes where its start went, or nowhere.
            config = ledger_config(_STARTED_URL[0])
        if event is not None and config is not None:
            send(event, config)
    except Exception:  # noqa: BLE001 - a Ledger failure never blocks the call
        return
