#!/usr/bin/env python3
"""`./mezmo-governance setup <agent>` for Cursor, Copilot, Antigravity, Windsurf, Goose and Droid.

One run asks for the personal access token at a hidden prompt, checks it with the Ledger, and, when the person turns
Mezmo Governance on, registers the agent and sends a test call (Codex setup's connect_agent). Only once every check
passed does it write: the token in the key store, ~/.mezmo/config.json, the Ledger files beside the hook, the hook
(as `install` does), then the Mezmo MCP entry. `--preview` prints each write and stops.

- The token is read with getpass only, never from an argument, a variable or a file, and never printed.
- A token already saved for the environment is kept unless the person answers yes to replacing it.
- Governance is turned off here only when the person asks with --governance off and names the environment with
  --mcp-url: the switch is per environment and shared with Claude Code and Codex, so turning it off for one agent
  turns it off for them. Without --mcp-url, setup keeps it on and prints the command that names the environment.
- With neither --mcp-url nor MEZMO_MCP_URL, setup uses the environment it recorded for the agent, so a rerun,
  --ledger on|off or --governance keeps a dev or EU setup there; production only when none is recorded.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parent
sys.path.insert(0, str(REPO / "codex"))
import mezmo_settings  # noqa: E402
import mezmo_setup  # noqa: E402

sys.path.insert(0, str(TOOLS))
import agent_mcp  # noqa: E402
import doctor  # noqa: E402
import mezmo_agent_ledger  # noqa: E402
import setup_output  # noqa: E402

AGENTS = ("cursor", "copilot", "antigravity", "opencode", "windsurf", "goose", "droid", "pi")
LABELS = {
    "cursor": "Cursor", "copilot": "GitHub Copilot", "antigravity": "Antigravity CLI", "opencode": "OpenCode",
    "windsurf": "Windsurf", "goose": "Goose", "droid": "Droid", "pi": "Pi",
}
# The files setup copies beside a Python hook: the adapter, then the Codex modules it reuses.
LEDGER_SOURCES = (
    TOOLS / "mezmo_agent_ledger.py",
    REPO / "codex" / "mezmo_ledger_hook.py",
    REPO / "codex" / "mezmo_settings.py",
)
# setup pi and setup opencode wait for the plugins that read the settings setup saves (PR2, sd:14733): on this
# version they would read none, so every call would block with "MEZMO_GOVERNANCE_URL is required". The launcher
# refuses them, writes nothing, and its help leaves them out.
LATER = {
    "pi": "the Pi extension in this version can't read the settings setup saves",
    "opencode": "the OpenCode plugin in this version can't read the settings setup saves",
}


def ready_agents() -> List[str]:
    """The agents setup <agent> sets up now: AGENTS but those it refuses for now (LATER)."""
    return [agent for agent in AGENTS if agent not in LATER]


OPTIONS = {"--preview": False, "--governance": True, "--mcp-url": True, "--ledger": True, "--no-ledger": False}


class Options(NamedTuple):
    preview: bool
    governance: Optional[bool]  # None: ask at the terminal, else leave as it is
    mcp_url: Optional[str]
    # None: keep the saved switch, which Claude Code, Codex and every set-up agent share (on when none is saved).
    ledger: Optional[bool] = None


def hook_folder(agent: str) -> Optional[Path]:
    """Where install puts the agent's Python hook, which the Ledger files go beside; None for a TypeScript agent."""
    folders = {
        "cursor": lambda: doctor.cursor_dir() / "hooks",
        "copilot": lambda: doctor.copilot_dir() / "hooks",
        "antigravity": lambda: doctor.antigravity_dir() / "hooks",
        "windsurf": lambda: doctor.windsurf_dir() / "hooks",
        "droid": lambda: doctor.droid_dir() / "hooks",
        "goose": doctor.goose_dir,
    }
    return folders[agent]() if agent in folders else None


def parse(args: List[str]) -> Options:
    """The options after `setup <agent>`. Raises ValueError for one setup does not take."""
    preview, governance, url, ledger = False, None, None, None
    seen: set = set()
    rest = list(args)
    while rest:
        name = rest.pop(0)
        value = None
        if "=" in name and name.startswith("--"):
            name, value = name.split("=", 1)
        if name not in OPTIONS:
            # Only a plain option name is quoted back: anything else may be a URL or a token given without its option.
            what = f"unknown option {name}" if re.fullmatch(r"--[a-z-]+", name) else "an argument it does not know"
            raise ValueError(f"setup: {what}; it takes {', '.join(OPTIONS)}")
        if name in seen:
            # Setup would read the last one, while a retry line quotes each: one never checked could hold a secret.
            raise ValueError(f"setup: give {name} once")
        seen.add(name)
        if not OPTIONS[name] and value is not None:
            raise ValueError(f"setup: {name} takes no value")
        if OPTIONS[name] and value is None:
            if not rest:
                raise ValueError(f"setup: {name} needs a value")
            value = rest.pop(0)
        if name in ("--ledger", "--no-ledger") and seen >= {"--ledger", "--no-ledger"}:
            raise ValueError("setup: give --ledger or --no-ledger, not both")
        if name == "--preview":
            preview = True
        elif name == "--no-ledger":
            ledger = False
        elif name == "--ledger":
            if value not in ("on", "off"):
                raise ValueError("setup: --ledger takes on or off")
            ledger = value == "on"
        elif name == "--governance":
            if value not in ("on", "off"):
                raise ValueError("setup: --governance takes on or off")
            governance = value == "on"
        else:
            if not (value or "").strip():
                # An empty value is a mistake, such as an unset variable: never production in its place.
                raise ValueError("setup: --mcp-url is empty; give the MCP URL, or leave the option out for"
                                 " production")
            url = value
    return Options(preview, governance, url, ledger)


def target(options: Options, agent: Optional[str] = None) -> Tuple[str, str, str]:
    """(MCP URL, API base, API host) for --mcp-url, else MEZMO_MCP_URL, else the one an earlier setup recorded for
    AGENT, else production. Raises SettingsError."""
    variable = os.environ.get(mezmo_settings.MCP_URL_ENV)
    if options.mcp_url is None and variable is not None and not variable.strip():
        raise mezmo_settings.SettingsError(f"{mezmo_settings.MCP_URL_ENV} is set but empty; set it to the MCP URL,"
                                           " or unset it for production")
    url = options.mcp_url or (variable or "").strip() or recorded(agent) or mezmo_settings.PRODUCTION_MCP_URL
    return url, mezmo_settings.api_base(url), mezmo_settings.api_host(url)


def recorded(agent: Optional[str]) -> Optional[str]:
    """The MCP URL an earlier setup recorded for AGENT, or None (none, or config.json can't be read)."""
    config = mezmo_settings.read_config() if agent else None
    if not isinstance(config, dict) or config.get("unreadable"):
        return None
    return mezmo_agent_ledger.recorded_url(config, agent or "")


def command(agent: str, options: Options) -> str:
    """setup AGENT with these options, to paste. The caller changes only what its advice changes: an option left out
    would act on another environment, or turn the Ledger on."""
    line = f"./mezmo-governance setup {agent}"
    if options.mcp_url is not None:
        line += f" --mcp-url {shlex.quote(mezmo_settings.shown_url(options.mcp_url))}"
    for name, value in (("--governance", options.governance), ("--ledger", options.ledger)):
        if value is not None:
            line += f" {name} {'on' if value else 'off'}"
    return line


def planned(agent: str, url: str, host: str, platform: Optional[str] = None) -> List[Tuple[str, str]]:
    """(where, what) for each write setup makes, from the same functions it writes with. Never a key."""
    old = mezmo_settings.read_config() or {}
    recorded = old.get("key_store") if old.get("key_store") in mezmo_settings.KEY_STORES else None
    best = mezmo_settings.best_store(platform or sys.platform)
    rows = [(where, f"the personal access token for {host}" if not index
             else "the same token instead, only if the store above refuses it")
            for index, where in enumerate(
                mezmo_settings.planned_key_locations(recorded, best, mezmo_settings.PAT, host))]
    rows.append((str(mezmo_settings.config_path()),
                 "the Ledger switch, the MCP URL, governance for this environment if you turn it on, and the key"
                 " store's name;"
                 " shared with Claude Code and Codex; never a key"))
    folder = hook_folder(agent)
    if folder is not None:
        rows += [(str(folder / source.name), "a copy, beside the hook, for the Ledger and the saved settings")
                 for source in LEDGER_SOURCES]
    mcp = agent_mcp.mcp_agent(agent)
    if mcp is not None:
        rows.append((str(agent_mcp.config_path(mcp)),
                     f"the mezmo MCP server, {mezmo_settings.shown_url(url)}, its header naming"
                     f" {agent_mcp.token_env(url)}; never the token"))
    return rows


def ask_yes(ask: Callable[[str], str], prompt: str, default: bool) -> bool:
    answer = ask(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    return default if not answer else answer.startswith("y")


# A token pasted with its scheme: the MCP entries put "Token " in front of the variable, so a saved scheme
# would make the header "Token Token <key>". The Ledger and governance add the scheme themselves too.
SCHEMES = ("token ", "bearer ")


def bare_token(token: str) -> str:
    """The token without a leading `Token ` or `Bearer `, as typed or saved."""
    token = token.strip()
    for scheme in SCHEMES:
        if token.lower().startswith(scheme):
            return token[len(scheme):].strip()
    return token


def read_token(host: str, ask: Callable[[str], str], ask_hidden: Optional[Callable[[str], str]],
               interactive: bool) -> Tuple[str, bool]:
    """(the token to use, whether it is the one already saved). Raises SetupError with nothing to save."""
    saved = mezmo_settings.saved_key(mezmo_settings.PAT, host).value
    problem = "" if saved else mezmo_settings.key_problem(mezmo_settings.PAT, host)
    if problem:
        # A token is saved but can't be read: it may be the one Claude Code and Codex send, so it is replaced
        # only when the person says so.
        if not (interactive and ask_yes(
                ask, f"A personal access token is saved for {host}, but {problem}. Replace it?", False)):
            raise mezmo_setup.SetupError(f"the personal access token saved for {host} can't be read: {problem}")
    elif saved:
        replace = interactive and ask_yes(ask, f"A personal access token is saved for {host}. Replace it?", False)
        if not replace:
            if bare_token(saved) != saved.strip():
                # The same token, saved again without its scheme, so the MCP header names it once.
                print(f"ok    saving the personal access token for {host} again without its scheme")
                return mezmo_setup.check_key(bare_token(saved)), False
            print(f"ok    keeping the personal access token saved for {host}")
            return mezmo_setup.check_key(saved), True
    typed = mezmo_settings.ask_hidden("Mezmo personal access token (hidden): ", ask_hidden)
    if typed is None:
        raise mezmo_setup.SetupError(
            f"no personal access token to save for {host}: run this in a terminal, where setup asks for it"
            f" without showing it ({mezmo_settings.PAT_WHERE})")
    return mezmo_setup.check_key(bare_token(typed)), False


# Beside the copies, the hash of each file setup wrote: a later run replaces or deletes only those, or one that
# already matches this release, so a file of the same name the person wrote or changed stays.
LEDGER_RECORD = ".mezmo-ledger-files.json"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ledger_record(folder: Path) -> Dict[str, str]:
    """{file name: hash of what setup wrote}, or {} when setup wrote none there. Raises OSError for one it can't
    read: an unknown record proves no file is setup's."""
    try:
        data = json.loads((folder / LEDGER_RECORD).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except ValueError as error:  # not JSON, or not UTF-8
        raise OSError(f"{folder / LEDGER_RECORD} can't be read as JSON ({error})") from error
    if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
        raise OSError(f"{folder / LEDGER_RECORD} is not the record setup writes")
    return data


def setups_copy(path: Path, record: Dict[str, str]) -> bool:
    """Whether the file at path is one setup may replace or delete: not there, this release's copy, or the
    copy setup recorded writing. Raises OSError when it can't be read."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return True
    source = next((s for s in LEDGER_SOURCES if s.name == path.name), None)
    return (source is not None and data == source.read_bytes()) or record.get(path.name) == _digest(data)


def foreign_ledger_files(agent: str) -> List[Path]:
    """The files in the way of the Ledger copies: the person's own, or a copy changed since setup wrote it."""
    folder = hook_folder(agent)
    if folder is None:
        return []
    record = ledger_record(folder)
    return [folder / s.name for s in LEDGER_SOURCES if not setups_copy(folder / s.name, record)]


def foreign_files_message(paths: List[Path]) -> str:
    return (f"{', '.join(str(p) for p in paths)} {'was' if len(paths) == 1 else 'were'} not written by setup, or"
            " changed since: move each aside or delete it, then run setup again")


def _write_record(folder: Path, record: Dict[str, str]) -> None:
    partial = folder / (LEDGER_RECORD + ".mezmo-partial")
    partial.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(partial, folder / LEDGER_RECORD)


def copy_ledger_files(agent: str) -> List[Path]:
    """Copy the Ledger files beside the agent's hook. Returns the files written. Raises OSError, before any
    write, for a file in the way that setup did not write (foreign_ledger_files)."""
    folder = hook_folder(agent)
    if folder is None:
        return []
    foreign = foreign_ledger_files(agent)
    if foreign:
        raise OSError(foreign_files_message(foreign))
    folder.mkdir(parents=True, exist_ok=True)
    record = ledger_record(folder)
    written = []
    for source in LEDGER_SOURCES:
        destination = folder / source.name
        data = source.read_bytes()
        if not destination.is_file() or destination.read_bytes() != data:
            # The copy first, then its hash: a stop between the two leaves this release's copy, which is setup's.
            partial = destination.with_name(destination.name + ".mezmo-partial")
            shutil.copyfile(source, partial)
            os.replace(partial, destination)
            written.append(destination)
        if record.get(source.name) != _digest(data):
            record = {**record, source.name: _digest(data)}
            _write_record(folder, record)
    return written


def forget(agent: str) -> None:
    """Take agent out of config.json: Codex's --remove and /mezmo:remove stop while an agent is in it."""
    config = mezmo_settings.read_config() or {}
    if agent in mezmo_settings.other_agents(config):
        urls = config[mezmo_agent_ledger.RECORDED_URLS]
        mezmo_settings.write_config({**config, mezmo_agent_ledger.RECORDED_URLS: {
            name: url for name, url in urls.items() if name != agent}})


def ledger_files_to_delete(agent: str) -> Tuple[List[Path], List[Path]]:
    """(the Ledger copies uninstall may delete, with the record last; the files it keeps, not setup's)."""
    folder = hook_folder(agent)
    if folder is None:
        return [], []
    record = ledger_record(folder)
    present = [folder / s.name for s in LEDGER_SOURCES if (folder / s.name).is_file()]
    mine = [path for path in present if setups_copy(path, record)]
    kept = [path for path in present if path not in mine]
    if (folder / LEDGER_RECORD).is_file():
        mine.append(folder / LEDGER_RECORD)
    return mine, kept


def hooks_off_message(agent: str, off: List[str]) -> str:
    return (f"{'; '.join(off)}, {doctor.UNGOVERNED} and is not recorded. Remove that, then run"
            f" setup {agent} again")


def registered_as(agent: str) -> Tuple[str, str]:
    """The (label, Runtime Name) Mezmo registers agent under, as `register <agent>` does."""
    return next((known.name, known.namespace) for known in doctor.AGENTS if known.readme == agent)


def check_governance_key(agent: str, base: str, host: str, token: str, send: Callable) -> None:
    """Governance is on for host: check the key it will send, as Codex setup does before it saves one
    (codex/mezmo_setup.py check_keys_in_use, agent_or_service_token), whether setup keeps it or saves a new one: a
    kept key may have been revoked since, and the hooks would then block every call (round 14). Raises
    SetupError."""
    now = mezmo_settings.governance_key(host)
    if now.kind == mezmo_settings.PAT:
        # Governance sends this token next: it needs its agent and the test call, or every governed call is blocked.
        mezmo_setup.connect_agent(base, token, send, host, registered_as(agent))
        return
    if now.problem:
        # The service token governance sends is not saved, or can't be read: every governed call is blocked, so
        # setup must not end ok, whichever personal access token it saves.
        raise mezmo_setup.SetupError(
            f"Mezmo Governance is on for {host} and sends the governance service token, but {now.problem}."
            " Save or fix it, then run setup again")
    try:
        mezmo_setup.check_governance(base, mezmo_setup.check_key(now.key.value), send)
    except mezmo_setup.ServiceTokenRefused as error:
        raise mezmo_setup.SetupError(
            f"Mezmo Governance is on for {host} and sends the governance service token, but {error}."
            " Save a new one with Claude Code's or Codex's setup, then run setup again") from error
    # Governance stays on the service token: another account's token would get this account's tool calls. A kept
    # token too: a run whose last write failed saved it unchecked against governance's (sd:14448).
    print(f"ok    both tokens are account {mezmo_setup.same_account(base, token, now.key.value, send)}")


def later_refusal(agent: str, url: str, install: Callable[[bool], int]) -> Optional[str]:
    """Why a later write of setup <agent> would refuse, or None. Every check comes before the first write: a
    refusal after config.json names the environment would leave the hook governed and recorded there, though
    the command failed. The install plans its steps (install(True) writes nothing) and the MCP entry's new text is
    computed, as the writes will; neither is kept."""
    planned_steps = io.StringIO()
    with contextlib.redirect_stdout(planned_steps):
        failed = install(True)
    if failed:
        lines = [line[6:].strip() for line in planned_steps.getvalue().splitlines() if line.startswith("FAIL  ")]
        return f"the hook can't be installed: {'; '.join(lines) or 'install refused'}"
    if agent_mcp.mcp_agent(agent) is None:
        return None
    try:
        agent_mcp.new_text(agent, url)
    except (mezmo_settings.SettingsError, OSError) as error:
        return f"the Mezmo MCP can't be set up: {error}"
    return None


def run(agent: str, args: List[str], install: Callable[[bool], int], *,
        ask: Optional[Callable[[str], str]] = None, ask_hidden: Optional[Callable[[str], str]] = None,
        send: Optional[Callable] = None, platform: Optional[str] = None) -> int:
    """Set up Mezmo for one agent. install(dry_run) runs `install <agent>` and returns its exit code. ask reads an
    answer (input), ask_hidden the token (getpass), send makes a request (codex/mezmo_setup.py's http)."""
    label = LABELS[agent]
    ask = ask or input
    send = send or mezmo_setup.http
    try:
        options = parse(args)
        url, base, host = target(options, agent)
    except (ValueError, mezmo_settings.SettingsError) as error:
        print(f"FAIL  {error}; nothing was changed", file=sys.stderr)
        return 2
    if options.preview:
        print(f"setup {agent} --preview: what setup would write for {host}; nothing is written")
        for where, what in planned(agent, url, host, platform):
            print(f"      {where}: {what}")
        print("      the hook and its config, as install would:")
        return install(True)
    interactive = mezmo_settings.terminal()
    config = mezmo_settings.read_config() or {}
    if config.get("unreadable"):
        # Writing over it would lose what Claude Code and Codex saved there (codex/mezmo_setup.py does the same).
        print(f"FAIL  {mezmo_settings.config_path()} can't be read. Fix or delete it, then run setup {agent} again."
              " Nothing was saved.", file=sys.stderr)
        return 1
    try:
        foreign = foreign_ledger_files(agent)
    except OSError as error:
        print(f"FAIL  could not read the Ledger files beside {label}'s hook: {error}. Nothing was saved.",
              file=sys.stderr)
        return 1
    if foreign:
        print(f"FAIL  {foreign_files_message(foreign)}. Nothing was saved.", file=sys.stderr)
        return 1
    folder, moved = hook_folder(agent), os.environ.get("MEZMO_GOVERNANCE_HOOK")
    if folder is not None and moved and Path(moved).expanduser().resolve() != (folder / doctor.HOOK_FILE).resolve():
        # That script gets no Ledger files, so it would read none of these settings and block every call.
        print(f"FAIL  MEZMO_GOVERNANCE_HOOK points {label} at {moved}, and setup installs its hook in {folder}. Unset"
              f" the variable, here and where {label} starts, then run setup {agent} again. Nothing was saved.",
              file=sys.stderr)
        return 1
    exported = os.environ.get(mezmo_settings.MCP_URL_ENV, "").strip()
    try:
        elsewhere = mezmo_settings.api_host(exported) if exported else host
    except mezmo_settings.SettingsError:
        elsewhere = "no Mezmo API"
    if elsewhere != host:
        # The hook follows the variable before what setup records (mezmo_agent_ledger.mcp_url): it would act on the
        # variable's environment, where governance may be off, whatever setup turned on here.
        print(f"FAIL  {mezmo_settings.MCP_URL_ENV} points {label}'s hook at {elsewhere}, and --mcp-url at {host}. Unset"
              f" the variable, here and where {label} starts, or set it to the same URL, then run setup {agent} again."
              " Nothing was saved.", file=sys.stderr)
        return 1
    unset = [name for name in mezmo_agent_ledger.ENV_NAMES if not os.environ.get(name, "").strip()]
    if len(unset) == 1:
        # The hook keeps to the variables once either is set, so it would block every call, governance on or off.
        alone = next(name for name in mezmo_agent_ledger.ENV_NAMES if name not in unset)
        print(f"FAIL  {alone} is set and {unset[0]} is not, so {label}'s hook would block every tool call. Unset"
              f" {alone}, here and where {label} starts, or set both, then run setup {agent} again. Nothing was saved.",
              file=sys.stderr)
        return 1
    refusal = later_refusal(agent, url, install)
    if refusal is not None:
        print(f"FAIL  {refusal}. Nothing was saved or changed.", file=sys.stderr)
        return 1
    was_on = mezmo_settings.governance_decided(config, host) is True
    # Governance off in this environment, which the command names: never another's.
    off_command = command(agent, options._replace(mcp_url=url, governance=False))
    earlier = mezmo_settings.saved_key(mezmo_settings.PAT, host).value
    # The switch as the final write saves it (fresh["ledger"] below). Turning recording off, or leaving it off,
    # with the saved token kept never needs the Ledger to answer: a Ledger that is down would keep it on (round
    # 24). A new token is checked there all the same, before it replaces the shared one, and with the Ledger
    # down nothing changes (round 25). Governance's checks below still run.
    ledger_off = options.ledger is False or (options.ledger is None and config.get("ledger") is False)
    if not ledger_off:
        # The list is shared: one saved with Claude Code's or Codex's setup sends this agent's output too.
        print(f"note  {mezmo_settings.keep_output_line(config)}")
        if mezmo_settings.keeps_outside_default():
            print(f"warn  {mezmo_settings.KEEP_OUTPUT_WARNING}", file=sys.stderr)
    try:
        # Before any request, as Codex's setup does: found later, the token was already sent.
        mezmo_settings.experimental_preflight()
        token, kept = read_token(host, ask, ask_hidden, interactive)
        setup_output.keep_secret(token)
        if ledger_off and kept:
            print(f"note  the Ledger will be off and setup keeps the saved token, so it did not check that token"
                  f" with the Ledger for {host}")
        else:
            mezmo_setup.check_ledger(base + mezmo_settings.LEDGER_PATH, token, send)
            print(f"ok    the Ledger took the personal access token for {host}")
        governance = options.governance
        if governance is None:
            governance = was_on or (interactive and ask_yes(
                ask, f"Check tool calls in {host} with Mezmo Governance, for {label} and every agent set up there,"
                     " Claude Code and Codex included?", False))
        turn_off = was_on and governance is False and options.mcp_url is not None
        if was_on and governance is False and not turn_off:
            # The command names this environment: Codex's setup would act on Codex's own, which may be another.
            print(f"warn  Mezmo Governance stays on for {host}: it is one switch for every agent there."
                  f" `{off_command}` turns it off there, for every agent")
            governance = True
        if governance or not ledger_off:
            try:
                off = doctor.hooks_off(agent)
            except doctor.Unknown as error:
                raise mezmo_setup.SetupError(f"{error}. Fix that file, then run setup {agent} again") from error
            if off and not turn_off:  # Turning governance off for every agent never waits for this one's hooks.
                raise mezmo_setup.SetupError(hooks_off_message(agent, off))
        if governance and not was_on:
            mezmo_setup.connect_agent(base, token, send, host, registered_as(agent))
        elif was_on and not turn_off:
            check_governance_key(agent, base, host, token, send)
    except mezmo_setup.OldServer as error:
        # Its own advice names Codex's --governance-key-file, which setup <agent> does not take (round 15).
        print(f"FAIL  {error.detail}, and `setup {agent}` sends only the personal access token."
              f" `{off_command}` sets {label} up with governance off"
              f"{' there, for every agent' if was_on else ''}; or ask Mezmo to upgrade the server."
              " Nothing was saved or changed on this computer.", file=sys.stderr)
        return 1
    except (mezmo_setup.SetupError, mezmo_settings.SettingsError, OSError) as error:
        # "on this computer": Mezmo may have registered the agent already (mezmo_setup.connect_agent says so).
        print(f"FAIL  {error}. Nothing was saved or changed on this computer.", file=sys.stderr)
        for line in getattr(error, "lines", []) or []:
            print(line, file=sys.stderr)
        return 1
    # Every check passed: write, one store at a time, in the order a rerun finishes.
    try:
        store = config.get("key_store") if config.get("key_store") in mezmo_settings.KEY_STORES else None
        if not kept:
            # Governance off before the new token is saved, as Codex's setup does (turn_off_first): a failed write
            # after it then never leaves governance on the old account's service token beside the Ledger on the
            # new token's account (sd:14448).
            if turn_off:
                mezmo_setup.turn_off_first(host)
            store = mezmo_setup.store_key(mezmo_settings.PAT, host, token, store, platform)
            print(f"ok    saved the personal access token for {host} in {mezmo_setup.store_name(store)}")
        # Claude Code or Codex setup may have changed it while this run waited at a prompt: read it again.
        current = mezmo_settings.read_config() or {}
        if current.get("unreadable"):
            raise mezmo_settings.SettingsError(f"{mezmo_settings.config_path()} became unreadable; fix or delete it")
        fresh = dict(current)
        fresh["key_store"] = store or mezmo_settings.best_store(platform)
        # The switch is shared: only --ledger or --no-ledger changes a saved one, so setting up this agent never
        # turns the Ledger back on for Claude Code and Codex after the person turned it off (round 9).
        if options.ledger is not None or "ledger" not in fresh:
            fresh["ledger"] = True if options.ledger is None else options.ledger
        # The hooks and plugins read their environment from here when they get no MEZMO_MCP_URL, as an app started
        # from the Dock or OpenCode's service does: without it they would read a dev or EU setup as production.
        # Scheme, host and path only: the API base needs no more, and a query or user name may hold a secret.
        # Per agent: another agent set up for another environment keeps its own.
        urls = fresh.get(mezmo_agent_ledger.RECORDED_URLS)
        fresh[mezmo_agent_ledger.RECORDED_URLS] = {**(urls if isinstance(urls, dict) else {}),
                                                   agent: mezmo_settings.shown_url(url)}
        if not kept and isinstance(fresh.get("accounts"), dict):
            # Claude Code's setup recorded which account the saved token is in, and shows that record as the
            # owner of whatever token is saved: a new token must not inherit it (codex/mezmo_setup.py does the
            # same). A token only saved again without its scheme is the same token, so its record stays.
            if token != bare_token(earlier or ""):
                fresh["accounts"] = {scope: found for scope, found in fresh["accounts"].items()
                                     if mezmo_settings.governance_host(str(scope))
                                     != mezmo_settings.governance_host(host)}
        if governance and not was_on:
            fresh = mezmo_settings.with_governance(fresh, host, True)
            fresh = mezmo_settings.with_governance_credential(fresh, host, mezmo_settings.PAT)
        elif turn_off:
            fresh = mezmo_settings.with_governance(fresh, host, False)
        mezmo_settings.write_config(fresh)
    except (mezmo_setup.SetupError, mezmo_settings.SettingsError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL  {error}. Run setup {agent} again to finish.", file=sys.stderr)
        return 1
    ledger_on = fresh["ledger"] is not False
    print(f"ok    the Ledger is {'on' if ledger_on else 'off'}, Mezmo Governance is {'on' if governance else 'off'}"
          f" for {host} (shared with Claude Code and Codex); settings in {mezmo_settings.config_path()}")
    if options.ledger is None and "ledger" in current:
        print(f"note  the Ledger stays {'on' if ledger_on else 'off'} as saved, for every agent; `setup {agent}"
              f" --ledger {'off' if ledger_on else 'on'}` turns it {'off' if ledger_on else 'on'}")
    code = 0
    try:
        for path in copy_ledger_files(agent):
            print(f"ok    copied {path}")
    except OSError as error:
        print(f"FAIL  could not copy the Ledger files: {error}. Run setup {agent} again to finish.", file=sys.stderr)
        return 1
    if install(False):
        code = 1
    off = doctor.hooks_off(agent) if governance or ledger_on else []
    if off:
        print(f"FAIL  {hooks_off_message(agent, off)}", file=sys.stderr)
        code = 1
    mcp = agent_mcp.mcp_agent(agent)
    if mcp is None:
        print(f"note  no Mezmo MCP entry for {label}: {agent_mcp.NO_MCP[agent]}")
    else:
        try:
            changed = agent_mcp.set_agent_mcp(agent, url)
        except (mezmo_settings.SettingsError, OSError) as error:
            print(f"FAIL  the Mezmo MCP was not set up: {error}", file=sys.stderr)
            code = 1
        else:
            where = agent_mcp.config_path(mcp)
            print(f"ok    {label} {'now connects' if changed else 'already connects'} to the Mezmo MCP at"
                  f" {mezmo_settings.shown_url(url)} ({where})")
            for line in agent_mcp.token_lines(host, fresh["key_store"], agent_mcp.token_env(url)):
                print(f"next: {line}" if line.startswith("Set ") else f"      {line}")
    if url != mezmo_settings.PRODUCTION_MCP_URL:
        print(f"note  the hooks follow {mezmo_settings.shown_url(url)}, saved in {mezmo_settings.config_path()}, also"
              f" where {label} starts with no shell variables; a {mezmo_settings.MCP_URL_ENV} set there takes over")
    return code
