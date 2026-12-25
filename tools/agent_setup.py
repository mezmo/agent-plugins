#!/usr/bin/env python3
"""`./mezmo-governance setup <agent>` for Cursor, Copilot, Antigravity, OpenCode, Windsurf, Goose, Droid and Pi.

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
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import urlsplit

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
# These two record in the Ledger and read the saved governance setting through their own ledger.ts.
TS_PLUGINS = {"opencode": "the OpenCode plugin", "pi": "the Pi extension"}
# The files of the Pi extension a copy made by hand (pi/README.md) needs from this release.
PI_FILES = ("mezmo-governance.ts", "client.ts", "ledger.ts")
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
        header = (f"naming {agent_mcp.token_env(url)}" if agent != "opencode" else
                  "naming the key file setup saves, only when the key store is a file; never the token")
        rows.append((str(agent_mcp.config_path(mcp)),
                     f"the mezmo MCP server, {mezmo_settings.shown_url(url)}, its header {header}"
                     + ("; never the token" if agent != "opencode" else "")))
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


def stale_manual_copy(agent: str) -> Optional[Path]:
    """A Pi extension copied by hand (pi/README.md) whose files are not this release's, or None: an older
    mezmo-governance.ts never loads ledger.ts, so copying ledger.ts alone records nothing. `pi install` of this
    folder and install opencode, which refreshes every file, bring them themselves."""
    if agent != "pi":
        return None
    folder = doctor.pi_dir() / "extensions" / "mezmo-governance"
    if not folder.is_dir():
        return None
    for name in PI_FILES:
        try:
            if (folder / name).read_bytes() != (REPO / "pi" / name).read_bytes():
                return folder
        except OSError:
            return folder
    return None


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


def same_environment(url: object, host: str, mcp: bool) -> bool:
    """Whether url, an MCP URL (mcp) or a Governance URL, leads to the Mezmo API host. False for one that can't be
    read."""
    if not isinstance(url, str) or not url.strip():
        return False
    try:
        found = mezmo_settings.api_host(url) if mcp else urlsplit(url.strip()).netloc.rpartition("@")[2]
    except (ValueError, mezmo_settings.SettingsError):
        return False
    return mezmo_settings.governance_host(found) == mezmo_settings.governance_host(host)


def opencode_kept_options(path: Path, data: dict) -> List[dict]:
    """The options of each mezmo-governance entry in OpenCode's config that stay after setup and take over from the
    saved settings: given, whatever the value. The plugin then reads the options, an {env:} the service lacks as "",
    and the client blocks that (ledger.ts variablesSet; doctor.opencode_governance_options)."""
    import mezmo_governance_cli as cli  # here: it imports this module

    key_file = doctor.env_dir("XDG_CONFIG_HOME", doctor.home() / ".config") / "mezmo" / "governance-key"
    plugins = data.get("plugins")
    kept = []
    for item in plugins if isinstance(plugins, list) else []:
        options = item.get("options") if isinstance(item, dict) else None
        package = item.get("package") if isinstance(item, dict) else None
        if not isinstance(options, dict) or not isinstance(package, str) or Path(package).name != "mezmo-governance":
            continue
        # install drops its own two options when their key file is gone (install_options); what it keeps stays.
        options = cli.install_options(options, key_file, path)
        if doctor.opencode_governance_options(options):
            kept.append(options)
    return kept


def check_opencode_account(agent: str, config: dict, base: str, host: str, token: str, send: Callable,
                           turning_on: bool = False) -> None:
    """Kept plugin options send OpenCode's Governance with their own token, while its Ledger gets the saved one: both
    must be in one account, as check_governance_key asks of a saved service token. Every agent's setup asks, as the
    saved token and the Ledger switch are shared. The switch is one for every host: turning_on starts OpenCode's
    records at its own host too, so its saved token there is the one checked. Raises SetupError, SettingsError or
    OSError."""
    url, kind = mezmo_agent_ledger.recorded_url(config, "opencode"), mezmo_settings.PAT
    try:
        # As written, default port and all: that is the host its key is saved under.
        theirs = mezmo_settings.api_host(url) if url is not None else None
    except mezmo_settings.SettingsError:
        theirs = None  # OpenCode can't read it either, so it sends nothing.
    if agent != "opencode" and theirs != host:
        if not turning_on or url is None or theirs is None:
            return  # OpenCode was not set up here, so it sends no Ledger record with this token.
        base, host = mezmo_settings.api_base(url), theirs
        # The key its Ledger sends (ledger.ts savedKey): the service token when no personal one is saved.
        kind, token = mezmo_settings.api_key_kind(host), bare_token(mezmo_settings.api_key(host).value or "")
        if not token:
            return  # Neither saved there, or it can't be read: it sends no Ledger record.
        setup_output.keep_secret(token)
    try:
        path, data = agent_mcp.json_config("opencode")
    except mezmo_settings.SettingsError:
        if agent == "opencode":
            raise
        return  # OpenCode can't read it either, and another agent's setup need not wait for that.
    for options in opencode_kept_options(path, data):
        value = doctor.opencode_value(options.get("MEZMO_GOVERNANCE_TOKEN"))
        if opencode_token_problem(value, path):
            continue  # No token: OpenCode blocks every call. Its own setup refused before this.
        if not same_environment(opencode_url(options, path), host, False):
            continue  # Another host's token: the check would send it to this one.
        named = doctor.opencode_file(value, path)
        found = bare_token(named.read_text(encoding="utf-8") if named else str(value))
        setup_output.keep_secret(found)
        if found == token:
            continue
        # README.md gives an agent its own personal access token, which Mezmo finds the account of another way.
        own = mezmo_settings.PAT if found.startswith("sta_") else mezmo_settings.GOVERNANCE
        try:
            if (kind, own) == (mezmo_settings.PAT, mezmo_settings.GOVERNANCE):
                mezmo_setup.same_account(base, token, mezmo_setup.check_key(found), send)
            elif mezmo_setup.key_account(base, token, kind, send) != \
                    mezmo_setup.key_account(base, mezmo_setup.check_key(found), own, send):
                raise mezmo_setup.SetupError(
                    f"it and the {mezmo_setup.KEY_NAME[kind]} saved for its Ledger are in two accounts")
        except mezmo_setup.SetupError as error:
            raise mezmo_setup.SetupError(
                f"OpenCode's plugin options in {path} send Mezmo Governance their own token: {error}. Remove"
                " MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN from those options, then run setup again") from error


def opencode_split(url: str, host: str, store: Optional[str]) -> Optional[str]:
    """Why setup opencode would move OpenCode's Governance and Ledger to host but leave a part of it in another
    environment, or None. Two parts setup does not move (round 17): the mezmo MCP entry, which it writes only for a
    token in a key file, and plugin options naming a Governance URL, which take over from the saved settings."""
    try:
        path, data = agent_mcp.json_config("opencode")
        entry = agent_mcp.entry_url("opencode")
    except mezmo_settings.SettingsError as error:
        return f"OpenCode's config can't be read: {error}"
    shown = mezmo_settings.shown_url(url)
    if store != mezmo_settings.KEY_FILE and entry is not None and not same_environment(entry, host, True):
        # With the token in the Keychain or keyring setup writes no entry (agent_mcp.opencode_auth), and with no
        # store named it can't tell which it will be: the entry would stay where it is.
        return (f"OpenCode's mezmo MCP entry in {path} connects to {mezmo_settings.shown_url(str(entry))}, and"
                f" setup can't move it to {shown}: it writes that entry only for a token in a key file. Change the"
                f" entry's url to {shown} and its header's variable to {agent_mcp.token_env(url)}, or remove the"
                " entry, then run setup again")
    for options in opencode_kept_options(path, data):
        # As the plugin gets them: {env:NAME} as OpenCode's service has it, which lacks the shell's exports.
        governance = opencode_url(options, path)
        token = doctor.opencode_value(options.get("MEZMO_GOVERNANCE_TOKEN"))
        # Either option set takes over from the saved settings (ledger.ts variablesSet), so the plugin then needs
        # both, and a token file OpenCode can read (sd:14503): else it blocks every call after setup said ok.
        missing = opencode_token_problem(token, path)
        if not option_set(governance) or missing:
            lacks = ("MEZMO_GOVERNANCE_URL, which is unset, a {file:} that can't be read, or names an {env:} variable OpenCode's service lacks"
                     if not option_set(governance) else f"a usable token: {missing}")
            return (f"OpenCode's mezmo-governance plugin entry in {path} sets plugin options that take over from"
                    f" what setup saves, but it lacks {lacks}, so OpenCode would block every call. Remove"
                    " MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN from that entry's options, or set both,"
                    " then run setup again")
        try:
            # The rule the plugin applies on every call (opencode/mezmo-governance/client.ts authorizeUrl).
            doctor.hook.refuse_exposed_token(str(governance).strip(), "")
        except (ValueError, doctor.hook.HookContractError) as error:
            return (f"OpenCode's plugin options in {path} hold a Governance URL OpenCode would refuse on every call:"
                    f" {error if isinstance(error, doctor.hook.HookContractError) else 'it is not a valid URL'}."
                    " Remove MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN from those options, or fix the URL, then"
                    " run setup again")
        if not same_environment(governance, host, False):
            return (f"OpenCode's plugin options in {path} send Mezmo Governance to"
                    f" {mezmo_settings.shown_url(str(governance))}, and they take over from what setup saves for"
                    f" {shown}. Remove MEZMO_GOVERNANCE_URL and MEZMO_GOVERNANCE_TOKEN from those options, or"
                    " run setup for that environment, then run setup again")
    return None


def opencode_url(options: dict, config: Path) -> object:
    """The Governance URL option as OpenCode's plugin gets it: a {file:} as its text, "" when it can't be read."""
    value = doctor.opencode_value(options.get("MEZMO_GOVERNANCE_URL"))
    named = doctor.opencode_file(value, config)
    if named is None:
        return value
    try:
        return named.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return ""


def option_set(value: Any) -> bool:
    """Whether OpenCode's plugin reads VALUE as set (ledger.ts variablesSet): a non-blank string or a number."""
    return (isinstance(value, str) or (isinstance(value, (int, float)) and not isinstance(value, bool))) \
        and str(value).strip() != ""


def opencode_token_problem(token: Any, config: Path) -> Optional[str]:
    """Why the token option gives OpenCode no token, or None: unset, or a {file:} (as OpenCode reads it,
    doctor.opencode_file) that is missing, unreadable or blank. A failed read is no token, never a pass."""
    if not option_set(token):
        return "MEZMO_GOVERNANCE_TOKEN is not set, or names an {env:} variable OpenCode's service lacks"
    named = doctor.opencode_file(token, config)
    if named is None:
        return None
    try:
        text = named.read_text(encoding="utf-8")
    except OSError as error:
        return f"its {{file:}} {named} can't be read ({error.strerror or error})"
    except ValueError:
        return f"its {{file:}} {named} is not UTF-8 text"
    return None if text.strip() else f"its {{file:}} {named} is empty"


def later_refusal(agent: str, url: str, host: str, config: dict, install: Callable[[bool], int],
                  platform: Optional[str]) -> Optional[str]:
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
    store = config.get("key_store") if config.get("key_store") in mezmo_settings.KEY_STORES else None
    if agent == "opencode":
        split = opencode_split(url, host, store)
        if split is not None:
            return split
    if agent == "opencode" and store not in (None, mezmo_settings.KEY_FILE):
        # No OpenCode entry is written for a token outside a key file (agent_mcp.opencode_auth), and a store
        # config.json names never falls back to one (mezmo_setup.store_key). With none named, a keyring that
        # does not answer falls back to a key file, so the entry may be written: it is checked.
        return None
    try:
        agent_mcp.new_text(agent, url, agent_mcp.file_auth(host) if agent == "opencode" else None)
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
    with doctor.plugin_environment(agent):  # As the plugin sees them: OpenCode's service has none of the shell's.
        unset = [name for name in mezmo_agent_ledger.ENV_NAMES if not os.environ.get(name, "").strip()]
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
    if len(unset) == 1:
        # The hook keeps to the variables once either is set, so it would block every call, governance on or off.
        alone = next(name for name in mezmo_agent_ledger.ENV_NAMES if name not in unset)
        print(f"FAIL  {alone} is set and {unset[0]} is not, so {label}'s hook would block every tool call. Unset"
              f" {alone}, here and where {label} starts, or set both, then run setup {agent} again. Nothing was saved.",
              file=sys.stderr)
        return 1
    refusal = later_refusal(agent, url, host, config, install, platform)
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
            check_opencode_account(agent, config, base, host, token, send,
                                   turning_on=config.get("ledger") is False and not ledger_off)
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
    auth, why = (agent_mcp.opencode_auth(host, fresh["key_store"]) if agent == "opencode" else (None, None))
    if mcp is None:
        print(f"note  no Mezmo MCP entry for {label}: {agent_mcp.NO_MCP[agent]}")
    elif why is not None:
        print(f"note  no Mezmo MCP entry for {label}: {why}.")
        print(f"      To add it yourself, start OpenCode with `opencode run --standalone` from a shell where"
              f" {agent_mcp.token_env(url)} is set, and add this under mcp.servers in {agent_mcp.config_path(mcp)}:")
        print(f"      \"mezmo\": {json.dumps(agent_mcp.refreshed(mcp, None, mezmo_settings.shown_url(url)))}")
        for line in agent_mcp.token_lines(host, fresh["key_store"], agent_mcp.token_env(url)):
            print(f"      {line}")
    else:
        try:
            changed = agent_mcp.set_agent_mcp(agent, url, auth)
        except (mezmo_settings.SettingsError, OSError) as error:
            print(f"FAIL  the Mezmo MCP was not set up: {error}", file=sys.stderr)
            code = 1
        else:
            where = agent_mcp.config_path(mcp)
            print(f"ok    {label} {'now connects' if changed else 'already connects'} to the Mezmo MCP at"
                  f" {mezmo_settings.shown_url(url)} ({where})")
            if auth is not None:
                print(f"note  its header reads the token from the key file setup saved, which OpenCode's"
                      f" background service reads too; no {agent_mcp.token_env(url)} is needed")
            for line in ([] if auth is not None else
                         agent_mcp.token_lines(host, fresh["key_store"], agent_mcp.token_env(url))):
                print(f"next: {line}" if line.startswith("Set ") else f"      {line}")
    stale = stale_manual_copy(agent)
    if stale is not None:
        print(f"next: copy {', '.join('pi/' + name for name in PI_FILES)} into {stale} again: the Pi extension"
              " copied there by hand is an older one, which neither records in the Ledger nor reads the saved"
              " settings, and setup does not change a copy made by hand")
    elif agent in TS_PLUGINS:
        print(f"note  {TS_PLUGINS[agent]} records in the Ledger with the saved token and follows the saved"
              " governance setting; a MEZMO_GOVERNANCE_URL or MEZMO_GOVERNANCE_TOKEN set where it starts takes"
              " over, as for the other hooks")
    if url != mezmo_settings.PRODUCTION_MCP_URL:
        print(f"note  the hooks follow {mezmo_settings.shown_url(url)}, saved in {mezmo_settings.config_path()}, also"
              f" where {label} starts with no shell variables; a {mezmo_settings.MCP_URL_ENV} set there takes over")
    return code
