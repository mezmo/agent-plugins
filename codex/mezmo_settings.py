#!/usr/bin/env python3
"""Where the Mezmo plugins send their calls, which key they send, and what is turned on.

One MCP URL decides every destination. The Mezmo API host is derived from it (`mcp.<rest>` becomes
`api.<rest>`), and governance, the ledger, setup's checks and the MCP connection all use that host.
Production is used only when no MCP URL is set at all; a URL whose API host can't be derived is an
error, never a quiet production default.

- Claude Code: the MCP URL is MEZMO_MCP_URL, from Claude Code's settings (a user's or a directory's
  `env`), else production. plugin.json expands the same variable, so the hooks and the MCP server agree.
- Codex: the MCP URL is the `url` of `[mcp_servers.mezmo]` in Codex's config.toml, which setup writes.
  Codex can't expand variables there, so the entry Codex connects to is the one source.

~/.mezmo/config.json, written by setup, says what is on: {"ledger": true, "governance":
{"api.use.dev.mezmo.it": true}, "key_store": "keychain", "keep_output_for": ["mezmo"]}. It never holds a key.
Governance is on or off per Mezmo API host, like the keys: "*" covers every host not named, and an older setup's
"governance": true means on for every host. keep_output_for names the tools
whose output the ledger records: an MCP server's name, or a tool name with shell wildcards. Every other
call is recorded without its output, which is whatever the system returned and can hold anything. Keys are saved per API host and kind (the personal
access token, `pat`, and the governance service token, `governance`; governance sends the one setup
recorded for the host, and with none recorded the service token while it is saved) in the macOS Keychain, the
Linux keyring (secret-tool), or ~/.mezmo/keys/ (0600). A key is only looked up for the host the call
goes to, so a key saved for one environment can't be sent to another.

This file is the same, byte for byte, in the Claude Code plugin (scripts/) and the Codex plugin. A
test checks they still match.
"""

from __future__ import annotations

import fnmatch
import functools
import getpass
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
import unicodedata
import uuid
import warnings
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, NamedTuple, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qs, quote, urlencode, urlsplit, urlunsplit

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

# The one place production is named.
PRODUCTION_MCP_URL = "https://mcp.mezmo.com/mcp"
MCP_URL_ENV = "MEZMO_MCP_URL"
# Claude Code only: the Mezmo account a directory works in, when one environment holds several. Its tokens are
# saved under "<host>#<account>", so a directory naming one never gets another account's, or the host's own.
ACCOUNT_ENV = "MEZMO_ACCOUNT"
ACCOUNT_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
GOVERNANCE_PATH = "/governance/workflow/authorize"
LEDGER_PATH = "/v1/audit/events"

CLAUDE_CODE = "claude-code"
CODEX = "codex"

PAT = "pat"
GOVERNANCE = "governance"
KINDS = (PAT, GOVERNANCE)

# Where in the Mezmo web app each key is made, for every message about a missing one.
PAT_WHERE = "create one in Mezmo under User Preferences > Access Tokens"
GOVERNANCE_WHERE = "create one in Mezmo under Organization > API Keys, for the service account bound to your agent"

# Setup with no personal access token gives the token page; with the signup-link flag, the signup link comes first
# (LOG-25780). It is experimental until the link leads to a signup form (LOG-25777). The link's source
# tag counts trials started from an agent (MEZMOPM-24), in the parameter the web team named (LOG-25777).
SIGNUP_PATH = "/account/signup"
SIGNUP_SOURCE_PARAM = "utm_source"
SIGNUP_SOURCES = {CLAUDE_CODE: "claude-code-plugin", CODEX: "codex-plugin"}

KEYCHAIN_SERVICE = "mezmo"
KEYCHAIN = "keychain"
SECRET_TOOL = "secret-tool"
KEY_FILE = "file"
KEY_STORES = (KEYCHAIN, SECRET_TOOL, KEY_FILE)
STORE_SECONDS = 5.0

CODEX_MCP_TABLE = re.compile(r"""^\s*\[\s*mcp_servers\s*\.\s*(?:mezmo|"mezmo"|'mezmo')\s*\]\s*(?:#.*)?$""")
TOML_TABLE = re.compile(r"^\s*\[")
TOML_URL = re.compile(r"""^\s*url\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')\s*(?:#.*)?$""")
# Another form of the mezmo server's entry: a dotted key, or a quoted table name. Not mezmo-dev.
CODEX_MCP_DOTTED = re.compile(r"""\bmcp_servers\s*\.\s*["']?mezmo["']?\s*[\].=]""")
# `mezmo = ...` inside [mcp_servers]: an inline table.
CODEX_MCP_INLINE = re.compile(r"""^\s*["']?mezmo["']?\s*=""")
CODEX_SERVERS_TABLE = re.compile(r"""^\s*\[\s*mcp_servers\s*\]""")


class SettingsError(ValueError):
    """A setting that can't be used. Its message says how to fix it and never holds a key."""


class Setting(NamedTuple):
    value: Optional[str]
    # Where the value came from, for status and setup: "env MEZMO_MCP_URL", a file, "default", a store, or "".
    source: str


def warn(message: str) -> None:
    try:
        print(f"Mezmo: {message}", file=sys.stderr)
    except OSError:
        pass


# --- what is on ----------------------------------------------------------------------------------


def settings_dir() -> Path:
    return Path.home() / ".mezmo"


def config_path() -> Path:
    return settings_dir() / "config.json"


def no_duplicate_keys(pairs: list) -> dict:
    """A JSON object, refused when it names a key twice: json.loads keeps only the last, and a rewrite would drop
    the others (two agent_mcp_urls objects would lose one's agents)."""
    data: dict = {}
    for key, value in pairs:
        if key in data:
            raise ValueError(f"the key {json.dumps(key)} appears twice")
        data[key] = value
    return data


def read_config() -> Optional[dict]:
    """config.json as a dict; None when it is missing (never set up). An unreadable one, or one naming a key twice,
    warns and reads as {"unreadable": True}: set up, ledger off, governance on, so governance fails closed."""
    path = config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicate_keys)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as error:
        warn(f"ignoring {path}: {error}")
        return {"unreadable": True}
    if not isinstance(data, dict):
        warn(f"ignoring {path}: not a JSON object")
        return {"unreadable": True}
    return data


# The Mezmo MCP server's tools: their output is Mezmo's own data.
DEFAULT_KEEP_OUTPUT_FOR = ("mezmo",)


def keep_output_for(config: Optional[dict] = None) -> tuple:
    """The tools whose output the ledger records, as setup saved them in config (by default config.json's), else the
    Mezmo MCP server's."""
    saved = ((read_config() if config is None else config) or {}).get("keep_output_for")
    if _valid_keep_output_for(saved):
        return tuple(dict.fromkeys(entry.strip() for entry in saved if entry.strip()))
    return DEFAULT_KEEP_OUTPUT_FOR


def _valid_keep_output_for(saved: object) -> bool:
    return isinstance(saved, list) and all(isinstance(entry, str) for entry in saved)


def keeps_output(namespace: str, name: str, tool_name: str = "", builtin: bool = False,
                 config: Optional[dict] = None) -> bool:
    """Whether the ledger records this call's output, as config (by default config.json's) has it: its MCP server or
    its full tool name is listed, or for one of the agent's own tools (builtin), its name. A bare name never matches
    an MCP tool, so the default "mezmo" never covers a tool named mezmo on another server."""
    for entry in keep_output_for(config):
        # Names match exactly, as the agent sends them: "Bash" never covers an MCP server named bash. Only the
        # Mezmo server's own name is taken in any case, as people type it.
        server = entry == namespace or entry.lower() == namespace == DEFAULT_KEEP_OUTPUT_FOR[0]
        if (builtin and fnmatch.fnmatchcase(name, entry)) or (not builtin and server) \
                or (tool_name and fnmatch.fnmatchcase(tool_name, entry)):
            return True
    return False


KEEP_OUTPUT_WARNING = (
    "the ledger now records the output of tools outside Mezmo's own MCP server. Whatever they print, secrets "
    "and customer data included, is stored in the ledger: making sure that is acceptable is your responsibility."
)


def parse_keep_output_for(text: str) -> Optional[list]:
    """Setup's comma-separated list to save; None for 'default', which drops the saved list."""
    if text.strip().lower() == "default":
        return None
    return list(dict.fromkeys(entry.strip() for entry in text.split(",") if entry.strip()))


def with_keep_output_for(config: dict, text: Optional[str]) -> dict:
    """config with setup's --keep-output-for applied, as both setups save it and both previews show it: None leaves
    it as it is, 'default' drops the saved list."""
    if text is None:
        return dict(config)
    listed = parse_keep_output_for(text)
    rest = {name: value for name, value in config.items() if name != "keep_output_for"}
    return rest if listed is None else {**rest, "keep_output_for": listed}


def keeps_outside_default() -> bool:
    return any(entry.lower() not in DEFAULT_KEEP_OUTPUT_FOR for entry in keep_output_for())


# The full names the Mezmo MCP server's tools have in each plugin's calls, before the tool's own name.
MEZMO_TOOL_PREFIXES = (("Claude Code", "mcp__plugin_mezmo_mezmo__"), ("Codex", "mcp__mezmo__"))
# No tool has this name: only an entry for every tool of a server matches it.
ANY_TOOL = "\u00b7"


def _could_match(prefix: str, entry: str) -> bool:
    """Whether the pattern entry can match a name that starts with prefix: some part of entry, from its start, takes
    prefix up. The plugin doesn't know every Mezmo tool, so one entry can match is never shown as not kept."""
    return any(fnmatch.fnmatchcase(prefix, entry[:end]) for end in range(len(entry) + 1))


def _mezmo_output_kept(config: dict) -> str:
    """What keeps_output does for the Mezmo MCP server's tools, in words; "" when it keeps them all."""
    kept = {}
    for client, prefix in MEZMO_TOOL_PREFIXES:
        every = keeps_output(DEFAULT_KEEP_OUTPUT_FOR[0], ANY_TOOL, prefix + ANY_TOOL, config=config)
        some = any(_could_match(prefix, entry) for entry in keep_output_for(config))
        kept[client] = "all" if every else "only those that match" if some else "none"
    if set(kept.values()) == {"all"}:
        return ""
    if set(kept.values()) == {"none"}:
        return "; not the Mezmo MCP server's"
    return "; of the Mezmo MCP server's tools, " + ", ".join(f"{client} keeps {what}" for client, what in kept.items())


def keep_output_line(config: Optional[dict] = None) -> str:
    """The output kept, in words, as config (by default config.json's) has it."""
    config = (read_config() if config is None else config) or {}
    saved = config.get("keep_output_for")
    ignored = "" if saved is None or _valid_keep_output_for(saved) else (
        f" (keep_output_for in {config_path()} is not a list of names, so it is ignored)")
    listed = keep_output_for(config)
    if not listed:
        return "Output kept for: no tool, not even the Mezmo MCP server's (every call is recorded without its output)"
    default = " (the default)" if listed == DEFAULT_KEEP_OUTPUT_FOR else ""
    return (f"Output kept for: {', '.join(listed)}{default}{_mezmo_output_kept(config)}{ignored}; every other call is"
            " recorded without its output")


def ledger_enabled() -> bool:
    config = read_config()
    return config is not None and not config.get("unreadable") and config.get("ledger", True) is not False


def governance_host(host: str) -> str:
    """The key a host's governance switch is saved under: lowercase, without https's default port. A key scope
    keeps its account ("<host>#<account>")."""
    host, mark, account = host.strip().lower().partition("#")
    host = host[:-len(":443")] if host.endswith(":443") else host
    return host + mark + account


def governance_hosts(config: Optional[dict]) -> Dict[str, bool]:
    """config.json's governance switches by API host. An older setup's true or false covers every host ("*")."""
    value = (config or {}).get("governance")
    if isinstance(value, bool):
        return {"*": value}
    if isinstance(value, dict):
        return {(name if name == "*" else governance_host(str(name))): on
                for name, on in value.items() if isinstance(on, bool)}
    return {}


def governance_decided(config: Optional[dict], host: str) -> Optional[bool]:
    """This host's own switch, else "*", else None: not decided. An account has its own switch, like its tokens: its
    governance token belongs to its service account, so turning governance on for one never blocks another."""
    hosts = governance_hosts(config)
    return hosts.get(governance_host(host), hosts.get("*"))


def governance_on_for(host: Optional[str]) -> bool:
    """Whether governance is on for this API host: its own switch, else "*", else off, so turning it on for one
    environment or account changes no other. Fails closed: an unreadable config.json is
    on, and so is an MCP URL with no Mezmo API (host None) while governance is on for any host, since it can't
    name its environment."""
    config = read_config()
    if config is None:
        return False
    if config.get("unreadable"):
        return True
    if host is None:
        return any(governance_hosts(config).values())
    return governance_decided(config, host) is True


def check_account(name: Optional[str]) -> Optional[str]:
    """NAME as an account name (lowercase), or None for none. Raises SettingsError for one that can't be one."""
    given = (name or "").strip()
    name = given.lower()
    if not name:
        return None
    if not ACCOUNT_NAME.match(name):
        raise SettingsError(f"{given!r} isn't a Mezmo account name: use letters, digits, '.', '_' or '-', at most 64")
    return name


def account_name(client: str) -> Optional[str]:
    """The account this client's directory names (MEZMO_ACCOUNT, Claude Code only), or None."""
    return check_account(os.environ.get(ACCOUNT_ENV)) if client == CLAUDE_CODE else None


def key_scope(host: str, account: Optional[str] = None) -> str:
    """What keys and governance switches are saved under: the API host, and the account when one is named."""
    return f"{host}#{account}" if account else host


def scope_label(scope: str) -> str:
    """A key scope for people: "api.mezmo.com, account int"."""
    host, _, account = scope.partition("#")
    return f"{host}, account {account}" if account else host


def client_scope(client: str) -> str:
    """The key scope this client's calls use. Raises SettingsError for a bad MCP URL or account name."""
    return key_scope(api_host(mcp_url(client).value or ""), account_name(client))


def client_api_host(client: str) -> Optional[str]:
    """The key scope (API host, and account) this client's MCP URL leads to, or None when it can't be read."""
    try:
        return client_scope(client)
    except SettingsError:
        return None


def governance_enabled(client: str) -> bool:
    """Whether governance is on for the environment this client's MCP URL leads to."""
    return governance_on_for(client_api_host(client))


def with_governance(config: dict, host: Optional[str], on: bool) -> dict:
    """config with governance turned on or off for host only; with host None, off for every host."""
    hosts = governance_hosts(config)
    if host is None:
        hosts = {name: False for name in hosts} or {"*": False}
    else:
        hosts[governance_host(host)] = on
    return {**config, "governance": hosts}


def governance_elsewhere(config: Optional[dict], host: str) -> List[str]:
    """The other hosts governance is on for, for status."""
    hosts = governance_hosts(config)
    own = (governance_host(host), "*")
    names = sorted(scope_label(name) for name, on in hosts.items() if on and name not in own)
    return (["every environment not named (an older setup's switch)"] if hosts.get("*") else []) + names


def token_account(config: Optional[dict], scope: str) -> Optional[Tuple[str, str]]:
    """(account id, company) of the personal access token saved for this scope, as setup recorded it, else None."""
    accounts = (config or {}).get("accounts")
    found = accounts.get(governance_host(scope)) if isinstance(accounts, dict) else None
    if not isinstance(found, dict) or not isinstance(found.get("account"), str):
        return None
    return found["account"], company_name(found.get("company"))


def has_accounts(config: Optional[dict], host: str) -> bool:
    """Whether a token is saved for a named account on this API host."""
    accounts = (config or {}).get("accounts")
    prefix = governance_host(host) + "#"
    return isinstance(accounts, dict) and any(str(scope).startswith(prefix) for scope in accounts)


# config.json's list of hosts whose governance runs on the personal access token. Setup keeps it in step with
# CREDENTIAL, so a plugin of 0.12.x, which reads and changes only this list, sends the same key; read alone, it
# records a personal access token choice. A list that disagrees with CREDENTIAL is that plugin's later change.
ON_PAT = "governance_on_personal_access_token"
# config.json's governance credential by API host: PAT or GOVERNANCE, the key kind setup recorded for it.
CREDENTIAL = "governance_credential"


def governance_on_pat(config: Optional[dict], host: str) -> bool:
    """Whether setup moved host's governance to the personal access token."""
    hosts = (config or {}).get(ON_PAT)
    return isinstance(hosts, list) and governance_host(host) in {governance_host(str(name)) for name in hosts}


def with_governance_on_pat(config: dict, host: str, on_pat: bool = True) -> dict:
    """config with host's governance on the personal access token, or, with on_pat False, on a service token again."""
    hosts = [name for name in (config.get(ON_PAT) if isinstance(config.get(ON_PAT), list) else [])
             if isinstance(name, str) and governance_host(name) != governance_host(host)]
    hosts += [governance_host(host)] if on_pat else []
    if not hosts:
        return {name: value for name, value in config.items() if name != ON_PAT}
    return {**config, ON_PAT: sorted(hosts)}


def governance_credential(config: Optional[dict], host: str) -> Optional[str]:
    """The key kind, PAT or GOVERNANCE, setup recorded for host's governance; None when it recorded none. A 0.12.x
    plugin sharing config.json changes only ON_PAT, so its change wins over CREDENTIAL: a host it added reads as PAT,
    and one it took out, though CREDENTIAL says PAT, as none, so both plugins send a saved service token."""
    if governance_on_pat(config, host):
        return PAT
    chosen = (config or {}).get(CREDENTIAL)
    for name, kind in (chosen.items() if isinstance(chosen, dict) else ()):
        if isinstance(name, str) and governance_host(name) == governance_host(host) and kind == GOVERNANCE:
            return GOVERNANCE
    return None


def with_governance_credential(config: dict, host: str, kind: str) -> dict:
    """config with kind, PAT or GOVERNANCE, recorded as host's governance credential, and ON_PAT in step."""
    chosen = config.get(CREDENTIAL) if isinstance(config.get(CREDENTIAL), dict) else {}
    others = {name: value for name, value in chosen.items()
              if isinstance(name, str) and governance_host(name) != governance_host(host)}
    return {**with_governance_on_pat(config, host, kind == PAT),
            CREDENTIAL: dict(sorted({**others, governance_host(host): kind}.items()))}


def with_governance_decided(config: dict, host: str) -> dict:
    """config with governance recorded off for host, unless something already decides it."""
    return config if governance_decided(config, host) is not None else with_governance(config, host, False)


def other_agents(config: Optional[dict]) -> list:
    """The agents `setup <agent>` set up from this config.json (tools/mezmo_agent_ledger.py RECORDED_URLS). Their
    hooks block every tool call once it is gone."""
    urls = (config or {}).get("agent_mcp_urls")
    return sorted(urls) if isinstance(urls, dict) else []


def removal_problem(config: Optional[dict]) -> Optional[str]:
    """Why config.json can't be deleted yet, or None."""
    if (config or {}).get("unreadable"):
        return (f"{config_path()} can't be read, and it names the key store and the agents set up from it."
                " Fix the file, then run this again. Nothing was removed")
    agents = other_agents(config)
    if not agents:
        return None
    return (f"other agents are set up from {config_path()} and block every tool call without it: {', '.join(agents)}."
            f" In your agent-plugins checkout, run `./mezmo-governance uninstall {' '.join(agents)}` first."
            " Nothing was removed")


def write_config(data: dict) -> None:
    private_dir()
    write_private(config_path(), json.dumps(data, indent=2, sort_keys=True) + "\n")


def private_dir() -> Path:
    folder = settings_dir()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(folder, 0o700)
    return folder


def write_private(path: Path, text: str) -> None:
    """Write text to a new 0600 file, then move it over path, so no reader sees a partial or looser file."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


# --- an ended trial ------------------------------------------------------------------------------
#
# An expired trial's account is deactivated: Governance answers its token 401 EACCOUNT
# (auth-provider-service lib/tokens/verify.js), or 402 EPAYMENTREQUIRED for a free plan (that file, and
# ai-governance-service lib/http/plugins/block-free-account-access.js). The hooks then turn governance
# off for that API host, so later calls run, and say why once. A rejected token (401 EAUTH) still blocks.

# Where someone whose trial or account ended continues with Mezmo. Not settled (LOG-25761): the web app's billing page,
# which the web app opens for the account in use when the path names none.
CONTINUE_WITH_MEZMO_URL = "https://app.mezmo.com/manage/billing"
CONFIG_LOCK_SECONDS = 5.0


class AccountEnded(Exception):
    """Governance answered that the account behind the token ended. Its text says only what Mezmo
    returned: the hook says why once it has turned governance off."""

    def __init__(self, status: int, code: str, host: str) -> None:
        super().__init__(f"Mezmo Governance returned HTTP {status}{' ' + code if code else ''}")
        self.status, self.code, self.host = status, code, host


# The only answers that turn governance off: Mezmo's own JSON code with its status. The gateway passes
# auth-provider-service's body on unchanged. Anything else, such as a proxy's HTML 402, which the hooks read as
# {}, keeps blocking.
ENDED_ACCOUNT_ANSWERS = frozenset({(401, "EACCOUNT"), (402, "EPAYMENTREQUIRED")})


def account_ended(status: int, body: object) -> bool:
    """401 EACCOUNT or 402 EPAYMENTREQUIRED, the code read from the JSON body."""
    code = body.get("code") if isinstance(body, dict) else None
    return isinstance(code, str) and (status, code) in ENDED_ACCOUNT_ANSWERS


def watching_for_ended_account(http: Callable[..., Tuple[int, dict]]) -> Callable[..., Tuple[int, dict]]:
    """http(method, url, payload, timeout), raising AccountEnded, with the host the request went to, on such
    an answer."""

    def watched(method: str, url: str, payload: object, timeout: float) -> Tuple[int, dict]:
        status, body = http(method, url, payload, timeout)
        if account_ended(status, body):
            code = body.get("code") if isinstance(body, dict) else None
            shown = code if isinstance(code, str) and re.fullmatch(r"[A-Z]{1,40}", code) else ""
            raise AccountEnded(status, shown, urlsplit(url).netloc)
        return status, body

    return watched


def ended_account_headline(ended: AccountEnded) -> str:
    """Why Mezmo refused. A 402 is the plan; EACCOUNT also answers an inactive enterprise, so it names a trial only
    as an example."""
    if ended.status == 402:
        return "Your Mezmo trial has ended"
    return "Your Mezmo account is no longer active (for example, its trial ended)"


def trial_ended_message(ended: AccountEnded) -> str:
    """What the hook that turned governance off says, once."""
    return (f"{ended_account_headline(ended)}: {ended}. Mezmo Governance is now off for {ended.host}, so this call"
            f" did not run and later calls run without it: run this one again. Continue with Mezmo:"
            f" {CONTINUE_WITH_MEZMO_URL}")


def turned_off_meanwhile_message(ended: AccountEnded) -> str:
    """What a hook says when another turned governance off while it waited: the call still did not run."""
    return (f"Mezmo Governance was turned off for {ended.host} while this call waited for it ({ended}), so this"
            " call did not run: run it again")


@contextmanager
def _config_lock() -> Iterator[None]:
    """Hold ~/.mezmo/config.json.lock, so hooks running at once read and write config.json in turn. Raises
    OSError after CONFIG_LOCK_SECONDS. No fcntl (Windows): no lock."""
    private_dir()
    with open(settings_dir() / "config.json.lock", "a") as lock:
        try:
            import fcntl
        except ImportError:  # pragma: no cover
            yield
            return
        give_up = time.monotonic() + CONFIG_LOCK_SECONDS
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= give_up:
                    raise OSError(f"{lock.name} is held elsewhere") from None
                time.sleep(0.01)
        yield


def end_governance(host: str) -> bool:
    """Turn governance off for host only, after its account ended. True when this call turned it off; False
    when it was off already, such as by another hook just before, so only one hook says why. Raises OSError
    when config.json can't be read or saved: governance then stays on."""
    with _config_lock():
        config = read_config()
        if config is not None and config.get("unreadable"):
            raise OSError(f"{config_path()} can't be read")
        if governance_decided(config, host) is not True:
            return False
        write_config(with_governance(config or {}, host, False))
        return True


# --- where calls go ------------------------------------------------------------------------------


def codex_config_path() -> Path:
    home = os.environ.get("CODEX_HOME", "").strip()
    return (Path(home).expanduser() if home else Path.home() / ".codex") / "config.toml"


# Codex (0.174 and later) hands the MCP header helper only the variables its [mcp_servers.mezmo] entry grants, and
# only while that entry's url is the one in effect: a project .codex/config.toml, a profile or -c that sets another
# url takes the grant away. Setup grants this one and sets it in Codex's own .env, so the helper sees it only when
# Codex connects to the URL setup saved. (A layer that sets its own helper command runs as the user: not in scope.)
CODEX_HELPER_GRANT = "MEZMO_CODEX_HELPER"


def codex_env_path() -> Path:
    """Codex's .env, which it loads into its own environment at startup; a project can't supply one."""
    return codex_config_path().parent / ".env"


def codex_mcp_url() -> Optional[str]:
    """The url of the mezmo server in Codex's config.toml, or None when it has none. Raises SettingsError
    when the file or the entry can't be read, so a hook never falls back to production instead."""
    path = codex_config_path()
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as error:
        raise SettingsError(f"can't read {path}: {error}") from error
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            raise SettingsError(f"can't read {path}: {error}") from error
        servers = data.get("mcp_servers")
        server = servers.get("mezmo") if isinstance(servers, dict) else None
        if server is None:
            return None
        url = server.get("url") if isinstance(server, dict) else None
        if not isinstance(url, str) or not url.strip():
            raise SettingsError(f"the mezmo MCP server in {path} has no url; run Mezmo setup again")
        return url
    return _scan_codex_mcp_url(text, path)


def _scan_codex_mcp_url(text: str, path: Path) -> Optional[str]:
    """codex_mcp_url without tomllib: the [mcp_servers.mezmo] table setup writes. Another form of that entry
    raises, as it can't be read here."""
    inside = in_servers = other = False
    found: Optional[str] = None
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if CODEX_MCP_TABLE.match(line):
            inside, in_servers = True, False
            continue
        if TOML_TABLE.match(line):
            inside, in_servers = False, bool(CODEX_SERVERS_TABLE.match(line))
            other = other or bool(CODEX_MCP_DOTTED.search(line) and not line.strip().startswith("[mcp_servers.mezmo."))
            continue
        if CODEX_MCP_DOTTED.search(line) or (in_servers and CODEX_MCP_INLINE.match(line)):
            other = True
        match = TOML_URL.match(line) if inside else None
        if match and found is None:
            quoted = match.group(1)
            try:
                found = json.loads(quoted) if quoted.startswith('"') else quoted[1:-1]
            except ValueError as error:
                raise SettingsError(f"can't read the mezmo MCP server's url in {path}: {error}") from error
    if found is not None and found.strip():
        return found
    if found is not None or other or re.search(r"(?m)^\s*\[\s*mcp_servers\s*\.\s*(?:mezmo|\"mezmo\"|'mezmo')\s*\]", text):
        raise SettingsError(f"can't read the mezmo MCP server's url in {path}; run Mezmo setup again")
    return None


def mcp_url(client: str) -> Setting:
    """The MCP URL in effect for this plugin, and where it came from."""
    if client == CODEX:
        configured = (codex_mcp_url() or "").strip()
        return Setting(configured, str(codex_config_path())) if configured else Setting(PRODUCTION_MCP_URL, "default")
    configured = os.environ.get(MCP_URL_ENV, "").strip()
    return Setting(configured, f"env {MCP_URL_ENV}") if configured else Setting(PRODUCTION_MCP_URL, "default")


def is_loopback(host: Optional[str]) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def shown_url(url: str) -> str:
    """url for a message: scheme://host[:port]/path, never a user name, password, query or fragment. With no host,
    as when a slash is missing (https:/user:key@host), the path may hold them, so none of it is shown."""
    try:
        parts = urlsplit(url.strip())
        if parts.netloc:
            return urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path, "", ""))
    except ValueError:
        pass
    return "(a URL that can't be read)"


def api_base(url: str) -> str:
    """The Mezmo API base for an MCP URL: https://mcp.<rest>/... becomes https://api.<rest>.

    A server on this machine (localhost, 127.0.0.1, ::1) serves both, so it is its own API base.
    Raises SettingsError for anything else: there is no production fallback.
    """
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
        port = parts.port
    except ValueError as error:
        raise SettingsError("the Mezmo MCP URL isn't a URL") from error
    if parts.username or parts.password:
        raise SettingsError("the Mezmo MCP URL must not hold a user name or password")
    if not host:
        raise SettingsError(f"the Mezmo MCP URL {shown_url(url)!r} has no host")
    if port == 0:
        raise SettingsError(f"the Mezmo MCP URL {shown_url(url)!r} has port 0")
    suffix = f":{port}" if port is not None else ""
    if is_loopback(host):
        if parts.scheme not in ("http", "https"):
            raise SettingsError(f"the Mezmo MCP URL {shown_url(url)!r} must use https://")
        return urlunsplit((parts.scheme, (f"[{host}]" if ":" in host else host) + suffix, "", "", ""))
    if parts.scheme != "https":
        raise SettingsError(f"the Mezmo MCP URL {shown_url(url)!r} must use https://")
    labels = host.lower().split(".")
    if len(labels) < 3 or labels[0] != "mcp" or "" in labels:
        raise SettingsError(
            f"can't tell the Mezmo API from the MCP URL {shown_url(url)!r}: its host must start with mcp., "
            "such as https://mcp.mezmo.com/mcp"
        )
    return urlunsplit(("https", ".".join(["api", *labels[1:]]) + suffix, "", "", ""))


def app_base(url: str) -> str:
    """The Mezmo web app origin for an MCP URL: the API base with api. made app.; a server on this machine serves
    all three. Raises SettingsError as api_base does."""
    base = urlsplit(api_base(url))
    if is_loopback(base.hostname or ""):
        return urlunsplit((base.scheme, base.netloc, "", "", ""))
    return urlunsplit((base.scheme, "app." + base.netloc[len("api."):], "", "", ""))


def signup_url(agent: str, url: str) -> str:
    """The web app's signup page for an MCP URL, tagged with the agent the trial starts from."""
    return app_base(url) + SIGNUP_PATH + "?" + urlencode({SIGNUP_SOURCE_PARAM: SIGNUP_SOURCES[agent]})


def no_token_steps(agent: str, url: str, back: str) -> List[str]:
    """What setup says when no token of either kind is saved: the token page, then back to setup ("back" says how).
    While MEZMO_EXPERIMENTAL names signup-link, the signup link comes first, for a person with no Mezmo account;
    not for an MCP URL with no web app beside it. Never raises: a misspelt flag is named in a line of its own."""
    token_page = [f"C{PAT_WHERE[1:]}, then {back}."]
    try:
        if not experimental("signup-link"):
            return token_page
    except SettingsError as error:
        return [*token_page, f"{error}."]
    try:
        app, signup = app_base(url), signup_url(agent, url)
    except SettingsError:
        return token_page
    return [
        f"[experimental: signup-link] No Mezmo account yet? Sign up first: {signup}",
        f"Then sign in at {app} and create a personal access token under User Preferences > Access Tokens.",
        f"Come back with the token: {back}.",
    ]


def api_host(url: str) -> str:
    """The API host, with its port if any, that keys are saved under."""
    return urlsplit(api_base(url)).netloc


def governance_url(client: str) -> str:
    return api_base(mcp_url(client).value or "") + GOVERNANCE_PATH


def ledger_url(client: str) -> str:
    return api_base(mcp_url(client).value or "") + LEDGER_PATH


# --- keys ----------------------------------------------------------------------------------------


def keychain_account(kind: str, host: str) -> str:
    return f"{host} {kind}"


def key_location(store: str, kind: str, host: str) -> str:
    """Where write_key puts a key in store, for the setup preview: a file's path, else the store's entry."""
    if store == KEY_FILE:
        return str(key_path(kind, host))
    where = "the macOS Keychain" if store == KEYCHAIN else "the desktop keyring (secret-tool)"
    return f"{where}, service {KEYCHAIN_SERVICE!r}, account {keychain_account(kind, host)!r}"


def planned_key_locations(recorded: Optional[str], best: str, kind: str, host: str) -> List[str]:
    """Where saving a key puts it, for the preview, as both setups save it: the store config.json names (recorded),
    else the best one this machine has and, if that one refuses the key, the private file they fall back to."""
    store = recorded or best
    found = [key_location(store, kind, host)]
    if not recorded and store != KEY_FILE:
        found.append(key_location(KEY_FILE, kind, host))
    return found


def switched_off(scope: Optional[str], governance: bool, ledger: bool) -> str:
    """What a run that only turns switches off writes, in words, for both previews. scope None: the MCP URL leads to
    no Mezmo environment, so governance goes off for every one (with_governance)."""
    turned = [f"Mezmo Governance off for {scope_label(scope) if scope else 'every environment'}"] if governance else []
    return " and ".join(turned + (["the ledger off"] if ledger else []))


# In a preview, for the account only saving the token finds: the token's own.
TOKENS_ACCOUNT = "<its own account>"


def credential_line(config: Optional[dict], scope: Optional[str], named: Optional[str]) -> str:
    """Which key governance sends for scope once setup turns it on, and how setup checks it, for the previews: the
    kind named (--governance-credential), else the one recorded, else as governance_key chooses. It reads no key, so
    it states the rule: a key may be saved after the preview, and Codex's sandbox can't see the Keychain."""
    names = {PAT: "personal access token", GOVERNANCE: "governance service token"}
    checks = {PAT: "registers an agent named for this plugin, your user and this machine, or reuses the token's, and sends it"
                   " one test call",
              GOVERNANCE: "checks it with a status lookup, which records nothing, and registers no agent"}
    kind = named or governance_credential(config, scope or "")
    if named:
        return (f"It sends the {names[named]}, as you chose. Setup {checks[named]}. If that token is missing or fails"
                " its check, setup stops rather than send the other token.")
    old_server = " On a Mezmo server too old for that agent, a saved service token runs governance instead."
    refused = (" If Mezmo refuses a saved service token (HTTP 401 or 403), setup with governance on moves to a saved"
               " personal access token.")
    if kind:
        return (f"It sends the {names[kind]}, as setup recorded. Setup {checks[kind]}."
                f"{old_server if kind == PAT else refused} If it is no longer saved, setup stops until you save it"
                " again or choose the other with --governance-credential.")
    unknown = (scope or "").endswith(f"#{TOKENS_ACCOUNT}")
    return (("It sends the token setup recorded for the token's own account, if any; else the" if unknown
             else "It sends the") + " governance service token if one is saved or given, else the personal access token."
            f" For a service token, setup {checks[GOVERNANCE]}.{refused} For a personal access token, setup"
            f" {checks[PAT]}.{old_server}")


def governance_line(api: Optional[str], governed: str, config: Optional[dict], asked: Optional[bool],
                    scope: Optional[str], switches_only: bool = False, accounts_on: Sequence[str] = (),
                    named: Optional[str] = None) -> str:
    """What governance sends once setup is done: as asked, else as config saves it for scope, as the hooks read it
    (governance_on_for). accounts_on: for a token whose account isn't known yet, the accounts it is saved on for.
    named: the key kind --governance-credential names."""
    if asked is False:
        where = scope_label(scope) if scope else "every environment"
        return f"Governance is off for {where}, as you asked: no call there goes to Mezmo Governance."
    on = governance_decided(config, scope) is True if scope else any(governance_hosts(config).values())
    if on and not asked and api is None:
        return (f"Governance stays on, as saved, and blocks {governed}: the MCP URL leads to no Mezmo environment"
                " to ask.")
    calls = f"{governed}, with its arguments, goes to Mezmo Governance{f' at {api}' if api else ''} before it runs."
    # A run that only turns a switch off checks no key.
    credential = "" if switches_only else f" {credential_line(config, scope, named)}"
    if on and not asked:
        return f"Governance stays on, as saved, unless you turn it off: {calls}{credential}"
    when = "Governance, which you turn on" if asked else "Governance, only if you turn it on"
    if accounts_on and not asked:
        when = (f"Governance stays on, as saved, if the token is for {' or '.join(map(scope_label, accounts_on))};"
                " for any other account, only if you turn it on")
    return f"{when}: {calls}{credential}"


def privacy_summary(api: Optional[str], governed: str, config: Optional[dict], governance: Optional[bool],
                    scope: Optional[str], switches_only: bool = False, accounts_on: Sequence[str] = (),
                    named: Optional[str] = None) -> List[str]:
    """What Mezmo records once setup is done, for the preview both setups print before any write (sd:13381).
    api: None when the MCP URL leads to no Mezmo environment. governed: the calls governance checks, in words.
    config: config.json as setup will leave it, for the output kept and the saved governance. governance: as the
    person asked, None when not asked. scope: the key scope governance is for, None as api. switches_only: a run that
    only turns switches off, which asks Mezmo nothing. named: as governance_line. Plain words, never a key."""
    return [
        "What Mezmo records:",
        ("  The ledger, while it is on: every tool call, with its arguments, as the person the token belongs"
         f" to or, with a service token alone, its service account, sent to {api}{LEDGER_PATH}." if api
         else "  The ledger: nothing, while the MCP URL leads to no Mezmo environment."),
        f"  {keep_output_line(config)}.",
        "  In an investigation you join, what the agent writes between its calls too, in its own words, as the"
        " investigation's steps.",
        f"  {governance_line(api, governed, config, governance, scope, switches_only, accounts_on, named)}",
        ("  Turning a switch off sends nothing to Mezmo." if switches_only
         else "  Checking a token for the ledger sends an empty batch, so nothing is recorded there."),
    ]


def keychain_command(action: str, kind: str, host: str) -> list:
    return ["security", action, "-s", KEYCHAIN_SERVICE, "-a", keychain_account(kind, host)]


def secret_tool_attributes(kind: str, host: str) -> list:
    return ["service", KEYCHAIN_SERVICE, "account", keychain_account(kind, host)]


def key_path(kind: str, host: str) -> Path:
    # A port's colon stays out of the file name.
    return settings_dir() / "keys" / f"{host.replace(':', '_')}.{kind}"


def key_store() -> Optional[str]:
    store = (read_config() or {}).get("key_store")
    return store if store in KEY_STORES else None


def read_key(store: str, kind: str, host: str) -> Optional[str]:
    """The key in the store, or None when it holds none. Raises when the store can't be read."""
    if store == KEYCHAIN:
        result = subprocess.run(
            keychain_command("find-generic-password", kind, host) + ["-w"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=STORE_SECONDS, check=False,
        )
        # 44: the item is not there.
        if result.returncode == 44:
            return None
        if result.returncode != 0:
            raise OSError(f"security exited {result.returncode}")
        return result.stdout.rstrip("\n").strip() or None
    if store == SECRET_TOOL:
        result = subprocess.run(
            ["secret-tool", "lookup", *secret_tool_attributes(kind, host)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=STORE_SECONDS, check=False,
        )
        if result.returncode != 0:
            # secret-tool exits 1 both for "not found" and for a locked or missing keyring.
            return None
        return result.stdout.rstrip("\n").strip() or None
    return read_key_file(key_path(kind, host))


def read_key_file(path: Path) -> Optional[str]:
    """The key file's text. Refuses a symlink, a file others may read or write, or one another user owns."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(f"{path} is a symlink; delete it and run Mezmo setup again")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{path} is not a regular file")
    if os.name != "nt":
        if info.st_mode & 0o077:
            raise ValueError(f"{path} has mode {stat.S_IMODE(info.st_mode):o}; run chmod 600 on it")
        if info.st_uid != os.getuid():
            raise ValueError(f"{path} belongs to another user")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), encoding="utf-8") as handle:
        return handle.read().strip() or None


# Why the last read of a key found none, by (kind, host, settings folder): for the messages that say
# how to fix it.
KEY_PROBLEMS: Dict[Tuple[str, str, str], str] = {}


# Keyed by the folder too, so a test that moves HOME never sees another test's key.
@functools.lru_cache(maxsize=None)
def _cached_key(store: str, kind: str, host: str, folder: str) -> Optional[str]:
    KEY_PROBLEMS.pop((kind, host, folder), None)
    try:
        return read_key(store, kind, host)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        KEY_PROBLEMS[(kind, host, folder)] = f"the {store} store couldn't be read: {error}"
        warn(f"could not read the Mezmo {kind} key for {host} from the {store} store, so there is none: {error}")
        return None


def saved_key(kind: str, host: str) -> Setting:
    """The key of this kind saved for this API host, and the store it came from."""
    store = key_store()
    if store is None:
        return Setting(None, "")
    return Setting(_cached_key(store, kind, host, str(settings_dir())), store)


def missing_key_reason(kind: str, host: str) -> str:
    """Why no key of this kind is found for host, for a message that says how to fix it."""
    config = read_config()
    if config is not None and config.get("unreadable"):
        return f"{config_path()} can't be read; fix or delete it, then run Mezmo setup again"
    problem = KEY_PROBLEMS.get((kind, host, str(settings_dir())))
    if problem:
        return problem
    where = PAT_WHERE if kind == PAT else GOVERNANCE_WHERE
    return (f"no {'personal access token' if kind == PAT else 'governance service token'} is saved for"
            f" {scope_label(host)} ({where})")


def api_key_kind(host: str) -> str:
    """The kind of key api_key sends for host: the personal access token, else a governance service token that is
    saved or can't be read; with neither, the personal access token, the one to save."""
    pat = saved_key(PAT, host)
    if pat.value or key_problem(PAT, host):
        return PAT
    service = saved_key(GOVERNANCE, host)
    return GOVERNANCE if service.value or key_problem(GOVERNANCE, host) else PAT


def api_key(host: str) -> Setting:
    """The key the ledger and the Mezmo MCP send for host: the personal access token, else the governance service
    token, which Mezmo takes for both as well. A key that can't be read is not passed over: its value is None, and
    api_key_problem says why."""
    return saved_key(api_key_kind(host), host)


# What a personal access token needs for setup to find its account: its token list, then the account.
PAT_ACCOUNT_PERMISSIONS = "the Personal Access Tokens read and Account read permissions"


def api_key_problem(host: str) -> str:
    """Why api_key has no key for host: an unreadable config.json, which names the key store, else the read error of
    the key it would send, else that neither is saved."""
    if (read_config() or {}).get("unreadable"):
        return f"{config_path()} can't be read, so which key store holds the key is unknown: fix it, or run setup again"
    kind = api_key_kind(host)
    if key_problem(kind, host):
        return missing_key_reason(kind, host)
    return (f"no personal access token or governance service token is saved for {scope_label(host)} ({PAT_WHERE};"
            f" or {GOVERNANCE_WHERE})")


ACCOUNTS_PATH = "/v3/auth/account"
TOKENS_PATH = "/v3/auth/token"
# A value shaped like a Mezmo key, or holding a long hex run, is never an account id: an answer echoing a key must
# not reach a message (sd:14195).
KEY_LIKE = re.compile(r"^st[as]_|[0-9a-f]{20,}", re.IGNORECASE)


def account_value(value: Any) -> Optional[str]:
    """value as an account's short id, or None: a string that check_account takes and that is shaped like no key.
    A number, list or other JSON value is none (str() would make one of it)."""
    if not isinstance(value, str) or KEY_LIKE.search(value):
        return None
    try:
        return check_account(value)
    except SettingsError:
        return None


def company_name(value: Any) -> str:
    """value as an account's company name for a message: plain words only, and "" when it holds a key's shape.
    Looked for before the name is cut short, which would leave part of the key."""
    name = re.sub(r"[^\w .,&'()-]", "", " ".join(str(value or "").split()))
    return "" if KEY_LIKE.search(name) else name[:60].strip()


def listed_account(status: Optional[int], body: Any) -> Optional[str]:
    """The short id of the one account GET ACCOUNTS_PATH lists for the key it was sent with, or None when Mezmo
    doesn't say: a refusal, another answer, or more or fewer than one account. A service key is in one account."""
    data = body.get("data") if status == 200 and isinstance(body, dict) else None
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
        return None
    return account_value(data[0].get("account"))


def token_account_id(status: Optional[int], body: Any) -> Optional[str]:
    """The one account object id GET TOKENS_PATH gives a personal access token's tokens, or None when it doesn't."""
    data = body.get("data") if status == 200 and isinstance(body, dict) else None
    values = [token.get("account_id") for token in data if isinstance(token, dict)] if isinstance(data, list) else []
    # Strings only, checked before the set: a list or object in the answer is unhashable.
    if not values or not all(isinstance(value, str) for value in values) or len(set(values)) != 1:
        return None
    return values[0] if re.fullmatch(r"[0-9a-f]{24}", values[0]) else None


def account_lookup_problem(what: str, base: str, status: Optional[int],
                           permission: str = "the Account read permission") -> str:
    """Why Mezmo's answer named no account for the key: a refusal names the permission it needs. Unknown is a
    refusal, never a pass: the key could be another account's."""
    if status in (401, 403):
        return f"Mezmo ({base}) refused to say which account this {what} is in (HTTP {status}): it needs {permission}"
    return f"Mezmo ({base}) didn't say which account this {what} is in" + (f" (HTTP {status})" if status else "")


def service_account_problem(found: Optional[str], expected: Optional[str], label: str) -> str:
    """Why a governance service token must not be saved or sent for an account: "" when Mezmo put it in expected,
    or when no account is expected. found None (Mezmo didn't say) is no match: the token could be another account's,
    whose ledger and governance would then get this one's tool calls."""
    if not expected or found == expected:
        return ""
    if found is None:
        return (f"Mezmo didn't say which account this governance service token is in, so setup can't confirm it is"
                f" account {expected}, the one {label} uses. It needs the Account read permission")
    return (f"this governance service token is for account {found}, not {expected}, the one {label} uses: its"
            f" ledger and governance would get this account's tool calls")


def key_for(kind: str, client: str) -> Setting:
    """The key of this kind for the host (and account) this plugin's calls go to. Raises SettingsError for a bad
    MCP URL or account name."""
    return saved_key(kind, client_scope(client))


class GovernanceKey(NamedTuple):
    kind: str  # GOVERNANCE or PAT: which saved key governance sends
    key: Setting
    problem: str  # why governance blocks every call for this host, or "" when the key can be sent


def governance_key(host: str) -> GovernanceKey:
    """The key governance sends for host: the one choice setup, status, the doctor and the hooks all make. The kind
    setup recorded for host (governance_credential) is sent, and blocks with its reason when it is not saved or
    can't be read, rather than quietly giving way to the other. With none recorded, a saved service token wins, as
    it did before setup recorded a choice; else the personal access token. A saved service token that can't be read
    then blocks with its reason too."""
    chosen = governance_credential(read_config(), host)
    if chosen != PAT:
        saved = saved_key(GOVERNANCE, host)
        if saved.value:
            return GovernanceKey(GOVERNANCE, saved, "")
        problem = service_token_problem(host)
        if problem or chosen == GOVERNANCE:
            return GovernanceKey(GOVERNANCE, saved, problem or missing_key_reason(GOVERNANCE, host))
    pat = saved_key(PAT, host)
    return GovernanceKey(PAT, pat, "" if pat.value else missing_key_reason(PAT, host))


def key_problem(kind: str, host: str) -> str:
    """Why the key of this kind saved for host can't be read, or "" when it can or none is saved."""
    saved_key(kind, host)
    if (kind, host, str(settings_dir())) in KEY_PROBLEMS:
        return missing_key_reason(kind, host)
    return ""


def service_token_problem(host: str) -> str:
    """Why the governance service token saved for host can't be read, or "" when it can or none is saved."""
    return key_problem(GOVERNANCE, host)


def authorization(key: str) -> str:
    """The Authorization value for a Mezmo key: `Token <key>`, or the key itself when it names its scheme."""
    return key if key.lower().startswith(("token ", "bearer ")) else f"Token {key}"


# --- experimental demo bridges (MEZMO_EXPERIMENTAL) ----------------------------------------------

EXPERIMENTAL_ENV = "MEZMO_EXPERIMENTAL"
EXPERIMENTAL_KEY_FILE_ENV = "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE"
# Each flag bridges a gap the Mezmo backend has not closed yet, for a demo of the end state, and names the
# ticket that retires it. MEZMO_EXPERIMENTAL lists the flags that are on, comma-separated; unset, none is.
EXPERIMENTAL_FLAGS = {
    # Setup assigns the new agent an allow-all policy when the account has no default policy for agents.
    "admin-default-policy": "LOG-25677",
    # policy apply creates, publishes and assigns a policy; without it apply stops at the draft (LOG-25744).
    "admin-policy-apply": "MEZMOPM-24",
    # Setup's read-only scan of what this machine could send to Mezmo; off until it leaves experimental.
    "scan": "sd:13361",
    # Setup's first-pipeline: preview, or with --apply build, a first pipeline from a scan finding.
    "first-pipeline": "sd:13362",
    # Setup gives the signup link before the token page; off until the link leads to a signup form.
    "signup-link": "LOG-25777",
}


def experimental(flag: str) -> bool:
    """Whether MEZMO_EXPERIMENTAL names flag. Raises SettingsError when it names anything else, "1" too: a
    misspelt flag would run the default path unseen. Only the paths a flag changes call this; the hooks never do."""
    names = {name.strip() for name in os.environ.get(EXPERIMENTAL_ENV, "").split(",") if name.strip()}
    unknown = sorted(names - set(EXPERIMENTAL_FLAGS))
    if unknown:
        raise SettingsError(f"{EXPERIMENTAL_ENV} names {', '.join(repr(name[:64]) for name in unknown)}, which is no"
                            f" experimental flag; name only {' or '.join(EXPERIMENTAL_FLAGS)}, comma-separated, or unset it")
    return flag in names


def require_experimental(flag: str, what: str) -> None:
    """Refuse WHAT unless MEZMO_EXPERIMENTAL names flag: raises SettingsError saying how to turn it on. Call it
    before WHAT reads or sends anything, so off means nothing ran."""
    if not experimental(flag):
        raise SettingsError(f"{what} is experimental and off. Nothing was read, sent or changed. To try it, set"
                            f" {EXPERIMENTAL_ENV}={flag} (comma-separated with any other flag) and run it again")


def experimental_key_file() -> Optional[str]:
    """The admin key in the file MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE names; None when it names none. Raises
    ValueError for a file group or others may read, a symlink, another user's file, an empty file, or a key
    that is not one line of printable text. The key is never saved, shown or logged."""
    named = os.environ.get(EXPERIMENTAL_KEY_FILE_ENV, "").strip()
    if not named:
        return None
    path = Path(named).expanduser()
    try:
        key = read_key_file(path)
    except OSError as error:
        raise ValueError(f"{EXPERIMENTAL_KEY_FILE_ENV} names {path}, which can't be read: {error.strerror}") from None
    if not key:
        raise ValueError(f"{EXPERIMENTAL_KEY_FILE_ENV} names {path}, which is missing or empty")
    if not (key.isascii() and key.isprintable()):
        raise ValueError(f"{path} holds no key on one line of printable text")
    return key


def experimental_preflight() -> None:
    """Refuse a bad MEZMO_EXPERIMENTAL, and with admin-default-policy a bad file in MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE,
    before setup sends a request: found later, the run stops with an agent already registered. Raises
    SettingsError. A file named none is no error: the bridge asks for the key only if it runs."""
    if not experimental("admin-default-policy"):
        return
    try:
        experimental_key_file()
    except ValueError as error:
        raise SettingsError(str(error)) from None


def terminal() -> bool:
    """Whether stdin is a terminal a person can type a key into. Never raises."""
    try:
        return bool(sys.stdin and sys.stdin.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def ask_hidden(prompt: str, ask: Optional[Callable[[str], str]] = None) -> Optional[str]:
    """A key typed at a terminal, not shown, stripped: getpass unless ASK is given. None, with nothing read,
    when stdin is no terminal, or is one whose echo getpass can't turn off: it would then warn and read the key
    from stdin as typed, shown. Every key prompt goes through here."""
    if not terminal():
        return None
    with warnings.catch_warnings():
        # getpass warns before it falls back to an echoing read: as an error, the read never starts.
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return (ask or getpass.getpass)(prompt).strip()
        except getpass.GetPassWarning:
            return None


def experimental_admin_key(ask: Callable[[str], str] = getpass.getpass) -> str:
    """The admin key an experimental flag uses: from MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE, else typed, not shown.
    Raises ValueError for a bad file or no key typed, and EOFError when there is no terminal to type it in, or
    one whose echo can't be turned off: getpass would then read the key from stdin as typed, shown."""
    key = experimental_key_file()
    if key is None:
        key = ask_hidden(f"Mezmo admin key for {EXPERIMENTAL_ENV} (not shown; a 0600 file named in"
                         f" {EXPERIMENTAL_KEY_FILE_ENV} skips this): ", ask)
        if key is None:
            raise EOFError
        if not key or not (key.isascii() and key.isprintable()):
            raise ValueError("no admin key was entered on one line")
    return key


# --- the agent for the personal access token (setup only) ----------------------------------------

AGENT_PATH = "/v3/governance/agent"
TOKENS_PATH = "/v3/auth/token"
OBJECT_ID = re.compile(r"[0-9a-fA-F]{24}")
NO_DEFAULT_POLICY = (
    "the account has no default policy for agents. An admin must set one in Mezmo"
    " Governance, then run setup again"
)

# Before ai-governance-service 9.18.0 an agent takes only service_account_id: a body naming user_id fails the
# schema with 400 EINVAL. A 9.18.0 or later server takes user_id with a personal access token.
OLD_SERVER = (
    "This Mezmo server's Governance predates agents for a personal access token (ai-governance-service 9.18.0),"
    " so governance runs there only on a governance service token"
)

UNASSIGNED_POLICY = (
    "the agent already registered for this personal access token has no policy, and no default policy"
    " applies to it. An admin must assign it a policy, or set a default"
    " policy, in Mezmo Governance, then run setup again"
)
POLICY_PATH = "/v3/governance/policy"
# The policy admin-default-policy assigns: every call allowed, as an account default policy would until LOG-25677.
ALLOW_ALL_POLICY = "Mezmo Default Allow All (experimental)"
POLICY_PAGE = 50
BRIDGE = "[experimental: admin-default-policy]"

# (method, URL, JSON body or None) -> (HTTP status, the JSON body as a dict, else {}). It sends the personal access
# token, and raises what its transport raises when Mezmo can't be reached.
JsonSend = Callable[[str, str, Optional[dict]], Tuple[int, dict]]


# What only a Mezmo admin can give when governance setup stops (sd:13382), as admin_request names it.
ASK_DEFAULT_POLICY = "a default policy for agents, or a policy for this agent"
ASK_AGENT_POLICY = "a policy for this agent, or a default policy for agents"
ASK_PERMISSION = "the agent:write and service_account:read permissions"
ADMIN_ASKS = {
    ASK_DEFAULT_POLICY: ("the account has no default policy for agents",
                         "set a default policy for agents in Mezmo Governance, or assign my agent a policy"),
    ASK_AGENT_POLICY: ("my agent has no policy and no default policy applies to it",
                       "assign my agent a policy in Mezmo Governance, or set a default policy for agents"),
    ASK_PERMISSION: ("my user lacks the agent:write or service_account:read permission",
                     "grant my user the agent:write and service_account:read permissions"),
}
# The first line admin_request prints, by ask: a token's own permissions the person can fix with a new token.
ADMIN_LEAD = {
    ASK_PERMISSION: "A token created with the agent:write and service_account:read permissions fixes this; if your"
                    " user can't give a token those, ask a Mezmo admin for them.",
}


class AgentCheck(NamedTuple):
    ok: bool
    # What happened, or what failed and who can fix it. Never holds a key.
    detail: str
    # One of ADMIN_ASKS when only a Mezmo admin can fix the failure, else "".
    admin_ask: str = ""
    # Registration was refused because the server has no agents for a personal access token
    # (OLD_SERVER): governance can run there only on a governance service token.
    old_server: bool = False


def admin_request(check: AgentCheck, account: str, identity: Tuple[str, str]) -> List[str]:
    """What to ask a Mezmo admin for, then a short message the person can send them, naming the account and the
    agent (identity, from agent_identity) and never a key. [] when the failure needs no admin."""
    if check.ok or check.admin_ask not in ADMIN_ASKS:
        return []
    name, instance_id = identity
    why, give = ADMIN_ASKS[check.admin_ask]
    lead = ADMIN_LEAD.get(check.admin_ask) or f"Only a Mezmo admin can fix this: ask them for {check.admin_ask}."
    return [
        f"{lead} A message you can send them:",
        f"  I'm setting up Mezmo Governance for my coding agent {name!r} (instance id {instance_id}; Mezmo account:"
        f" {account}), and setup stopped because {why}. Could you {give}? I'll run setup again after.",
    ]


# Every instance id is made in this namespace: another value would give every agent a new id.
INSTANCE_NAMESPACE = uuid.UUID("70b1c523-056b-49e9-b236-f54105a728b4")
MACHINE_ID_FILES = ("/var/lib/dbus/machine-id", "/etc/machine-id")
IOREG = ("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")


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


def agent_identity(label: str, runtime: str, app: str = "") -> Tuple[str, str]:
    """(name, instance_id) to register an agent with: the name says which client, or app, user and machine it is,
    for a person reading Mezmo's agent list."""
    user, host = user_and_host()
    return f"{app or label} for {user} on {host}"[:128], instance_id(runtime, app)


# The origin.kind each agent's own client sends (docs/protocol.md), where it is not <runtime>_hook.
ORIGIN_KINDS = {
    "pi": "pi_extension", "opencode": "opencode_plugin", "langchain": "langchain_middleware",
    "openai_agents": "openai_agents_guardrail", "mastra": "mastra_hooks",
    "claude_agent_sdk": "claude_agent_sdk_hooks", "strands": "strands_middleware",
}


def probe_from(probe: dict, runtime: str) -> dict:
    """probe, a test call one hook built, as RUNTIME's own client names itself: register and setup <agent> build it
    with Codex's hook."""
    return {**probe, "request_id": f"{runtime}:{probe['request_id'].partition(':')[2]}",
            "origin": {**probe["origin"], "kind": ORIGIN_KINDS.get(runtime, f"{runtime}_hook")}}


def connect_agent(send: JsonSend, base: str, probe: dict, runtime: str, identity: Tuple[str, str],
                  admin: Optional[Callable[[str], JsonSend]] = None) -> AgentCheck:
    """Register the agent for the personal access token send uses, with no policy_id so the account's default policy
    applies, then send probe, a made-up tool call, to authorize. ok only when Mezmo Governance answers it.

    runtime is the agent's runtime_name, the AGENT its governance hook sends, and identity its (name, instance_id),
    from agent_identity. Mezmo runs one agent per token, so while the Claude Code and Codex plugins save one token
    between them, both run as the agent registered first, whose name, runtime_name and instance_id stay.

    admin makes a send with another key. With MEZMO_EXPERIMENTAL naming admin-default-policy, an agent left with no
    policy gets one from default_policy_bridge, with an admin key; otherwise admin is never called."""
    try:
        experimental_preflight()
    except SettingsError as error:
        return AgentCheck(False, f"{error}; nothing was sent")
    probe = probe_from(probe, runtime)
    name, instance_id = identity
    user_id = _own_user_id(send, base)
    if isinstance(user_id, AgentCheck):
        return user_id
    request = {"name": name, "runtime_name": runtime, "instance_id": instance_id}
    if user_id:
        # The API needs it until LOG-25776; it can only ever be the caller's own.
        request["user_id"] = user_id
    status, body = send("POST", base + AGENT_PATH, request)
    code = str(body.get("code") or "")
    if code != "ENODEFAULTPOLICY" and status not in (200, 201, 409):
        return _refused("registering the agent", status, code, user_id)
    registered = status != 409
    if code == "ENODEFAULTPOLICY":
        result = AgentCheck(False, NO_DEFAULT_POLICY, ASK_DEFAULT_POLICY)
    else:
        result = probe_agent(send, base, probe, registered, instance_id)
    # experimental_preflight above passed, so this read raises nothing.
    if (not result.ok and result.detail in (NO_DEFAULT_POLICY, UNASSIGNED_POLICY) and admin is not None
            and experimental("admin-default-policy")):
        return default_policy_bridge(send, base, probe, request, admin)
    if not result.ok:
        return result
    if not registered:
        # The 409 doesn't say whose agent it is: an earlier setup's, or the other plugin's on a shared token.
        return AgentCheck(True, "Mezmo Governance has an agent already registered for this personal access token, and"
                                " answered a test call as that agent. Plugins that share a token run as one agent")
    return AgentCheck(True, f"Mezmo Governance registered the agent for this personal access token, {name!r}, and"
                            " answered its test call")


def probe_agent(send: JsonSend, base: str, probe: dict, registered: Optional[bool], instance_id: str = "") -> AgentCheck:
    """Send probe, a made-up tool call, to authorize with the personal access token send uses. ok only when Mezmo
    Governance answers it. registered: True when setup just made the agent, False when registration found it there
    already, None for a check of an agent setup made earlier."""
    status, body = send("POST", f"{base}{GOVERNANCE_PATH}?response_type=poll", probe)
    if status == 207:
        # Held for a person: nobody needs to decide a test call, so it is withdrawn. A failure here leaves it to expire.
        try:
            send("DELETE", f"{base}{GOVERNANCE_PATH}?decision_id={quote(str(probe['decision_id']))}", None)
        except OSError:
            pass
    if status in (200, 207) and isinstance(body.get("approved"), bool):
        return AgentCheck(True, "Mezmo Governance answered a test call with the personal access token")
    code = str(body.get("code") or "")
    if code == "EAGENTINACTIVE":
        return AgentCheck(False, (
            "the agent for this personal access token was deactivated in Mezmo Governance. A new token is needed:"
            f" {PAT_WHERE}, then run setup again with it"))
    if code == "ENODEFAULTPOLICY" or (code == "EPOLICYUNASSIGNED" and registered):
        return AgentCheck(False, NO_DEFAULT_POLICY, ASK_DEFAULT_POLICY)
    if code == "EPOLICYUNASSIGNED":
        return AgentCheck(False, UNASSIGNED_POLICY, ASK_AGENT_POLICY)
    if code == "ENOAGENT" and registered is False:
        return AgentCheck(False, (
            f"another active agent already has the instance id {instance_id!r}. An admin"
            " can deactivate it in Mezmo Governance, then run setup again"))
    if code == "ENOAGENT" and registered:
        return AgentCheck(False, "Mezmo registered the agent, but its test call doesn't find it yet: run setup again"
                                 " in a minute")
    if code == "ENOAGENT":
        return AgentCheck(False, "no agent is registered for this personal access token: run setup for governance"
                                 " again, which registers one")
    return _refused("the test call", status, code, None, registering=False)


def default_policy_bridge(send: JsonSend, base: str, probe: dict, request: dict, admin: Callable[[str], JsonSend],
                          ask: Callable[[str], str] = getpass.getpass) -> AgentCheck:
    """admin-default-policy, a bridge until LOG-25677 gives every account a default policy for agents: with an admin
    key, find or create ALLOW_ALL_POLICY, put the personal access token's agent on it, then send probe again with
    the token. request is the registration body. The admin key is never saved, shown or logged.

    The agent it assigns must be the token user's own: the admin key's agent list is matched on instance id and
    user id both, as an admin key for another account, or another user's agent on this instance id, would
    otherwise be put on allow-all. Each check runs before any write with the admin key."""
    user_id = request.get("user_id")
    if not isinstance(user_id, str) or not user_id:
        return AgentCheck(False, f"{BRIDGE} Mezmo doesn't list this personal access token's user, so setup can't tell"
                                 " whose agent the admin key would change; nothing was changed. Use a token with the"
                                 f" access_token:read permission ({PAT_WHERE}), then run setup again")
    try:
        key = experimental_admin_key(ask)
    except EOFError:
        return AgentCheck(False, f"{BRIDGE} no admin key: name a 0600 file holding it in {EXPERIMENTAL_KEY_FILE_ENV};"
                                 " nothing was changed")
    except ValueError as error:
        return AgentCheck(False, f"{BRIDGE} {error}; nothing was changed")
    call = admin(key)
    agent = _registered_agent(call, base, str(request.get("instance_id")), user_id)
    if isinstance(agent, AgentCheck):
        return agent
    if agent is None:
        # Registration ran with the token just before; an agent the admin key can't see as the token user's
        # is another account's or another user's, so the bridge changes nothing.
        return AgentCheck(False, f"{BRIDGE} the admin key's agent list shows no agent of this personal access token's"
                                 f" user with the instance id {request.get('instance_id')!r}; nothing was changed. Check"
                                 " the admin key is for this token's account, then run setup again")
    if _agent_policy(agent) is _UNKNOWN_POLICY:
        return AgentCheck(False, f"{BRIDGE} Mezmo's agent list shows no policy_id for this agent, so setup can't tell"
                                 " whether it has a policy and nothing was changed: check the agent's policy in Mezmo"
                                 " Governance, then run setup again")
    if _agent_policy(agent):
        return AgentCheck(False, f"{BRIDGE} the agent has policy {agent['policy_id']} by now, so setup leaves it as"
                                 " it is: run setup again")
    found = _allow_all_policy(call, base)
    if isinstance(found, AgentCheck):
        return found
    policy_id, made = found
    # Mezmo's PUT takes no condition: a policy an admin assigns between the read above and the PUT is
    # replaced unseen (SECURITY.md). The read-back sees one assigned after it.
    path = f"{base}{AGENT_PATH}/{quote(str(agent.get('agent_id')), safe='')}"
    # No service_account_id: ai-governance-service lib/agent/update.js:70 takes it as optional, and :64-66
    # refuses one for a user-bound agent (400 EINVAL), which is what setup registers.
    status, body = call("PUT", path, {"name": agent.get("name"), "policy_id": policy_id})
    if status != 200:
        return _bridge_refused("assigning the policy to the agent", status, body, policy_id)
    status, body = call("GET", path, None)
    back = body.get("data") if isinstance(body.get("data"), dict) else {}
    if status != 200 or back.get("agent_id") != agent.get("agent_id"):
        return AgentCheck(False, f"{BRIDGE} Mezmo took the assign of policy {policy_id}, but the agent could not be"
                                 f" read back (HTTP {status}), so which policy it has is unknown: check it in"
                                 " Mezmo Governance, then run setup again")
    held = _agent_policy(back)
    if held is _UNKNOWN_POLICY:
        return AgentCheck(False, f"{BRIDGE} Mezmo took the assign of policy {policy_id}, but the agent reads back"
                                 " no policy_id, so which policy it has is unknown: check it in Mezmo Governance,"
                                 " then run setup again")
    if held != policy_id:
        return AgentCheck(False, f"{BRIDGE} the agent reads back policy {held or 'none'}, not {policy_id}:"
                                 " someone assigned it another policy meanwhile, so setup leaves it as it is")
    result = probe_agent(send, base, probe, None, str(request.get("instance_id")))
    how = "created" if made else "found"
    if not result.ok:
        return AgentCheck(False, f"{BRIDGE} the agent is on policy {ALLOW_ALL_POLICY!r} ({policy_id}), but {result.detail}")
    return AgentCheck(True, f"{BRIDGE} the account has no default policy for agents, so setup {how} policy"
                            f" {ALLOW_ALL_POLICY!r} ({policy_id}) with the admin key and put the agent"
                            f" {str(request.get('name'))!r} on it; Mezmo Governance answered its test call. It allows"
                            " every call until an admin changes it")


_UNKNOWN_POLICY = object()


def _agent_policy(agent: dict) -> object:
    """The policy an agent record shows: its policy_id, a non-empty string; None only when the record positively
    shows none, the key present and null or empty (ai-governance-service schema/agent.js:139, "Null until one is
    assigned"); else _UNKNOWN_POLICY. A missing key or another shape proves nothing, so the bridge must not assign."""
    if "policy_id" not in agent:
        return _UNKNOWN_POLICY
    held = agent["policy_id"]
    if held is None or held == "":
        return None
    return held if isinstance(held, str) else _UNKNOWN_POLICY


def _bridge_refused(step: str, status: int, body: dict, policy_id: str = "") -> AgentCheck:
    code = str(body.get("code") or "")[:40]
    left = f" Policy {policy_id} stays as it is." if policy_id else ""
    return AgentCheck(False, f"{BRIDGE} Mezmo Governance refused {step} with the admin key (HTTP {status}"
                             f"{', ' + code if code else ''}).{left} Check the key may read and write Governance"
                             " policies and agents, then run setup again")


def _allow_all_policy(call: JsonSend, base: str) -> Union[Tuple[str, bool], AgentCheck]:
    """(policy_id, created) of ALLOW_ALL_POLICY: an earlier run's, else a new one. A policy of that name with any
    rule or another default is left alone: it is not ours to change."""
    url, seen = f"{base}{POLICY_PATH}?limit={POLICY_PAGE}", set()
    while True:
        status, body = call("GET", url, None)
        page = body.get("data")
        if status != 200 or not isinstance(page, list):
            return _bridge_refused("reading the policies", status, body)
        for policy in page:
            if not isinstance(policy, dict) or policy.get("name") != ALLOW_ALL_POLICY:
                continue
            if not _is_allow_all(policy):
                return AgentCheck(False, f"{BRIDGE} a policy named {ALLOW_ALL_POLICY!r} holds rules or another default,"
                                         " so setup leaves it alone: rename or delete it in Mezmo, then run setup again")
            return policy["policy_id"], False
        meta = body.get("meta")
        link = (meta.get("page") or {}).get("next") if isinstance(meta, dict) and isinstance(meta.get("page"), dict) else None
        if not link:
            break
        after = parse_qs(urlsplit(str(link)).query).get("after")
        if not after or after[0] in seen:
            return AgentCheck(False, f"{BRIDGE} the policy list's next page can't be followed, so setup can't tell"
                                     f" whether {ALLOW_ALL_POLICY!r} exists; nothing was changed")
        seen.add(after[0])
        url = f"{base}{POLICY_PATH}?limit={POLICY_PAGE}&after={quote(after[0], safe='')}"
    status, body = call("POST", base + POLICY_PATH, {
        "name": ALLOW_ALL_POLICY, "description": "Allows every call. Made by setup's admin-default-policy bridge until"
        " the account has a default policy for agents (LOG-25677).",
        "default_action": {"recourse": "allow"}, "rules": [], "hitl_approval_channels": []})
    data = body.get("data")
    policy_id = data.get("policy_id") if isinstance(data, dict) else None
    if status != 201 or not isinstance(policy_id, str) or not policy_id:
        return _bridge_refused("creating the allow-all policy", status, body)
    if not _is_allow_all(data):
        # The same check as an earlier run's policy: the agent goes only on a policy shown to allow every call.
        return AgentCheck(False, f"{BRIDGE} Mezmo created policy {policy_id}, but its reply shows rules or another"
                                 " default, so it is not allow-all and setup assigns it to no agent: check or delete"
                                 " it in Mezmo, then run setup again")
    return policy_id, True


def _is_allow_all(policy: dict) -> bool:
    """Whether a policy record shows ALLOW_ALL_POLICY's content: an allow default, no rules, and a policy_id."""
    action = policy.get("default_action")
    return (isinstance(action, dict) and action.get("recourse") == "allow" and policy.get("rules") == []
            and isinstance(policy.get("policy_id"), str) and bool(policy.get("policy_id")))


def _registered_agent(call: JsonSend, base: str, instance_id: str, user_id: str) -> Union[dict, None, AgentCheck]:
    """The active agent with this instance id and user id, as the admin key reads it; None when there is none.
    Mezmo's agent list is one page (ai-governance-service routes/public/governance/agent/get-list.js, page next
    null), so an agent missing from it is no agent, and the bridge changes nothing."""
    status, body = call("GET", base + AGENT_PATH, None)
    agents = body.get("data")
    if status != 200 or not isinstance(agents, list):
        return _bridge_refused("reading the agents", status, body)
    for agent in agents:
        if (isinstance(agent, dict) and agent.get("instance_id") == instance_id and agent.get("user_id") == user_id
                and str(agent.get("status") or "active").lower() == "active"):
            if not isinstance(agent.get("agent_id"), str) or not isinstance(agent.get("name"), str):
                return AgentCheck(False, f"{BRIDGE} Mezmo's agent list has no agent_id or name for this agent; nothing"
                                         " was changed")
            return agent
    return None


def credential_note(host: str, kind: str) -> str:
    """What setup says once it changed host's governance credential to kind. Neither key is removed."""
    if kind == PAT:
        return (f"governance for {scope_label(host)} now sends the personal access token, whose agent gets the"
                " account's default policy, which may differ from the service token's agent's policy: check its policy"
                " in Mezmo Governance. The service token stays saved")
    return f"governance for {scope_label(host)} now sends the governance service token. The personal access token stays saved"


def service_token_saved(host: str) -> bool:
    """Whether a governance service token is saved for host, readable or not."""
    return bool(saved_key(GOVERNANCE, host).value or service_token_problem(host))


def _own_user_id(send: JsonSend, base: str) -> Union[str, None, AgentCheck]:
    """The caller's user id, from the list of their own tokens; None when the token may not list them, and an
    AgentCheck that says why for any other answer."""
    status, body = send("GET", base + TOKENS_PATH, None)
    if status in (403, 404):
        return None
    if status != 200:
        return _refused("listing your tokens", status, str(body.get("code") or ""), "", registering=False)
    data = body.get("data")
    for token in data if isinstance(data, list) else []:
        user_id = token.get("user_id") if isinstance(token, dict) else None
        # fullmatch: "$" would also take a trailing newline.
        if isinstance(user_id, str) and OBJECT_ID.fullmatch(user_id):
            return user_id
    return None


def _refused(step: str, status: int, code: str, user_id: Optional[str], registering: bool = True) -> AgentCheck:
    """Why step failed. The permission hints fit registration only: the other calls need none of them."""
    detail = f"Mezmo Governance refused {step} (HTTP {status}{', ' + code if code else ''}). "
    if status == 401:
        return AgentCheck(False, detail + f"Mezmo rejected the personal access token: {PAT_WHERE}")
    if status == 402:
        return AgentCheck(False, detail + "The Mezmo plan doesn't include governance")
    if not registering:
        return AgentCheck(False, detail + (
            "Run setup again; if it still fails, ask a Mezmo Governance admin, giving them the HTTP status above"))
    if status == 403:
        return AgentCheck(False, detail + (
            "The personal access token lacks the agent:write or service_account:read permission: create one that has"
            f" both ({PAT_WHERE}), or ask an admin for them"), ASK_PERMISSION)
    if status == 400 and code == "EINVAL" and user_id:
        # Sent with the caller's own user id, which a 9.18.0 server takes: only an older one refuses it.
        return AgentCheck(False, detail + OLD_SERVER, old_server=True)
    if status == 400 and user_id is None:
        return AgentCheck(False, detail + (
            "Mezmo needs your user id, which it lists only for a token with the access_token:read permission: create"
            f" one that has it ({PAT_WHERE})"))
    return AgentCheck(False, detail + "Run setup again; if it still fails, check the Mezmo API URL")


# --- saving keys (setup only) --------------------------------------------------------------------


def _run(args: list, stdin: str = "") -> subprocess.CompletedProcess:
    """Run a store command. A key only ever travels on stdin, never in args."""
    return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=30, check=False)


def _keychain_quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def best_store(platform: Optional[str] = None) -> str:
    """The store to save keys in: the Keychain on macOS, secret-tool on Linux, else a 0600 file."""
    platform = platform or sys.platform
    if platform == "darwin" and shutil.which("security"):
        return KEYCHAIN
    if platform.startswith("linux") and shutil.which("secret-tool"):
        return SECRET_TOOL
    return KEY_FILE


def write_key(store: str, kind: str, host: str, key: str) -> None:
    """Save the key. Raises SettingsError when the store didn't take it."""
    # security -i reads one command per line, so a line break in a value would start another command.
    # Refuse it, and any other character a key or host never holds, before any store runs.
    if not all(value.isprintable() for value in (kind, host, key)):
        raise SettingsError("the key or host holds a line break or another character that is not printable")
    label = f"Mezmo {kind} key for {host}"
    _cached_key.cache_clear()
    KEY_PROBLEMS.clear()
    if store == KEYCHAIN:
        # `security add-generic-password -w <key>` would put the key in the process list. security -i
        # reads the same command from stdin instead, so its argv is only `security -i`.
        command = " ".join([
            "add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", _keychain_quote(keychain_account(kind, host)),
            "-l", _keychain_quote(label), "-w", _keychain_quote(key),
        ])
        result = _run(["security", "-i"], stdin=command + "\n")
        # security -i's exit code doesn't say whether its command worked, so read the key back.
        if result.returncode != 0 or read_key(KEYCHAIN, kind, host) != key:
            raise SettingsError("the Keychain did not take the key")
        return
    if store == SECRET_TOOL:
        result = _run(["secret-tool", "store", f"--label={label}", *secret_tool_attributes(kind, host)], stdin=key)
        if result.returncode != 0:
            raise SettingsError("secret-tool did not take the key; is a keyring unlocked?")
        return
    private_dir()
    folder = key_path(kind, host).parent
    folder.mkdir(mode=0o700, exist_ok=True)
    if os.name != "nt":
        os.chmod(folder, 0o700)
    write_private(key_path(kind, host), key + "\n")


def delete_key(store: str, kind: str, host: str) -> bool:
    """Delete the key. True when one was there. Raises SettingsError when the store couldn't be changed."""
    _cached_key.cache_clear()
    try:
        if store == KEYCHAIN:
            code = _run(keychain_command("delete-generic-password", kind, host)).returncode
            if code == 44:  # the item is not there
                return False
            if code != 0:
                raise SettingsError(f"security exited {code}")
            return True
        if store == SECRET_TOOL:
            # secret-tool clear exits 0 whether or not it found the key.
            code = _run(["secret-tool", "clear", *secret_tool_attributes(kind, host)]).returncode
            if code != 0:
                raise SettingsError(f"secret-tool exited {code}")
            return True
        path = key_path(kind, host)
        if not os.path.lexists(path):
            return False
        path.unlink()
        return True
    except (OSError, subprocess.SubprocessError) as error:
        raise SettingsError(str(error) or type(error).__name__) from error


# --- a session's state (the Codex hooks, and the hooks setup <agent> installs) --------------------


def state_dir() -> Path:
    """MEZMO_GOVERNANCE_STATE_DIR, else the governance hook's DEFAULT_STATE_DIR, else the folder of
    the hook's agent: one agent's session never reads another agent's investigation."""
    configured = os.environ.get("MEZMO_GOVERNANCE_STATE_DIR")
    if configured:
        return Path(configured).expanduser()
    import mezmo_governance_hook

    found = getattr(mezmo_governance_hook, "DEFAULT_STATE_DIR", None)
    return found or Path.home() / ".mezmo" / "governance" / f"{mezmo_governance_hook.AGENT}-sessions"


def session_state_path(session_id: str) -> Path:
    return state_dir() / (re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:128] + ".json")


def _session_state(*, hook_input: Mapping[str, Any]) -> Dict[str, Any]:
    """This session's state, or {} when there is none or it can't be read. Never raises."""
    state: Any = {}
    session_id = hook_input.get("session_id")
    if isinstance(session_id, str) and session_id.strip():
        try:
            state = json.loads(session_state_path(session_id.strip()).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - a state that cannot be read is no state
            state = {}
    return state if isinstance(state, dict) else {}


def held_investigation(state: Mapping[str, Any]) -> Optional[str]:
    """The id of the investigation the session state holds, or None."""
    investigation = state.get("investigation")
    investigation_id = investigation.get("investigation_id") if isinstance(investigation, dict) else None
    if isinstance(investigation_id, str) and investigation_id.strip():
        return investigation_id.strip()
    return None


# --- Codex's setup launcher ----------------------------------------------------------------------

# A path that stays the same across plugin updates, for the user to run in a terminal when Codex
# cannot run setup outside its sandbox.
LAUNCHER = '''#!/usr/bin/env python3
"""Written by Mezmo setup: run mezmo_setup.py from the newest Mezmo plugin Codex has installed.

Arguments go to mezmo_setup.py, so `mezmo-setup --status` works too.
"""
import os
import re
import sys
from pathlib import Path

INSTALLED = {installed!r}


def version(path):
    return tuple(int(part) for part in re.findall(r"[0-9]+", path.parent.name))


home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser()
found = sorted((home / "plugins" / "cache" / "mezmo" / "mezmo").glob("*/mezmo_setup.py"), key=version)
setup = found[-1] if found else Path(INSTALLED)
if not setup.is_file():
    sys.exit("mezmo-setup: no Mezmo plugin for Codex is installed: run codex plugin add mezmo@mezmo")
os.execv(sys.executable, [sys.executable, str(setup), *sys.argv[1:]])
'''


def launcher_path() -> Path:
    return settings_dir() / "bin" / "mezmo-setup"


def install_launcher() -> Path:
    """Write ~/.mezmo/bin/mezmo-setup, which runs this plugin's setup whatever its version. Raises OSError."""
    path = launcher_path()
    for folder in (settings_dir(), path.parent):
        folder.mkdir(mode=0o700, exist_ok=True)
    text = LAUNCHER.format(installed=str(Path(__file__).resolve().with_name("mezmo_setup.py")))
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    with open(temporary, "w", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o700)) as handle:
        handle.write(text)
    os.chmod(temporary, 0o700)
    os.replace(temporary, path)
    return path
