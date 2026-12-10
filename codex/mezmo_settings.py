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
access token, `pat`, and the governance service token, `governance`) in the macOS Keychain, the
Linux keyring (secret-tool), or ~/.mezmo/keys/ (0600). A key is only looked up for the host the call
goes to, so a key saved for one environment can't be sent to another.

This file is the same, byte for byte, in the Claude Code plugin (scripts/) and the Codex plugin. A
test checks they still match.
"""

from __future__ import annotations

import fnmatch
import functools
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

# The one place production is named.
PRODUCTION_MCP_URL = "https://mcp.mezmo.com/mcp"
MCP_URL_ENV = "MEZMO_MCP_URL"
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


def read_config() -> Optional[dict]:
    """config.json as a dict; None when it is missing (never set up). An unreadable one warns and reads
    as {"unreadable": True}: set up, ledger off, governance on, so governance fails closed."""
    path = config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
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


def keep_output_for() -> tuple:
    """The tools whose output the ledger records, as setup saved them, else the Mezmo MCP server's."""
    saved = (read_config() or {}).get("keep_output_for")
    if _valid_keep_output_for(saved):
        return tuple(dict.fromkeys(entry.strip() for entry in saved if entry.strip()))
    return DEFAULT_KEEP_OUTPUT_FOR


def _valid_keep_output_for(saved: object) -> bool:
    return isinstance(saved, list) and all(isinstance(entry, str) for entry in saved)


def keeps_output(namespace: str, name: str, tool_name: str = "", builtin: bool = False) -> bool:
    """Whether the ledger records this call's output: its MCP server or its full tool name is listed, or for one of
    the agent's own tools (builtin), its name. A bare name never matches an MCP tool, so the default "mezmo" never
    covers a tool named mezmo on another server."""
    for entry in keep_output_for():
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


def keeps_outside_default() -> bool:
    return any(entry.lower() not in DEFAULT_KEEP_OUTPUT_FOR for entry in keep_output_for())


def keep_output_line() -> str:
    saved = (read_config() or {}).get("keep_output_for")
    ignored = "" if saved is None or _valid_keep_output_for(saved) else (
        f" (keep_output_for in {config_path()} is not a list of names, so it is ignored)")
    listed = keep_output_for()
    if not listed:
        return "Output kept for: no tool, not even the Mezmo MCP server's (every call is recorded without its output)"
    default = " (the default)" if listed == DEFAULT_KEEP_OUTPUT_FOR else ""
    mezmo = "" if any(entry.lower() in DEFAULT_KEEP_OUTPUT_FOR for entry in listed) else "; not the Mezmo MCP server's"
    return f"Output kept for: {', '.join(listed)}{default}{mezmo}{ignored}; every other call is recorded without its output"


def ledger_enabled() -> bool:
    config = read_config()
    return config is not None and not config.get("unreadable") and config.get("ledger", True) is not False


def governance_host(host: str) -> str:
    """The key a host's governance switch is saved under: lowercase, without https's default port."""
    host = host.strip().lower()
    return host[:-len(":443")] if host.endswith(":443") else host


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
    """This host's own switch, else "*", else None: not decided."""
    hosts = governance_hosts(config)
    return hosts.get(governance_host(host), hosts.get("*"))


def governance_on_for(host: Optional[str]) -> bool:
    """Whether governance is on for this API host: its own switch, else "*", else off, so turning it on for one
    environment changes no other. Fails closed: an unreadable config.json is on, and so is an MCP URL with no
    Mezmo API (host None) while governance is on for any host, since it can't name its environment."""
    config = read_config()
    if config is None:
        return False
    if config.get("unreadable"):
        return True
    if host is None:
        return any(governance_hosts(config).values())
    return governance_decided(config, host) is True


def client_api_host(client: str) -> Optional[str]:
    """The API host this client's MCP URL leads to, or None when it can't be read or has no API."""
    try:
        return api_host(mcp_url(client).value or "")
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
    names = sorted(name for name, on in hosts.items() if on and name not in (governance_host(host), "*"))
    return (["every environment not named (an older setup's switch)"] if hosts.get("*") else []) + names


def with_governance_decided(config: dict, host: str) -> dict:
    """config with governance recorded off for host, unless something already decides it."""
    return config if governance_decided(config, host) is not None else with_governance(config, host, False)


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
        raise SettingsError(f"the Mezmo MCP URL {url!r} isn't a URL") from error
    if parts.username or parts.password:
        raise SettingsError("the Mezmo MCP URL must not hold a user name or password")
    if not host:
        raise SettingsError(f"the Mezmo MCP URL {url!r} has no host")
    if port == 0:
        raise SettingsError(f"the Mezmo MCP URL {url!r} has port 0")
    suffix = f":{port}" if port is not None else ""
    if is_loopback(host):
        if parts.scheme not in ("http", "https"):
            raise SettingsError(f"the Mezmo MCP URL {url!r} must use https://")
        return urlunsplit((parts.scheme, (f"[{host}]" if ":" in host else host) + suffix, "", "", ""))
    if parts.scheme != "https":
        raise SettingsError(f"the Mezmo MCP URL {url!r} must use https://")
    labels = host.lower().split(".")
    if len(labels) < 3 or labels[0] != "mcp" or "" in labels:
        raise SettingsError(
            f"can't tell the Mezmo API from the MCP URL {url!r}: its host must start with mcp., "
            "such as https://mcp.mezmo.com/mcp"
        )
    return urlunsplit(("https", ".".join(["api", *labels[1:]]) + suffix, "", "", ""))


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
    return f"no {'personal access token' if kind == PAT else 'governance service token'} is saved for {host} ({where})"


def key_for(kind: str, client: str) -> Setting:
    """The key of this kind for the host this plugin's calls go to. Raises SettingsError for a bad MCP URL."""
    return saved_key(kind, api_host(mcp_url(client).value or ""))


def authorization(key: str) -> str:
    """The Authorization value for a Mezmo key: `Token <key>`, or the key itself when it names its scheme."""
    return key if key.lower().startswith(("token ", "bearer ")) else f"Token {key}"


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
        refresh_copy(kind, host, key)
        return
    if store == SECRET_TOOL:
        result = _run(["secret-tool", "store", f"--label={label}", *secret_tool_attributes(kind, host)], stdin=key)
        if result.returncode != 0:
            raise SettingsError("secret-tool did not take the key; is a keyring unlocked?")
        refresh_copy(kind, host, key)
        return
    write_key_file(kind, host, key)


def write_key_file(kind: str, host: str, key: str) -> None:
    """The key in its 0600 file under a 0700 folder: the file store, or the copy OpenCode reads."""
    private_dir()
    folder = key_path(kind, host).parent
    folder.mkdir(mode=0o700, exist_ok=True)
    if os.name != "nt":
        os.chmod(folder, 0o700)
    write_private(key_path(kind, host), key + "\n")


def refresh_copy(kind: str, host: str, key: str) -> None:
    """With the key in the Keychain or keyring, rewrite the file copy OpenCode reads, when there is one, so the
    two never disagree. A copy that can't be rewritten is deleted: OpenCode then sends no key rather than an
    old one. Raises SettingsError when it can be neither."""
    path = key_path(kind, host)
    if kind != PAT or not os.path.lexists(path):
        return
    try:
        write_key_file(kind, host, key)
    except OSError as error:
        try:
            path.unlink()
        except OSError:
            raise SettingsError(f"the store took the key, but {path}, the copy OpenCode reads, could neither be"
                                f" rewritten nor deleted ({error})") from error


def delete_key(store: str, kind: str, host: str) -> bool:
    """Delete the key. True when one was there. Raises SettingsError when the store couldn't be changed."""
    _cached_key.cache_clear()
    try:
        path = key_path(kind, host)
        if kind == PAT and store in (KEYCHAIN, SECRET_TOOL) and os.path.lexists(path):
            path.unlink()  # the copy OpenCode reads goes with the key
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
        if not os.path.lexists(path):
            return False
        path.unlink()
        return True
    except (OSError, subprocess.SubprocessError) as error:
        raise SettingsError(str(error) or type(error).__name__) from error


# --- OpenCode's MCP entry ------------------------------------------------------------------------

# OpenCode 2.x reads mcp.servers.<name> in opencode.json and replaces {file:PATH} with the file's text, so
# the entry names the key's file, never the key. Setup's entry is the one whose header names a file in
# ~/.mezmo/keys: anything else under the name mezmo is the user's own.


def opencode_config_path() -> Path:
    home = os.environ.get("XDG_CONFIG_HOME", "").strip()
    return (Path(home).expanduser() if home else Path.home() / ".config") / "opencode" / "opencode.json"


def opencode_header(host: str) -> str:
    return f"Token {{file:{key_path(PAT, host)}}}"


def opencode_entry(url: str, host: str) -> dict:
    return {"type": "remote", "url": url, "headers": {"Authorization": opencode_header(host)}}


def opencode_owned(entry: object) -> bool:
    """Whether an mcp.servers.mezmo entry is one setup wrote: its header reads a key file of setup's."""
    headers = entry.get("headers") if isinstance(entry, dict) else None
    value = headers.get("Authorization") if isinstance(headers, dict) else None
    folder = re.escape(str(settings_dir() / "keys"))
    return isinstance(value, str) and re.fullmatch(rf"Token \{{file:{folder}/[^/{{}}]+\.{PAT}\}}", value) is not None


def read_opencode() -> Tuple[Path, dict]:
    """(the real opencode.json, its object), following a symlink. Raises SettingsError for one that is not a
    JSON object, such as one with comments: setup never rewrites what it can't read."""
    path = Path(os.path.realpath(opencode_config_path()))
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return path, {}
    except (OSError, UnicodeError, ValueError) as error:
        raise SettingsError(f"{path} can't be read as JSON ({error}); nothing was changed") from error
    if not isinstance(data, dict) or not isinstance(data.get("mcp", {}), dict) \
            or not isinstance(data.get("mcp", {}).get("servers", {}), dict):
        raise SettingsError(f"{path} is not the JSON object OpenCode documents; nothing was changed")
    return path, data


def write_opencode(path: Path, data: dict) -> None:
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    path.parent.mkdir(parents=True, exist_ok=True)
    write_private(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    os.chmod(path, mode)


def set_opencode_mcp(url: str, host: str) -> Path:
    """Write mcp.servers.mezmo for url into opencode.json, with the saved personal access token in its 0600
    file: the store's own file, or a copy when the key is in the Keychain or keyring. Every other key stays.
    Raises SettingsError, with nothing changed, for an entry setup did not write, or no saved token."""
    path, data = read_opencode()
    mcp = data.get("mcp", {})
    servers = mcp.get("servers", {})
    if "mezmo" in mcp or ("mezmo" in servers and not opencode_owned(servers["mezmo"])):
        raise SettingsError(f"{path} already has an MCP server named mezmo that setup did not write; nothing was"
                            " changed")
    key = saved_key(PAT, host).value
    if not key:
        raise SettingsError(missing_key_reason(PAT, host))
    copied = key_store() != KEY_FILE and not os.path.lexists(key_path(PAT, host))
    if key_store() != KEY_FILE:
        write_key_file(PAT, host, key)
    try:
        write_opencode(path, {**data, "mcp": {**mcp, "servers": {**servers, "mezmo": opencode_entry(url, host)}}})
    except OSError:
        if copied:
            key_path(PAT, host).unlink(missing_ok=True)
        raise
    return path


def remove_opencode_mcp(host: str) -> Optional[Path]:
    """Delete the mcp.servers.mezmo entry setup wrote for host's key. Returns opencode.json when it changed.
    Raises SettingsError for a file it can't read, or OSError."""
    path, data = read_opencode()
    servers = dict(data.get("mcp", {}).get("servers", {}))
    entry = servers.get("mezmo")
    if not opencode_owned(entry) or entry["headers"]["Authorization"] != opencode_header(host):
        return None
    del servers["mezmo"]
    mcp = {**data["mcp"], "servers": servers}
    if not servers:
        del mcp["servers"]
    rest = {**data, "mcp": mcp}
    if not mcp:
        del rest["mcp"]
    write_opencode(path, rest)
    return path


# --- other agents' MCP entries -------------------------------------------------------------------

# These agents read an MCP header only from an environment variable, so their entry names
# MEZMO_MCP_TOKEN and setup tells the user how to set it from the key store: no file holds the token.
# Setup's entry is the one whose Authorization header is exactly the row's reference to that variable:
# any other entry named mezmo is the user's own, and setup neither replaces nor removes it.

MCP_TOKEN_ENV = "MEZMO_MCP_TOKEN"


class McpAgent(NamedTuple):
    name: str  # as signup's --agents names it
    label: str
    binaries: Tuple[str, ...]  # any of these on PATH counts as installed
    folders: object  # () -> the folders whose presence counts as installed
    config: object  # () -> the config file setup edits
    servers: str  # the top-level key that maps server names to entries
    url_key: str
    entry: dict  # the entry for an MCP URL, with "{url}" where the URL goes
    yaml: bool = False  # a YAML config: yaml_set and yaml_remove edit its text in place

    @property
    def auth(self) -> str:
        return self.entry["headers"]["Authorization"]


def _cursor() -> Path:
    return Path.home() / ".cursor"


def _copilot() -> Path:
    home = os.environ.get("COPILOT_HOME", "").strip()
    return Path(home).expanduser() if home else Path.home() / ".copilot"


def _goose() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("APPDATA", str(Path.home()))) / "Block" / "goose" / "config"
    home = os.environ.get("XDG_CONFIG_HOME", "").strip()
    return (Path(home).expanduser() if home else Path.home() / ".config") / "goose"


def _devin() -> Path:
    # Windsurf (Devin Local) reads ~/.config/devin under the home folder, whatever XDG_CONFIG_HOME says; it
    # offers to copy an older ~/.codeium/windsurf/mcp_config.json there.
    return Path.home() / ".config" / "devin"


MCP_AGENTS: Tuple[McpAgent, ...] = (
    # https://cursor.com/docs/context/mcp: headers resolve ${env:NAME}.
    McpAgent("cursor", "Cursor", ("cursor", "cursor-agent"), lambda: (_cursor(),),
             lambda: _cursor() / "mcp.json", "mcpServers", "url",
             {"url": "{url}", "headers": {"Authorization": f"Token ${{env:{MCP_TOKEN_ENV}}}"}}),
    # https://docs.devin.ai/desktop/devin-local/customizations: user scope ~/.config/devin/mcp_config.json;
    # https://docs.devin.ai/cli/extensibility/mcp/configuration: ${env:VAR}. serverUrl is the editor's key.
    McpAgent("windsurf", "Windsurf", ("windsurf",), lambda: (Path.home() / ".codeium" / "windsurf", _devin()),
             lambda: _devin() / "mcp_config.json", "mcpServers", "serverUrl",
             {"serverUrl": "{url}", "headers": {"Authorization": f"Token ${{env:{MCP_TOKEN_ENV}}}"}}),
    # https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/overview: ~/.copilot/mcp-config.json,
    # or under COPILOT_HOME; the CLI and VS Code read it, and expand ${NAME} from the environment.
    McpAgent("copilot", "GitHub Copilot", ("copilot",), lambda: (_copilot(),),
             lambda: _copilot() / "mcp-config.json", "mcpServers", "url",
             {"type": "http", "url": "{url}", "headers": {"Authorization": f"Token ${{{MCP_TOKEN_ENV}}}"},
              "tools": ["*"]}),
    # https://docs.factory.ai/cli/configuration/mcp: user scope ~/.factory/mcp.json; Droid expands ${NAME} in an
    # http server's headers from the environment.
    McpAgent("droid", "Droid", ("droid",), lambda: (Path.home() / ".factory",),
             lambda: Path.home() / ".factory" / "mcp.json", "mcpServers", "url",
             {"type": "http", "url": "{url}", "headers": {"Authorization": f"Token ${{{MCP_TOKEN_ENV}}}"}}),
    # https://goose-docs.ai/docs/guides/config-files: ~/.config/goose/config.yaml (Windows
    # %APPDATA%\Block\goose\config\config.yaml); https://goose-docs.ai/docs/getting-started/using-extensions:
    # extensions.<name> with type streamable_http and uri.
    McpAgent("goose", "Goose", ("goose",), lambda: (_goose(),), lambda: _goose() / "config.yaml", "extensions", "uri",
             {"name": "mezmo", "description": "Mezmo MCP", "type": "streamable_http", "uri": "{url}",
              "headers": {"Authorization": f"Token ${{{MCP_TOKEN_ENV}}}"}, "env_keys": [MCP_TOKEN_ENV],
              "enabled": True, "timeout": 300}, yaml=True),
)


def mcp_agent(name: str) -> McpAgent:
    return next(agent for agent in MCP_AGENTS if agent.name == name)


def _filled(value: object, url: str) -> object:
    if isinstance(value, dict):
        return {key: _filled(item, url) for key, item in value.items()}
    if isinstance(value, list):
        return [_filled(item, url) for item in value]
    return url if value == "{url}" else value


def _owned(agent: McpAgent, entry: object) -> bool:
    headers = entry.get("headers") if isinstance(entry, dict) else None
    return isinstance(headers, dict) and headers.get("Authorization") == agent.auth


def _same_host(url: object, host: str) -> bool:
    try:
        return isinstance(url, str) and api_host(url) == host
    except SettingsError:
        return False


def read_json_config(path: Path, servers: Tuple[str, ...]) -> dict:
    """The JSON object in path ({} when there is none), with the map at the SERVERS keys checked. Raises
    SettingsError for one that is not plain JSON, such as one with comments: setup never rewrites what it
    can't read."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeError) as error:
        raise SettingsError(f"{path} can't be read ({error}); nothing was changed") from error
    try:
        data = json.loads(text) if text.strip() else {}
    except ValueError as error:
        raise SettingsError(f"{path} can't be read as JSON ({error}); nothing was changed") from error
    inner = data
    for key in servers:
        inner = inner.get(key, {}) if isinstance(inner, dict) else None
    if not isinstance(data, dict) or not isinstance(inner, dict):
        raise SettingsError(f"{path} is not the JSON object its agent documents; nothing was changed")
    return data


def write_agent_config(path: Path, text: str) -> None:
    """Replace path's text, keeping its mode (0600 for a new file)."""
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    path.parent.mkdir(parents=True, exist_ok=True)
    write_private(path, text)
    os.chmod(path, mode)


def _json_text(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def set_agent_mcp(name: str, url: str) -> Path:
    """Write the agent's mezmo MCP entry for url, its header naming MEZMO_MCP_TOKEN. Every other key stays.
    Raises SettingsError, with nothing changed, for a file it can't read or a mezmo entry setup did not
    write."""
    agent = mcp_agent(name)
    path = Path(os.path.realpath(agent.config()))
    if agent.yaml:
        write_agent_config(path, yaml_set(path, agent, _filled(agent.entry, url)))
        return path
    data = read_json_config(path, (agent.servers,))
    servers = data.get(agent.servers, {})
    if "mezmo" in servers and not _owned(agent, servers["mezmo"]):
        raise SettingsError(f"{path} already has an MCP server named mezmo that setup did not write; nothing was"
                            " changed")
    write_agent_config(path, _json_text({**data, agent.servers: {**servers, "mezmo": _filled(agent.entry, url)}}))
    return path


def remove_agent_mcp(name: str, host: str) -> Optional[Path]:
    """Delete the agent's mezmo entry setup wrote for host's MCP URL. Returns the file when it changed.
    Raises SettingsError for a file it can't read, or OSError."""
    agent = mcp_agent(name)
    path = Path(os.path.realpath(agent.config()))
    if agent.yaml:
        text = yaml_remove(path, agent, host)
        if text is not None:
            write_agent_config(path, text)
        return path if text is not None else None
    data = read_json_config(path, (agent.servers,))
    servers = dict(data.get(agent.servers, {}))
    entry = servers.get("mezmo")
    if not _owned(agent, entry) or not _same_host(entry.get(agent.url_key), host):
        return None
    del servers["mezmo"]
    write_agent_config(path, _json_text({**data, agent.servers: servers}))
    return path


def remove_mcp_entries(host: str) -> List[Tuple[str, Optional[Path], Optional[str]]]:
    """Take out every MCP entry setup wrote for host: OpenCode's and each MCP_AGENTS row's. One
    (agent label, the file it changed or None, why it could not or None) per agent; one failing stops
    no other."""
    results: List[Tuple[str, Optional[Path], Optional[str]]] = []
    removers = [("OpenCode", lambda: remove_opencode_mcp(host))]
    removers += [(agent.label, lambda agent=agent: remove_agent_mcp(agent.name, host)) for agent in MCP_AGENTS]
    for label, remover in removers:
        try:
            results.append((label, remover(), None))
        except (SettingsError, OSError) as error:
            results.append((label, None, str(error)))
    return results


# A YAML config is edited as text, so the user's comments, order and keys stay. Only a plain block
# mapping is edited: top-level keys, the servers key holding a block mapping of names, each name's
# entry a block below it. Anything else (tabs, flow style at those levels, several documents) is refused.

YAML_KEY = re.compile(r"""^( *)([^\s#'"\[\]{},&*!|>%@`?:-][^:#]*?|"[^"\\]*"|'[^']*')\s*:(?:\s+(.*?))?\s*$""")


def _yaml_content(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith("#")


def _yaml_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _yaml_item(line: str) -> bool:
    """A sequence item: it never starts a key, so it belongs to the key above it."""
    return line.lstrip(" ").startswith(("- ", "-\n")) or line.strip() == "-"


def _yaml_scalar(value: str) -> str:
    value = value.strip()
    if value.startswith('"'):
        try:
            return str(json.loads(value))
        except ValueError:
            return value
    if value.startswith("'") and value.endswith("'") and len(value) > 1:
        return value[1:-1].replace("''", "'")
    return re.sub(r"\s+#.*$", "", value)


def _yaml_lines(value: object, indent: int) -> List[str]:
    pad = " " * indent
    lines: List[str] = []
    for key, item in value.items():  # type: ignore[attr-defined]
        if isinstance(item, dict):
            lines += [f"{pad}{key}:\n", *_yaml_lines(item, indent + 2)]
        elif isinstance(item, list):
            lines += [f"{pad}{key}:\n", *(f"{pad}  - {json.dumps(part)}\n" for part in item)]
        else:
            lines.append(f"{pad}{key}: {json.dumps(item)}\n")
    return lines


class _YamlServers(NamedTuple):
    lines: List[str]
    header: Optional[int]  # the servers key's line, or None
    flow_empty: bool  # written as `key: {}`
    end: int  # one past the block's last content line
    child: Optional[int]  # the children's indent
    mezmo: Optional[Tuple[int, int]]  # [start, end) of the mezmo child, or None
    mezmo_block: bool  # the mezmo child holds a block below its key


def _yaml_servers(path: Path, text: str, key: str) -> _YamlServers:
    """Find the servers key and its mezmo child. Raises SettingsError for YAML this cannot edit safely."""
    refuse = SettingsError(f"{path} is not YAML setup can edit safely (it edits only plain block mappings);"
                           " nothing was changed")
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    header, flow_empty = None, False
    for i, line in enumerate(lines):
        if not _yaml_content(line):
            continue
        if "\t" in line[:len(line) - len(line.lstrip(" \t"))] or line.startswith(("%", "...")) or \
                (line.startswith("---") and any(_yaml_content(earlier) for earlier in lines[:i])):
            raise refuse
        if _yaml_indent(line) or line.startswith("---"):
            continue
        match = YAML_KEY.match(line.rstrip("\n"))
        if match is None:
            if _yaml_item(line):
                continue
            raise refuse
        if _yaml_scalar(match.group(2)) != key:
            continue
        value = (match.group(3) or "").split(" #")[0].strip()
        if header is not None or value not in ("", "{}") and not value.startswith("#"):
            raise refuse
        header, flow_empty = i, value == "{}"
    if header is None or flow_empty:
        return _YamlServers(lines, header, flow_empty, len(lines), None, None, False)
    end, child, mezmo = header + 1, None, None
    for i in range(header + 1, len(lines)):
        line = lines[i]
        if not _yaml_content(line):
            continue
        indent = _yaml_indent(line)
        if indent == 0 and not _yaml_item(line):
            break
        end = i + 1
        if child is None:
            child = indent
        if indent < child:
            raise refuse
        if indent == child and not _yaml_item(line):
            match = YAML_KEY.match(line.rstrip("\n"))
            if match is None:
                raise refuse
            if mezmo is not None and mezmo[1] == -1:
                mezmo = (mezmo[0], i)
            if _yaml_scalar(match.group(2)) == "mezmo":
                mezmo = (i, -1)
    if mezmo is not None and mezmo[1] == -1:
        mezmo = (mezmo[0], end)
    block = False
    if mezmo is not None:
        # The child's own lines end at its last content line: comments after it stay with what follows.
        start, stop = mezmo
        while stop > start + 1 and not _yaml_content(lines[stop - 1]):
            stop -= 1
        mezmo = (start, stop)
        value = (YAML_KEY.match(lines[start].rstrip("\n")).group(3) or "").strip()  # type: ignore[union-attr]
        block = value == "" or value.startswith("#")
    return _YamlServers(lines, header, False, end, child, mezmo, block)


def _yaml_field(lines: List[str], name: str) -> Optional[str]:
    """The last `name: value` among lines, unquoted."""
    found = None
    for line in lines:
        match = YAML_KEY.match(line.rstrip("\n"))
        if match and _yaml_scalar(match.group(2)) == name and match.group(3):
            found = _yaml_scalar(match.group(3))
    return found


def _yaml_owned(agent: McpAgent, found: _YamlServers) -> bool:
    if found.mezmo is None or not found.mezmo_block:
        return False
    return _yaml_field(found.lines[found.mezmo[0] + 1:found.mezmo[1]], "Authorization") == agent.auth


def _read_yaml(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""
    except (OSError, UnicodeError) as error:
        raise SettingsError(f"{path} can't be read ({error}); nothing was changed") from error


def yaml_set(path: Path, agent: McpAgent, entry: dict) -> str:
    """path's text with the agent's servers key holding setup's mezmo entry. Raises SettingsError."""
    found = _yaml_servers(path, _read_yaml(path), agent.servers)
    lines = list(found.lines)
    if found.mezmo is not None and not _yaml_owned(agent, found):
        raise SettingsError(f"{path} already has an MCP server named mezmo that setup did not write; nothing was"
                            " changed")
    if found.header is None:
        lines += [f"{agent.servers}:\n", *_yaml_lines({"mezmo": entry}, 2)]
    elif found.flow_empty:
        lines[found.header:found.header + 1] = [f"{agent.servers}:\n", *_yaml_lines({"mezmo": entry}, 2)]
    elif found.mezmo is not None:
        lines[found.mezmo[0]:found.mezmo[1]] = _yaml_lines({"mezmo": entry}, found.child or 2)
    else:
        lines[found.end:found.end] = _yaml_lines({"mezmo": entry}, found.child or 2)
    text = "".join(lines)
    check = _yaml_servers(path, text, agent.servers)
    if not _yaml_owned(agent, check) or _yaml_field(check.lines[check.mezmo[0]:check.mezmo[1]],  # type: ignore[index]
                                                   agent.url_key) != entry[agent.url_key]:
        raise SettingsError(f"{path} could not be edited safely; nothing was changed")
    return text


def yaml_remove(path: Path, agent: McpAgent, host: str) -> Optional[str]:
    """path's text without setup's mezmo entry for host, or None when it has none."""
    found = _yaml_servers(path, _read_yaml(path), agent.servers)
    if not _yaml_owned(agent, found):
        return None
    start, stop = found.mezmo  # type: ignore[misc]
    if not _same_host(_yaml_field(found.lines[start:stop], agent.url_key), host):
        return None
    lines = found.lines[:start] + found.lines[stop:]
    if not any(_yaml_content(line) for line in lines[found.header + 1:found.end - (stop - start)]):  # type: ignore[operator]
        lines[found.header] = f"{agent.servers}: {{}}\n"  # type: ignore[index]
    return "".join(lines)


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
found = sorted((home / "plugins" / "cache" / "mezmo" / "mezmo-governance").glob("*/mezmo_setup.py"), key=version)
setup = found[-1] if found else Path(INSTALLED)
if not setup.is_file():
    sys.exit("mezmo-setup: no Mezmo plugin for Codex is installed: run codex plugin add mezmo-governance@mezmo")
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
