#!/usr/bin/env python3
"""Set up the Mezmo Codex hooks and the Mezmo MCP: the Mezmo environment and a login or key, checked,
then saved.

    python3 mezmo_setup.py            # ask for the MCP URL, sign in through the browser, check, save
    python3 mezmo_setup.py --sign-in-again   # the same, replacing a login that works
    python3 mezmo_setup.py --key      # a service key instead, asked for at a prompt that shows nothing
    python3 mezmo_setup.py --mcp-url URL --key-file PATH --delete-key-file   # a key, without asking
    python3 mezmo_setup.py --keep-key  # the key setup saved before
    python3 mezmo_setup.py --status   # what is saved, never a key or token
    python3 mezmo_setup.py --remove   # delete the saved key and MCP entry, and turn Mezmo off for Codex

The MCP URL names the environment; the API URL is its API host unless --api-url says otherwise.
Where the environment doesn't offer a browser sign-in yet, setup takes a key, as before. Asked,
the key is read with getpass, so it never shows on screen, in shell history or in a command
line. At a terminal, setup asks for whatever the flags leave out; the mezmo-setup skill hands the
user `~/.mezmo/bin/mezmo-setup` to run that way. --key-file reads the key from a private file
instead (mezmo_key_file.py create-key-file makes one), for a run with no terminal.
It goes to the macOS Keychain, the Linux keyring (secret-tool), or else ~/.mezmo/codex-key (0600).
~/.mezmo/codex.json (0600) holds the URL, whether the ledger is on, and which store has the key,
never the key. Nothing is saved unless both checks pass. Environment variables still win over
what is saved here: see mezmo_settings.py.

Setup also writes [mcp_servers.mezmo] into Codex's config.toml ($CODEX_HOME, default ~/.codex),
with an http_headers_helper that prints the Authorization header from the same key store, so
neither config.toml nor Codex's environment holds the key. It also writes ~/.mezmo/bin/mezmo-setup,
which runs this script from the newest installed plugin, so the command survives plugin updates.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

# mezmo_settings.py sits beside this file, a folder PYTHONSAFEPATH keeps off sys.path.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import mezmo_key_file  # noqa: E402
import mezmo_oauth  # noqa: E402
import mezmo_settings  # noqa: E402
from mezmo_settings import KEY_FILE, KEYCHAIN, SECRET_TOOL  # noqa: E402

try:
    import tomllib  # Python 3.11+; older Pythons edit config.toml without the parse check.
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

PRODUCTION_MCP_URL = "https://mcp.mezmo.com/mcp"
# codex.json's key_store when setup signed in rather than saving a key.
LOGIN = "login"
# The investigate flow's reads. The server also has pipeline tools that make changes, so only these are on.
MCP_TOOLS = ("get_ledger_investigation", "list_ledger_entries")
MCP_MARKER = "# Written by Mezmo setup: run it again to change this table, or with --remove to delete it."
MCP_HEADER = re.compile(r"""^\s*\[\s*mcp_servers\s*\.\s*(?:mezmo|"mezmo"|'mezmo')\s*(\.[^\]]*)?\]\s*(?:#.*)?$""")
TABLE_HEADER = re.compile(r"^\s*\[")
HELPER_FILES = ("mezmo_mcp_headers.py", "mezmo_settings.py", "mezmo_oauth.py")
EXIT_MCP_TAKEN = 4
REQUEST_SECONDS = 15.0
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
STORE_NAMES = {
    KEYCHAIN: "the macOS Keychain",
    SECRET_TOOL: "the desktop keyring (secret-tool)",
    KEY_FILE: "",  # filled in with the path when shown
}

Http = Callable[[str, str, str, Optional[bytes]], Tuple[int, Any]]


class SetupError(Exception):
    pass


class RefuseRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def http(method: str, url: str, key: str, body: Optional[bytes]) -> Tuple[int, Any]:
    """(status, parsed JSON body or None). The key goes only in the Authorization header."""
    scheme = "" if key.lower().startswith(("token ", "bearer ")) else "Token "
    headers = {"Authorization": f"{scheme}{key}", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = Request(url, data=body, headers=headers, method=method)
    try:
        with build_opener(RefuseRedirect).open(request, timeout=REQUEST_SECONDS) as response:
            status, raw = response.status, response.read()
    except HTTPError as error:
        status, raw = error.code, error.read()
    except (URLError, OSError) as error:
        raise SetupError(f"{shown_url(url)} was not reached: {getattr(error, 'reason', error)}") from error
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, None


def shown_url(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.hostname or ''}{f':{parsed.port}' if parsed.port else ''}{parsed.path}"


def check_url(url: str, name: str = "the API URL") -> str:
    url = url.strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise SetupError(f"{name} must have no user name, password, query or fragment")
    if parsed.scheme == "https" and parsed.hostname:
        return url
    if parsed.scheme == "http" and parsed.hostname in LOCAL_HOSTS:
        return url
    raise SetupError(f"{name} must use https://, or http:// to this machine")


def default_mcp_url(api_url: str) -> Optional[str]:
    """Production's MCP URL for the production API; another API has no known MCP URL."""
    return PRODUCTION_MCP_URL if api_url.strip().rstrip("/").lower() == mezmo_settings.DEFAULT_API_URL else None


def mcp_url_for(api_url: str) -> Optional[str]:
    """The MCP URL beside an API URL (mcp.use.dev.mezmo.it beside api.use.dev.mezmo.it), else
    production's for the production API, else None."""
    known = default_mcp_url(api_url)
    if known:
        return known
    host = (urlparse(api_url).hostname or "").lower()
    return f"https://mcp.{host[len('api.'):]}/mcp" if host.startswith("api.") else None


def check_key(key: str) -> str:
    key = key.strip()
    if not key:
        raise SetupError("no key was entered")
    if not (key.isascii() and key.isprintable()):
        raise SetupError("the key holds a character an HTTP header cannot carry")
    return key


def check_governance(api_url: str, key: str, send: Http = http) -> None:
    """The doctor's no-decision check: a status lookup for a made-up decision is 404 when the key is accepted."""
    url = f"{api_url}{mezmo_settings.GOVERNANCE_PATH}?decision_id={uuid.uuid4()}"
    status, _ = send("GET", url, key, None)
    if status == 404:
        return
    if status in (401, 403):
        raise SetupError(f"governance refused the key (HTTP {status}); copy a fresh key from the service account in Mezmo")
    raise SetupError(f"governance answered HTTP {status} at {shown_url(url)}, not 404; check the API URL")


def check_ledger(url: str, key: str, send: Http = http) -> None:
    """An empty batch to the ledger URL: the ledger takes it with 202 {"accepted": 0} and records nothing."""
    status, body = send("POST", url, key, b"[]")
    if status == 202 and isinstance(body, dict) and body.get("accepted") == 0:
        return
    if status in (401, 403):
        raise SetupError(f"the ledger refused the key (HTTP {status})")
    raise SetupError(f"the ledger answered HTTP {status} at {shown_url(url)}, not 202 {{\"accepted\": 0}}")


# --- key stores ---------------------------------------------------------------------------------


def run(args: list, stdin: str = "") -> subprocess.CompletedProcess:
    """Run a store command. A secret only ever travels on stdin, never in args."""
    return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=30, check=False)


def keychain_quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_keychain(key: str) -> None:
    # `security add-generic-password -w <key>` would put the key in the process list. security -i reads
    # the same command from stdin instead, so its argv is only `security -i`.
    command = " ".join(
        ["add-generic-password", "-U", "-s", mezmo_settings.KEYCHAIN_SERVICE, "-a", mezmo_settings.KEYCHAIN_ACCOUNT,
         "-l", keychain_quote("Mezmo AI Governance (Codex)"), "-w", keychain_quote(key)]
    )
    result = run(["security", "-i"], stdin=command + "\n")
    # security -i exits 0 even when the command fails, so read the key back.
    if result.returncode != 0 or mezmo_settings.read_key(KEYCHAIN) != key:
        raise SetupError("the Keychain did not take the key")


def write_secret_tool(key: str) -> None:
    result = run(
        ["secret-tool", "store", "--label=Mezmo AI Governance (Codex)", *mezmo_settings.secret_tool_attributes()],
        stdin=key,
    )
    if result.returncode != 0:
        raise SetupError("secret-tool did not take the key; is a keyring unlocked?")


def private_dir() -> Path:
    folder = mezmo_settings.settings_dir()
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


def write_key_file(key: str) -> None:
    private_dir()
    write_private(mezmo_settings.key_path(), key + "\n")


def delete_key(store: str) -> bool:
    """Delete the key from the store. True when one was there, False when none was. Raises SetupError when the
    store could not be changed, so the caller keeps the settings that name it."""
    try:
        if store == KEYCHAIN:
            code = run(mezmo_settings.keychain_command("delete-generic-password")).returncode
            if code == 44:  # the item is not there
                return False
            if code != 0:
                raise SetupError(f"security exited {code}")
            return True
        if store == SECRET_TOOL:
            # secret-tool clear exits 0 whether or not it found the key.
            code = run(["secret-tool", "clear", *mezmo_settings.secret_tool_attributes()]).returncode
            if code != 0:
                raise SetupError(f"secret-tool exited {code}")
            return True
        path = mezmo_settings.key_path()
        if not os.path.lexists(path):
            return False
        path.unlink()
        return True
    except (OSError, subprocess.SubprocessError) as error:
        raise SetupError(str(error) or type(error).__name__) from error


def store_key(key: str, platform: str = sys.platform) -> str:
    """Save the key in the best store this machine has. Returns the store's name."""
    if platform == "darwin" and shutil.which("security"):
        write_keychain(key)
        return KEYCHAIN
    if platform.startswith("linux") and shutil.which("secret-tool"):
        try:
            write_secret_tool(key)
            return SECRET_TOOL
        except (SetupError, OSError, subprocess.SubprocessError) as error:
            # A keyring that is locked, missing or never answers (TimeoutExpired) counts as no keyring.
            reason = f"secret-tool did not answer within {error.timeout:g} s" if isinstance(error, subprocess.TimeoutExpired) else error
            print(f"{reason}; using a protected file instead")
    write_key_file(key)
    return KEY_FILE


def store_name(store: str) -> str:
    return STORE_NAMES.get(store) or str(mezmo_settings.key_path())


def saved_key(platform: str = sys.platform) -> Tuple[Optional[str], str]:
    """(key, store) for a key setup saved before: the store codex.json names, else, on macOS, the
    Keychain item setup writes. (None, "") when there is none. Never raises."""
    found = mezmo_settings.stored_key()
    if found.value:
        return found.value, found.source
    if found.source or platform != "darwin" or not shutil.which("security"):
        return None, ""
    try:
        key = mezmo_settings.read_key(KEYCHAIN)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, ""
    return (key, KEYCHAIN) if key else (None, "")


# --- Codex's MCP entry -------------------------------------------------------------------------


def codex_config_path() -> Path:
    home = os.environ.get("CODEX_HOME", "").strip()
    return (Path(home).expanduser() if home else Path.home() / ".codex") / "config.toml"


def helper_dir() -> Path:
    return mezmo_settings.settings_dir() / "codex-mcp"


def helper_command() -> str:
    return "python3 " + shlex.quote(str(helper_dir() / HELPER_FILES[0]))


def toml_string(value: str) -> str:
    # A JSON string is a valid TOML basic string.
    return json.dumps(value)


def mcp_block(url: str) -> List[str]:
    return [
        MCP_MARKER,
        "[mcp_servers.mezmo]",
        f"url = {toml_string(url)}",
        f"http_headers_helper = {toml_string(helper_command())}",
        "enabled_tools = [" + ", ".join(toml_string(name) for name in MCP_TOOLS) + "]",
        'default_tools_approval_mode = "auto"',
    ]


def mcp_tables(lines: List[str]) -> Tuple[List[Tuple[int, int]], bool]:
    """([start, end) line ranges of [mcp_servers.mezmo] and its sub-tables, whether setup wrote them).

    A range starts at the marker line when there is one and leaves out the comments and blank lines
    that end it, which may belong to the next table."""
    ranges: List[Tuple[int, int]] = []
    owned = False
    index = 0
    while index < len(lines):
        match = MCP_HEADER.match(lines[index])
        if not match:
            index += 1
            continue
        start, end = index, index + 1
        while end < len(lines) and not TABLE_HEADER.match(lines[end]):
            end += 1
        index = end
        while end > start + 1 and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith("#")):
            end -= 1
        if start > 0 and lines[start - 1].strip() == MCP_MARKER:
            start -= 1
            owned = owned or match.group(1) is None
        ranges.append((start, end))
    return ranges, owned


def parse_toml(text: str, path: Path) -> Optional[dict]:
    if tomllib is None:
        return None
    try:
        return tomllib.loads(text)
    except ValueError as error:
        raise SetupError(f"{path} is not valid TOML ({error}); fix it, then run setup again") from error


def read_codex_config() -> Tuple[Path, str]:
    """(the real config.toml, its text), following a symlink so a dotfiles link stays a link."""
    path = Path(os.path.realpath(codex_config_path()))
    try:
        return path, path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return path, ""
    except (OSError, UnicodeError) as error:
        raise SetupError(f"could not read {path}: {error}") from error


def mcp_taken() -> Optional[str]:
    """Why setup must not write the MCP entry, or None: an [mcp_servers.mezmo] setup did not write."""
    path, text = read_codex_config()
    lines = text.splitlines()
    ranges, owned = mcp_tables(lines)
    data = parse_toml(text, path)
    defined = bool(ranges) or (data is not None and "mezmo" in (data.get("mcp_servers") or {}))
    if defined and not owned:
        return f"{path} already has an MCP server named mezmo that setup did not write"
    if data is not None and "mezmo" in (data.get("mcp_servers") or {}) and not ranges:
        return f"{path} defines the mezmo MCP server in a form setup cannot edit"
    return None


def write_codex_config(path: Path, old: str, new: str) -> Optional[Path]:
    """Replace config.toml with new, keeping the old text in a backup beside it. Returns the backup."""
    backup = None
    mode = 0o600
    if old:
        mode = path.stat().st_mode & 0o777
        backup = path.with_name(path.name + ".mezmo-backup")
        write_private(backup, old)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_private(path, new)
    os.chmod(path, mode)
    return backup


def edit_mcp(url: Optional[str], replace: bool = False) -> Optional[Path]:
    """Write [mcp_servers.mezmo] for url, or with url None delete the one setup wrote. Every other line
    of config.toml stays as it was. Returns the backup, or None when nothing changed."""
    path, text = read_codex_config()
    parse_toml(text, path)
    lines = text.splitlines()
    ranges, owned = mcp_tables(lines)
    if ranges and not owned and not replace:
        if url is None:
            return None
        raise SetupError(f"{path} already has an MCP server named mezmo that setup did not write")
    position = ranges[0][0] if ranges else len(lines)
    for start, end in reversed(ranges):
        del lines[start:end]
        if start < position:
            position -= end - start
    if url is not None:
        block = mcp_block(url)
        if position == len(lines) and lines and lines[-1].strip():
            block = [""] + block
        lines[position:position] = block
    new = "\n".join(lines).rstrip("\n") + "\n" if lines else ""
    if new == text:
        return None
    data = parse_toml(new, path)
    if data is not None and url is not None and (data.get("mcp_servers") or {}).get("mezmo", {}).get("url") != url:
        raise SetupError(f"could not write the mezmo MCP server into {path}; nothing was changed")
    try:
        return write_codex_config(path, text, new)
    except OSError as error:
        raise SetupError(f"could not write {path}: {error}") from error


def install_helper() -> None:
    """Copy the header helper and the settings loader it imports to ~/.mezmo/codex-mcp, a path that a
    plugin update does not move."""
    folder = helper_dir()
    private_dir()
    folder.mkdir(mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    for name in HELPER_FILES:
        write_private(folder / name, (Path(__file__).resolve().parent / name).read_text(encoding="utf-8"))


def remove_helper() -> None:
    folder = helper_dir()
    for name in HELPER_FILES:
        (folder / name).unlink(missing_ok=True)
    try:
        folder.rmdir()
    except OSError:
        pass


def mcp_status() -> str:
    try:
        path, text = read_codex_config()
    except SetupError as error:
        return str(error)
    ranges, owned = mcp_tables(text.splitlines())
    if not ranges:
        return f"not set up in {path}"
    match = re.search(r'^\s*url\s*=\s*"([^"]*)"', "\n".join(text.splitlines()[ranges[0][0]:ranges[0][1]]), re.M)
    url = match.group(1) if match else "no url"
    return f"{url} in {path}" + ("" if owned else " (not written by setup)")


# --- commands -----------------------------------------------------------------------------------


def interactive() -> bool:
    """Whether a person can answer: stdin is a terminal. Never raises."""
    try:
        return sys.stdin.isatty()
    except (AttributeError, OSError, ValueError):
        return False


class Choices:
    """What setup was told on the command line. All None/False: ask, as before."""

    def __init__(self, api_url: Optional[str] = None, mcp_url: Optional[str] = None, key_file: Optional[Path] = None,
                 keep_key: bool = False, replace_mcp: bool = False, ask_key: bool = False,
                 sign_in_again: bool = False) -> None:
        self.api_url, self.mcp_url, self.key_file = api_url, mcp_url, key_file
        self.keep_key, self.replace_mcp, self.ask_key = keep_key, replace_mcp, ask_key
        self.sign_in_again = sign_in_again

    @property
    def asking(self) -> bool:
        return not (self.api_url or self.mcp_url or self.key_file or self.keep_key)


def read_inputs(choices: Choices, old: dict, platform: str) -> Tuple[Optional[str], str, Optional[str], Optional[str]]:
    """(mcp_url or None to skip the MCP, api_url, key, the store the key is already in or None).

    The MCP URL is the one thing asked: it names the Mezmo environment, and the API host sits beside
    it. With no key flag the key is None: setup signs in through the browser instead, where that
    environment offers it; elsewhere it takes a service key, as before the sign-in. At a terminal it
    asks for the MCP URL unless --mcp-url or --api-url gives the environment; without one, nothing
    is asked. A setup run again keeps the environment, and the API URL, it saved before.
    """
    saved = old.get("mcp_url") if isinstance(old.get("mcp_url"), str) else None
    saved_api = old.get("api_url") if isinstance(old.get("api_url"), str) else None
    default = saved or (mcp_url_for(saved_api) if saved_api else PRODUCTION_MCP_URL)
    mcp_url: Optional[str]
    if choices.mcp_url:
        mcp_url = choices.mcp_url
    elif choices.api_url:
        mcp_url = mcp_url_for(choices.api_url)  # None: no MCP is known for that API, as before
    elif choices.asking and interactive():
        prompt = f"Mezmo MCP URL [{default}]: " if default else "Mezmo MCP URL (blank to skip the MCP): "
        mcp_url = input(prompt).strip() or default
    else:
        mcp_url = default
    if mcp_url is not None:
        mcp_url = check_url(mcp_url, "the MCP URL")
    if choices.api_url:
        api_url = check_url(choices.api_url)
    elif saved_api and mcp_url == default:
        api_url = check_url(saved_api)  # the same environment as before: its saved API URL stays
    else:
        derived = api_url_for(mcp_url) if mcp_url else None
        if derived is None:
            raise SetupError(
                "the API URL can't be worked out: "
                + (f"{urlparse(mcp_url).hostname} isn't a Mezmo MCP host" if mcp_url else "there's no MCP URL")
                + "; give --api-url"
            )
        api_url = derived
    if choices.keep_key:
        key, store = saved_key(platform)
        if key is None:
            raise SetupError("no Mezmo key is saved yet, so there is none to keep; give a key file instead")
        return mcp_url, api_url, check_key(key), store
    if choices.key_file is not None:
        try:
            key = mezmo_key_file.read_key_file(choices.key_file)
        except ValueError as error:
            raise SetupError(str(error).rstrip(".")) from error
        return mcp_url, api_url, check_key(key), None
    if choices.ask_key:
        if not interactive():
            raise SetupError("--key asks for the key at a terminal: run this in one, or give --key-file")
        return mcp_url, api_url, check_key(getpass.getpass("Mezmo key (not shown): ")), None
    why = no_sign_in_reason(mcp_url, api_url)
    if why:
        # Here setup takes a key, as it did before the sign-in.
        if choices.sign_in_again or not interactive():
            raise SetupError(f"{why}: run setup with --key, or give --key-file")
        print(f"{why}, so setup uses a Mezmo service key")
        return mcp_url, api_url, check_key(getpass.getpass("Mezmo key (not shown): ")), None
    return mcp_url, api_url, None, None


def no_sign_in_reason(mcp_url: Optional[str], api_url: str) -> Optional[str]:
    """Why setup can't sign in for this environment, or None when it can."""
    if not mcp_url:
        return "with no MCP URL there's no Mezmo environment to sign in to"
    host = mezmo_oauth.host_of(mcp_url)
    if not mezmo_oauth.serves(mcp_url, api_url):
        return f"the {host} login is sent only to its own API host, not to {urlparse(api_url).hostname}"
    state = mezmo_oauth.offers_state(mcp_url)
    if state == "down":
        return f"{host} couldn't be reached to check for a Mezmo sign-in; check the network or VPN and try again"
    if state != "yes":
        return f"{host} doesn't offer a Mezmo sign-in yet"
    return None


def api_url_for(mcp_url: str) -> Optional[str]:
    """The API host beside a Mezmo MCP host (api.use.dev.mezmo.it for mcp.use.dev.mezmo.it), or None
    for a host that isn't an `mcp.` one."""
    host = (urlparse(mcp_url).hostname or "").lower()
    return f"https://api.{host[len('mcp.'):]}" if host.startswith("mcp.") else None


def sign_in(mcp_url: str, again: bool = False) -> Tuple[str, bool]:
    """(`Bearer <token>` for mcp_url's environment, whether it's a new login): the login already
    there, else a new one through the browser, which needs no terminal. `again` always opens the
    browser, to change who is signed in."""
    token = None if again else mezmo_oauth.access_token(mcp_url)
    if token:
        print(f"ok    signed in to {mezmo_oauth.host_of(mcp_url)}")
        return f"Bearer {token}", False
    try:
        tokens = mezmo_oauth.login(mcp_url)
    except (mezmo_oauth.LoginError, OSError) as error:
        raise SetupError(f"signing in to Mezmo failed: {error}") from error
    if not tokens:
        raise SetupError("signing in to Mezmo failed: no login came back")
    print(f"ok    signed in to {mezmo_oauth.host_of(mcp_url)}")
    return f"Bearer {tokens['access_token']}", True


def restore_login(host: str, made: dict, before: Optional[dict]) -> None:
    """Put back the login there was before setup signed in, the one it replaced or none, unless
    someone signed out or in since: then theirs is left alone."""
    try:
        mezmo_oauth.restore(host, made, before)
    except (mezmo_oauth.LoginError, OSError) as error:
        print(f"warn  could not undo the new login: {error}; run {mezmo_oauth.__file__} logout", file=sys.stderr)


def setup(ledger: bool = True, send: Optional[Http] = None, platform: str = sys.platform, choices: Optional[Choices] = None) -> int:
    choices = choices or Choices()
    send = send or http
    old = mezmo_settings.read_config()
    login = new_login = done = False
    made: Optional[dict] = None
    before: Optional[dict] = None
    host = ""
    try:
        mcp_url, api_url, key, kept = read_inputs(choices, old, platform)
        taken = mcp_taken() if mcp_url and not choices.replace_mcp else None
        if taken:
            print(
                f"FAIL  {taken}. Nothing was saved. Remove it, or run setup again with --replace-mcp to replace it"
                " (config.toml is backed up first).", file=sys.stderr,
            )
            return EXIT_MCP_TAKEN
        login = key is None
        if login:
            assert mcp_url is not None  # read_inputs asks for a key when there's no MCP URL
            host = mezmo_oauth.host_of(mcp_url)
            before = mezmo_oauth.load(host)
            key, new_login = sign_in(mcp_url, again=choices.sign_in_again)
            # A new login is saved as soon as the browser hands it back; it's undone below if a
            # check fails or setup is stopped, so a failed setup changes nothing. A login that was
            # only reused, or refreshed on the way, is left as it is.
            made = mezmo_oauth.load(host) if new_login else None
        try:
            check_governance(api_url, key, send)
        except SetupError as error:
            refused = re.search(r"HTTP (401|403)", str(error))
            if login and refused:
                # Not a service key to copy again: the login itself was refused.
                raise SetupError(
                    f"governance refused the login (HTTP {refused.group(1)}); run setup again with "
                    "--sign-in-again to sign in as someone else, or use --key"
                ) from None
            raise
        print("ok    governance accepted the " + ("login" if login else "key"))
        if ledger:
            check_ledger(api_url + mezmo_settings.LEDGER_PATH, key, send)
            print("ok    the ledger accepted the " + ("login" if login else "key"))
        store = LOGIN if login else kept or store_key(key, platform)
        # The new settings are committed before the old store's key is deleted, so a failed save
        # leaves the old setup working.
        config: dict = {"ledger_enabled": ledger, "key_store": store}
        if mcp_url:
            config["mcp_url"] = mcp_url
        if not mcp_url or api_url != api_url_for(mcp_url):
            config["api_url"] = api_url  # not the MCP URL's own API host, so it's kept
        try:
            private_dir()
            write_private(mezmo_settings.config_path(), json.dumps(config, indent=2) + "\n")
        except OSError as error:
            print(f"FAIL  could not save {mezmo_settings.config_path()}: {error}. The previous settings are unchanged.", file=sys.stderr)
            return 1
        done = True
    except (SetupError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL  {error}. Nothing was saved.", file=sys.stderr)
        return 1
    finally:
        # Undone unless the settings were saved: a failed check, a failed save, or setup stopped
        # (Ctrl-C) part way.
        if not done and login and new_login and made is not None:
            restore_login(host, made, before)
    if store == LOGIN:
        print(f"saved the settings in {mezmo_settings.config_path()}; the login is kept apart from them")
    else:
        print(("kept the key in " if kept else "saved the key in ") + f"{store_name(store)}, and the settings in {mezmo_settings.config_path()}")
    try:
        launcher = mezmo_settings.install_launcher()
    except OSError as error:
        print(f"warn  could not write {mezmo_settings.launcher_path()}: {error}", file=sys.stderr)
    else:
        print(f"ok    {launcher} runs this setup again, whatever the plugin's version")
    previous = old.get("key_store")
    if previous in mezmo_settings.KEY_STORES and previous != store:
        try:
            delete_key(previous)
        except SetupError as error:
            print(f"warn  could not delete the old key from {store_name(previous)}: {error}; delete it by hand", file=sys.stderr)
    if not ledger:
        print("the ledger is off; run setup again without --no-ledger to turn it on")
    if any(os.environ.get(name) for name in ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN", "MEZMO_LEDGER_URL", "MEZMO_LEDGER_KEY")):
        print("note: MEZMO_* variables set in this shell still win over these settings")
    code = 0
    mcp_changed = False
    if mcp_url is None:
        # A table setup wrote for an earlier environment would get this key for the old one.
        try:
            removed = edit_mcp(None)
        except (SetupError, OSError) as error:
            print(f"FAIL  could not remove the Mezmo MCP setup wrote before: {error}", file=sys.stderr)
            code = 1
        else:
            if removed:
                print(f"removed the Mezmo MCP setup wrote for an earlier environment ({codex_config_path()})")
        print("skip  the Mezmo MCP: no MCP URL for this API URL; run setup again with --mcp-url to add it")
    else:
        try:
            install_helper()
            config_before = read_codex_config()[1]
            backup = edit_mcp(mcp_url, replace=choices.replace_mcp)
            mcp_changed = read_codex_config()[1] != config_before
        except (SetupError, OSError) as error:
            print(f"FAIL  the Mezmo MCP was not set up: {error}. Governance and the ledger are saved.", file=sys.stderr)
            code = 1
        else:
            print(f"ok    Codex connects to the Mezmo MCP at {mcp_url} as server mezmo ({codex_config_path()})")
            if backup:
                print(f"      the previous config.toml is in {backup}")
    print("next: start a new Codex session, run /hooks, and trust the five Mezmo hooks")
    if mcp_changed:
        # Codex reads [mcp_servers] when a session starts.
        print("Start a new Codex session to use the Mezmo MCP")
    return code


def status(platform: str = sys.platform) -> int:
    config = mezmo_settings.read_config()
    if mezmo_settings.turned_off():
        print("Mezmo is off for Codex: setup --remove turned it off. Run setup again to turn it on.")
    mcp = mezmo_settings.mcp_url()
    print(f"MCP URL: {mcp.value} ({'saved' if mcp.source == 'codex.json' else mcp.source})")
    url = mezmo_settings.governance_url()
    base = url.value[: -len(mezmo_settings.GOVERNANCE_PATH)] if url.value.endswith(mezmo_settings.GOVERNANCE_PATH) else url.value
    print(f"API URL: {base} ({'saved' if url.source.startswith('codex.json') else url.source})")
    print(f"ledger: {'on' if mezmo_settings.ledger_enabled() else 'off'}")
    signed_in = bool(mezmo_settings.login_key().value)
    print(f"login: {'signed in to ' + mezmo_oauth.host_of(mcp.value) if signed_in else 'not signed in'}")
    key, store = saved_key(platform)
    named = config.get("key_store")
    if named == LOGIN and not key:
        print("key: none; the login is used")
    elif key:
        print(f"key: saved in {store_name(store)}")
    elif named in (mezmo_settings.KEYCHAIN, mezmo_settings.SECRET_TOOL):
        # Inside Codex's sandbox the Keychain answers "not found" for a key it holds, so a missing key
        # and an unreadable store look the same here. The key file is readable, so it never lands here.
        print(f"key: codex.json says {store_name(named)}, but it can't be checked from here, as inside Codex's sandbox")
    else:
        print("key: none saved")
    print(f"Codex MCP: {mcp_status()}")
    return 0 if config or key or signed_in else 1


def remove() -> int:
    # Without codex.json nothing records a store, so only a leftover key file is deleted.
    store = mezmo_settings.read_config().get("key_store")
    name = store if store in mezmo_settings.KEY_STORES else KEY_FILE
    try:
        found = delete_key(name)
    except SetupError as error:
        # codex.json stays, so running --remove again still knows which store holds the key.
        print(f"FAIL  could not delete the key from {store_name(name)}: {error}. Nothing else was removed.", file=sys.stderr)
        return 1
    print(f"deleted the key from {store_name(name)}" if found else f"no key was in {store_name(name)}")
    # codex.json stays, saying Mezmo is off: the Mezmo login is shared with Claude Code, so
    # remove leaves it, and without this the hooks would go on using it.
    path = mezmo_settings.config_path()
    try:
        private_dir()  # ~/.mezmo may not exist yet, as before any setup
        write_private(path, json.dumps({"enabled": False}, indent=2) + "\n")
    except OSError as error:
        print(f"FAIL  could not save {path}: {error}", file=sys.stderr)
        return 1
    print(f"turned Mezmo off for Codex in {path}; run setup again to turn it on")
    try:
        backup = edit_mcp(None)
    except SetupError as error:
        print(f"FAIL  {error}; the mezmo MCP server is still in it", file=sys.stderr)
        return 1
    if backup:
        print(f"deleted the mezmo MCP server from {codex_config_path()} (the previous file is in {backup})")
    elif mcp_tables(read_codex_config()[1].splitlines())[0]:
        print(f"left the mezmo MCP server in {codex_config_path()}: setup did not write it")
    remove_helper()
    return 0


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--remove", action="store_true", help="delete the saved key and the MCP entry setup wrote, and turn Mezmo off for Codex")
    parser.add_argument("--status", action="store_true", help="show what is saved, never the key")
    parser.add_argument("--no-ledger", action="store_true", help="save the ledger as off and skip its check")
    parser.add_argument("--mcp-url", help="the Mezmo MCP URL, which names the environment (default: the saved one, else production)")
    parser.add_argument("--api-url", help="the Mezmo API URL, only when it isn't the MCP URL's API host")
    key = parser.add_mutually_exclusive_group()
    key.add_argument("--key-file", type=Path, help="read the key from this private 0600 file; asks nothing")
    key.add_argument("--keep-key", action="store_true", help="use the key setup saved before; asks nothing")
    key.add_argument("--key", dest="ask_key", action="store_true",
                     help="use a service key instead of signing in, asked for at a prompt that shows nothing")
    parser.add_argument("--delete-key-file", action="store_true", help="delete --key-file afterwards, on failure too")
    parser.add_argument("--replace-mcp", action="store_true", help="replace an [mcp_servers.mezmo] setup did not write")
    parser.add_argument("--sign-in-again", action="store_true",
                        help="open the browser to sign in even when signed in, as when signed in as the wrong person")
    args = parser.parse_args(argv)
    try:
        if args.delete_key_file and not args.key_file:
            parser.error("--delete-key-file requires --key-file")
        if args.remove:
            return remove()
        if args.status:
            return status()
        if args.sign_in_again and (args.key_file or args.keep_key or args.ask_key):
            parser.error("--sign-in-again signs in through the browser, so it can't be used with a key")
        choices = Choices(args.api_url, args.mcp_url, args.key_file, args.keep_key, args.replace_mcp, args.ask_key,
                          args.sign_in_again)
        return setup(ledger=not args.no_ledger, choices=choices)
    except (EOFError, KeyboardInterrupt):
        print("\nstopped; nothing was saved", file=sys.stderr)
        return 1
    finally:
        if args.delete_key_file and args.key_file:
            try:
                mezmo_key_file.delete_key_file(args.key_file)
            except FileNotFoundError:
                pass
            except (OSError, ValueError):
                print(f"warn  could not delete {args.key_file}; delete it by hand", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
