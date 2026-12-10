#!/usr/bin/env python3
"""Set up Mezmo for Codex: the ledger and Mezmo MCP with a personal access token, and optionally
Mezmo Governance with its service token. Every key is checked with Mezmo before it is saved.

    python3 mezmo_setup.py                      # ask for the token, and whether to turn governance on
    python3 mezmo_setup.py --key-file PATH --delete-key-file   # the same, without asking
    python3 mezmo_setup.py --governance on --governance-key-file PATH --delete-key-file
    python3 mezmo_setup.py --mcp-url https://mcp.use.dev.mezmo.it/mcp   # another Mezmo environment
    python3 mezmo_setup.py --status            # what is saved, never a key
    python3 mezmo_setup.py --remove            # delete the settings, this environment's keys and the MCP entry

Everything follows one MCP URL: the `url` of [mcp_servers.mezmo] in Codex's config.toml, which this
writes (production unless --mcp-url says otherwise). The ledger and governance use the Mezmo API next
to it (mezmo_settings.py). Keys are saved for that API's host, in the macOS Keychain, the Linux keyring
(secret-tool), or else ~/.mezmo/keys/ (0600), and ~/.mezmo/config.json says what is on, never a key.

Asked, a key is read with getpass, so it never shows on screen, in shell history or in a command
line. At a terminal, setup asks for whatever the flags leave out; the mezmo-setup skill hands the
user `~/.mezmo/bin/mezmo-setup` to run that way. --key-file and --governance-key-file read a key from
a private file instead (mezmo_key_file.py create-key-file makes one), for a run with no terminal.

The MCP entry has an http_headers_helper that prints the Authorization header from the key store, so
neither config.toml nor Codex's environment holds the token. Setup also writes ~/.mezmo/bin/mezmo-setup,
which runs this script from the newest installed plugin, so the command survives plugin updates.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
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
import mezmo_settings  # noqa: E402
from mezmo_settings import KEY_FILE, KEYCHAIN, SECRET_TOOL  # noqa: E402

try:
    import tomllib  # Python 3.11+; older Pythons edit config.toml without the parse check.
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

# The investigate flow's reads. The server also has pipeline tools that make changes, so only these are on.
MCP_TOOLS = ("get_ledger_investigation", "list_ledger_entries")
MCP_MARKER = "# Written by Mezmo setup: run it again to change this table, or with --remove to delete it."
MCP_HEADER = re.compile(r"""^\s*\[\s*mcp_servers\s*\.\s*(?:mezmo|"mezmo"|'mezmo')\s*(\.[^\]]*)?\]\s*(?:#.*)?$""")
TABLE_HEADER = re.compile(r"^\s*\[")
HELPER_FILES = ("mezmo_mcp_headers.py", "mezmo_settings.py")
EXIT_MCP_TAKEN = 4
# The first Codex that hands the header helper only the variables its entry grants (http_headers_helper_env_vars).
MIN_CODEX = (0, 174, 0)
# The variables the MCP entry grants the helper: the one that proves the URL is setup's, Codex's home, and what
# secret-tool needs to reach the Linux keyring (Codex passes a granted helper only HOME, PATH and a few more).
HELPER_GRANTS = (mezmo_settings.CODEX_HELPER_GRANT, "CODEX_HOME", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")
NEW_SESSION = "Quit Codex completely and start it again to use the Mezmo MCP"
ENV_MARKER = "# Written by Mezmo setup for its MCP header helper: --remove deletes it."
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
    # http.client quotes a header value it refuses, which would put the key in a traceback.
    if not (key.isascii() and key.isprintable()):
        raise SetupError("the key holds a character an HTTP header cannot carry")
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


def check_key(key: str) -> str:
    # Also for a key read back from a store: http.client would quote one it refuses, key and all.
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
        raise SetupError(
            f"governance refused the service token (HTTP {status}); {mezmo_settings.GOVERNANCE_WHERE}"
        )
    raise SetupError(f"governance answered HTTP {status} at {shown_url(url)}, not 404; check the API URL")


def check_ledger(url: str, key: str, send: Http = http) -> None:
    """An empty batch to the ledger URL: the ledger takes it with 202 {"accepted": 0} and records nothing."""
    status, body = send("POST", url, key, b"[]")
    if status == 202 and isinstance(body, dict) and body.get("accepted") == 0:
        return
    if status in (401, 403):
        raise SetupError(f"Mezmo refused the personal access token (HTTP {status}); {mezmo_settings.PAT_WHERE}")
    raise SetupError(f"the ledger answered HTTP {status} at {shown_url(url)}, not 202 {{\"accepted\": 0}}")


# --- key stores ---------------------------------------------------------------------------------


def store_name(store: str, kind: str = mezmo_settings.PAT, host: str = "") -> str:
    return STORE_NAMES.get(store) or (str(mezmo_settings.key_path(kind, host)) if host else str(mezmo_settings.settings_dir() / "keys"))


def private_dir() -> Path:
    return mezmo_settings.private_dir()


def write_private(path: Path, text: str) -> None:
    mezmo_settings.write_private(path, text)


def store_key(kind: str, host: str, key: str, store: Optional[str], platform: Optional[str] = None) -> str:
    """Save the key for host in store, the one config.json names, else the best this machine has. Returns the
    store's name. With a store already named, a failed write is an error: moving to another store would leave
    the keys already saved where nothing reads them."""
    recorded = store
    store = store or mezmo_settings.best_store(platform)
    try:
        mezmo_settings.write_key(store, kind, host, key)
    except (mezmo_settings.SettingsError, OSError, subprocess.SubprocessError) as error:
        if recorded or store == KEY_FILE:
            raise SetupError(f"{store_name(store)} did not take the key ({error})") from error
        # A keyring that is locked, missing or never answers counts as no keyring.
        reason = f"{store} did not answer within {error.timeout:g} s" if isinstance(error, subprocess.TimeoutExpired) else error
        print(f"{reason}; using a protected file instead")
        store = KEY_FILE
        mezmo_settings.write_key(store, kind, host, key)
    return store


# --- Codex's MCP entry -------------------------------------------------------------------------


def codex_config_path() -> Path:
    return mezmo_settings.codex_config_path()


def helper_dir() -> Path:
    return mezmo_settings.settings_dir() / "codex-mcp"


def helper_command() -> str:
    """The helper's absolute path: with a grant, Codex runs it directly, not through sh -c."""
    return str(helper_dir() / HELPER_FILES[0])


def codex_version(run: Callable[..., Any] = subprocess.run) -> Tuple[int, ...]:
    """The installed Codex's version. Raises SetupError when it can't be read."""
    try:
        result = run(["codex", "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise SetupError(f"could not run codex --version ({error})") from error
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", result.stdout or "")
    if result.returncode != 0 or not match:
        raise SetupError("could not read the version codex --version printed")
    return tuple(int(part) for part in match.groups())


def require_codex() -> None:
    """Refuse a Codex too old for the helper's grant. One that can't be found only warns: an older Codex never hands
    the helper its variable, so the helper sends nothing; this check only says so up front."""
    minimum = ".".join(map(str, MIN_CODEX))
    try:
        version = codex_version()
    except SetupError as error:
        print(f"warn  {error}: Mezmo MCP needs Codex {minimum} or later", file=sys.stderr)
        return
    if version < MIN_CODEX:
        raise SetupError(
            f"the codex on PATH ({shutil.which('codex') or 'codex'}) is {'.'.join(map(str, version))}, older than {minimum},"
            " which Mezmo needs to keep its token on the MCP URL setup saved. Upgrade it (brew upgrade --cask codex, or"
            " npm install -g @openai/codex) and run setup again. If you run Codex from its app or IDE extension and"
            f" that one is {minimum} or later, run setup again with --skip-codex-check"
        )


def grant_lines(text: str) -> List[str]:
    """Codex's .env without the lines setup wrote."""
    return [line for line in text.splitlines()
            if line.strip() != ENV_MARKER and line.strip() != f"{mezmo_settings.CODEX_HELPER_GRANT}=1"]


def write_grant(present: bool = True) -> bool:
    """Add the helper's variable to Codex's .env (or with present False, take it out), keeping every other line and
    its line endings. Returns whether the file changed. Raises OSError or UnicodeError."""
    path = Path(os.path.realpath(mezmo_settings.codex_env_path()))
    try:
        with open(path, encoding="utf-8", newline="") as handle:
            text = handle.read()
    except FileNotFoundError:
        text = ""
    ending = "\r\n" if "\r\n" in text else "\n"
    lines = grant_lines(text)
    if present:
        lines += [ENV_MARKER, f"{mezmo_settings.CODEX_HELPER_GRANT}=1"]
    new = ending.join(lines).rstrip("\r\n") + ending if any(line.strip() for line in lines) else ""
    if new == text:
        return False
    if not new and not mezmo_settings.codex_env_path().is_symlink():
        path.unlink(missing_ok=True)
        return bool(text)
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            handle.write(new)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return True


def grant_written() -> bool:
    try:
        text = mezmo_settings.codex_env_path().read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return False
    return f"{mezmo_settings.CODEX_HELPER_GRANT}=1" in (line.strip() for line in text.splitlines())


def toml_string(value: str) -> str:
    # A JSON string is a valid TOML basic string.
    return json.dumps(value)


def mcp_block(url: str) -> List[str]:
    return [
        MCP_MARKER,
        "[mcp_servers.mezmo]",
        f"url = {toml_string(url)}",
        f"http_headers_helper = {toml_string(helper_command())}",
        "http_headers_helper_env_vars = [" + ", ".join(toml_string(name) for name in HELPER_GRANTS) + "]",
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


def restore_codex_config(path: Path, text: str) -> None:
    """Put config.toml back as it was before this run."""
    if not text:
        path.unlink(missing_ok=True)
        return
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    write_private(path, text)
    os.chmod(path, mode)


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
    source = Path(__file__).resolve().parent
    # The settings loader first (an older helper works with the new one), the helper last, each replaced in one step
    # and the helper already executable, since Codex runs it directly: a failure leaves the previous helper whole.
    for name in reversed(HELPER_FILES):
        text = (source / name).read_text(encoding="utf-8")
        temporary = folder / f".{name}.{os.getpid()}.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700 if name == HELPER_FILES[0] else 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.chmod(temporary, 0o700 if name == HELPER_FILES[0] else 0o600)
            os.replace(temporary, folder / name)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise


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
    """What setup was told on the command line. None: keep what is saved, or ask at a terminal."""

    def __init__(self, mcp_url: Optional[str] = None, key_file: Optional[Path] = None, keep_key: bool = False,
                 governance: Optional[bool] = None, governance_key_file: Optional[Path] = None,
                 replace_mcp: bool = False, ledger: Optional[bool] = None,
                 keep_output_for: Optional[str] = None, skip_codex_check: bool = False) -> None:
        self.mcp_url, self.key_file, self.keep_key = mcp_url, key_file, keep_key
        self.governance, self.governance_key_file, self.replace_mcp = governance, governance_key_file, replace_mcp
        self.ledger = ledger
        # setup's --keep-output-for text: None keeps what is saved.
        self.keep_output_for = keep_output_for
        self.skip_codex_check = skip_codex_check


def read_key(path: Path) -> str:
    try:
        return check_key(mezmo_key_file.read_key_file(path))
    except ValueError as error:
        raise SetupError(str(error).rstrip(".")) from error


def current_mcp_url() -> str:
    """The MCP URL Codex connects to now: setup's entry, else production's."""
    return mezmo_settings.mcp_url(mezmo_settings.CODEX).value or mezmo_settings.PRODUCTION_MCP_URL


def read_pat(choices: Choices, host: str, ask: bool) -> Tuple[str, bool]:
    """(the personal access token, whether it is the one already saved for host)."""
    if choices.key_file is not None:
        return read_key(choices.key_file), False
    saved = mezmo_settings.saved_key(mezmo_settings.PAT, host).value
    if choices.keep_key or (saved and not ask):
        if not saved:
            raise SetupError(f"no personal access token is saved for {host}, so there is none to keep; {mezmo_settings.PAT_WHERE}")
        return check_key(saved), True
    if not ask:
        raise SetupError(
            f"no personal access token to save for {host}: {mezmo_settings.PAT_WHERE}, then run this in a terminal"
            " or give --key-file"
        )
    hint = " (Enter keeps the saved one)" if saved else ""
    entered = getpass.getpass(f"Mezmo personal access token for {host}{hint}; create one in Mezmo under User Preferences > Access Tokens (not shown): ").strip()
    if not entered and saved:
        return check_key(saved), True
    return check_key(entered), False


def read_governance(choices: Choices, host: str, ask: bool, was_on: bool) -> Tuple[bool, Optional[str], bool]:
    """(governance on, its service token or None, whether the token is the one already saved)."""
    on = choices.governance
    if on is None:
        on = was_on
        if ask:
            answer = input(f"Check tool calls in {host} with Mezmo Governance, for Codex and the Claude Code plugin?"
                           f" [{'Y/n' if was_on else 'y/N'}]: ").strip().lower()
            on = was_on if not answer else answer.startswith("y")
    if not on:
        return False, None, False
    if choices.governance_key_file is not None:
        return True, read_key(choices.governance_key_file), False
    saved = mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, host).value
    if saved and not ask:
        return True, check_key(saved), True
    if not ask:
        raise SetupError(
            f"governance is on, but no service token is saved for {host}: {mezmo_settings.GOVERNANCE_WHERE},"
            " then run this in a terminal or give --governance-key-file"
        )
    hint = " (Enter keeps the saved one)" if saved else ""
    entered = getpass.getpass(
        f"Mezmo Governance service token for {host}{hint}; the token of the service account bound to your agent,"
        " from Organization > API Keys in Mezmo (not shown): "
    ).strip()
    if not entered and saved:
        return True, check_key(saved), True
    return True, check_key(entered), False


def codex_set_up() -> bool:
    """Whether this setup already wrote Codex's [mcp_servers.mezmo] entry."""
    try:
        return mcp_tables(read_codex_config()[1].splitlines())[1]
    except SetupError:
        return False


def switches_off_only(choices: Choices) -> bool:
    """A run that only turns governance or the ledger off: it needs no token and no request to Mezmo, so an
    expired token or an outage can't keep governance on."""
    told = (choices.governance, choices.ledger)
    return False in told and True not in told and choices.key_file is None and not choices.keep_key \
        and choices.governance_key_file is None and not choices.mcp_url and not choices.replace_mcp \
        and choices.keep_output_for is None


def switch_off(old: dict, choices: Choices) -> int:
    """Save only the switches; the keys, the MCP entry and the launcher stay as they are."""
    config = dict(old)
    host = None
    if choices.governance is False:
        # Per environment, like its keys: off for this MCP URL's, every other as it was.
        # With an MCP URL that leads to no environment, off for every one: the hooks would block otherwise.
        host = mezmo_settings.client_api_host(mezmo_settings.CODEX)
        config = mezmo_settings.with_governance(config, host, False)
    if choices.ledger is False:
        config["ledger"] = False
    try:
        mezmo_settings.write_config(config)
    except OSError as error:
        print(f"FAIL  could not save {mezmo_settings.config_path()}: {error}. The previous settings are unchanged.", file=sys.stderr)
        return 1
    governance = "" if choices.governance is not False else (
        f", Mezmo Governance is off for {host}" if host else ", Mezmo Governance is off for every environment")
    print(f"ok    the ledger is {'on' if config.get('ledger', True) is not False else 'off'}{governance} (shared with"
          " the Claude Code plugin); nothing else changed")
    return 0


def setup(ledger: Optional[bool] = None, send: Optional[Http] = None, platform: Optional[str] = None,
          choices: Optional[Choices] = None) -> int:
    # Read at call time, not import time, so a patched sys.platform reaches it.
    platform = platform or sys.platform
    choices = choices or Choices()
    send = send or http
    old = mezmo_settings.read_config() or {}
    if old.get("unreadable"):
        print(f"FAIL  {mezmo_settings.config_path()} can't be read. Fix or delete it, then run setup again."
              " Nothing was saved.", file=sys.stderr)
        return 1
    # Only once Codex is set up: a first setup told --governance off still asks for the token and saves everything,
    # even when the Claude Code plugin already wrote the shared config.json.
    if old and ledger is None and switches_off_only(choices) and codex_set_up():
        return switch_off(old, choices)
    try:
        if not choices.skip_codex_check:
            require_codex()
    except SetupError as error:
        print(f"FAIL  {error}. Nothing was saved.", file=sys.stderr)
        return 1
    # As saved unless told: a rerun to change one thing leaves the rest alone.
    told_ledger = ledger is not None or choices.ledger is not None
    ledger = ledger if ledger is not None else choices.ledger if choices.ledger is not None else old.get("ledger", True) is not False
    ask = interactive()
    if choices.governance is False and choices.governance_key_file is not None:
        print("warn  --governance off: the --governance-key-file token is not used", file=sys.stderr)
    saved: list = []
    try:
        if choices.mcp_url:
            mcp_url = check_url(choices.mcp_url, "the MCP URL")
        else:
            try:
                mcp_url = current_mcp_url()
            except mezmo_settings.SettingsError as error:
                if not choices.replace_mcp:
                    raise SetupError(f"{error}. Give --mcp-url, or --replace-mcp to replace that entry") from error
                mcp_url = mezmo_settings.PRODUCTION_MCP_URL
        try:
            base, host = mezmo_settings.api_base(mcp_url), mezmo_settings.api_host(mcp_url)
        except mezmo_settings.SettingsError as error:
            raise SetupError(str(error)) from error
        taken = mcp_taken() if not choices.replace_mcp else None
        if taken:
            print(
                f"FAIL  {taken}. Nothing was saved. Remove it, or run setup again with --replace-mcp to replace it"
                " (config.toml is backed up first).", file=sys.stderr,
            )
            return EXIT_MCP_TAKEN
        pat, pat_kept = read_pat(choices, host, ask)
        governance, governance_key, governance_kept = read_governance(
            choices, host, ask, mezmo_settings.governance_decided(old, host) is True)
        check_ledger(base + mezmo_settings.LEDGER_PATH, pat, send)
        print(f"ok    Mezmo ({host}) accepted the personal access token")
        if governance and governance_key:
            check_governance(base, governance_key, send)
            print(f"ok    Mezmo Governance ({host}) accepted the service token")
        store = old.get("key_store") if old.get("key_store") in mezmo_settings.KEY_STORES else None
        if not pat_kept:
            store = store_key(mezmo_settings.PAT, host, pat, store, platform)
            saved.append("the personal access token")
        if governance and governance_key and not governance_kept:
            store = store_key(mezmo_settings.GOVERNANCE, host, governance_key, store, platform)
    except (SetupError, OSError, subprocess.SubprocessError, mezmo_settings.SettingsError) as error:
        tail = f"Only {saved[0]} was saved; the settings are unchanged" if saved else "Nothing was saved"
        print(f"FAIL  {error}. {tail}.", file=sys.stderr)
        return 1
    # Shared with the Claude Code plugin, which may have changed it while this run waited at a prompt: read again,
    # and change only what this run was told or asked.
    current = mezmo_settings.read_config() or {}
    config = dict(old if current.get("unreadable") else current)
    config["key_store"] = store or mezmo_settings.best_store(platform)
    if told_ledger or "ledger" not in config:
        config["ledger"] = ledger
    if choices.governance is not None or ask or mezmo_settings.governance_decided(config, host) is None:
        # This environment's switch only: every other keeps its own.
        config = mezmo_settings.with_governance(config, host, governance)
    if choices.keep_output_for is not None:
        listed = mezmo_settings.parse_keep_output_for(choices.keep_output_for)
        if listed is None:
            config.pop("keep_output_for", None)
        else:
            config["keep_output_for"] = listed
    ledger, governance = config["ledger"] is not False, mezmo_settings.governance_decided(config, host) is True
    try:
        mezmo_settings.write_config(config)
    except OSError as error:
        print(f"FAIL  could not save {mezmo_settings.config_path()}: {error}. The previous settings are unchanged.", file=sys.stderr)
        return 1
    print(f"saved the keys for {host} in {store_name(config['key_store'])}, and the settings in {mezmo_settings.config_path()}")
    print(f"ok    the ledger is {'on' if ledger else 'off'}, Mezmo Governance is {'on' if governance else 'off'} for"
          f" {host} (shared with the Claude Code plugin)")
    print(f"ok    {mezmo_settings.keep_output_line()}")
    if choices.keep_output_for is not None and mezmo_settings.keeps_outside_default():
        print(f"warn  {mezmo_settings.KEEP_OUTPUT_WARNING}", file=sys.stderr)
    try:
        launcher = mezmo_settings.install_launcher()
    except OSError as error:
        print(f"warn  could not write {mezmo_settings.launcher_path()}: {error}", file=sys.stderr)
    else:
        print(f"ok    {launcher} runs this setup again, whatever the plugin's version")
    code = 0
    mcp_changed = False
    try:
        # The entry, then the helper, with the entry put back if the helper can't be copied: an older setup's entry runs
        # the helper through python3, and the new helper sends nothing without the grant, so neither half alone works.
        grant_changed = write_grant()
        config_path, before = read_codex_config()
        backup = edit_mcp(mcp_url, replace=choices.replace_mcp)
        mcp_changed = read_codex_config()[1] != before or grant_changed
        try:
            install_helper()
        except OSError as error:
            if not mcp_changed:
                raise SetupError(f"could not copy the header helper ({error})") from error
            try:
                restore_codex_config(config_path, before)
            except OSError as second:
                # Never make the older helper executable instead: it sends the token without the grant.
                raise SetupError(
                    f"could not copy the header helper ({error}), nor put config.toml back ({second}): the Mezmo MCP"
                    " is off until setup runs again"
                ) from second
            raise SetupError(f"could not copy the header helper ({error}); config.toml is as it was") from error
    except (SetupError, OSError, UnicodeError) as error:
        print(f"FAIL  the Mezmo MCP was not set up: {error}. The keys and settings are saved.", file=sys.stderr)
        code = 1
        # Nothing Codex reads changed in a way that works yet, so a restart would not help.
        mcp_changed = False
    else:
        print(f"ok    Codex connects to the Mezmo MCP at {mcp_url} as server mezmo ({codex_config_path()})")
        if backup:
            print(f"      the previous config.toml is in {backup}")
    print("next: quit Codex completely and start it again, run /hooks, and trust the five Mezmo hooks")
    if mcp_changed:
        # Codex reads .env only when its process starts, and an app or IDE extension keeps running across sessions.
        print(f"{NEW_SESSION}: the app, the IDE extension and every codex, since it reads .env only when it starts")
    return code


def status(platform: Optional[str] = None) -> int:
    config = mezmo_settings.read_config()
    try:
        url = mezmo_settings.mcp_url(mezmo_settings.CODEX)
    except mezmo_settings.SettingsError as error:
        print(f"FAIL: {error}")
        return 1
    print(f"MCP URL: {url.value} ({'from ' + url.source if url.source != 'default' else 'default, nothing saved'})")
    try:
        host = mezmo_settings.api_host(url.value or "")
    except mezmo_settings.SettingsError as error:
        print(f"FAIL: {error}")
        return 1
    if config is None:
        print("not set up: run ~/.mezmo/bin/mezmo-setup")
        return 1
    if config.get("unreadable"):
        print(f"FAIL: {mezmo_settings.config_path()} can't be read, so the ledger is off and governance blocks every"
              " call. Fix or delete it, then run setup again.")
        return 1
    print(f"Mezmo API: {mezmo_settings.api_base(url.value or '')}")
    print(f"ledger: {'on' if mezmo_settings.ledger_enabled() else 'off'}")
    if mezmo_settings.ledger_enabled():
        print(mezmo_settings.keep_output_line())
        if mezmo_settings.keeps_outside_default():
            print(f"  warning: {mezmo_settings.KEEP_OUTPUT_WARNING}")
    print(f"governance for {host}: {'on' if mezmo_settings.governance_on_for(host) else 'off'}")
    elsewhere = mezmo_settings.governance_elsewhere(config, host)
    if elsewhere:
        print(f"  also on for: {', '.join(elsewhere)}")
    store = config.get("key_store")
    for kind, name, where in (
        (mezmo_settings.PAT, "personal access token", mezmo_settings.PAT_WHERE),
        (mezmo_settings.GOVERNANCE, "governance service token", mezmo_settings.GOVERNANCE_WHERE),
    ):
        if kind == mezmo_settings.GOVERNANCE and not mezmo_settings.governance_on_for(host):
            continue
        if mezmo_settings.saved_key(kind, host).value:
            print(f"{name} for {host}: saved in {store_name(store, kind, host)}")
        elif store in (KEYCHAIN, SECRET_TOOL):
            # Inside Codex's sandbox the Keychain answers "not found" for a key it holds, so a missing key
            # and an unreadable store look the same here. The key file is readable, so it never lands here.
            print(f"{name} for {host}: can't be checked from here, as inside Codex's sandbox")
        else:
            print(f"{name} for {host}: none saved ({where})")
    print(f"Codex MCP: {mcp_status()}")
    problem = grant_problem()
    if problem:
        print(f"FAIL: {problem}. Run setup again.")
        return 1
    return 0


def grant_problem() -> Optional[str]:
    """Why the helper won't get its variable from the entry setup wrote, or None."""
    try:
        path, text = read_codex_config()
    except SetupError as error:
        return str(error)
    lines = text.splitlines()
    ranges, owned = mcp_tables(lines)
    if not ranges or not owned:
        return None
    table = "\n".join(lines[ranges[0][0]:ranges[0][1]])
    if not re.search(r"^\s*http_headers_helper_env_vars\s*=.*" + re.escape(mezmo_settings.CODEX_HELPER_GRANT), table, re.M):
        return (f"the mezmo entry in {path} is from an older setup: it sends the token to any URL a profile, a project's"
                " .codex/config.toml or -c sets for mezmo")
    if not grant_written():
        return (f"{mezmo_settings.codex_env_path()} doesn't set {mezmo_settings.CODEX_HELPER_GRANT}, so Codex's Mezmo MCP"
                " gets no token")
    return None


def remove() -> int:
    config = mezmo_settings.read_config() or {}
    # With config.json unreadable or gone, the keys are still where this machine keeps them.
    store = config.get("key_store") if config.get("key_store") in mezmo_settings.KEY_STORES else mezmo_settings.best_store()
    try:
        host: Optional[str] = mezmo_settings.api_host(current_mcp_url())
    except mezmo_settings.SettingsError as error:
        host = None
        print(f"warn  {error}; this environment's tokens were not found, so they stay in the store", file=sys.stderr)
    if host:
        for kind in mezmo_settings.KINDS:
            try:
                found = mezmo_settings.delete_key(store, kind, host)
            except mezmo_settings.SettingsError as error:
                # config.json stays, so running --remove again still knows which store holds the keys.
                print(f"FAIL  could not delete the {kind} key for {host}: {error}. Nothing else was removed.", file=sys.stderr)
                return 1
            if found:
                print(f"deleted the {kind} key for {host} from {store_name(store, kind, host)}")
        # Other agents' entries that signup wrote for this environment (OpenCode, Cursor and the rest).
        for label, changed, error in mezmo_settings.remove_mcp_entries(host):
            if error:
                print(f"warn  the mezmo MCP server stays in {label}'s config: {error}", file=sys.stderr)
            elif changed:
                print(f"deleted the mezmo MCP server from {changed}, {label}'s config")
    path = mezmo_settings.config_path()
    if os.path.lexists(path):
        path.unlink()
        print(f"deleted {path}")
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
    try:
        write_grant(present=False)
    except (OSError, UnicodeError) as error:
        print(f"warn  could not take {mezmo_settings.CODEX_HELPER_GRANT} out of {mezmo_settings.codex_env_path()}: {error}",
              file=sys.stderr)
    print("Mezmo is off for Codex and the Claude Code plugin, which share ~/.mezmo/config.json. Tokens saved for"
          " other Mezmo environments stay.")
    return 0


def main(argv: Optional[list] = None) -> int:
    # No abbreviations: --key must never be read as --key-file, or any other option.
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--remove", action="store_true", help="delete the settings, this environment's keys and the MCP entry")
    parser.add_argument("--status", action="store_true", help="show what is saved, never a key")
    parser.add_argument("--ledger", choices=("on", "off"), help="turn the ledger on or off (default: as saved, else on)")
    parser.add_argument("--no-ledger", action="store_true", help="the same as --ledger off")
    parser.add_argument(
        "--keep-output-for", metavar="TOOLS",
        help="comma-separated tools whose output the ledger records: an MCP server's name (mezmo), a tool (Bash) or a"
        " pattern (mcp__github__*); 'default' records only the Mezmo MCP server's, '' none (default: as saved)",
    )
    parser.add_argument("--mcp-url", help="the Mezmo MCP URL (default: the one Codex uses now, else production's)")
    key = parser.add_mutually_exclusive_group()
    key.add_argument("--key-file", type=Path, help="read the personal access token from this private 0600 file")
    key.add_argument("--keep-key", action="store_true", help="use the personal access token saved for this environment")
    parser.add_argument("--governance", choices=("on", "off"),
                        help="turn Mezmo Governance on or off for this MCP URL's Mezmo environment (default: as saved, else off)")
    parser.add_argument("--governance-key-file", type=Path, help="read the governance service token from this private 0600 file")
    parser.add_argument("--delete-key-file", action="store_true", help="delete the key files afterwards, on failure too")
    parser.add_argument("--replace-mcp", action="store_true", help="replace an [mcp_servers.mezmo] setup did not write")
    parser.add_argument(
        "--skip-codex-check", action="store_true",
        help="don't check the codex on PATH: for a Codex app or IDE extension newer than that codex",
    )
    args = parser.parse_args(argv)
    files = [path for path in (args.key_file, args.governance_key_file) if path is not None]
    try:
        if args.delete_key_file and not files:
            parser.error("--delete-key-file requires --key-file or --governance-key-file")
        if args.remove:
            return remove()
        if args.status:
            return status()
        governance = None if args.governance is None else args.governance == "on"
        ledger = False if args.no_ledger else None if args.ledger is None else args.ledger == "on"
        choices = Choices(args.mcp_url, args.key_file, args.keep_key, governance, args.governance_key_file,
                          args.replace_mcp, ledger, args.keep_output_for, args.skip_codex_check)
        return setup(choices=choices)
    except (EOFError, KeyboardInterrupt):
        print("\nstopped; nothing was saved", file=sys.stderr)
        return 1
    except mezmo_settings.SettingsError as error:
        print(f"FAIL  {error}", file=sys.stderr)
        return 1
    finally:
        if args.delete_key_file:
            for path in files:
                try:
                    mezmo_key_file.delete_key_file(path)
                except FileNotFoundError:
                    pass
                except (OSError, ValueError):
                    print(f"warn  could not delete {path}; delete it by hand", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
