#!/usr/bin/env python3
"""Set up Mezmo for Codex: the ledger, Mezmo MCP and, optionally, Mezmo Governance with one personal
access token. Every key is checked with Mezmo before it is saved. For governance, setup registers an
agent for the token (mezmo_settings.connect_agent) and turns governance on only once a test call
passes, or on a governance service token: setup records which one per environment and keeps the other saved.

    python3 mezmo_setup.py                      # ask for the token, and whether to turn governance on
    python3 mezmo_setup.py --key-file PATH --delete-key-file   # the same, without asking
    python3 mezmo_setup.py --key-file PATH --delete-key-file --governance on
    python3 mezmo_setup.py --mcp-url https://mcp.use.dev.mezmo.it/mcp   # another Mezmo environment
    python3 mezmo_setup.py --status            # what is saved, never a key
    python3 mezmo_setup.py --preview           # what setup would write and what Mezmo records; writes nothing
    python3 mezmo_setup.py --remove            # delete the settings, this environment's keys and the MCP entry
    python3 mezmo_setup.py --scan [--json]     # what this machine could send to Mezmo; reads only, changes nothing;
                                               # experimental: only when MEZMO_EXPERIMENTAL names scan
    python3 mezmo_setup.py --telemetry on       # send Codex's OpenTelemetry to Mezmo ([otel]); --telemetry off undoes it
    python3 mezmo_setup.py --first-pipeline [--source http] [--apply]
                                               # preview, or with --apply create, a first pipeline (mezmo_pipeline.py);
                                               # experimental: only when MEZMO_EXPERIMENTAL names first-pipeline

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
import json
import os
import re
import shutil
import string
import subprocess
import sys
import uuid
from http.client import HTTPException
from pathlib import Path
from typing import Any, Callable, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import ParseResult, urlparse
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

# The investigate flow's reads and the governance decision reads that confirm a governed call. The server also has
# pipeline tools that make changes, so only these are on.
MCP_TOOLS = ("get_ledger_investigation", "list_ledger_entries", "list_governance_decision", "get_governance_decision")
MCP_MARKER = "# Written by Mezmo setup: run it again to change this table, or with --remove to delete it."
MCP_HEADER = re.compile(r"""^\s*\[\s*mcp_servers\s*\.\s*(?:mezmo|"mezmo"|'mezmo')\s*(\.[^\]]*)?\]\s*(?:#.*)?$""")
MCP_ROOT = ("mcp_servers", "mezmo")
BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
HELPER_FILES = ("mezmo_mcp_headers.py", "mezmo_settings.py")
EXIT_MCP_TAKEN = 4
# Codex's OpenTelemetry export to Mezmo: the [otel] table setup writes, the ingestion key's entry in the key store
# and the headers helper that prints it (mezmo_otel_headers.py names the same three), so config.toml holds no key.
OTEL_ENDPOINT = "https://logs.mezmo.com/otel"
OTEL_HOST = "logs.mezmo.com"
OTEL_KIND = "otel-ingestion"
OTEL_SIGNALS = (("exporter", "logs"), ("trace_exporter", "traces"), ("metrics_exporter", "metrics"))
OTEL_MARKER = "# Written by Mezmo setup: run it with --telemetry off to delete this table, or again to change it."
OTEL_HEADER = re.compile(r"""^\s*\[\s*(?:otel|"otel"|'otel')\s*(\.[^\]]*)?\]\s*(?:#.*)?$""")
OTEL_FILES = ("mezmo_otel_headers.py", "mezmo_settings.py")
OTEL_ROOT = ("otel",)
# The keys setup writes in each table it owns (mcp_block, otel_block): it deletes only these, and any other key in its
# table, plain or dotted, is someone else's, which stops a delete instead of going with the table.
SETUP_KEYS = {
    MCP_ROOT: ("url", "http_headers_helper", "http_headers_helper_env_vars", "enabled_tools", "default_tools_approval_mode"),
    OTEL_ROOT: tuple(key for key, _ in OTEL_SIGNALS) + ("headers_helper", "tool_result"),
}
# The values of the MCP keys that differ by machine, URL or setup version: one string, or one line of strings. Every
# other key of setup's must hold exactly what setup writes: an inline table with one more setting is someone else's.
TOML_STRING = r'"(?:[^"\\\x00-\x1f]|\\.)*"'
MCP_VALUE_SHAPES = {
    "url": re.compile(TOML_STRING),
    "http_headers_helper": re.compile(TOML_STRING),
    "http_headers_helper_env_vars": re.compile(rf"\[ *(?:{TOML_STRING} *(?:, *{TOML_STRING} *)*,? *)?\]"),
    "enabled_tools": re.compile(rf"\[ *(?:{TOML_STRING} *(?:, *{TOML_STRING} *)*,? *)?\]"),
}
# What an OTLP header list carries: the characters Claude Code's telemetry setup takes (mezmo_common.py).
INGESTION_KEY_CHARS = frozenset(string.ascii_letters + string.digits + "-_.~+/")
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


class AdminNeeded(SetupError):
    """A governance failure only a Mezmo admin can fix: lines says what to ask for, and a message to send them."""

    def __init__(self, detail: str, lines: List[str]) -> None:
        super().__init__(detail)
        self.lines = lines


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
        try:
            with build_opener(RefuseRedirect).open(request, timeout=REQUEST_SECONDS) as response:
                status, raw = response.status, response.read()
        except HTTPError as error:
            status, raw = error.code, error.read()
    except HTTPException as error:
        # A reply cut short (IncompleteRead) or malformed: no answer, like a network failure.
        raise SetupError(f"{shown_url(url)} was not reached: the reply was cut short ({type(error).__name__})") from error
    except (URLError, OSError) as error:
        raise SetupError(f"{shown_url(url)} was not reached: {getattr(error, 'reason', error)}") from error
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, None


def readable_url(url: str) -> Optional[ParseResult]:
    """URL parsed, or None when urlparse or its port cannot read it, such as an unclosed IPv6 bracket."""
    try:
        parsed = urlparse(url)
        parsed.port  # noqa: B018 - raises ValueError on a port it cannot read
    except ValueError:
        return None
    return parsed


def shown_url(url: str) -> str:
    parsed = readable_url(url)
    if parsed is None:
        return "(a URL that cannot be read)"
    return f"{parsed.scheme}://{parsed.hostname or ''}{f':{parsed.port}' if parsed.port else ''}{parsed.path}"


def check_url(url: str, name: str = "the API URL") -> str:
    url = url.strip().rstrip("/")
    parsed = readable_url(url)
    if parsed is None:
        raise SetupError(f"{name} cannot be read as a URL")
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


class ServiceTokenRefused(SetupError):
    """Mezmo answered 401 or 403 to a governance service token."""


class LedgerKeyRefused(SetupError):
    """Mezmo answered 401 or 403 to the key sent to the ledger."""


def check_governance(api_url: str, key: str, send: Http = http) -> None:
    """The doctor's no-decision check: a status lookup for a made-up decision is 404 when the key is accepted."""
    url = f"{api_url}{mezmo_settings.GOVERNANCE_PATH}?decision_id={uuid.uuid4()}"
    status, _ = send("GET", url, key, None)
    if status == 404:
        return
    if status in (401, 403):
        raise ServiceTokenRefused(
            f"governance refused the service token (HTTP {status}); {mezmo_settings.GOVERNANCE_WHERE}"
        )
    raise SetupError(f"governance answered HTTP {status} at {shown_url(url)}, not 404; check the API URL")


def check_ledger(url: str, key: str, send: Http = http, kind: str = mezmo_settings.PAT) -> None:
    """An empty batch to the ledger URL: the ledger takes it with 202 {"accepted": 0} and records nothing. kind
    names the key in a refusal."""
    status, body = send("POST", url, key, b"[]")
    accepted = body.get("accepted") if isinstance(body, dict) else None
    # The number 0 only: in Python False == 0 and 0.0 == 0, and neither is how the ledger answers.
    if status == 202 and type(accepted) is int and accepted == 0:
        return
    if status in (401, 403):
        where = mezmo_settings.PAT_WHERE if kind == mezmo_settings.PAT else mezmo_settings.GOVERNANCE_WHERE
        raise LedgerKeyRefused(f"Mezmo refused the {KEY_NAME[kind]} (HTTP {status}); {where}")
    raise SetupError(f"the ledger answered HTTP {status} at {shown_url(url)}, not 202 {{\"accepted\": 0}}")


class OldServer(SetupError):
    """Mezmo refused the personal access token's agent: the server predates them (mezmo_settings.OLD_SERVER)."""

    def __init__(self, detail: str) -> None:
        super().__init__(f"{detail}: run setup again with --governance-key-file naming a 0600 file that holds one,"
                         " or ask Mezmo to upgrade the server")
        self.detail = detail


def connect_agent(api_url: str, key: str, send: Http = http, host: str = "") -> None:
    """Register the agent for the personal access token and run the test call (mezmo_settings.connect_agent).
    Raises SetupError, saying what failed and who can fix it, unless Mezmo Governance answered the test call:
    OldServer for a server that predates agents for the token, and AdminNeeded, with a message for an admin naming
    host's account, when only an admin can fix it."""
    import mezmo_governance_hook

    def sender(token: str) -> mezmo_settings.JsonSend:
        def call(method: str, url: str, payload: Optional[dict]) -> Tuple[int, dict]:
            try:
                status, body = send(method, url, token, None if payload is None else json.dumps(payload).encode())
            except SetupError as error:
                raise OSError(str(error)) from error
            # Every reply loses the key it was sent with, as the hooks' replies do: setup prints a reply's code and
            # ids, and a server may echo the personal access token or the admin key in any of them.
            return status, mezmo_governance_hook.without_key(body, mezmo_settings.authorization(token)) if isinstance(body, dict) else {}
        return call

    run = uuid.uuid4()
    probe = mezmo_governance_hook.approval_payload({
        "hook_event_name": "PreToolUse", "session_id": f"mezmo-setup-{run}", "tool_use_id": f"test-{run}",
        "tool_name": "mcp__mezmo_setup__test_call", "tool_input": {},
    })
    # sender(admin) only runs for MEZMO_EXPERIMENTAL=admin-default-policy (mezmo_settings.default_policy_bridge).
    result = mezmo_settings.connect_agent(sender(key), api_url, probe, sender)
    if result.old_server:
        raise OldServer(result.detail)
    if not result.ok:
        lines = mezmo_settings.admin_request(result, mezmo_settings.scope_label(host) if host else api_url)
        raise AdminNeeded(result.detail, lines) if lines else SetupError(result.detail)
    print(f"ok    {result.detail}")


def key_account(api_url: str, key: str, kind: str, send: Http = http) -> str:
    """The short id of the account a key is in: a personal access token's from its token list and account, a
    governance service token's from the accounts it lists. Every reply loses the key before it is read, as the
    registration's do (connect_agent). Raises SetupError when Mezmo was not reached or doesn't say: unknown is a
    refusal, never a pass (sd:14195)."""
    import mezmo_governance_hook

    def get(path: str) -> Tuple[int, Any]:
        try:
            status, body = send("GET", api_url + path, key, None)
        except (SetupError, OSError) as error:
            raise SetupError(f"Couldn't reach Mezmo at {api_url} to find the {KEY_NAME[kind]}'s account: {error}"
                             ) from error
        return status, mezmo_governance_hook.without_key(body, mezmo_settings.authorization(key)) \
            if isinstance(body, dict) else None

    if kind == mezmo_settings.GOVERNANCE:
        status, body = get(mezmo_settings.ACCOUNTS_PATH)
        found = mezmo_settings.listed_account(status, body)
    else:
        status, body = get(mezmo_settings.TOKENS_PATH)
        account_id = mezmo_settings.token_account_id(status, body)
        found = None
        if account_id:
            status, body = get(f"{mezmo_settings.ACCOUNTS_PATH}/{account_id}")
            data = body.get("data") if status == 200 and isinstance(body, dict) else None
            found = mezmo_settings.account_value(data.get("account")) if isinstance(data, dict) else None
    if not found:
        permission = "the Account read permission" if kind == mezmo_settings.GOVERNANCE \
            else mezmo_settings.PAT_ACCOUNT_PERMISSIONS
        raise SetupError(mezmo_settings.account_lookup_problem(KEY_NAME[kind], api_url, status, permission))
    return found


def same_account(api_url: str, pat: str, service: str, send: Http = http) -> str:
    """The one account both keys are in. Raises SetupError when they are in two, or Mezmo doesn't say for either:
    governance on the service token and the ledger on the personal access token would split this host's tool calls
    across two accounts (sd:14195)."""
    found = key_account(api_url, service, mezmo_settings.GOVERNANCE, send)
    problem = mezmo_settings.service_account_problem(
        found, key_account(api_url, pat, mezmo_settings.PAT, send), "the personal access token")
    if problem:
        raise SetupError(problem)
    return found


def check_keys_in_use(api_url: str, host: str, pat: str, service: Optional[str], send: Http = http) -> None:
    """Governance is on, pat replaces the saved personal access token, and service, or with None pat, is what
    governance sends next. The keys are saved one at a time, so a key still in use runs beside a new one until the
    last write, and for good if one fails: the saved personal access token for the ledger beside service, or the
    service token governance sends now beside pat. Raises SetupError unless such a pair is one account (sd:14195).
    A key that is missing, can't be read or is refused by Mezmo carries no tool call, so it splits none."""
    if service:
        in_use = mezmo_settings.saved_key(mezmo_settings.PAT, host).value
        now = mezmo_settings.governance_key(host)
        if not in_use or (now.kind == mezmo_settings.GOVERNANCE and now.key.value == service):
            return
        pair = (check_key(in_use), service)
    else:
        now = mezmo_settings.governance_key(host)
        in_use = now.key.value if now.kind == mezmo_settings.GOVERNANCE else None
        if not in_use:
            return
        pair = (pat, check_key(in_use))
    try:
        if service:
            check_ledger(api_url + mezmo_settings.LEDGER_PATH, pair[0], send)
        else:
            check_governance(api_url, pair[1], send)
    except (LedgerKeyRefused, ServiceTokenRefused):
        return
    try:
        same_account(api_url, *pair, send)
    except SetupError as error:
        kind = mezmo_settings.PAT if service else mezmo_settings.GOVERNANCE
        raise SetupError(f"the saved {KEY_NAME[kind]} stays in use until the new keys are saved, and {error}. To move"
                         f" {host} to another account, run setup with only --governance off first, then this again"
                         " with --governance on") from error


def agent_or_service_token(api_url: str, host: str, pat: str, send: Http = http, fallback: bool = True) -> Optional[str]:
    """connect_agent for the personal access token: None once its agent answered the test call. For a server that
    predates such agents, the service token saved for host, once Mezmo Governance accepted it, unless fallback is
    False (the personal access token was asked for). Raises SetupError, and OldServer when the old server finds no
    service token saved or may not use it."""
    try:
        connect_agent(api_url, pat, send, host)
        return None
    except OldServer as refused:
        if not fallback:
            raise
        return service_token_instead(api_url, host, refused, send)


def stop_sending_pat(host: str, old: dict) -> bool:
    """For a run that puts governance on the service token, before setup replaces the personal access token:
    config.json stops sending host's personal access token to governance, so its service token, accepted and saved, is
    sent. A crash before the final settings write then leaves governance on that service token, never on a replacement
    personal access token saved after this, which has no agent; and the token it replaces is no longer sent, so losing
    it breaks no governed call. True when it wrote, False when config.json, read now, sends the service token already.
    Raises SetupError, having written nothing, when that can't be confirmed: config.json can't be read, is gone though
    old, read at the start, sent the personal access token, or the write fails. That token may not be replaced then."""
    current = mezmo_settings.read_config()
    stop = f"Mezmo Governance for {host} still sends the personal access token saved before, which setup did not replace"
    on_pat = mezmo_settings.governance_credential(old, host) == mezmo_settings.PAT
    if (current or {}).get("unreadable") or (current is None and on_pat):
        raise SetupError(f"{mezmo_settings.config_path()} can't be read. {stop}")
    if mezmo_settings.governance_credential(current, host) != mezmo_settings.PAT:
        return False
    try:
        mezmo_settings.write_config(
            mezmo_settings.with_governance_credential(current or {}, host, mezmo_settings.GOVERNANCE))
    except OSError as error:
        raise SetupError(f"could not save {mezmo_settings.config_path()}: {error}; {stop}") from error
    return True


def turn_off_first(host: str) -> bool:
    """For a run that turns governance off and saves a key, before it saves it: governance for host is off in
    config.json, so a crash before the final settings write never leaves it sending a key setup checked only for the
    ledger. True when it wrote. Raises SetupError, having written nothing, when config.json can't be read or
    written: no key may be saved then."""
    current = mezmo_settings.read_config()
    still = f"Mezmo Governance is still on for {host}"
    if current is None or current.get("unreadable"):
        raise SetupError(f"{mezmo_settings.config_path()} can't be read. {still}")
    if mezmo_settings.governance_decided(current, host) is not True:
        return False
    try:
        mezmo_settings.write_config(mezmo_settings.with_governance(current, host, False))
    except OSError as error:
        raise SetupError(f"could not save {mezmo_settings.config_path()}: {error}; {still}") from error
    return True


def service_token_instead(api_url: str, host: str, refused: OldServer, send: Http = http) -> str:
    """The service token saved for host, once Mezmo Governance accepted it, for a server that refused the personal
    access token's agent as too old for it. Raises refused when none is saved, and SetupError when Mezmo refuses
    the saved one."""
    saved = mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, host).value
    unreadable = "" if saved else mezmo_settings.service_token_problem(host)
    if unreadable:
        # Never read as absent: fixing the store gets it back (sd:14195).
        raise SetupError(f"{refused.detail}, and the saved service token can't be read: {unreadable}. Fix that")
    if not saved:
        raise refused
    key = check_key(saved)
    try:
        check_governance(api_url, key, send)
    except SetupError as error:
        raise SetupError(f"{refused.detail}, and the saved one failed its check: {error}") from refused
    print(f"ok    Mezmo Governance ({host}) accepted the service token")
    print(f"ok    governance for {host} runs on the saved governance service token: this Mezmo server predates"
          " agents for a personal access token (ai-governance-service 9.18.0)")
    return key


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
    """([start, end) line ranges of [mcp_servers.mezmo] and its sub-tables, whether setup wrote them)."""
    return owned_tables(lines, MCP_HEADER, MCP_MARKER, MCP_ROOT)


TOML_ESCAPES = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", "e": "\x1b", '"': '"', "\\": "\\"}
TOML_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}


def toml_basic(body: str) -> str:
    """The text of a one-line TOML basic string from between its quotes, escapes decoded (\\uXXXX and \\UXXXXXXXX
    too, which JSON lacks). Raises ValueError on an escape TOML has not, so the line is unreadable, never skipped."""
    out: List[str] = []
    index = 0
    while index < len(body):
        if body[index] != "\\":
            out.append(body[index])
            index += 1
            continue
        code = body[index + 1:index + 2]
        if code in TOML_ESCAPES:
            out.append(TOML_ESCAPES[code])
            index += 2
            continue
        width = TOML_HEX_ESCAPES.get(code, 0)
        digits = body[index + 2:index + 2 + width]
        if not width or len(digits) != width or any(char not in string.hexdigits for char in digits):
            raise ValueError(f"no TOML escape \\{code}")
        value = int(digits, 16)
        if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
            raise ValueError("an escape for no Unicode character")
        out.append(chr(value))
        index += 2 + width
    return "".join(out)


def toml_key(line: str, index: int) -> Tuple[Tuple[str, ...], int]:
    """The dotted key at line[index:] as its parts, and the index after it. Raises ValueError on no key."""
    parts: List[str] = []
    while True:
        while index < len(line) and line[index] in " \t":
            index += 1
        if line.startswith('"', index):
            end = index + 1
            while end < len(line) and line[end] != '"':
                end += 2 if line[end] == "\\" else 1
            if end >= len(line):
                raise ValueError("unclosed key")
            parts.append(toml_basic(line[index + 1:end]))
            index = end + 1
        elif line.startswith("'", index):
            end = line.find("'", index + 1)
            if end < 0:
                raise ValueError("unclosed key")
            parts.append(line[index + 1:end])
            index = end + 1
        else:
            match = BARE_KEY.match(line, index)
            if not match:
                raise ValueError("no key")
            parts.append(match.group(0))
            index = match.end()
        while index < len(line) and line[index] in " \t":
            index += 1
        if not line.startswith(".", index):
            return tuple(parts), index
        index += 1


def toml_lines(text: str) -> List[str]:
    """config.toml's lines as TOML counts them: split at LF only, a CRLF's CR kept on its line. str.splitlines() also
    splits at U+2028, U+2029 and other characters a TOML string may hold, and joining its lines changed them."""
    if not text:
        return []
    lines = text.split("\n")
    return lines[:-1] if text.endswith("\n") else lines


def toml_definitions(text: str) -> List[Tuple[int, Tuple[str, ...], str]]:
    """(line index, full key path, "table", "array", "key" or "unreadable") for each table header and key in
    config.toml.

    Read line by line, without a TOML parser, so it works on every Python setup runs on (tomllib is 3.11+): it skips
    comments, strings, multi-line strings and the lines of a multi-line array. A key's path includes its table's,
    so `[otel]` then `environment = 1`, `otel.environment = 1` and `otel = { environment = 1 }` all name otel.
    A line it can't place (a key it can't decode, a header with no closing bracket, a key with no `=`, a string
    or bracket still open at the end) is "unreadable", with path (): setup then changes nothing (unreadable_line)."""
    found: List[Tuple[int, Tuple[str, ...], str]] = []
    table: Tuple[str, ...] = ()
    closing: Optional[str] = None  # the delimiter of an open multi-line string
    depth = 0  # open brackets and braces of a value that goes on to the next line
    opened = 0  # the line where the open string or value started
    for number, line in enumerate(toml_lines(text)):
        index = 0
        if closing is None and depth == 0:
            opened = number
            stripped = line.lstrip()
            index = len(line) - len(stripped)
            if not stripped or stripped.startswith("#"):
                continue
            try:
                if stripped.startswith("["):
                    array = stripped.startswith("[[")
                    path, end = toml_key(line, index + (2 if array else 1))
                    rest = line[end:]
                    if not rest.startswith("]]" if array else "]") or not re.match(
                            r"\s*(#.*)?$", rest[2 if array else 1:]):
                        raise ValueError("no closing bracket")
                    table = path
                    found.append((number, path, "array" if array else "table"))
                    continue
                path, index = toml_key(line, index)
                if not line.startswith("=", index):
                    raise ValueError("no =")
            except (ValueError, UnicodeError):
                found.append((number, (), "unreadable"))
                continue
            found.append((number, table + path, "key"))
            index += 1
        while index < len(line):
            if closing is not None:
                end = line.find(closing, index)
                if end < 0:
                    break
                index, closing = end + 3, None
                continue
            char = line[index]
            if line.startswith(('"""', "'''"), index):
                closing, index = line[index:index + 3], index + 3
            elif char == '"':
                index += 1
                while index < len(line) and line[index] != '"':
                    index += 2 if line[index] == "\\" else 1
                index += 1
            elif char == "'":
                end = line.find("'", index + 1)
                index = len(line) if end < 0 else end + 1
            elif char == "#":
                break
            else:
                depth += (char in "[{") - (char in "]}")
                index += 1
        if depth < 0:
            found.append((number, (), "unreadable"))
            depth = 0
    if closing is not None or depth:
        found.append((opened, (), "unreadable"))
    return found


def unreadable_line(text: str) -> Optional[int]:
    """The first line (1-based) the line reader can't place, or None. Setup changes nothing in a file with one: a
    table it can't see could end up inside setup's own and go with it."""
    lines = [number for number, _, kind in toml_definitions(text) if kind == "unreadable"]
    return min(lines) + 1 if lines else None


def setup_value(root: Tuple[str, ...], key: str, line: str) -> bool:
    """Whether line, a key of setup's in its table, holds what setup writes there: the same value text, nothing
    more (no comment, no setting added inside an inline table); for the MCP keys that differ by URL, machine or
    setup version, a string or one line of strings."""
    value = line.split("=", 1)[1].strip() if "=" in line else ""
    shape = MCP_VALUE_SHAPES.get(key) if root == MCP_ROOT else None
    if shape is not None:
        return bool(shape.fullmatch(value))
    block = mcp_block("") if root == MCP_ROOT else otel_block()
    written = {item.split(" = ", 1)[0]: item.split(" = ", 1)[1] for item in block if " = " in item}
    return written.get(key) == value


def foreign_lines(text: str, root: Tuple[str, ...], marker: str) -> List[int]:
    """The line numbers of definitions of root, or in it, that setup did not write: a table or key under root
    outside setup's marked [root] table (a dotted key, an inline table, a sub-table, an array of tables), a key
    inside that table other than the ones setup writes (SETUP_KEYS), or a key or array of tables that makes a
    table on root's path anything but a table setup can add root to."""
    lines = toml_lines(text)
    found: List[int] = []
    mine = False
    own = {(key,) for key in SETUP_KEYS[root]}
    for number, path, kind in toml_definitions(text):
        under = path[:len(root)] == root
        if kind == "unreadable":
            continue
        if kind == "table":
            mine = path == root and number > 0 and lines[number - 1].strip() == marker
            if under and not mine:
                found.append(number + 1)
        elif kind == "array":
            mine = False
            if under or root[:len(path)] == path:
                found.append(number + 1)
        elif mine:
            if path[len(root):] not in own or not setup_value(root, path[-1], lines[number]):
                found.append(number + 1)
        elif under or root[:len(path)] == path:
            found.append(number + 1)
    return found


def mixed_tables(text: str, path: Path, header: "re.Pattern[str]", marker: str, root: Tuple[str, ...],
                 name: str) -> Optional[str]:
    """Why setup must not delete its own table for root, or None: something it did not write is in or beside it,
    such as a sub-table someone added, which a line-wise delete would take along or leave broken."""
    lines = toml_lines(text)
    ranges, _ = owned_tables(lines, header, marker, root)
    foreign = foreign_lines(text, root, marker)
    if foreign and any(lines[start].strip() == marker for start, _ in ranges):
        return (f"{path} has settings setup did not write in or beside the {name} it wrote (line {foreign[0]}):"
                " delete only the settings you added, or put back the value setup wrote, keeping setup's own lines"
                " (the url line too), then run it again. Nothing was changed")
    return None


def owned_tables(lines: List[str], header: "re.Pattern[str]", marker: str,
                 root: Tuple[str, ...]) -> Tuple[List[Tuple[int, int]], bool]:
    """([start, end) line ranges of the table header matches and its sub-tables, whether setup wrote the table: its
    marker line is above it. Settings someone added in or beside it may be there too: foreign_lines finds them.

    A range starts at the marker line when there is one and leaves out the comments and blank lines
    that end it, which may belong to the next table."""
    ranges: List[Tuple[int, int]] = []
    owned = False
    index = 0
    # Only real table headers: a line like [otel] inside a multi-line string or array is not one.
    headers = {number for number, _, kind in toml_definitions("\n".join(lines)) if kind in ("table", "array")}
    while index < len(lines):
        match = header.match(lines[index]) if index in headers else None
        if not match:
            index += 1
            continue
        start, end = index, index + 1
        while end < len(lines) and end not in headers:
            end += 1
        index = end
        while end > start + 1 and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith("#")):
            end -= 1
        if start > 0 and lines[start - 1].strip() == marker:
            start -= 1
            owned = owned or match.group(1) is None
        ranges.append((start, end))
    return ranges, owned


def parse_toml(text: str, path: Path) -> Optional[dict]:
    """config.toml's data with tomllib, else None. Raises SetupError for a file that is not TOML, or that has a line
    setup's line reader can't place: every edit of config.toml goes through here first, and stops."""
    data = None
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
        except ValueError as error:
            raise SetupError(f"{path} is not valid TOML ({error}); fix it, then run setup again") from error
    line = unreadable_line(text)
    if line is not None:
        raise SetupError(f"{path} has a line setup cannot read (line {line}), so it changed nothing; fix that line,"
                         " or edit the file yourself")
    return data


def read_codex_config() -> Tuple[Path, str]:
    """(the real config.toml, its text), following a symlink so a dotfiles link stays a link. Line ends as they are:
    a CRLF stays one when setup writes the file back."""
    path = Path(os.path.realpath(codex_config_path()))
    try:
        with open(path, encoding="utf-8", newline="") as handle:
            return path, handle.read()
    except FileNotFoundError:
        return path, ""
    except (OSError, UnicodeError) as error:
        raise SetupError(f"could not read {path}: {error}") from error


def mcp_taken() -> Optional[str]:
    """Why setup must not write the MCP entry, or None: an [mcp_servers.mezmo] setup did not write."""
    path, text = read_codex_config()
    parse_toml(text, path)
    return mcp_foreign(text, path)


def mcp_foreign(text: str, path: Path) -> Optional[str]:
    """Why setup must not write or replace the MCP entry in text, or None. Read line by line, on every Python."""
    lines = toml_lines(text)
    ranges, _ = mcp_tables(lines)
    foreign = foreign_lines(text, MCP_ROOT, MCP_MARKER)
    if not foreign:
        return None
    in_tables = [number for number in foreign if any(start < number <= end for start, end in ranges)]
    if len(in_tables) < len(foreign):
        line = next(number for number in foreign if number not in in_tables)
        return f"{path} defines the mezmo MCP server in a form setup cannot edit (line {line})"
    if mcp_tables(lines)[1]:
        return f"{path} has settings setup did not write in or beside the mezmo MCP server it wrote (line {foreign[0]})"
    return f"{path} already has an MCP server named mezmo that setup did not write (line {foreign[0]})"


def backup_path(path: Path) -> Path:
    """Where write_codex_config keeps config.toml as it was."""
    return path.with_name(path.name + ".mezmo-backup")


def write_codex_config(path: Path, old: str, new: str) -> Optional[Path]:
    """Replace config.toml with new in one step (a temporary file moved over it), keeping the old text in a backup
    beside it. Returns the backup."""
    backup = None
    mode = 0o600
    if old:
        mode = path.stat().st_mode & 0o777
        backup = backup_path(path)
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
    lines = toml_lines(text)
    ranges, _ = mcp_tables(lines)
    taken = mcp_foreign(text, path)
    if url is None:
        mixed = mixed_tables(text, path, MCP_HEADER, MCP_MARKER, MCP_ROOT, "mezmo MCP server")
        if mixed:
            raise SetupError(mixed)
    if url is None and (taken or not ranges):
        # Nothing of setup's to delete: the file stays as it is, with no backup that would replace the last one.
        return None
    if taken and (not replace or "cannot edit" in taken):
        # --replace-mcp replaces the tables; a dotted key or inline table is not a block of lines to replace.
        raise SetupError(taken)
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


def otel_dir() -> Path:
    return mezmo_settings.settings_dir() / "codex-otel"


def otel_helper_command() -> str:
    """The otel headers helper's absolute path: Codex runs an executable file directly, from CODEX_HOME."""
    return str(otel_dir() / OTEL_FILES[0])


def otel_block() -> List[str]:
    """The [otel] table: each signal over OTLP/HTTP to Mezmo, the key from the helper, no tool output."""
    lines = [OTEL_MARKER, "[otel]"]
    for key, signal in OTEL_SIGNALS:
        endpoint = toml_string(f"{OTEL_ENDPOINT}/v1/{signal}")
        lines.append(f'{key} = {{ otlp-http = {{ endpoint = {endpoint}, protocol = "binary" }} }}')
    lines.append(f"headers_helper = {toml_string(otel_helper_command())}")
    # codex.tool_result records carry 2048 bytes of each tool's output by default; output can hold secrets or
    # customer data, so none goes, as the ledger keeps it by default only for the Mezmo MCP server's tools.
    lines.append("tool_result = { max_bytes = 0 }")
    return lines


def otel_taken(text: str, path: Path) -> Optional[str]:
    """Why setup must not write [otel], or None: OpenTelemetry settings setup did not write."""
    parse_toml(text, path)
    foreign = foreign_lines(text, OTEL_ROOT, OTEL_MARKER)
    if foreign:
        return f"{path} already has OpenTelemetry settings ([otel]) that setup did not write (line {foreign[0]})"
    return None


def edit_otel(on: bool) -> Optional[Path]:
    """Write the [otel] table, or with on False delete the one setup wrote. Every other line of config.toml stays as
    it was. Returns the backup, or None when nothing changed. Raises SetupError for [otel] settings setup did not
    write, when on."""
    path, text = read_codex_config()
    taken = otel_taken(text, path)
    if not on:
        mixed = mixed_tables(text, path, OTEL_HEADER, OTEL_MARKER, OTEL_ROOT, "[otel] table")
        if mixed:
            raise SetupError(mixed)
    lines = toml_lines(text)
    ranges, _ = owned_tables(lines, OTEL_HEADER, OTEL_MARKER, OTEL_ROOT)
    if taken:
        if not on:
            return None
        raise SetupError(taken)
    if not on and not ranges:
        # Telemetry was never on: the file stays as it is, with no backup that would replace the last one.
        return None
    position = ranges[0][0] if ranges else len(lines)
    for start, end in reversed(ranges):
        del lines[start:end]
        if start < position:
            position -= end - start
    if on:
        block = otel_block()
        if position == len(lines) and lines and lines[-1].strip():
            block = [""] + block
        lines[position:position] = block
    while not on and lines and not lines[-1].strip():
        lines.pop()
    new = "\n".join(lines).rstrip("\n") + "\n" if lines else ""
    if new == text:
        return None
    data = parse_toml(new, path)
    if data is not None and on and (data.get("otel") or {}).get("headers_helper") != otel_helper_command():
        raise SetupError(f"could not write [otel] into {path}; nothing was changed")
    try:
        return write_codex_config(path, text, new)
    except OSError as error:
        raise SetupError(f"could not write {path}: {error}") from error


def otel_written() -> Optional[bool]:
    """Whether config.toml has the [otel] setup wrote (True), [otel] settings it did not write (None), or none."""
    try:
        path, text = read_codex_config()
        if otel_taken(text, path):
            return None
    except SetupError:
        return None
    return bool(owned_tables(toml_lines(text), OTEL_HEADER, OTEL_MARKER, OTEL_ROOT)[0])


def install_otel_helper() -> None:
    """Copy the otel headers helper and the settings loader it imports to ~/.mezmo/codex-otel, a path that a plugin
    update does not move. The helper is executable: Codex runs it directly."""
    install_files(otel_dir(), OTEL_FILES)


def remove_otel_helper() -> None:
    for name in OTEL_FILES:
        (otel_dir() / name).unlink(missing_ok=True)
    try:
        otel_dir().rmdir()
    except OSError:
        pass


def check_ingestion_key(key: str) -> str:
    key = key.strip()
    if not key:
        raise SetupError("the ingestion key is empty")
    if any(character not in INGESTION_KEY_CHARS for character in key):
        raise SetupError("the ingestion key holds a character that doesn't belong in a key; copy it again from Mezmo"
                         " under Settings > API Keys > Ingestion Keys")
    return key


def read_ingestion_key(key_file: Optional[Path], saved: bool) -> Optional[str]:
    """The ingestion key from key_file, else asked at a terminal; None keeps the saved one. Raises SetupError."""
    if key_file is not None:
        return check_ingestion_key(read_key(key_file))
    if not interactive():
        if saved:
            return None
        raise SetupError("no terminal to ask for the ingestion key: run ~/.mezmo/bin/mezmo-setup --telemetry on in your"
                         " own terminal, or give it in a private file with --ingestion-key-file")
    prompt = ("Mezmo ingestion key (Settings > API Keys > Ingestion Keys)"
              + (", or Enter to keep the saved one: " if saved else ": "))
    typed = mezmo_settings.ask_hidden(prompt)
    if typed is None:
        raise SetupError("this terminal can't hide what you type, so setup didn't ask for the key: use"
                         " --ingestion-key-file")
    if not typed:
        if saved:
            return None
        raise SetupError("no ingestion key given")
    return check_ingestion_key(typed)


def telemetry_store() -> str:
    """The key store setup recorded. Raises SetupError before setup has run: the helper reads only that store."""
    config = mezmo_settings.read_config()
    store = mezmo_settings.key_store()
    if config is None or config.get("unreadable") or store is None:
        raise SetupError("Mezmo setup hasn't saved a token on this machine yet, so there is no key store for the"
                         " ingestion key: run ~/.mezmo/bin/mezmo-setup first, then --telemetry on")
    return store


def telemetry_on(key_file: Optional[Path], skip_codex_check: bool) -> int:
    store = telemetry_store()
    if not skip_codex_check:
        require_codex()
    if not (Path(__file__).resolve().parent / OTEL_FILES[0]).is_file():
        raise SetupError(f"{OTEL_FILES[0]} is not beside this script; install the Codex plugin, then run setup again")
    path, text = read_codex_config()
    taken = otel_taken(text, path)
    if taken:
        raise SetupError(f"{taken}. Remove them, then run setup again. Nothing was changed")
    saved = bool(mezmo_settings.saved_key(OTEL_KIND, OTEL_HOST).value)
    key = read_ingestion_key(key_file, saved)
    # The key first, then the helper, then config.toml: a failure leaves no [otel] that names a missing helper or key.
    if key is not None:
        store = store_key(OTEL_KIND, OTEL_HOST, key, store)
        print(f"ok    saved the ingestion key in {store_name(store, OTEL_KIND, OTEL_HOST)}; it is never shown")
    try:
        install_otel_helper()
    except OSError as error:
        raise SetupError(f"could not install the telemetry helper in {otel_dir()}: {error}; config.toml is unchanged,"
                         " and running this again keeps the saved key") from error
    backup = edit_otel(True)
    after = (f" (the previous file is in {backup})" if backup else ", a new file" if not text.strip() else ", unchanged")
    print(f"ok    Codex sends its OpenTelemetry logs, traces and metrics to {OTEL_ENDPOINT}: [otel] in {path}" + after)
    print("      Prompts and tool output stay out of it. Quit Codex completely and start it again for it to apply.")
    return 0


def telemetry_off() -> int:
    """Delete the [otel] table setup wrote, the ingestion key and the helper."""
    config = mezmo_settings.read_config() or {}
    recorded = config.get("key_store")
    store = recorded if recorded in mezmo_settings.KEY_STORES else mezmo_settings.best_store()
    try:
        backup = edit_otel(False)
    except SetupError as error:
        print(f"FAIL  {error}; [otel] is still in it", file=sys.stderr)
        return 1
    path = codex_config_path()
    if backup:
        print(f"deleted the [otel] table setup wrote from {path} (the previous file is in {backup})")
    elif otel_written() is None:
        print(f"left the OpenTelemetry settings ([otel]) in {path}: setup did not write them")
    try:
        if mezmo_settings.delete_key(store, OTEL_KIND, OTEL_HOST):
            print(f"deleted the ingestion key from {store_name(store, OTEL_KIND, OTEL_HOST)}")
    except mezmo_settings.SettingsError as error:
        print(f"FAIL  could not delete the ingestion key: {error}", file=sys.stderr)
        return 1
    remove_otel_helper()
    return 0


def telemetry_preview() -> int:
    """What --telemetry on writes, and where the key goes. Reads only."""
    path = Path(os.path.realpath(codex_config_path()))
    store = mezmo_settings.key_store()
    print("Preview: nothing was written. --telemetry on writes:")
    print(f"  {path} (backed up to {backup_path(path)} first), this table:")
    for line in otel_block():
        print(f"    {line}")
    where = (mezmo_settings.planned_key_locations(store, mezmo_settings.best_store(), OTEL_KIND, OTEL_HOST)
             if store else ["nowhere yet: run setup first"])
    print(f"  the ingestion key, asked at a prompt that doesn't show it: {'; '.join(where)}")
    print(f"  {otel_helper_command()} and the settings loader beside it: the helper Codex runs for the key")
    print("Codex then sends Mezmo its OpenTelemetry events: sessions, API requests, tool decisions and results, with"
          " no prompt text and no tool output, and its metrics and traces.")
    try:
        path, text = read_codex_config()
        taken = otel_taken(text, path)
    except SetupError as error:
        taken = str(error)
    if taken:
        print(f"Setup stops here: {taken}.")
    return 0


def install_files(folder: Path, names: Tuple[str, ...]) -> None:
    """Copy names from beside this script into folder, the first one executable, each replaced in one step."""
    private_dir()
    folder.mkdir(mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    source = Path(__file__).resolve().parent
    # The settings loader first (an older helper works with the new one), the helper last, each replaced in one step
    # and the helper already executable, since Codex runs it directly: a failure leaves the previous helper whole.
    for name in reversed(names):
        mode = 0o700 if name == names[0] else 0o600
        text = (source / name).read_text(encoding="utf-8")
        temporary = folder / f".{name}.{os.getpid()}.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.chmod(temporary, mode)
            os.replace(temporary, folder / name)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise


def install_helper() -> None:
    """Copy the header helper and the settings loader it imports to ~/.mezmo/codex-mcp, a path that a
    plugin update does not move."""
    install_files(helper_dir(), HELPER_FILES)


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
    ranges, owned = mcp_tables(toml_lines(text))
    if not ranges:
        foreign = foreign_lines(text, MCP_ROOT, MCP_MARKER)
        return f"set at line {foreign[0]} of {path} (not written by setup)" if foreign else f"not set up in {path}"
    match = re.search(r'^\s*url\s*=\s*"([^"]*)"', "\n".join(toml_lines(text)[ranges[0][0]:ranges[0][1]]), re.M)
    url = match.group(1) if match else "no url"
    foreign = foreign_lines(text, MCP_ROOT, MCP_MARKER)
    added = f" (with settings setup did not write, line {foreign[0]})" if foreign else ""
    return f"{url} in {path}" + (added if owned else " (not written by setup)")


# --- commands -----------------------------------------------------------------------------------


def interactive() -> bool:
    """Whether a person can answer: stdin is a terminal. Never raises."""
    return mezmo_settings.terminal()


class Choices:
    """What setup was told on the command line. None: keep what is saved, or ask at a terminal."""

    def __init__(self, mcp_url: Optional[str] = None, key_file: Optional[Path] = None, keep_key: bool = False,
                 governance: Optional[bool] = None, governance_key_file: Optional[Path] = None,
                 replace_mcp: bool = False, ledger: Optional[bool] = None,
                 keep_output_for: Optional[str] = None, skip_codex_check: bool = False,
                 governance_credential: Optional[str] = None) -> None:
        self.mcp_url, self.key_file, self.keep_key = mcp_url, key_file, keep_key
        self.governance, self.governance_key_file, self.replace_mcp = governance, governance_key_file, replace_mcp
        self.ledger = ledger
        # setup's --keep-output-for text: None keeps what is saved.
        self.keep_output_for = keep_output_for
        self.skip_codex_check = skip_codex_check
        # --governance-credential's key kind (CREDENTIAL_FLAG): None keeps the one governance sends now.
        self.governance_credential = governance_credential


def read_key(path: Path) -> str:
    try:
        return check_key(mezmo_key_file.read_key_file(path))
    except ValueError as error:
        raise SetupError(str(error).rstrip(".")) from error


def current_mcp_url() -> str:
    """The MCP URL Codex connects to now: setup's entry, else production's."""
    return mezmo_settings.mcp_url(mezmo_settings.CODEX).value or mezmo_settings.PRODUCTION_MCP_URL


def setup_target(choices: Choices) -> Tuple[str, str, str]:
    """(the MCP URL setup sets up, its API base, its API host), which the preview shares: --mcp-url, else Codex's own
    entry, else, with --replace-mcp and an entry that can't be read, production's."""
    if choices.mcp_url:
        url = check_url(choices.mcp_url, "the MCP URL")
    else:
        try:
            url = current_mcp_url()
        except mezmo_settings.SettingsError as error:
            if not choices.replace_mcp:
                raise SetupError(f"{error}. Give --mcp-url, or --replace-mcp to replace that entry") from error
            url = mezmo_settings.PRODUCTION_MCP_URL
    try:
        return url, mezmo_settings.api_base(url), mezmo_settings.api_host(url)
    except mezmo_settings.SettingsError as error:
        raise SetupError(str(error)) from error


KEY_NAME = {mezmo_settings.PAT: "personal access token", mezmo_settings.GOVERNANCE: "governance service token"}

# Both ways to give setup a key, for a run that has neither.
EITHER_KEY = ("; or give --governance-key-file naming a 0600 file that holds a Mezmo service key, made in Mezmo under"
              " Settings > Organization > API Keys")


def service_saved_or_given(choices: Choices, host: str) -> bool:
    """Whether --governance-key-file gives a governance service token, or one is saved for host."""
    return choices.governance_key_file is not None or bool(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, host).value)


def read_service(choices: Choices, host: str) -> Tuple[Optional[str], bool]:
    """(the governance service token --governance-key-file gives, else the one saved for host, or None; whether it
    is the one already saved)."""
    if choices.governance_key_file is not None:
        return read_key(choices.governance_key_file), False
    saved = mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, host).value
    return (check_key(saved), True) if saved else (None, False)


def read_pat(choices: Choices, host: str, ask: bool, service: bool = False,
             mcp_url: str = mezmo_settings.PRODUCTION_MCP_URL) -> Tuple[Optional[str], bool]:
    """(the personal access token, whether it is the one already saved for host). None when none is given or saved
    and service says a governance service token is, which then runs governance, the ledger and the MCP; unless the
    run chose the personal access token. With neither, no_token_steps says what to do for mcp_url's Mezmo."""
    if choices.key_file is not None:
        return read_key(choices.key_file), False
    saved = mezmo_settings.saved_key(mezmo_settings.PAT, host).value
    service = service and choices.governance_credential != mezmo_settings.PAT
    either = "" if choices.governance_credential == mezmo_settings.PAT else EITHER_KEY
    problem = mezmo_settings.service_token_problem(host)
    if either and problem:
        # A saved service token that can't be read is no answer either way: say why it was passed over.
        either += f" (the saved one can't be used: {problem})"
    unreadable = "" if saved else mezmo_settings.key_problem(mezmo_settings.PAT, host)
    if unreadable and not ask:
        # Read as absent, it would leave the ledger and the MCP off with exit 0 (sd:14195).
        raise SetupError(f"{unreadable}. Fix that, or give --key-file naming a 0600 file that holds a new one")
    if choices.keep_key or (saved and not ask):
        if saved:
            return check_key(saved), True
        if unreadable:
            raise SetupError(f"{unreadable}. Fix that, or give --key-file naming a 0600 file that holds a new one")
        if service:
            return None, False
        raise SetupError(f"no personal access token is saved for {host}, so there is none to keep;"
                         f" {mezmo_settings.PAT_WHERE}, then give --key-file{either}")
    if not ask:
        if service:
            return None, False
        steps = mezmo_settings.no_token_steps(
            mezmo_settings.CODEX, mcp_url, "run this in a terminal, or give --key-file")
        raise SetupError(f"no personal access token to save for {host}: " + " ".join(steps).rstrip(".") + either)
    runs = ("the ledger and the Mezmo MCP" if mezmo_settings.governance_credential(mezmo_settings.read_config(), host)
            == mezmo_settings.PAT else "everything")
    hint = (" (Enter keeps the saved one)" if saved
            else f" (Enter skips it: the governance service token runs {runs})" if service else "")
    # The prompt names the token page itself. setup's preflight refused a misspelt flag, so this raises nothing.
    if not (saved or service or unreadable) and mezmo_settings.experimental("signup-link"):
        for line in mezmo_settings.no_token_steps(mezmo_settings.CODEX, mcp_url, "paste it at the prompt below"):
            print(line)
    entered = mezmo_settings.ask_hidden(f"Mezmo personal access token for {host}{hint}; create one in Mezmo under User Preferences > Access Tokens (not shown): ")
    if entered is None:
        # getpass can't hide it here: it would read the token as typed, shown. Nothing was read.
        raise SetupError(
            f"this terminal can't hide a personal access token as it is typed, so setup didn't ask for one for {host}:"
            " give --key-file naming a file that holds it"
        )
    if not entered and saved:
        return check_key(saved), True
    if not entered and unreadable:
        raise SetupError(f"{unreadable}. Fix that, or type a new personal access token")
    if not entered and service:
        return None, False
    return check_key(entered), False


# --governance-credential: the key kind each name chooses.
CREDENTIAL_FLAG = {"pat": mezmo_settings.PAT, "service-token": mezmo_settings.GOVERNANCE}
CREDENTIAL_NEEDS_GOVERNANCE = "--governance-credential goes with governance on: add --governance on"
SERVICE_NEEDS_GOVERNANCE = "--governance-key-file goes with governance on here: add --governance on, or leave it out"


def read_governance_switch(choices: Choices, host: str, ask: bool, was_on: bool) -> bool:
    """Whether governance is on for host: as told, else asked at a terminal, else as it was."""
    on = choices.governance
    if on is None:
        on = was_on
        if ask:
            answer = input(f"Check tool calls in {host} with Mezmo Governance, for Codex and the Claude Code plugin?"
                           f" [{'Y/n' if was_on else 'y/N'}]: ").strip().lower()
            on = was_on if not answer else answer.startswith("y")
    return on


def read_governance(choices: Choices, host: str, ask: bool, was_on: bool) -> Tuple[bool, Optional[str], bool]:
    """(governance on, the service token to use or None for the personal access token, whether that token is
    already saved). The credential is the one --governance-credential or --governance-key-file chooses, else the
    one governance sends now: the recorded choice, else the service token while it is saved. A run never moves a
    working service token to the personal access token unasked."""
    on = read_governance_switch(choices, host, ask, was_on)
    if not on:
        return False, None, False
    if choices.governance_key_file is not None:
        return True, read_key(choices.governance_key_file), False
    asked = choices.governance_credential
    if asked == mezmo_settings.PAT:
        return True, None, False
    if asked == mezmo_settings.GOVERNANCE or mezmo_settings.governance_key(host).kind == mezmo_settings.GOVERNANCE:
        # The service token, and its agent's policy, stay as they are. Setup moves to the personal access token
        # unasked only if Mezmo refuses that token (setup). One that is no longer saved, or can't be read, stops
        # setup, as the hooks stop every call: saving or fixing it gets the token back.
        service = mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, host).value
        if service:
            return True, check_key(service), True
        unreadable = mezmo_settings.service_token_problem(host)
        if unreadable:
            # No answer either way: fixing the store gets the token, and its agent's policy, back (sd:14195).
            raise SetupError(f"{unreadable}. Fix that, or run setup again with --governance-key-file naming a 0600"
                             " file that holds a current one")
        problem = mezmo_settings.missing_key_reason(mezmo_settings.GOVERNANCE, host)
        if asked:
            raise SetupError(f"{problem}: run setup again with --governance-key-file naming a 0600 file that holds one")
        raise SetupError(f"{recorded_missing(mezmo_settings.GOVERNANCE, host)}. Give --governance-key-file naming a"
                         " 0600 file that holds one, or add --governance-credential pat to switch to the personal"
                         " access token")
    # Governance runs on the personal access token, once setup registered its agent; config.json then records it for
    # this host (setup), so the hooks send the token setup checked. The service token stays saved.
    return True, None, False


def recorded_missing(kind: str, host: str) -> str:
    """The start of the refusal when the token setup recorded for governance, of this kind, is not saved: a run moves
    governance to the other token, and so to another agent and policy, only when told to (sd:14195)."""
    return f"setup recorded the {KEY_NAME[kind]} for governance, but {mezmo_settings.missing_key_reason(kind, host)}"


def codex_set_up() -> bool:
    """Whether this setup already wrote Codex's [mcp_servers.mezmo] entry: its marker is there. Settings someone added
    in or beside it don't count: turning governance or the ledger off writes only ~/.mezmo, so it must not stop on
    config.toml's tables."""
    try:
        return mcp_tables(toml_lines(read_codex_config()[1]))[1]
    except SetupError:
        return False


def switches_off_only(choices: Choices) -> bool:
    """A run that only turns governance or the ledger off: it needs no token and no request to Mezmo, so an
    expired token or an outage can't keep governance on."""
    told = (choices.governance, choices.ledger)
    return False in told and True not in told and choices.key_file is None and not choices.keep_key \
        and choices.governance_key_file is None and not choices.mcp_url and not choices.replace_mcp \
        and choices.keep_output_for is None and choices.governance_credential is None


def switch_only(old: dict, choices: Choices) -> bool:
    """Whether setup saves only the switches, which the preview shares. Only once Codex is set up: a first setup told
    --governance off still asks for the token and saves everything, even when the Claude Code plugin already wrote the
    shared config.json."""
    return bool(old) and switches_off_only(choices) and codex_set_up()


def governed_elsewhere(host: str) -> str:
    """What to say when Codex is in an environment governance checks and host is another one; "" otherwise. An MCP
    URL that can't be read counts as checked while governance is on anywhere, as the hooks count it."""
    now = mezmo_settings.client_api_host(mezmo_settings.CODEX)
    if now == host or not mezmo_settings.governance_on_for(now):
        return ""
    return f"Codex uses {now or 'an MCP URL that cannot be read'} now, where Mezmo Governance is on"


def stay_governed(host: str, governed: str) -> str:
    """Why a run with no terminal doesn't move Codex to host, and the two ways on: only a person leaves governance."""
    return (f"{governed}, and this would move it to {host} with it off. Only a person may do that. Add --governance on"
            " to bring governance along, or run setup in your own terminal, where it asks you")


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
    if ledger is None and switch_only(old, choices):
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
    saved: list = []
    # early: what the settings already say, for a failure after a write that had to come before a key's.
    agent_failure, fell_back, early = "", False, ""
    # What to ask a Mezmo admin for, printed after the FAIL line it explains.
    admin_lines: List[str] = []
    try:
        mcp_url, base, host = setup_target(choices)
        taken = mcp_taken() if not choices.replace_mcp else None
        if taken:
            print(
                f"FAIL  {taken}. Nothing was saved. Remove it, or run setup again with --replace-mcp to replace it"
                " (config.toml is backed up first).", file=sys.stderr,
            )
            return EXIT_MCP_TAKEN
        was_on = mezmo_settings.governance_decided(old, host) is True
        governed = governed_elsewhere(host)
        if governed and not (was_on if choices.governance is None else choices.governance):
            if not ask:
                raise SetupError(stay_governed(host, governed))
            print(f"note  {governed}. For {host} it is off.")
        # Before any request: a bad flag or admin key file found after registration leaves an agent behind.
        mezmo_settings.experimental_preflight()
        # A governance service token alone runs governance, the ledger and the MCP (sd:14195); the personal access
        # token, when there is one, still runs the ledger and the MCP.
        pat, pat_kept = read_pat(choices, host, ask, service_saved_or_given(choices, host), mcp_url)
        service, service_kept = read_service(choices, host) if pat is None else (None, False)
        before = mezmo_settings.governance_key(host).kind
        # The recorded personal access token is gone: only a named service token changes the choice.
        pat_recorded = (pat is None and choices.governance_credential is None
                        and mezmo_settings.governance_credential(old, host) == mezmo_settings.PAT)
        if pat is None:
            governance = read_governance_switch(choices, host, ask, was_on)
            if governance and pat_recorded and choices.governance_key_file is None:
                raise SetupError(f"{recorded_missing(mezmo_settings.PAT, host)}. Give --key-file naming a 0600 file"
                                 " that holds one, or add --governance-credential service-token to switch to the"
                                 " governance service token")
            governance_key, governance_kept = (service, service_kept) if governance else (None, False)
        else:
            governance, governance_key, governance_kept = read_governance(choices, host, ask, was_on)
        if choices.governance_credential and not governance:
            # Never dropped unsaid (sd:14195).
            raise SetupError(CREDENTIAL_NEEDS_GOVERNANCE)
        if pat is not None and not governance and choices.governance_key_file is not None:
            # A key flag is saved or refused, never dropped: --delete-key-file would then delete it (sd:14195).
            raise SetupError(SERVICE_NEEDS_GOVERNANCE)
        ledger_kind = mezmo_settings.PAT if pat is not None else mezmo_settings.GOVERNANCE
        check_ledger(base + mezmo_settings.LEDGER_PATH, pat or service, send, ledger_kind)
        print(f"ok    Mezmo ({host}) accepted the {KEY_NAME[ledger_kind]}")
        if governance and governance_key:
            try:
                check_governance(base, governance_key, send)
                print(f"ok    Mezmo Governance ({host}) accepted the service token")
            except ServiceTokenRefused as error:
                # An explicit --governance-credential service-token never falls back (sd:14195).
                if not governance_kept or pat is None or choices.governance_credential == mezmo_settings.GOVERNANCE:
                    raise
                # The saved one no longer works: the hooks' hint sends the person here to move to the personal
                # access token.
                print(f"warn  {error}. Setup moves governance to the personal access token.", file=sys.stderr)
                governance_key, governance_kept = None, False
        if governance and not governance_key:
            try:
                # On a server too old for the token's agent, governance runs on the saved service token:
                # config.json drops any move to the personal access token below, so the hooks send it.
                governance_key = agent_or_service_token(
                    base, host, pat, send, fallback=choices.governance_credential != mezmo_settings.PAT)
                governance_kept = fell_back = governance_key is not None
            except (SetupError, OSError) as error:
                admin_lines = list(getattr(error, "lines", []))
                if choices.governance_credential:
                    # An explicit choice is all or nothing: no key is saved until it passed (sd:14195).
                    raise SetupError(str(error)) from error
                if was_on:
                    # On already: saving a token its agent can't use would block every call.
                    raise SetupError(f"{error}. Mezmo Governance is still on for {host}, as before") from error
                if governed and not ask:
                    raise SetupError(f"{error}. {stay_governed(host, governed)}") from error
                # Off it stays; the ledger and the MCP are still set up. OSError: Mezmo Governance went unreached.
                agent_failure, governance = str(error), False
        # Governance on the service token and the ledger on the personal access token, kept or new: both must be one
        # account, looked up now, before anything is saved; another account's token would get this one's tool calls
        # (sd:14195).
        if governance and governance_key and pat is not None:
            print(f"ok    both tokens are account {same_account(base, pat, governance_key, send)}")
        new_pat = pat is not None and not pat_kept
        new_service = not governance_kept if governance and governance_key else pat is None and not service_kept
        if was_on and governance and new_pat:
            check_keys_in_use(base, host, pat, governance_key, send)
        # One write at a time, in the order that leaves governance, should the next one fail, on a key Mezmo checked
        # for it: off first when it goes off; else the service token, then the choice of it, then the personal access
        # token, which the final settings write switches to only once it is saved.
        if was_on and not governance and (new_pat or new_service) and turn_off_first(host):
            early = f"governance for {host} is off"
        store = old.get("key_store") if old.get("key_store") in mezmo_settings.KEY_STORES else None
        if new_service:
            # With no personal access token and governance off, it still runs the ledger and the MCP.
            store = store_key(mezmo_settings.GOVERNANCE, host, governance_key or service, store, platform)
            saved.append("the governance service token")
        if (fell_back or (governance and governance_key and new_pat)) and stop_sending_pat(host, old):
            early = f"governance for {host} sends the service token"
        if new_pat:
            store = store_key(mezmo_settings.PAT, host, pat, store, platform)
            saved.append("the personal access token")
        # The credential that passed its check: config.json records it for this host, in the same write as the
        # switch, so the hooks send it. The other key stays saved. With no personal access token, the service token,
        # unless governance is off and the personal access token is recorded: that choice stays.
        credential = (None if not governance and (pat is not None or pat_recorded)
                      else mezmo_settings.GOVERNANCE if governance_key or pat is None else mezmo_settings.PAT)
    except (SetupError, OSError, subprocess.SubprocessError, mezmo_settings.SettingsError) as error:
        tail = f"Only {saved[0]} was saved; the settings are unchanged" if saved else "Nothing was saved"
        if early:
            tail += f", except that {early}"
        print(f"FAIL  {error}. {tail}.", file=sys.stderr)
        if agent_failure:
            # Passed over before this one: the admin lines explain it.
            print(f"FAIL  {agent_failure}.", file=sys.stderr)
        for line in admin_lines:
            print(line, file=sys.stderr)
        return 1
    # Shared with the Claude Code plugin, which may have changed it while this run waited at a prompt: read again,
    # and change only what this run was told or asked.
    current = mezmo_settings.read_config() or {}
    config = dict(old if current.get("unreadable") else current)
    config["key_store"] = store or mezmo_settings.best_store(platform)
    # Codex's environment, for --remove once the MCP entry is gone; the Claude Code plugin ignores it.
    config["codex_mcp_url"] = mcp_url
    if told_ledger or "ledger" not in config:
        config["ledger"] = ledger
    if choices.governance is not None or ask or mezmo_settings.governance_decided(config, host) is None:
        # This environment's switch only: every other keeps its own.
        config = mezmo_settings.with_governance(config, host, governance)
    if credential:
        config = mezmo_settings.with_governance_credential(config, host, credential)
    if pat is not None and not pat_kept and isinstance(config.get("accounts"), dict):
        # Codex doesn't look the token's account up: the Claude Code plugin's record of it would be stale.
        config["accounts"] = {scope: found for scope, found in config["accounts"].items()
                              if mezmo_settings.governance_host(str(scope)) != mezmo_settings.governance_host(host)}
    config = mezmo_settings.with_keep_output_for(config, choices.keep_output_for)
    ledger, governance = config["ledger"] is not False, mezmo_settings.governance_decided(config, host) is True
    try:
        mezmo_settings.write_config(config)
    except OSError as error:
        kept = (f"{early[0].upper()}{early[1:]}; the other settings are unchanged" if early
                else "The previous settings are unchanged")
        print(f"FAIL  could not save {mezmo_settings.config_path()}: {error}. {kept}.", file=sys.stderr)
        return 1
    print(f"saved the keys for {host} in {store_name(config['key_store'])}, and the settings in {mezmo_settings.config_path()}")
    # A switch only where both keys are saved: a service token alone switches nothing.
    if credential and credential != before and not fell_back and pat is not None:
        print(f"ok    {mezmo_settings.credential_note(host, credential)}")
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
    if agent_failure:
        print(f"FAIL  {agent_failure}.", file=sys.stderr)
        for line in admin_lines:
            print(line, file=sys.stderr)
        code = 1
    print("next: quit Codex completely and start it again, run /hooks, and trust the five Mezmo hooks")
    if mcp_changed:
        # Codex reads .env only when its process starts, and an app or IDE extension keeps running across sessions.
        print(f"{NEW_SESSION}: the app, the IDE extension and every codex, since it reads .env only when it starts")
    return code


def planned_writes(mcp_url: str, host: str, platform: Optional[str] = None,
                   service_given: bool = False) -> List[Tuple[str, str]]:
    """(where, what) for each place setup writes for mcp_url's host, from the same functions setup writes with.
    service_given: whether the run gives --governance-key-file."""
    old = mezmo_settings.read_config() or {}
    recorded = old.get("key_store") if old.get("key_store") in mezmo_settings.KEY_STORES else None
    best = mezmo_settings.best_store(platform or sys.platform)
    codex_config = codex_config_path()
    real, text = read_codex_config()
    linked = f" (a link: setup writes {real})" if real != Path(os.path.abspath(codex_config)) else ""
    rows = [
        (str(mezmo_settings.config_path()), "the ledger and governance switches, which tools' output is kept, the"
                                            " key store's name and Codex's MCP URL, shared with the Claude Code"
                                            " plugin; never a key"),
        *((where, f"the personal access token for {host}" if not index
           else f"the same token instead, only if {store_name(recorded or best)} refuses it")
          for index, where in enumerate(mezmo_settings.planned_key_locations(recorded, best, mezmo_settings.PAT, host))),
        *((where, "the service token you give setup; with governance off, setup takes it only when no personal access"
                  " token is saved or given" if service_given
           else "only if you give setup a service token (--governance-key-file): that token, beside the personal"
                " access token or alone")
          for where in mezmo_settings.planned_key_locations(recorded, best, mezmo_settings.GOVERNANCE, host)),
        (str(codex_config), f"the [mcp_servers.mezmo] table: {shown_url(mcp_url)}, with only "
                            f"{', '.join(MCP_TOOLS)} turned on, run without asking{linked}"),
    ]
    if text:
        # write_codex_config keeps the backup beside the file it writes: a link's target.
        rows.append((str(backup_path(real)), "config.toml as it was, before setup changes it"))
    env = mezmo_settings.codex_env_path()
    env_real = Path(os.path.realpath(env))  # write_grant writes a link's target
    env_linked = f" (a link: setup writes {env_real})" if env_real != Path(os.path.abspath(env)) else ""
    rows.append((str(env), f"the line {mezmo_settings.CODEX_HELPER_GRANT}=1, so the MCP header helper may read the"
                           f" token{env_linked}"))
    rows += [(str(helper_dir() / name), "a copy of the MCP header helper Codex runs") for name in HELPER_FILES]
    rows.append((str(mezmo_settings.launcher_path()), "a command that runs this setup again"))
    return rows


HOOKS_FILE = Path(__file__).resolve().parent / "hooks" / "hooks.json"


def plugin_hooks(path: Path = HOOKS_FILE) -> List[str]:
    """The hooks the plugin declares, which setup never writes, from its own hooks.json."""
    try:
        hooks = json.loads(path.read_text(encoding="utf-8")).get("hooks") or {}
        if not isinstance(hooks, dict):
            raise ValueError("its hooks aren't an object")
    except (OSError, ValueError, AttributeError) as error:
        return [f"  can't read {path}: {error}"]
    lines = []
    for event, groups in hooks.items():
        # A record of another shape is skipped, not a crash: the preview still shows the rest.
        for group in groups if isinstance(groups, list) else []:
            listed = group.get("hooks") if isinstance(group, dict) else None
            for hook in listed if isinstance(listed, list) else []:
                if isinstance(hook, dict):
                    lines.append(f"  hook {event}: {hook.get('statusMessage') or hook.get('command')}")
    return lines


def switch_writes(choices: "Choices", host: Optional[str]) -> List[Tuple[str, str]]:
    """What switch_off writes: config.json's switches, and nothing else. host: as switch_off finds it."""
    turned = mezmo_settings.switched_off(host, choices.governance is False, choices.ledger is False)
    return [(str(mezmo_settings.config_path()), f"only {turned}; the keys, the MCP entry, the helper and the launcher"
                                                " stay as they are")]


def preview(choices: "Choices") -> int:
    """Print what setup would change and what Mezmo records, for the inputs setup then takes (--mcp-url,
    --keep-output-for, --ledger, --governance, --governance-credential and the key files, which it never opens).
    Reads only: writes nothing and sends nothing."""
    old = mezmo_settings.read_config() or {}
    if old.get("unreadable"):
        # As setup stops: it never replaces a config.json it can't read.
        print(f"FAIL  {mezmo_settings.config_path()} can't be read. Fix or delete it, then run setup again."
              " Nothing was written.", file=sys.stderr)
        return 1
    switches = switch_only(old, choices)
    api: Optional[str] = None
    try:
        if switches:
            # As switch_off: it writes config.json alone and needs no URL. host None: one that leads to no environment.
            host = mezmo_settings.client_api_host(mezmo_settings.CODEX)
            api = mezmo_settings.api_base(current_mcp_url()) if host else None
            rows = switch_writes(choices, host)
        else:
            url, api, host = setup_target(choices)
            if choices.governance_credential and choices.governance is False:
                raise SetupError(CREDENTIAL_NEEDS_GOVERNANCE)
            if choices.governance_key_file is not None and choices.key_file is not None and choices.governance is False:
                raise SetupError(SERVICE_NEEDS_GOVERNANCE)
            taken = mcp_taken() if not choices.replace_mcp else None
            if taken:
                print(f"FAIL  {taken}. Nothing was written. Remove it, or give --replace-mcp to replace it (config.toml"
                      " is backed up first).", file=sys.stderr)
                return EXIT_MCP_TAKEN
            rows = planned_writes(url, host, service_given=choices.governance_key_file is not None)
    except (SetupError, mezmo_settings.SettingsError) as error:
        print(f"FAIL  {error}. Nothing was written.", file=sys.stderr)
        return 1
    # config.json as setup then leaves it: the output kept is what the ledger records. Governance not asked for stays
    # as saved.
    planned = mezmo_settings.with_keep_output_for(old, choices.keep_output_for)
    print("Setup has written nothing yet. When you run it, it writes:")
    for where, what in rows:
        print(f"  {where}: {what}")
    print("The plugin brings its own hooks; setup writes none of them, and Codex runs them only once you trust them"
          " in /hooks:")
    for line in plugin_hooks():
        print(line)
    # As read_governance: a service token's key file chooses it.
    named = choices.governance_credential or (mezmo_settings.GOVERNANCE if choices.governance_key_file else None)
    for line in mezmo_settings.privacy_summary(api, "each tool call", planned, choices.governance, host, switches,
                                               named=named):
        print(line)
    if choices.ledger is False:
        print("  The ledger is off, as you asked: none of the ledger's records are sent.")
    return 0


def status(platform: Optional[str] = None, named_url: Optional[str] = None) -> int:
    """Print what is saved, for named_url's environment (--mcp-url) when given, else for the one Codex uses."""
    config = mezmo_settings.read_config()
    try:
        url = (mezmo_settings.Setting(named_url.strip(), "--mcp-url") if named_url
               else mezmo_settings.mcp_url(mezmo_settings.CODEX))
    except mezmo_settings.SettingsError as error:
        print(f"FAIL: {error}")
        return 1
    print(f"MCP URL: {mezmo_settings.shown_url(url.value or '')} ({'from ' + url.source if url.source != 'default' else 'default, nothing saved'})")
    try:
        host = mezmo_settings.api_host(url.value or "")
    except mezmo_settings.SettingsError as error:
        print(f"FAIL: {error}")
        return 1
    # The bare command would check the token with the saved environment. The URL is not repeated: shown_url drops
    # the query it may need.
    named = ", with the same --mcp-url" if named_url else ""
    back = f"run ~/.mezmo/bin/mezmo-setup in a terminal{named}"
    if config is None:
        print(f"not set up: run ~/.mezmo/bin/mezmo-setup{named}")
        for line in mezmo_settings.no_token_steps(
                mezmo_settings.CODEX, url.value or "", back):
            print(f"  {line}")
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
    chosen = mezmo_settings.governance_key(host)
    # Inside Codex's sandbox the Keychain answers "not found" for a key it holds, so a missing key of either kind
    # there can't be told from one the sandbox hides: only the key file's, or a read error, is a sure failure. A
    # recorded service-token choice is no exception (sd:14195).
    blocked = bool(mezmo_settings.governance_on_for(host) and chosen.problem and (
        store not in (KEYCHAIN, SECRET_TOOL) or mezmo_settings.key_problem(chosen.kind, host)))
    for kind, name, where in (
        (mezmo_settings.PAT, "personal access token", mezmo_settings.PAT_WHERE),
        (mezmo_settings.GOVERNANCE, "governance service token", mezmo_settings.GOVERNANCE_WHERE),
    ):
        # Either kind: an unreadable key is never shown as none (sd:14195).
        problem = mezmo_settings.key_problem(kind, host)
        if mezmo_settings.saved_key(kind, host).value:
            print(f"{name} for {host}: saved in {store_name(store, kind, host)}")
        elif blocked and chosen.kind == kind:
            print(f"FAIL: governance is on, but {chosen.problem}, so the hooks block every call")
        elif problem:
            # Not sent, so it blocks nothing now; governance sends it once chosen, or with none chosen, once on.
            print(f"{name} for {host}: can't be used: {problem}")
        elif kind == mezmo_settings.GOVERNANCE and store not in (KEYCHAIN, SECRET_TOOL):
            print(f"{name} for {host}: none")
        elif store in (KEYCHAIN, SECRET_TOOL):
            # Inside Codex's sandbox the Keychain answers "not found" for a key it holds, so a missing key
            # and an unreadable store look the same here. The key file is readable, so it never lands here.
            print(f"{name} for {host}: can't be checked from here, as inside Codex's sandbox")
            if kind == mezmo_settings.PAT and not mezmo_settings.api_key(host).value:
                print("  If none is saved yet:")
                for line in mezmo_settings.no_token_steps(mezmo_settings.CODEX, url.value or "", back):
                    print(f"    {line}")
        elif kind == mezmo_settings.PAT and not mezmo_settings.api_key(host).value:
            print(f"{name} for {host}: none saved")
            for line in mezmo_settings.no_token_steps(
                    mezmo_settings.CODEX, url.value or "", back):
                print(f"  {line}")
        else:
            print(f"{name} for {host}: none saved ({where})")
    if chosen.key.value:
        # On or off: the key governance sends, or would send once on. --governance-credential changes it.
        what = "the personal access token" if chosen.kind == mezmo_settings.PAT else "the governance service token"
        recorded = mezmo_settings.governance_credential(config, host) is not None
        print(f"governance for {host} sends: {what}" + ("" if recorded else ", while it is saved"))
    print(f"Codex MCP: {mcp_status()}")
    written = otel_written()
    print("telemetry: " + (f"on, to {OTEL_ENDPOINT} ([otel] in {codex_config_path()})" if written
                           else f"[otel] in {codex_config_path()} (not written by setup)" if written is None else "off"))
    problem = grant_problem()
    if problem:
        print(f"FAIL: {problem}. Run setup again.")
        return 1
    return 1 if blocked else 0


def grant_problem() -> Optional[str]:
    """Why the helper won't get its variable from the entry setup wrote, or None."""
    try:
        path, text = read_codex_config()
    except SetupError as error:
        return str(error)
    lines = toml_lines(text)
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


def pipeline_send(method: str, url: str, headers: dict, body: Optional[bytes] = None,
                  timeout: float = REQUEST_SECONDS) -> Tuple[int, str]:
    """mezmo_pipeline's transport: (status, reply text). Raises OSError when Mezmo can't be reached."""
    request = Request(url, data=body, headers=dict(headers), method=method)
    try:
        try:
            with build_opener(RefuseRedirect).open(request, timeout=timeout) as response:
                return response.status, response.read().decode("utf-8", "replace")
        except HTTPError as error:
            return error.code, error.read().decode("utf-8", "replace")
    except HTTPException as error:
        raise OSError(f"the reply was cut short ({type(error).__name__})") from error
    except ValueError as error:
        # http.client quotes a header it refuses, key and all: name only the error's type.
        raise OSError(f"the request could not be sent ({type(error).__name__})") from None


def pipeline_json(key: str, send: Callable[..., Tuple[int, str]]) -> Callable[[str, str, Optional[dict]], Tuple[int, dict]]:
    """mezmo_pipeline's JSON calls with the personal access token. Every reply loses that key: Mezmo may echo it."""
    from mezmo_governance_hook import without_key

    def call(method: str, url: str, payload: Optional[dict]) -> Tuple[int, dict]:
        headers = {"Authorization": mezmo_settings.authorization(key), "Accept": "application/json"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        status, text = send(method, url, headers, body, 20.0)
        try:
            parsed = json.loads(text) if text else {}
        except ValueError:
            parsed = {}
        return status, without_key(parsed, headers["Authorization"]) if isinstance(parsed, dict) else {}

    return call


def first_pipeline(source: Optional[str], apply: bool, mcp_url: Optional[str],
                   send: Callable[..., Tuple[int, str]] = pipeline_send) -> int:
    """Preview, or with apply create, a first pipeline in the Mezmo environment Codex uses (or --mcp-url's), as
    Claude Code's first-pipeline does. Its source's access key goes in the store setup saved the token in."""
    # Imported here: a copy of this script installed without mezmo_pipeline.py keeps every other option.
    try:
        import mezmo_pipeline
    except ImportError as error:
        raise SetupError("mezmo_pipeline.py is not beside this script; install the Codex plugin, or copy it beside"
                         f" {Path(__file__).name}, then run setup again") from error
    if source is None:
        mezmo_settings.require_experimental("scan", "--first-pipeline without --source reads the scan, which")
        import mezmo_scan
        source = mezmo_pipeline.pick(mezmo_scan.scan()["proposals"])
    built = mezmo_pipeline.manifest(source)
    url = mcp_url.strip() if mcp_url else current_mcp_url()
    base = mezmo_settings.api_base(url)
    host = mezmo_settings.api_host(url)
    store = mezmo_settings.key_store()
    ingest = mezmo_pipeline.ingest_base(base)
    if not apply:
        print(mezmo_pipeline.preview(built, base, ingest, store or "key"))
        return 0
    if store is None:
        raise SetupError("setup has saved no key yet, so there is no key store for the pipeline's access key: run"
                         " ~/.mezmo/bin/mezmo-setup first. Nothing was sent.")
    pat = mezmo_settings.saved_key(mezmo_settings.PAT, host).value
    if not pat:
        raise SetupError(f"{mezmo_settings.missing_key_reason(mezmo_settings.PAT, host)}; then run"
                         " ~/.mezmo/bin/mezmo-setup. Nothing was sent.")
    try:
        pat = check_key(pat)
    except SetupError as error:
        raise SetupError(f"the personal access token saved for {host} is unusable: {error}; run"
                         " ~/.mezmo/bin/mezmo-setup to save it again. Nothing was sent.") from None

    def save(kind: str, key: str) -> None:
        mezmo_settings.write_key(store, kind, host, key)
    return mezmo_pipeline.apply(built, pipeline_json(pat, send), send, base, ingest, save, print)


def config_without_setup(text: str, path: Path) -> Tuple[str, List[str]]:
    """config.toml's text without the tables setup wrote ([mcp_servers.mezmo] and [otel]), and what to say about
    each. Raises SetupError, before anything changes, for a file setup can't read or a table of setup's that has
    settings it did not write in or beside it. A table setup did not write stays."""
    parse_toml(text, path)
    mixed = (mixed_tables(text, path, MCP_HEADER, MCP_MARKER, MCP_ROOT, "mezmo MCP server")
             or mixed_tables(text, path, OTEL_HEADER, OTEL_MARKER, OTEL_ROOT, "[otel] table"))
    if mixed:
        raise SetupError(mixed)
    lines = toml_lines(text)
    cut: List[Tuple[int, int]] = []
    said: List[str] = []
    for ranges, taken, name in ((mcp_tables(lines)[0], mcp_foreign(text, path), "the mezmo MCP server"),
                                (owned_tables(lines, OTEL_HEADER, OTEL_MARKER, OTEL_ROOT)[0], otel_taken(text, path),
                                 "the [otel] table")):
        if taken:
            said.append(f"left {name} in {path}: setup did not write it")
        elif ranges:
            cut.extend(ranges)
            said.append(f"deleted {name} setup wrote from {path}")
    for start, end in sorted(cut, reverse=True):
        del lines[start:end]
    while cut and lines and not lines[-1].strip():
        lines.pop()
    new = "\n".join(lines) + "\n" if lines else ""
    if not cut:
        new = text
    data = parse_toml(new, path)
    if data is not None and cut and (("mezmo" in (data.get("mcp_servers") or {}) and not mcp_foreign(text, path))
                                     or ("otel" in data and not otel_taken(text, path))):
        raise SetupError(f"could not take setup's tables out of {path}; nothing was changed")
    return new, said


def remove(named_url: Optional[str] = None) -> int:
    # Everything that decides what goes is settled before anything goes: config.toml's new text, the key store and
    # the environment whose tokens are deleted. config.toml is written once, last, after config.json: a run stopped
    # anywhere leaves the MCP entry that names the environment, so running --remove again deletes the same tokens.
    try:
        path, text = read_codex_config()
        new, said = config_without_setup(text, path)
    except SetupError as error:
        print(f"FAIL  {str(error).rstrip('.')}. Nothing was changed.", file=sys.stderr)
        return 1
    config = mezmo_settings.read_config()
    # With config.json unreadable or gone, the keys are still where this machine keeps them.
    store = (config or {}).get("key_store")
    store = store if store in mezmo_settings.KEY_STORES else mezmo_settings.best_store()
    host: Optional[str] = None
    try:
        # The environment: Codex's MCP entry, else the one setup recorded in config.json, else --mcp-url. Never
        # production's by default: that guess deleted another environment's tokens once the entry was gone.
        recorded = (config or {}).get("codex_mcp_url")
        url = mezmo_settings.codex_mcp_url() or (recorded if isinstance(recorded, str) and recorded else None) or named_url
        if url and named_url and mezmo_settings.api_host(named_url) != mezmo_settings.api_host(url):
            print(f"FAIL  --mcp-url names {mezmo_settings.api_host(named_url)}, but setup's Codex entry or config.json"
                  f" names {mezmo_settings.api_host(url)}. Nothing was changed.", file=sys.stderr)
            return 1
        if url:
            host = mezmo_settings.api_host(url)
        elif config is not None:
            print(f"FAIL  neither {path} nor {mezmo_settings.config_path()} names the Mezmo environment whose tokens"
                  " to delete. Run --remove again with --mcp-url and the MCP URL setup was given (production's is"
                  f" {mezmo_settings.PRODUCTION_MCP_URL}). Nothing was changed.", file=sys.stderr)
            return 1
        else:
            # Neither config.json nor an MCP entry: setup is not here, or a --remove already finished.
            print("note  no Mezmo setup is left that names an environment, so no environment's tokens were deleted")
    except mezmo_settings.SettingsError as error:
        # An MCP URL that leads to no environment: which tokens to delete is unknown, so nothing goes.
        print(f"FAIL  {str(error).rstrip('.')}. Give --mcp-url the MCP URL setup was given, or fix the one named."
              " Nothing was changed.", file=sys.stderr)
        return 1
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
    try:
        # The ingestion key too, while config.json still names its store.
        if mezmo_settings.delete_key(store, OTEL_KIND, OTEL_HOST):
            print(f"deleted the ingestion key from {store_name(store, OTEL_KIND, OTEL_HOST)}")
    except mezmo_settings.SettingsError as error:
        print(f"FAIL  could not delete the ingestion key: {error}. config.json, config.toml and the helpers stay, so"
              " running --remove again finishes.", file=sys.stderr)
        return 1
    settings = mezmo_settings.config_path()
    if os.path.lexists(settings):
        settings.unlink()
        print(f"deleted {settings}")
    backup = None
    if new != text:
        try:
            backup = write_codex_config(path, text, new)
        except OSError as error:
            print(f"FAIL  could not write {path}: {error}. Setup's tables are still in it, so running --remove again"
                  " finishes, for the same environment.", file=sys.stderr)
            return 1
    for line in said:
        print(line + (f" (the previous file is in {backup})" if backup and line.startswith("deleted") else ""))
    remove_helper()
    remove_otel_helper()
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
    # One mode at a time: --remove with --preview, a read-only mode, ran remove.
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--remove", action="store_true", help="delete the settings, this environment's keys and the MCP entry")
    mode.add_argument("--status", action="store_true", help="show what is saved, never a key")
    mode.add_argument("--preview", action="store_true",
                      help="list what setup would write and what Mezmo records; writes nothing")
    mode.add_argument("--scan", action="store_true",
                        help="list what this machine could send to Mezmo and propose pipeline sources; changes nothing")
    mode.add_argument("--first-pipeline", action="store_true",
                      help="preview, or with --apply create, a first pipeline (one source, one transform, Log Analysis)")
    parser.add_argument("--json", action="store_true", help="with --scan, print the result as JSON")
    parser.add_argument("--telemetry", choices=("on", "off"),
                        help="send Codex's OpenTelemetry to Mezmo ([otel] in config.toml), or stop; nothing else changes")
    parser.add_argument("--ingestion-key-file", type=Path,
                        help="with --telemetry on, read the Mezmo ingestion key from this private 0600 file")
    parser.add_argument("--source", help="with --first-pipeline, the source type (http, fluent or mezmo-agent); left"
                        " out, the scan's first proposal it can build, which needs MEZMO_EXPERIMENTAL to name scan too")
    parser.add_argument("--apply", action="store_true", help="with --first-pipeline, create it; without, print what it would do")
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
    parser.add_argument("--governance-key-file", type=Path,
                        help="read the governance service token from this private 0600 file; governance then sends it")
    parser.add_argument("--governance-credential", choices=tuple(CREDENTIAL_FLAG),
                        help="the saved key governance sends for this environment (default: the one it sends now)")
    parser.add_argument("--delete-key-file", action="store_true", help="delete the key files afterwards, on failure too")
    parser.add_argument("--replace-mcp", action="store_true", help="replace an [mcp_servers.mezmo] setup did not write")
    parser.add_argument(
        "--skip-codex-check", action="store_true",
        help="don't check the codex on PATH: for a Codex app or IDE extension newer than that codex",
    )
    args = parser.parse_args(argv)
    files = [path for path in (args.key_file, args.governance_key_file, args.ingestion_key_file) if path is not None]
    if args.telemetry:
        others = (args.remove, args.status, args.scan, args.first_pipeline, args.ledger, args.no_ledger,
                  args.keep_output_for is not None, args.mcp_url, args.key_file, args.keep_key, args.governance,
                  args.governance_key_file, args.governance_credential, args.replace_mcp)
        if any(others):
            parser.error("--telemetry runs alone: leave out the other setup options, or run them separately")
        if args.telemetry == "off" and args.ingestion_key_file is not None:
            parser.error("--telemetry off takes no key file")
    elif args.ingestion_key_file is not None:
        parser.error("--ingestion-key-file requires --telemetry on")
    if (args.scan or args.remove or args.status or args.first_pipeline) and (files or args.delete_key_file):
        # Refused here, before the try: its finally deletes the key files, which these never read or save.
        parser.error("--scan, --first-pipeline, --remove and --status take no key file: leave out --key-file,"
                     " --governance-key-file and --delete-key-file")
    if (args.source or args.apply) and not args.first_pipeline:
        parser.error("--source and --apply require --first-pipeline")
    if args.preview and args.delete_key_file:
        # It takes the key files, unopened, to show what a run with them writes; that run still needs them.
        parser.error("--preview writes and deletes nothing: leave out --delete-key-file")
    if args.governance_credential and args.governance_key_file is not None:
        parser.error("--governance-key-file chooses the service token: leave out --governance-credential")
    try:
        if args.delete_key_file and not files:
            parser.error("--delete-key-file requires --key-file or --governance-key-file")
        if args.json and not args.scan:
            parser.error("--json requires --scan")
        if args.scan:
            mezmo_settings.require_experimental("scan", "The scan")
            print("[experimental: scan]", file=sys.stderr)
            # Imported here: a copy of this script installed without mezmo_scan.py keeps every other option.
            import mezmo_scan
            return mezmo_scan.report(args.json)
        if args.first_pipeline:
            mezmo_settings.require_experimental("first-pipeline", "--first-pipeline")
            print("[experimental: first-pipeline]", file=sys.stderr)
            try:
                return first_pipeline(args.source, args.apply, args.mcp_url)
            except (SetupError, ValueError) as error:
                print(f"FAIL  {error}", file=sys.stderr)
                return 1
        if args.remove:
            return remove(args.mcp_url)
        if args.status:
            return status(named_url=args.mcp_url)
        if args.telemetry:
            try:
                if args.preview:
                    if args.telemetry == "on":
                        return telemetry_preview()
                    print("Preview: nothing was written. --telemetry off deletes the [otel] table setup wrote from"
                          f" {codex_config_path()}, the ingestion key and {otel_dir()}.")
                    try:
                        path, text = read_codex_config()
                        otel_taken(text, path)
                        stop = mixed_tables(text, path, OTEL_HEADER, OTEL_MARKER, OTEL_ROOT, "[otel] table")
                    except SetupError as error:
                        stop = str(error)
                    if stop:
                        # As the command: it stops at the same check, before anything changes.
                        print(f"Setup stops here: {stop}.")
                    return 0
                if args.telemetry == "off":
                    return telemetry_off()
                return telemetry_on(args.ingestion_key_file, args.skip_codex_check)
            except SetupError as error:
                print(f"FAIL  {error}", file=sys.stderr)
                return 1
        governance = None if args.governance is None else args.governance == "on"
        ledger = False if args.no_ledger else None if args.ledger is None else args.ledger == "on"
        choices = Choices(args.mcp_url, args.key_file, args.keep_key, governance, args.governance_key_file,
                          args.replace_mcp, ledger, args.keep_output_for, args.skip_codex_check,
                          CREDENTIAL_FLAG.get(args.governance_credential or ""))
        if args.preview:
            return preview(choices)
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
