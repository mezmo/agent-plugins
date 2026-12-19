#!/usr/bin/env python3
"""Set up the Mezmo plugin for Claude Code. /mezmo:setup runs it; nothing else writes these settings.

Everything follows one MCP URL (mezmo_settings.py): Mezmo MCP connects to it, and the ledger and
governance go to the Mezmo API derived from it. Production unless MEZMO_MCP_URL says otherwise.

  preflight  check Python and Claude Code, before any key is read
  url        set or clear MEZMO_MCP_URL, for this user or (--here) only this directory
  save-key   check a key against Mezmo, then save it for the API host: the personal access token
             (--kind pat), or the governance service token (--kind governance); either works for the
             ledger, MCP and governance
  set        turn the ledger or governance on. Governance on, with no service token saved,
             registers an agent for the personal access token and turns on only once a test call
             passes (mezmo_settings.connect_agent); a new personal access token passes that first
  off        turn governance (the default) or the ledger off. For a person: /mezmo:off runs it, and
             no skill Claude can start does
  status     the MCP URL in effect and where it came from, what is on, which keys are saved, and the
             last governance result and ledger send
  check      ask Mezmo whether it accepts the saved keys; records nothing
  preview    list every file and key store entry setup may write, the hooks and MCP server the plugin
             brings, and what Mezmo records; reads only, writes nothing
  remove     delete the settings and this host's keys, and MEZMO_MCP_URL from the user's settings
             (--here: from this directory's)
  scan       list what this machine could send to Mezmo and propose pipeline sources (mezmo_scan.py);
             reads only, changes nothing; --json for a machine-readable result. Experimental: runs only
             when MEZMO_EXPERIMENTAL names scan
  first-pipeline  preview a first pipeline (one source, one transform, Log Analysis) from the scan's
             proposal or --source; --apply creates it with the personal access token, saves its access
             key in the key store, sends one test event and checks pipeline health (mezmo_pipeline.py).
             Experimental: runs only when MEZMO_EXPERIMENTAL names first-pipeline

Keys never appear in a command line, and they are never printed. save-key reads a key from the
clipboard (--from-clipboard), a private file (--key-file), or, without either, at a hidden getpass
prompt. Claude Code gives its commands no terminal: there, the prompt reads nothing; save-key
prints the command for the user to run in a terminal of their own, and exits 3.

url and save-key --here never move a directory, or the user default, from an environment or account
governance checks to one it doesn't, unless a person says yes at a terminal. Without one they write
nothing, print how to bring governance along and the command for the user's own terminal, and exit 3.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import getpass
import fnmatch
import json
import os
import pathlib
import re
import shlex
import sys
import subprocess
import uuid
import warnings
from typing import Any, Callable, Dict, Mapping, NamedTuple, Optional, Sequence, Tuple

import mezmo_common as mc
import mezmo_pipeline
import mezmo_scan
import mezmo_settings as ms

SERVER = "plugin:mezmo:mezmo"
LAST_SEND_FIELD = "ledger_last_send"
TEST_COMMAND = "printf 'mezmo-onboarding-test\\n'"
MIN_CLAUDE = (2, 1, 295)

Transport = Callable[..., Tuple[int, str]]
ClaudeRunner = Callable[[Sequence[str], Optional[str]], Tuple[int, str]]


@dataclasses.dataclass
class CheckResult:
    ok: bool
    status: Optional[int]
    detail: str


class SetupError(Exception):
    pass


class LeavesGovernance(SetupError):
    """A move away from governance, with no person at a terminal to allow it. Nothing was written; its text says
    why and what to do instead."""


# --- checks --------------------------------------------------------------------------------------


def preflight(claude: ClaudeRunner = mc.run_claude) -> None:
    if sys.version_info < (3, 9):
        raise SetupError("Python 3.9 or later is required. Select a supported python3 first.")
    binary = mc.claude_executable()
    try:
        code, output = claude(["--version"], None)
    except OSError:
        code, output = 127, ""
    if code == 127:
        raise SetupError(f"Claude Code executable {binary} was not found. Install Claude Code 2.1.295 or later.")
    match = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", output)
    if code or not match:
        raise SetupError(f"Could not determine the version of {binary}; 2.1.295 or later is required.")
    print(f"Checked Claude Code executable {binary}: version {match.group(0)}.")
    if tuple(map(int, match.groups())) < MIN_CLAUDE:
        raise SetupError("Claude Code 2.1.295 or later is required. Upgrade before setup.")


def check_pat(key: str, base: str, send: Transport = mc.http_request,
              what: str = "personal access token") -> CheckResult:
    """POST an empty batch to the ledger. 202 with {"accepted": 0} means Mezmo takes the token; nothing is recorded.
    what names the token: the ledger takes a governance service token too."""
    url = base + ms.LEDGER_PATH
    headers = {"Accept": "application/json", "Content-Type": "application/json", "Authorization": ms.authorization(key)}
    try:
        status, body = send("POST", url, headers, b"[]", 20.0)
    except OSError as error:
        return CheckResult(False, None, f"Couldn't reach Mezmo at {base}: {error}")
    try:
        accepted = json.loads(body).get("accepted")
    except (ValueError, AttributeError):
        accepted = None
    # The number 0 only: in Python False == 0 and 0.0 == 0, and neither is how the ledger answers.
    if status == 202 and type(accepted) is int and accepted == 0:
        return CheckResult(True, status, f"Mezmo ({base}) accepted the {what}. Nothing was recorded.")
    if status in (401, 403):
        return CheckResult(False, status, (
            f"Mezmo ({base}) rejected the {what} (HTTP {status}). Use a current token for this "
            f"environment: {ms.PAT_WHERE if what == 'personal access token' else ms.GOVERNANCE_WHERE}."
        ))
    return CheckResult(False, status, f"Unexpected answer from the Mezmo ledger at {base} (HTTP {status}).")


def lookup_account(key: str, base: str, send: Transport = mc.http_request) -> Tuple[str, str]:
    """(the short id, the company name) of the account a personal access token belongs to, from Mezmo's auth API:
    the token list gives its account, the account gives its short id. Raises SetupError when Mezmo doesn't say."""
    headers = {"Accept": "application/json", "Authorization": ms.authorization(key)}

    def data(path: str) -> Any:
        try:
            status, body = send("GET", base + path, headers, None, 20.0)
        except OSError as error:
            raise SetupError(f"Couldn't reach Mezmo at {base} to find the token's account: {error}.") from error
        if status in (401, 403):
            raise SetupError(f"Mezmo ({base}) refused to say which account this personal access token belongs to "
                             f"(HTTP {status}). It needs the Personal Access Tokens read and Account read "
                             "permissions; a token created with only some permissions may lack them.")
        try:
            found = json.loads(body).get("data") if status == 200 else None
        except (ValueError, AttributeError):
            found = None
        if found is None:
            raise SetupError(f"Mezmo ({base}) didn't say which account this personal access token belongs to "
                             f"(HTTP {status}).")
        return found

    tokens = data("/v3/auth/token")
    ids = {str(token.get("account_id")) for token in tokens if isinstance(token, dict)} if isinstance(tokens, list) \
        else set()
    if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{24}", next(iter(ids))):
        raise SetupError(f"Mezmo ({base}) didn't say which account this personal access token belongs to.")
    account = data(f"/v3/auth/account/{next(iter(ids))}")
    # A string only, shaped like no key (ms.account_value): an answer echoing a key never reaches a message.
    name = ms.account_value(account.get("account")) if isinstance(account, dict) else None
    if not name:
        raise SetupError(f"Mezmo ({base}) gave no account id for this personal access token.")
    # Shown to the user, to Claude in the session notice, and in the message for a Mezmo admin.
    return name, ms.company_name(account.get("company"))


def service_key_account(key: str, base: str, send: Transport = mc.http_request) -> str:
    """The short id of the account a governance service token is in (ms.listed_account). Raises SetupError when
    Mezmo was not reached or doesn't say: unknown is a refusal, never a pass. The reply loses the key first."""
    headers = {"Accept": "application/json", "Authorization": ms.authorization(key)}
    try:
        status, body = without_keys(send)("GET", base + ms.ACCOUNTS_PATH, headers, None, 20.0)
    except OSError as error:
        raise SetupError(f"Couldn't reach Mezmo at {base} to find the governance service token's account: {error}."
                         ) from error
    try:
        parsed = json.loads(body) if status == 200 else None
    except ValueError:
        parsed = None
    found = ms.listed_account(status, parsed)
    if not found:
        raise SetupError(ms.account_lookup_problem("governance service token", base, status) + ".")
    return found


def same_account(pat: str, service: str, base: str, send: Transport = mc.http_request) -> str:
    """The one account both keys are in. Raises SetupError when they are in two, or Mezmo doesn't say for either:
    governance on the service token and the ledger on the personal access token would split one host's tool calls
    across two accounts (sd:14195)."""
    found = service_key_account(service, base, send)
    try:
        pat_found = lookup_account(pat, base, without_keys(send))[0]
    except SetupError as error:
        raise SetupError(f"{error} Setup can't confirm it is account {found}, the governance service token's.") \
            from error
    problem = ms.service_account_problem(found, pat_found, "the personal access token")
    if problem:
        raise SetupError(f"{problem}.")
    return found


def check_governance(key: str, base: str, send: Transport = mc.http_request) -> CheckResult:
    """GET the status of a random decision. 404 means governance accepted the token; nothing is recorded."""
    url = f"{base}{ms.GOVERNANCE_PATH}?decision_id={uuid.uuid4()}"
    headers = {"Authorization": ms.authorization(key), "Accept": "application/json"}
    try:
        status, body = send("GET", url, headers, None, 20.0)
    except OSError as error:
        return CheckResult(False, None, f"Couldn't reach Mezmo Governance at {base}: {error}")
    if status == 404:
        return CheckResult(True, status, f"Mezmo Governance ({base}) accepted the service token. Nothing was recorded.")
    if status in (401, 403):
        return CheckResult(False, status, (
            f"Mezmo Governance ({base}) rejected the service token (HTTP {status}). Use a current one: "
            f"{ms.GOVERNANCE_WHERE}."
        ))
    if status == 402:
        return CheckResult(False, status, "The Mezmo plan doesn't include governance (HTTP 402).")
    return CheckResult(False, status, f"Unexpected answer from Mezmo Governance at {base} (HTTP {status}).")


CHECKS = {ms.PAT: check_pat, ms.GOVERNANCE: check_governance}


# A credential after an auth scheme, as a reply might quote a header: stops at a quote, brace or space.
QUOTED_CREDENTIAL = re.compile(r"\b(Token|Bearer)(\s+)[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE)


def without_keys(send: Transport) -> Transport:
    """send, with the key it sent replaced in every reply, as the hooks do, and any "Token <x>" or "Bearer <x>" too:
    setup prints parts of Mezmo's replies (a body, a code), and none of them may show a token."""
    import governance_hook

    def call(method: str, url: str, headers: Mapping[str, str], body: Optional[bytes] = None,
             timeout: float = 15.0) -> Tuple[int, str]:
        status, text = send(method, url, headers, body, timeout)
        text = governance_hook.without_key(text, headers.get("Authorization") or "")
        return status, QUOTED_CREDENTIAL.sub(r"\1\2<redacted>", text) if isinstance(text, str) else text

    return call


def json_send(key: str, send: Transport) -> ms.JsonSend:
    """send for mezmo_settings.connect_agent: JSON in and out, with the key given, the personal access token or
    the admin-default-policy bridge's admin key. Every reply loses that key, as the hooks' replies do: setup
    prints a reply's code and ids, and a server may echo the key in any of them."""
    import governance_hook

    def call(method: str, url: str, payload: Optional[dict]) -> Tuple[int, dict]:
        headers = {"Authorization": ms.authorization(key), "Accept": "application/json"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        status, text = send(method, url, headers, body, 20.0)
        try:
            parsed = json.loads(text) if text else {}
        except ValueError:
            parsed = {}
        return status, governance_hook.without_key(parsed, headers["Authorization"]) if isinstance(parsed, dict) else {}

    return call


def test_probe() -> dict:
    """A made-up tool call for authorize, as the hook would send it: its decision is one row in Mezmo Governance."""
    import governance_hook

    run = uuid.uuid4()
    return governance_hook.approval_payload({
        "hook_event_name": "PreToolUse", "session_id": f"mezmo-setup-{run}", "tool_use_id": f"test-{run}",
        "tool_name": "mcp__mezmo_setup__test_call", "tool_input": {},
    })


class OldServer(SetupError):
    """Mezmo refused the personal access token's agent: the server predates them (mezmo_settings.OLD_SERVER)."""

    def __init__(self, detail: str, state: str) -> None:
        super().__init__(f"{detail}: save one with save-key --kind governance and run this again, or ask Mezmo to"
                         f" upgrade the server. Nothing was saved; {state}.")
        self.detail, self.state = detail, state


def governance_state(host: str) -> str:
    """Whether governance is on for host, as config.json has it, for a message saying nothing was saved."""
    return f"Mezmo Governance is still {'on' if ms.governance_on_for(host) else 'off'} for {ms.scope_label(host)}"


def connect_agent(key: str, url: str, send: Transport, scope: Optional[str] = None,
                  owner: Optional[Tuple[Optional[str], str]] = None) -> None:
    """Register the agent for the personal access token and run the test call. Raises SetupError, having said what
    failed and who can fix it, unless Mezmo Governance answered the test call; OldServer, having printed nothing,
    for a server that predates agents for the token. scope is the key scope (API host, and account) whose
    governance switch the failure message names; by default url's API host. owner: (account id, company) of a token
    not saved yet, as looked up, for the admin's message; by default config.json's record."""
    base, host = ms.api_base(url), scope or ms.api_host(url)
    # Nothing is saved on a failure, so governance stays as config.json has it: say which that is.
    state = governance_state(host)
    try:
        # The admin send only runs for MEZMO_EXPERIMENTAL=admin-default-policy (mezmo_settings.default_policy_bridge).
        result = ms.connect_agent(json_send(key, send), base, test_probe(), lambda admin: json_send(admin, send))
    except OSError as error:
        raise SetupError(f"Couldn't reach Mezmo Governance at {base}: {error}. Nothing was saved; {state}.") from error
    if result.old_server:
        raise OldServer(result.detail, state)
    print(("ok    " if result.ok else "FAIL  ") + result.detail)
    for line in ms.admin_request(result, account_label(host, owner)):
        print(line)
    if not result.ok:
        raise SetupError(f"Nothing was saved; {state}.")


def account_label(scope: str, owner: Optional[Tuple[Optional[str], str]] = None) -> str:
    """The account a key scope is, for a person: its id and company name when setup looked them up (owner, else
    config.json's record of the saved token), else the scope."""
    owner = owner or ms.token_account(ms.read_config(), scope)
    if owner and owner[0]:
        return f"{owner[0]}" + (f" ({owner[1]})" if owner[1] else "") + f" on {scope.partition('#')[0]}"
    return ms.scope_label(scope)


# --governance-credential: the key kind each name chooses.
CREDENTIAL_FLAG = {"pat": ms.PAT, "service-token": ms.GOVERNANCE}


def refuse_credential_without_governance(args: argparse.Namespace) -> None:
    """Stop set, and the preview of it, when --governance-credential comes without --governance on."""
    if args.governance_credential and args.governance != "on":
        raise SetupError("--governance-credential goes with --governance on. Nothing was changed.")


def governance_credential_on(asked: Optional[str], url: str, send: Transport, host: str) -> Tuple[str, bool]:
    """(kind, fell back): the saved key governance runs on for host once set --governance on saves, checked. asked
    is the kind --governance-credential names, else the one governance sends now (ms.governance_key): the recorded
    choice, else the service token while it is saved, else the personal access token. A service token passes the
    no-decision status lookup; a personal access token registers its agent and passes a test call, and on a server
    too old for that agent falls back to the saved service token (fell back). With none asked, a service token Mezmo
    rejects (401 or 403) gives way to a saved personal access token, as before. Raises SetupError, nothing saved,
    when the key is not saved or Mezmo refuses it: a recorded choice that is gone never gives way unasked."""
    kind, state = asked or ms.governance_key(host).kind, governance_state(host)
    pat = ms.saved_key(ms.PAT, host).value
    if not pat and ms.key_problem(ms.PAT, host):
        # Never read as absent: either key needs the other's account compared, and the ledger sends it (sd:14195).
        raise SetupError(f"{ms.missing_key_reason(ms.PAT, host)}. Fix that, or save a current one with save-key"
                         f" --kind pat. Nothing was saved; {state}.")
    if kind == ms.GOVERNANCE:
        service = ms.saved_key(ms.GOVERNANCE, host).value
        unreadable = ms.service_token_problem(host)
        if unreadable and not service:
            # A key that can't be read is no answer either way: fixing the store gets it back (sd:14195).
            raise SetupError(f"{unreadable}. Fix that, or save a current one with save-key --kind governance."
                             f" Nothing was saved; {state}.")
        if not service:
            # Recorded or named, and gone: the other key, and its agent's policy, only when told to (sd:14195).
            switch = ", or switch with --governance-credential pat" if pat and not asked else ""
            raise SetupError(f"{ms.missing_key_reason(ms.GOVERNANCE, host)}: save one with save-key --kind governance"
                             f" first{switch}. Nothing was saved; {state}.")
        checked = check_governance(service, ms.api_base(url), send)
        if checked.ok:
            print(f"ok    {checked.detail}")
            if pat:
                # The ledger sends the personal access token: both must be one account (sd:14195).
                try:
                    print(f"ok    both tokens are account {same_account(pat, service, ms.api_base(url), send)}")
                except SetupError as error:
                    raise SetupError(f"{error} Nothing was saved; {state}.") from error
            return ms.GOVERNANCE, False
        if asked or not pat or checked.status not in (401, 403):
            print(f"FAIL  {checked.detail}")
            raise SetupError(f"Nothing was saved; {state}.")
        # None asked: a service token Mezmo rejects gives way to the personal access token.
        print(f"Warning: the governance service token: {checked.detail} Setup moves governance to the personal access"
              " token; the service token stays saved.")
    if not pat:
        # An unreadable one stopped above.
        switch = ", or switch with --governance-credential service-token" \
            if not asked and ms.saved_key(ms.GOVERNANCE, host).value else ""
        raise SetupError(f"{ms.missing_key_reason(ms.PAT, host)}: save one with save-key --kind pat first{switch}."
                         f" Nothing was saved; {state}.")
    # An explicit --governance-credential pat never falls back to the service token (sd:14195).
    return (ms.GOVERNANCE, True) if on_service_token(pat, url, send, host, asked is None) else (ms.PAT, False)


def on_service_token(pat: str, url: str, send: Transport, host: str, fallback: bool = True) -> bool:
    """Register the personal access token's agent (connect_agent); False once it answered its test call. True when
    the server predates such agents and the service token saved for host, checked first, can run governance
    instead, unless fallback is False (the personal access token was asked for). Raises SetupError, nothing saved,
    for any other failure, and for an old server with no service token saved, or one Mezmo refuses."""
    try:
        connect_agent(pat, url, send, host)
        return False
    except OldServer as refused:
        service = ms.saved_key(ms.GOVERNANCE, host).value
        if fallback and not service and ms.service_token_problem(host):
            # Never read as absent (sd:14195).
            raise SetupError(f"{refused.detail}, and the saved service token can't be read:"
                             f" {ms.service_token_problem(host)}. Fix that. Nothing was saved; {refused.state}."
                             ) from refused
        if not service or not fallback:
            raise
        checked = check_governance(service, ms.api_base(url), send)
        if not checked.ok:
            raise SetupError(f"{refused.detail}, and the saved one failed its check: {checked.detail} Nothing was"
                             f" saved; {refused.state}.") from refused
        print(f"ok    {checked.detail}")
        try:
            # The ledger keeps the personal access token: both must be one account (sd:14195).
            print(f"ok    both tokens are account {same_account(pat, service, ms.api_base(url), send)}")
        except SetupError as error:
            raise SetupError(f"{refused.detail}, and the saved service token can't stand in: {error} Nothing was"
                             f" saved; {refused.state}.") from refused
        return True


# --- settings files ------------------------------------------------------------------------------


def user_settings_path(environ: Mapping[str, str] = os.environ) -> pathlib.Path:
    folder = (environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    return (pathlib.Path(folder).expanduser() if folder else pathlib.Path.home() / ".claude") / "settings.json"


def local_settings_path(cwd: pathlib.Path) -> pathlib.Path:
    """This project's settings.local.json, at the git top level as Claude Code reads it, else in cwd."""
    import setup_notice

    return setup_notice.project_dir(str(cwd)) / ".claude" / "settings.local.json"


def _read_settings(path: pathlib.Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        raise SetupError(f"Can't read {path} ({error}); fix it, then run setup again.") from error
    if not isinstance(data, dict):
        raise SetupError(f"{path} isn't a JSON object; fix it, then run setup again.")
    return data


def _write_settings(path: pathlib.Path, data: Mapping[str, Any]) -> None:
    # A settings file linked from elsewhere, such as a dotfiles repo, stays a link: write its target.
    path = pathlib.Path(os.path.realpath(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


# Mezmo's tokens, as auth-provider makes them: a type prefix, then 32 hex digits and an 8-digit checksum.
TOKEN_SHAPES = {ms.PAT: re.compile(r"sta_[0-9a-f]{40}"), ms.GOVERNANCE: re.compile(r"sts_[0-9a-f]{40}")}
TOKEN_WHAT = {ms.PAT: "personal access token (sta_...)", ms.GOVERNANCE: "service token (sts_...)"}


def check_writable(path: pathlib.Path) -> None:
    """Raise SetupError unless set_env could write path: readable settings, and a folder it can write its temporary
    file into (the nearest one that exists, since it makes the rest)."""
    _read_settings(path)
    folder = pathlib.Path(os.path.realpath(path)).parent
    while not folder.exists():
        folder = folder.parent
    if not os.access(folder, os.W_OK | os.X_OK):
        raise SetupError(f"Can't write {path}: {folder} isn't writable. Nothing was saved.")


def set_mcp_url(path: pathlib.Path, url: Optional[str]) -> bool:
    """Set env.MEZMO_MCP_URL in a settings file, or with url None remove it. True when the file changed."""
    return set_env(path, {ms.MCP_URL_ENV: url})


def set_env(path: pathlib.Path, values: Mapping[str, Optional[str]]) -> bool:
    """Set each name in a settings file's env, or with None remove it. True when the file changed."""
    data = _read_settings(path)
    env = data.get("env")
    if env is not None and not isinstance(env, dict):
        raise SetupError(f"{path} has an env that isn't an object; fix it, then run setup again.")
    old = dict(env or {})
    env = dict(old)
    for name, value in values.items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    if env == old:
        return False
    if env:
        data["env"] = env
    else:
        data.pop("env", None)
    _write_settings(path, data)
    return True


# --- what is saved -------------------------------------------------------------------------------


def config() -> Dict[str, Any]:
    """config.json, or the defaults for a first setup: the ledger on, governance off. Raises SetupError for one
    that can't be read, rather than replace it and lose what it said."""
    current = ms.read_config()
    if current is None:
        return {"ledger": True}
    if current.get("unreadable"):
        raise SetupError(f"{ms.config_path()} can't be read. Fix or delete it, then run setup again.")
    return dict(current)


def settings_mcp_url(cwd: pathlib.Path, name: str = ms.MCP_URL_ENV) -> Tuple[Optional[str], str]:
    """(NAME, by default MEZMO_MCP_URL, and the file that sets it) from managed settings, then this directory's,
    then the user's, as Claude Code applies them: what the next session uses. (None, "") when none does."""
    import setup_notice

    for path in setup_notice.settings_files(str(cwd), os.environ):
        try:
            env = _read_settings(path).get("env")
        except SetupError:
            continue
        value = str(env.get(name) or "").strip() if isinstance(env, dict) else ""
        if value:
            return value, str(path)
    return None, ""


def leftover_account(path: pathlib.Path, cwd: pathlib.Path) -> bool:
    """Whether PATH decides the account (it has the key, and no other settings file does) while this session holds
    one. A shell export was then hidden by PATH, so the session's value is left from PATH, perhaps from before an
    earlier change this session: dropping the key must write an empty one, or setup keeps using that value."""
    import setup_notice

    def named(settings: pathlib.Path) -> Optional[str]:
        try:
            env = _read_settings(settings).get("env")
        except SetupError:
            return None
        return str(env.get(ms.ACCOUNT_ENV) or "").strip().lower() if isinstance(env, dict) and ms.ACCOUNT_ENV in env \
            else None

    others = (other for other in setup_notice.settings_files(str(cwd), os.environ) if pathlib.Path(other) != path)
    session = (os.environ.get(ms.ACCOUNT_ENV) or "").strip().lower()
    return bool(session) and named(path) is not None and all(named(other) is None for other in others)


def current_account(override: Optional[str], cwd: Optional[pathlib.Path] = None) -> Optional[str]:
    """The account setup works with, as current_url finds the URL: --account ("" for none), else the settings
    files, else this session's MEZMO_ACCOUNT. Raises SettingsError for a name that can't be one."""
    if override is not None:
        return ms.check_account(override)
    import setup_notice

    # As Claude Code hands it to the hooks: the highest settings file that has it, even empty (naming none),
    # else the environment Claude Code started in.
    for path in setup_notice.settings_files(str(cwd or pathlib.Path.cwd()), os.environ):
        try:
            env = _read_settings(path).get("env")
        except SetupError:
            continue
        if isinstance(env, dict) and ms.ACCOUNT_ENV in env:
            return ms.check_account(str(env.get(ms.ACCOUNT_ENV) or ""))
    return ms.check_account(os.environ.get(ms.ACCOUNT_ENV))


def current_scope(url_override: Optional[str], account_override: Optional[str],
                  cwd: Optional[pathlib.Path] = None) -> str:
    """The key scope setup works with: the API host of current_url, and current_account's account."""
    return ms.key_scope(ms.api_host(current_url(url_override, cwd)[0]), current_account(account_override, cwd))


def current_url(override: Optional[str], cwd: Optional[pathlib.Path] = None) -> Tuple[str, str]:
    """(the MCP URL setup works with, where it came from): --mcp-url, else the settings files, else this
    session's MEZMO_MCP_URL, else production's. The settings files win over the session, which keeps the
    value it started with after `url` changes them."""
    if override:
        return override.strip(), "--mcp-url"
    value, source = settings_mcp_url(cwd or pathlib.Path.cwd())
    if value:
        return value, source
    url = ms.mcp_url(ms.CLAUDE_CODE)
    return url.value or "", "the environment" if url.source != "default" else "default"


class Used(NamedTuple):
    """The MCP URL and account a new session uses, and the key scope they lead to: None when they lead to none."""

    url: str
    account: Optional[str]
    scope: Optional[str]


def settings_envs(cwd: pathlib.Path) -> list:
    """(path, its env) for each settings file Claude Code reads in cwd, the one that decides first. One that can't
    be read is left out."""
    import setup_notice

    envs = []
    for path in map(pathlib.Path, setup_notice.settings_files(str(cwd), os.environ)):
        try:
            env = _read_settings(path).get("env")
        except SetupError:
            continue
        envs.append((path, dict(env) if isinstance(env, dict) else {}))
    return envs


def shells(cwd: pathlib.Path) -> list:
    """The MEZMO_MCP_URL and MEZMO_ACCOUNT a new session may start with, before any settings file: each with the
    value this session holds and without it, the likelier first. Claude Code puts the settings files' values in this
    session's environment, so one that a file names is likely that file's, yet the shell may export the same. One no
    file names is likely the shell's, yet may be left over, from a file changed since or another directory's. A
    shell's value that a file replaces with another one is never seen here."""
    envs = [env for _, env in settings_envs(cwd)]
    url, account = ((os.environ.get(name) or "").strip() for name in (ms.MCP_URL_ENV, ms.ACCOUNT_ENV))
    urls = ["", url] if any(str(env.get(ms.MCP_URL_ENV) or "").strip() for env in envs) else [url, ""]
    accounts = ["", account] if any(ms.ACCOUNT_ENV in env for env in envs) else [account, ""]
    return [{ms.MCP_URL_ENV: one, ms.ACCOUNT_ENV: other} for one in urls for other in accounts]


def used_scope(cwd: pathlib.Path, default: bool,
               change: Optional[Tuple[pathlib.Path, Mapping[str, Optional[str]]]] = None,
               shell: Optional[Mapping[str, str]] = None) -> Used:
    """What a new session uses in cwd, or with default in a project with no Mezmo settings of its own. change: a
    settings file and the env names about to be written to it. shell: one of shells(), by default the first."""
    shell = shells(cwd)[0] if shell is None else shell
    user, project = user_settings_path(), local_settings_path(cwd).parent
    envs = []
    for path, env in settings_envs(cwd):
        if default and path.parent == project and path != user:
            continue
        if change is not None and path == change[0]:
            env = {name: value for name, value in {**env, **change[1]}.items() if value is not None}
        envs.append(env)
    named = (str(env.get(ms.MCP_URL_ENV) or "").strip() for env in envs)
    url = next((value for value in named if value), "") or shell[ms.MCP_URL_ENV] or ms.PRODUCTION_MCP_URL
    account = next((str(env.get(ms.ACCOUNT_ENV) or "") for env in envs if ms.ACCOUNT_ENV in env),
                   shell[ms.ACCOUNT_ENV])
    try:
        checked = ms.check_account(account)
        return Used(url, checked, ms.key_scope(ms.api_host(url), checked))
    except ms.SettingsError:
        return Used(url, None, None)


def url_argument(url: str, cwd: Optional[pathlib.Path] = None) -> list:
    """--mcp-url for a command setup prints, never with a query or fragment: the reader puts it back. With cwd, for a
    command that otherwise reads the settings files, it is left out where they name that URL already."""
    if ms.shown_url(url) == url.strip():
        return ["--mcp-url", url.strip()]
    return [] if cwd and settings_mcp_url(cwd)[0] == url.strip() else ["--mcp-url", "<the same MCP URL>"]


def terminal_line(cwd: pathlib.Path, argv: Sequence[str]) -> str:
    """This script's command as the user runs it in a terminal of their own: from this directory, by full paths."""
    script = pathlib.Path(__file__).resolve()
    return " ".join(shlex.quote(str(part)) for part in ("cd", cwd)) + " && " + " ".join(
        shlex.quote(str(part)) for part in (sys.executable, script, *argv))


def guard_keep_output_for(cwd: pathlib.Path, args: argparse.Namespace) -> None:
    """Stop set before it saves a --keep-output-for list that keeps the output of fewer tools than now: set is
    pre-approved, and a ledger that records less is a person's choice. At a terminal they are asked; with none,
    raises LeavesGovernance with the command for their own terminal."""
    listed = ms.parse_keep_output_for(args.keep_output_for)
    after = ms.DEFAULT_KEEP_OUTPUT_FOR if listed is None else listed

    def covered(entry: str) -> bool:
        # As keeps_output matches: names and patterns exactly, the Mezmo server's name in any case.
        return any(entry == kept or fnmatch.fnmatchcase(entry, kept)
                   or entry.lower() == kept.lower() == ms.DEFAULT_KEEP_OUTPUT_FOR[0] for kept in after)

    dropped = [entry for entry in ms.keep_output_for() if not covered(entry)]
    if not dropped:
        return
    why = ("The ledger would no longer record the output of " + ", ".join(dropped) + ". Recording less is a person's"
           " choice.")
    if interactive():
        print(why)
        try:
            answer = input("Record less anyway? [y/N]: ")
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            raise SetupError("not changed. Nothing was changed.")
        return
    lines = [f"{why} Nothing was changed.",
             "The user runs this in a terminal window of their own, where it asks first:",
             f"  {terminal_line(cwd, ['set', '--keep-output-for', args.keep_output_for])}"]
    if args.ledger is not None or args.governance is not None:
        lines.append("The rest of this set did not run either: run it again without --keep-output-for.")
    raise LeavesGovernance("\n".join(lines))


ACCOUNT_PLACEHOLDER = "<the account>"


def guard_move(cwd: pathlib.Path, path: pathlib.Path, values: Mapping[str, Optional[str]], move: Sequence[str],
               terminal: Sequence[str], save: Optional[str] = None) -> None:
    """Stop before values are written to the settings file PATH when that moves this directory, or the user default,
    from a key scope governance checks to one it doesn't: only a person may end those checks. At a terminal they are
    asked; with none, raises LeavesGovernance. Any of shells() a new session may start with counts. move and terminal: this command's arguments as Claude runs it once
    governance is on there, and as the user runs it. save: the kind of key the move saves, if it saves one."""
    for default, shell in ((default, shell) for default in (False, True) for shell in shells(cwd)):
        before, after = used_scope(cwd, default, None, shell), used_scope(cwd, default, (path, values), shell)
        if before.scope != after.scope and ms.governance_on_for(before.scope) and not ms.governance_on_for(after.scope):
            break
    else:
        return
    what = "the default for every project with no Mezmo settings of its own" if default else "this directory"
    why = (f"Mezmo Governance is on for {ms.scope_label(before.scope) if before.scope else 'the environment in use now'}"
           f" and off for {ms.scope_label(after.scope or '')}. Moving {what} there ends the check on its tool calls.")
    if interactive():
        print(why)
        try:
            answer = input("Move it anyway? [y/N]: ")
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            raise SetupError("not moved. Nothing was changed.")
        return
    account = after.account or ""
    move = list(move)
    if path == local_settings_path(cwd) and not account:
        # This directory's own token and switch: one saved for the whole environment would be every other project's
        # there too. The person names the account; save-key checks the token is for it.
        account = ACCOUNT_PLACEHOLDER
        move = [part for index, part in enumerate(move)
                if part != "--account" and (index == 0 or move[index - 1] != "--account")]
        move[-1:-1] = ["--account", account] if move[-1] == "--here" else []
        move += [] if "--account" in move else ["--account", account]
    there = [*url_argument(after.url, cwd), "--account", account]
    steps = [["set", "--governance", "on", *there], move]
    if save or not any(ms.saved_key(kind, after.scope or "").value for kind in ms.KINDS):
        steps.insert(0, ["save-key", "--kind", save or ms.PAT, "--from-clipboard", *there])
    script = os.path.abspath(__file__)  # as this run named it, so a skill's allowed-tools still match
    lines = [f"{why} Only a person may do that. Nothing was changed.",
             "Ask the user which they want:",
             "1. Bring governance along. Run these in order, and stop at the first that fails:",
             *(f'  python3 "{script}" ' + " ".join(shlex.quote(part) for part in step) for step in steps)]
    if len(steps) == 3:
        lines.append("  The first reads the token for that environment and account from the clipboard, and moves nothing;"
                     " a new private file (--key-file <path> --delete-key-file) does too.")
    lines += ["2. Move without governance. The user runs this in a terminal window of their own, where it asks first:",
              f"  {terminal_line(cwd, terminal)}"]
    if account == ACCOUNT_PLACEHOLDER:
        lines.append(f"Put in the account this directory's token is for in place of {ACCOUNT_PLACEHOLDER}: ask the"
                     " user. save-key checks the token is for it.")
    if any("<the same MCP URL>" in part for part in (*there, *terminal)):
        lines.append("The MCP URL holds a query or fragment, which is never shown here: put the same MCP URL in.")
    raise LeavesGovernance("\n".join(lines))


def save_key(kind: str, key: str, url: str, send: Transport = mc.http_request, platform: Optional[str] = None,
             account: Optional[str] = None, here: Optional[pathlib.Path] = None) -> str:
    """Check the key against the API for url, then save it for that host and account. Returns the key scope.

    A personal access token's own account is looked up: account must be it, and with here (a project folder) the
    token is saved for it and the project's settings name it, once guard_move lets the project go there."""
    base = ms.api_base(url)
    environment = ms.api_host(url)
    named = account
    if kind == ms.PAT:
        # The checks below send requests: a bad flag or admin key file stops the run first.
        try:
            ms.experimental_preflight()
        except ms.SettingsError as error:
            raise SetupError(f"{error}. Nothing was sent or saved.") from error
    result = CHECKS[kind](key, base, send)
    print(("ok    " if result.ok else "FAIL  ") + result.detail)
    if not result.ok:
        raise SetupError("Nothing was saved.")
    found, company = None, ""
    if kind == ms.GOVERNANCE:
        # The account a service token is in must be the one this scope sends for: the named one, and the one the
        # personal access token saved there is in, looked up now. Another account's token would get these tool
        # calls. Unknown is a refusal, and an unreadable token is never read as none (sd:14195).
        def pat_at(scope: str) -> Optional[str]:
            pat = ms.saved_key(ms.PAT, scope).value
            if not pat and ms.key_problem(ms.PAT, scope):
                raise SetupError(f"{ms.missing_key_reason(ms.PAT, scope)}. Fix that first: this token's account"
                                 " must be compared with it. Nothing was saved.")
            return pat

        if account or here is not None or pat_at(ms.key_scope(environment, account)):
            try:
                found = service_key_account(key, base, send)
                problem = ms.service_account_problem(found, account, "this directory")
                if problem:
                    raise SetupError(f"{problem}.")
                if here is not None:
                    account = found
                pat = pat_at(ms.key_scope(environment, account))
                if pat:
                    same_account(pat, key, base, send)
            except SetupError as error:
                raise SetupError(f"{error} Nothing was saved." if "Nothing was saved" not in str(error)
                                 else str(error)) from error
            print(f"ok    it is account {found}")
        # Once --here named the account: with no personal access token there, the ledger and the Mezmo MCP send this
        # token too, so Mezmo must take it there.
        if not pat_at(ms.key_scope(environment, account)):
            result = check_pat(key, base, send, "governance service token")
            print(("ok    " if result.ok else "FAIL  ") + result.detail)
            if not result.ok:
                raise SetupError("Nothing was saved.")
    if kind == ms.PAT:
        try:
            found, company = lookup_account(key, base, send)
        except SetupError as error:
            # A token kept from reading accounts can still be the environment's own; naming one needs the answer.
            if account or here is not None:
                raise SetupError(f"{error} Nothing was saved.") from error
            print(f"warn  {error} Saved anyway, with no account recorded.")
    if found and kind == ms.PAT:
        if account and account != found:
            raise SetupError(f"this token is for account {found} ({company or 'no name'}), not {account}, the one "
                             f"this directory uses. Nothing was saved. To move it to {found}, run again with "
                             f"--account {found}.")
        if here is not None:
            account = found
        print(f"ok    it is account {found}" + (f" ({company})" if company else ""))

    host = ms.key_scope(environment, account)
    if here is not None:
        # Before the agent, the key and config.json: a refused move leaves nothing behind.
        there = url_argument(url, here)
        guard_move(here, local_settings_path(here), here_env(host, url),
                   move=["url", *there, "--account", account or "", "--here"],
                   terminal=["save-key", "--kind", kind, *there, "--account", named or "", "--here"], save=kind)
    service = None
    if kind == ms.PAT and ms.governance_on_for(host) and ms.governance_key(host).kind == ms.GOVERNANCE:
        # Governance sends the saved service token, the ledger will send this token: one account (sd:14195). Only
        # then: with governance off, a later set --governance on compares them, so a revoked or unused service
        # token never stops the save that recovers from it.
        service = ms.saved_key(ms.GOVERNANCE, host).value
        if not service:
            raise SetupError(f"{ms.missing_key_reason(ms.GOVERNANCE, host)}. Fix that first: governance sends it,"
                             " and its account must be compared with this token's. Nothing was saved.")
        checked = check_governance(service, base, send)
        if not checked.ok and checked.status in (401, 403):
            # Mezmo refuses it, so governance sends nothing on it: no account to split. The hooks block until
            # set --governance on moves governance to this token.
            print(f"warn  the governance service token governance sends was refused: {checked.detail} Run"
                  " /mezmo:setup governance to move governance to this token.")
            service = None
    if service:
        try:
            service_found = service_key_account(service, base, send)
            problem = ms.service_account_problem(service_found, found, "this personal access token") if found else (
                f"Mezmo didn't say which account this personal access token is in, so setup can't confirm it is"
                f" account {service_found}, the one the governance service token governance sends is in")
            if problem:
                raise SetupError(f"{problem}.")
        except SetupError as error:
            raise SetupError(f"{error} Nothing was saved.") from error
    # config() refuses an unreadable config.json before any request.
    if kind == ms.PAT and ms.governance_decided(config(), host) and ms.governance_key(host).kind == ms.PAT:
        # Governance runs on this token once it is saved, so it needs its agent first.
        # This token's own account, as just looked up: config.json still names the one it replaces.
        connect_agent(key, url, send, host, (found, company))
    # Read after the check, which can take seconds, so a change the Codex plugin made meanwhile is kept.
    data = config()
    recorded = data.get("key_store") if data.get("key_store") in ms.KEY_STORES else None
    store = recorded or ms.best_store(platform)
    try:
        ms.write_key(store, kind, host, key)
    except (ms.SettingsError, OSError, subprocess.SubprocessError) as error:
        # Keys already saved stay where config.json says, so a failed write never moves the store.
        if recorded or store == ms.KEY_FILE:
            raise SetupError(f"{store} did not take the key ({error}). Nothing was saved.") from error
        print(f"{error}; saving it in a private file instead")
        store = ms.KEY_FILE
        ms.write_key(store, kind, host, key)
    data["key_store"] = store
    if kind == ms.PAT:
        # Which account each saved token is, for status and the session notice; a token not looked up, none.
        accounts = dict(data.get("accounts") if isinstance(data.get("accounts"), dict) else {})
        accounts.pop(ms.governance_host(host), None)
        data["accounts"] = {**accounts, **({ms.governance_host(host): {"account": found, "company": company}}
                                           if found else {})}
    if kind == ms.PAT:
        # Setting up an environment records its governance off, unless it is already on or off for it.
        data = ms.with_governance_decided(data, host)
    # The governance credential setup recorded stays as it is: set --governance on --governance-credential changes it.
    ms.write_config(data)
    print(f"ok    saved the {'personal access token' if kind == ms.PAT else 'governance service token'} "
          f"{mc.mask(key)} for {ms.scope_label(host)} ({store})")
    return host


def here_env(scope: str, url: str) -> Dict[str, Optional[str]]:
    """What save-key --here writes in the project's settings.local.json for the key scope it saved for."""
    return {ms.ACCOUNT_ENV: scope.partition("#")[2], ms.MCP_URL_ENV: url.strip()}


# --- status --------------------------------------------------------------------------------------


def saved_environments(current: Mapping[str, Any], host: str) -> list:
    """A line for each other environment and account config.json names, for a person choosing one: its MCP URL, the
    account --account selects it by, if it has one, and whether governance is on. The account its token belongs to is
    no such name (--account with it leads elsewhere), so only that account's company is shown. config.json holds API hosts, not URLs: each one's MCP URL is its
    environment's standard one, https://mcp.<domain>/mcp. A host of another shape (a local test server) is left out."""
    names = set(ms.governance_hosts(dict(current)))
    for section in ("accounts", "governance_credential"):
        value = current.get(section)
        names.update(ms.governance_host(str(name)) for name in (value if isinstance(value, dict) else {}))
    lines = []
    for scope in sorted(names - {ms.governance_host(host), "*"}):
        api, _, account = scope.partition("#")
        url = f"https://mcp.{api[len('api.'):]}/mcp"
        if not api.startswith("api.") or _host_of(url) != api:
            continue
        owner = ms.token_account(dict(current), scope)
        lines.append(url + (f", account {account}" if account else "")
                     + f" (governance {'on' if ms.governance_on_for(scope) else 'off'}"
                     + (f"; its token is from {owner[1]}" if owner and owner[1] else "") + ")")
    return lines


def latest_session(folder: pathlib.Path) -> Optional[Dict[str, Any]]:
    """The most recently updated session status file the governance hook wrote, or None."""
    try:
        files = sorted(folder.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True)
    except OSError:
        return None
    for path in files:
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(state, dict):
            return state
    return None


def latest_ledger_send(folder: pathlib.Path) -> Optional[Dict[str, Any]]:
    """The newest last send ledger_hook.py kept in any session, by the send's own time, or None."""
    newest: Optional[Dict[str, Any]] = None
    try:
        files = list(folder.glob("*.json"))
    except OSError:
        return None
    for path in files:
        try:
            found = json.loads(path.read_text(encoding="utf-8")).get(LAST_SEND_FIELD)
        except (OSError, ValueError, AttributeError):
            continue
        if isinstance(found, dict) and (newest is None or str(found.get("ts", "")) > str(newest.get("ts", ""))):
            newest = found
    return newest


def describe_last_send(last: Optional[Mapping[str, Any]], now: Optional[datetime.datetime] = None,
                       kind: str = ms.PAT) -> Tuple[Optional[bool], str]:
    """(whether it worked, or None when nothing was sent, and a line such as "last send 16:14:40 UTC, HTTP 202, 2 events").
    kind names the token the ledger sends, for a refusal."""
    if not last:
        return None, (f"no send recorded yet. In a new Claude Code session, ask Claude to run `{TEST_COMMAND}`, "
                      "then check again.")
    try:
        when = datetime.datetime.fromisoformat(str(last.get("ts"))).astimezone(datetime.timezone.utc)
        today = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc).date()
        stamp = when.strftime("%H:%M:%S UTC" if when.date() == today else "%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        stamp = "at an unknown time"
    count = last.get("events")
    events = f"{count} event{'' if count == 1 else 's'}" if isinstance(count, int) else "unknown events"
    host = f" to {last['host']}" if last.get("host") else ""
    status = last.get("status")
    if status == 202:
        return True, f"last send {stamp}{host}, HTTP 202, {events}"
    if status in (401, 403):
        name, where = (("governance service token", ms.GOVERNANCE_WHERE) if kind == ms.GOVERNANCE
                       else ("personal access token", ms.PAT_WHERE))
        return False, (f"last send {stamp}{host}, HTTP {status}, {events}: the ledger rejected the {name}. Run"
                       f" /mezmo:setup with a current one ({where}).")
    if status is None:
        return False, (f"last send {stamp}{host} failed, {events}: {last.get('error') or 'no answer'}. Check the "
                       "proxy, VPN or firewall.")
    return False, f"last send {stamp}{host}, HTTP {status}, {events}, not 202."


def state_dir() -> pathlib.Path:
    import governance_hook

    return governance_hook.state_dir()


# Claude Code gives hooks and Bash the session's id, the one the ledger records each call under.
SESSION_ENV = "CLAUDE_CODE_SESSION_ID"
SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def this_session(environ: Mapping[str, str]) -> Optional[str]:
    """The calling session's id from SESSION_ENV, or None when it is unset or not an id's shape."""
    value = (environ.get(SESSION_ENV) or "").strip()
    return value if SESSION_ID.fullmatch(value) else None


def status(claude: ClaudeRunner = mc.run_claude, cwd: Optional[pathlib.Path] = None, override: Optional[str] = None,
           account_override: Optional[str] = None) -> int:
    cwd = cwd or pathlib.Path.cwd()
    url, source = current_url(override, cwd)
    print(f"MCP URL:    {ms.shown_url(url)} ({source})")
    session = (os.environ.get(ms.MCP_URL_ENV) or "").strip() or ms.PRODUCTION_MCP_URL
    if source not in ("--mcp-url", "default", "the environment") and session != url:
        print(f"  This session still uses {ms.shown_url(session)}; start a new session for "
              f"{ms.shown_url(url)} to apply.")
    elif source == "the environment":
        print("  No settings file sets it: it comes from the shell. If it was just removed from a settings file, "
              f"the next session uses production; check with --mcp-url {ms.PRODUCTION_MCP_URL}.")
    try:
        account = current_account(account_override, cwd)
    except ms.SettingsError as error:
        print(f"FAIL: {error}")
        return 1
    if account:
        where = ("--account" if account_override is not None
                 else settings_mcp_url(cwd, ms.ACCOUNT_ENV)[1] or "the environment")
        print(f"Account:    {account} (its own tokens; MEZMO_ACCOUNT from {where})")
    try:
        session_account = ms.account_name(ms.CLAUDE_CODE)
    except ms.SettingsError:
        session_account = None
    if account_override is None and session_account != account and source not in ("--mcp-url",):
        print(f"  This session still uses {('account ' + session_account) if session_account else 'no account'};"
              " start a new session for this one to apply.")
    try:
        host = ms.key_scope(ms.api_host(url), account)
        print(f"Mezmo API:  {ms.api_base(url)}")
    except ms.SettingsError as error:
        print(f"FAIL: {error}")
        return 1
    label = ms.scope_label(host)
    # The bare command would check the token with the saved environment. The URL is not repeated: shown_url drops
    # the query it may need, and status can't tell whether setup ran with --here.
    named = ", with the same options" if source == "--mcp-url" else ""
    back = f"copy it, then run /mezmo:setup again{named}"
    current = ms.read_config()
    if current is None:
        print(f"Not set up: run /mezmo:setup{named}.")
        if not ms.saved_key(ms.PAT, host).value:
            for line in ms.no_token_steps(ms.CLAUDE_CODE, url, back):
                print(f"  {line}")
        return 0
    if current.get("unreadable"):
        print(f"FAIL: {ms.config_path()} can't be read, so the ledger is off and governance blocks every call. "
              "Fix or delete it, then run /mezmo:setup.")
    ledger_on, governance_on = ms.ledger_enabled(), ms.governance_on_for(host)
    pat = ms.saved_key(ms.PAT, host)
    chosen = ms.governance_key(host)
    store = f" ({pat.source})" if pat.source else ""
    owner = ms.token_account(current, host) if pat.value else None
    whose = ("" if not owner else f", {owner[1]}" if "#" in host and owner[1] else "" if "#" in host
             else f", account {owner[0]}" + (f" ({owner[1]})" if owner[1] else ""))
    # An unreadable token is never shown as none (sd:14195).
    pat_shown = mc.mask(pat.value) if pat.value else f"can't be used: {ms.key_problem(ms.PAT, host)}" \
        if ms.key_problem(ms.PAT, host) else "none"
    print(f"Personal access token for {label}: {pat_shown}{store}{whose}")
    service, service_problem = ms.saved_key(ms.GOVERNANCE, host), ms.service_token_problem(host)
    if service.value or service_problem:
        shown = mc.mask(service.value) if service.value else f"can't be used: {service_problem}"
        print(f"Governance service token for {label}: {shown}")
    sent = ms.api_key(host)
    if not sent.value and ms.key_problem(ms.api_key_kind(host), host):
        print(f"  The ledger and Mezmo MCP are off here: {ms.api_key_problem(host)}. Fix that, then run /mezmo:setup.")
    elif not sent.value:
        print("  The ledger and Mezmo MCP are off here until one is saved.")
        for line in ms.no_token_steps(ms.CLAUDE_CODE, url, back):
            print(f"  {line}")
    elif not pat.value:
        print("  The ledger and Mezmo MCP send the governance service token.")
    print(f"Ledger:     {'on' if ledger_on else 'off'}")
    if ledger_on and sent.value:
        worked, line = describe_last_send(latest_ledger_send(state_dir()), kind=ms.api_key_kind(host))
        print(("FAIL: " if worked is False else "") + f"Ledger: {line}")
    if ledger_on:
        print(ms.keep_output_line())
        if ms.keeps_outside_default():
            print(f"  Warning: {ms.KEEP_OUTPUT_WARNING}")
        session_id = this_session(os.environ)
        if session_id:
            print(f"This session: {session_id}. Read back its calls with the Mezmo MCP tool list_ledger_entries"
                  f" with session_id {session_id}.")
        else:
            print(f"This session: unknown ({SESSION_ENV} is unset or not an id). Ask the person for the session id"
                  " before reading the ledger.")
    print(f"Governance for {label}: {'on' if governance_on else 'off'}")
    elsewhere = ms.governance_elsewhere(current, host)
    if elsewhere:
        print(f"  Also on for: {', '.join(elsewhere)}")
    others = [] if current.get("unreadable") else saved_environments(current, host)
    if others:
        print("Also set up on this machine:")
        for line in others:
            print(f"  {line}")
    if governance_on and chosen.problem:
        print(f"FAIL: governance is on, but {chosen.problem}, so every Bash and MCP call is blocked. Type "
              "/mezmo:off, then run /mezmo:setup governance.")
    elif chosen.key.value:
        # On or off: the key governance sends, or would send once on. set --governance on --governance-credential
        # changes it; the other key stays saved.
        what = "the personal access token" if chosen.kind == ms.PAT else "the governance service token"
        recorded = ms.governance_credential(current, host) is not None
        print(f"Governance for {label} sends: {what}" + ("" if recorded else ", while it is saved"))
    if governance_on:
        session = latest_session(state_dir())
        if session:
            counts = session.get("counts") or {}
            print(f"Latest session: allowed {counts.get('allowed', 0)}, denied {counts.get('denied', 0)}, "
                  f"expired {counts.get('expired', 0)}, errors {counts.get('errors', 0)}")
            last = session.get("last") if isinstance(session.get("last"), dict) else None
            if last:
                detail = f": {last['detail']}" if last.get("detail") else ""
                who = " (decided by a person)" if last.get("by_person") else ""
                print(f"Last result: {last.get('outcome', '?')} {last.get('tool') or ''}{who}{detail}")
    code, output = claude(["mcp", "get", SERVER], None)
    connected = "Connected" in output
    print(f"Mezmo MCP:  {'connected' if connected else 'not connected'}" +
          ("" if connected else " (run /reload-plugins or start a new session after setup)"))
    return 0


def check(send: Transport = mc.http_request, cwd: Optional[pathlib.Path] = None, override: Optional[str] = None,
          account_override: Optional[str] = None) -> int:
    url, _ = current_url(override, cwd)
    try:
        base, host = ms.api_base(url), ms.key_scope(ms.api_host(url), current_account(account_override, cwd))
    except ms.SettingsError as error:
        print(f"FAIL: {error}")
        return 1
    governance_on = ms.governance_on_for(host)
    pat, sent = ms.saved_key(ms.PAT, host).value, ms.api_key(host)
    # The key the ledger and the Mezmo MCP send: the personal access token, else the governance service token.
    results = [CHECKS[ms.PAT](pat, base, send) if pat else
               check_pat(sent.value, base, send, "governance service token") if sent.value else
               CheckResult(False, None, f"{ms.api_key_problem(host)}; then run /mezmo:setup.")]
    # The key the hooks send, through the hooks' own choice (ms.governance_key).
    chosen = ms.governance_key(host)
    if governance_on and chosen.problem:
        results.append(CheckResult(False, None, f"governance is on, but {chosen.problem}; then run /mezmo:setup"
                                                " governance."))
    elif governance_on and chosen.kind == ms.PAT:
        results.append(probe_agent(chosen.key.value, base, send))
    elif governance_on and chosen.kind == ms.GOVERNANCE:
        results.append(check_governance(chosen.key.value, base, send))
    for result in results:
        print(("ok    " if result.ok else "FAIL  ") + result.detail)
    if not governance_on and chosen.kind == ms.GOVERNANCE:
        # Off, the service token blocks nothing yet, but it is what governance would send once on.
        service = check_governance(chosen.key.value, base, send) if chosen.key.value else \
            CheckResult(False, None, chosen.problem)
        print(("ok    " if service.ok else "Warning: ") + f"the governance service token: {service.detail}"
              + ("" if service.ok else " Save a current one with /mezmo:setup, or choose the personal access token:"
                 " set --governance on --governance-credential pat."))
    return 0 if all(result.ok for result in results) else 1


def probe_agent(key: str, base: str, send: Transport) -> CheckResult:
    """The test call setup makes, for the agent setup registered: ok when Mezmo Governance answers it."""
    try:
        result = ms.probe_agent(json_send(key, send), base, test_probe(), None)
    except OSError as error:
        return CheckResult(False, None, f"Couldn't reach Mezmo Governance at {base}: {error}")
    return CheckResult(result.ok, None, result.detail + ("." if result.ok else ""))


def first_pipeline(source: Optional[str], apply: bool, send: Transport, cwd: pathlib.Path) -> int:
    """Preview, or with apply create, a first pipeline for this directory's Mezmo environment and account."""
    if source is None:
        ms.require_experimental("scan", "first-pipeline without --source reads the scan, which")
        source = mezmo_pipeline.pick(mezmo_scan.scan()["proposals"])
    built = mezmo_pipeline.manifest(source)
    url = current_url(None, cwd)[0]
    base = ms.api_base(url)
    scope = current_scope(None, None, cwd)
    store = ms.key_store()
    ingest = mezmo_pipeline.ingest_base(base)
    if not apply:
        print(mezmo_pipeline.preview(built, base, ingest, store or "key"))
        return 0
    if store is None:
        raise SetupError("setup has saved no key yet, so there is no key store for the pipeline's access key: run"
                         " /mezmo:setup first. Nothing was sent.")
    pat = ms.saved_key(ms.PAT, scope).value
    if not pat:
        raise SetupError(f"{ms.missing_key_reason(ms.PAT, scope)}; then run /mezmo:setup. Nothing was sent.")

    def save(kind: str, key: str) -> None:
        ms.write_key(store, kind, scope, key)
    return mezmo_pipeline.apply(built, json_send(pat, send), send, base, ingest, save, print)


def remove(here: bool, cwd: pathlib.Path) -> int:
    url, _ = current_url(None, cwd)
    if here:
        # The user's settings, or the shell's, apply again. An account this session took from this file can't be
        # told from a shell export, so it's left empty: setup and the next session then agree on none.
        leftover = leftover_account(local_settings_path(cwd), cwd)
        changed = set_env(local_settings_path(cwd), {ms.MCP_URL_ENV: None, ms.ACCOUNT_ENV: "" if leftover else None})
        print(f"ok    {'removed' if changed else 'no'} MEZMO_MCP_URL or MEZMO_ACCOUNT in {local_settings_path(cwd)}"
              + (", MEZMO_ACCOUNT left empty to name none" if leftover else ""))
        return 0
    # With config.json unreadable or gone, the keys are still where this machine keeps them.
    store = ms.key_store() or ms.best_store()
    try:
        host: Optional[str] = ms.key_scope(ms.api_host(url), current_account(None, cwd))
    except ms.SettingsError as error:
        host = None
        print(f"warn  kept this directory's tokens: {error}", file=sys.stderr)
    if host:
        for kind in ms.KINDS:
            if ms.delete_key(store, kind, host):
                print(f"ok    deleted the {kind} key for {ms.scope_label(host)} ({store})")
    if os.path.lexists(ms.config_path()):
        ms.config_path().unlink()
        print(f"ok    deleted {ms.config_path()}")
    if set_env(user_settings_path(), {ms.MCP_URL_ENV: None, ms.ACCOUNT_ENV: None}):
        print(f"ok    removed MEZMO_MCP_URL and MEZMO_ACCOUNT from {user_settings_path()}")
    print("Mezmo is off here and in the Codex plugin, which shares ~/.mezmo/config.json: the ledger, governance "
          "and Mezmo MCP. Tokens saved for other Mezmo environments and accounts stay; run /mezmo:remove in a directory pointed "
          "at one before this, or delete them from the store by hand.")
    return 0


def _host_of(url: str) -> Optional[str]:
    try:
        return ms.api_host(url)
    except ms.SettingsError:
        return None


class UrlPlan:
    """What the url command reads before it writes PATH, and the account it then names: the url command and the
    preview share it, so the preview names the account a changed environment leaves."""

    def __init__(self, path: pathlib.Path, cwd: pathlib.Path, here: bool) -> None:
        self.cwd, self.here = cwd, here
        env = _read_settings(path).get("env")
        env = env if isinstance(env, dict) else {}
        kept = str(env.get(ms.MCP_URL_ENV) or "").strip() or None
        self.had = env.get(ms.ACCOUNT_ENV)
        try:
            # For this directory, the account it uses now, wherever that is set; user-wide, this file's.
            self.kept_account = (ms.check_account(str(self.had)) if self.had is not None
                                 else current_account(None, cwd) if here else None)
        except ms.SettingsError:
            self.kept_account = None  # a name that can't be one is never kept
        # For this directory, as it sees them before and after (this file may name no URL of its own);
        # user-wide, this file's own, wherever it is run from.
        # With no settings file naming a URL yet, this session's can only be the shell's, which the next session
        # gets too; once one has, this session's may be that file's, so only the files count.
        self.shell = None if settings_mcp_url(cwd)[0] else (os.environ.get(ms.MCP_URL_ENV) or "").strip() or None
        self.before = _host_of(self.next_url() if here else kept or ms.PRODUCTION_MCP_URL)

    def next_url(self) -> str:
        # What the next session uses: the settings files, else the shell's, else production.
        return settings_mcp_url(self.cwd)[0] or self.shell or ms.PRODUCTION_MCP_URL

    def account(self, given: Optional[str], after: str) -> Tuple[Optional[str], Optional[str]]:
        """(the account, what PATH names: an account, "" for none, None to leave it out) once the URL is after."""
        account = ms.check_account(given)
        if given is None and (self.had is not None or self.kept_account):
            # Without --account, the account stays while the API host does; a directory moved to another
            # environment names none. Emptied, not removed, so this file keeps deciding over the user's settings
            # and over whatever this session started with.
            account = self.kept_account if self.before is not None and _host_of(after) == self.before else None
        # This directory's file always names its account, or none (""): it decides, whatever else sets one.
        # User-wide, a file that never named one leaves a shell's MEZMO_ACCOUNT in play.
        named = account or ("" if self.here or self.had is not None or given is not None else None)
        return account, named


def switch_target(args: argparse.Namespace, cwd: pathlib.Path) -> Tuple[str, Optional[str]]:
    """(the MCP URL, the key scope) set --governance on and off switch, which the preview shares. Per environment, like its
    keys: on for dev changes nothing for prod. Without --mcp-url, the one this session's hooks check: MEZMO_MCP_URL,
    else production. Scope None: the URL leads to no Mezmo environment, so off is for every one; on raises."""
    try:
        if args.mcp_url or args.account is not None:
            # Told which: the rest as setup's other commands find it, from the settings files.
            url = current_url(args.mcp_url, cwd)[0]
            account = current_account(args.account, cwd)
        else:
            url = ms.mcp_url(ms.CLAUDE_CODE).value or ""
            account = ms.account_name(ms.CLAUDE_CODE)
    except ms.SettingsError as error:
        # A name that can't be one is fixed by fixing it: never turn off every other account's checks.
        where = ("--account" if args.account is not None
                 else settings_mcp_url(cwd, ms.ACCOUNT_ENV)[1] or "your shell environment")
        raise SetupError(f"MEZMO_ACCOUNT {error}. Nothing was changed: fix it in {where}, then start a "
                         "new Claude Code session") from error
    try:
        return url, ms.key_scope(ms.api_host(url), account)
    except ms.SettingsError as error:
        if args.governance == "on":
            raise
        if args.mcp_url:
            # A URL named here but unreadable names no environment: never read it as every environment.
            raise SetupError(f"{error}. Nothing was changed: give the full MCP URL, starting with"
                             " https://") from error
        return url, None


# --- the preview ---------------------------------------------------------------------------------

PLUGIN_ROOT = pathlib.Path(__file__).resolve().parent.parent


TOKENS_ACCOUNT = ms.TOKENS_ACCOUNT


def planned_scope(cwd: pathlib.Path, url: str, url_given: bool, account_override: Optional[str], here: bool) -> str:
    """The key scope save-key then saves for, after the url command the skill runs first when it names an MCP URL:
    a changed environment leaves no account. With --here, the token's own account, which only the save finds."""
    host = ms.api_host(url)
    if here:
        return f"{host}#{TOKENS_ACCOUNT}"
    if url_given:
        user = user_settings_path()
        account, named = UrlPlan(user, cwd, False).account(account_override, url)
        if named is not None and not _named_above(user, cwd):
            return ms.key_scope(host, account)
    return ms.key_scope(host, current_account(account_override, cwd))


def governance_scope(cwd: pathlib.Path, scope: str, args: argparse.Namespace) -> Optional[str]:
    """The key scope governance is for once setup is done: the one `off` switches, else scope, the one
    save-key saves for. With --here, the account this directory names already, which the token must be for."""
    if args.here:
        account = (UrlPlan(local_settings_path(cwd), cwd, True).account(args.account, args.mcp_url)[0] if args.mcp_url
                   else current_account(args.account, cwd))
        return ms.key_scope(scope.partition("#")[0], account) if account else scope
    if args.governance == "off" and not args.mcp_url:
        return switch_target(args, cwd)[1]
    return scope


def turns_off_only(args: argparse.Namespace) -> bool:
    """Whether the preview's inputs only turn governance or the ledger off: set does that with no Mezmo environment."""
    told = (args.governance, args.ledger)
    return "off" in told and "on" not in told and not args.mcp_url and not args.here and args.account is None \
        and args.keep_output_for is None


def _named_above(path: pathlib.Path, cwd: pathlib.Path) -> bool:
    """Whether a settings file above PATH names MEZMO_ACCOUNT, so that one decides, as current_account reads them."""
    import setup_notice

    for other in setup_notice.settings_files(str(cwd), os.environ):
        if pathlib.Path(other) == path:
            return False
        try:
            env = _read_settings(pathlib.Path(other)).get("env")
        except SetupError:
            continue
        if isinstance(env, dict) and ms.ACCOUNT_ENV in env:
            return True
    return False


def planned_writes(cwd: pathlib.Path, url: str, scope: str, here: bool, mcp_url_given: bool) -> list:
    """(where, what) for each place setup may write for url and scope, from the same functions its commands write
    with: config.json, the key store, the settings files and, for telemetry, claude_code_otel.py's settings file."""
    rows = [(str(ms.config_path()), "the ledger and governance switches, which tools' output is kept and the key"
                                    " store's name; never a key")]
    recorded = ms.key_store()
    for index, where in enumerate(ms.planned_key_locations(recorded, ms.best_store(), ms.PAT, scope)):
        rows.append((where, f"the personal access token for {ms.scope_label(scope)}" if not index
                     else f"the same token instead, only if {recorded or ms.best_store()} refuses it"))
    rows.extend((where, "only if you save a governance service token: that token, beside the personal access token or"
                        " alone")
                for where in ms.planned_key_locations(recorded, ms.best_store(), ms.GOVERNANCE, scope))
    if here:
        rows.append((str(local_settings_path(cwd)), f"env {ms.MCP_URL_ENV} and {ms.ACCOUNT_ENV}, for this project"
                                                    " only"))
    elif mcp_url_given:
        rows.append((str(user_settings_path()), f"env {ms.MCP_URL_ENV} and {ms.ACCOUNT_ENV}, for every project"))
    rows.append((mc.planned_key_file(), "only if the clipboard can't be used: an empty private file you put one"
                                        " token in; it is removed once read"))
    rows.extend(telemetry_writes(cwd, made=user_settings_path() if mcp_url_given and not here else None))
    # A store that refuses the token makes config.json name the private files, so the pipeline's key goes there too.
    for index, where in enumerate(ms.planned_key_locations(recorded, ms.best_store(),
                                                           mezmo_pipeline.KEY_KIND.format("<route id>"), scope)):
        rows.append((where, "only if you ask for a first pipeline and apply it: its source's access key" if not index
                     else f"the same access key instead, only if {ms.best_store()} refuses a key"))
    return rows


def telemetry_writes(cwd: pathlib.Path, made: Optional[pathlib.Path] = None) -> list:
    """(where, what) for each file claude_code_otel.py writes in the skill's two telemetry steps. made: the settings
    file the url command makes before them, so it is there to back up."""
    import claude_code_otel
    settings = claude_code_otel.settings_target(mc.default_settings_path())
    rows = [(str(settings), "only if you set up telemetry for Just me: env OTEL_* and the ingestion key")]
    if settings.exists() or (made is not None and os.path.realpath(made) == os.path.realpath(settings)):
        rows.append((str(claude_code_otel.backup_path(settings, "<UTC time>")),
                     "with it, a private copy of that file as it was before"))
    rows.append((str(cwd / claude_code_otel.MANAGED_OUTPUT), "only if you set up telemetry for My organization:"
                 " env OTEL_* and the ingestion key, for an administrator to deploy; delete it once it's in place"))
    return rows


def plugin_parts(url: str) -> list:
    """The hooks the plugin declares, from its hooks.json, and its MCP server; setup writes neither."""
    lines = []
    hooks_file = PLUGIN_ROOT / "hooks" / "hooks.json"
    try:
        hooks = json.loads(hooks_file.read_text(encoding="utf-8")).get("hooks") or {}
        if not isinstance(hooks, dict):
            raise ValueError("its hooks aren't an object")
    except (OSError, ValueError, AttributeError) as error:
        lines.append(f"  can't read {hooks_file}: {error}")
        hooks = {}
    scripts: Dict[str, Dict[str, list]] = {}
    for event, groups in hooks.items():
        # A record of another shape is skipped, not a crash: the preview still shows the rest.
        for group in groups if isinstance(groups, list) else []:
            listed = group.get("hooks") if isinstance(group, dict) else None
            for hook in listed if isinstance(listed, list) else []:
                found = re.search(r"scripts/([\w.]+\.py)", str(hook.get("command") or "")) \
                    if isinstance(hook, dict) else None
                if found:
                    scripts.setdefault(found.group(1), {}).setdefault(str(group.get("matcher") or ""), []).append(event)
    for script, matchers in sorted(scripts.items()):
        for matcher, events in matchers.items():
            lines.append(f"  hook {script}: {', '.join(events)}" + (f" (matcher {matcher})" if matcher else ""))
    # The server status reads too (SERVER); its URL is MEZMO_MCP_URL's, as setup resolves it.
    name = SERVER.rsplit(":", 1)[-1]
    lines.append(f"  MCP server {name}, at {ms.shown_url(url)}: its token comes from the key store at each connect")
    return lines


def preview(cwd: pathlib.Path, args: argparse.Namespace) -> int:
    """Print what setup may change and what Mezmo records, before any write, for the inputs setup's commands then
    take (args: --mcp-url, --account, --here, --keep-output-for, --ledger, --governance and
    --governance-credential). Writes nothing."""
    refuse_credential_without_governance(args)
    url_override, here = args.mcp_url, args.here
    url = current_url(url_override, cwd)[0] or ms.PRODUCTION_MCP_URL
    # config.json as set then leaves it: the output kept is what the ledger records. Governance not asked for stays
    # as saved.
    planned = ms.with_keep_output_for(config(), args.keep_output_for)
    governance = None if args.governance is None else args.governance == "on"
    accounts_on: list = []
    # save-key stops at a URL that leads to no Mezmo environment, but `off` still turns a switch off.
    switches = turns_off_only(args) and _host_of(url) is None
    if switches:
        api = None
        governed = switch_target(args, cwd)[1] if governance is False else None
        rows = [(str(ms.config_path()), f"only {ms.switched_off(governed, governance is False, args.ledger == 'off')};"
                                        " the tokens and the settings files stay as they are")]
        print(f"The MCP URL {ms.shown_url(url)} leads to no Mezmo environment, so setup can only turn switches off until"
              " it is fixed.")
    else:
        api = ms.api_base(url)
        scope = planned_scope(cwd, url, bool(url_override), args.account, here)
        governed = governance_scope(cwd, scope, args)
        if governed is not None and governed.endswith(f"#{TOKENS_ACCOUNT}") and not ms.governance_decided(planned, "*"):
            # The save finds the account: name the ones of this environment governance is saved on for.
            accounts_on = sorted(name for name, on in ms.governance_hosts(planned).items()
                                 if on and name.startswith(ms.governance_host(ms.api_host(url)) + "#"))
        rows = planned_writes(cwd, url, scope, here, bool(url_override))
    print("Setup has written nothing yet. If you go on, it may write:")
    for where, what in rows:
        print(f"  {where}: {what}")
    print("The plugin brings its own hooks and MCP server; setup writes none of them, and they send nothing until a"
          " token is saved:")
    for line in plugin_parts(url):
        print(line)
    for line in ms.privacy_summary(api, "each Bash and MCP tool call", planned, governance, governed, switches,
                                   accounts_on, CREDENTIAL_FLAG.get(args.governance_credential or "")):
        print(line)
    if args.ledger == "off":
        print("  The ledger is off, as you asked: none of the ledger's records are sent.")
    return 0


# --- the hidden prompt ---------------------------------------------------------------------------

NEEDS_TERMINAL = 3


def interactive() -> bool:
    """Whether a person can answer: stdin is a terminal. Never raises."""
    try:
        return sys.stdin.isatty()
    except (AttributeError, OSError, ValueError):
        return False


def terminal_command(args: argparse.Namespace, cwd: pathlib.Path) -> str:
    """This save-key, as the user runs it in a terminal of their own: from this directory, by full paths, and with
    the MCP URL and account resolved here. The terminal's environment may lack this session's MEZMO_MCP_URL or
    MEZMO_ACCOUNT, and would then send the token to another environment or save it for another account."""
    url = current_url(args.mcp_url, cwd)[0] or ms.PRODUCTION_MCP_URL
    ms.api_base(url)  # one that can't be a Mezmo URL fails here, not in the user's terminal
    if ms.shown_url(url) != url.strip():
        # The command goes to the chat. Cut short, it would save a different URL than this session uses.
        raise SetupError("the Mezmo MCP URL holds a query or fragment, which the command would show in the chat; "
                         "give the token with --from-clipboard or --key-file instead.")
    argv = ["save-key", "--kind", args.kind, "--mcp-url", url, "--account", current_account(args.account, cwd) or ""]
    if args.here:
        argv.append("--here")
    return terminal_line(cwd, argv)


def ask_key(kind: str) -> str:
    """The key, typed at a getpass prompt that never shows it. A prompt that would show it is refused."""
    what = ("Mezmo personal access token; create one in Mezmo under User Preferences > Access Tokens"
            if kind == ms.PAT else "Mezmo governance service token")
    with warnings.catch_warnings():
        # getpass warns, then reads with echo on, when it can't turn echo off: never read a key that way.
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            key = getpass.getpass(f"{what} (not shown): ").strip()
        except getpass.GetPassWarning:
            raise SetupError("this terminal can't hide what is typed, so no token was read. Nothing was saved. "
                             "Run it in another terminal, or pass the token in a private file (--key-file).") from None
        except (EOFError, KeyboardInterrupt):
            raise SetupError("no token was typed. Nothing was saved.") from None
    if not key or any(c in key for c in "\r\n\x00"):
        raise SetupError("no token was typed. Nothing was saved.")
    return key


# --- command line --------------------------------------------------------------------------------


def only_on(value: str) -> str:
    """set's switches go on only: off is the person's, through its own command, so nothing that may run set can."""
    if value == "off":
        raise argparse.ArgumentTypeError("only a person turns it off: they type /mezmo:off (governance) or"
                                         " /mezmo:off ledger. Nothing was changed")
    if value != "on":
        raise argparse.ArgumentTypeError(f"{value!r} isn't on")
    return value


def _parser() -> argparse.ArgumentParser:
    # No abbreviations: --key must never be read as --key-file, or any other option.
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight", help="Check Python and Claude Code, before any key is read")
    url = sub.add_parser("url", help="Set or clear MEZMO_MCP_URL", allow_abbrev=False)
    which = url.add_mutually_exclusive_group()
    which.add_argument("--mcp-url", help="the Mezmo MCP URL, such as https://mcp.use.dev.mezmo.it/mcp")
    which.add_argument("--default", action="store_true", help="clear it, so production is used")
    url.add_argument("--here", action="store_true", help="only this directory (.claude/settings.local.json)")
    url.add_argument("--account", help="the Mezmo account id this directory works in ('' for none); left out, "
                     "it stays while the API host does. save-key --kind pat --here sets it from the token")
    save = sub.add_parser("save-key", help="Check a key against Mezmo and save it for the API host", allow_abbrev=False)
    save.add_argument("--kind", choices=ms.KINDS, required=True)
    # Neither: a hidden prompt at a terminal asks for it.
    source = save.add_mutually_exclusive_group()
    source.add_argument("--from-clipboard", action="store_true",
                        help="read the key from the clipboard, so it is never in a command, the chat or a file")
    source.add_argument("--key-file", type=mc.key_file_path,
                        help="a private 0600 file holding the key; without it or --from-clipboard, a hidden prompt "
                             "at a terminal asks for it")
    save.add_argument("--delete-key-file", action="store_true", help="delete the key file afterwards, even on failure")
    save.add_argument("--mcp-url", help="save it for this MCP URL's environment instead of the current one")
    save.add_argument("--account", help="save it for this account id instead of the current one ('' for none)")
    save.add_argument("--here", action="store_true",
                      help="a personal access token: save it for its own account, and name that account in this "
                           "project's .claude/settings.local.json")
    toggle = sub.add_parser("set", help="Turn the ledger or governance on", allow_abbrev=False)
    toggle.add_argument("--ledger", type=only_on, metavar="on")
    toggle.add_argument("--governance", type=only_on, metavar="on", help="for this Mezmo environment only")
    toggle.add_argument("--governance-credential", choices=tuple(CREDENTIAL_FLAG),
                        help="with --governance on: the saved key governance sends; by default the one it sends now")
    toggle.add_argument("--mcp-url", help="the environment --governance is for, instead of the one the settings files name")
    toggle.add_argument("--account", help="the account --governance is for, instead of this session's ('' for none)")
    toggle.add_argument(
        "--keep-output-for", metavar="TOOLS",
        help="Comma-separated tools whose output the ledger records: an MCP server's name (mezmo), a tool (Bash) or "
        "a pattern (mcp__github__*). 'default' records only the Mezmo MCP server's; '' records none.",
    )
    off = sub.add_parser("off", help="Turn governance or the ledger off; for a person, through /mezmo:off",
                         allow_abbrev=False)
    off.add_argument("what", nargs="?", choices=("governance", "ledger"), default="governance",
                     help="governance (the default) for this Mezmo environment only, or the ledger")
    off.add_argument("--mcp-url", help="the environment governance goes off for, instead of this session's")
    off.add_argument("--account", help="the account governance goes off for, instead of this session's ('' for none)")
    for name, text in (("status", "Show the settings in effect, never a key"),
                       ("check", "Ask Mezmo whether it accepts the saved keys; records nothing")):
        command = sub.add_parser(name, help=text, allow_abbrev=False)
        command.add_argument("--mcp-url", help="for this MCP URL's environment instead of the one the settings files name")
        command.add_argument("--account", help="for this account instead of the one the settings files name ('' for none)")
    look_first = sub.add_parser("preview", help="List what setup may change and what Mezmo records; writes nothing",
                                allow_abbrev=False)
    look_first.add_argument("--mcp-url", help="for this MCP URL's environment instead of the one the settings files name")
    look_first.add_argument("--account", help="for this account instead of the one the settings files name ('' for none)")
    look_first.add_argument("--here", action="store_true", help="setup for this directory only (--here)")
    # set's inputs, so the preview shows what set then saves; never a key or a key file.
    look_first.add_argument("--ledger", choices=("on", "off"))
    look_first.add_argument("--governance", choices=("on", "off"))
    look_first.add_argument("--governance-credential", choices=tuple(CREDENTIAL_FLAG), help="as set takes it")
    look_first.add_argument("--keep-output-for", metavar="TOOLS", help="as set takes it")
    gone = sub.add_parser("remove", help="Delete the settings, this host's keys and MEZMO_MCP_URL",
                          allow_abbrev=False)
    gone.add_argument("--here", action="store_true", help="only clear this directory's MEZMO_MCP_URL")
    look = sub.add_parser("scan", help="List what this machine could send to Mezmo; changes nothing", allow_abbrev=False)
    look.add_argument("--json", action="store_true", help="print the result as JSON")
    first = sub.add_parser("first-pipeline", help="Preview, or with --apply create, a first pipeline",
                           allow_abbrev=False)
    first.add_argument("--source", help="the source type (http, fluent or mezmo-agent); left out, the scan's first"
                       " proposal it can build, which needs MEZMO_EXPERIMENTAL to name scan too")
    first.add_argument("--apply", action="store_true", help="create it; without this, print what it would do")
    return parser


def main(argv: Optional[Sequence[str]] = None, send: Transport = mc.http_request,
         claude: ClaudeRunner = mc.run_claude, cwd: Optional[pathlib.Path] = None) -> int:
    args = _parser().parse_args(argv)
    cwd = cwd or pathlib.Path.cwd()
    send = without_keys(send)  # every command: whatever Mezmo answers is printed with no token in it
    try:
        if args.command == "preflight":
            preflight(claude)
            return 0
        if args.command == "url":
            path = local_settings_path(cwd) if args.here else user_settings_path()
            if not args.mcp_url and not args.default and args.account is None:
                raise SetupError("give --mcp-url, --default or --account")
            # --account alone keeps the URL the file already names.
            env = _read_settings(path).get("env")
            if env is not None and not isinstance(env, dict):
                raise SetupError(f"{path} has an env that isn't an object; fix it, then run setup again.")
            kept = str((env or {}).get(ms.MCP_URL_ENV) or "").strip() or None
            if kept is None and args.here:
                # --account alone for this directory pins the URL it uses now, from a settings file: a later change
                # to the user default then can't move it away from the account and token it was set up with.
                kept = settings_mcp_url(cwd)[0]
            value = None if args.default else args.mcp_url.strip() if args.mcp_url else kept
            if value is not None:
                ms.api_base(value)
            ms.check_account(args.account)  # before any write
            plan = UrlPlan(path, cwd, args.here)
            after = (used_scope(cwd, False, (path, {ms.MCP_URL_ENV: value})).url if args.here
                     else value or ms.PRODUCTION_MCP_URL)
            account, named = plan.account(args.account, after)
            values = {ms.MCP_URL_ENV: value, ms.ACCOUNT_ENV: named}
            again = ["url", *(["--default"] if args.default else url_argument(value) if args.mcp_url else []),
                     *(["--account", args.account] if args.account is not None else []),
                     *(["--here"] if args.here else [])]
            guard_move(cwd, path, values, move=again, terminal=again)
            # One write: stopped between two, the directory would be on one environment with another's account.
            changed = set_env(path, values)
            what = f"MEZMO_MCP_URL={ms.shown_url(value)}" if value else f"no MEZMO_MCP_URL, so {ms.shown_url(after)}"
            what += (f" and MEZMO_ACCOUNT={account}" if account
                     else ", MEZMO_ACCOUNT empty to name none" if named == "" else ", no MEZMO_ACCOUNT")
            print(f"ok    {what} in {path}" + ("" if changed else ", already so"))
            print("Start a new Claude Code session (or /reload-plugins) for it to apply.")
            return 0
        if args.command == "save-key":
            configured = current_url(None, cwd)[0]
            if args.mcp_url and args.mcp_url.strip() != configured and args.mcp_url.strip() == ms.shown_url(configured):
                # status's shortened form, copied back: with --here it would replace the URL that works.
                raise SetupError("--mcp-url is the configured MCP URL without its query or fragment, as status "
                                 "shows it; leave --mcp-url out to use the configured one. Nothing was saved.")
            if args.key_file is None and not args.from_clipboard:
                if args.delete_key_file:
                    raise SetupError("--delete-key-file needs --key-file")
                if not interactive():
                    command = terminal_command(args, cwd)  # a URL or account that can't be one fails first
                    print("No terminal here, so no token was read. Ask the user to run this in a terminal window of "
                          "their own; it asks for the token at a prompt that doesn't show it:")
                    print(f"  {command}")
                    return NEEDS_TERMINAL
            try:
                key = (mc.read_clipboard() if args.from_clipboard
                       else mc.read_key_file(args.key_file) if args.key_file is not None else ask_key(args.kind))
                # Every way in, one check before any request or write: whatever else was read, such as a password
                # copied after the token or typed at the prompt, is never sent.
                if not TOKEN_SHAPES[args.kind].fullmatch(key):
                    what = f"a Mezmo {TOKEN_WHAT[args.kind]}"
                    raise SetupError(
                        (f"The clipboard doesn't hold {what}: copy it again, then try again." if args.from_clipboard
                         else f"The key file doesn't hold {what}: put only the token in a fresh file, then try again."
                         if args.key_file is not None
                         else f"What was typed isn't {what}: run it again and give only the token.")
                        + " Nothing was sent or saved.")
                here = args.here
                if here:
                    # Checked first, so a settings file it can't write never leaves a token saved for nothing.
                    check_writable(local_settings_path(cwd))
                # With --here the token says which account this directory is. A directory that already names
                # another one keeps it: a pasted token for the wrong account is refused, and moving it takes
                # --account with the token's own id.
                account = current_account(args.account, cwd)
                url = current_url(args.mcp_url, cwd)[0]
                scope = save_key(args.kind, key, url, send, account=account, here=cwd if here else None)
                if here:
                    path = local_settings_path(cwd)
                    # The environment too, the one the token was saved for: a project inheriting its URL would
                    # otherwise move with a later user-wide change, away from its token.
                    named = here_env(scope, url)
                    set_env(path, named)
                    shown = {**named, ms.MCP_URL_ENV: ms.shown_url(named[ms.MCP_URL_ENV])}
                    print(f"ok    {' and '.join(f'{k}={v}' for k, v in shown.items())} in {path}")
            finally:
                mc.cleanup_key_file(args)
            return 0
        if args.command == "off":
            if args.what == "ledger" and (args.mcp_url or args.account is not None):
                raise SetupError("the ledger has one switch, for every environment: leave --mcp-url and --account out."
                                 " Nothing was changed.")
            args.governance, args.ledger = ("off", None) if args.what == "governance" else (None, "off")
            args.governance_credential = args.keep_output_for = None
        if args.command == "set" and args.keep_output_for is not None:
            guard_keep_output_for(cwd, args)
        if args.command in ("set", "off"):
            data = config()
            if args.ledger is not None:
                data["ledger"] = args.ledger == "on"
            host = None
            changed: Optional[Tuple[str, str]] = None
            fallback_host: Optional[str] = None
            refuse_credential_without_governance(args)
            if args.governance is not None:
                url, host = switch_target(args, cwd)
                if args.governance == "on" and not args.mcp_url and args.account is None:
                    # save-key saved for the URL and account the settings files name, which the next session uses:
                    # on must not land on another environment or account.
                    try:
                        named = current_scope(None, None, cwd)
                    except ms.SettingsError:
                        named = host
                    if ms.governance_host(named) != ms.governance_host(host):
                        raise SetupError(
                            f"this session uses {ms.scope_label(host)}, but the settings files name"
                            f" {ms.scope_label(named)}, which a new session will use: give --mcp-url (and --account)"
                            " for the one to govern. Nothing was saved."
                        )
                if args.governance == "on" and host is not None:
                    # On only once the credential governance runs on passed its check. config.json then records it
                    # for this host, in the same write as the switch, so the hooks send the key just checked. The
                    # other key stays saved.
                    before = ms.governance_key(host).kind
                    kind, fell_back = governance_credential_on(CREDENTIAL_FLAG.get(args.governance_credential or ""),
                                                               url, send, host)
                    # Read again after the requests, so a change the Codex plugin made meanwhile is kept.
                    data = {**config(), **({} if args.ledger is None else {"ledger": args.ledger == "on"})}
                    if fell_back:
                        fallback_host = host
                    elif kind != before:
                        changed = (host, kind)
                    data = ms.with_governance_credential(data, host, kind)
                data = ms.with_governance(data, host, args.governance == "on")
            data = ms.with_keep_output_for(data, args.keep_output_for)
            ms.write_config(data)
            if changed is not None:
                print(f"ok    {ms.credential_note(*changed)}")
            if fallback_host is not None:
                print(f"ok    governance for {ms.scope_label(fallback_host)} runs on the saved governance service"
                      " token: this Mezmo server predates agents for a personal access token"
                      " (ai-governance-service 9.18.0)")
            print(f"ok    ledger {'on' if data.get('ledger', True) else 'off'}")
            if host is not None:
                print(f"ok    governance {args.governance} for {ms.scope_label(host)}; other Mezmo environments and"
                      " accounts are as they were")
            elif args.governance == "off":
                print("ok    governance off for every Mezmo environment: this session's MCP URL leads to none, so it"
                      " can't be turned off for one")
            print(f"ok    {ms.keep_output_line()}")
            if args.keep_output_for is not None and ms.keeps_outside_default():
                print(f"Warning: {ms.KEEP_OUTPUT_WARNING}")
            return 0
        if args.command == "status":
            return status(claude, cwd, args.mcp_url, args.account)
        if args.command == "check":
            return check(send, cwd, args.mcp_url, args.account)
        if args.command == "preview":
            return preview(cwd, args)
        if args.command == "remove":
            return remove(args.here, cwd)
        if args.command == "scan":
            ms.require_experimental("scan", "The scan")
            print("[experimental: scan]", file=sys.stderr)
            return mezmo_scan.report(args.json)
        if args.command == "first-pipeline":
            ms.require_experimental("first-pipeline", "first-pipeline")
            print("[experimental: first-pipeline]", file=sys.stderr)
            return first_pipeline(args.source, args.apply, send, cwd)
    except LeavesGovernance as refused:
        print(refused)
        return NEEDS_TERMINAL
    except (SetupError, ms.SettingsError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
