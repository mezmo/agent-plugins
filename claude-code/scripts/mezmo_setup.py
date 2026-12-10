#!/usr/bin/env python3
"""Set up the Mezmo plugin for Claude Code. /mezmo:setup runs it; nothing else writes these settings.

Everything follows one MCP URL (mezmo_settings.py): Mezmo MCP connects to it, and the ledger and
governance go to the Mezmo API derived from it. Production unless MEZMO_MCP_URL says otherwise.

  preflight  check Python and Claude Code, before any key is read
  url        set or clear MEZMO_MCP_URL, for this user or (--here) only this directory
  save-key   check a key against Mezmo, then save it for the API host: the personal access token
             (--kind pat), for the ledger and MCP, or the governance service token (--kind governance).
             --sign-in (a preview) signs in in the browser and makes the personal access token instead
             (mezmo_signin.py)
  set        turn the ledger or governance on or off
  status     the MCP URL in effect and where it came from, what is on, which keys are saved, and the
             last governance result and ledger send
  check      ask Mezmo whether it accepts the saved keys; records nothing
  remove     delete the settings and this host's keys, and MEZMO_MCP_URL from the user's settings
             (--here: from this directory's)

Keys are only ever read from a private file (--key-file, which mezmo_common.py create-key-file
makes), so they never appear in a command line, and they are never printed.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import http.client
import json
import os
import pathlib
import re
import sys
import subprocess
import time
import uuid
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

import mezmo_common as mc
import mezmo_settings as ms
import mezmo_signin

SERVER = "plugin:mezmo:mezmo"
LAST_SEND_FIELD = "ledger_last_send"
TEST_COMMAND = "printf 'mezmo-onboarding-test\\n'"
MIN_CLAUDE = (2, 1, 295)
# A new token is refused (403 EACCESS) for its first seconds, until Mezmo has it everywhere.
READY_SECONDS = 15.0

Transport = Callable[..., Tuple[int, str]]
ClaudeRunner = Callable[[Sequence[str], Optional[str]], Tuple[int, str]]


@dataclasses.dataclass
class CheckResult:
    ok: bool
    status: Optional[int]
    detail: str


class SetupError(Exception):
    pass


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


def check_pat(key: str, base: str, send: Transport = mc.http_request) -> CheckResult:
    """POST an empty batch to the ledger. 202 with {"accepted": 0} means Mezmo takes the token; nothing is recorded."""
    url = base + ms.LEDGER_PATH
    headers = {"Accept": "application/json", "Content-Type": "application/json", "Authorization": ms.authorization(key)}
    try:
        status, body = send("POST", url, headers, b"[]", 20.0)
    except (OSError, http.client.HTTPException) as error:
        # http.client.IncompleteRead, an answer cut short, is no OSError.
        return CheckResult(False, None, f"Couldn't reach Mezmo at {base}: {error}")
    try:
        accepted = json.loads(body).get("accepted")
    except (ValueError, AttributeError):
        accepted = None
    # Only the number 0: False and 0.0 equal 0 in Python too.
    if status == 202 and type(accepted) is int and accepted == 0:
        return CheckResult(True, status, f"Mezmo ({base}) accepted the personal access token. Nothing was recorded.")
    if status in (401, 403):
        return CheckResult(False, status, (
            f"Mezmo ({base}) rejected the personal access token (HTTP {status}). Use a current token for this "
            f"environment: {ms.PAT_WHERE}."
        ))
    # An answer can echo the request's Authorization header: blank the key before cutting the text short.
    reason = body.replace(key, "[the token]").strip()[:200]
    return CheckResult(False, status, f"Unexpected answer from the Mezmo ledger at {base} (HTTP {status}): {reason}")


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
    return CheckResult(False, status, f"Unexpected answer from Mezmo Governance at {base} (HTTP {status}): {body.strip()[:200]}")


CHECKS = {ms.PAT: check_pat, ms.GOVERNANCE: check_governance}


# --- settings files ------------------------------------------------------------------------------


def user_settings_path(environ: Mapping[str, str] = os.environ) -> pathlib.Path:
    folder = (environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    return (pathlib.Path(folder).expanduser() if folder else pathlib.Path.home() / ".claude") / "settings.json"


def local_settings_path(cwd: pathlib.Path) -> pathlib.Path:
    return cwd / ".claude" / "settings.local.json"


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


def set_mcp_url(path: pathlib.Path, url: Optional[str]) -> bool:
    """Set env.MEZMO_MCP_URL in a settings file, or with url None remove it. True when the file changed."""
    data = _read_settings(path)
    env = data.get("env")
    if env is not None and not isinstance(env, dict):
        raise SetupError(f"{path} has an env that isn't an object; fix it, then run setup again.")
    env = dict(env or {})
    if url is None:
        if ms.MCP_URL_ENV not in env:
            return False
        del env[ms.MCP_URL_ENV]
    else:
        if env.get(ms.MCP_URL_ENV) == url:
            return False
        env[ms.MCP_URL_ENV] = url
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


def settings_mcp_url(cwd: pathlib.Path) -> Tuple[Optional[str], str]:
    """(MEZMO_MCP_URL, the file that sets it) from managed settings, then this directory's, then the user's, as
    Claude Code applies them: what the next session uses. (None, "") when none does."""
    import setup_notice

    for path in setup_notice.settings_files(str(cwd), os.environ):
        try:
            env = _read_settings(path).get("env")
        except SetupError:
            continue
        value = str(env.get(ms.MCP_URL_ENV) or "").strip() if isinstance(env, dict) else ""
        if value:
            return value, str(path)
    return None, ""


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


def check_until_ready(kind: str, key: str, base: str, send: Transport, ready_seconds: float) -> CheckResult:
    """CHECKS[kind], asked again after 1, 2, 4... seconds while it answers 401 or 403, for up to ready_seconds."""
    result = CHECKS[kind](key, base, send)
    waited, delay = 0.0, 1.0
    while not result.ok and result.status in (401, 403) and waited < ready_seconds:
        if not waited:
            print(f"...   Mezmo doesn't accept the new token yet; checking again for up to {int(ready_seconds)} s")
        step = min(delay, ready_seconds - waited)
        time.sleep(step)
        waited, delay = waited + step, delay * 2
        result = CHECKS[kind](key, base, send)
    return result


def carry_saved_events(ledger_url: str, old_key: str, new_key: str) -> int:
    """Move the ledger retry file's events for ledger_url from old_key to new_key. Returns how many."""
    import ledger  # the hooks' module: only save-key needs it here

    return ledger.rekey_ledger_spool(url=ledger_url, old_key=old_key, new_key=new_key)


def _old_key(store: Optional[str], kind: str, host: str) -> Optional[str]:
    """The key store already holds for host, or None when there is none or it can't be read."""
    if store is None:
        return None
    try:
        return ms.read_key(store, kind, host)
    except (ms.SettingsError, OSError, ValueError, subprocess.SubprocessError):
        # The file store raises ValueError for a key file it won't read.
        return None


TOKEN_LIST_PATH = "/v3/auth/token"


def key_account(key: str, base: str, send: Transport) -> Optional[str]:
    """The account a personal access token belongs to, or None when Mezmo doesn't say (an expired key, a role
    without access_token:read, no answer). GET /v3/auth/token lists the caller's own tokens, each with its
    account_id (auth-provider-service routes/public/auth/token/get-list.js, schema/access-token.js)."""
    headers = {"Accept": "application/json", "Authorization": ms.authorization(key)}
    try:
        status, body = send("GET", base + TOKEN_LIST_PATH, headers, None, 20.0)
        data = json.loads(body).get("data") if status == 200 else None
    except (OSError, http.client.HTTPException, ValueError, AttributeError):
        return None
    if not isinstance(data, list) or not data:
        return None
    # Every token listed names one account as text; any other shape is no answer.
    accounts = [token.get("account_id") if isinstance(token, dict) else None for token in data]
    if not all(isinstance(account, str) and account for account in accounts) or len(set(accounts)) != 1:
        return None
    return accounts[0]


def save_key(kind: str, key: str, url: str, send: Transport = mc.http_request, platform: Optional[str] = None,
             shown: Optional[str] = None, ready_seconds: float = 0.0,
             writing: Optional[Callable[[], None]] = None) -> str:
    """Check the key against the API for url, then save it for that host. Returns the host.

    shown names the key in the output in place of its first and last characters; ready_seconds is how long
    a new key that is refused is checked again; writing is called just before the first store write.
    A personal access token that replaces another takes over the ledger events saved for retry with it."""
    base = ms.api_base(url)
    host = ms.api_host(url)
    result = check_until_ready(kind, key, base, send, ready_seconds)
    print(("ok    " if result.ok else "FAIL  ") + result.detail)
    if not result.ok:
        raise SetupError("Nothing was saved.")
    # Read after the check, which can take seconds, so a change the Codex plugin made meanwhile is kept.
    data = config()
    recorded = data.get("key_store") if data.get("key_store") in ms.KEY_STORES else None
    store = recorded or ms.best_store(platform)
    # The hooks read the key from the store config.json names: the key events were queued with.
    old = _old_key(recorded, kind, host) if kind == ms.PAT else None
    if writing:
        writing()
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
        # Setting up an environment records its governance off, unless it is already on or off for it.
        data = ms.with_governance_decided(data, host)
    ms.write_config(data)
    print(f"ok    saved the {'personal access token' if kind == ms.PAT else 'governance service token'} "
          f"{shown or mc.mask(key)} for {host} ({store})")
    if old and old != key:
        # Only between keys of one account: another account's key must never send these events. An old key
        # Mezmo no longer answers for can't show its account, so its events stay, unsent, as before.
        account = key_account(old, base, send)
        if account is not None and account == key_account(key, base, send):
            _carry(base + ms.LEDGER_PATH, old, key)
    return host


def _carry(ledger_url: str, old: str, key: str) -> None:
    """Carry the old key's saved ledger events over, saying how many. The key is saved already: a failure
    here only warns."""
    try:
        moved = carry_saved_events(ledger_url, old, key)
    except Exception as error:  # noqa: BLE001 - never undo a saved key over its events
        print(f"Warning: couldn't move the ledger events saved for retry to the new token "
              f"({type(error).__name__}); they stay queued for the old one.")
        return
    if moved:
        print(f"ok    {moved} saved ledger event(s) will be sent with the new token")


# --- status --------------------------------------------------------------------------------------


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


def describe_last_send(last: Optional[Mapping[str, Any]], now: Optional[datetime.datetime] = None) -> Tuple[Optional[bool], str]:
    """(whether it worked, or None when nothing was sent, and a line such as "last send 16:14:40 UTC, HTTP 202, 2 events")."""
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
        return False, (f"last send {stamp}{host}, HTTP {status}, {events}: the ledger rejected the personal access "
                       f"token. Run /mezmo:setup with a current one ({ms.PAT_WHERE}).")
    if status is None:
        return False, (f"last send {stamp}{host} failed, {events}: {last.get('error') or 'no answer'}. Check the "
                       "proxy, VPN or firewall.")
    return False, f"last send {stamp}{host}, HTTP {status}, {events}, not 202."


def state_dir() -> pathlib.Path:
    import governance_hook

    return governance_hook.state_dir()


def status(claude: ClaudeRunner = mc.run_claude, cwd: Optional[pathlib.Path] = None, override: Optional[str] = None) -> int:
    cwd = cwd or pathlib.Path.cwd()
    url, source = current_url(override, cwd)
    print(f"MCP URL:    {url} ({source})")
    session = (os.environ.get(ms.MCP_URL_ENV) or "").strip() or ms.PRODUCTION_MCP_URL
    if source not in ("--mcp-url", "default", "the environment") and session != url:
        print(f"  This session still uses {session}; start a new session for {url} to apply.")
    elif source == "the environment":
        print("  No settings file sets it: it comes from the shell. If it was just removed from a settings file, "
              f"the next session uses production; check with --mcp-url {ms.PRODUCTION_MCP_URL}.")
    try:
        host = ms.api_host(url)
        print(f"Mezmo API:  {ms.api_base(url)}")
    except ms.SettingsError as error:
        print(f"FAIL: {error}")
        return 1
    current = ms.read_config()
    if current is None:
        print("Not set up: run /mezmo:setup.")
        return 0
    if current.get("unreadable"):
        print(f"FAIL: {ms.config_path()} can't be read, so the ledger is off and governance blocks every call. "
              "Fix or delete it, then run /mezmo:setup.")
    incident = (os.environ.get("MEZMO_LEDGER_INCIDENT_KEY") or "").strip()
    if incident and not (os.environ.get("MEZMO_LEDGER_LAUNCHED") or "").strip():
        print(f"Warning: MEZMO_LEDGER_INCIDENT_KEY={incident} is set, but not by ledger_investigation.py launch, so "
              "the ledger hooks ignore it. Remove it where it's set, then restart Claude Code.")
    ledger_on, governance_on = ms.ledger_enabled(), ms.governance_on_for(host)
    pat = ms.saved_key(ms.PAT, host)
    governance_key = ms.saved_key(ms.GOVERNANCE, host)
    store = f" ({pat.source})" if pat.source else ""
    print(f"Personal access token for {host}: {mc.mask(pat.value) if pat.value else 'none'}{store}")
    if not pat.value:
        print(f"  The ledger and Mezmo MCP are off here until one is saved: {ms.PAT_WHERE}, then run /mezmo:setup.")
    print(f"Ledger:     {'on' if ledger_on else 'off'}")
    if ledger_on and pat.value:
        worked, line = describe_last_send(latest_ledger_send(state_dir()))
        print(("FAIL: " if worked is False else "") + f"Ledger: {line}")
    if ledger_on:
        print(ms.keep_output_line())
        if ms.keeps_outside_default():
            print(f"  Warning: {ms.KEEP_OUTPUT_WARNING}")
    print(f"Governance for {host}: {'on' if governance_on else 'off'}")
    elsewhere = ms.governance_elsewhere(current, host)
    if elsewhere:
        print(f"  Also on for: {', '.join(elsewhere)}")
    if governance_on:
        if governance_key.value:
            print(f"Governance service token for {host}: {mc.mask(governance_key.value)}")
        else:
            print(f"FAIL: governance is on, but no service token is saved for {host}, so every Bash and MCP call is "
                  f"blocked. Type /mezmo:governance-off, then run /mezmo:setup governance ({ms.GOVERNANCE_WHERE}).")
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


def check(send: Transport = mc.http_request, cwd: Optional[pathlib.Path] = None, override: Optional[str] = None) -> int:
    url, _ = current_url(override, cwd)
    try:
        base, host = ms.api_base(url), ms.api_host(url)
    except ms.SettingsError as error:
        print(f"FAIL: {error}")
        return 1
    failed = False
    kinds = [ms.PAT] + ([ms.GOVERNANCE] if ms.governance_on_for(host) else [])
    for kind in kinds:
        key = ms.saved_key(kind, host).value
        if not key:
            print(f"FAIL: {ms.missing_key_reason(kind, host)}; then run /mezmo:setup.")
            failed = True
            continue
        result = CHECKS[kind](key, base, send)
        print(("ok    " if result.ok else "FAIL  ") + result.detail)
        failed = failed or not result.ok
    return 1 if failed else 0


def remove(here: bool, cwd: pathlib.Path) -> int:
    url, _ = current_url(None, cwd)
    if here:
        changed = set_mcp_url(local_settings_path(cwd), None)
        print(f"ok    {'removed' if changed else 'no'} MEZMO_MCP_URL in {local_settings_path(cwd)}")
        return 0
    # With config.json unreadable or gone, the keys are still where this machine keeps them.
    store = ms.key_store() or ms.best_store()
    try:
        host: Optional[str] = ms.api_host(url)
    except ms.SettingsError:
        host = None
    if host:
        for kind in ms.KINDS:
            if ms.delete_key(store, kind, host):
                print(f"ok    deleted the {kind} key for {host} ({store})")
    if os.path.lexists(ms.config_path()):
        ms.config_path().unlink()
        print(f"ok    deleted {ms.config_path()}")
    if set_mcp_url(user_settings_path(), None):
        print(f"ok    removed MEZMO_MCP_URL from {user_settings_path()}")
    print("Mezmo is off here and in the Codex plugin, which shares ~/.mezmo/config.json: the ledger, governance "
          "and Mezmo MCP. Tokens saved for other Mezmo environments stay; run /mezmo:remove in a directory pointed "
          "at one before this, or delete them from the store by hand.")
    return 0


# --- command line --------------------------------------------------------------------------------


def _parser() -> argparse.ArgumentParser:
    # No abbreviations: --key must never be read as --key-file, or any other option.
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight", help="Check Python and Claude Code, before any key is read")
    url = sub.add_parser("url", help="Set or clear MEZMO_MCP_URL", allow_abbrev=False)
    which = url.add_mutually_exclusive_group(required=True)
    which.add_argument("--mcp-url", help="the Mezmo MCP URL, such as https://mcp.use.dev.mezmo.it/mcp")
    which.add_argument("--default", action="store_true", help="clear it, so production is used")
    url.add_argument("--here", action="store_true", help="only this directory (.claude/settings.local.json)")
    save = sub.add_parser("save-key", help="Check a key against Mezmo and save it for the API host", allow_abbrev=False)
    save.add_argument("--kind", choices=ms.KINDS, required=True)
    source = save.add_mutually_exclusive_group(required=True)
    source.add_argument("--key-file", type=pathlib.Path, help="a private 0600 file holding the key")
    source.add_argument("--sign-in", action="store_true",
                        help="preview: sign in in the browser and make a Readonly personal access token (--kind pat)")
    save.add_argument("--expire-days", type=mezmo_signin.parse_days, default=None,
                      help=f"with --sign-in: days until the new token expires, 1 to {mezmo_signin.MAX_DAYS} "
                      f"(default {mezmo_signin.DEFAULT_DAYS})")
    save.add_argument("--delete-key-file", action="store_true", help="delete the key file afterwards, even on failure")
    save.add_argument("--mcp-url", help="save it for this MCP URL's environment instead of the current one")
    toggle = sub.add_parser("set", help="Turn the ledger or governance on or off")
    toggle.add_argument("--ledger", choices=("on", "off"))
    toggle.add_argument("--governance", choices=("on", "off"), help="for this Mezmo environment only")
    toggle.add_argument("--mcp-url", help="the environment --governance is for, instead of the one the settings files name")
    toggle.add_argument(
        "--keep-output-for", metavar="TOOLS",
        help="Comma-separated tools whose output the ledger records: an MCP server's name (mezmo), a tool (Bash) or "
        "a pattern (mcp__github__*). 'default' records only the Mezmo MCP server's; '' records none.",
    )
    for name, text in (("status", "Show the settings in effect, never a key"),
                       ("check", "Ask Mezmo whether it accepts the saved keys; records nothing")):
        sub.add_parser(name, help=text, allow_abbrev=False).add_argument(
            "--mcp-url", help="for this MCP URL's environment instead of the one the settings files name")
    gone = sub.add_parser("remove", help="Delete the settings, this host's keys and MEZMO_MCP_URL")
    gone.add_argument("--here", action="store_true", help="only clear this directory's MEZMO_MCP_URL")
    return parser


ERRORS = (SetupError, mezmo_signin.SignInError, ms.SettingsError, ValueError, OSError, subprocess.SubprocessError)


def main(argv: Optional[Sequence[str]] = None, send: Transport = mc.http_request,
         claude: ClaudeRunner = mc.run_claude, cwd: Optional[pathlib.Path] = None) -> int:
    args = _parser().parse_args(argv)
    cwd = cwd or pathlib.Path.cwd()
    try:
        if args.command == "preflight":
            preflight(claude)
            return 0
        if args.command == "url":
            path = local_settings_path(cwd) if args.here else user_settings_path()
            value = None if args.default else args.mcp_url.strip()
            if value is not None:
                ms.api_base(value)
            changed = set_mcp_url(path, value)
            what = f"MEZMO_MCP_URL={value}" if value else "MEZMO_MCP_URL (production)"
            print(f"ok    {what} in {path}" + ("" if changed else ", already so"))
            print("Start a new Claude Code session (or /reload-plugins) for it to apply.")
            return 0
        if args.command == "save-key" and args.sign_in:
            if args.kind != ms.PAT:
                raise SetupError("--sign-in makes a personal access token: use it with --kind pat.")
            url = current_url(args.mcp_url, cwd)[0]

            wrote = []

            def save(key: str, name: str) -> None:
                save_key(ms.PAT, key, url, send, shown=f"'{name}'", ready_seconds=READY_SECONDS,
                         writing=lambda: wrote.append(True))

            def stored(key: str) -> Optional[bool]:
                # False only when no store write started: once one did, the store may hold the key over the old
                # one, whatever it answered, and a read can't say otherwise (secret-tool's lookup exits 1 for a
                # locked keyring as for a missing key). True when a store reads it back; None otherwise.
                if not wrote:
                    return False
                for store in {ms.key_store() or ms.best_store(), ms.KEY_FILE}:
                    if _old_key(store, ms.PAT, ms.api_host(url)) == key:
                        return True
                return None

            hidden = mezmo_signin.Hidden()
            # The error line too goes through hidden: an error answer can echo a token.
            with mezmo_signin.hidden_output(hidden):
                try:
                    mezmo_signin.sign_in(url, save, stored, days=args.expire_days or mezmo_signin.DEFAULT_DAYS,
                                         send=send, hidden=hidden)
                except ERRORS as error:
                    print(f"Error: {error}", file=sys.stderr)
                    return 1
            return 0
        if args.command == "save-key":
            try:
                if args.expire_days is not None:
                    raise SetupError("--expire-days goes with --sign-in.")
                key = mc.read_key_file(args.key_file)
                save_key(args.kind, key, current_url(args.mcp_url, cwd)[0], send)
            finally:
                mc.cleanup_key_file(args)
            return 0
        if args.command == "set":
            data = config()
            if args.ledger is not None:
                data["ledger"] = args.ledger == "on"
            host = None
            if args.governance is not None:
                # Per environment, like its keys: on for dev changes nothing for prod. Without --mcp-url, the one
                # this session's hooks check: MEZMO_MCP_URL, else production.
                url = args.mcp_url or ms.mcp_url(ms.CLAUDE_CODE).value or ""
                try:
                    host = ms.api_host(url)
                except ms.SettingsError:
                    if args.governance == "on":
                        raise
                    host = None
                if args.governance == "on" and not args.mcp_url:
                    # save-key saved for the URL the settings files name, which the next session uses: on must not
                    # land on another environment.
                    try:
                        named = ms.api_host(current_url(None, cwd)[0])
                    except ms.SettingsError:
                        named = host
                    if ms.governance_host(named) != ms.governance_host(host):
                        raise SetupError(
                            f"this session uses {host}, but the settings files name {named}, which a new session will"
                            " use: give --mcp-url for the one to govern. Nothing was saved."
                        )
                if args.governance == "on" and host is not None and not ms.saved_key(ms.GOVERNANCE, host).value:
                    # On without a token blocks every call there, this setup's included.
                    raise SetupError(f"{ms.missing_key_reason(ms.GOVERNANCE, host)}: save one with save-key --kind"
                                     " governance first. Nothing was saved.")
                data = ms.with_governance(data, host, args.governance == "on")
            if args.keep_output_for is not None:
                listed = ms.parse_keep_output_for(args.keep_output_for)
                if listed is None:
                    data.pop("keep_output_for", None)
                else:
                    data["keep_output_for"] = listed
            ms.write_config(data)
            print(f"ok    ledger {'on' if data.get('ledger', True) else 'off'}")
            if host is not None:
                print(f"ok    governance {args.governance} for {host}; other Mezmo environments are as they were")
            elif args.governance == "off":
                print("ok    governance off for every Mezmo environment: this session's MCP URL leads to none, so it"
                      " can't be turned off for one")
            print(f"ok    {ms.keep_output_line()}")
            if args.keep_output_for is not None and ms.keeps_outside_default():
                print(f"Warning: {ms.KEEP_OUTPUT_WARNING}")
            return 0
        if args.command == "status":
            return status(claude, cwd, args.mcp_url)
        if args.command == "check":
            return check(send, cwd, args.mcp_url)
        if args.command == "remove":
            return remove(args.here, cwd)
    except ERRORS as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
