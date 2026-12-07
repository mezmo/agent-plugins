#!/usr/bin/env python3
"""Configure Mezmo Governance and the Mezmo ledger for the mezmo plugin's tool-call hooks.

The hooks (governance_hook.py, ledger_hook.py) read MEZMO_GOVERNANCE_* and MEZMO_LEDGER_*
environment variables first, then the plugin's options: one Mezmo API URL, from which both
endpoints are derived, and the service account token, which Claude Code keeps as a sensitive
option (the macOS Keychain, else ~/.claude/.credentials.json).

  configure  check the token against governance and the ledger, warn when it has no agent, save it
             (plugin options, or the settings file), then connect Mezmo's MCP server (mcp_config.py)
  remove     clear the plugin options and the settings-file variables
  status     where the configuration comes from, the hook's last result, and the ledger's last send
  check      ask governance and the ledger whether they accept the token; records nothing
  managed    add the variables to a managed-settings document
  saved-key  whether the Codex setup saved a Mezmo key in the macOS Keychain; never prints it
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
import urllib.parse
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import claude_code_otel as cco
import governance_hook as gh
import ledger as mezmo_ledger
import mcp_config
import mezmo_common as mc
import setup_notice

run_claude = mc.run_claude

DEFAULT_API_URL = "https://api.mezmo.com"
GOVERNANCE_PATH = "/governance/workflow/authorize"
LEDGER_PATH = "/v1/audit/events"
DEFAULT_URL = DEFAULT_API_URL + GOVERNANCE_PATH
DEFAULT_LEDGER_URL = DEFAULT_API_URL + LEDGER_PATH
PLUGIN_ID = "mezmo@mezmo"
API_URL_OPTION = "api_url"
# The option releases before 0.6.0 kept the full authorize URL in. configure moves it to API_URL_OPTION.
LEGACY_URL_OPTION = "governance_url"
KEY_OPTION = "governance_access_key"
ENABLED_OPTION = "governance_enabled"
LEDGER_ENABLED_OPTION = "ledger_enabled"
# The plugin declares the mezmo MCP server from this option and the key option.
MCP_URL_OPTION = "mcp_url"
# The plugin's server always connects with the saved key, so turning MCP off saves a URL Claude Code
# refuses ("URL is unset or invalid"), and nothing is contacted. An empty one would mean production.
MCP_OFF = "off"
# Claude Code keeps a sensitive option's value when given "", so remove overwrites the key
# with this placeholder, which governance_hook treats as unset, and turns the switch off.
REMOVED_KEY = "off"
# The MCP URL remove saves with the placeholder: like MCP_OFF a URL Claude Code refuses, but one no
# configure saves, so status can tell the placeholder from a real key the CLI hides (sd:12828).
MCP_REMOVED = "removed"
URL_ENV = "MEZMO_GOVERNANCE_URL"
KEY_ENVS = ("MEZMO_GOVERNANCE_ACCESS_KEY", "MEZMO_GOVERNANCE_TOKEN")
REQUIRED_ENV = "MEZMO_GOVERNANCE_REQUIRED"
LEDGER_URL_ENV = "MEZMO_LEDGER_URL"
LEDGER_KEY_ENV = "MEZMO_LEDGER_KEY"
LEDGER_SPOOL_ENV = "MEZMO_LEDGER_SPOOL"
# Read by releases before 0.6.0 only.
LEDGER_ACCOUNT_ENV = "MEZMO_LEDGER_ACCOUNT"
SETTINGS_KEYS = (URL_ENV,) + KEY_ENVS + (REQUIRED_ENV, LEDGER_URL_ENV, LEDGER_KEY_ENV)
FALSE_VALUES = ("0", "false", "no", "off")
# Written by governance_hook.py, one file per Claude Code session.
DEFAULT_STATE_DIR = pathlib.Path.home() / ".mezmo" / "governance" / "sessions"
# Where ledger.py keeps the events it could not send yet.
DEFAULT_LEDGER_SPOOL = pathlib.Path.home() / ".mezmo" / "ledger-spool.jsonl"

EXIT_ERROR, EXIT_USAGE, EXIT_REJECTED, EXIT_NOT_INSTALLED, EXIT_UNSUPPORTED, EXIT_NO_SAVED_KEY = 1, 2, 3, 4, 5, 6
# --governance-off saved nothing: a key in the environment or a settings env block keeps the check on,
# or MEZMO_GOVERNANCE_REQUIRED there makes the hook deny every call once the switch is off.
EXIT_KEY_IN_EFFECT = 7
# Where ledger_hook.py keeps its last send in the session state (ledger.LAST_SEND_FIELD).
LAST_SEND_FIELD = "ledger_last_send"
# A harmless call that makes the hooks check and record something.
TEST_COMMAND = "printf 'mezmo-onboarding-test\\n'"

# What status says of a key kept as a sensitive plugin option, which no script can read back.
OPTION_KEY = "(a sensitive plugin option: in the macOS Keychain, else ~/.claude/.credentials.json)"

Transport = Callable[..., Tuple[int, str]]
ClaudeRunner = Callable[[Sequence[str], Optional[str]], Tuple[int, str]]


@dataclasses.dataclass
class CheckResult:
    ok: bool
    status: Optional[int]
    detail: str


class NotInstalled(Exception):
    pass


class UnsupportedRuntime(RuntimeError):
    pass


def preflight(claude: ClaudeRunner, plugin_id: str, store: str = "plugin") -> None:
    """Check runtime and storage capability before reading or sending a token."""
    if sys.version_info < (3, 9):
        raise UnsupportedRuntime("Python 3.9 or later is required. Select a supported python3 first.")
    binary = mc.claude_executable()
    try:
        code, output = claude(["--version"], None)
    except OSError:
        raise UnsupportedRuntime(f"Claude Code executable {binary} was not found. Install Claude Code 2.1.295 or later.")
    if code == 127:
        raise UnsupportedRuntime(f"Claude Code executable {binary} was not found. Install Claude Code 2.1.295 or later.")
    match = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", output)
    if code or not match:
        raise UnsupportedRuntime(f"Could not determine the version of {binary}. Check that executable with --version; 2.1.295 or later is required.")
    print(f"Checked Claude Code executable {binary}: version {match.group(0)}.")
    if tuple(map(int, match.groups())) < (2, 1, 295):
        raise UnsupportedRuntime("Claude Code 2.1.295 or later is required for fail-closed governance. Upgrade before setup; plaintext settings do not fix older hook failure handling.")
    if store == "plugin" and plugin_options(claude, plugin_id) is None:
        raise NotInstalled(plugin_id)


def authorization(key: str) -> str:
    return key if key.lower().startswith(("token ", "bearer ")) else f"Token {key}"


def api_base(url: str) -> str:
    """`url` without its path, query and trailing slash: `https://api.mezmo.com` from any URL on it.

    Raises ValueError when `url` has no http(s) scheme and host.
    """
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"the Mezmo API URL must be an http(s) URL, such as {DEFAULT_API_URL}")
    return f"{parsed.scheme}://{parsed.netloc}"


def governance_url(api_url: str) -> str:
    return api_url.rstrip("/") + GOVERNANCE_PATH


def ledger_url(api_url: str) -> str:
    return api_url.rstrip("/") + LEDGER_PATH


def check_ledger(key: Optional[str], url: str, send: Transport = mc.http_request) -> CheckResult:
    """POST an empty batch. 202 with {"accepted": 0} means the ledger takes the key; nothing is recorded."""
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if key:
        headers["Authorization"] = authorization(key)
    try:
        status, body = send("POST", url, headers, b"[]", 20.0)
    # A reply cut off mid-status or mid-body raises http.client.HTTPException, not OSError.
    except (OSError, http.client.HTTPException) as err:
        return CheckResult(False, None, mc.redact(f"Couldn't reach the Mezmo ledger at {url}: {err}", key))
    try:
        accepted = json.loads(body).get("accepted")
    except (ValueError, AttributeError):
        accepted = None
    # The number 0 only: in Python false == 0 and 0.0 == 0, and neither is how the ledger answers.
    if status == 202 and type(accepted) is int and accepted == 0:
        return CheckResult(True, status, "The Mezmo ledger accepted the service account token. Nothing was recorded.")
    if status in (401, 403):
        return CheckResult(False, status, f"The Mezmo ledger rejected the service account token (HTTP {status}).")
    # Masked before the cut: a reply may echo the Authorization header.
    return CheckResult(False, status, f"Unexpected answer from the Mezmo ledger (HTTP {status}): "
                                      f"{mc.redact(body.strip(), key)[:200]}")


def check_access(key: str, url: str, send: Transport = mc.http_request) -> CheckResult:
    """GET the status of a random decision. 404 means the service accepted the key."""
    probe = f"{url}{'&' if '?' in url else '?'}decision_id={uuid.uuid4()}"
    headers = {"Authorization": authorization(key), "Accept": "application/json"}
    try:
        status, body = send("GET", probe, headers, None, 20.0)
    except (OSError, http.client.HTTPException) as err:
        return CheckResult(False, None, mc.redact(f"Couldn't reach Mezmo Governance at {url}: {err}", key))
    if status == 404:
        return CheckResult(True, status, "Mezmo Governance accepted the service account token. Nothing was recorded.")
    if status in (401, 403):
        return CheckResult(False, status, f"Mezmo Governance rejected the service account token (HTTP {status}).")
    if status == 402:
        return CheckResult(False, status, "The Mezmo plan doesn't include governance (HTTP 402).")
    return CheckResult(False, status, f"Unexpected answer from Mezmo Governance (HTTP {status}): "
                                      f"{mc.redact(body.strip(), key)[:200]}")


# What an administrator does about each answer that means the key works but its agent doesn't.
AGENT_FIXES = {
    "ENOAGENT": "register an agent for this service account in Mezmo Governance and assign it a policy",
    "EAGENTINACTIVE": "activate the agent for this service account in Mezmo Governance",
    "EPOLICYUNASSIGNED": "assign a policy to the agent for this service account in Mezmo Governance",
}


def check_agent(key: str, url: str, send: Transport = mc.http_request) -> CheckResult:
    """POST the test call doctor:probe, as `doctor --probe` does: only an authorize call names a missing agent.

    Mezmo logs it like any call, and a policy may send it to a person. ok means Mezmo found the agent
    and its policy; the detail says what else it answered. Never stops a save: it only warns.
    """
    # The hook reads raw bytes: the text transport would turn a byte that is not UTF-8 into U+FFFD, valid text.
    send = mc.http_request_bytes if send is mc.http_request else send
    run = str(uuid.uuid4())
    payload = gh.approval_payload({
        "hook_event_name": "PreToolUse", "session_id": f"setup-{run}", "tool_use_id": f"probe-{run}",
        "tool_name": "mcp__doctor__probe", "tool_input": {},
    })
    headers = {"Authorization": authorization(key), "Accept": "application/json", "Content-Type": "application/json"}
    try:
        # The poll URL, as doctor --probe posts: a call a policy holds for a person answers 207 at once.
        status, text = send("POST", gh.post_url(url), headers, json.dumps(payload).encode(), 20.0)
    except (OSError, http.client.HTTPException) as err:
        # http.client raises IncompleteRead or BadStatusLine for a cut-off reply: a note, never a stopped save.
        return CheckResult(False, None, mc.redact(f"Couldn't check the service account's Governance agent: {err}", key))
    # The hook's own parser, on the raw bytes the hook would read: a byte that is not UTF-8 fails it, while
    # a literal U+FFFD is valid text it reads.
    try:
        body = gh.parse_object(text if isinstance(text, bytes) else text.encode("utf-8"))
    except (gh.HookContractError, ValueError):
        if status in (200, 207):
            return CheckResult(False, status, f"Couldn't check the service account's Governance agent: Mezmo "
                                              f"Governance answered HTTP {status} with a body the hook cannot read, "
                                              "so the plugin would block every Bash and MCP tool call.")
        body = {}
    # Masked before http_failure cuts code and message short: a reply may echo the Authorization value.
    shown = {field: mc.redact(value, key) if isinstance(value, str) else value for field, value in body.items()}
    if status in (200, 207) and isinstance(body.get("approved"), bool):
        held = " It waits for a person: decide or ignore the doctor:probe call in Mezmo." if status == 207 else ""
        return CheckResult(True, status, "Mezmo Governance found the service account's agent and its policy "
                                         f"(test call doctor:probe).{held}")
    fix = AGENT_FIXES.get(gh.error_detail(body.get("code"))) if status == 403 else None
    if fix:
        return CheckResult(False, status, f"Warning: {gh.http_failure(status, shown)}. With this key, the plugin "
                                          f"blocks every Bash and MCP tool call until an administrator fixes it: {fix}. "
                                          "The README's \"Register an agent\" shows how.")
    return CheckResult(False, status, f"Couldn't check the service account's Governance agent: {gh.http_failure(status, shown)}.")


def plugin_options(claude: ClaudeRunner, plugin_id: str) -> Optional[Dict[str, Any]]:
    """{'key_set', 'enabled', 'api_url', 'ledger_enabled', 'legacy_url', 'mcp_url'} from
    `claude plugin configure --json`, or None if not installed. `legacy_url` is a governance_url an older release saved, when the CLI still shows it."""
    code, output = claude(["plugin", "configure", plugin_id, "--json"], None)
    if code != 0:
        if "No installed plugin" in output:
            return None
        if "unknown command" in output.lower():
            raise UnsupportedRuntime("This Claude Code does not support plugin configure. Install a supported official CLI before setup.")
        raise RuntimeError("Could not read plugin configuration. Check claude plugin configure.")
    try:
        data = json.loads(output)
        if not isinstance(data, dict):
            raise ValueError()
    except ValueError:
        raise RuntimeError("Claude Code returned invalid plugin configuration JSON.")
    # The CLI always sends the configured list: one missing or null is no proof that no key is saved.
    configured = data.get("configured")
    inputs = data.get("inputs") or {}
    if not isinstance(configured, list) or not isinstance(inputs, dict):
        raise RuntimeError("Claude Code returned invalid plugin configuration fields.")

    def switch(name: str) -> bool:
        value = inputs.get(name, True)
        return value.strip().lower() not in FALSE_VALUES if isinstance(value, str) else bool(value)

    def text(name: str) -> Optional[str]:
        value = inputs.get(name) if name in configured else None
        return value.strip() or None if isinstance(value, str) else None

    return {
        "key_set": KEY_OPTION in configured,
        "enabled": switch(ENABLED_OPTION),
        "api_url": text(API_URL_OPTION),
        "ledger_enabled": switch(LEDGER_ENABLED_OPTION),
        "legacy_url": text(LEGACY_URL_OPTION),
        "mcp_url": text(MCP_URL_OPTION),
    }


def removal_left(options: Optional[Mapping[str, Any]]) -> bool:
    """Whether the options are what remove saves: the CLI hides the key, so only its MCP_REMOVED marker
    tells the placeholder from a real key. configure --mcp-only then remove --mcp-only leaves a real key
    with every switch off and MCP_OFF, so that shape alone is a key (sd:12828)."""
    return bool(options and options.get("key_set") and not options.get("enabled") and not options.get("api_url")
                and not options.get("ledger_enabled") and options.get("mcp_url") == MCP_REMOVED)


def holds_key(options: Optional[Mapping[str, Any]]) -> bool:
    """Whether the plugin options hold a saved key: the placeholder remove saves is none (sd:12834)."""
    return bool(options and options.get("key_set")) and not removal_left(options)


def available_plugin_options(claude: ClaudeRunner, plugin_id: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    try:
        return plugin_options(claude, plugin_id), None
    except (RuntimeError, OSError):
        return None, "Plugin configuration is unavailable; its saved token and enabled state are unknown."


def save_plugin_options(claude: ClaudeRunner, plugin_id: str, values: Mapping[str, str]) -> None:
    code, output = claude(["plugin", "configure", plugin_id, "--values-stdin", "--json"], json.dumps(values))
    if code == 0:
        return
    if "No installed plugin" in output:
        raise NotInstalled(plugin_id)
    try:
        refused = json.loads(output).get("refused", {}).get("message")
    except (ValueError, AttributeError):
        refused = None
    # Masked before the cut: the CLI's output may quote the key it was given.
    secret = values.get(KEY_OPTION)
    detail = mc.redact(refused, secret) if isinstance(refused, str) and refused else mc.redact(output.strip(), secret)[:300]
    raise RuntimeError(detail or f"claude plugin configure exited {code}")


def env_sources(settings: Mapping[str, Any], environ: Mapping[str, str], managed_files: Sequence[pathlib.Path]) -> List[Tuple[str, Dict[str, str]]]:
    """Governance variables by source, highest precedence first."""
    sources = []
    for source, env in settings_envs(settings, managed_files):
        found = {k: v for k, v in env.items() if k in SETTINGS_KEYS and isinstance(v, str) and v.strip()}
        if found:
            sources.append((source, found))
    found = {k: v for k, v in environ.items() if k in SETTINGS_KEYS and v.strip()}
    if found:
        sources.append(("environment", found))
    return sources


def settings_envs(
    settings: Mapping[str, Any], managed_files: Sequence[pathlib.Path], user_label: str = "user settings",
    unread: Optional[List[str]] = None,
) -> List[Tuple[str, Dict[str, Any]]]:
    """The env block of each managed settings file, then of the user settings, highest precedence first.

    A file that can't be read or parsed is skipped; a missing or malformed env block is empty. With
    `unread`, a line is added to it for each managed file that exists but can't be read: it may
    hold a key, so it is no "none".
    """
    sources: List[Tuple[str, Dict[str, Any]]] = []
    for path in managed_files:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            if unread is not None and path.exists():
                unread.append(f"any key in managed settings ({path}), which can't be read "
                              "(only whoever manages that file can fix it)")
            continue
        env = document.get("env") if isinstance(document, dict) else None
        sources.append((f"managed settings ({path})", env if isinstance(env, dict) else {}))
    env = settings.get("env")
    sources.append((user_label, env if isinstance(env, dict) else {}))
    return sources


def project_settings_envs(project_dir: pathlib.Path) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[str]]:
    """The env block of the project's local, then shared, settings file in `project_dir`, which a Claude
    session started there lays over the user settings; signup checks the same files. Also a line for each
    file that exists but can't be read: it may hold a key, so it is no "none". A missing file is skipped."""
    sources: List[Tuple[str, Dict[str, Any]]] = []
    unread: List[str] = []
    folder = project_dir / ".claude"
    for name, label in (("settings.local.json", "local project settings"), ("settings.json", "project settings")):
        path = folder / name
        if not path.exists():
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            unread.append(f"any key in {path}, which can't be read (make it readable JSON)")
            continue
        env = document.get("env") if isinstance(document, dict) else None
        sources.append((f"{label} ({path})", env if isinstance(env, dict) else {}))
    return sources, unread


def _overrides(name: str, value: Any, saved: str) -> bool:
    """Whether a settings env `value` of `name` is set and its reader would use it in place of `saved`.

    Both are compared as setup_notice.read_as reads them, as the hooks and the plugin's MCP server
    use them: so a "Token <key>" key is the saved key, and a "Bearer " prefix or a trailing slash is
    another header or endpoint. A non-string may still be passed on, so it counts as set and different.
    """
    if value is None:
        return False
    if not isinstance(value, str):
        return True
    used = setup_notice.read_as(name, value)
    return used is not None and used != setup_notice.read_as(name, saved)


def settings_overrides(
    sources: Sequence[Tuple[str, Mapping[str, Any]]], *, key: str, api: str, mcp_url: Optional[str]
) -> List[str]:
    """Warnings naming, per settings source, the variables set to another key or URL than configure saved.

    The hooks and the plugin's MCP server read these before the saved options, so such a value wins.
    `mcp_url` is the MCP URL saved in the plugin options, or None when the key isn't saved there.
    Names only, never values. An empty value is no override: setting "" is how a folder drops one.
    Values are compared as their reader reads them (_overrides, setup_notice.read_as).
    """
    saved = {name: key for name in KEY_ENVS + (LEDGER_KEY_ENV,)}
    saved[URL_ENV] = governance_url(api)
    saved[LEDGER_URL_ENV] = ledger_url(api)
    if mcp_url is not None:
        saved[setup_notice.MCP_KEY_ENV] = key
        saved[setup_notice.MCP_URL_ENV] = mcp_url
    warnings = []
    for source, env in sources:
        names = [name for name in sorted(saved) if _overrides(name, env.get(name), saved[name])]
        if not names:
            continue
        listed = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
        fix = ("Only whoever manages that file can change them." if source.startswith("managed settings")
               else 'Remove them there, or set each to "", then start a new session.')
        warnings.append(f"{listed} in the env of {source} override the key or URL just saved. {fix}")
    return warnings


def winning_values(sources: Sequence[Tuple[str, Mapping[str, Any]]], names: Sequence[str]) -> List[Tuple[str, Dict[str, Any]]]:
    """Each source, highest precedence first, with only those of `names` it sets before any higher one.

    Claude Code takes each env name from the highest source that sets it, so a value there, even "",
    hides the name in every lower source. A null sets nothing.
    """
    taken: set = set()
    found = []
    for source, env in sources:
        mine = {name: env[name] for name in names if name not in taken and env.get(name) is not None}
        taken.update(mine)
        found.append((source, mine))
    return found


def keys_in_effect(sources: Sequence[Tuple[str, Mapping[str, Any]]]) -> List[str]:
    """Per source, the governance key variables set in it, which the hook reads before the plugin's switch.

    Any value counts, the saved key too: the hook checks calls with it whatever the switch says. The hook
    strips a value and takes an empty one as unset; a non-string may still be passed on, so it counts.
    Names only, never values.
    """
    found = []
    for source, env in sources:
        names = [name for name in KEY_ENVS if _overrides(name, env.get(name), "")]
        if names:
            listed = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
            fix = ("only whoever manages that file can remove them" if source.startswith("managed settings")
                   else "unset them in the shell that starts Claude Code" if source == "the environment"
                   else 'remove them there, or set each to ""')
            found.append(f"{listed} in {source} ({fix})")
    return found


def default_managed_files(platform: str = sys.platform) -> List[pathlib.Path]:
    base = cco.MANAGED_SETTINGS_DIRS.get(platform)
    if not base:
        return []
    root = pathlib.Path(base)
    files = [root / "managed-settings.json"]
    dropins = root / "managed-settings.d"
    if dropins.is_dir():
        files += sorted(dropins.glob("*.json"))
    return [f for f in files if f.is_file()]


def _option_api_url(options: Optional[Mapping[str, Any]]) -> str:
    return (options or {}).get("api_url") or DEFAULT_API_URL


def _first(sources: Sequence[Tuple[str, Mapping[str, str]]], names: Sequence[str]) -> Optional[Tuple[str, str]]:
    """(source, value) of the first of `names` set in the highest source that sets one, else None."""
    for source, values in sources:
        for name in names:
            if values.get(name):
                return source, values[name]
    return None


def resolve(sources: Sequence[Tuple[str, Mapping[str, str]]], options: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """What the hook will use: the first source with a key wins, as in governance_hook.load_config."""
    report: Dict[str, Any] = {"configured": False, "source": None, "url": None, "key": "(not set)", "readable_key": None}
    url = (_first(sources, (URL_ENV,)) or (None, None))[1] or governance_url(_option_api_url(options))
    found = _first(sources, KEY_ENVS)
    if found:
        report.update(configured=True, source=found[0], url=url, key=mc.mask(found[1]), readable_key=found[1])
        return report
    # The placeholder remove saves is no key: a switched-off one would read as saved to signup (sd:12819).
    held = holds_key(options)
    report["switched_off"] = held and not options.get("enabled")
    if held:
        # Switched off, the saved key and URL still show: guided setup's G3 reads them after sign-up.
        report.update(configured=bool(options.get("enabled")), source="plugin options", url=url, key=OPTION_KEY)
    return report


def ledger_report(
    sources: Sequence[Tuple[str, Mapping[str, str]]], options: Optional[Mapping[str, Any]], environ: Mapping[str, str]
) -> Dict[str, Any]:
    """What ledger.load_ledger_config will use, and how many records wait in the retry file."""
    report: Dict[str, Any] = {
        "on": False, "why": None, "url": None, "key": "(not set)", "source": None, "readable_key": None,
        "switched_off": False,
    }
    spool = pathlib.Path(gh.resolve_env(LEDGER_SPOOL_ENV, environ) or DEFAULT_LEDGER_SPOOL).expanduser()
    try:
        report["waiting"] = sum(1 for line in spool.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
    except OSError:
        report["waiting"] = 0
    report["retry_file"] = str(spool)
    url = _first(sources, (LEDGER_URL_ENV,))
    if options is not None and not options.get("ledger_enabled", True):
        report.update(why="the plugin's ledger_enabled option is off", switched_off=True)
        return report
    found = _first(sources, (LEDGER_KEY_ENV,)) or _first(sources, KEY_ENVS)
    if found:
        report.update(source=found[0], key=mc.mask(found[1]), readable_key=found[1])
    elif holds_key(options):
        report.update(source="plugin options", key=OPTION_KEY)
    else:
        report["why"] = "no service account token is configured"
        return report
    report.update(on=True, url=url[1] if url else ledger_url(_option_api_url(options)))
    report["why"] = f"{LEDGER_URL_ENV} from {url[0]}" if url else "a service account token is configured"
    return report


def ledger_leftovers(
    settings: Mapping[str, Any], environ: Mapping[str, str], managed_files: Sequence[pathlib.Path]
) -> List[str]:
    """Warnings for ledger variables the hooks would see but ignore, highest source first.

    Only a session ledger_investigation.py launch starts joins MEZMO_LEDGER_INCIDENT_KEY's
    investigation, through its marker, and no release since 0.6.0 reads MEZMO_LEDGER_ACCOUNT.
    """
    names = (mezmo_ledger.LEDGER_INCIDENT_KEY_ENV, mezmo_ledger.LEDGER_LAUNCHED_ENV, LEDGER_ACCOUNT_ENV)
    sources: List[Tuple[str, Mapping[str, Any]]] = list(settings_envs(settings, managed_files))
    sources.append(("environment", dict(environ)))
    found = [
        (source, {name: values[name].strip() for name in names if isinstance(values.get(name), str) and values[name].strip()})
        for source, values in sources
    ]
    warnings = []
    incident = _first(found, (mezmo_ledger.LEDGER_INCIDENT_KEY_ENV,))
    if incident is not None:
        marker = _first(found, (mezmo_ledger.LEDGER_LAUNCHED_ENV,))
        # launch sets both in one environment, so a marker from another source never vouches for the key.
        if marker is None or marker[0] != incident[0] or not mezmo_ledger.is_launch_marker(marker[1]):
            warnings.append(
                f"{mezmo_ledger.LEDGER_INCIDENT_KEY_ENV}={incident[1]} is set (from {incident[0]}), but not by ledger_investigation.py "
                "launch, so the ledger hooks ignore it: tool calls outside an investigation are not filed under it. "
                "Remove it."
            )
    account = _first(found, (LEDGER_ACCOUNT_ENV,))
    if account is not None:
        warnings.append(f"{LEDGER_ACCOUNT_ENV} is set (from {account[0]}), but unused since 0.6.0. Remove it.")
    return warnings


def _saved_options(settings: Mapping[str, Any], plugin_id: str) -> Optional[Dict[str, Any]]:
    """The plugin's non-sensitive options in the settings file's pluginConfigs, or None."""
    configs = settings.get("pluginConfigs")
    plugin = configs.get(plugin_id) if isinstance(configs, dict) else None
    options = plugin.get("options") if isinstance(plugin, dict) else None
    return options if isinstance(options, dict) else None


def legacy_url_option(settings: Mapping[str, Any], plugin_id: str) -> Optional[str]:
    """The governance_url option an older release saved in the settings file, or None."""
    value = (_saved_options(settings, plugin_id) or {}).get(LEGACY_URL_OPTION)
    return value.strip() or None if isinstance(value, str) else None


def drop_legacy_url_option(settings_file: pathlib.Path, plugin_id: str) -> None:
    """Remove the governance_url option from the settings file, when it is there."""
    settings = cco.read_settings(settings_file)
    options = _saved_options(settings, plugin_id)
    if options is not None and LEGACY_URL_OPTION in options:
        del options[LEGACY_URL_OPTION]
        cco.write_settings(settings_file, settings)


def required_on(value: Any) -> bool:
    """Whether the hook would read this MEZMO_GOVERNANCE_REQUIRED value as on.

    A non-string settings value reaches the hook as its JSON text, so true and 1 count.
    """
    if value is None:
        return False
    return gh.required_value(value if isinstance(value, str) else json.dumps(value))


def is_required(sources: Sequence[Tuple[str, Mapping[str, Any]]]) -> Optional[str]:
    for name, values in sources:
        if required_on(values.get(REQUIRED_ENV)):
            return name
    return None


def required_in_effect(sources: Sequence[Tuple[str, Mapping[str, Any]]]) -> List[str]:
    """Per source that turns MEZMO_GOVERNANCE_REQUIRED on, a line naming it and its fix. Names only."""
    found = []
    for source, env in sources:
        if required_on(env.get(REQUIRED_ENV)):
            fix = ("only whoever manages that file can unset it" if source.startswith("managed settings")
                   else "unset it in the shell that starts Claude Code" if source == "the environment"
                   else 'unset it there, or set it to ""')
            found.append(f"{REQUIRED_ENV} in {source} ({fix})")
    return found


# Claude Code gives hooks and Bash the session's id, the one the ledger records each call under.
SESSION_ENV = "CLAUDE_CODE_SESSION_ID"
SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def this_session(environ: Mapping[str, str]) -> Optional[str]:
    """The calling session's id from SESSION_ENV, or None when it is unset or not an id's shape."""
    value = (environ.get(SESSION_ENV) or "").strip()
    return value if SESSION_ID.fullmatch(value) else None


def latest_session(state_dir: pathlib.Path) -> Optional[Dict[str, Any]]:
    """The most recently updated session status file the hook wrote, or None."""
    try:
        files = sorted(state_dir.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True)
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


def session_state(state_dir: pathlib.Path, session_id: Optional[str]) -> Dict[str, Any]:
    """Session `session_id`'s own state file, under the name the hooks write it, or {} when the id
    is unknown or the file is missing or unreadable: never another session's state."""
    if not session_id:
        return {}
    try:
        state = json.loads((state_dir / gh.session_state_name(session_id)).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def _dict_or_none(value: Any) -> Optional[Dict[str, Any]]:
    return value if isinstance(value, dict) else None


def latest_ledger_send(state_dir: pathlib.Path) -> Optional[Dict[str, Any]]:
    """The newest last send ledger_hook.py kept in any session, by the send's own time, or None.
    Governance rewrites session files too, so a file's modification time says nothing about its send."""
    newest: Optional[Dict[str, Any]] = None
    try:
        files = list(state_dir.glob("*.json"))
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


def describe_last_send(
    last: Optional[Mapping[str, Any]], now: Optional[datetime.datetime] = None
) -> Tuple[Optional[bool], str]:
    """(whether it worked, or None when nothing was sent, and a line such as
    "last send 16:14:40 UTC, HTTP 202, 2 events"). A send before today shows its date too."""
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
        return False, (f"last send {stamp}{host}, HTTP {status}, {events}: the ledger rejected the token, a wrong "
                       "key or a key for another account. Rerun /mezmo:setup governance with the right service "
                       "account token.")
    if status is None:
        return False, (f"last send {stamp}{host} failed, {events}: {last.get('error') or 'no answer'}. Check the "
                       "API URL, proxy, VPN or firewall.")
    return False, (f"last send {stamp}{host}, HTTP {status}, {events}, not 202. Check the API URL in "
                   "/plugin configure mezmo@mezmo.")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="governance_config.py", description="Configure Mezmo Governance and the ledger for Claude Code.")
    parser.add_argument("--settings-file", type=pathlib.Path,
                        help="User settings file (default: $CLAUDE_CONFIG_DIR/settings.json or ~/.claude/settings.json)")
    parser.add_argument("--plugin-id", default=PLUGIN_ID, help=f"Installed plugin id (default: {PLUGIN_ID})")
    sub = parser.add_subparsers(dest="command", required=True)

    pre = sub.add_parser("preflight", help="Check prerequisites without reading or sending a token")
    pre.add_argument("--store", choices=("plugin", "settings"), default="plugin")

    api_help = f"Mezmo API URL (default: {DEFAULT_API_URL})"
    configure = sub.add_parser("configure", help="Check the service account token, save it, and connect Mezmo MCP")
    mc.add_key_arguments(configure, "Service account token (default: $MEZMO_GOVERNANCE_ACCESS_KEY or $MEZMO_GOVERNANCE_TOKEN)")
    mc.add_saved_key_argument(configure)
    mcp = configure.add_mutually_exclusive_group()
    mcp.add_argument("--mcp-url", help=f"Mezmo MCP URL; required unless the API URL is {DEFAULT_API_URL} ({mcp_config.MCP_URL})")
    mcp.add_argument("--no-mcp", action="store_true", help="Don't connect Mezmo's MCP server")
    configure.add_argument("--api-url", help=f"{api_help[:-1]}, or the API URL of a governance_url an older release saved)")
    configure.add_argument("--store", choices=("plugin", "settings"), default="plugin",
                           help="plugin: plugin options, key kept as a sensitive option (default); settings: the settings file's env")
    configure.add_argument("--skip-check", action="store_true", help="Save without checking the key first")
    configure.add_argument("--mcp-only", action="store_true",
                           help="Save the key for Mezmo MCP only: governance and the ledger stay off")
    configure.add_argument("--governance-off", action="store_true",
                           help="Save the key with the Governance check off, for an agent with no policy yet; "
                                "the ledger and MCP stay on")

    remove = sub.add_parser("remove", help="Clear the plugin options and the settings-file variables")
    remove.add_argument("--mcp-only", action="store_true",
                        help="Turn off only the plugin's Mezmo MCP server, and remove a user-scope one an earlier setup added")

    sub.add_parser("saved-key", help="Whether the Codex setup saved a Mezmo key in the macOS Keychain; never prints it")

    status = sub.add_parser("status", help="Show where the configuration comes from and the last result")
    status.add_argument("--json", action="store_true")
    status.add_argument("--state-dir", type=pathlib.Path,
                        help="Where the hook keeps session status files (default: ~/.mezmo/governance/sessions)")

    check = sub.add_parser("check", help="Check the service account token against governance and the ledger; records nothing")
    mc.add_key_arguments(check, "Service account token to check (default: the configured one, when readable)")
    check.add_argument("--api-url", help="Mezmo API URL (default: the configured URLs)")

    managed = sub.add_parser("managed", help="Add the variables to a managed-settings document")
    mc.add_key_arguments(managed, "Service account token (default: $MEZMO_GOVERNANCE_ACCESS_KEY or $MEZMO_GOVERNANCE_TOKEN)")
    managed.add_argument("--api-url", default=DEFAULT_API_URL, help=api_help)
    managed.add_argument("--required", action="store_true", help="Deny every Bash and MCP tool call when governance isn't configured")
    managed.add_argument("--output", type=pathlib.Path, help="Write, or merge into, this file instead of printing")
    return parser


def _remove_user_server(claude: ClaudeRunner, existing: Mapping[str, Any]) -> bool:
    """Remove the user-scope mezmo server, and whether it's gone: Claude Code no longer lists it there."""
    code, _ = claude(["mcp", "remove", mcp_config.SERVER, "-s", "user"], None)
    after = mcp_config.server_info(claude)
    return code == 0 and (after is None or after.get("scope") != "user")


def _kept_other_server(existing: Mapping[str, Any], mcp_url: str, aside: str) -> str:
    """The line that says a user-scope mezmo server at another URL stays, and how to remove it."""
    return (f"Kept the user-scope {mcp_config.SERVER} MCP server at {existing.get('url')}: it connects to another "
            f"Mezmo MCP than {mcp_url}, so this setup leaves it. {aside}If you no longer use it, remove it: "
            f"claude mcp remove {mcp_config.SERVER} -s user")


def _codex_api_url(environ: Mapping[str, str]) -> Optional[str]:
    """The api_url the Codex setup saved in ~/.mezmo/codex.json, or None for production or no file."""
    home = environ.get("HOME") or str(pathlib.Path.home())
    try:
        value = json.loads((pathlib.Path(home) / ".mezmo" / "codex.json").read_text(encoding="utf-8")).get("api_url")
    except (OSError, ValueError, AttributeError):
        return None
    return value.strip().rstrip("/") or None if isinstance(value, str) else None


def _key_from(args_key: Optional[str], environ: Mapping[str, str]) -> Optional[str]:
    return args_key or next((value for value in (gh.resolve_env(k, environ) for k in KEY_ENVS) if (value or "").strip()), None)


def main(
    argv: Optional[Sequence[str]] = None,
    environ: Optional[Mapping[str, str]] = None,
    send: Transport = mc.http_request,
    claude: ClaudeRunner = run_claude,
    managed_files: Optional[Sequence[pathlib.Path]] = None,
    project_dir: Optional[pathlib.Path] = None,
) -> int:
    environ = os.environ if environ is None else environ
    args = _build_parser().parse_args(argv)
    settings_file = args.settings_file or mc.default_settings_path(environ)
    managed_files = default_managed_files() if managed_files is None else managed_files
    # Set once the key is in the plugin options or settings: every later step only warns, so a caller
    # such as signup never reads a saved key as a failed save.
    saved = False
    try:
        if args.command in ("preflight", "configure"):
            preflight(claude, args.plugin_id, args.store)
            if args.command == "preflight":
                print("Ready: Python 3.9+, Claude Code 2.1.295+, and the requested configuration store are available.")
                return 0
        if args.command == "configure":
            key = _key_from(mc.key_argument(args), environ)
            if not key:
                print("Error: no service account token. Pass --key or set MEZMO_GOVERNANCE_ACCESS_KEY.", file=sys.stderr)
                return EXIT_USAGE
            if args.store == "plugin":
                # plugin.json sends the MCP header as "Bearer <option>": a pasted "Bearer " or "Token " saved
                # with the key would double it. The bare key the hooks send as "Token <key>" is checked here too.
                key = mcp_config.clean_key(key)
            options = plugin_options(claude, args.plugin_id) if args.store == "plugin" else None
            legacy = (options or {}).get("legacy_url") or legacy_url_option(cco.read_settings(settings_file), args.plugin_id)
            api = api_base(args.api_url or legacy or DEFAULT_API_URL)
            url, ledger = governance_url(api), ledger_url(api)
            mcp_url = None
            if not args.no_mcp:
                mcp_url = mcp_config.mcp_url(args.mcp_url) if args.mcp_url else mcp_config.url_for_api(api)
                if mcp_url is None:
                    print(f"Error: {api} isn't the production API, so give its Mezmo MCP URL with --mcp-url, "
                          "or leave MCP out with --no-mcp. Nothing was saved.", file=sys.stderr)
                    return EXIT_USAGE
            if args.mcp_only and (args.no_mcp or args.store != "plugin"):
                print("Error: --mcp-only saves the key for the plugin's MCP server, so it can't go with --no-mcp "
                      "or --store settings.", file=sys.stderr)
                return EXIT_USAGE
            if args.governance_off and (args.mcp_only or args.store != "plugin"):
                print("Error: --governance-off turns off the plugin's Governance switch, so it can't go with "
                      "--mcp-only or --store settings.", file=sys.stderr)
                return EXIT_USAGE
            if args.governance_off:
                # The hook reads these before the switch (governance_hook.load_config): with one set, the
                # switch turns nothing off, so saving it would claim a check is off that still runs.
                # The project's files too: a Claude session started in this folder applies them, though a
                # plain terminal's shell holds none of their keys.
                environment = {name: value for name in KEY_ENVS + (REQUIRED_ENV,)
                               if (value := gh.resolve_env(name, environ)) is not None}
                managed_unread: List[str] = []
                settings = settings_envs(cco.read_settings(settings_file), managed_files,
                                         f"user settings ({settings_file})", unread=managed_unread)
                project, unread = project_settings_envs(project_dir or pathlib.Path.cwd())
                # Only the value Claude Code applies counts: a project "" drops a user settings key.
                sources_off = winning_values(settings[:-1] + project + settings[-1:] + [("the environment", environment)],
                                             KEY_ENVS + (REQUIRED_ENV,))
                held = managed_unread + unread + keys_in_effect(sources_off)
                required = required_in_effect(sources_off)
                if held:
                    print(f"Not saved. {'; '.join(held)} keep the Mezmo Governance check on: the hook reads a key "
                          "there before the plugin's Governance switch, so --governance-off turns nothing off. "
                          "Remove them, then run this again.", file=sys.stderr)
                if required:
                    # With the switch off and no key, the hook denies every governed call while this is on.
                    print(f"Not saved. {'; '.join(required)} requires Mezmo Governance: with the Governance "
                          "switch off, the hook would deny every Bash and MCP tool call. Unset it, or turn "
                          "Governance on, then run this again.", file=sys.stderr)
                if held or required:
                    return EXIT_KEY_IN_EFFECT
            ledger_result = None
            if args.governance_off and not args.skip_check:
                # An agent with no policy answers 403 EPOLICYUNASSIGNED, so only the ledger can check the key.
                # As the sole check, a rejection or no answer saves nothing; --skip-check is the offline save.
                ledger_result = check_ledger(key, ledger, send)
                if not ledger_result.ok:
                    print(f"Not saved. {ledger_result.detail}", file=sys.stderr)
                    return EXIT_REJECTED
                print(ledger_result.detail)
            elif not args.mcp_only and not args.skip_check:
                result = check_access(key, url, send)
                if not result.ok:
                    print(f"Not saved. {result.detail}", file=sys.stderr)
                    return EXIT_REJECTED
                print(result.detail)
                ledger_result = check_ledger(key, ledger, send)
                print(ledger_result.detail)
                print(check_agent(key, url, send).detail)
            if args.store == "plugin":
                try:
                    values = {
                        KEY_OPTION: key,
                        API_URL_OPTION: "" if api == DEFAULT_API_URL else api,
                        ENABLED_OPTION: "false" if args.mcp_only or args.governance_off else "true",
                        LEDGER_ENABLED_OPTION: "false" if args.mcp_only else "true",
                    }
                    values[MCP_URL_OPTION] = mcp_url or MCP_OFF
                    save_plugin_options(claude, args.plugin_id, values)
                    saved = True
                except NotInstalled:
                    print(
                        f"The plugin {args.plugin_id} isn't installed, so its options can't be saved. Install it "
                        "(/plugin install mezmo@mezmo inside Claude Code), or run again with --store settings to keep "
                        "the key in the settings file's env instead.",
                        file=sys.stderr,
                    )
                    return EXIT_NOT_INSTALLED
                drop_legacy_url_option(settings_file, args.plugin_id)
                if legacy and not args.api_url:
                    print(f"Moved the governance_url option ({legacy}) to api_url ({api}).")
                where = f"plugin options; the key is {OPTION_KEY[1:-1]}"
            else:
                settings = cco.read_settings(settings_file)
                env = dict(settings.get("env") or {})
                for name in (URL_ENV, LEDGER_URL_ENV) + KEY_ENVS:
                    env.pop(name, None)
                if api != DEFAULT_API_URL:
                    env[URL_ENV] = url
                    env[LEDGER_URL_ENV] = ledger
                env[KEY_ENVS[0]] = key
                cco.write_settings(settings_file, {**settings, "env": env})
                saved = True
                where = f"the env block of {settings_file}"
            print(f"Saved Mezmo service account token {mc.mask(key)} for {api} in {where}.")
            if args.store == "plugin":
                warning = setup_notice.override_warning(
                    setup_notice.overrides(environ, key=key, api=api, mcp_url=mcp_url or MCP_OFF))
                if warning:
                    print(f"Warning: {warning}")
            # The hooks and the MCP server read settings env before the plugin options, so say what still wins.
            # A Claude session started in this folder lays its project settings over the user settings.
            unread: List[str] = []
            envs = settings_envs(cco.read_settings(settings_file), managed_files,
                                 f"user settings ({settings_file})", unread=unread)
            project, project_unread = project_settings_envs(project_dir or pathlib.Path.cwd())
            for line in unread + project_unread:
                print(f"Warning: {line}, may override the key or URL just saved.")
            for warning in settings_overrides(
                envs[:-1] + project + envs[-1:],
                key=key, api=api, mcp_url=(mcp_url or MCP_OFF) if args.store == "plugin" else None,
            ):
                print(f"Warning: {warning}")
            if args.mcp_only:
                print("Mezmo Governance and the ledger are off: the key is saved for Mezmo MCP only.")
            elif args.governance_off:
                print("The Mezmo Governance check is off until this agent has a policy: with none, Mezmo answers "
                      "EPOLICYUNASSIGNED and the hook would block every Bash and MCP call. Once a policy is "
                      "published and assigned, set governance_enabled to true (/plugin configure mezmo@mezmo).")
                print(f"The Mezmo ledger is on: every tool call is recorded at {ledger}.")
            else:
                print(f"Mezmo Governance is on: every Bash and MCP tool call is checked at {url} before it runs.")
                print(f"The Mezmo ledger is on: every tool call is recorded at {ledger} (Bash and MCP calls with their arguments and output; other built-in tools with only their path, URL host or description and whether they worked). "
                      "Set the plugin's ledger_enabled option to false to turn it off.")
            if ledger_result is not None and not ledger_result.ok:
                print("Warning: the ledger check failed, so records wait in the retry file until the ledger takes them.")
            if not mcp_url and args.store == "plugin":
                print("Mezmo MCP is off: the plugin's mezmo server connects nowhere. Set the plugin's MCP URL to turn it on.")
                print("Run /reload-plugins (or start a new Claude Code session) to apply it.")
                return 0
            if mcp_url and args.store == "plugin":
                # The plugin declares the server from these options, so there's nothing to add, and a
                # user-scope server an earlier setup added would only duplicate its tools.
                mcp_ok = True
                if not args.skip_check:
                    mcp_check = mcp_config.check_key(mcp_config.clean_key(key), send, mcp_url)
                    mcp_ok = mcp_check.ok
                    if not mcp_ok:
                        print(f"Warning: Mezmo MCP at {mcp_url} didn't accept the key: {mcp_check.detail}")
                existing = mcp_config.server_info(claude)
                if existing is not None and existing.get("scope") == "user" and not mcp_config.same_url(existing, mcp_url):
                    # Another URL may be another environment, such as a dev server the person uses: never remove it.
                    print(_kept_other_server(existing, mcp_url, "Its tools sit beside the plugin's. "))
                elif existing is not None and existing.get("scope") == "user" and not mcp_ok:
                    # The plugin's server isn't proven to work, so keep the one that may still work.
                    print(f"Kept the user-scope {mcp_config.SERVER} MCP server an earlier setup added "
                          f"({existing.get('url')}), as the MCP check failed. Once the plugin's server connects, "
                          f"remove it: claude mcp remove {mcp_config.SERVER} -s user")
                elif existing is not None and existing.get("scope") == "user":
                    if _remove_user_server(claude, existing):
                        print(f"Removed the user-scope {mcp_config.SERVER} MCP server an earlier setup added "
                              f"({existing.get('url')}): the plugin brings its own.")
                    else:
                        print(f"Warning: couldn't remove the user-scope {mcp_config.SERVER} MCP server an earlier setup "
                              f"added; it duplicates the plugin's tools. Remove it: claude mcp remove {mcp_config.SERVER} -s user")
                elif existing is not None:
                    print(f"Note: Claude Code also has an MCP server called {mcp_config.SERVER} in {existing.get('scope')} "
                          "scope, from a project's .mcp.json or local config. Remove it there to avoid duplicate tools.")
                print(f"Mezmo MCP: the plugin connects to {mcp_url} with this key.")
                print("Run /reload-plugins (or start a new Claude Code session) to apply it.")
                return 0
            connected = False
            existing = mcp_config.server_info(claude) if mcp_url else None
            if mcp_url and existing is not None and existing.get("scope") == "user" \
                    and not mcp_config.same_url(existing, mcp_url):
                print(f"Warning: {_kept_other_server(existing, mcp_url, '')}, then run /mezmo:setup mcp to connect "
                      f"{mcp_url}.")
            elif mcp_url:
                connected = mcp_config.connect(mcp_config.clean_key(key), mcp_url, claude, send,
                                               force=True, check=not args.skip_check, restart=False) == 0
                if not connected:
                    print("Warning: Mezmo MCP isn't connected, so Claude can't read the ledger. Governance and the "
                          "ledger are set up. Run /mezmo:setup mcp to connect it.")
            # The session that ran setup has neither the new settings nor the MCP server's tools.
            print("Restart Claude Code (`claude --continue` keeps this conversation) to apply it and to use the Mezmo MCP."
                  if connected else "Start a new Claude Code session to apply it.")
            return 0

        if args.command == "saved-key":
            if not mc.saved_key_present():
                print("No Mezmo key is saved on this machine." if mc.is_macos()
                      else "A saved Mezmo key is looked up only in the macOS Keychain, so not on this system.")
                return EXIT_NO_SAVED_KEY
            print("A Mezmo key is saved on this machine: the Codex setup keeps it in the macOS Keychain.")
            codex_api = _codex_api_url(environ)
            print(f"Codex uses it with the Mezmo API URL {codex_api}." if codex_api
                  else f"Codex uses it with the production Mezmo API URL, {DEFAULT_API_URL}.")
            return 0

        if args.command == "remove" and args.mcp_only:
            failed = []
            try:
                if removal_left(plugin_options(claude, args.plugin_id)):
                    # A full remove left its placeholder and marker: MCP_OFF there would make the
                    # placeholder read as a real key with every switch off.
                    print("The plugin's Mezmo MCP server is already off: an earlier remove turned it off.")
                else:
                    save_plugin_options(claude, args.plugin_id, {MCP_URL_OPTION: MCP_OFF})
                    print("Turned off the plugin's Mezmo MCP server: its MCP URL is now off, so it connects nowhere.")
            except NotInstalled:
                # Loaded with --plugin-dir: no options to save, but an earlier server may still need removing.
                print(f"The plugin {args.plugin_id} isn't installed from a marketplace, so it has no options to turn off.")
            except (RuntimeError, OSError):
                failed.append("the plugin's Mezmo MCP server is still on")
            existing = mcp_config.server_info(claude)
            if existing is not None and existing.get("scope") == "user":
                if _remove_user_server(claude, existing):
                    print(f"Removed the user-scope {mcp_config.SERVER} MCP server an earlier setup added ({existing.get('url')}).")
                else:
                    failed.append(f"the user-scope {mcp_config.SERVER} MCP server is still there")
            print("Run /reload-plugins (or start a new Claude Code session) to apply it.")
            if failed:
                print(f"Removal incomplete: {'; '.join(failed)}. Retry /mezmo:remove mcp.", file=sys.stderr)
                return EXIT_ERROR
            return 0

        if args.command == "remove":
            removed = []
            options, plugin_error = available_plugin_options(claude, args.plugin_id)
            # A disabled plugin can still hold a real token. The CLI hides sensitive
            # values, so always overwrite a configured key, even on repeated removal.
            if options and (options["key_set"] or options["api_url"]):
                try:
                    save_plugin_options(claude, args.plugin_id, {
                        KEY_OPTION: REMOVED_KEY, API_URL_OPTION: "", ENABLED_OPTION: "false", LEDGER_ENABLED_OPTION: "false",
                        # The plugin's MCP server would otherwise keep connecting, with the placeholder as its key;
                        # the marker, not MCP_OFF, tells status the key is the placeholder.
                        MCP_URL_OPTION: MCP_REMOVED,
                    })
                    removed.append(f"the {args.plugin_id} plugin options (the saved key is overwritten)")
                except (RuntimeError, OSError, NotInstalled):
                    plugin_error = "Could not clear the plugin configuration; its saved token may remain."
            settings = cco.read_settings(settings_file)
            env = dict(settings.get("env") or {})
            dropped = [k for k in SETTINGS_KEYS if k in env]
            if dropped:
                for name in dropped:
                    del env[name]
                updated = {**settings, "env": env} if env else {k: v for k, v in settings.items() if k != "env"}
                cco.write_settings(settings_file, updated)
                removed.append(f"{', '.join(dropped)} from {settings_file}")
            print(f"Removed {' and '.join(removed)}." if removed else "No settings were removed." if plugin_error else "Mezmo Governance had nothing to remove.")
            still = [name for name, _ in env_sources({}, environ, managed_files)]
            if still:
                print(f"Still set by {', '.join(still)}; only whoever set those can remove them.")
            print("Start a new Claude Code session to apply it.")
            if plugin_error:
                print(f"Removal incomplete: {plugin_error} Retry removal when Claude configuration is available.", file=sys.stderr)
                return EXIT_ERROR
            return 0

        settings = cco.read_settings(settings_file)
        sources = env_sources(settings, environ, managed_files)

        if args.command == "status":
            options, plugin_error = available_plugin_options(claude, args.plugin_id)
            report = resolve(sources, options)
            if plugin_error and not report["configured"]:
                report["configured"] = None
            report["plugin_error"] = plugin_error
            report.pop("readable_key")
            report["required_by"] = is_required(sources)
            report["plugin_installed"] = None if plugin_error else options is not None
            state_dir = args.state_dir or pathlib.Path(gh.resolve_env("MEZMO_GOVERNANCE_STATE_DIR", environ) or DEFAULT_STATE_DIR)
            session = latest_session(pathlib.Path(state_dir).expanduser())
            report["latest_session"] = None if session is None else {
                "session_id": session.get("session_id"),
                "updated": session.get("updated"),
                "counts": session.get("counts") or {},
                "pending": len(session.get("pending") or {}),
            }
            report["last_result"] = (session or {}).get("last")
            report["this_session"] = this_session(environ)
            # Other sessions run at the same time: the fields above may be theirs, these never are.
            own = session_state(pathlib.Path(state_dir).expanduser(), report["this_session"])
            report["this_session_last_result"] = _dict_or_none(own.get("last"))
            ledger = ledger_report(sources, options, environ)
            ledger.pop("readable_key")
            ledger["last_send"] = latest_ledger_send(pathlib.Path(state_dir).expanduser())
            ledger["this_session_last_send"] = _dict_or_none(own.get(LAST_SEND_FIELD))
            ledger["last_send_ok"], last_send_line = describe_last_send(ledger["last_send"])
            report["ledger"] = ledger
            report["warnings"] = ledger_leftovers(settings, environ, managed_files)
            if args.json:
                print(json.dumps(report, indent=2))
                return 0
            if report["configured"]:
                print("A Governance token is configured, but the plugin state is unknown." if plugin_error
                      else "Mezmo Governance is on: every Bash and MCP tool call is checked before it runs.")
                print(f"  URL:        {report['url']}")
                print(f"  Service account token: {report['key']}, from {report['source']}")
            elif plugin_error:
                print("Mezmo Governance state is unknown: plugin configuration could not be read.")
            elif report["required_by"]:
                print(f"Mezmo Governance is required by {report['required_by']} but not configured: every Bash and MCP tool call is denied.")
            elif report["switched_off"]:
                print("Mezmo Governance is switched off in the plugin options: Bash and MCP tool calls run without a governance check.")
                print(f"  URL:        {report['url']}")
                print(f"  Service account token: {report['key']}, from {report['source']}")
            else:
                print("Mezmo Governance is off: tool calls run without a governance check.")
            if report["required_by"] and report["configured"]:
                print(f"  Required by {report['required_by']}.")
            if plugin_error:
                print(f"  Warning: {plugin_error}")
            latest = report["latest_session"]
            if latest:
                counts = latest["counts"]
                line = (f"  Latest session ({latest['updated']}): {counts.get('allowed', 0)} allowed, "
                        f"{counts.get('denied', 0)} denied, {counts.get('expired', 0)} not decided in time, "
                        f"{counts.get('errors', 0)} errors")
                if latest["pending"]:
                    line += f", {latest['pending']} waiting for a person"
                print(line)
            last = report["last_result"]
            if last:
                detail = f": {last['detail']}" if last.get("detail") else ""
                who = " (decided by a person)" if last.get("by_person") else ""
                print(f"  Last check: {last.get('ts')} {last.get('tool')} {last.get('outcome')}{who}{detail}")
            if ledger["on"]:
                print(f"The Mezmo ledger is on ({ledger['why']}): every tool call is recorded (Bash and MCP calls with their arguments and output; other built-in tools with only their path, URL host or description and whether they worked).")
                print(f"  URL:        {ledger['url']}")
                print(f"  Service account token: {ledger['key']}, from {ledger['source']}")
            else:
                print(f"The Mezmo ledger is off: {ledger['why']}.")
            if ledger["on"] or ledger["last_send"]:
                failed = "FAIL: " if ledger["last_send_ok"] is False else ""
                print(f"  {failed}Ledger: {last_send_line}")
            print(f"  Waiting in the retry file ({ledger['retry_file']}): {ledger['waiting']}")
            if report["this_session"]:
                print(f"This session: {report['this_session']}. Read back its calls with the Mezmo MCP tool"
                      f" list_ledger_entries with session_id {report['this_session']}.")
            else:
                print(f"This session: unknown ({SESSION_ENV} is unset or not an id). Ask the person for the session id"
                      " before reading the ledger.")
            for warning in report["warnings"]:
                print(f"Warning: {warning}")
            return 0

        if args.command == "check":
            # A readable token wins over plugin options, just as it does in the hook.
            options, plugin_error = available_plugin_options(claude, args.plugin_id)
            report = resolve(sources, options)
            key = _key_from(mc.key_argument(args), {}) or report["readable_key"]
            if not key:
                if plugin_error:
                    print(f"Cannot check the token: {plugin_error} Supply --key-file or a configured environment token.", file=sys.stderr)
                    return EXIT_ERROR
                # A key saved with the switch off (--governance-off, --mcp-only) is still a saved key.
                if report["configured"] or holds_key(options):
                    # Not a failure: /mezmo:test runs check, and a failed exit would land in the ledger.
                    print("skip  the service account token is a sensitive plugin option, which this script can't "
                          "read. status shows the hooks' last result; pass --key-file to check the token itself.")
                    return 0
                print("Error: Mezmo Governance isn't configured.", file=sys.stderr)
                return EXIT_USAGE
            api = api_base(args.api_url) if args.api_url else None
            url = governance_url(api) if api else report["url"] or DEFAULT_URL
            result = check_access(key, url, send)
            print(f"{'ok  ' if result.ok else 'FAIL'}  {url}  key {mc.mask(key)}  {result.detail}")
            ledger = ledger_report(sources, options, environ)
            if ledger["switched_off"] and not api:
                print(f"skip  the Mezmo ledger is off: {ledger['why']}")
                return 0 if result.ok else EXIT_REJECTED
            ledger_key = _key_from(mc.key_argument(args), {}) or ledger["readable_key"] or key
            ledger_target = ledger_url(api) if api else ledger["url"] or ledger_url(_option_api_url(options))
            ledger_result = check_ledger(ledger_key, ledger_target, send)
            print(f"{'ok  ' if ledger_result.ok else 'FAIL'}  {ledger_target}  key {mc.mask(ledger_key)}  {ledger_result.detail}")
            return 0 if result.ok and ledger_result.ok else EXIT_REJECTED

        if args.command == "managed":
            if args.key_file and not args.output:
                raise ValueError("--output is required with --key-file; do not print managed credentials.")
            key = _key_from(mc.key_argument(args), environ)
            if not key:
                print("Error: no service account token. Pass --key or set MEZMO_GOVERNANCE_ACCESS_KEY.", file=sys.stderr)
                return EXIT_USAGE
            api = api_base(args.api_url)
            env = {URL_ENV: governance_url(api), KEY_ENVS[0]: key, LEDGER_URL_ENV: ledger_url(api)}
            if args.required:
                env[REQUIRED_ENV] = "1"
            if not args.output:
                print(json.dumps({"env": env}, indent=2))
                return 0
            document = cco.read_settings(args.output) if args.output.exists() else {}
            # Replace this script's keys, so a rerun without --required drops it; keep the rest,
            # such as the telemetry keys claude_code_otel.py managed writes to the same file.
            kept = {k: v for k, v in (document.get("env") or {}).items() if k not in SETTINGS_KEYS}
            document["env"] = {**kept, **env}
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
            os.chmod(args.output, 0o600)
            print(f"Added Mezmo Governance and the Mezmo ledger ({mc.mask(key)}) to {args.output}. It contains the service account token; handle it like a secret.")
            return 0
    except UnsupportedRuntime as err:
        print(f"Setup stopped: {err} No token was checked or saved.", file=sys.stderr)
        return EXIT_UNSUPPORTED
    except (NotInstalled, RuntimeError, cco.SettingsError, OSError, ValueError) as err:
        if saved:
            print(f"Warning: the key is saved, but a step after the save stopped: {mc.redact(str(err), key)}")
            print("Run /reload-plugins (or start a new Claude Code session) to apply it.")
            return 0
        if isinstance(err, NotInstalled):
            print(f"Plugin {args.plugin_id} is not installed. Install mezmo@mezmo, or explicitly choose --store settings for a supported --plugin-dir session (plaintext token).", file=sys.stderr)
            return EXIT_NOT_INSTALLED
        print(f"Error: {err}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        mc.cleanup_key_file(args)
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
