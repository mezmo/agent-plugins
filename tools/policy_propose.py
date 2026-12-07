"""`policy propose --agent ID`: a rules file for `policy apply --rules`, learned from the agent's Ledger records.

It reads the agent's Claude Code tool calls from GET /v1/audit/events over the last WINDOW_DAYS and writes one
allow rule per learnable Bash program the agent ran, and one per MCP server the person named with
--mcp-server, with approval_required as the default. A call is evidence only when every part of it says so:

- the gateway stamped the record with the agent's service account (extra.access_subject_id, type service),
  which is how Mezmo Governance itself finds the agent: the plugin cannot forge it, and two Claude Code
  agents in one account each keep their own records;
- it is a `ran` record with exit_status 0, decided_by_person false (no person answered a Governance hold),
  and key_source "option" (the hook's key is the plugin option's), paired by call_id with its `started`
  record, a Bash call whose arguments hold the whole command as JSON;
- the ran record's input_digest is the digest of those arguments: another hook can rewrite a call after
  its start was recorded, and the end of `rtk git status` pairs with the start of `git status`;
- the command is one simple command, as the hook's parser reads it (governance_hook._Scanner): one
  part and no separator at all, so no `;`, `&&`, `||`, `|`, `|&`, `&` or newline. A compound command's
  exit status need not be its first program's: `grep -q x /dev/null; true` exits 0 after grep failed.
  A subshell, a substitution, a variable or a heredoc leaves no readable program, so it is skipped too;
- the program, as the hook sends it, is on LEARNABLE: a fixed set of programs that read or print and run
  nothing they are given, such as ls, cat, grep and jq. No deny list can name every program that runs
  other code: `make` runs a Makefile, `pytest` a conftest.py, `git` its hooks and aliases. The name must
  match exactly, so `RM`, `Make` and a path such as `./ls` are skipped.

An MCP call carries the same evidence: a ran record (an isError result or a PostToolUseFailure ends as
agent.tool_call.failed, which propose never reads), its started record's arguments whole, and the ran
record's input_digest the digest of those arguments. Its server must be one the person named, Mezmo's own
too, and its tool a read: read_tool says which. Each named server gets one rule, its namespace and the
tools learned, with no argument checks. A server not named is only counted.

A record that is missing any of these is skipped, never read as a pass. A record whose key came from an
environment variable stops the run: that key keeps the hook on whatever the plugin options say, so the
records need not be this agent's own setup. Every line goes through policy_rules.masked. The file is
created with O_EXCL under a name with the time, so a run never overwrites a file, its own or a person's.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlencode

import policy_rules
from policy_rules import Refused, shaped

AUDIT_PATH = "/v1/audit/events"
APPLICATION = "mezmo-claude-code-plugin"
STARTED, RAN = "agent.tool_call.started", "agent.tool_call.ran"
BASH = ("claude_code", "Bash")  # (tool_namespace, tool_name) of a Bash call
WINDOW_DAYS = 30
PAGE_SIZE = 1000  # audit-service's largest page
MAX_PAGES = 20  # past this many the run stops paging and says so: older calls only add rules
# The only programs propose learns: each reads or prints and runs nothing it is given. A deny list cannot
# name every program that runs other code (pytest runs conftest.py, git its hooks and aliases, tar
# --to-command), so anything not here is skipped. Left out on doubt: sort (--compress-program), rg (--pre),
# yq, file (-z), uniq (writes its output file), hostname (sets it), diff (--output writes a file), date
# (-s sets the clock). The name must match exactly: on macOS
# RM runs rm, and on a case-sensitive disk LS is another program; a path names a file the evidence did not pin.
LEARNABLE = frozenset({
    "basename", "cat", "cmp", "cut", "df", "dirname", "du", "echo", "egrep", "fgrep", "grep", "head", "id",
    "jq", "ls", "printf", "pwd", "realpath", "stat", "tail", "tr", "uname", "wc", "which", "whoami",
})
SAFE_NAME = re.compile(r"[^A-Za-z0-9_-]")
# An MCP tool is learned only when its first word is one of these and no word is in WRITE_WORDS. Left out:
# fetch (a URL can change state), query (SQL can write), watch (it may not end) and find. The write words
# catch a name that reads and then writes, such as get_or_create; no such list is complete, which is why
# only servers the person names are learned.
READ_VERBS = frozenset({"get", "list", "search", "read", "describe", "show"})
WRITE_WORDS = frozenset({
    "add", "append", "apply", "approve", "cancel", "clear", "commit", "copy", "create", "delete", "deploy",
    "disable", "drop", "edit", "enable", "exec", "execute", "insert", "install", "invoke", "kill", "merge",
    "modify", "move", "patch", "post", "publish", "purge", "push", "put", "remove", "rename", "replace", "reset",
    "restart", "rollback", "run", "save", "scale", "send", "set", "start", "stop", "submit", "terminate",
    "trigger", "truncate", "undo", "uninstall", "update", "upload", "upsert", "write",
})
# The tool names read_tool reads: a letter, then letters, digits, _, - and . only.
TOOL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,127}")

# (what, path and query) -> (status, body): one GET against the API's origin.
AuditGet = Callable[[str, str], Tuple[int, Any]]


def load_hook() -> Any:
    """The Claude Code governance hook, whose bash_items splits a command as the hook sends it."""
    path = Path(__file__).resolve().parent.parent / "claude-code" / "scripts" / "governance_hook.py"
    spec = importlib.util.spec_from_file_location("claude_code_governance_hook", path)
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


HOOK = load_hook()


def simple(command: str) -> bool:
    """Whether COMMAND is one simple command: the hook's parser reads one part and no separator, not even a
    trailing `;` or `&`, so its exit status is that part's program's. A command it cannot split is not."""
    try:
        scanner = HOOK._Scanner(command)
        parts = scanner.run()
    except Exception:  # noqa: BLE001
        return False
    return len(parts) == 1 and scanner.after is None


def tool_words(name: str) -> List[str]:
    """NAME's words, in lower case: a word ends at _, -, . or a change from lower case or a digit to upper case,
    and an upper-case run before a capitalized word is a word (getURLList: get, url, list)."""
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name)
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", spaced)
    return [word.lower() for word in re.split(r"[^A-Za-z0-9]+", spaced) if word]


def read_tool(name: Any) -> bool:
    """Whether an MCP tool NAME reads only, by its name: its first word a read verb, no word a write word.
    A name of another shape, or one shaped like a Mezmo key, is not read: the rule would carry it."""
    if not isinstance(name, str) or not TOOL_NAME.fullmatch(name) or policy_rules.KEY_SHAPE.search(name):
        return False
    words = tool_words(name)
    return bool(words) and words[0] in READ_VERBS and not WRITE_WORDS.intersection(words)


def check_servers(servers: List[str]) -> List[str]:
    """The --mcp-server names, checked: each a server's name as the Ledger records it."""
    for server in servers:
        if not isinstance(server, str) or not server.strip() or server != server.strip() \
                or server.startswith(HOOK.MCP_TOOL_PREFIX):
            raise Refused("give --mcp-server the server's name as the Ledger records it, such as kubernetes")
        if server.lower() == BASH[0]:
            raise Refused(f"--mcp-server {BASH[0]} names the agent's own tools, not an MCP server")
    return sorted(set(servers))


def first_program(command: str) -> Optional[str]:
    """The program of the command's first part as the hook sends it, or None when the hook cannot read that
    part. The hook sends `nohup ls` as ls: the rule on ls matches it."""
    items = HOOK.bash_items({"command": command})
    if not items:
        return None
    program = items[0]["arguments"].get("program")
    return program if isinstance(program, str) and program else None


def find_agent(records: list, wanted: str, show: str = "./mezmo-governance policy show") -> dict:
    """The active agent whose agent_id is WANTED, with its service account."""
    found = [record for record in records if record.get("agent_id") == wanted and record.get("status", "active") == "active"]
    if not found:
        raise Refused(f"no active Mezmo agent has that agent_id; {show} lists them")
    shaped("the agent's service_account_id", found[0].get("service_account_id"), str, True)
    return found[0]


def read_events(get: AuditGet, query: Dict[str, str], say: Callable[[str], None]) -> List[Any]:
    """Every event the query selects, newest first, following next_cursor up to MAX_PAGES. A reply of another
    shape, or a cursor seen before, stops the run: the list would be unknown."""
    events: List[Any] = []
    seen: set = set()
    cursor: Optional[str] = None
    for page in range(MAX_PAGES):
        status, body = get("read the Ledger", f"{AUDIT_PATH}?{urlencode({**query, **({'cursor': cursor} if cursor else {})})}")
        if status != 200:
            raise Refused(f"read the Ledger: GET {AUDIT_PATH} answered HTTP {status}; nothing written")
        body = shaped("Ledger page", body, dict, True)
        events += shaped("Ledger page's events", body.get("events"), list, True)
        cursor = shaped("Ledger page's next_cursor", body.get("next_cursor"), str)
        if not cursor:
            return events
        if cursor in seen:
            raise Refused("the Ledger's next_cursor repeats, so the list is unknown; nothing written")
        seen.add(cursor)
    say(f"note  stopped after {MAX_PAGES} pages ({len(events)} records); older calls were not read")
    return events


def bound(record: Any, subject: str) -> Optional[dict]:
    """The record's extra when the gateway stamped it with the agent's service account and the plugin wrote it."""
    if not isinstance(record, dict):
        return None
    extra = record.get("extra")
    application = record.get("application")
    if not isinstance(extra, dict) or not isinstance(application, dict) or application.get("name") != APPLICATION:
        return None
    if extra.get("access_subject_type") != "service" or extra.get("access_subject_id") != subject:
        return None
    if extra.get("agent") != "claude_code" or not isinstance(extra.get("call_id"), str):
        return None
    return extra


def arguments_of(started: dict) -> Optional[dict]:
    """The whole input a started record's arguments hold; None when they were cut or are of another shape."""
    try:
        arguments = json.loads(started.get("arguments"))
    except (TypeError, ValueError):
        return None
    return arguments if isinstance(arguments, dict) else None


def command_of(started: dict) -> Optional[Tuple[str, dict]]:
    """(the Bash command, the whole input) a started record's arguments hold; None when they were cut or are of
    another shape."""
    arguments = arguments_of(started)
    command = arguments.get("command") if arguments is not None else None
    return (command, arguments) if isinstance(command, str) and command.strip() else None


def ran_as_started(extra: dict, arguments: dict, tool: Tuple[str, str] = BASH) -> Optional[str]:
    """None when the ran record's input_digest is the started input's, else why the call is skipped. Another hook
    can rewrite a call after its start was recorded (`git status` to `rtk git status`): its end still pairs with
    the start, but the start's program never ran."""
    what = "command" if tool == BASH else "call"
    digest = extra.get("input_digest")
    if not isinstance(digest, str) or not digest:
        return f"no record of the {what} that ran (an older plugin)"
    if digest != HOOK.call_digest(*tool, arguments):
        return f"the {what} that ran is not the one started"
    return None


def evidence(extra: dict, started: Dict[str, dict]) -> Optional[str]:
    """Why the ran record is no evidence of a call nobody decided, run with the option's key; None when it is."""
    if extra.get("key_source") == "env":
        return "key from an environment variable"
    if extra.get("key_source") != "option":
        return "no key source (an older plugin)"
    if extra.get("decided_by_person") is True:
        return "a person decided it"
    if extra.get("decided_by_person") is not False:
        return "unknown who decided it"
    if type(extra.get("exit_status")) is not int or extra["exit_status"] != 0:
        return "no exit status 0"
    if extra["call_id"] not in started:
        return "no started record"
    return None


def learn_mcp(extra: dict, start: dict) -> Optional[str]:
    """Why an MCP call from a named server is not learned; None when it is."""
    tool = (extra["tool_namespace"], extra.get("tool_name"))
    if (start.get("tool_namespace"), start.get("tool_name")) != tool:
        return "the started record is another tool"
    arguments = arguments_of(start)
    if arguments is None:
        return "arguments cut off or unreadable"
    if not isinstance(tool[1], str):
        return f"MCP server {tool[0]}: the tool name is not a read"
    mismatch = ran_as_started(extra, arguments, tool)  # type: ignore[arg-type]
    if mismatch:
        return mismatch
    if not read_tool(tool[1]):
        return f"MCP server {tool[0]}: the tool name is not a read"
    return None


Learned = Tuple[Dict[str, int], Dict[str, Dict[str, int]], Dict[str, int]]


def learn(events: List[Any], subject: str, servers: Optional[List[str]] = None) -> Learned:
    """({program: calls}, {server: {tool: calls}}, {reason skipped: calls}) from the agent's started and ran
    records. SERVERS are the MCP servers whose read tools may be learned."""
    started: Dict[str, dict] = {}
    ran: List[dict] = []
    for record in events:
        extra = bound(record, subject)
        if extra is None:
            continue
        if record.get("event") == STARTED:
            started.setdefault(extra["call_id"], extra)
        elif record.get("event") == RAN:
            ran.append(extra)
    learned: Dict[str, int] = {}
    mcp: Dict[str, Dict[str, int]] = {}
    skipped: Dict[str, int] = {}
    named = set(servers or ())

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    for extra in ran:
        namespace = extra.get("tool_namespace")
        if (namespace, extra.get("tool_name")) == BASH:
            pass
        elif not isinstance(namespace, str) or not namespace or namespace == BASH[0]:
            skip("a built-in tool other than Bash")
            continue
        elif namespace not in named:
            skip(f"MCP server {namespace} not named with --mcp-server")
            continue
        reason = evidence(extra, started)
        if reason:
            skip(reason)
        elif namespace != BASH[0]:
            reason = learn_mcp(extra, started[extra["call_id"]])
            if reason:
                skip(reason)
            else:
                tools = mcp.setdefault(namespace, {})
                tools[extra["tool_name"]] = tools.get(extra["tool_name"], 0) + 1
        elif (started[extra["call_id"]].get("tool_namespace"), started[extra["call_id"]].get("tool_name")) != BASH:
            skip("the started record is not a Bash call")
        else:
            read = command_of(started[extra["call_id"]])
            found = first_program(read[0]) if read is not None else None
            mismatch = ran_as_started(extra, read[1]) if read is not None else None
            if found is None:
                skip("command cut off or unreadable")
            elif mismatch:
                skip(mismatch)
            elif found not in LEARNABLE:
                skip("not on the learnable list")
            elif not simple(read[0]):
                skip("not one simple command")
            else:
                learned[found] = learned.get(found, 0) + 1
    return learned, mcp, skipped


def rule_for(program: str) -> dict:
    return {"recourse": "allow", "tool": {"op": "eq", "value": "Bash"}, "namespace": {"op": "eq", "value": "claude_code"},
            "args": [{"field": "program", "op": "eq", "value": program}]}


def mcp_rule_for(server: str, tools: List[str]) -> dict:
    """One allow rule for a server's learned tools: no argument checks, as a read tool's arguments vary."""
    return {"recourse": "allow", "namespace": {"op": "eq", "value": server}, "tool": {"op": "in", "value": sorted(tools)}}


def write_new(path: Path, content: bytes) -> None:
    """Create PATH with CONTENT, never over an existing file. A failed write removes the file it created."""
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        raise Refused(f"{path.name} exists; nothing written: run again for a new name") from None
    except OSError as error:
        raise Refused(f"{path.name} could not be created ({type(error).__name__}); nothing written") from None
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(content)
    except OSError as error:
        path.unlink(missing_ok=True)
        raise Refused(f"{path.name} could not be written ({type(error).__name__}); nothing written") from None


def propose(agent_id: str, listed: Callable[[str, str], list], get: AuditGet, out_dir: Path,
            say: Callable[[str], None], now: Optional[datetime] = None, base: Optional[str] = None,
            show: str = "./mezmo-governance policy show", mcp_servers: Optional[List[str]] = None) -> Path:
    """Write the proposal for AGENT_ID and return its path. Refused names what stopped the run. BASE is the
    policy API the run read, which the printed apply command pins with --url; SHOW names the policy show for it.
    MCP_SERVERS are the servers whose read tools it may learn; none by default."""
    servers = check_servers(list(mcp_servers or []))
    now = now or datetime.now(timezone.utc)
    out = say

    def say(line: str) -> None:  # every line masked, a name never forges one
        out(policy_rules.safe(line))
    records = policy_rules.server_list(policy_rules.server_agent, shaped("agents", listed("/agent", "read agents"), list, True))
    agent = find_agent(records, agent_id, show)
    subject = agent["service_account_id"]
    since = now - timedelta(days=WINDOW_DAYS)
    query = {
        "from": since.isoformat().replace("+00:00", "Z"), "event": f"{STARTED},{RAN}", "application": APPLICATION,
        "extra.access_subject_type": "service", "extra.access_subject_id": subject, "limit": str(PAGE_SIZE),
    }
    events = read_events(get, query, say)
    learned, mcp, skipped = learn(events, subject, servers)
    # learn() never takes an env-key record: such a key keeps the hook on whatever the plugin options say. They
    # stay in the window after the key moves, so the run skips them and refuses only when nothing else is left.
    if skipped.get("key from an environment variable") and not learned and not mcp:
        raise Refused(f"{skipped['key from an environment variable']} of the agent's calls ran with a key from an "
                      "environment variable, which keeps the hook on whatever the plugin options say; set the key "
                      "only in the plugin options, let it record calls, then propose again; nothing written")
    # One rule per named server comes first: a person asked for each, and there are few.
    mcp_rules = [mcp_rule_for(server, list(mcp[server])) for server in sorted(mcp)][: policy_rules.RULES_MAX]
    mcp_calls = sum(sum(tools.values()) for tools in mcp.values())
    ranked = sorted(learned.items(), key=lambda item: (-item[1], item[0]))
    kept = ranked[: policy_rules.RULES_MAX - len(mcp_rules)]
    content = {
        "agent": agent_id,
        "default_action": {"recourse": "approval_required"},
        "description": (f"policy propose: {sum(learned.values())} Bash and {mcp_calls} MCP calls"
                        f" since {since.date().isoformat()}"),
        "rules": mcp_rules + [rule_for(program) for program, _ in kept],
    }
    stem = SAFE_NAME.sub("-", agent_id)[:policy_rules.STEM_MAX]
    path = out_dir / f"propose-{stem}-{now.strftime('%Y%m%dT%H%M%SZ')}.json"
    data = (json.dumps(content, indent=2) + "\n").encode()
    # apply reads at most FILE_MAX bytes: a file past it would be refused by the command this run prints.
    if len(data) > policy_rules.FILE_MAX:
        raise Refused(f"the proposal is {len(data)} bytes, over the {policy_rules.FILE_MAX} bytes policy apply reads; "
                      "name fewer MCP servers with --mcp-server, then propose again; nothing written")
    write_new(path, data)
    say(f"ok    read {len(events)} Ledger records of agent {agent.get('name') or agent_id} since {since.date().isoformat()}")
    for rule in mcp_rules:
        server, tools = rule["namespace"]["value"], rule["tool"]["value"]
        calls = sum(mcp[server].values())
        say(f"  allow  MCP server {server} tools {', '.join(tools)}  ({calls} call{'' if calls == 1 else 's'})")
    for program, calls in kept:
        say(f"  allow  Bash program {program}  ({calls} call{'' if calls == 1 else 's'})")
    if len(ranked) > len(kept):
        say(f"note  {len(ranked) - len(kept)} more programs left out: a policy holds {policy_rules.RULES_MAX} rules")
    for reason, calls in sorted(skipped.items()):
        say(f"  skipped {calls}: {reason}")
    rules = len(content["rules"])
    say(f"ok    wrote {path.name}: default approval_required, {rules} allow rule{'' if rules == 1 else 's'}")
    # --url pins the environment this run read: without it the apply goes to MEZMO_GOVERNANCE_URL or production,
    # and the admin key with it.
    command = (f"{policy_rules.LAUNCHER} policy apply" + (f" --url {shlex.quote(base)}" if base else "")
               + f" --rules {shlex.quote(str(path.resolve()))}")
    if policy_rules.safe(command) != command:
        # Name the part the mask would change: the URL this run was given, or the rules file's path.
        where = ("its URL holds" if base and policy_rules.safe(base) != base
                 else "the rules file's path holds")
        say("next  read it, edit it, then apply it with policy apply --url and --rules; the command is not shown:"
            f" {where} text shaped like a Mezmo key, or a control character")
    else:
        say(f"next  read it, edit it, then: {command}")
    return path
