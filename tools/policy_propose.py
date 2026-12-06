"""`policy propose --agent ID`: a rules file for `policy apply --rules`, learned from the agent's Ledger records.

It reads the agent's Claude Code tool calls from GET /v1/audit/events over the last WINDOW_DAYS and writes one
allow rule per Bash program the agent ran, with approval_required as the default. A call is evidence only when
every part of it says so:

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
- the program's canonical name (basename, with env, sudo, timeout and other wrappers stripped) is not on
  NEVER_LEARN, and the program is not shaped like a key. NEVER_LEARN holds every program whose behaviour a
  file, script or argument it runs chooses (shells, interpreters, build and package runners, container and
  remote runners): `make` once learned would run any Makefile's recipes.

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
# Wrappers run the program after them: a rule on one would allow anything it runs.
WRAPPERS = frozenset({
    "builtin", "chrt", "command", "doas", "env", "exec", "ionice", "nice", "nohup", "stdbuf", "sudo", "taskset",
    "time", "timeout", "xargs",
})
# Programs whose behaviour a file, script or argument they run chooses: a rule on the name alone would allow
# code the evidence never covered, as another checkout's Makefile runs other recipes. git stays learnable.
RUNS_WHAT_IT_IS_GIVEN = frozenset({
    # shells and interpreters
    ".", "awk", "bash", "bun", "dash", "deno", "eval", "fish", "ksh", "lua", "node", "perl", "php", "python",
    "Rscript", "ruby", "sh", "source", "zsh",
    # build and task runners
    "ant", "bazel", "cmake", "gmake", "gradle", "just", "make", "mvn", "ninja", "rake",
    # package runners and managers
    "apt", "apt-get", "brew", "bundle", "cargo", "dnf", "gem", "go", "npm", "npx", "pip", "pipx", "pnpm",
    "poetry", "uv", "uvx", "yarn", "yum",
    # container and remote runners
    "docker", "kubectl", "podman", "rsync", "scp", "ssh",
    # runners of other commands
    "find", "parallel", "watch",
})
# A versioned name runs the same thing: python3.12, pip3, lua5.4.
VERSIONED = re.compile(r"(lua|node|perl|php|pip|python|ruby)[0-9.]*")
# Never allowed by evidence alone: the rest delete, reach out or escalate.
NEVER_LEARN = WRAPPERS | RUNS_WHAT_IT_IS_GIVEN | frozenset({
    "chmod", "chown", "curl", "dd", "kill", "killall", "mkfs", "nc", "ncat", "pkill", "reboot", "rm", "rmdir",
    "shred", "shutdown", "su", "wget",
})
SAFE_NAME = re.compile(r"[^A-Za-z0-9_-]")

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


def never_learned(program: str) -> bool:
    """Whether PROGRAM, by its basename, is one no evidence makes an allow rule for."""
    name = program.rsplit("/", 1)[-1]
    return name in NEVER_LEARN or VERSIONED.fullmatch(name) is not None


def canonical(program: str, args: List[str]) -> str:
    """The program a part runs: its basename, past any wrapper and the options, assignments and durations
    the wrapper takes. A wrapper with nothing after it stays itself."""
    name = program.rsplit("/", 1)[-1]
    rest = list(args)
    while name in WRAPPERS and rest:
        word = rest.pop(0)
        if word.startswith("-") or "=" in word or re.fullmatch(r"[0-9.]+[smhd]?", word):
            continue
        name = word.rsplit("/", 1)[-1]
    return name


def simple(command: str) -> bool:
    """Whether COMMAND is one simple command: the hook's parser reads one part and no separator, not even a
    trailing `;` or `&`, so its exit status is that part's program's. A command it cannot split is not."""
    try:
        scanner = HOOK._Scanner(command)
        parts = scanner.run()
    except Exception:
        return False
    return len(parts) == 1 and scanner.after is None


def first_program(command: str) -> Optional[Tuple[str, str]]:
    """(program as the hook sends it, canonical name) of the command's first part, or None when the hook
    cannot read that part."""
    items = HOOK.bash_items({"command": command})
    if not items:
        return None
    fields = items[0]["arguments"]
    program = fields.get("program")
    if not isinstance(program, str) or not program:
        return None
    args = [value for key, value in fields.items() if re.fullmatch(r"arg_[0-9]+", key) and isinstance(value, str)]
    return program, canonical(program, args)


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


def command_of(started: dict) -> Optional[Tuple[str, dict]]:
    """(the Bash command, the whole input) a started record's arguments hold; None when they were cut or are of
    another shape."""
    try:
        arguments = json.loads(started.get("arguments"))
    except (TypeError, ValueError):
        return None
    command = arguments.get("command") if isinstance(arguments, dict) else None
    return (command, arguments) if isinstance(command, str) and command.strip() else None


def ran_as_started(extra: dict, arguments: dict) -> Optional[str]:
    """None when the ran record's input_digest is the started input's, else why the call is skipped. Another hook
    can rewrite a call after its start was recorded (`git status` to `rtk git status`): its end still pairs with
    the start, but the start's program never ran."""
    digest = extra.get("input_digest")
    if not isinstance(digest, str) or not digest:
        return "no record of the command that ran (an older plugin)"
    if digest != HOOK.call_digest(*BASH, arguments):
        return "the command that ran is not the one started"
    return None


def learn(events: List[Any], subject: str) -> Tuple[Dict[str, int], Dict[str, int]]:
    """({program: calls}, {reason skipped: calls}) from the agent's started and ran records."""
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
    skipped: Dict[str, int] = {}

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    for extra in ran:
        if (extra.get("tool_namespace"), extra.get("tool_name")) != BASH:
            skip("not a Bash call")
        elif extra.get("key_source") == "env":
            skip("key from an environment variable")
        elif extra.get("key_source") != "option":
            skip("no key source (an older plugin)")
        elif extra.get("decided_by_person") is True:
            skip("a person decided it")
        elif extra.get("decided_by_person") is not False:
            skip("unknown who decided it")
        elif type(extra.get("exit_status")) is not int or extra["exit_status"] != 0:
            skip("no exit status 0")
        elif extra["call_id"] not in started:
            skip("no started record")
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
            elif never_learned(found[1]) or never_learned(found[0]):
                skip("program never learned")
            elif policy_rules.KEY_SHAPE.search(found[0]):
                skip("program looks like a key")
            elif not simple(read[0]):
                skip("not one simple command")
            else:
                learned[found[0]] = learned.get(found[0], 0) + 1
    return learned, skipped


def rule_for(program: str) -> dict:
    return {"recourse": "allow", "tool": {"op": "eq", "value": "Bash"}, "namespace": {"op": "eq", "value": "claude_code"},
            "args": [{"field": "program", "op": "eq", "value": program}]}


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
            show: str = "./mezmo-governance policy show") -> Path:
    """Write the proposal for AGENT_ID and return its path. Refused names what stopped the run. BASE is the
    policy API the run read, which the printed apply command pins with --url; SHOW names the policy show for it."""
    now = now or datetime.now(timezone.utc)
    say = (lambda line, out=say: out(policy_rules.safe(line)))  # every line masked, a name never forges one
    records = policy_rules.server_list(policy_rules.server_agent, shaped("agents", listed("/agent", "read agents"), list, True))
    agent = find_agent(records, agent_id, show)
    subject = agent["service_account_id"]
    since = now - timedelta(days=WINDOW_DAYS)
    query = {
        "from": since.isoformat().replace("+00:00", "Z"), "event": f"{STARTED},{RAN}", "application": APPLICATION,
        "extra.access_subject_type": "service", "extra.access_subject_id": subject, "limit": str(PAGE_SIZE),
    }
    events = read_events(get, query, say)
    learned, skipped = learn(events, subject)
    if skipped.get("key from an environment variable"):
        raise Refused(f"{skipped['key from an environment variable']} of the agent's calls ran with a key from an "
                      "environment variable, which keeps the hook on whatever the plugin options say; set the key "
                      "only in the plugin options, let it record calls, then propose again; nothing written")
    ranked = sorted(learned.items(), key=lambda item: (-item[1], item[0]))
    kept = ranked[: policy_rules.RULES_MAX]
    content = {
        "agent": agent_id,
        "default_action": {"recourse": "approval_required"},
        "description": f"policy propose: {sum(learned.values())} Ledger calls since {since.date().isoformat()}",
        "rules": [rule_for(program) for program, _ in kept],
    }
    stem = SAFE_NAME.sub("-", agent_id)[:policy_rules.STEM_MAX]
    path = out_dir / f"propose-{stem}-{now.strftime('%Y%m%dT%H%M%SZ')}.json"
    write_new(path, (json.dumps(content, indent=2) + "\n").encode())
    say(f"ok    read {len(events)} Ledger records of agent {agent.get('name') or agent_id} since {since.date().isoformat()}")
    for program, calls in kept:
        say(f"  allow  Bash program {program}  ({calls} call{'' if calls == 1 else 's'})")
    if len(ranked) > len(kept):
        say(f"note  {len(ranked) - len(kept)} more programs left out: a policy holds {policy_rules.RULES_MAX} rules")
    for reason, calls in sorted(skipped.items()):
        say(f"  skipped {calls}: {reason}")
    say(f"ok    wrote {path.name}: default approval_required, {len(kept)} allow rule{'' if len(kept) == 1 else 's'}")
    # --url pins the environment this run read: without it the apply goes to MEZMO_GOVERNANCE_URL or production,
    # and the admin key with it.
    command = "./mezmo-governance policy apply" + (f" --url {shlex.quote(base)}" if base else "") + f" --rules {shlex.quote(path.name)}"
    if policy_rules.safe(command) != command:
        say("next  read it, edit it, then apply it with policy apply --url and --rules; the command is not shown:"
            " its URL holds text shaped like a Mezmo key, or a control character")
    else:
        say(f"next  read it, edit it, then: {command}")
    return path
