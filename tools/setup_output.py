"""What the setup commands print for an agent that runs them.

- A stop names what failed, what is needed next and who can give it; with
  --json it is one JSON object with nextStep and userMessage, so an agent
  can say the right thing to its person without parsing prose.
- The trust notice says, in one short block, what leaves the machine and why,
  before install, setup and signup change anything.
- The run tag names every object setup makes in Mezmo, so teardown and the
  doctor find them by exact name, never by a loose match.
"""

from __future__ import annotations

import json
import re
import sys
from typing import NamedTuple, Optional, TextIO

# Who can give what a stop needs.
WHO_YOU = "you"
WHO_ADMIN = "a Mezmo account owner or admin"
WHO_MEZMO = "Mezmo support"

# A next step may be a whole command with two long paths: cut short, it would run as something else.
NEXT_STEP_LIMIT = 2000

TAG_PREFIX = "mezmo-setup-"
RUN_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")

NOTICE = """\
Before this changes anything, what leaves this machine and why
(the README's "What leaves your machine" has the detail):
- Governance: before each governed tool call (Claude Code: Bash and MCP),
  the tool name and its full arguments go to Mezmo, which decides whether
  the call may run.
- Ledger (Claude Code, Codex): each tool call, with Bash and MCP arguments
  and output cut at 4,096 characters, goes to the Mezmo ledger, so you can
  review and investigate what the agent did. ledger_enabled turns it off.
- Telemetry goes only if you turn it on (/mezmo:setup telemetry).
- Sign-up sends your address and the password you type to the Mezmo web
  app; the key it makes never goes to the screen or into a command line.
Keep secrets out of tool arguments: Mezmo sees every argument."""


class Stop(NamedTuple):
    failed: str  # what failed, in one line
    need: str  # what the agent needs to go on
    who: str = WHO_YOU  # who can give it
    next_step: Optional[str] = None  # one command or action, when there is one

    def user_message(self) -> str:
        return f"{self.failed}. To go on, {lower_first(self.need)} ({self.who})."


def lower_first(text: str) -> str:
    return text[:1].lower() + text[1:] if text[:1].isupper() and not text[1:2].isupper() else text


def one_line(text: object, limit: int = 300) -> str:
    """Text made safe for one output line: no control characters, cut at LIMIT."""
    flat = "".join(c if c.isprintable() else " " for c in str(text))
    return flat[:limit]


def stop_json(stop: Stop, command: str) -> dict:
    return {
        "ok": False,
        "command": command,
        "failed": one_line(stop.failed),
        "needs": one_line(stop.need),
        "who": one_line(stop.who),
        "nextStep": one_line(stop.next_step, NEXT_STEP_LIMIT) if stop.next_step else None,
        "userMessage": one_line(stop.user_message(), 600),
    }


def emit_stop(stop: Stop, command: str, as_json: bool, out: Optional[TextIO] = None) -> None:
    """Print STOP: JSON to stdout with --json, else four labelled lines."""
    if as_json:
        print(json.dumps(stop_json(stop, command)), file=out or sys.stdout, flush=True)
        return
    out = out if out is not None else sys.stdout
    print(f"FAIL  {command}: {one_line(stop.failed)}", file=out)
    print(f"need  {one_line(stop.need)}", file=out)
    print(f"who   {one_line(stop.who)}", file=out)
    if stop.next_step:
        print(f"next  {one_line(stop.next_step, NEXT_STEP_LIMIT)}", file=out)
    out.flush()


def emit_notice(out: Optional[TextIO] = None) -> None:
    """The trust notice, on stderr so --json output stays one object."""
    print(NOTICE + "\n", file=out or sys.stderr, flush=True)


def run_tag(run: str) -> str:
    """The name of every object a setup run makes: mezmo-setup-<run>."""
    if not RUN_RE.fullmatch(run):
        raise ValueError("a run is 1-32 of a-z, 0-9 and -, starting with a letter or digit")
    return TAG_PREFIX + run


def tag_run(name: object) -> Optional[str]:
    """The run a whole name tags, or None: an exact match, never a substring."""
    if not isinstance(name, str) or not name.startswith(TAG_PREFIX):
        return None
    run = name[len(TAG_PREFIX):]
    return run if RUN_RE.fullmatch(run) else None
