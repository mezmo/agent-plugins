"""What the setup commands print for an agent that runs them.

- A stop names what failed, what is needed next and who can give it; with
  --json it is one JSON object with nextStep and userMessage, so an agent
  can say the right thing to its person without parsing prose.
- The trust notice says, in one short block, what leaves the machine and why,
  before install, setup and signup change anything.
- With --json a command's progress, and its children's, goes to stderr, and
  stdout holds one object: the stop, or {"ok": true, ...} (run_json).
- The run tag names every object setup makes in Mezmo, so teardown and the
  doctor find them by exact name, never by a loose match.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import traceback
import urllib.parse
from typing import Callable, List, NamedTuple, Optional, TextIO

# Who can give what a stop needs.
WHO_YOU = "you"
WHO_ADMIN = "a Mezmo account owner or admin"
WHO_MEZMO = "Mezmo support"

# Every secret this process has seen: one_line masks them before it cuts, so no prefix shows.
SECRETS: set = set()
MIN_SECRET = 4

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


def encoded_forms(text: str) -> set:
    """TEXT as a reply may quote it: JSON-escaped, ASCII or not, and twice for JSON inside JSON; URL- and
    form-encoded, as urllib sends a form or a path; and as unicode_escape prints it."""
    forms = {text, urllib.parse.quote_plus(text), urllib.parse.quote(text), urllib.parse.quote(text, safe=""),
             text.encode("unicode_escape").decode("ascii")}
    for ascii_only in (True, False):
        once = json.dumps(text, ensure_ascii=ascii_only)[1:-1]
        forms.update((once, json.dumps(once, ensure_ascii=ascii_only)[1:-1]))
    return forms


def keep_secret(value: Optional[str]) -> Optional[str]:
    """Mask VALUE, and its bare form after a Token or Bearer prefix, in every line from now on; each in
    every form a request encodes it or a reply may quote it (encoded_forms)."""
    if value:
        bare = re.sub(r"^(token|bearer) +", "", value.strip(), flags=re.I)
        for v in (value, value.strip(), bare):
            SECRETS.update(form for form in encoded_forms(v) if len(form) >= MIN_SECRET)
    return value


def mask(text: str) -> str:
    """TEXT with every kept secret replaced by ***, the longest first."""
    for value in sorted(SECRETS, key=len, reverse=True):
        text = text.replace(value, "***")
    return text


def mask_values(value: object) -> object:
    """VALUE with every string in it masked; a dict's keys stay as they are, so no field is renamed."""
    if isinstance(value, str):
        return mask(value)
    if isinstance(value, dict):
        return {name: mask_values(item) for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_values(item) for item in value]
    return value


def one_line(text: object, limit: int = 300) -> str:
    """Text made safe for one output line: secrets masked, no control characters, then cut at LIMIT."""
    flat = "".join(c if c.isprintable() else " " for c in mask(str(text)))
    return flat[:limit]


def whole_command(text: Optional[str], line: bool = False) -> Optional[str]:
    """TEXT as is, or None: a command to paste is never cut, masked or changed, since it would then run
    as something else. One that holds a kept secret is not printed. With LINE, for a text line, nor is
    one with a character a line cannot hold; JSON escapes those, so it keeps them."""
    if not text or any(value in text for value in SECRETS):
        return None
    return None if line and not text.isprintable() else text


def stop_json(stop: Stop, command: str) -> dict:
    return {
        "ok": False,
        "command": command,
        "failed": one_line(stop.failed),
        "needs": one_line(stop.need),
        "who": one_line(stop.who),
        "nextStep": whole_command(stop.next_step),
        "userMessage": one_line(stop.user_message(), 600),
    }


class Capture(io.TextIOBase):
    """sys.stdout under run_json: text goes on to TARGET, and the stops and FAIL lines are kept."""

    def __init__(self, target: TextIO) -> None:
        super().__init__()
        self.target = target
        self.stops: List[Stop] = []
        self.fails: List[str] = []
        self.partial = ""

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        # Whole lines only, each masked: a secret split across two writes is still whole in its line.
        *lines, self.partial = (self.partial + text).split("\n")
        for line in lines:
            self.target.write(mask(line) + "\n")
        self.fails.extend(line[len("FAIL  "):] for line in lines if line.startswith("FAIL  "))
        return len(text)

    def flush(self) -> None:
        self.target.flush()

    def close_line(self) -> None:
        """Write a last line that had no newline."""
        if self.partial:
            self.write("\n")


def run_json(command: str, handler: Callable[[], int], default: Stop, extra: Optional[dict] = None) -> int:
    """Run HANDLER for --json: its output, and every child's, on stderr; then one object on stdout.

    A failure gives the stop HANDLER printed, else DEFAULT with the FAIL lines as what failed.
    EXTRA, which HANDLER may fill, adds its fields to the object, each value masked like every line.
    """
    sys.stdout.flush()
    saved = os.dup(1)
    os.dup2(2, 1)  # a child process writes to fd 1 itself
    real, capture = sys.stdout, Capture(sys.stderr)
    sys.stdout = capture  # type: ignore[assignment]
    try:
        code = handler()
    except Exception as error:  # noqa: BLE001 - one object even then; the traceback stays on stderr
        traceback.print_exc()
        capture.fails.append(f"{command} stopped on an unexpected error: {type(error).__name__}: {error}")
        code = 1
    finally:
        capture.close_line()
        sys.stdout = real
        sys.stderr.flush()
        os.dup2(saved, 1)
        os.close(saved)
    more = mask_values(extra or {})
    if code == 0:
        print(json.dumps({"ok": True, "command": command, **more}), flush=True)
        return 0
    if capture.stops:
        stop = capture.stops[0]
    else:
        stop = default._replace(failed="; ".join(capture.fails) or default.failed)
    print(json.dumps({**stop_json(stop, command), **more}), flush=True)
    return code


def run_text(handler: Callable[[], int]) -> int:
    """Run HANDLER with each line it prints on stdout masked, as run_json masks them for --json: a line can
    quote a server's name, rule or error text, which can echo a key. A child process writes to fd 1 itself."""
    sys.stdout.flush()
    real, capture = sys.stdout, Capture(sys.stdout)
    sys.stdout = capture  # type: ignore[assignment]
    try:
        return handler()
    finally:
        capture.close_line()
        sys.stdout = real
        real.flush()


def emit_stop(stop: Stop, command: str, as_json: bool, out: Optional[TextIO] = None) -> None:
    """Print STOP: JSON to stdout with --json, else four labelled lines."""
    if as_json:
        print(json.dumps(stop_json(stop, command)), file=out or sys.stdout, flush=True)
        return
    out = out if out is not None else sys.stdout
    if isinstance(out, Capture):
        out.stops.append(stop)
    print(f"FAIL  {command}: {one_line(stop.failed)}", file=out)
    print(f"need  {one_line(stop.need)}", file=out)
    print(f"who   {one_line(stop.who)}", file=out)
    next_step = whole_command(stop.next_step, line=True)
    if next_step:
        print(f"next  {next_step}", file=out)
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
