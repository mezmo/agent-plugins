"""What the setup commands print for an agent that runs them.

- A stop names what failed, what is needed next and who can give it; with
  --json it is one JSON object with nextStep and userMessage, so an agent
  can say the right thing to its person without parsing prose.
- The trust notice says, in one short block, what leaves the machine and why,
  before install and setup change anything.
- With --json a command's progress, and its children's, goes to stderr, and
  stdout holds one object: the stop, or {"ok": true, ...} (run_json).
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import traceback
import textwrap
import urllib.parse
from typing import Callable, List, NamedTuple, Optional, TextIO

# Who can give what a stop needs.
WHO_YOU = "you"
WHO_ADMIN = "a Mezmo account owner or admin"
WHO_MEZMO = "Mezmo support"

# Every secret this process has seen: one_line masks them before it cuts, so no prefix shows.
SECRETS: set = set()
MIN_SECRET = 4

NOTICE = """\
Before this changes anything, what leaves this machine and why
(the README's "What leaves your machine" has the detail):
- Governance, once it is on: before each governed tool call (Claude Code:
  Bash and MCP), the tool name and its full arguments go to Mezmo, which
  decides whether the call may run.
- Ledger (Claude Code, Codex), once setup saves a personal access token:
  each tool call goes to the Mezmo ledger, with Bash and MCP arguments, and
  output only for the tools setup lists (the Mezmo MCP by default), each
  cut at 4,096 characters, so you can review what the agent did. Setup can
  turn it off.
- Telemetry goes only if you turn it on (/mezmo:setup telemetry).
Keep secrets out of tool arguments: Mezmo sees every argument."""


# What setup <agent>'s hook sends the Ledger, by the event's keys (codex/mezmo_ledger_hook.ledger_event, which the
# Python hooks reuse and pi/ledger.ts matches), and what the notice calls each. test_setup_output checks every
# key the hooks send maps to one of these, and each description is in the notice.
LEDGER_SENDS = {
    "arguments": "the full arguments of every tool call, not only Bash and MCP, when it starts",
    "output": "its output only for the tools setup lists (the Mezmo MCP by default), and why a call did not run",
    "message": "the tool name and the first 80 characters of its command",
    "ids": "the session and call ids",
    "tool": "the tool, what it reads or writes, and whether and how it ended",
    "agent": "the agent and plugin names",
}


def agent_notice(agent: str, label: str) -> str:
    """The notice for setup AGENT: what its hook sends Mezmo, the Ledger included, and how to keep the Ledger off."""
    bullets = (
        f"Governance, once it is on: before each tool call the {label} hook governs, the tool name and its full"
        " arguments go to Mezmo, which decides whether the call may run.",
        f"Ledger ({label}): this setup turns it on unless it is saved off, so each {label} tool call goes to the"
        f" Mezmo Ledger with {'; '.join(LEDGER_SENDS.values())}. Arguments and output are cut at 4,096 characters"
        " each. To keep it off, for every agent, Claude Code and Codex included, run this instead:",
    )
    lines = ["Before this changes anything, what leaves this machine and why",
             '(the README\'s "What leaves your machine" has the detail):']
    lines += [textwrap.fill(bullet, 76, initial_indent="- ", subsequent_indent="  ") for bullet in bullets]
    # A command to paste: whole on its own line, never wrapped.
    lines.append(f"    ./mezmo-governance setup {agent} --ledger off")
    lines.append("Keep secrets out of tool arguments: Mezmo sees every argument.")
    return "\n".join(lines)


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


def held_from(text: str) -> int:
    """Where the end of TEXT may be the start of a kept secret, so the rest of it could still come: the text
    before that can be masked and shown now. The length of TEXT when no secret can be cut there."""
    starts = (len(text) - size for value in SECRETS
              for size in range(min(len(value) - 1, len(text)), 0, -1) if text.endswith(value[:size]))
    cut = min(starts, default=len(text))
    while True:
        # Never inside a whole secret: its first half would show.
        inside = [at for value in SECRETS for at in range(max(0, cut - len(value) + 1), cut) if text.startswith(value, at)]
        if not inside:
            return cut
        cut = min(inside)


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


# How mezmo_settings.admin_request starts its line when the person can't fix the failure with a new token.
ADMIN_ONLY = "Only a Mezmo admin can fix this: "


class Capture(io.TextIOBase):
    """sys.stdout or sys.stderr under run_json and run_text: text goes on to TARGET, each line masked whole, and
    the stops and FAIL lines are kept."""

    def __init__(self, target: TextIO) -> None:
        super().__init__()
        self.target = target
        self.stops: List[Stop] = []
        self.fails: List[str] = []
        self.asks: List[str] = []  # what an admin must do, from admin_request's lines
        self.partial = ""
        self.head = ""  # the open line's start that flush_partial already wrote, masked; read for a FAIL

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        # Whole lines only, each masked: a secret split across two writes is still whole in its line.
        *lines, self.partial = (self.partial + text).split("\n")
        for line in lines:
            self.target.write(mask(line) + "\n")
        if lines:
            lines[0], self.head = self.head + lines[0], ""
        self.fails.extend(line[len("FAIL  "):] for line in lines if line.startswith("FAIL  "))
        self.asks.extend(line[len(ADMIN_ONLY):] for line in lines if line.startswith(ADMIN_ONLY))
        return len(text)

    def flush(self) -> None:
        # input() writes its prompt with no newline, then flushes: the person must see the question before
        # answering it. setup <agent> asks in this process (sd:13342).
        self.flush_partial()

    def flush_partial(self) -> None:
        """Write the line so far, masked, with no newline: a prompt shows before its answer is typed. An end
        that may be the first part of a secret waits for the rest (held_from)."""
        cut = held_from(self.partial)
        if cut:
            self.target.write(mask(self.partial[:cut]))
            self.head += self.partial[:cut]
            self.partial = self.partial[cut:]
        if isinstance(self.target, Capture):
            # Under run_json stderr is a Capture too: it would hold the prompt for a newline.
            self.target.flush_partial()
        self.target.flush()

    def close_line(self) -> None:
        """Write a last line that had no newline."""
        if self.partial or self.head:
            self.write("\n")


def unexpected(error: BaseException) -> str:
    """An unexpected error by its type and where it was raised, never its text: an exception's text can
    quote a key no run kept, such as urllib's refusal of a header, and a traceback quotes it again."""
    frames = traceback.extract_tb(error.__traceback__)
    where = f" at {os.path.basename(frames[-1].filename)}:{frames[-1].lineno}" if frames else ""
    return f"unexpected error: {type(error).__name__}{where}"


def run_json(command: str, handler: Callable[[], int], default: Stop, extra: Optional[dict] = None) -> int:
    """Run HANDLER for --json: its output, and every child's, on stderr; then one object on stdout.

    A failure gives the stop HANDLER printed, else DEFAULT with the FAIL lines as what failed.
    EXTRA, which HANDLER may fill, adds its fields to the object, each value masked like every line.
    Each line HANDLER prints to stderr is masked too.
    """
    sys.stdout.flush()
    saved = os.dup(1)
    os.dup2(2, 1)  # a child process writes to fd 1 itself
    real, err = sys.stdout, sys.stderr
    capture, err_capture = Capture(err), Capture(err)
    sys.stdout, sys.stderr = capture, err_capture  # type: ignore[assignment]
    try:
        code = handler()
    except Exception as error:  # noqa: BLE001 - one object even then; its type, never its text
        said = f"{command} stopped on an {unexpected(error)}"
        print(f"FAIL  {said}", file=err_capture)
        capture.fails.append(said)
        code = 1
    finally:
        capture.close_line()
        err_capture.close_line()
        sys.stdout, sys.stderr = real, err
        # A FAIL written to stderr is a reason too: it goes into the object, masked like every line.
        capture.fails.extend(err_capture.fails)
        err.flush()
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
    asks = capture.asks + err_capture.asks
    if asks and stop.who == WHO_YOU:
        stop = stop._replace(need=f"an admin to act: {asks[0].partition('. ')[0]}", who=WHO_ADMIN)
    print(json.dumps({**stop_json(stop, command), **more}), flush=True)
    return code


def run_text(handler: Callable[[], int]) -> int:
    """Run HANDLER with each line it prints on stdout and stderr masked, as run_json masks them for --json:
    a line can quote a server's name, rule or error text, which can echo a key. A child process writes to
    fd 1 itself. An unexpected error shows its type and place only (unexpected)."""
    sys.stdout.flush()
    real, err = sys.stdout, sys.stderr
    capture, err_capture = Capture(real), Capture(err)
    sys.stdout, sys.stderr = capture, err_capture  # type: ignore[assignment]
    try:
        return handler()
    except Exception as error:  # noqa: BLE001 - its type, never its text or a traceback
        print(f"FAIL  stopped on an {unexpected(error)}", file=err_capture)
        return 1
    finally:
        capture.close_line()
        err_capture.close_line()
        sys.stdout, sys.stderr = real, err
        real.flush()
        err.flush()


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


def emit_notice(out: Optional[TextIO] = None, agent: Optional[str] = None, label: str = "") -> None:
    """The trust notice, on stderr so --json output stays one object; setup AGENT's names what that agent sends."""
    text = agent_notice(agent, label or agent) if agent else NOTICE
    print(text + "\n", file=out or sys.stderr, flush=True)
