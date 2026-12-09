#!/usr/bin/env python3
"""Join or close a Mezmo investigation by incident key.

- `join --incident-key K [--service S]` prints {action, incident_key, service} as one line of JSON,
  `service` only when given, and does nothing else. `close --incident-key K --status S --summary T`
  prints {action, incident_key, status, summary}: where things stand, which a close must say. The
  ledger hook no longer reads these lines: it takes the investigation from the Mezmo server's
  investigation tools.
- A service is the deployment or app the incident is about, as a DNS label that isn't all digits.
- An incident key is `<source>:<id>`, source one of INCIDENT_SOURCES. Surrounding whitespace is
  trimmed and nothing else is changed, because the ledger service hashes the key as given.
- The same file, byte for byte, ships with the Claude Code and the Codex plugin, and test files in
  both check it.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any, Dict, Optional, Sequence

INCIDENT_SOURCES = ("jira", "pagerduty", "slack")
# The ledgers' PLAIN_NAME: a DNS label.
SERVICE_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
USAGE_ERROR = 2
# Where an investigation stands when a session closes it: fixed and verified; impact stopped with
# a cause or follow-up left; still a problem, handed off; or nothing needed doing.
CLOSE_STATUSES = ("resolved", "mitigated", "ongoing", "no_action")
MAX_SUMMARY_CHARACTERS = 2000


def warn(message: str) -> None:
    print(f"ledger_investigation: {message}", file=sys.stderr)


def parse_incident_key(value: str) -> Optional[str]:
    """`value` with surrounding whitespace trimmed, or None when it isn't `<source>:<id>`."""
    key = value.strip()
    source, colon, identifier = key.partition(":")
    if not colon or source not in INCIDENT_SOURCES or not identifier:
        return None
    if any(character.isspace() for character in identifier):
        return None
    return key


def parse_service(value: str) -> Optional[str]:
    """`value` with surrounding whitespace trimmed, or None when it isn't a DNS label or is all digits."""
    service = value.strip()
    return service if SERVICE_NAME.fullmatch(service) and not service.isdigit() else None


def print_line(value: Dict[str, Any]) -> None:
    """Print `value` as one line of JSON, the form the ledger hook reads back."""
    print(json.dumps(value, separators=(",", ":"), sort_keys=True))


def _parser() -> argparse.ArgumentParser:
    # No abbreviations, such as --incident, which the ledger hook would not read.
    parser = argparse.ArgumentParser(
        allow_abbrev=False, description="Join or close a Mezmo investigation.", prog="ledger_investigation.py"
    )
    commands = parser.add_subparsers(dest="action", metavar="{join,close}")
    commands.required = True
    for name, text in (
        ("join", "print the line that joins this session to the investigation"),
        ("close", "print the line that closes the investigation"),
    ):
        command = commands.add_parser(name, allow_abbrev=False, help=text)
        command.add_argument(
            "--incident-key", required=True, help="<source>:<id>, source one of " + ", ".join(INCIDENT_SOURCES)
        )
        if name == "join":
            command.add_argument("--service", help="the deployment or app the incident is about, e.g. checkout")
        if name == "close":
            command.add_argument("--status", required=True, choices=CLOSE_STATUSES, help="where the incident stands")
            command.add_argument(
                "--summary",
                required=True,
                help="what happened, what was changed, and what's left and who owns it, in a few sentences",
            )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parsed = _parser().parse_args(sys.argv[1:] if argv is None else argv)
    key = parse_incident_key(parsed.incident_key)
    if key is None:
        warn(
            f"incident key must be <source>:<id>, source one of {', '.join(INCIDENT_SOURCES)}, "
            f"and an id with no whitespace: {parsed.incident_key!r}"
        )
        return USAGE_ERROR
    service = getattr(parsed, "service", None)
    if service is not None:
        service = parse_service(service)
        if service is None:
            warn(f"service must be a DNS label, such as checkout, that isn't all digits: {parsed.service!r}")
            return USAGE_ERROR
    line = {"action": "joined" if parsed.action == "join" else "closed", "incident_key": key}
    if service is not None:
        line["service"] = service
    if parsed.action == "close":
        summary = " ".join(parsed.summary.split())
        if not summary:
            warn("close needs a --summary: what happened, what was changed, and what's left")
            return USAGE_ERROR
        if len(summary) > MAX_SUMMARY_CHARACTERS:
            warn(f"the summary is {len(summary)} characters; keep it to {MAX_SUMMARY_CHARACTERS} or fewer")
            return USAGE_ERROR
        line.update(status=parsed.status, summary=summary)
    print_line(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
