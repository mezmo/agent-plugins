"""Tests for the Codex ledger hook, mezmo_ledger_hook.py, and for the refusals
mezmo_governance_hook.py reports through it.

Every test runs with a cleared environment and keeps session state, the audit log and the retry
file in a temp folder, so none reaches a real host or ~/.mezmo. The hook inputs are built by hand
from the shapes in the Codex 0.167.0 source: a Bash result is the output as a plain string, an
apply_patch result a string starting "Exit code: 0", an MCP result an object.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Mapping
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import quote, quote_plus, urlparse

import mezmo_governance_hook as hook
import mezmo_ledger_hook as ledger
import mezmo_settings
import support_settings
from test_hook import top_level_definitions

ADAPTER_DIR = Path(__file__).resolve().parent
HOOK_PATH = ADAPTER_DIR / "mezmo_governance_hook.py"
LEDGER_PATH = ADAPTER_DIR / "mezmo_ledger_hook.py"
SETTINGS_PATH = ADAPTER_DIR / "mezmo_settings.py"
CLAUDE_CODE_SCRIPTS = ADAPTER_DIR.parent / "claude-code" / "scripts"

# Never reached: the in-process tests pass a fake, and the guard in LedgerTestCase.setUp stops a
# real request to it. `.invalid` never resolves, so this names no real host or port.
MCP_URL = "https://mcp.ledger.invalid/mcp"
LEDGER_HOST = "api.ledger.invalid"
LEDGER_URL = f"https://{LEDGER_HOST}/v1/audit/events"
# The ledger sends only with a personal access token; tests about the token itself set or clear it.
LEDGER_KEY = "ledger-test"
REAL_POST_LEDGER = ledger.post_ledger_events
# Bound from the real home when the module loaded. Only compared, never opened.
HOME_AT_IMPORT = Path.home()
REAL_DEFAULT_LEDGER_SPOOL = ledger.DEFAULT_LEDGER_SPOOL
REAL_DEFAULT_STATE_DIR = hook.DEFAULT_STATE_DIR
AUTHORIZE_URL = f"https://{LEDGER_HOST}/governance/workflow/authorize"
GOVERNANCE = {
    "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "1",
    "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "30",
}
DENY_REASON = "mock policy: Bash is denied"
DENY_STDOUT = (
    json.dumps(hook.deny_output(f"Mezmo Governance denied this exact tool call: {DENY_REASON}"), separators=(",", ":"))
    + "\n"
).encode()
INVESTIGATION_ID = "6b1b0e91958c5c840b48fc68"
OTHER_INVESTIGATION_ID = "6b1b0e91958c5c840b48fc69"
DROP = object()


PATCH = "*** Begin Patch\n*** Add File: notes.txt\n+hello\n*** End Patch"
PATCH_RESPONSE = "Exit code: 0\nWall time: 0.1 seconds\nOutput:\nSuccess. Updated the following files:\nA notes.txt\n"
MCP_RESPONSE = {"content": [{"text": "pod deleted", "type": "text"}], "isError": False, "structuredContent": None}
# Whole PostToolUse hook inputs, written from mcp-service's source until real captures replace them.
FIXTURES = ADAPTER_DIR / "test_fixtures"
# What test_fixtures/mezmo_memory_brief.synthetic.json saves: its record, then the record's remediation.
BRIEF_REFERENCES = [
    {"record": "claim_3f6c2a9e8b1d4f7a9c0e5b2d8a6f1c34", "type": "memory", "version": 3},
    {"record": "claim_9d4b7e21c6a84f03b5e2a1d7c8f60b39", "type": "memory", "version": 1},
]
MEMORY_REFERENCE = BRIEF_REFERENCES[0]
# The first template_id in test_fixtures/find_log_patterns.synthetic.json.
PATTERN_ID = "3647542932298209019"

# What audit-service's schema/audit-event.js enforces, and the investigation the session holds.
REQUIRED_FIELDS = {"actor", "application", "entity_type", "event", "internal", "message", "timestamp"}
TOP_LEVEL_FIELDS = REQUIRED_FIELDS | {"entity_id", "extra", "investigation_id"}
EVENT_NAME = re.compile(r"^[a-z0-9]+(?:[_-][a-z0-9]+)*(?:\.[a-z0-9]+(?:[_-][a-z0-9]+)*){2}$")
# Every key the epic allows in `extra`.
EXTRA_KEYS = {
    "access", "agent", "arguments", "call_id", "decision_id", "duration_ms", "entry_key", "exit_status",
    "intent_source", "output", "references", "request_id", "session_id", "step_id", "target", "text",
    "tool_name", "tool_namespace",
}


def hook_input(name: str = "PreToolUse", **fields: Any) -> dict[str, Any]:
    """A Bash call's hook input, as Codex sends it. A field set to DROP is left out."""
    event: dict[str, Any] = {
        "cwd": "/tmp/demo",
        "hook_event_name": name,
        "permission_mode": "default",
        "session_id": "session-1",
        "tool_input": {"command": "ls -la"},
        "tool_name": "Bash",
        "tool_use_id": "tool-use-1",
        "turn_id": "turn-1",
    }
    if name == "PostToolUse":
        event["tool_response"] = "a\nb\n"
    for key, value in fields.items():
        if value is DROP:
            event.pop(key, None)
        else:
            event[key] = value
    return event


def fixture(name: str, **fields: Any) -> dict[str, Any]:
    """The hook input in test_fixtures/<name>.synthetic.json, with `fields` set over it. A field set
    to DROP is left out."""
    event = json.loads((FIXTURES / f"{name}.synthetic.json").read_text(encoding="utf-8"))
    for key, value in fields.items():
        if value is DROP:
            event.pop(key, None)
        else:
            event[key] = value
    return event


def mcp_input(name: str = "PreToolUse", **fields: Any) -> dict[str, Any]:
    fields.setdefault("tool_input", {"name": "demo-pod", "namespace": "staging"})
    fields.setdefault("tool_name", "mcp__kubernetes_demo__pods_delete")
    if name == "PostToolUse":
        fields.setdefault("tool_response", dict(MCP_RESPONSE))
    return hook_input(name, **fields)


def patch_input(name: str = "PreToolUse", **fields: Any) -> dict[str, Any]:
    fields.setdefault("tool_input", {"command": PATCH})
    fields.setdefault("tool_name", "apply_patch")
    if name == "PostToolUse":
        fields.setdefault("tool_response", PATCH_RESPONSE)
    return hook_input(name, **fields)


def opened(result: str = "joined", investigation_id: str | None = INVESTIGATION_ID) -> dict[str, Any]:
    """open_investigation's reply object, as mcp-service gives it: `choose` has no id and no state."""
    state = None if result == "choose" else "closed" if result == "closed" else "open"
    return {"investigation_id": None if result == "choose" else investigation_id, "result": result, "state": state}


def reply(value: Any, is_error: bool = False) -> dict[str, Any]:
    """Codex's tool_response for an MCP tool: {content, isError}, the reply in the first text block."""
    text = value if isinstance(value, str) else json.dumps(value)
    return {"content": [{"text": text, "type": "text"}], "isError": is_error, "structuredContent": None}


def investigation_call(
    tool: str, name: str = "PostToolUse", answer: Any = None, server: str = "mezmo", **fields: Any
) -> dict[str, Any]:
    """A hook input for one of the Mezmo server's investigation tools. On PostToolUse its tool_response
    is `answer` in Codex's shape, unless `fields` gives one."""
    fields.setdefault("tool_input", {"investigation_id": INVESTIGATION_ID} if tool != "open_investigation" else {})
    fields.setdefault("tool_use_id", f"{tool}-1")
    if name == "PostToolUse":
        fields.setdefault("tool_response", reply(answer if answer is not None else {}))
    return hook_input(name, tool_name=f"mcp__{server}__{tool}", **fields)


def identity(event: Mapping[str, Any]) -> hook.CallIdentity:
    return hook.call_identity(event, hook.normalize_tool_call(event))


class FakeLedger:
    """Stands in for post_ledger_events. Each answer is (status, body), an exception, "hang", or a
    callable that returns or raises one.

    A request for events already in the retry file is a resend. With `resends`, a resend takes its
    answer from there, so the new event and the resend, sent in parallel, each get their own. With
    `by_event`, a new request whose first event's name it holds takes its answer from there, so two
    new events sent in parallel each get their own.
    """

    def __init__(
        self,
        *answers: Any,
        by_event: Mapping[str, Any] | None = None,
        resends: list[Any] | None = None,
        spool: Path | None = None,
    ) -> None:
        self.answers = list(answers)
        self.by_event = by_event
        self.calls: list[dict[str, Any]] = []
        self.during: Any = None
        self.release = threading.Event()
        self.resends = resends
        self.spool = spool

    def __call__(self, *, events: Any, key: str | None, timeout: float, url: str) -> tuple[int, bytes]:
        events = json.loads(json.dumps(list(events)))
        resend = self.is_resend(events)
        self.calls.append({"events": events, "key": key, "resend": resend, "timeout": timeout, "url": url})
        if self.during is not None:
            self.during()
        queue = self.resends if resend and self.resends is not None else self.answers
        if not resend and self.by_event is not None and events and events[0].get("event") in self.by_event:
            answer = self.by_event[events[0]["event"]]
        else:
            answer = queue.pop(0) if queue else (202, b"{}")
        if callable(answer):
            answer = answer()
        if answer == "hang":
            self.release.wait(30)
            return 202, b"{}"
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def is_resend(self, events: list[dict[str, Any]]) -> bool:
        if self.spool is None or not self.spool.exists():
            return False
        saved = []
        for line in self.spool.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                saved.append(json.loads(line).get("event"))
            except (AttributeError, ValueError):
                continue
        return bool(events) and all(event in saved for event in events)

    def events(self) -> list[dict[str, Any]]:
        return [event for call in self.calls for event in call["events"]]

    def new_calls(self) -> list[dict[str, Any]]:
        return [call for call in self.calls if not call["resend"]]

    def resent_calls(self) -> list[dict[str, Any]]:
        return [call for call in self.calls if call["resend"]]


def scope_refusal(payload: Any) -> tuple[int, dict[str, Any]] | None:
    """Mezmo Governance's 400 to an authorize request whose scope names an investigation by anything
    but an ObjectId, or None."""
    scope = payload.get("scope") if isinstance(payload, dict) else None
    if isinstance(scope, dict) and "investigation_id" in scope \
            and not re.fullmatch(r"[0-9a-f]{24}", str(scope["investigation_id"])):
        return 400, {"code": "EINVAL", "message": "scope.investigation_id must be an ObjectId"}
    return None


class GovernanceHttp:
    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.payloads: list[Any] = []

    def __call__(self, method: str, url: str, payload: Any, timeout: float) -> tuple[int, dict[str, Any]]:
        self.payloads.append(payload)
        refusal = scope_refusal(payload)
        if refusal is not None:
            return refusal
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


class Recorder:
    """What the in-test audit-service answers, and what it was sent."""

    def __init__(self, *, body: bytes = b'{"accepted":1}', headers: dict[str, str] | None = None, status: int = 202) -> None:
        self.body = body
        self.hang = False
        self.headers = headers or {}
        self.release = threading.Event()
        self.requests: list[dict[str, Any]] = []
        self.status = status
        # How POST /governance/... is answered on the same host: None (not Governance), "deny" after
        # self.delay seconds, "pending" (GET says pending too), or "ended" (401 EACCOUNT).
        self.governance: str | None = None
        self.delay = 0.0


def serve(recorder: Recorder, test: unittest.TestCase) -> str:
    """Start a server for `recorder` on this machine and return its events URL."""

    class Handler(BaseHTTPRequestHandler):
        def governance(self, status: int, body: dict[str, Any]) -> None:
            encoded = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            self.governance(200, {"status": "pending"})

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path.startswith("/governance/") and recorder.governance:
                # Governance and the ledger share the API host.
                time.sleep(recorder.delay)
                refusal = scope_refusal(json.loads(raw))
                if refusal is not None:
                    self.governance(*refusal)
                elif recorder.governance == "pending":
                    self.governance(207, {"approved": False})
                elif recorder.governance == "ended":
                    self.governance(401, {"code": "EACCOUNT", "status": 401, "message": "Unauthorized"})
                else:
                    self.governance(200, {"approved": False, "reason": DENY_REASON})
                return
            recorder.requests.append({"body": json.loads(raw), "headers": dict(self.headers), "path": self.path})
            if recorder.hang:
                recorder.release.wait(30)
                return
            self.send_response(recorder.status)
            for name, value in recorder.headers.items():
                self.send_header(name, value)
            body = b"" if recorder.status == 204 else recorder.body
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    test.addCleanup(recorder.release.set)
    return f"http://127.0.0.1:{server.server_port}/v1/audit/events"


def closed_port_url(path: str = "/governance/workflow/authorize") -> str:
    """A URL on this machine that refuses connections at once."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return f"http://127.0.0.1:{port}{path}"


class LedgerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        self.spool = self.dir / "spool" / "ledger-spool.jsonl"
        self.state_dir = self.dir / "codex-sessions"
        self.audit_log = self.dir / "audit.jsonl"
        self.env = {
            "CODEX_HOME": str(self.dir / ".codex"),
            "HOME": str(self.dir),
            "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.audit_log),
            "MEZMO_GOVERNANCE_STATE_DIR": str(self.state_dir),
            "MEZMO_LEDGER_SPOOL": str(self.spool),
            "NO_PROXY": "*",
        }
        # Set up as Mezmo setup leaves it: the ledger on with a personal access token, governance off.
        self.mcp_url = MCP_URL
        self.governance = False
        self.ledger = True
        self.pat: str | None = LEDGER_KEY
        self.governance_key: str | None = "sts_test"
        # Every tool's output, as before the allowlist: these tests are about how output is recorded.
        # AllowlistTests covers the default.
        self.keep_output_for: list | None = ["*"]
        # The defaults are bound from the real home at import. Point them into the temp folder,
        # so a test that unsets a setting still can't touch ~/.mezmo.
        self.default_spool = self.dir / "home" / ".mezmo" / "ledger-spool.jsonl"
        self.default_state_dir = self.dir / "home" / ".mezmo" / "governance" / "codex-sessions"
        for started in (
            patch.dict(os.environ, self.env, clear=True),
            patch.object(ledger, "DEFAULT_CALL_STATE_DIR", self.dir / "home" / ".mezmo" / "governance" / "codex-calls"),
            patch.object(ledger, "DEFAULT_LEDGER_SPOOL", self.default_spool),
            patch.object(hook, "DEFAULT_STATE_DIR", self.default_state_dir),
            patch.object(mezmo_settings, "settings_dir", lambda: self.dir / ".mezmo"),
            # A request to LEDGER_URL means a test reached past its fake. Requests to the servers
            # defined here go through.
            patch.object(ledger, "post_ledger_events", self.guarded_post_ledger),
        ):
            started.start()
            self.addCleanup(started.stop)
        self.timeout(1.0)
        self.fakes: list[FakeLedger] = []
        self.leaks: list[str] = []
        # Runs first: no ledger thread may outlive the test's environment.
        self.addCleanup(self.finish_threads)
        del ledger.LEDGER_MESSAGES[:]
        self.save_settings()

    def save_settings(self) -> None:
        """Write Codex's MCP entry, config.json and the keys the way Mezmo setup does."""
        support_settings.set_up(
            self.dir / ".mezmo", self.dir / ".codex", mcp_url=self.mcp_url, governance=self.governance,
            ledger=self.ledger, pat=self.pat, governance_key=self.governance_key, keep_output_for=self.keep_output_for,
        )

    def use_governance(self, url: str | None = None) -> None:
        """Governance on, with its service token saved and short waits; at url's host when given."""
        self.governance = True
        if url is not None:
            self.point_at(url)
        self.save_settings()
        os.environ.update(GOVERNANCE)

    def governance_server(self, mode: str, delay: float = 0.0) -> str:
        """Start a server that answers as Mezmo Governance in `mode` and takes ledger events; its URL."""
        self.recorder = Recorder()
        self.recorder.governance, self.recorder.delay = mode, delay
        return serve(self.recorder, self)

    def set_ledger(self, on: bool) -> None:
        self.ledger = on
        self.save_settings()

    def set_pat(self, key: str | None) -> None:
        """The personal access token saved for the current host; None deletes it."""
        self.pat = key
        self.save_settings()

    def point_at(self, url: str) -> None:
        """Point Codex's MCP entry at the server serving url, with the current keys saved for it."""
        parts = urlparse(url)
        self.mcp_url = f"{parts.scheme}://{parts.netloc}/mcp"
        self.save_settings()

    def guarded_post_ledger(self, *, events: Any, key: str | None, timeout: float, url: str) -> tuple[int, bytes]:
        if not url.startswith("http://127.0.0.1:"):
            self.leaks.append(url)
            raise OSError("test guard: no real network")
        return REAL_POST_LEDGER(events=events, key=key, timeout=timeout, url=url)

    def finish_threads(self) -> None:
        for fake in self.fakes:
            fake.release.set()
        for thread in ledger.LEDGER_THREADS:
            thread.join(10)
        self.assertEqual(self.leaks, [])
        del ledger.LEDGER_THREADS[:]
        del ledger.LEDGER_MESSAGES[:]
        for event in [event for fake in self.fakes for event in fake.events()] + self.spooled():
            self.assert_valid(event)

    def timeout(self, seconds: float) -> None:
        """Shorten the ledger deadline, so no test waits seconds for a hanging fake."""
        deadline = patch.object(ledger, "LEDGER_TIMEOUT_SECONDS", seconds)
        deadline.start()
        self.addCleanup(deadline.stop)

    def fake(
        self, *answers: Any, by_event: Mapping[str, Any] | None = None, resends: list[Any] | None = None
    ) -> FakeLedger:
        fake = FakeLedger(*answers, by_event=by_event, resends=resends, spool=self.spool)
        self.fakes.append(fake)
        return fake

    def run_hook(self, event: Mapping[str, Any], fake: Any = None) -> Any:
        """ledger.handle on one hook input, its stderr kept in self.stderr. Returns its None."""
        with patch.object(sys, "stderr", StringIO()) as stderr:
            output = ledger.handle(event, ledger_http=fake if fake is not None else self.fake())
        self.stderr = stderr.getvalue()
        return output

    def spool_lines(self) -> list[str]:
        if not self.spool.exists():
            return []
        return self.spool.read_text(encoding="utf-8").splitlines()

    def spooled(self) -> list[dict[str, Any]]:
        events = []
        for line in self.spool_lines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict) and isinstance(entry.get("event"), dict):
                events.append(entry["event"])
        return events

    def write_spool(self, lines: list[str]) -> None:
        self.spool.parent.mkdir(parents=True, exist_ok=True)
        self.spool.write_text("".join(line + "\n" for line in lines), encoding="utf-8")

    def spool_line(self, event: dict[str, Any] | None = None, url: str = LEDGER_URL, key_id: object = DROP) -> str:
        """A saved line, as queued with the current key unless `key_id` says otherwise (None: no key_id field)."""
        if event is None:
            event = self.build("started", tool_use_id=f"saved-{time.monotonic_ns()}")
        if key_id is DROP:
            config = ledger.load_ledger_config()
            key_id = ledger.key_fingerprint(config.key if config else None)
        entry = {"event": event, "url": url} if key_id is None else {"event": event, "key_id": key_id, "url": url}
        return json.dumps(entry, separators=(",", ":"))

    def build(self, kind: str, name: str = "PreToolUse", **fields: Any) -> dict[str, Any]:
        config = ledger.load_ledger_config()
        assert config is not None
        event = ledger.ledger_event(config=config, hook_input=hook_input(name, **fields), kind=kind)
        assert event is not None
        return event

    def write_state(self, state: Any) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        ledger.session_state_path("session-1").write_text(json.dumps(state), encoding="utf-8")

    def assert_valid(self, event: Mapping[str, Any]) -> None:
        """What audit-service's schema enforces, applied to every event a test captures."""
        self.assertEqual(REQUIRED_FIELDS - set(event), set(), event)
        self.assertEqual(set(event) - TOP_LEVEL_FIELDS, set(), event)
        # The ledger service sets the account from the key. No event is the investigation's own, and
        # none names it by incident key: it is a top-level investigation_id, present only with a value.
        self.assertEqual(set(event["actor"]), {"pk", "type"})
        self.assertNotEqual(event["entity_type"], "investigation")
        self.assertIn("entity_id", event)
        if "investigation_id" in event:
            self.assertIsInstance(event["investigation_id"], str)
            self.assertTrue(event["investigation_id"].strip())
        self.assertEqual(event["actor"]["type"], "agent")
        self.assertEqual(set(event["application"]) - {"name", "version"}, set())
        for value in (
            event["application"].get("name"),
            event["application"].get("version"),
            event["entity_id"],
            event["entity_type"],
            event["message"],
        ):
            self.assertIsInstance(value, str)
            self.assertTrue(value)
        self.assertRegex(event["event"], EVENT_NAME)
        self.assertIs(event["internal"], False)
        datetime.fromisoformat(event["timestamp"])
        self.assertEqual(set(event["extra"]) - EXTRA_KEYS, set(), event)
        self.assert_no_null(event["extra"])

    def assert_no_null(self, value: Any) -> None:
        self.assertIsNotNone(value)
        if isinstance(value, dict):
            for item in value.values():
                self.assert_no_null(item)
        elif isinstance(value, list):
            for item in value:
                self.assert_no_null(item)


class EventTests(LedgerTestCase):
    def test_started_then_ran_share_one_call_id(self) -> None:
        fake = self.fake()
        self.assertIsNone(self.run_hook(hook_input("PreToolUse"), fake))
        self.assertIsNone(self.run_hook(hook_input("PostToolUse"), fake))
        started, ran = fake.events()
        self.assertEqual(started["event"], "agent.tool_call.started")
        self.assertEqual(ran["event"], "agent.tool_call.ran")
        self.assertEqual(started["extra"]["call_id"], ran["extra"]["call_id"])
        self.assertEqual(started["extra"]["call_id"], identity(hook_input()).decision_id)
        self.assertEqual(started["extra"]["entry_key"], started["extra"]["call_id"] + ":start")
        self.assertEqual(ran["extra"]["entry_key"], ran["extra"]["call_id"] + ":end")
        # A Bash result is only its output: Codex states no exit code.
        self.assertNotIn("exit_status", ran["extra"])
        self.assertEqual([len(call["events"]) for call in fake.calls], [1, 1])
        self.assertEqual(fake.calls[0]["url"], LEDGER_URL)
        self.assertEqual(fake.calls[0]["timeout"], ledger.LEDGER_TIMEOUT_SECONDS)
        self.assertEqual(self.spool_lines(), [])

    def test_each_response_gives_its_event_and_exit_status(self) -> None:
        cases = [
            # What Codex 0.167.0 sends.
            (hook_input, "a\nb\n", "ran", None),
            (patch_input, PATCH_RESPONSE, "ran", 0),
            (mcp_input, dict(MCP_RESPONSE), "ran", 0),
            (hook_input, ["Plan updated"], "ran", None),
            (hook_input, DROP, "ran", None),
            # Bash output is never parsed, whatever it looks like.
            (hook_input, '{"exit_code": 1}', "ran", None),
            (hook_input, '{"isError": true}', "ran", None),
            (hook_input, "Exit code: 1\nboom", "ran", None),
            (mcp_input, "Exit code: 1\nboom", "ran", None),
            (patch_input, '{"exit_code": 1}', "ran", None),
            (patch_input, "Success. Updated the following files:\nA notes.txt", "ran", None),
            (patch_input, "note\nExit code: 1", "ran", None),
            (patch_input, "", "ran", None),
            # A response that states a failure, which Codex 0.167.0 never sends.
            (patch_input, "Exit code: 3\nWall time: 0 seconds\nOutput:\nbad patch", "failed", 3),
            (mcp_input, {"content": [{"text": "no", "type": "text"}], "isError": True}, "failed", 1),
            (hook_input, {"is_error": True}, "failed", 1),
            (hook_input, {"exit_code": 4, "is_error": True}, "failed", 4),
            (hook_input, {"exitCode": 5, "isError": True}, "failed", 5),
            (hook_input, {"exit_code": 0, "isError": True}, "failed", 1),
            (hook_input, {"interrupted": True}, "failed", 1),
            (hook_input, {"exit_code": 0, "interrupted": True}, "failed", 1),
            (hook_input, {"exit_code": 3, "stdout": "x"}, "failed", 3),
            (hook_input, {"exitCode": 2}, "failed", 2),
            (hook_input, {"exit_code": 0, "stdout": "x"}, "ran", 0),
            (hook_input, {"exit_code": 0, "isError": False}, "ran", 0),
            # A bool is never an exit code, and only true and false are read as flags.
            (hook_input, {"exit_code": True}, "ran", None),
            (hook_input, {"exit_code": False}, "ran", None),
            (hook_input, {"exitCode": True, "isError": True}, "failed", 1),
            (hook_input, {"exit_code": "3"}, "ran", None),
            (hook_input, {"isError": "true"}, "ran", None),
            (hook_input, {"isError": None}, "ran", None),
            (hook_input, {"interrupted": "yes"}, "ran", None),
            (hook_input, {"content": "x"}, "ran", None),
            (hook_input, 42, "ran", None),
            (hook_input, None, "ran", None),
        ]
        for builder, response, kind, exit_status in cases:
            with self.subTest(builder=builder.__name__, response=response):
                event = builder("PostToolUse", tool_response=response)
                self.assertEqual(ledger.ledger_result(hook_input=event), (kind, exit_status))
                fake = self.fake()
                self.run_hook(event, fake)
                (sent,) = fake.events()
                self.assertEqual(sent["event"], f"agent.tool_call.{kind}")
                self.assertEqual(sent["extra"].get("exit_status"), exit_status)
                self.assertEqual("exit_status" in sent["extra"], exit_status is not None)

    def test_a_string_response_is_never_parsed_as_json(self) -> None:
        with patch.object(ledger.json, "loads", side_effect=AssertionError("parsed")):
            for builder in (hook_input, patch_input, mcp_input):
                event = builder("PostToolUse", tool_response='{"exit_code": 1, "isError": true}')
                self.assertEqual(ledger.ledger_result(hook_input=event), ("ran", None))

    def test_a_result_it_cannot_read_is_ran_without_an_exit_status(self) -> None:
        fake = self.fake()
        with patch.object(ledger, "ledger_result", side_effect=RuntimeError("odd shape")):
            self.run_hook(hook_input("PostToolUse"), fake)
        (event,) = fake.events()
        self.assertEqual(event["event"], "agent.tool_call.ran")
        self.assertNotIn("exit_status", event["extra"])

    def test_every_hooked_tool_is_recorded(self) -> None:
        fake = self.fake()
        tools = [
            ("apply_patch", {"command": PATCH}, "codex", "apply_patch"),
            ("Bash", {"command": "ls"}, "codex", "Bash"),
            ("mcp__kubernetes_demo__pods_delete", {"name": "demo-pod"}, "kubernetes_demo", "pods_delete"),
            ("update_plan", {"plan": [{"status": "pending", "step": "Look"}]}, "codex", "update_plan"),
            ("view_image", {"path": "/tmp/a.png"}, "codex", "view_image"),
        ]
        for tool_name, tool_input, _, _ in tools:
            self.run_hook(hook_input(tool_input=tool_input, tool_name=tool_name), fake)
        self.assertEqual(
            [(event["extra"]["tool_namespace"], event["extra"]["tool_name"]) for event in fake.events()],
            [(namespace, name) for _, _, namespace, name in tools],
        )

    def test_other_hook_events_send_nothing(self) -> None:
        fake = self.fake()
        # Stop is handled, but sends nothing when the rollout shows nothing new (none here).
        for name in ("PermissionRequest", "PostToolUseFailure", "SessionStart", "Stop", None, 5):
            with self.subTest(name=name):
                self.assertIsNone(self.run_hook(hook_input("PostToolUse", hook_event_name=name), fake))
        self.assertEqual(fake.calls, [])
        self.assertEqual(ledger.LEDGER_THREADS, [])

    def test_ledger_read_mcp_tools_are_not_recorded(self) -> None:
        fake = self.fake()
        for event_name in ("PreToolUse", "PostToolUse"):
            with self.subTest(event_name=event_name):
                event = mcp_input(event_name, tool_name="mcp__any_server__list_ledger_entries")
                self.assertIsNone(self.run_hook(event, fake))
        self.assertEqual(fake.calls, [])
        self.assertEqual(ledger.LEDGER_THREADS, [])

    def test_the_investigation_reads_on_the_mezmo_server_are_not_recorded(self) -> None:
        fake = self.fake()
        for tool_name in ("get_investigation", "list_investigations"):
            for event_name in ("PreToolUse", "PostToolUse"):
                with self.subTest(tool_name=tool_name, event_name=event_name):
                    self.assertIsNone(self.run_hook(investigation_call(tool_name, event_name, opened()), fake))
        self.assertEqual(fake.calls, [])
        # On another server, a tool of that name is an ordinary call.
        self.run_hook(investigation_call("get_investigation", "PreToolUse", server="other"), fake)
        self.assertEqual([event["extra"]["tool_namespace"] for event in fake.events()], ["other"])

    def test_non_mcp_ledger_tool_names_are_recorded(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input(tool_name="list_ledger_entries"), fake)
        (event,) = fake.events()
        self.assertEqual(event["extra"]["tool_name"], "list_ledger_entries")

    def test_an_unknown_identity_sends_nothing(self) -> None:
        fake = self.fake()
        for name in ("PreToolUse", "PostToolUse"):
            for fields in (
                {"tool_use_id": DROP}, {"session_id": " "}, {"tool_input": "ls"}, {"tool_name": "mcp__codex__Bash"},
            ):
                with self.subTest(name=name, fields=fields):
                    self.assertIsNone(self.run_hook(hook_input(name, **fields), fake))
        self.assertEqual(fake.calls, [])
        self.assertEqual(self.spool_lines(), [])


class FieldTests(LedgerTestCase):
    def test_messages_and_intent_source(self) -> None:
        long = "echo " + "x" * 200
        cases = [
            (hook_input, {}, "codex.Bash: ls -la"),
            (hook_input, {"tool_input": {"command": "  kubectl get pods \\\n\t-n staging  "}},
             "codex.Bash: kubectl get pods \\ -n staging"),
            (hook_input, {"tool_input": {"command": long}}, "codex.Bash: " + long[:80]),
            (hook_input, {"tool_input": {"command": "ls", "description": "List files"}}, "codex.Bash: ls"),
            (hook_input, {"tool_input": {"command": ["ls", "-la"]}}, "codex.Bash"),
            (hook_input, {"tool_input": {"command": "  \n "}}, "codex.Bash"),
            (hook_input, {"tool_input": {}}, "codex.Bash"),
            (patch_input, {}, "codex.apply_patch: *** Begin Patch *** Add File: notes.txt +hello *** End Patch"),
            (mcp_input, {}, "kubernetes_demo.pods_delete"),
            (mcp_input, {"tool_input": {"command": "delete it"}}, "kubernetes_demo.pods_delete: delete it"),
        ]
        for builder, fields, intent in cases:
            with self.subTest(builder=builder.__name__, fields=fields):
                config = ledger.load_ledger_config()
                started = ledger.ledger_event(config=config, hook_input=builder("PreToolUse", **fields), kind="started")
                ran = ledger.ledger_event(
                    config=config, hook_input=builder("PostToolUse", tool_response="first\nsecond", **fields), kind="ran"
                )
                failed = ledger.ledger_event(
                    config=config, hook_input=builder("PostToolUse", tool_response={"content": "bad", "isError": True}, **fields),
                    kind="failed",
                )
                not_run = ledger.ledger_event(
                    config=config, hook_input=builder("PreToolUse", **fields), kind="not_run", outcome="denied", reason="No."
                )
                self.assertEqual(started["message"], intent)
                self.assertEqual(ran["message"], f"{intent}: ran - first")
                self.assertEqual(failed["message"], f"{intent}: failed - bad")
                self.assertEqual(not_run["message"], f"{intent}: not run - No.")
                for event in (started, ran, failed, not_run):
                    self.assert_valid(event)
                    self.assertEqual(event["extra"]["intent_source"], "none")

    def test_the_envelope_names_codex_as_an_agent(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input(), fake)
        self.run_hook(mcp_input(), fake)
        bash, mcp = fake.events()
        self.assertEqual((bash["extra"]["tool_namespace"], bash["extra"]["tool_name"]), ("codex", "Bash"))
        self.assertEqual((mcp["extra"]["tool_namespace"], mcp["extra"]["tool_name"]), ("kubernetes_demo", "pods_delete"))
        for event, source in ((bash, hook_input()), (mcp, mcp_input())):
            self.assertEqual(event["actor"], {"pk": "codex:session-1", "type": "agent"})
            self.assertEqual(event["application"], {"name": "mezmo-codex-plugin", "version": ledger.LEDGER_VERSION})
            self.assertEqual(event["entity_type"], "tool_call")
            self.assertEqual(event["entity_id"], "unknown")
            self.assertIs(event["internal"], False)
            self.assertEqual(event["extra"]["agent"], "codex")
            # `pods_delete` holds a write word but names no service.
            self.assertEqual(event["extra"]["access"], "write" if event is mcp else "read")
            self.assertEqual(event["extra"]["target"], "unknown")
            self.assertEqual(event["extra"]["session_id"], "session-1")
            self.assertEqual(event["extra"]["request_id"], identity(source).request_id)
            self.assertNotIn("correlation_id", event)

    def test_the_version_matches_the_plugin_manifest(self) -> None:
        manifest = json.loads((ADAPTER_DIR / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(ledger.LEDGER_VERSION, manifest["version"])
        self.assertEqual(self.build("started")["application"]["version"], manifest["version"])

    def test_output_text_shapes_give_the_message_line(self) -> None:
        cases = [
            ("plain text\nmore", "ran - plain text"),
            ("\n\n  first   line \nsecond", "ran - first line"),
            (PATCH_RESPONSE, "ran - Exit code: 0"),
            (dict(MCP_RESPONSE), "ok - pod deleted"),
            ({"content": "pod deleted"}, "ran - pod deleted"),
            ({"content": [{"type": "image"}, {"text": "\nfrom blocks", "type": "text"}, "loose"]}, "ran - from blocks"),
            ([{"text": "listed", "type": "text"}], "ran - listed"),
            ({"stderr": "warning: x", "stdout": "  "}, "ran - warning: x"),
            ("", "ran"),
            (42, "ran"),
            ({"other": "x"}, "ran"),
            ("ls: /nope: No such file or directory", "ran - ls: /nope: No such file or directory"),
        ]
        for response, ending in cases:
            with self.subTest(response=response):
                fake = self.fake()
                self.run_hook(hook_input("PostToolUse", tool_response=response), fake)
                self.assertEqual(fake.events()[0]["message"], f"codex.Bash: ls -la: {ending}")

    def test_output_is_rendered_as_text_or_sorted_compact_json(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse", tool_response={"b": "é", "a": [1, 2]}), fake)
        self.run_hook(hook_input("PostToolUse", tool_response="a\nb\n"), fake)
        as_object, as_text = fake.events()
        self.assertEqual(as_object["extra"]["output"], '{"a":[1,2],"b":"é"}')
        self.assertEqual(as_text["extra"]["output"], "a\nb\n")
        self.assertEqual(ledger.ledger_json("Exit code 1\nboom"), "Exit code 1\nboom")

    def test_arguments_output_and_message_are_cut(self) -> None:
        fake = self.fake()
        long = "x" * 10_000
        self.run_hook(hook_input(tool_input={"command": long}), fake)
        self.run_hook(hook_input("PostToolUse", tool_input={"command": long}, tool_response=long), fake)
        started, ran = fake.events()
        not_run = ledger.ledger_event(
            config=ledger.load_ledger_config(), hook_input=hook_input(), kind="not_run", outcome="denied", reason="r " * 1000
        )
        self.assertEqual(len(started["extra"]["arguments"]), 4096)
        self.assertEqual(started["message"], "codex.Bash: " + "x" * 80)
        self.assertEqual(len(ran["extra"]["output"]), 4096)
        self.assertEqual(len(ran["message"]), 200)
        self.assertEqual(len(json.loads(not_run["extra"]["output"])["reason"]), 300)
        self.assertEqual(len(not_run["message"]), 200)

    def test_arguments_only_on_started(self) -> None:
        fake = self.fake()
        tool_input = {"command": "echo CANARY", "workdir": "/tmp/demo"}
        self.run_hook(hook_input(tool_input=tool_input), fake)
        self.run_hook(hook_input("PostToolUse", tool_input=tool_input), fake)
        started, ran = fake.events()
        self.assertEqual(json.loads(started["extra"]["arguments"]), tool_input)
        self.assertNotIn("arguments", ran["extra"])
        self.assertNotIn("output", started["extra"])

    def test_output_is_omitted_without_a_tool_response(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse", tool_response=DROP), fake)
        (ran,) = fake.events()
        self.assertNotIn("output", ran["extra"])
        self.assertEqual(ran["message"], "codex.Bash: ls -la: ran")

    def start_time(self, event: Mapping[str, Any], approved_at: float) -> Path:
        """The file the governance hook writes when it approves `event`."""
        path = ledger.start_time_path(identity(event).decision_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(approved_at), encoding="utf-8")
        return path

    def test_a_start_time_gives_the_duration_and_is_removed(self) -> None:
        fake = self.fake()
        event = hook_input("PostToolUse")
        start_time = self.start_time(event, time.time() - 1.5)
        self.run_hook(event, fake)
        (ran,) = fake.events()
        self.assertIsInstance(ran["extra"]["duration_ms"], int)
        self.assertTrue(1500 <= ran["extra"]["duration_ms"] < 60_000)
        self.assertEqual(list(ran["extra"]), sorted(ran["extra"]))
        self.assertFalse(start_time.exists())

    def test_no_duration_is_sent_without_a_start_time(self) -> None:
        # Codex sends none, so one in the hook input is not the call's.
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse", duration_ms=12, started_at="2026-11-10T00:00:00Z"), fake)
        (ran,) = fake.events()
        self.assertNotIn("duration_ms", ran["extra"])
        self.assertNotIn("started_at", ran["extra"])

    def test_a_start_time_older_than_seven_days_is_removed(self) -> None:
        eight_days_ago = time.time() - 8 * 24 * 3600
        lost = self.start_time(hook_input("PostToolUse", tool_use_id="lost"), eight_days_ago)
        os.utime(lost, (eight_days_ago, eight_days_ago))
        running = self.start_time(hook_input("PostToolUse", tool_use_id="running"), time.time())
        self.run_hook(hook_input("PostToolUse"))
        self.assertFalse(lost.exists())
        self.assertTrue(running.exists())

    def test_decision_id_only_when_governance_has_a_key(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse"), fake)
        self.use_governance()
        self.assertTrue(ledger.governance_configured())
        self.run_hook(hook_input("PostToolUse"), fake)
        off, on = fake.events()
        self.assertNotIn("decision_id", off["extra"])
        self.assertEqual(on["extra"]["decision_id"], on["extra"]["call_id"])


class StartTimeTests(LedgerTestCase):
    """An approved call leaves the ledger hook the time of its approval, only while the ledger is on."""

    def approve(self, env: Mapping[str, str]) -> Any:
        self.use_governance()
        with patch.dict(os.environ, {**GOVERNANCE, **env}):
            return hook.handle_event(hook_input(), http=GovernanceHttp((200, {"approved": True})))

    def test_an_approved_call_saves_its_start_time_only_while_the_ledger_is_on(self) -> None:
        self.set_ledger(False)
        self.assertIsNone(self.approve({}))
        self.assertFalse(self.state_dir.exists())
        self.set_ledger(True)

        before = time.time()
        self.assertIsNone(self.approve({}))
        decision_id = identity(hook_input()).decision_id
        start_time = self.state_dir / "codex-calls" / decision_id
        self.assertEqual(ledger.start_time_path(decision_id), start_time)
        self.assertTrue(before <= float(start_time.read_text(encoding="utf-8")) <= time.time())
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(start_time.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(start_time.stat().st_mode), 0o600)

    def test_a_start_time_that_cannot_be_written_leaves_the_approval_alone(self) -> None:
        self.state_dir.write_text("a file where the folder should be", encoding="utf-8")
        self.assertIsNone(self.approve({}))


class InvestigationTests(LedgerTestCase):
    def sent(self, name: str = "PreToolUse") -> dict[str, Any]:
        fake = self.fake()
        self.run_hook(hook_input(name), fake)
        (event,) = fake.events()
        return event

    def test_investigation_and_references_come_from_session_state(self) -> None:
        self.write_state({
            "investigation": {"investigation_id": f" {INVESTIGATION_ID} ", "joined_at": "2026-11-09T00:00:00Z"},
            "references": [MEMORY_REFERENCE],
        })
        for name in ("PreToolUse", "PostToolUse"):
            event = self.sent(name)
            self.assertEqual(event["investigation_id"], INVESTIGATION_ID)
            self.assertEqual(event["extra"]["references"], [MEMORY_REFERENCE])

    def test_the_state_file_is_the_codex_one(self) -> None:
        self.assertEqual(REAL_DEFAULT_STATE_DIR, HOME_AT_IMPORT / ".mezmo" / "governance" / "codex-sessions")
        self.assertEqual(ledger.session_state_path("session-1"), self.state_dir / "session-1.json")
        self.assertEqual(ledger.session_state_path("a/b:c" + "x" * 200).name, "a_b_c" + "x" * 123 + ".json")
        del os.environ["MEZMO_GOVERNANCE_STATE_DIR"]
        self.assertEqual(ledger.session_state_path("session-1"), self.default_state_dir / "session-1.json")

    def test_the_hook_writes_only_its_last_send_and_call_ids_to_the_state(self) -> None:
        path = ledger.session_state_path("session-1")
        self.assertFalse(ledger.record_governance_refusal(hook_input=hook_input(), ledger_http=self.fake(), outcome="denied", reason="No."))
        self.assertFalse(self.state_dir.exists())
        self.run_hook(hook_input("PreToolUse"))
        self.run_hook(hook_input("PostToolUse"))
        state = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(sorted(state), ["call_ids", "ledger_last_send", "session_id", "updated", "version"])
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID}})
        self.run_hook(hook_input("PostToolUse"))
        state = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(state["investigation"], {"investigation_id": INVESTIGATION_ID})
        # In an investigation the call is numbered.
        self.assertEqual(
            sorted(state), ["investigation", "ledger_last_send", "next_call_number", "session_id", "updated", "version"]
        )

    def test_a_state_without_a_usable_id_sends_no_investigation_id(self) -> None:
        for state in (
            {"investigation": None}, {"investigation": {"investigation_id": "  "}},
            {"investigation": {"investigation_id": None}}, {"investigation": {"investigation_id": 7}},
            # An incident key an older release kept is not an investigation id.
            {"investigation": {"incident_key": "jira:LOG-1", "joined_at": "2026-11-09T00:00:00Z"}},
            {"investigation": "x"}, [1],
        ):
            with self.subTest(state=state):
                self.write_state(state)
                event = self.sent()
                self.assertNotIn("investigation_id", event)
                self.assertNotIn("jira:LOG-1", json.dumps(event))

    def test_an_unreadable_state_file_means_no_investigation(self) -> None:
        self.state_dir.mkdir(parents=True)
        ledger.session_state_path("session-1").write_text("{not json", encoding="utf-8")
        event = self.sent()
        self.assertNotIn("investigation_id", event)
        self.assertNotIn("references", event["extra"])

    def test_an_older_investigation_id_in_the_environment_is_not_sent(self) -> None:
        os.environ["MEZMO_LEDGER_INVESTIGATION_ID"] = "env-thread"
        event = self.sent()
        self.assertNotIn("investigation_id", event)
        self.assertNotIn("env-thread", json.dumps(event))

    def test_no_investigation_fields_without_a_source(self) -> None:
        self.write_state({"references": MEMORY_REFERENCE})
        event = self.sent()
        self.assertNotIn("investigation_id", event)
        self.assertNotIn("references", event["extra"])


class InvestigationChangeTests(LedgerTestCase):
    """The Mezmo server's investigation tools, whose replies set the session's investigation."""

    CLOSED = {"investigation_id": INVESTIGATION_ID, "result": "closed", "state": "closed"}

    def state(self) -> dict[str, Any]:
        path = ledger.session_state_path("session-1")
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    def held(self) -> str | None:
        return ledger.held_investigation(self.state())

    def hold(self, investigation_id: str | None) -> None:
        self.write_state({"investigation": {"investigation_id": investigation_id, "joined_at": "2026-11-09T00:00:00+00:00"}}
                         if investigation_id else {})

    def test_each_reply_changes_the_state_as_the_table_says(self) -> None:
        reopened = {"investigation_id": OTHER_INVESTIGATION_ID, "result": "reopened", "state": "open"}
        # (tool, reply, held before, held after)
        rows = [
            ("open_investigation", opened("joined"), None, INVESTIGATION_ID),
            ("open_investigation", opened("created"), None, INVESTIGATION_ID),
            ("open_investigation", opened("joined", OTHER_INVESTIGATION_ID), INVESTIGATION_ID, OTHER_INVESTIGATION_ID),
            ("open_investigation", opened("joined"), INVESTIGATION_ID, INVESTIGATION_ID),
            ("open_investigation", opened("closed", OTHER_INVESTIGATION_ID), INVESTIGATION_ID, INVESTIGATION_ID),
            ("open_investigation", opened("closed"), None, None),
            ("open_investigation", opened("choose"), INVESTIGATION_ID, INVESTIGATION_ID),
            ("open_investigation", opened("choose"), None, None),
            ("close_investigation", self.CLOSED, INVESTIGATION_ID, None),
            ("close_investigation", {**self.CLOSED, "result": "already_closed"}, INVESTIGATION_ID, None),
            ("close_investigation", {**self.CLOSED, "investigation_id": OTHER_INVESTIGATION_ID}, INVESTIGATION_ID,
             INVESTIGATION_ID),
            ("close_investigation", {**self.CLOSED, "state": "open"}, INVESTIGATION_ID, INVESTIGATION_ID),
            ("reopen_investigation", reopened, None, OTHER_INVESTIGATION_ID),
            ("reopen_investigation", reopened, INVESTIGATION_ID, OTHER_INVESTIGATION_ID),
            ("reopen_investigation", {**reopened, "state": "closed"}, None, None),
            # Another session closed the one held.
            ("add_investigation_finding", self.CLOSED, INVESTIGATION_ID, None),
            ("add_investigation_finding", {**self.CLOSED, "state": "open"}, INVESTIGATION_ID, INVESTIGATION_ID),
            ("add_investigation_finding", {**self.CLOSED, "investigation_id": OTHER_INVESTIGATION_ID},
             INVESTIGATION_ID, INVESTIGATION_ID),
            ("add_investigation_finding", self.CLOSED, None, None),
            ("get_investigation", self.CLOSED, INVESTIGATION_ID, None),
            ("get_investigation", {**self.CLOSED, "state": "open"}, INVESTIGATION_ID, INVESTIGATION_ID),
            ("get_investigation", {**self.CLOSED, "investigation_id": OTHER_INVESTIGATION_ID}, INVESTIGATION_ID,
             INVESTIGATION_ID),
        ]
        for tool, answer, before, after in rows:
            with self.subTest(tool=tool, answer=answer, before=before):
                self.hold(before)
                fake = self.fake()
                self.run_hook(investigation_call(tool, answer=answer), fake)
                self.assertEqual(self.held(), after)
                if tool == "get_investigation":
                    self.assertEqual(fake.events(), [])
                    continue
                # A reply that holds an id changes the state before the call's ran, one that clears it after.
                (ran,) = fake.events()
                self.assertEqual((ran["event"], ran.get("investigation_id")), ("agent.tool_call.ran", after or before))
        # A new hold keeps only the id and when it began.
        self.hold(None)
        self.run_hook(investigation_call("open_investigation", answer=opened()), self.fake())
        investigation = self.state()["investigation"]
        self.assertEqual(set(investigation), {"investigation_id", "joined_at"})
        self.assertEqual(datetime.fromisoformat(investigation["joined_at"]).utcoffset().total_seconds(), 0)

    def test_an_error_reply_or_a_first_block_that_is_not_json_changes_nothing(self) -> None:
        for tool, answer in (
            ("open_investigation", opened("joined", OTHER_INVESTIGATION_ID)),
            ("close_investigation", self.CLOSED),
            ("add_investigation_finding", self.CLOSED),
            ("get_investigation", self.CLOSED),
        ):
            text = json.dumps(answer)
            for response in (
                reply(text, is_error=True),
                {"content": [{"text": "Done.", "type": "text"}, {"text": text, "type": "text"}], "isError": False},
                reply(text[:-1]),
                reply([answer]),
                reply({**answer, "investigation_id": "  "}),
                {"content": [], "isError": False},
                {"content": text, "isError": False},
                f"{tool}: investigation-service answered 400 (EINVAL): bad id",
            ):
                for before in (None, INVESTIGATION_ID):
                    with self.subTest(tool=tool, response=response, before=before):
                        self.hold(before)
                        self.run_hook(investigation_call(tool, tool_response=response), self.fake())
                        self.assertEqual(self.held(), before)

    def test_a_tool_of_that_name_on_another_server_is_an_ordinary_call(self) -> None:
        for server in ("other", "mezmo_staging", "plugin_mezmo_mezmo"):
            with self.subTest(server=server):
                self.hold(None)
                fake = self.fake()
                self.run_hook(investigation_call("open_investigation", "PreToolUse", server=server), fake)
                self.run_hook(investigation_call("open_investigation", answer=opened(), server=server), fake)
                self.assertIsNone(self.held())
                self.assertEqual(sorted(event["event"] for event in fake.events()),
                                 ["agent.tool_call.ran", "agent.tool_call.started"])
                for event in fake.events():
                    self.assertEqual(event["extra"]["tool_namespace"], server)
                    self.assertNotIn("investigation_id", event)

    def test_the_id_is_on_every_event_from_the_opens_end_to_the_closes_end(self) -> None:
        sequence = [
            (None, hook_input("PreToolUse", tool_use_id="bash-1")),
            (None, hook_input("PostToolUse", tool_use_id="bash-1")),
            (None, investigation_call("open_investigation", "PreToolUse")),
            (INVESTIGATION_ID, investigation_call("open_investigation", answer=opened())),
            (INVESTIGATION_ID, hook_input("PreToolUse", tool_use_id="bash-2")),
            (INVESTIGATION_ID, hook_input("PostToolUse", tool_use_id="bash-2")),
            (INVESTIGATION_ID, investigation_call("add_investigation_finding", "PreToolUse")),
            (INVESTIGATION_ID, investigation_call("add_investigation_finding", answer={**self.CLOSED, "state": "open"})),
            (INVESTIGATION_ID, investigation_call("close_investigation", "PreToolUse")),
            (INVESTIGATION_ID, investigation_call("close_investigation", answer=self.CLOSED)),
            (None, hook_input("PreToolUse", tool_use_id="bash-3")),
        ]
        fake = self.fake()
        for _, event in sequence:
            self.run_hook(event, fake)
        self.assertEqual([event.get("investigation_id") for event in fake.events()], [held for held, _ in sequence])
        # The writes are ordinary calls on the Mezmo server.
        self.assertEqual(
            [event["extra"]["tool_name"] for event in fake.events() if event["extra"]["tool_namespace"] == "mezmo"],
            ["open_investigation"] * 2 + ["add_investigation_finding"] * 2 + ["close_investigation"] * 2,
        )

    def test_a_close_by_another_session_drops_the_id_after_the_calls_end(self) -> None:
        for tool, held in (
            ("add_investigation_finding", [INVESTIGATION_ID, INVESTIGATION_ID, None]),
            # Not recorded, but its reply is read.
            ("get_investigation", [None]),
        ):
            with self.subTest(tool=tool):
                self.hold(INVESTIGATION_ID)
                fake = self.fake()
                self.run_hook(investigation_call(tool, "PreToolUse"), fake)
                self.run_hook(investigation_call(tool, answer=self.CLOSED), fake)
                self.run_hook(hook_input("PreToolUse", tool_use_id="bash-1"), fake)
                self.assertEqual([event.get("investigation_id") for event in fake.events()], held)
                self.assertIsNone(self.held())

    def test_a_session_that_holds_no_id_sends_no_investigation_id(self) -> None:
        fake = self.fake()
        for event in (
            hook_input("PreToolUse"), hook_input("PostToolUse"), mcp_input("PreToolUse"), mcp_input("PostToolUse"),
            investigation_call("open_investigation", answer=opened("choose")),
            investigation_call("close_investigation", answer=self.CLOSED),
        ):
            self.run_hook(event, fake)
        self.assertEqual(len(fake.events()), 6)
        for event in fake.events():
            self.assertNotIn("investigation_id", event)

    def test_a_change_the_state_did_not_take_warns(self) -> None:
        for action, event in (
            ("hold", investigation_call("open_investigation", answer=opened())),
            ("close", investigation_call("close_investigation", answer=self.CLOSED)),
        ):
            with self.subTest(action=action):
                self.hold(None if action == "hold" else INVESTIGATION_ID)
                fake = self.fake()
                with patch.object(ledger, "update_session_state", lambda *, change, lock_timeout, session_id: None):
                    self.run_hook(event, fake)
                self.assertIn(f"could not {action} investigation {INVESTIGATION_ID}", self.stderr)
                (ran,) = fake.events()
                self.assertEqual(ran.get("investigation_id"), None if action == "hold" else INVESTIGATION_ID)

    def test_an_open_that_outwaits_the_state_lock_is_never_written(self) -> None:
        try:
            import fcntl
        except ImportError:
            self.skipTest("no fcntl")
        with patch.object(ledger, "INVESTIGATION_STATE_TIMEOUT_SECONDS", 0.05):
            self.state_dir.mkdir(parents=True, exist_ok=True)
            path = ledger.session_state_path("session-1")
            # Another open file's lock, as another process would hold it. Freed after the hook's wait
            # ends, so a hook that waits for it without a bound fails here instead of hanging.
            lock = open(f"{path}.lock", "a")
            self.addCleanup(lock.close)
            fcntl.flock(lock, fcntl.LOCK_EX)
            release = threading.Timer(0.3, lock.close)
            self.addCleanup(release.cancel)
            release.start()
            fake = self.fake()
            self.run_hook(investigation_call("open_investigation", answer=opened()), fake)
        self.assertIn(f"could not hold investigation {INVESTIGATION_ID}", self.stderr)
        self.assertEqual([event["event"] for event in fake.events()], ["agent.tool_call.ran"])
        # Once the lock is free, nothing left over from the hook may still write the state.
        release.join(5)
        for thread in ledger.LEDGER_THREADS:
            thread.join(5)
        self.assertNotIn("investigation", self.state())


class RolloutTests(LedgerTestCase):
    """Codex runs no PostToolUse for a failed MCP call. The hook reads the session's rollout for it,
    and for what the agent said between calls."""

    def setUp(self) -> None:
        super().setUp()
        self.rollout = self.dir / "rollout.jsonl"
        self.rollout.write_text("", encoding="utf-8")

    def mcp(self, name: str = "PreToolUse", tool_use_id: str = "exec-1", **fields: Any) -> dict[str, Any]:
        fields.setdefault("transcript_path", str(self.rollout))
        return hook_input(
            name,
            tool_name="mcp__pagerduty__get_past_incidents",
            tool_input={"incident_id": "Q1"},
            tool_use_id=tool_use_id,
            **fields,
        )

    def append(self, *items: dict[str, Any]) -> None:
        with self.rollout.open("a", encoding="utf-8") as rollout:
            for item in items:
                rollout.write(json.dumps({"timestamp": "2026-11-19T19:05:47Z", "type": "event_msg",
                                          "payload": {"type": "item_completed", "item": item}}) + "\n")

    def failed(self, tool_use_id: str = "exec-1") -> dict[str, Any]:
        return {"type": "McpToolCall", "id": tool_use_id, "server": "pagerduty", "tool": "get_past_incidents",
                "status": "failed", "duration": {"secs": 1, "nanos": 250_000_000},
                "result": {"content": [{"type": "text", "text": "Access Denied (status 403)"}], "isError": True}}

    def said(self, text: str, phase: str = "commentary") -> dict[str, Any]:
        return {"type": "AgentMessage", "id": f"msg-{text[:5]}", "content": [{"type": "Text", "text": text}], "phase": phase}

    def sent(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        """The events this hook run sent, by event name: each kind goes in its own request."""
        fake = self.fake()
        self.run_hook(event, fake)
        return sorted(fake.events(), key=lambda sent: sent["event"])

    def test_a_failed_mcp_call_ends_as_failed_with_its_error_at_the_next_hook(self) -> None:
        (started,) = self.sent(self.mcp())
        self.assertEqual(started["event"], "agent.tool_call.started")
        self.append(self.failed())
        events = self.sent(hook_input(tool_use_id="tool-use-2", transcript_path=str(self.rollout)))
        self.assertEqual([event["event"] for event in events], ["agent.tool_call.failed", "agent.tool_call.started"])
        ended = events[0]
        self.assertEqual(ended["extra"]["call_id"], started["extra"]["call_id"])
        self.assertEqual(ended["extra"]["entry_key"], started["extra"]["call_id"] + ":end")
        self.assertEqual(ended["extra"]["output"], "Access Denied (status 403)")
        self.assertEqual(ended["extra"]["duration_ms"], 1250)
        self.assertIn("pagerduty.get_past_incidents: failed - Access Denied", ended["message"])
        # Settled once: a later hook sends no second end.
        self.assertEqual([event["event"] for event in self.sent(hook_input(tool_use_id="tool-use-3"))], ["agent.tool_call.started"])
        pending = json.loads(ledger.session_state_path("session-1").read_text())[ledger.PENDING_CALLS_FIELD]
        self.assertEqual(sorted(pending), ["tool-use-2", "tool-use-3"])

    def test_by_default_a_failed_mcp_calls_error_from_the_rollout_is_dropped(self) -> None:
        self.keep_output_for = None
        self.save_settings()
        self.sent(self.mcp())
        self.append(self.failed())
        ended = self.sent(hook_input(tool_use_id="tool-use-2", transcript_path=str(self.rollout)))[0]
        self.assertEqual(ended["event"], "agent.tool_call.failed")
        self.assertNotIn("output", ended["extra"])
        self.assertNotIn("Access Denied", json.dumps(ended))

    def test_a_call_that_reported_back_is_never_ended_twice(self) -> None:
        self.sent(self.mcp())
        self.append({**self.failed(), "status": "completed"})
        (ran,) = self.sent(self.mcp("PostToolUse", tool_response="ok"))
        self.assertEqual(ran["event"], "agent.tool_call.ran")
        self.assertEqual(self.sent(self.mcp("Stop")), [])

    def test_stop_ends_a_call_with_no_outcome_as_no_result(self) -> None:
        (started,) = self.sent(self.mcp())
        (ended,) = self.sent(self.mcp("Stop"))
        self.assertEqual(ended["event"], "agent.tool_call.no_result")
        self.assertEqual(ended["extra"]["call_id"], started["extra"]["call_id"])
        self.assertTrue(ended["message"].endswith(": no result reported"))
        self.assertEqual(self.sent(self.mcp("Stop")), [])

    def test_what_the_agent_says_in_an_investigation_is_sent_once_as_steps(self) -> None:
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID}})
        self.append(self.said("I'll check PagerDuty."), self.said("  "))
        events = self.sent(self.mcp())
        self.assertEqual([event["event"] for event in events], ["agent.session.step", "agent.tool_call.started"])
        step, call = events
        self.assertEqual((step["entity_type"], step["entity_id"]), ("agent_step", "session-1"))
        self.assertEqual(step["investigation_id"], INVESTIGATION_ID)
        self.assertEqual(step["message"], "I'll check PagerDuty.")
        self.assertEqual(
            step["extra"],
            {"agent": "codex", "session_id": "session-1", "step_id": "msg-I'll ", "text": "I'll check PagerDuty."},
        )
        # The call keeps its own intent: the narration is never a call's reason.
        self.assertEqual(call["message"], "pagerduty.get_past_incidents")
        self.append(self.said("Raised the limit.\nIt held.", "final_answer"))
        stopped = self.sent(self.mcp("Stop"))
        # The call itself never reported back either, so Stop ends it too.
        self.assertEqual([event["event"] for event in stopped], ["agent.session.step", "agent.tool_call.no_result"])
        final = stopped[0]
        self.assertEqual((final["message"], final["extra"]["text"]), ("Raised the limit. It held.", "Raised the limit.\nIt held."))
        self.assertEqual(self.sent(self.mcp("Stop")), [])

    def test_outside_an_investigation_no_steps_are_sent(self) -> None:
        self.append(self.said("I'll look around."))
        self.assertEqual([event["event"] for event in self.sent(self.mcp())], ["agent.tool_call.started"])
        # Read past, so joining later doesn't send what was said before.
        self.write_state({**json.loads(ledger.session_state_path("session-1").read_text()),
                          "investigation": {"investigation_id": INVESTIGATION_ID}})
        self.assertEqual([event["event"] for event in self.sent(self.mcp(tool_use_id="exec-2"))], ["agent.tool_call.started"])

    def test_steps_go_under_the_id_held_when_the_rollout_is_read(self) -> None:
        open_call = investigation_call("open_investigation", answer=opened(), transcript_path=str(self.rollout))
        self.append(self.said("Before the open."))
        # Read before the open changes the state, so it goes under no investigation.
        self.assertEqual([event["event"] for event in self.sent(open_call)], ["agent.tool_call.ran"])
        self.append(self.said("After the open."))
        step, _ = self.sent(self.mcp())
        self.assertEqual((step["event"], step["investigation_id"], step["extra"]["text"]),
                         ("agent.session.step", INVESTIGATION_ID, "After the open."))
        self.append(self.said("Closing it."))
        close_call = investigation_call(
            "close_investigation", answer={"investigation_id": INVESTIGATION_ID, "state": "closed"},
            transcript_path=str(self.rollout),
        )
        step, ran = self.sent(close_call)
        self.assertEqual((step["event"], step["investigation_id"]), ("agent.session.step", INVESTIGATION_ID))
        self.assertEqual(ran["investigation_id"], INVESTIGATION_ID)
        self.append(self.said("After the close."))
        self.assertEqual([event["event"] for event in self.sent(self.mcp(tool_use_id="exec-2"))], ["agent.tool_call.started"])

    def test_a_missing_or_garbled_rollout_never_stops_the_calls_own_event(self) -> None:
        self.rollout.write_bytes(b"\x00not json\n{\"payload\": 5}\n[1]\n{\"half\": ")
        self.assertEqual([event["event"] for event in self.sent(self.mcp())], ["agent.tool_call.started"])
        self.assertEqual(self.stderr, "")
        for path in (str(self.dir / "missing.jsonl"), str(self.dir), 5):
            with self.subTest(path=path):
                self.assertEqual(
                    [event["event"] for event in self.sent(self.mcp(tool_use_id=f"exec-{path}", transcript_path=path))],
                    ["agent.tool_call.started"],
                )

    def test_an_ending_belongs_to_the_investigation_its_call_started_under(self) -> None:
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID}})
        (started,) = self.sent(self.mcp())
        self.assertEqual(started["investigation_id"], INVESTIGATION_ID)
        # The session moves to another investigation while the call is still open.
        self.write_state({**json.loads(ledger.session_state_path("session-1").read_text()),
                          "investigation": {"investigation_id": OTHER_INVESTIGATION_ID}})
        self.append(self.failed())
        ended = [event for event in self.sent(self.mcp("Stop")) if event["event"] == "agent.tool_call.failed"]
        self.assertEqual([event["investigation_id"] for event in ended], [INVESTIGATION_ID])
        # A call started outside any investigation ends outside one too.
        state = json.loads(ledger.session_state_path("session-1").read_text())
        self.write_state({key: value for key, value in state.items() if key != "investigation"})
        self.sent(self.mcp(tool_use_id="exec-2"))
        self.write_state({**json.loads(ledger.session_state_path("session-1").read_text()),
                          "investigation": {"investigation_id": OTHER_INVESTIGATION_ID}})
        (no_result,) = [event for event in self.sent(self.mcp("Stop")) if event["event"] == "agent.tool_call.no_result"]
        self.assertNotIn("investigation_id", no_result)

    def test_an_oversized_line_is_skipped_not_read_forever(self) -> None:
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID}})
        with patch.object(ledger, "MAX_ROLLOUT_READ_BYTES", 300):
            self.rollout.write_text(json.dumps({"payload": {"type": "item_completed", "item": self.said("x" * 2000)}}) + "\n")
            self.append(self.said("After the long line."))
            texts = []
            for attempt in range(12):
                texts += [event["message"] for event in self.sent(self.mcp(tool_use_id=f"exec-{attempt}"))
                          if event["event"] == "agent.session.step"]
        self.assertEqual(texts, ["After the long line."])

    def shell(self, name: str = "PreToolUse", tool_use_id: str = "exec-sh", **fields: Any) -> dict[str, Any]:
        fields.setdefault("transcript_path", str(self.rollout))
        return hook_input(name, tool_input={"command": "kubectl get pods"}, tool_use_id=tool_use_id, **fields)

    def command(self, exit_code: int, tool_use_id: str = "exec-sh") -> dict[str, Any]:
        return {"type": "CommandExecution", "id": tool_use_id, "status": "completed", "exit_code": exit_code,
                "aggregated_output": "Unable to connect to the server", "duration": {"secs": 0, "nanos": 400_000_000}}

    def test_a_shell_exit_code_already_in_the_rollout_decides_ran_or_failed(self) -> None:
        # Codex gives a shell call's PostToolUse its output but no exit code.
        for exit_code, kind in ((1, "failed"), (0, "ran")):
            with self.subTest(exit_code=exit_code):
                call = f"exec-{exit_code}"
                self.sent(self.shell(tool_use_id=call))
                self.append(self.command(exit_code, call))
                (ended,) = self.sent(self.shell("PostToolUse", tool_use_id=call, tool_response="Unable to connect"))
                self.assertEqual(ended["event"], f"agent.tool_call.{kind}")
                self.assertEqual(ended["extra"]["exit_status"], exit_code)
        self.assertNotIn(ledger.PENDING_CALLS_FIELD, json.loads(ledger.session_state_path("session-1").read_text()))

    def test_a_shell_exit_code_that_shows_later_corrects_a_ran(self) -> None:
        (started,) = self.sent(self.shell())
        (ran,) = self.sent(self.shell("PostToolUse", tool_response="Unable to connect"))
        self.assertEqual(ran["event"], "agent.tool_call.ran")
        self.assertNotIn("exit_status", ran["extra"])
        self.append(self.command(1))
        events = self.sent(hook_input(tool_use_id="tool-use-2", transcript_path=str(self.rollout)))
        self.assertEqual([event["event"] for event in events], ["agent.tool_call.failed", "agent.tool_call.started"])
        failed = events[0]
        # The same call, recorded later, so it is the call's last record: failed, with its exit status.
        self.assertEqual(failed["extra"]["call_id"], started["extra"]["call_id"])
        self.assertEqual(failed["extra"]["exit_status"], 1)
        self.assertEqual(failed["extra"]["output"], "Unable to connect to the server")
        self.assertGreater(failed["timestamp"], ran["timestamp"])
        # Settled: Stop sends nothing more for it.
        stopped = self.sent(self.shell("Stop"))
        self.assertNotIn(started["extra"]["call_id"], [event["extra"]["call_id"] for event in stopped])

    def test_a_later_zero_exit_or_none_at_all_sends_nothing_more(self) -> None:
        (zero,) = self.sent(self.shell())
        self.sent(self.shell("PostToolUse", tool_response="ok"))
        self.append(self.command(0))
        later = self.sent(self.shell("PostToolUse", tool_use_id="exec-other", tool_response="ok"))
        self.assertNotIn(zero["extra"]["call_id"], [event["extra"]["call_id"] for event in later])
        # A shell call already recorded as ran never becomes no_result at Stop, with or without an exit code.
        (quiet,) = self.sent(self.shell(tool_use_id="exec-quiet"))
        self.sent(self.shell("PostToolUse", tool_use_id="exec-quiet", tool_response="ok"))
        stopped = self.sent(self.shell("Stop"))
        ids = {zero["extra"]["call_id"], quiet["extra"]["call_id"]}
        self.assertEqual([event for event in stopped if event["extra"].get("call_id") in ids], [])

    def test_an_exit_code_another_calls_hook_read_first_is_kept_for_this_call(self) -> None:
        self.sent(self.shell())
        self.append(self.command(1))
        # A parallel call's hook reads past this call's completed record first.
        self.sent(hook_input(tool_use_id="parallel", transcript_path=str(self.rollout)))
        (ended,) = [event for event in self.sent(self.shell("PostToolUse", tool_response="Unable to connect"))]
        self.assertEqual((ended["event"], ended["extra"]["exit_status"]), ("agent.tool_call.failed", 1))

    def test_stop_keeps_a_call_awaiting_its_exit_code_until_the_rollout_is_read_to_the_end(self) -> None:
        (started,) = self.sent(self.shell())
        self.sent(self.shell("PostToolUse", tool_response="Unable to connect"))
        with patch.object(ledger, "MAX_ROLLOUT_READ_BYTES", 300):
            # A long message the Stop's one read can't get past, then the exit code.
            self.append(self.said("x" * 2000), self.command(1))
            self.sent(self.shell("Stop"))
            failed = []
            for attempt in range(12):
                failed += [event for event in self.sent(hook_input(tool_use_id=f"later-{attempt}",
                                                                   transcript_path=str(self.rollout)))
                           if event["extra"].get("call_id") == started["extra"]["call_id"]]
        self.assertEqual([(event["event"], event["extra"]["exit_status"]) for event in failed],
                         [("agent.tool_call.failed", 1)])

    def test_a_partial_last_line_waits_for_the_next_read(self) -> None:
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID}})
        line = json.dumps({"payload": {"type": "item_completed", "item": self.said("Half way.")}})
        self.rollout.write_text(line[:20], encoding="utf-8")
        self.assertEqual([event["event"] for event in self.sent(self.mcp())], ["agent.tool_call.started"])
        self.rollout.write_text(line + "\n", encoding="utf-8")
        self.assertEqual(
            [event["event"] for event in self.sent(self.mcp(tool_use_id="exec-2"))],
            ["agent.session.step", "agent.tool_call.started"],
        )


class NumberedCallTests(LedgerTestCase):
    """Call numbers, the copies in <session>.calls.jsonl, and the investigation writes the hook rewrites."""

    FINDING = {"content": [{"type": "text", "value": "Pods are OOMKilled"}], "investigation_id": INVESTIGATION_ID}

    def setUp(self) -> None:
        super().setUp()
        self.calls = ledger.calls_path("session-1")

    def hold(self) -> None:
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID, "joined_at": "2026-11-09T00:00:00Z"}})

    def bash(self, n: int, name: str = "PostToolUse", **fields: Any) -> dict[str, Any]:
        fields.setdefault("tool_input", {"command": f"echo {n}"})
        return hook_input(name, tool_use_id=f"bash-{n}", **fields)

    def call(self, event: dict[str, Any], fake: FakeLedger | None = None) -> Any:
        """The call's PreToolUse, then `event` as its end. Returns the end's answer."""
        fake = fake if fake is not None else self.fake()
        self.run_hook({**event, "hook_event_name": "PreToolUse"}, fake)
        return self.run_hook(event, fake)

    def lines(self) -> list[dict[str, Any]]:
        if not self.calls.exists():
            return []
        return [json.loads(line) for line in self.calls.read_text(encoding="utf-8").splitlines()]

    def numbered(self, last: int) -> None:
        """Calls 1..last, as shell calls the hook numbered."""
        self.hold()
        for n in range(1, last + 1):
            self.call(self.bash(n))

    def finding(self, **arguments: Any) -> dict[str, Any]:
        return investigation_call("add_investigation_finding", "PreToolUse", tool_input={**self.FINDING, **arguments})

    def updated(self, answer: Any) -> dict[str, Any]:
        output = answer["hookSpecificOutput"]
        self.assertEqual((output["hookEventName"], output["permissionDecision"]), ("PreToolUse", "allow"))
        return output["updatedInput"]

    def test_calls_after_an_open_are_numbered_with_the_ledgers_text(self) -> None:
        fake = self.fake()
        self.call(investigation_call("open_investigation", answer=opened("created")), fake)
        answers = [self.call(event, fake) for event in (
            self.bash(1), mcp_input("PostToolUse", tool_use_id="mcp-2"), patch_input("PostToolUse", tool_use_id="patch-3"),
        )]
        self.assertEqual(answers, [
            {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": f"Ledger call {n}."}}
            for n in (1, 2, 3)
        ])
        events = fake.events()[2:]
        lines = self.lines()
        self.assertEqual([line["n"] for line in lines], [1, 2, 3])
        for line, (started, ended) in zip(lines, zip(events[::2], events[1::2])):
            extra = ended["extra"]
            with self.subTest(tool=extra["tool_name"]):
                self.assertEqual(line["call_id"], started["extra"]["call_id"])
                self.assertEqual(line["call_id"], extra["call_id"])
                self.assertEqual(line["tool"], f"{extra['tool_namespace']}.{extra['tool_name']}")
                self.assertEqual(line["arguments"], started["extra"]["arguments"])
                self.assertEqual(line["output"], extra["output"])
                self.assertEqual(line["time"], ended["timestamp"])
        self.assertEqual(lines[0]["title"], "codex.Bash: echo 1")
        # A call without a command has only its name for an intent.
        self.assertNotIn("title", lines[1])
        self.assertEqual(sorted(lines[0]), ["arguments", "call_id", "n", "output", "time", "title", "tool"])

    def test_these_calls_get_no_number(self) -> None:
        cases = [
            ("a call before the open", False, self.bash(1)),
            ("get_investigation", True, investigation_call("get_investigation", answer={"state": "open"})),
            ("add_investigation_finding", True, investigation_call("add_investigation_finding", answer={"state": "open"})),
            ("the ledger off", True, self.bash(2)),
        ]
        for label, held, event in cases:
            with self.subTest(label):
                self.write_state({})
                if held:
                    self.hold()
                if label == "the ledger off":
                    self.set_ledger(False)
                self.assertIsNone(self.call(event))
                self.assertEqual(self.lines(), [])

    def test_two_calls_ending_at_once_get_different_numbers(self) -> None:
        self.hold()
        fake = self.fake()
        answers: list[Any] = []
        threads = [
            threading.Thread(target=lambda n=n: answers.append(ledger.handle(self.bash(n), ledger_http=fake)))
            for n in (1, 2)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertEqual(
            sorted(answer["hookSpecificOutput"]["additionalContext"] for answer in answers),
            ["Ledger call 1.", "Ledger call 2."],
        )
        self.assertEqual(sorted(line["n"] for line in self.lines()), [1, 2])

    def test_output_the_keep_list_leaves_out_is_null(self) -> None:
        self.keep_output_for = None
        self.save_settings()
        self.hold()
        self.call(self.bash(1))
        (line,) = self.lines()
        self.assertIsNone(line["output"])

    def test_a_long_title_is_cut_to_200(self) -> None:
        self.hold()
        # Codex's intent is the tool's name and at most 80 characters of its command, so only a long
        # name makes it longer.
        self.call(hook_input("PostToolUse", tool_name="mcp__mezmo__" + "x" * 300, tool_input={"command": "ls"},
                             tool_response=dict(MCP_RESPONSE)))
        (line,) = self.lines()
        self.assertEqual(line["title"], line["tool"][:200])

    def test_the_calls_file_is_owner_only(self) -> None:
        self.hold()
        self.call(self.bash(1))
        self.assertEqual(stat.S_IMODE(self.calls.stat().st_mode), 0o600)

    def test_a_finding_carries_the_cited_copies_in_the_order_cited(self) -> None:
        self.numbered(3)
        copies = {line["n"]: {key: value for key, value in line.items() if key != "n"} for line in self.lines()}
        # A partial last line, as from a write cut off, is skipped.
        with self.calls.open("a", encoding="utf-8") as handle:
            handle.write('{"n": 4, "call_')
        fake = self.fake()
        updated = self.updated(self.run_hook(self.finding(cites=[3, 1]), fake))
        (started,) = fake.events()
        self.assertEqual(updated, {
            **self.FINDING,
            "calls": [copies[3], copies[1]],
            "session": {"agent": "codex", "session_id": "session-1"},
            "via_call_id": started["extra"]["call_id"],
        })

    def test_the_hooks_fields_replace_the_models(self) -> None:
        self.numbered(1)
        sent = {"calls": [{"call_id": "made-up"}], "session": {"agent": "other"}, "via_call_id": "made-up"}
        session = {"agent": "codex", "session_id": "session-1"}
        for tool in sorted(ledger.REWRITTEN_TOOL_NAMES):
            for cites in (DROP, []):
                with self.subTest(tool=tool, cites=cites):
                    written = {"investigation_id": INVESTIGATION_ID, "note": "kept", **sent}
                    if cites is not DROP:
                        written["cites"] = cites
                    fake = self.fake()
                    answer = self.run_hook(investigation_call(tool, "PreToolUse", tool_input=written), fake)
                    expected = {"investigation_id": INVESTIGATION_ID, "note": "kept", "session": session}
                    if tool == "add_investigation_finding":
                        expected["via_call_id"] = fake.events()[0]["extra"]["call_id"]
                    elif cites is not DROP:
                        expected["cites"] = cites
                    self.assertEqual(self.updated(answer), expected)

    def test_a_number_the_session_did_not_give_denies_the_finding(self) -> None:
        self.numbered(1)
        for cites, n in (([99], 99), ([1, 1], 1), ([1, "2"], 2)):
            with self.subTest(cites=cites):
                fake = self.fake()
                answer = self.run_hook(self.finding(cites=cites), fake)
                self.assertEqual(answer, {"hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": f"Ledger call {n} is not one of this session's numbered calls. "
                    "Cite only numbers the ledger gave you after a call, or leave them out.",
                }})
                self.assertEqual(fake.events(), [])

    def test_a_rewritten_calls_ids_agree(self) -> None:
        self.use_governance()
        self.numbered(1)
        before = self.finding(cites=[1])
        decided = identity(before).decision_id
        fake = self.fake()
        updated = self.updated(self.run_hook(before, fake))
        # Governance saves the start time under the id it decided on.
        ledger.save_start_time(decision_id=decided)
        self.run_hook(investigation_call("add_investigation_finding", tool_input=updated, answer={"state": "open"}), fake)
        started, ran = fake.events()
        self.assertEqual(updated["via_call_id"], decided)
        for event in (started, ran):
            self.assertEqual(event["extra"]["call_id"], decided)
            self.assertEqual(event["extra"]["decision_id"], decided)
        self.assertIn("duration_ms", ran["extra"])
        self.assertNotIn("pending_calls", json.loads(ledger.session_state_path("session-1").read_text(encoding="utf-8")))

    def test_a_rewritten_calls_result_line_keeps_the_approvals_ids(self) -> None:
        # Codex runs the ledger's PostToolUse beside governance's, so either can end first.
        self.use_governance()
        self.numbered(1)
        for order in ("governance", "ledger"):
            with self.subTest(first=order):
                tool_use_id = f"finding-{order}-first"
                before = investigation_call(
                    "add_investigation_finding", "PreToolUse", tool_input={**self.FINDING, "cites": [1]},
                    tool_use_id=tool_use_id,
                )
                fake = self.fake()
                http = GovernanceHttp((200, {"approved": True}))
                self.assertIsNone(hook.handle_event(before, http=http))
                updated = self.updated(self.run_hook(before, fake))
                after = investigation_call(
                    "add_investigation_finding", tool_input=updated, answer={"state": "open"}, tool_use_id=tool_use_id,
                )
                self.assertNotEqual(identity(after), identity(before))
                ends = [lambda: hook.handle_event(after), lambda: self.run_hook(after, fake)]
                for end in ends if order == "governance" else reversed(ends):
                    end()
                lines = [json.loads(line) for line in self.audit_log.read_text(encoding="utf-8").splitlines()]
                (approved,) = http.payloads
                self.assertEqual(
                    [(line["status"], line["decision_id"], line["request_id"])
                     for line in lines if tool_use_id in line["request_id"]],
                    [("observed", approved["decision_id"], approved["request_id"])],
                )

    def test_a_failure_inside_the_rewrite_sends_the_call_unchanged(self) -> None:
        self.numbered(1)
        fake = self.fake()
        with patch.object(ledger, "investigation_input", side_effect=RuntimeError("boom")):
            self.assertIsNone(self.run_hook(self.finding(cites=[1]), fake))
        self.assertEqual([event["event"] for event in fake.events()], ["agent.tool_call.started"])

    def test_after_a_compaction_the_last_40_are_listed(self) -> None:
        self.hold()
        copies = [{"n": n, "tool": "codex.Bash", "title": f"codex.Bash: echo {n}", "arguments": "{}"} for n in range(1, 50)]
        copies.append({"n": 50, "tool": "mezmo.find_log_patterns", "arguments": json.dumps({"query": "x" * 200})})
        self.calls.write_text("".join(json.dumps(copy) + "\n" for copy in copies), encoding="utf-8")
        compact = {"hook_event_name": "SessionStart", "session_id": "session-1", "source": "compact"}
        answer = self.run_hook(compact)
        lines = answer["hookSpecificOutput"]["additionalContext"].splitlines()
        self.assertEqual(answer["hookSpecificOutput"]["hookEventName"], "SessionStart")
        self.assertEqual(lines[0], "Ledger calls recorded so far in this session (number: tool, what it did):")
        self.assertEqual(len(lines), 41)
        self.assertEqual(lines[1], "11: codex.Bash codex.Bash: echo 11")
        self.assertEqual(lines[-1], "50: mezmo.find_log_patterns " + json.dumps({"query": "x" * 200})[:120])
        with self.subTest("another source"):
            self.assertIsNone(self.run_hook({**compact, "source": "startup"}))
        with self.subTest("no investigation held"):
            self.write_state({})
            self.assertIsNone(self.run_hook(compact))


class ReferenceTests(LedgerTestCase):
    """The references a Mezmo Memory brief or Insights read saves in the session state."""

    def state_path(self) -> Path:
        return ledger.session_state_path("session-1")

    def references(self) -> list[dict[str, Any]]:
        return json.loads(self.state_path().read_text(encoding="utf-8"))["references"]

    def identities(self) -> list[dict[str, Any]]:
        """The saved references without `read_at`, which changes with each read."""
        return [{key: value for key, value in item.items() if key != "read_at"} for item in self.references()]

    def test_the_fixtures_save_their_references_and_a_reread_moves_to_the_end(self) -> None:
        pattern = {"id": PATTERN_ID, "tool": "find_log_patterns", "type": "insights"}
        # (the call, what it saves, another call, what that one saves)
        for name, saved, other, other_saved in (
            ("mezmo_memory_brief", BRIEF_REFERENCES, "find_log_patterns", [pattern]),
            ("find_log_patterns", [pattern], "mezmo_memory_brief", BRIEF_REFERENCES),
        ):
            with self.subTest(fixture=name):
                self.state_path().unlink(missing_ok=True)
                self.run_hook(fixture(name))
                self.assertEqual(self.identities(), saved)
                for item in self.references():
                    if "read_at" in item:
                        self.assertEqual(datetime.fromisoformat(item["read_at"]).utcoffset().total_seconds(), 0)
                self.run_hook(fixture(other))
                self.run_hook(fixture(name))
                self.assertEqual(self.identities(), other_saved + saved)

    def test_a_full_list_keeps_the_newest_in_order(self) -> None:
        seeded = [{"record": f"claim_{index:032x}", "type": "memory", "version": 1} for index in range(20)]
        self.write_state({"references": seeded})
        self.run_hook(fixture("find_log_patterns"))
        references = self.references()
        self.assertEqual(len(references), 20)
        self.assertEqual(references[:19], seeded[1:])
        self.assertEqual(references[19]["id"], PATTERN_ID)

    def test_nothing_is_saved_for_a_call_that_reads_no_memory_or_insights(self) -> None:
        brief = fixture("mezmo_memory_brief")
        empty = dict(brief["tool_response"]["structuredContent"], records=[])
        cases = {
            "a get tool not in the list": fixture("find_log_patterns", tool_name="mcp__mezmo__get_pipeline_overview"),
            "Bash": hook_input("PostToolUse"),
            "list_ledger_entries": fixture("find_log_patterns", tool_name="mcp__mezmo__list_ledger_entries"),
            # These keep the brief's records, so only the event or its result keeps them out. Codex
            # sends `failed` only for a result that states it, as an MCP result's `isError` does.
            "a failed brief": fixture("mezmo_memory_brief", tool_response=dict(brief["tool_response"], isError=True)),
            "a brief with no records": fixture("mezmo_memory_brief", tool_response={
                "content": [{"text": json.dumps(empty), "type": "text"}], "isError": False, "structuredContent": empty,
            }),
            "PreToolUse": fixture("mezmo_memory_brief", hook_event_name="PreToolUse"),
        }
        for case, event in cases.items():
            with self.subTest(case=case):
                shutil.rmtree(self.state_dir, ignore_errors=True)
                self.run_hook(event)
                # The state may hold the hook's last send, never references.
                path = ledger.session_state_path("session-1")
                state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
                self.assertNotIn("references", state)

    def test_only_valid_state_references_are_sent(self) -> None:
        bad = {"record": "claim_bad", "type": "memory", "version": -1}
        for references, expected in (([bad, MEMORY_REFERENCE], [MEMORY_REFERENCE]), ([bad, {"kind": "pr"}], None)):
            with self.subTest(references=references):
                self.write_state({"references": references})
                fake = self.fake()
                self.run_hook(hook_input(), fake)
                (event,) = fake.events()
                self.assertEqual(event["extra"].get("references"), expected)

    def test_the_next_calls_started_carries_the_references_and_the_reads_own_ran_does_not(self) -> None:
        # A session id with spaces around it is the same session, so the write lands in the file
        # ledger_context reads.
        for name, session_id in (
            ("mezmo_memory_brief", "session-1"),
            ("find_log_patterns", "session-1"),
            ("mezmo_memory_brief", " session-1 "),
        ):
            with self.subTest(fixture=name, session_id=session_id):
                self.state_path().unlink(missing_ok=True)
                fake = self.fake()
                self.run_hook(fixture(name, session_id=session_id), fake)
                self.run_hook(hook_input(), fake)
                ran, started = fake.events()
                self.assertEqual(ran["event"], "agent.tool_call.ran")
                self.assertNotIn("references", ran["extra"])
                self.assertEqual(started["event"], "agent.tool_call.started")
                self.assertEqual(started["extra"]["references"], self.references())

    def test_an_insights_tool_with_no_id_gets_a_hash_of_its_arguments(self) -> None:
        arguments = {"end_time": "2026-11-12T10:00:00Z", "service": "checkout", "start_time": "2026-11-12T09:00:00Z"}
        response = {
            "content": [{"text": '{"edges":[],"nodes":[{"service":"checkout"}]}', "type": "text"}],
            "isError": False,
            "structuredContent": None,
        }
        for tool in ("get_service_failure_rates", "get_service_graph"):
            with self.subTest(tool=tool):
                self.state_path().unlink(missing_ok=True)
                call = fixture(
                    "find_log_patterns", tool_input=arguments, tool_name=f"mcp__mezmo__{tool}", tool_response=response
                )
                text = json.dumps([tool, arguments], separators=(",", ":"), sort_keys=True)
                self.run_hook(call)
                self.run_hook(call)
                self.run_hook(dict(call, tool_input=dict(arguments, service="payments")))
                ids = [item["id"] for item in self.references()]
                self.assertEqual(len(ids), 2)
                self.assertEqual(ids[0], hashlib.sha256(text.encode("utf-8")).hexdigest()[:16])
                self.assertRegex(ids[1], r"^[0-9a-f]{16}$")
                self.assertNotEqual(ids[1], ids[0])

    def test_saved_items_hold_only_their_keys_and_none_of_the_calls_content(self) -> None:
        marker = "MARKER_NOT_FOR_THE_STATE"
        brief = fixture("mezmo_memory_brief")
        result = brief["tool_response"]["structuredContent"]
        result["records"][0]["note"] = marker
        result["text"] = marker
        brief["tool_response"]["content"][0]["text"] = json.dumps(result)
        brief["tool_input"]["symptoms"] = marker
        patterns = fixture("find_log_patterns")
        found = json.loads(patterns["tool_response"]["content"][0]["text"])
        found["patterns"][0]["template_text"] = marker
        patterns["tool_response"]["content"][0]["text"] = json.dumps(found)
        patterns["tool_input"]["query"] = marker
        self.run_hook(brief)
        self.run_hook(patterns)
        self.assertNotIn(marker, self.state_path().read_text(encoding="utf-8"))
        allowed = {"insights": {"id", "read_at", "tool", "type"}, "memory": {"record", "type", "version"}}
        references = self.references()
        self.assertEqual([item["type"] for item in references], ["memory", "memory", "insights"])
        for item in references:
            with self.subTest(item=item):
                self.assertEqual(set(item), allowed[item["type"]])


class AllowlistTests(LedgerTestCase):
    """Output is recorded only for the tools setup lists: by default, the Mezmo MCP server's."""

    def setUp(self) -> None:
        super().setUp()
        self.keep_output_for = None
        self.save_settings()

    def ended(self, event: dict[str, Any]) -> dict[str, Any]:
        config = ledger.load_ledger_config()
        assert config is not None
        kind, exit_status = ledger.ledger_result(hook_input=event)
        found = ledger.ledger_event(config=config, exit_status=exit_status, hook_input=event, kind=kind)
        assert found is not None
        return found

    def test_by_default_a_shell_call_is_recorded_without_its_output(self) -> None:
        for response in ({"exit_code": 0, "stdout": "SECRET-OUTPUT"}, {"exit_code": 2, "stdout": "SECRET-OUTPUT"}):
            with self.subTest(response=response):
                ended = self.ended(hook_input("PostToolUse", tool_response=response))
                self.assertNotIn("output", ended["extra"])
                self.assertNotIn("SECRET-OUTPUT", json.dumps(ended))
                self.assertEqual(ended["extra"]["exit_status"], response["exit_code"])

    def test_by_default_the_mezmo_servers_output_is_recorded(self) -> None:
        ended = self.ended(mcp_input("PostToolUse", tool_name="mcp__mezmo__list_pipelines"))
        self.assertIn("pod deleted", ended["extra"]["output"])
        self.assertNotIn("output", self.ended(mcp_input("PostToolUse"))["extra"])
        self.assertNotIn("output", self.ended(patch_input("PostToolUse"))["extra"])

    def test_listed_tools_record_their_output(self) -> None:
        for listed, event, recorded in (
            (["mezmo", "Bash"], hook_input("PostToolUse", tool_response={"exit_code": 0, "stdout": "hi"}), True),
            (["mcp__kubernetes_demo__*"], mcp_input("PostToolUse"), True),
            (["kubernetes_demo"], mcp_input("PostToolUse"), True),
            (["mezmo"], mcp_input("PostToolUse", tool_name="mcp__kubernetes_demo__mezmo"), False),
            (["Bash"], mcp_input("PostToolUse", tool_name="mcp__kubernetes_demo__Bash"), False),
            ([], mcp_input("PostToolUse", tool_name="mcp__mezmo__x"), False),
        ):
            with self.subTest(listed=listed):
                self.keep_output_for = listed
                self.save_settings()
                self.assertEqual("output" in self.ended(event)["extra"], recorded)

    def test_a_refusal_keeps_its_reason(self) -> None:
        self.assertIn("output", self.build("not_run", reason="denied by policy")["extra"])


class PersonTests(LedgerTestCase):
    def test_no_event_says_who_the_person_is(self) -> None:
        # The ledger takes the person from the key; nothing the client sends names one.
        fake = self.fake()
        for name in ("PreToolUse", "PostToolUse"):
            self.run_hook(hook_input(name), fake)
        self.assertEqual(len(fake.events()), 2)
        for event in fake.events():
            self.assertNotIn("person_email", event["extra"])
        self.assertFalse(hasattr(ledger, "person_email"))


class SettingsTests(LedgerTestCase):
    def test_sending_is_off_when_switched_off_without_a_token_or_before_setup(self) -> None:
        old = {"MEZMO_LEDGER_URL": LEDGER_URL, "MEZMO_LEDGER_KEY": "k", "MEZMO_GOVERNANCE_TOKEN": "sts_env"}
        for case in ("off", "no token", "not set up"):
            with self.subTest(case=case), patch.dict(os.environ, old):
                self.ledger, self.pat = True, LEDGER_KEY
                if case == "off":
                    self.ledger = False
                elif case == "no token":
                    # Neither key: the ledger sends a service token alone too (sd:14195).
                    self.pat, self.governance_key = None, None
                self.save_settings()
                if case == "not set up":
                    (self.dir / ".mezmo" / "config.json").unlink()
                if True:
                    fake = self.fake()
                    for name in ("PreToolUse", "PostToolUse"):
                        self.assertIsNone(self.run_hook(hook_input(name), fake))
                        self.assertEqual(self.stderr, "")
                    self.assertIsNone(ledger.load_ledger_config())
                    self.assertEqual(fake.calls, [])
                    self.assertFalse(self.spool.exists())
                    self.assertEqual(ledger.LEDGER_THREADS, [])

    def test_the_spool_path_is_shared_with_claude_code(self) -> None:
        self.assertEqual(REAL_DEFAULT_LEDGER_SPOOL, HOME_AT_IMPORT / ".mezmo" / "ledger-spool.jsonl")
        self.assertEqual(ledger.ledger_spool_path(), self.spool)
        del os.environ["MEZMO_LEDGER_SPOOL"]
        self.assertEqual(ledger.ledger_spool_path(), self.default_spool)

    def test_post_ledger_events_builds_the_authorization_header_from_the_key(self) -> None:
        recorder = Recorder()
        url = serve(recorder, self)
        cases = [(None, None), ("Bearer abc", "Bearer abc"), ("Token abc", "Token abc"), ("abc", "Token abc")]
        for key, header in cases:
            with self.subTest(key=key):
                status, _ = ledger.post_ledger_events(events=[{"a": 1}], key=key, timeout=2.0, url=url)
                self.assertEqual(status, 202)
                headers = recorder.requests[-1]["headers"]
                self.assertEqual(headers.get("Authorization"), header)
                self.assertEqual(headers.get("Content-Type"), "application/json")
                self.assertEqual(headers.get("Accept"), "application/json")
                self.assertEqual(recorder.requests[-1]["body"], [{"a": 1}])

    def test_a_bad_status_line_is_kept_by_its_type_not_the_servers_text(self) -> None:
        # sd:12865: BadStatusLine's text is the server's line; the error is kept in session state and shown.
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)

        def answer() -> None:
            connection, _ = listener.accept()
            with connection:
                connection.recv(65536)
                connection.sendall(b"server-line-example\r\n\r\n")

        threading.Thread(target=answer, daemon=True).start()
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/v1/audit/events"
        with patch.dict(os.environ, {"NO_PROXY": "*"}), self.assertRaises(OSError) as raised:
            ledger.post_ledger_events(events=[{"a": 1}], key="abc", timeout=2.0, url=url)
        self.assertEqual(str(raised.exception), "BadStatusLine")

    def sent_authorization(self, name: str = "PostToolUse") -> str | None:
        """The Authorization header ledger.handle sends to a server defined here, or None when it sends nothing."""
        recorder = Recorder()
        self.point_at(serve(recorder, self))
        with patch.object(sys, "stderr", StringIO()):
            ledger.handle(hook_input(name))
        if not recorder.requests:
            return None
        (request,) = recorder.requests
        return request["headers"].get("Authorization")

    def test_the_key_is_the_personal_access_token_for_the_host(self) -> None:
        old = {"MEZMO_GOVERNANCE_TOKEN": "sts_token", "MEZMO_LEDGER_KEY": "ledger-key", "MEZMO_GOVERNANCE_URL": AUTHORIZE_URL}
        for pat, header in (("abc", "Token abc"), ("Bearer abc", "Bearer abc"), ("bearer abc", "bearer abc")):
            with self.subTest(pat=pat), patch.dict(os.environ, old):
                self.set_pat(pat)
                for name in ("PreToolUse", "PostToolUse"):
                    self.assertEqual(self.sent_authorization(name), header)
        # The governance service token only without a personal access token (sd:14195), and nothing without either.
        self.use_governance()
        self.set_pat(None)
        self.assertEqual(ledger.load_ledger_config().key, "sts_test")
        self.governance_key = None
        self.set_pat(None)
        self.assertIsNone(ledger.load_ledger_config())

    def test_a_token_saved_for_another_environment_is_never_sent(self) -> None:
        support_settings.write_codex_mcp(self.dir / ".codex", "https://mcp.use.dev.mezmo.it/mcp")
        self.assertIsNone(ledger.load_ledger_config())

    def test_an_unsafe_url_or_token_turns_sending_off(self) -> None:
        cases = [
            ("http://mcp.example.test/mcp", None, "must use https://", None),
            ("https://user:pw@mcp.example.test/mcp", None, "user name or password", "pw@"),
            ("ftp://127.0.0.1/mcp", None, "must use https://", None),
            ("https://mcp2.example.test/mcp", None, "must start with mcp.", None),
            (None, "bad\nkey", "personal access token holds a character", "bad"),
            (None, "bad\x7fkey", "personal access token holds a character", "bad"),
            (None, "bad\u00e9key", "personal access token holds a character", "bad"),
        ]
        for url, key, message, secret in cases:
            with self.subTest(url=url, key=key):
                self.pat = key or LEDGER_KEY
                self.save_settings()
                if url is not None:
                    support_settings.write_codex_mcp(self.dir / ".codex", url)
                fake = self.fake()
                self.run_hook(hook_input("PostToolUse"), fake)
                self.assertIsNone(ledger.load_ledger_config())
                self.assertEqual(fake.calls, [])
                self.assertFalse(self.spool.exists())
                self.assertEqual(len(self.stderr.splitlines()), 1)
                self.assertIn(message, self.stderr)
                if secret:
                    self.assertNotIn(secret, self.stderr)

    def test_https_and_loopback_http_are_allowed(self) -> None:
        for url, ledger_url in (
            ("https://mcp.example.test/mcp", "https://api.example.test/v1/audit/events"),
            ("http://localhost:65530/mcp", "http://localhost:65530/v1/audit/events"),
            ("http://[::1]:65530/mcp", "http://[::1]:65530/v1/audit/events"),
        ):
            with self.subTest(url=url):
                self.mcp_url = url
                self.save_settings()
                self.assertEqual(ledger.load_ledger_config(), ledger.LedgerConfig(LEDGER_KEY, ledger_url))

    def test_post_ledger_events_refuses_an_unsafe_url_before_any_request(self) -> None:
        with patch.object(ledger, "build_opener") as opener:
            for url in ("http://audit.example.test/v1/events", "https://user:pw_secret@audit.example.test/v1/events"):
                with self.subTest(url=url), self.assertRaises(hook.HookContractError) as caught:
                    REAL_POST_LEDGER(events=[{"a": 1}], key="abc", timeout=1.0, url=url)
                self.assertNotIn("pw_secret", str(caught.exception))
        opener.assert_not_called()

    def test_a_redirect_is_not_followed_and_the_events_are_dropped(self) -> None:
        elsewhere = Recorder()
        target = serve(elsewhere, self)
        redirect = Recorder(body=b"", headers={"Location": target}, status=307)
        self.point_at(serve(redirect, self))
        self.set_pat("ledger-key")
        with patch.object(sys, "stderr", StringIO()) as stderr:
            self.assertIsNone(ledger.handle(hook_input()))
        self.assertEqual(len(redirect.requests), 1)
        self.assertEqual(elsewhere.requests, [])
        self.assertEqual(self.spool_lines(), [])
        self.assertIn("HTTP 307", stderr.getvalue())

    def test_success_statuses_are_done(self) -> None:
        recorder = Recorder()
        self.point_at(serve(recorder, self))
        for status, body in ((200, b"{}"), (204, b""), (202, b"accepted, not json")):
            with self.subTest(status=status):
                recorder.status, recorder.body = status, body
                self.run_hook(hook_input(tool_use_id=f"call-{status}"), ledger.post_ledger_events)
                self.assertEqual(self.spool_lines(), [])
                self.assertEqual(self.stderr, "")
        self.assertEqual(len(recorder.requests), 3)

    def test_retryable_statuses_save_the_events(self) -> None:
        for status in (401, 408, 429, 500, 503):
            with self.subTest(status=status):
                self.spool.unlink(missing_ok=True)
                self.run_hook(hook_input(), self.fake((status, b"{}")))
                (saved,) = self.spooled()
                self.assertEqual(saved["event"], "agent.tool_call.started")

    def test_other_client_errors_drop_the_events(self) -> None:
        # 400: the ledger service refused the event. 403: the key may not write.
        for status in (400, 403, 404, 409, 422, 302):
            with self.subTest(status=status):
                self.run_hook(hook_input(), self.fake((status, b'{"code":"EINVAL"}')))
                self.assertEqual(self.spool_lines(), [])
                self.assertIn(f"HTTP {status}", self.stderr)

    def test_a_207_saves_only_the_rejected_events(self) -> None:
        config = ledger.load_ledger_config()
        events = [self.build("started", tool_use_id=f"call-{n}") for n in range(3)]
        body = json.dumps({
            "accepted": 2,
            "events": [
                {"audit_event_id": "a", "error": None, "index": 0, "status": "accepted"},
                {"audit_event_id": None, "error": "bad", "index": 1, "status": "rejected"},
                {"audit_event_id": "c", "error": None, "index": 2, "status": "accepted"},
            ],
            "rejected": 1,
        }).encode()
        self.assertEqual(
            ledger.send_ledger_events(config=config, events=events, ledger_http=self.fake((207, body))),
            ledger.LedgerSendResult(answered=True, save=[events[1]]),
        )
        for unusable in (b"not json", b"[]", b'{"events": "x"}', b'{"events": []}'):
            with self.subTest(body=unusable):
                self.assertEqual(
                    ledger.send_ledger_events(config=config, events=events, ledger_http=self.fake((207, unusable))),
                    ledger.LedgerSendResult(answered=True, save=[]),
                )
        self.assertEqual(
            ledger.LEDGER_MESSAGES,
            [
                "Mezmo ledger dropped 3 event(s): "
                "the ledger service answered HTTP 207 without usable event statuses",
            ] * 4,
        )
        self.assertEqual(self.spool_lines(), [])


class LastSendTests(LedgerTestCase):
    """The hook keeps its last send in the session state, for doctor: never a secret."""

    def last(self) -> dict[str, Any]:
        return json.loads(ledger.session_state_path("session-1").read_text(encoding="utf-8"))["ledger_last_send"]

    def test_a_202_is_kept_with_its_host_and_event_count(self) -> None:
        self.run_hook(hook_input("PreToolUse"), self.fake((202, b"{}")))
        last = self.last()
        self.assertEqual(sorted(last), ["error", "events", "host", "status", "ts"])
        self.assertEqual((last["status"], last["error"], last["events"], last["host"]), (202, None, 1, LEDGER_HOST))
        datetime.fromisoformat(last["ts"])

    def test_a_401_is_kept(self) -> None:
        self.run_hook(hook_input("PreToolUse"), self.fake((401, b"{}")))
        self.assertEqual((self.last()["status"], self.last()["error"]), (401, None))

    def test_a_network_error_is_kept_without_the_key(self) -> None:
        self.run_hook(hook_input("PreToolUse"), self.fake(OSError(f"refused for {LEDGER_KEY}")))
        self.assertEqual((self.last()["status"], self.last()["error"]), (None, "refused for <key>"))

    def test_a_network_error_holds_the_key_in_no_encoded_form(self) -> None:
        # sd:12815: an error may quote the key URL- or JSON-encoded, or bare after a Token prefix.
        bare = 'sts_ab/c+d"e\\f\u00e9 gh'
        key = "Token " + bare
        forms = {bare, quote(bare), quote(bare, safe=""), quote_plus(bare), json.dumps(bare)[1:-1],
                 json.dumps(bare, ensure_ascii=False)[1:-1], key}
        for form in sorted(forms):
            with self.subTest(form=form):
                sent = [(1, {"status": None, "error": f"refused for {form} at once"})]
                error = ledger.last_send(config=ledger.LedgerConfig(key, "https://api.example.test/v1/audit/events"),
                                         sends=sent)["error"]
                self.assertEqual(error, "refused for <key> at once")

    def test_a_blank_key_masks_no_text(self) -> None:
        # A key of spaces only would otherwise replace each run of spaces in the error.
        sent = [(1, {"status": None, "error": "refused at once"})]
        error = ledger.last_send(config=ledger.LedgerConfig(" ", "https://api.example.test/v1/audit/events"),
                                 sends=sent)["error"]
        self.assertEqual(error, "refused at once")

    def test_the_state_holds_neither_the_key_nor_the_call(self) -> None:
        self.run_hook(hook_input("PostToolUse", tool_input={"command": "echo private-argument"}), self.fake((202, b"{}")))
        text = ledger.session_state_path("session-1").read_text(encoding="utf-8")
        for secret in (LEDGER_KEY, "private-argument"):
            self.assertNotIn(secret, text)
        self.assertEqual(self.last()["status"], 202)

    def test_old_session_states_are_removed(self) -> None:
        self.run_hook(hook_input("PreToolUse"), self.fake((202, b"{}")))
        old = ledger.session_state_path("session-old")
        old_calls = ledger.calls_path("session-old")
        week_ago = time.time() - ledger.STATE_RETENTION_SECONDS - 60
        for path in (old, old_calls):
            path.write_text("{}", encoding="utf-8")
            os.utime(path, (week_ago, week_ago))
        old_lock = old.with_name(old.name + ".lock")
        old_lock.write_text("", encoding="utf-8")
        os.utime(old_lock, (week_ago, week_ago))
        self.run_hook(hook_input("PostToolUse"), self.fake((202, b"{}")))
        self.assertFalse(old.exists())
        self.assertFalse(old_calls.exists())
        self.assertTrue(ledger.session_state_path("session-1").exists())
        # Another hook may hold an old lock; deleting it would let two hooks lock different files.
        self.assertTrue(old_lock.exists())


class RetryFileTests(LedgerTestCase):
    def test_a_network_failure_is_resent_by_the_next_run(self) -> None:
        self.run_hook(hook_input("PostToolUse"), self.fake(OSError("refused")))
        (saved,) = self.spooled()
        self.assertEqual(json.loads(self.spool_lines()[0])["url"], LEDGER_URL)
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse", tool_use_id="tool-use-2"), fake)
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual([call["events"] for call in fake.resent_calls()], [[saved]])
        self.assertEqual(
            [event["extra"]["call_id"] for call in fake.new_calls() for event in call["events"]],
            [identity(hook_input(tool_use_id="tool-use-2")).decision_id],
        )
        self.assertEqual(self.spool_lines(), [])

    def test_at_most_ten_lines_are_resent_in_one_run(self) -> None:
        self.write_spool([self.spool_line() for _ in range(15)])
        fake = self.fake()
        self.run_hook(hook_input(), fake)
        self.assertEqual([len(call["events"]) for call in fake.resent_calls()], [10])
        self.assertEqual([len(call["events"]) for call in fake.new_calls()], [1])
        self.assertEqual(len(self.spool_lines()), 5)

    def test_a_503_or_401_on_the_drain_keeps_the_lines(self) -> None:
        for status in (401, 503):
            with self.subTest(status=status):
                lines = [self.spool_line() for _ in range(3)]
                self.write_spool(lines)
                fake = self.fake((202, b"{}"), resends=[(status, b"")])
                self.run_hook(hook_input(), fake)
                self.assertEqual(len(fake.calls), 2)
                self.assertEqual(self.spool_lines(), lines)

    def test_a_400_or_403_on_the_drain_removes_the_lines_it_sent(self) -> None:
        for status in (400, 403):
            with self.subTest(status=status):
                lines = [self.spool_line() for _ in range(11)]
                self.write_spool(lines)
                fake = self.fake((202, b"{}"), resends=[(status, b'{"code":"EINVAL"}')])
                self.run_hook(hook_input("PostToolUse"), fake)
                self.assertEqual([len(call["events"]) for call in fake.resent_calls()], [10])
                self.assertEqual(self.spool_lines(), lines[10:])
                self.assertIn(f"HTTP {status}", self.stderr)

    def test_a_207_on_the_drain_finishes_only_the_accepted_lines(self) -> None:
        lines = [self.spool_line() for _ in range(3)]
        self.write_spool(lines)
        body = json.dumps({"events": [{"index": 0, "status": "accepted"}, {"index": 1, "status": "rejected"}]}).encode()
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=self.fake((207, body)))
        self.assertEqual(self.spool_lines(), lines[1:])
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=self.fake((207, b"x")))
        self.assertEqual(self.spool_lines(), [])
        self.assertEqual(
            ledger.LEDGER_MESSAGES,
            [
                "Mezmo ledger dropped 2 saved event(s): "
                "the ledger service answered HTTP 207 without usable event statuses",
            ],
        )

    def test_bad_lines_are_removed(self) -> None:
        good = self.spool_line()
        bad = ["not json", "[]", '{"event": 1, "url": "x"}', '{"event": {}, "url": 5}', '{"url": "x"}', ""]
        self.write_spool(bad[:3] + [good] + bad[3:])
        fake = self.fake()
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=fake)
        self.assertEqual(fake.calls[0]["events"], [json.loads(good)["event"]])
        self.assertEqual(self.spool_lines(), [])

    def test_a_line_queued_with_another_key_is_never_sent_with_this_one(self) -> None:
        # Another account's records, and records from before lines named their key, stay for their own key.
        others = [self.spool_line(key_id=ledger.key_fingerprint("another-accounts-key")), self.spool_line(key_id=None)]
        mine = self.spool_line()
        self.write_spool([*others, mine])
        fake = self.fake()
        self.run_hook(hook_input(), fake)
        self.assertEqual([call["events"] for call in fake.resent_calls()], [[json.loads(mine)["event"]]])
        self.assertEqual(self.spool_lines(), others)

    def test_a_saved_line_names_its_key_by_fingerprint_only(self) -> None:
        config = ledger.load_ledger_config()
        ledger.save_ledger_events(config=config, events=[self.build("started")])
        (line,) = self.spool_lines()
        self.assertEqual(json.loads(line)["key_id"], ledger.key_fingerprint(config.key))
        self.assertEqual(len(json.loads(line)["key_id"]), 16)
        if config.key:
            self.assertNotIn(config.key, line)

    def test_a_line_for_another_environment_is_kept_for_it_and_never_sent_here(self) -> None:
        # A directory pointed at another Mezmo environment shares the retry file.
        other = self.spool_line(url="http://127.0.0.1:9999/v1/audit/events")
        mine = self.spool_line()
        self.write_spool([other, mine])
        fake = self.fake()
        self.run_hook(hook_input(), fake)
        self.assertEqual([call["events"] for call in fake.resent_calls()], [[json.loads(mine)["event"]]])
        self.assertEqual(self.spool_lines(), [other])
        self.assertNotIn("dropped", self.stderr)

    def test_a_line_claude_code_saved_for_this_url_is_resent(self) -> None:
        # The two plugins share the file, so a line is whatever either saved for this URL.
        saved = self.build("started", tool_use_id="from-claude-code")
        saved["actor"]["pk"] = "claude_code:session-9"
        saved["application"] = {"name": "mezmo-claude-code-plugin", "version": "0.9.0"}
        saved["extra"]["agent"] = "claude_code"
        self.write_spool([self.spool_line(saved)])
        fake = self.fake()
        self.run_hook(hook_input(), fake)
        self.assertEqual([call["events"] for call in fake.resent_calls()], [[saved]])
        self.assertEqual(self.spool_lines(), [])

    def test_lines_over_the_limit_drop_the_oldest(self) -> None:
        self.assertEqual(ledger.LEDGER_SPOOL_MAX_LINES, 200)
        lines = [self.spool_line() for _ in range(ledger.LEDGER_SPOOL_MAX_LINES + 5)]
        self.write_spool(lines)
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=self.fake((401, b"")))
        self.assertEqual(self.spool_lines(), lines[5:])
        self.assertEqual(
            ledger.LEDGER_MESSAGES,
            [f"Mezmo ledger dropped 5 saved event(s): the retry file keeps at most {ledger.LEDGER_SPOOL_MAX_LINES}"],
        )

    def test_saving_lines_over_the_limit_drops_the_oldest(self) -> None:
        self.assertEqual(ledger.LEDGER_SPOOL_MAX_LINES, 200)
        lines = [self.spool_line() for _ in range(ledger.LEDGER_SPOOL_MAX_LINES)]
        self.write_spool(lines)
        config = ledger.load_ledger_config()
        late = self.build("started", tool_use_id="late")

        ledger.save_ledger_events(config=config, events=[late])

        self.assertEqual(self.spool_lines(), lines[1:] + [self.spool_line(late)])
        self.assertEqual(
            ledger.LEDGER_MESSAGES,
            [f"Mezmo ledger dropped 1 saved event(s): the retry file keeps at most {ledger.LEDGER_SPOOL_MAX_LINES}"],
        )

    def test_a_file_at_the_limit_is_not_rewritten(self) -> None:
        lines = [self.spool_line() for _ in range(ledger.LEDGER_SPOOL_MAX_LINES)]
        self.write_spool(lines)
        before = self.spool.stat().st_mtime_ns
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=self.fake((503, b"")))
        self.assertEqual(self.spool_lines(), lines)
        self.assertEqual(self.spool.stat().st_mtime_ns, before)
        self.assertEqual(ledger.LEDGER_MESSAGES, [])

    def test_a_line_appended_during_the_request_survives_the_rewrite(self) -> None:
        self.write_spool([self.spool_line()])
        config = ledger.load_ledger_config()
        late = self.build("started", tool_use_id="late")
        fake = self.fake()
        fake.during = lambda: ledger._spool_ledger_events(config=config, events=[late])
        ledger.drain_ledger_spool(config=config, ledger_http=fake)
        self.assertEqual(self.spooled(), [late])

    def test_the_drain_is_skipped_while_another_hook_holds_its_lock(self) -> None:
        try:
            import fcntl
        except ImportError:
            self.skipTest("no fcntl")
        self.write_spool([self.spool_line()])
        with open(f"{self.spool}.drain.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            fake = self.fake()
            ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=fake)
            self.assertEqual(fake.calls, [])
        self.assertEqual(len(self.spool_lines()), 1)
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=fake)
        self.assertEqual(len(fake.calls), 1)

    @unittest.skipIf(os.name == "nt", "POSIX modes")
    def test_the_file_is_private_after_an_append_and_a_rewrite(self) -> None:
        self.run_hook(hook_input(), self.fake(OSError("refused")))
        self.assertEqual(stat.S_IMODE(self.spool.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.spool.parent.stat().st_mode), 0o700)
        os.chmod(self.spool, 0o644)
        self.run_hook(hook_input(tool_use_id="tool-use-2"), self.fake(OSError("refused"), resends=[(503, b"")]))
        self.assertEqual(stat.S_IMODE(self.spool.stat().st_mode), 0o600)
        self.write_spool(["not json", self.spool_line()])
        os.chmod(self.spool, 0o644)
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=self.fake())
        self.assertEqual(self.spool_lines(), [])
        self.assertEqual(stat.S_IMODE(self.spool.stat().st_mode), 0o600)


class DeadlineTests(LedgerTestCase):
    """ledger.handle: one deadline for the new event and the resend, sent in parallel."""

    def test_the_new_event_and_the_resend_are_in_flight_together(self) -> None:
        self.write_spool([self.spool_line()])
        lock = threading.Lock()
        arrived: list[int] = []
        together = threading.Event()
        overlapped: list[bool] = []

        def answer() -> tuple[int, bytes]:
            with lock:
                arrived.append(1)
                if len(arrived) == 2:
                    together.set()
            overlapped.append(together.wait(0.5))
            return 202, b"{}"

        fake = self.fake(answer, resends=[answer])
        self.run_hook(hook_input("PostToolUse"), fake)
        self.assertEqual(overlapped, [True, True])
        self.assertEqual((len(fake.new_calls()), len(fake.resent_calls())), (1, 1))
        self.assertEqual(self.spool_lines(), [])

    def test_a_hanging_resend_does_not_hold_up_the_new_event(self) -> None:
        self.timeout(0.3)
        lines = [self.spool_line() for _ in range(2)]
        self.write_spool(lines)
        fake = self.fake((202, b"{}"), resends=["hang"])
        began = time.monotonic()
        self.run_hook(hook_input("PostToolUse"), fake)
        # Back by the deadline, with room for a busy machine, not after the 30 s hang.
        self.assertLess(time.monotonic() - began, ledger.LEDGER_TIMEOUT_SECONDS + 2)
        self.assertEqual([call["events"][0]["event"] for call in fake.new_calls()], ["agent.tool_call.ran"])
        self.assertEqual(self.spool_lines(), lines)

    def test_a_hanging_ledger_call_saves_the_event_by_the_deadline(self) -> None:
        self.timeout(0.2)
        fake = self.fake("hang", "hang")
        began = time.monotonic()
        self.assertIsNone(self.run_hook(hook_input(), fake))
        self.assertLess(time.monotonic() - began, 2)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual([event["event"] for event in self.spooled()], ["agent.tool_call.started"])

    def test_a_send_that_fails_after_the_deadline_leaves_one_line(self) -> None:
        self.timeout(0.2)
        late = threading.Event()

        def fail_late() -> Any:
            late.wait(5)
            raise OSError("timed out")

        self.run_hook(hook_input(), self.fake(fail_late))
        late.set()
        for thread in ledger.LEDGER_THREADS:
            thread.join(5)
        self.assertEqual([event["event"] for event in self.spooled()], ["agent.tool_call.started"])


class SafetyTests(LedgerTestCase):
    def ledger_failures(self) -> list[Any]:
        """Patches that make one part of the ledger raise."""
        return [
            patch.object(ledger, "load_ledger_config", side_effect=RuntimeError("odd")),
            patch.object(ledger, "ledger_event", side_effect=RuntimeError("build failed")),
            patch.object(ledger, "_spool_ledger_events", side_effect=OSError("disk full")),
            patch.object(ledger, "start_ledger_thread", side_effect=RuntimeError("no threads")),
        ]

    def test_the_hook_returns_normally_whatever_fails(self) -> None:
        for failure in (OSError("refused"), RuntimeError("boom"), ValueError("bad"), (500, b""), (400, b"")):
            for name in ("PreToolUse", "PostToolUse"):
                with self.subTest(failure=failure, name=name):
                    self.assertIsNone(self.run_hook(hook_input(name), self.fake(failure, failure)))
        for failure in self.ledger_failures():
            for name in ("PreToolUse", "PostToolUse"):
                with self.subTest(target=failure.attribute, name=name), failure:
                    self.assertIsNone(self.run_hook(hook_input(name), self.fake(OSError("refused"))))

    def test_an_event_is_saved_when_no_thread_can_start(self) -> None:
        with patch.object(ledger, "start_ledger_thread", side_effect=RuntimeError("no threads")):
            self.run_hook(hook_input(), self.fake())
        self.assertEqual([event["event"] for event in self.spooled()], ["agent.tool_call.started"])
        self.assertIn("no threads", self.stderr)

    def test_a_stderr_that_raises_cannot_stop_the_hook(self) -> None:
        class Broken(StringIO):
            def write(self, text: str) -> int:
                raise OSError("stderr is gone")

        failures = [(None, None), (ledger, "ledger_event"), (ledger, "start_ledger_thread")]
        for module, target in failures:
            failure = contextlib.nullcontext() if module is None else patch.object(module, target, side_effect=RuntimeError("boom"))
            with self.subTest(target=target), failure, patch.object(sys, "stderr", Broken()):
                for name in ("PreToolUse", "PostToolUse"):
                    self.assertIsNone(ledger.handle(hook_input(name), ledger_http=self.fake((400, b"{}"))))
                self.assertFalse(
                    ledger.record_governance_refusal(
                        hook_input=hook_input(), ledger_http=self.fake((400, b"{}")), outcome="denied", reason="No."
                    )
                )

    def test_only_main_and_end_governance_refusal_end_the_process(self) -> None:
        tree = ast.parse(LEDGER_PATH.read_text(encoding="utf-8"))
        exits = []
        for node in tree.body:
            for child in ast.walk(node):
                if isinstance(child, ast.Attribute) and child.attr == "_exit":
                    exits.append(getattr(node, "name", None))
                if isinstance(child, ast.Name) and child.id in ("exit", "quit"):
                    exits.append(getattr(node, "name", None))
                if isinstance(child, ast.Attribute) and child.attr == "exit":
                    exits.append(getattr(node, "name", None))
        # main() and end_governance_refusal each arm a timer that calls os._exit and call it themselves.
        self.assertEqual(set(exits), {"end_governance_refusal", "main"})

    def test_only_these_names_come_from_the_governance_hook(self) -> None:
        tree = ast.parse(LEDGER_PATH.read_text(encoding="utf-8"))
        # Two imports: the names every agent's hook has, and the session helpers only Codex's has, which
        # the ledger hook defines itself beside another agent's hook (tools/test_agent_ledger.py).
        imports = [sorted(alias.name for alias in node.names) for node in ast.walk(tree)
                   if isinstance(node, ast.ImportFrom) and node.module == "mezmo_governance_hook"]
        # Nothing the plan leaves out: not the zero-argument authorization_header, and
        # not result_has_known_error.
        self.assertEqual(imports, [
            sorted(["AGENT", "HookContractError", "RefuseRedirect", "call_identity", "normalize_tool_call",
                    "refuse_exposed_token"]),
            sorted(["_session_state", "held_investigation", "session_state_path", "state_dir"]),
        ])


class RefusedTests(LedgerTestCase):
    """ledger.record_governance_refusal, which governance calls once it has printed its deny."""

    def refuse(self, fake: Any = None, outcome: str = "denied", reason: str | None = "Use a\n canary first.") -> bool:
        """record_governance_refusal for the default Bash call, its stderr kept in self.stderr."""
        with patch.object(sys, "stderr", StringIO()) as stderr, patch.object(sys, "stdout", StringIO()) as stdout:
            alive = ledger.record_governance_refusal(hook_input=hook_input(), ledger_http=fake, outcome=outcome, reason=reason)
        self.stderr = stderr.getvalue()
        self.assertEqual(stdout.getvalue(), "")
        self.assertIsInstance(alive, bool)
        return alive

    def test_refused_sends_not_run_with_outcome_and_reason(self) -> None:
        cases = [
            ("denied", "Use a\n canary first.", {"outcome": "denied", "reason": "Use a canary first."},
             "codex.Bash: ls -la: not run - Use a canary first."),
            ("error", "Mezmo Governance: approval still pending",
             {"outcome": "error", "reason": "Mezmo Governance: approval still pending"},
             "codex.Bash: ls -la: not run - Mezmo Governance: approval still pending"),
            ("error", None, {"outcome": "error"}, "codex.Bash: ls -la: not run"),
        ]
        for outcome, reason, output, message in cases:
            with self.subTest(outcome=outcome, reason=reason):
                fake = self.fake((202, b'{"accepted":1}'))
                self.assertFalse(self.refuse(fake, outcome=outcome, reason=reason))
                self.assertEqual(len(fake.calls), 1)
                (event,) = fake.events()
                self.assertEqual(event["event"], "agent.tool_call.not_run")
                self.assertEqual(json.loads(event["extra"]["output"]), output)
                self.assertEqual(event["message"], message)
                self.assertEqual(event["extra"]["call_id"], identity(hook_input()).decision_id)
                self.assertEqual(event["extra"]["entry_key"], event["extra"]["call_id"] + ":end")
                self.assertNotIn("arguments", event["extra"])
                self.assertNotIn("exit_status", event["extra"])
                self.assertEqual(self.spool_lines(), [])
                self.assertEqual(self.stderr, "")

    def test_refused_sends_on_a_daemon_thread_with_the_refused_timeout(self) -> None:
        threads: list[threading.Thread] = []
        fake = self.fake(lambda: threads.append(threading.current_thread()) or (202, b"{}"))
        with patch.object(ledger, "REFUSED_TIMEOUT_SECONDS", 0.25):
            self.refuse(fake)
        self.refuse(fake)
        self.assertEqual([call["timeout"] for call in fake.calls], [0.25, 2.0])
        self.assertEqual(ledger.REFUSED_TIMEOUT_SECONDS, 2.0)
        (thread,) = threads
        self.assertIsNot(thread, threading.current_thread())
        self.assertTrue(thread.daemon)

    def assert_saved_once(self) -> None:
        (line,) = self.spool_lines()
        entry = json.loads(line)
        self.assertEqual(entry["url"], LEDGER_URL)
        self.assertEqual(entry["event"]["event"], "agent.tool_call.not_run")
        self.assertEqual(json.loads(entry["event"]["extra"]["output"]), {"outcome": "denied", "reason": "Use a canary first."})

    def test_refused_saves_what_was_not_sent(self) -> None:
        for answer in ((503, b""), (401, b""), OSError("refused"), socket.timeout("timed out")):
            with self.subTest(answer=answer):
                self.spool.unlink(missing_ok=True)
                fake = self.fake(answer)
                self.assertFalse(self.refuse(fake))
                self.assertEqual(len(fake.calls), 1)
                self.assert_saved_once()
                self.assertEqual(self.stderr, "")

    def test_a_send_that_hangs_is_left_after_the_wait_and_saved_once(self) -> None:
        fake = self.fake("hang")
        with patch.object(ledger, "REFUSED_TIMEOUT_SECONDS", 0.2):
            began = time.monotonic()
            alive = self.refuse(fake)
            elapsed = time.monotonic() - began
        self.assertTrue(alive)
        self.assertGreaterEqual(elapsed, 0.2)
        self.assertLess(elapsed, 2)
        self.assert_saved_once()
        # The send the hook gave up on may still arrive, and nothing saves it a second time.
        fake.release.set()
        for thread in ledger.LEDGER_THREADS:
            thread.join(5)
        self.assert_saved_once()

    def test_refused_saves_the_event_when_no_thread_can_start(self) -> None:
        fake = self.fake()
        with patch.object(ledger, "start_ledger_thread", side_effect=RuntimeError("no threads")):
            self.assertFalse(self.refuse(fake))
        self.assertEqual(fake.calls, [])
        self.assert_saved_once()
        self.assertIn("no threads", self.stderr)

    def test_refused_drops_on_400_and_403(self) -> None:
        for status in (400, 403):
            with self.subTest(status=status):
                self.assertFalse(self.refuse(self.fake((status, b'{"code":"EINVAL"}'))))
                self.assertEqual(self.spool_lines(), [])
                self.assertEqual(len(self.stderr.splitlines()), 1)
                self.assertIn(f"HTTP {status}", self.stderr)

    def test_refused_is_a_no_op_when_unconfigured(self) -> None:
        for case in ("off", "no token"):
            with self.subTest(case=case):
                self.ledger, self.pat = case != "off", None if case == "no token" else LEDGER_KEY
                # Neither key: the ledger sends a service token alone too (sd:14195).
                self.governance_key = None if case == "no token" else "sts_test"
                self.save_settings()
                fake = self.fake()
                self.assertFalse(self.refuse(fake))
                self.assertEqual(fake.calls, [])
                self.assertFalse(self.spool.parent.exists())
                self.assertEqual(self.stderr, "")
        self.assertEqual(ledger.LEDGER_THREADS, [])

    def test_refused_without_an_identity_sends_nothing(self) -> None:
        fake = self.fake()
        with patch.object(sys, "stderr", StringIO()):
            alive = ledger.record_governance_refusal(
                hook_input=hook_input(tool_use_id=DROP), ledger_http=fake, outcome="error", reason="tool_use_id must be a non-empty string"
            )
        self.assertFalse(alive)
        self.assertEqual(fake.calls, [])
        self.assertEqual(self.spool_lines(), [])

    def test_refused_never_raises(self) -> None:
        fake = self.fake()
        with patch.object(ledger, "ledger_event", side_effect=RuntimeError("build failed")):
            self.assertFalse(self.refuse(fake))
        self.assertEqual(fake.calls, [])
        self.assertEqual(len(self.stderr.splitlines()), 1)
        self.assertIn("build failed", self.stderr)
        with patch.object(ledger, "post_ledger_events", side_effect=RuntimeError("boom")) as post:
            self.assertFalse(self.refuse())
        self.assertEqual(post.call_count, 1)
        self.assertEqual(len(self.stderr.splitlines()), 1)
        self.assertIn("boom", self.stderr)
        with patch.object(ledger, "_spool_ledger_events", side_effect=OSError("disk full")):
            self.assertFalse(self.refuse(self.fake(OSError("refused"))))
        self.assertIn("disk full", self.stderr)
        self.assertEqual(self.spool_lines(), [])
        self.assertEqual(ledger.LEDGER_MESSAGES, [])

    def test_refused_does_not_drain(self) -> None:
        line = self.spool_line()
        self.write_spool([line])
        fake = self.fake()
        self.assertFalse(self.refuse(fake))
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.resent_calls(), [])
        self.assertEqual(fake.events()[0]["event"], "agent.tool_call.not_run")
        self.assertEqual(self.spool_lines(), [line])


class Stream(StringIO):
    """A stdout or stderr that notes each flush in `steps`."""

    def __init__(self, label: str, steps: list[Any]) -> None:
        super().__init__()
        self.label = label
        self.steps = steps

    def flush(self) -> None:
        self.steps.append(f"flush {self.label}")
        super().flush()


class EndGovernanceRefusalTests(LedgerTestCase):
    """ledger.end_governance_refusal once the deny is printed: os._exit is patched and
    record_governance_refusal is a stand-in.
    """

    def end(self, *, record: Any = None, stderr: Stream | None = None, stdout: Stream | None = None) -> tuple[Any, str, str, Any]:
        """end_governance_refusal on a denied call. Returns what it returned, or the exception it raised."""
        self.steps: list[Any] = []
        self.calls: list[dict[str, Any]] = []

        def stand_in(**kwargs: Any) -> Any:
            self.steps.append("ledger")
            self.calls.append(
                {
                    **kwargs,
                    "stdout_is_stderr": sys.stdout is sys.stderr,
                    "timers": [
                        (thread.daemon, thread.interval)
                        for thread in threading.enumerate()
                        if isinstance(thread, threading.Timer)
                    ],
                }
            )
            return record(**kwargs) if record is not None else False

        out = stdout or Stream("stdout", self.steps)
        with patch.object(ledger, "record_governance_refusal", side_effect=stand_in), \
                patch.object(ledger.os, "_exit", side_effect=lambda code: self.steps.append(f"exit {code}")) as exit_now, \
                patch.object(sys, "stdout", out), \
                patch.object(sys, "stderr", stderr or Stream("stderr", self.steps)) as err:
            try:
                answer: Any = ledger.end_governance_refusal(hook_input=hook_input(), outcome="denied", reason="No.")
            except BaseException as error:  # noqa: BLE001 - the test asserts on it
                answer = error
        return answer, out.getvalue(), err.getvalue(), exit_now

    def test_the_deny_is_flushed_before_the_ledger_is_told(self) -> None:
        answer, stdout, stderr, exit_now = self.end()

        self.assertEqual((answer, stdout, stderr), (None, "", ""))
        self.assertEqual(self.steps[:2], ["flush stdout", "ledger"])
        (call,) = self.calls
        self.assertEqual(call["hook_input"], hook_input())
        self.assertEqual((call["outcome"], call["reason"]), ("denied", "No."))
        # Nothing the ledger prints can reach stdout, and a daemon timer bounds the whole call.
        self.assertTrue(call["stdout_is_stderr"])
        self.assertIn((True, ledger.LEDGER_REFUSAL_BUDGET_SECONDS), call["timers"])
        # Then stderr is flushed and the process ends, so the interpreter's exit can't change the code.
        self.assertEqual(self.steps, ["flush stdout", "ledger", "flush stderr", "exit 0"])
        exit_now.assert_called_once_with(0)

    def test_what_the_ledger_prints_goes_to_stderr(self) -> None:
        def noisy(**kwargs: Any) -> bool:
            print("ledger noise")
            sys.stdout.write("more noise\n")
            return False

        _, stdout, stderr, _ = self.end(record=noisy)

        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "ledger noise\nmore noise\n")

    def test_the_timer_is_stopped_once_the_ledger_returns(self) -> None:
        with patch.object(ledger, "LEDGER_REFUSAL_BUDGET_SECONDS", 0.05):
            _, _, _, exit_now = self.end()
            time.sleep(0.3)

        # Only its own exit: the timer did not fire.
        exit_now.assert_called_once_with(0)
        self.assertEqual(
            [
                thread
                for thread in threading.enumerate()
                if isinstance(thread, threading.Timer) and thread.interval == 0.05
            ],
            [],
        )

    def test_the_timer_ends_the_process_with_the_deny_exit_code_when_the_ledger_overruns(self) -> None:
        with patch.object(ledger, "LEDGER_REFUSAL_BUDGET_SECONDS", 0.05):
            self.end(record=lambda **kwargs: time.sleep(0.5))

        # The real os._exit ends the process there. The patched one lets it carry on to its own.
        self.assertEqual(self.steps, ["flush stdout", "ledger", "exit 0", "flush stderr", "exit 0"])

    def test_without_a_timer_the_ledger_is_not_told(self) -> None:
        with patch.object(ledger.threading, "Timer", side_effect=RuntimeError("can't start new thread")):
            answer, _, _, exit_now = self.end()

        self.assertIsNone(answer)
        self.assertEqual(self.calls, [])
        exit_now.assert_not_called()

    def test_a_stderr_flush_that_fails_still_ends_with_the_deny_exit_code(self) -> None:
        class Broken(Stream):
            def flush(self) -> None:
                super().flush()
                raise BrokenPipeError("stderr closed")

        flushed: list[Any] = []
        _, _, _, exit_now = self.end(stderr=Broken("stderr", flushed))

        self.assertEqual(flushed, ["flush stderr"])
        exit_now.assert_called_once_with(0)

    def test_with_no_stdout_the_ledger_is_not_told(self) -> None:
        # Python sets sys.stdout to None when the hook starts with no fd 1. The deny reached nobody,
        # so Codex runs the call, and the governance hook returns 0 as it does with the ledger off.
        with patch.object(ledger, "record_governance_refusal") as record, \
                patch.object(ledger.os, "_exit") as exit_now, \
                patch.object(sys, "stdout", None), \
                patch.object(sys, "stderr", StringIO()) as err:
            ledger.end_governance_refusal(hook_input=hook_input(), outcome="denied", reason="No.")

        self.assertEqual(err.getvalue(), "")
        record.assert_not_called()
        exit_now.assert_not_called()

    def test_a_flush_that_fails_propagates_and_skips_the_ledger(self) -> None:
        class Closed(Stream):
            def flush(self) -> None:
                raise BrokenPipeError("stdout closed")

        answer, _, _, exit_now = self.end(stdout=Closed("stdout", []))

        self.assertIsInstance(answer, BrokenPipeError)
        self.assertEqual(self.calls, [])
        exit_now.assert_not_called()

    def test_the_ledger_is_left_alone_while_it_is_off_or_has_no_token(self) -> None:
        for case in ("off", "no token"):
            with self.subTest(case=case):
                self.ledger, self.pat = case != "off", None if case == "no token" else LEDGER_KEY
                # Neither key: the ledger sends a service token alone too (sd:14195).
                self.governance_key = None if case == "no token" else "sts_test"
                self.save_settings()
                if True:
                    answer, stdout, stderr, exit_now = self.end()
                    self.assertEqual((answer, stdout, stderr), (None, "", ""))
                    self.assertEqual(self.calls, [])
                    # Exactly as before the ledger existed: no flush, no timer, no exit.
                    self.assertEqual(self.steps, [])
                    exit_now.assert_not_called()


class GovernanceMainTests(LedgerTestCase):
    """mezmo_governance_hook.main() in this process with the real ledger behind it. os._exit is patched."""

    def run_main(self, event: Mapping[str, Any], fake: Any) -> tuple[int, str, str, Any]:
        with patch.object(ledger, "post_ledger_events", fake), \
                patch.object(sys, "stdin", StringIO(json.dumps(event))), \
                patch.object(sys, "stdout", StringIO()) as stdout, \
                patch.object(sys, "stderr", StringIO()) as stderr, \
                patch.object(os, "_exit") as exit_now:
            code = hook.main()
        return code, stdout.getvalue(), stderr.getvalue(), exit_now

    def test_a_deny_reaches_the_ledger_as_not_run_and_stdout_is_only_the_deny(self) -> None:
        self.use_governance(self.governance_server("deny"))
        for answer in ((202, b"{}"), (400, b"{}"), OSError("refused"), RuntimeError("boom")):
            with self.subTest(answer=answer):
                fake = self.fake(answer)
                code, stdout, _, exit_now = self.run_main(hook_input(), fake)
                self.assertEqual((code, stdout.encode()), (0, DENY_STDOUT))
                # Every refusal the ledger is told of ends in os._exit, with the deny's exit code.
                exit_now.assert_called_once_with(0)
                (not_run,) = fake.events()
                self.assertEqual(not_run["event"], "agent.tool_call.not_run")
                self.assertEqual(json.loads(not_run["extra"]["output"]), {"outcome": "denied", "reason": DENY_REASON})
                self.assertEqual(not_run["extra"]["decision_id"], identity(hook_input()).decision_id)
                # The ledger gets the personal access token, never the governance service token.
                self.assertEqual(fake.calls[0]["key"], LEDGER_KEY)

    def test_an_error_reaches_the_ledger_as_not_run(self) -> None:
        self.use_governance(closed_port_url())
        fake = self.fake()
        code, stdout, _, exit_now = self.run_main(hook_input(), fake)
        self.assertEqual(code, 0)
        reason = json.loads(stdout)["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("could not authorize this exact tool call", reason)
        exit_now.assert_called_once_with(0)
        (not_run,) = fake.events()
        output = json.loads(not_run["extra"]["output"])
        self.assertEqual(output["outcome"], "error")
        self.assertIn("Mezmo Governance is unavailable", output["reason"])
        self.assertTrue(reason.endswith(output["reason"]))

    def test_the_call_that_turns_governance_off_keeps_its_decision_id(self) -> None:
        # Governance decided this call, so its not_run event names the decision, though the
        # ledger is told only after the hook turned governance off.
        self.use_governance(self.governance_server("ended"))
        fake = self.fake()
        code, stdout, _, exit_now = self.run_main(hook_input(), fake)
        self.assertEqual(code, 0)
        self.assertIn("is now off", json.loads(stdout)["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertFalse(mezmo_settings.governance_enabled(mezmo_settings.CODEX))
        exit_now.assert_called_once_with(0)
        (not_run,) = fake.events()
        self.assertEqual(json.loads(not_run["extra"]["output"])["outcome"], "error")
        self.assertEqual(not_run["extra"]["decision_id"], identity(hook_input()).decision_id)

    def test_a_send_still_running_ends_the_process_after_the_deny(self) -> None:
        self.use_governance(self.governance_server("deny"))
        fake = self.fake("hang")
        with patch.object(ledger, "REFUSED_TIMEOUT_SECONDS", 0.2):
            code, stdout, _, exit_now = self.run_main(hook_input(), fake)
        self.assertEqual((code, stdout.encode()), (0, DENY_STDOUT))
        exit_now.assert_called_once_with(0)
        self.assertEqual([event["event"] for event in self.spooled()], ["agent.tool_call.not_run"])

    def test_an_allowed_call_and_a_result_send_nothing_from_governance(self) -> None:
        self.use_governance()
        fake = self.fake()
        with patch.object(ledger, "post_ledger_events", fake), patch.object(sys, "stderr", StringIO()):
            self.assertIsNone(hook.handle_event(hook_input(), http=GovernanceHttp((200, {"approved": True}))))
            self.assertIsNone(hook.handle_event(hook_input("PostToolUse")))
        self.assertEqual(fake.calls, [])
        self.assertEqual(ledger.LEDGER_THREADS, [])


class LedgerHookMainTests(LedgerTestCase):
    """ledger.main() in this process, with stdin and os._exit patched."""

    def run_main(self, *, order: list[str] | None = None, stdin: str) -> tuple[int, str, str, Any]:
        """main() on `stdin`. `order`, when given, collects each flush and the os._exit call in turn."""

        class Stream(StringIO):
            def __init__(self, label: str) -> None:
                super().__init__()
                self.label = label

            def flush(self) -> None:
                if order is not None:
                    order.append(self.label)
                super().flush()

        def exit_now(code: int) -> None:
            if order is not None:
                order.append(f"exit {code}")

        with patch.object(sys, "stdin", StringIO(stdin)), \
                patch.object(sys, "stdout", Stream("stdout")) as stdout, \
                patch.object(sys, "stderr", Stream("stderr")) as stderr, \
                patch.object(os, "_exit", side_effect=exit_now) as exit_mock:
            code = ledger.main()
        return code, stdout.getvalue(), stderr.getvalue(), exit_mock

    def test_main_prints_the_hooks_answer(self) -> None:
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID, "joined_at": "2026-11-09T00:00:00Z"}})
        with patch.object(ledger, "post_ledger_events", self.fake()):
            code, stdout, _, _ = self.run_main(stdin=json.dumps(hook_input("PostToolUse")))
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(stdout),
            {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": "Ledger call 1."}},
        )

    def test_main_exits_0_on_a_body_that_is_not_an_object(self) -> None:
        for body in ("[1]", '"text"', "null", "not json", ""):
            with self.subTest(body=body):
                code, stdout, stderr, exit_now = self.run_main(stdin=body)
                self.assertEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertEqual(len(stderr.splitlines()), 1)
                exit_now.assert_not_called()

    def test_main_exits_0_when_handle_raises(self) -> None:
        with patch.object(ledger, "handle", side_effect=RuntimeError("boom")):
            code, stdout, stderr, exit_now = self.run_main(stdin=json.dumps(hook_input()))
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertIn("boom", stderr)
        exit_now.assert_not_called()

    def test_main_ends_the_process_while_a_thread_runs(self) -> None:
        self.timeout(0.2)
        fake = self.fake("hang")
        order: list[str] = []
        with patch.object(ledger, "post_ledger_events", fake):
            code, stdout, _, exit_now = self.run_main(order=order, stdin=json.dumps(hook_input()))
        exit_now.assert_called_once_with(0)
        self.assertEqual(order[-3:], ["stdout", "stderr", "exit 0"])
        self.assertEqual((code, stdout), (0, ""))
        self.assertEqual(len(fake.calls), 1)

    def test_main_arms_a_daemon_timer_for_the_whole_run_and_stops_it_at_the_end(self) -> None:
        # A budget the sleep below outlasts, so a timer left running would call os._exit.
        self.timeout(0.05)
        armed: list[tuple[bool, float]] = []

        def timers() -> None:
            armed.extend(
                (thread.daemon, thread.interval) for thread in threading.enumerate() if isinstance(thread, threading.Timer)
            )

        with patch.object(ledger, "handle", side_effect=lambda event: timers()), \
                patch.object(ledger, "LEDGER_EXIT_MARGIN_SECONDS", 0.05):
            code, stdout, _, exit_now = self.run_main(stdin=json.dumps(hook_input()))
            time.sleep(0.3)

        self.assertIn((True, 0.1), armed)
        self.assertEqual((code, stdout), (0, ""))
        exit_now.assert_not_called()

    def test_main_sends_nothing_without_a_timer(self) -> None:
        # With no timer the hook's time has no bound.
        with patch.object(ledger.threading, "Timer", side_effect=RuntimeError("can't start new thread")), \
                patch.object(ledger, "handle") as handle:
            code, stdout, stderr, exit_now = self.run_main(stdin=json.dumps(hook_input()))

        handle.assert_not_called()
        self.assertEqual((code, stdout), (0, ""))
        self.assertIn("can't start new thread", stderr)
        exit_now.assert_not_called()

    def test_main_prints_no_hook_output_and_returns_when_no_thread_is_alive(self) -> None:
        fake = self.fake()
        with patch.object(ledger, "post_ledger_events", fake):
            for builder in (hook_input, patch_input, mcp_input):
                for name in ("PreToolUse", "PostToolUse"):
                    with self.subTest(builder=builder.__name__, name=name):
                        code, stdout, stderr, exit_now = self.run_main(stdin=json.dumps(builder(name)))
                        self.assertEqual((code, stdout, stderr), (0, "", ""))
                        exit_now.assert_not_called()
        self.assertEqual(len(fake.new_calls()), 6)
        self.assertFalse(any(thread.is_alive() for thread in ledger.LEDGER_THREADS))


class ScriptTestCase(unittest.TestCase):
    """The real scripts, copied side by side into a temp folder and run as Codex runs them."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        self.hooks = self.dir / "hooks"
        self.hooks.mkdir()
        for path in (HOOK_PATH, LEDGER_PATH, SETTINGS_PATH):
            shutil.copy(path, self.hooks / path.name)
        self.spool = self.dir / "spool" / "ledger-spool.jsonl"
        self.recorder = Recorder()
        self.server = urlparse(serve(self.recorder, self))
        # Built from nothing, so no setting of the developer's own reaches the scripts.
        self.env = {
            **self.set_up(),
            "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.dir / "audit.jsonl"),
            "MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "codex-sessions"),
            "MEZMO_LEDGER_SPOOL": str(self.spool),
            "NO_PROXY": "*",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }

    def set_up(self, **options: Any) -> dict[str, str]:
        """Mezmo set up under self.dir against the in-test server: the ledger on with LEDGER_KEY."""
        settings = {"mcp_url": f"http://{self.server.netloc}/mcp", "governance": False, "ledger": True,
                    "pat": LEDGER_KEY, "governance_key": "local-test", **options}
        return support_settings.set_up_home(self.dir, **settings)

    def run_script(self, event: Any, script: str = "mezmo_ledger_hook.py") -> subprocess.CompletedProcess[bytes]:
        """Run `script` on `event`: a hook input, or the raw text of the body. Keeps the time in self.elapsed."""
        began = time.monotonic()
        result = subprocess.run(
            [sys.executable, str(self.hooks / script)],
            capture_output=True,
            check=False,
            env=self.env,
            input=(event if isinstance(event, str) else json.dumps(event)).encode(),
            timeout=30,
        )
        self.elapsed = time.monotonic() - began
        return result

    def ledger_off(self) -> None:
        """Turn the ledger off as setup --no-ledger does."""
        del self.env["MEZMO_LEDGER_SPOOL"]
        self.set_up(ledger=False, governance=self.recorder.governance is not None)

    def govern(self, *, delay: float = 0.0, mode: str = "deny") -> None:
        """Turn governance on, answered by the in-test server: deny every call, or leave it pending."""
        self.recorder.governance, self.recorder.delay = mode, delay
        self.set_up(governance=True)

    def events(self) -> list[dict[str, Any]]:
        return [event for request in self.recorder.requests for event in request["body"]]

    def saved(self) -> list[dict[str, Any]]:
        if not self.spool.exists():
            return []
        return [json.loads(line)["event"] for line in self.spool.read_text(encoding="utf-8").splitlines()]


class EndToEndTests(ScriptTestCase):
    def test_started_and_ran_reach_the_server(self) -> None:
        for builder in (hook_input, patch_input, mcp_input):
            for name in ("PreToolUse", "PostToolUse"):
                result = self.run_script(builder(name))
                self.assertEqual((result.returncode, result.stdout), (0, b""), result.stderr)
        for request in self.recorder.requests:
            self.assertIsInstance(request["body"], list)
            self.assertEqual(request["path"], "/v1/audit/events")
            self.assertEqual(request["headers"].get("Authorization"), f"Token {LEDGER_KEY}")
        events = self.events()
        self.assertEqual([event["event"].rsplit(".", 1)[1] for event in events], ["started", "ran"] * 3)
        self.assertEqual([event["extra"].get("exit_status") for event in events], [None, None, None, 0, None, 0])
        for started, ran in zip(events[::2], events[1::2]):
            self.assertEqual(started["extra"]["call_id"], ran["extra"]["call_id"])
        # The default config: none of these is the Mezmo MCP server, so no output is recorded.
        self.assertEqual([event for event in events if "output" in event["extra"]], [])
        self.assertFalse(self.spool.exists())
        # The state file gets only the last send: HTTP 202 for one event, and nothing secret.
        states = list((self.dir / "codex-sessions").glob("*.json"))
        self.assertEqual(len(states), 1)
        text = states[0].read_text(encoding="utf-8")
        self.assertNotIn(LEDGER_KEY, text)
        last = json.loads(text)["ledger_last_send"]
        self.assertEqual((last["status"], last["events"], last["error"], last["host"]), (202, 1, None, "127.0.0.1"))

    def test_events_saved_on_a_503_are_delivered_by_a_later_run(self) -> None:
        self.recorder.status = 503
        self.run_script(hook_input("PreToolUse"))
        self.run_script(hook_input("PostToolUse"))
        saved = self.saved()
        self.assertEqual([event["event"] for event in saved], ["agent.tool_call.started", "agent.tool_call.ran"])
        self.recorder.status = 202
        self.recorder.requests.clear()
        result = self.run_script(hook_input("PreToolUse", tool_use_id="tool-use-2"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(saved, [request["body"] for request in self.recorder.requests])
        self.assertEqual(len(self.recorder.requests), 2)
        self.assertEqual(self.spool.read_text(encoding="utf-8"), "")

    def test_a_server_that_never_answers_costs_at_most_the_deadline(self) -> None:
        self.recorder.hang = True
        result = self.run_script(hook_input("PreToolUse"))
        self.assertEqual((result.returncode, result.stdout), (0, b""), result.stderr)
        self.assertLess(self.elapsed, ledger.LEDGER_TIMEOUT_SECONDS + 2)
        self.assertEqual([event["event"] for event in self.saved()], ["agent.tool_call.started"])

    def test_input_it_cannot_read_still_exits_0_with_nothing_on_stdout(self) -> None:
        depth = 200_000
        for body in ("not json", "[1]", "", '{"hook_event_name": "PreToolUse", "nested": ' + "[" * depth + "]" * depth + "}"):
            with self.subTest(body=body[:40]):
                result = self.run_script(body)
                self.assertEqual((result.returncode, result.stdout), (0, b""), result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)
        self.assertEqual(self.recorder.requests, [])

    def test_not_set_up_exits_at_once_without_a_request(self) -> None:
        shutil.rmtree(self.dir / ".mezmo")
        del self.env["MEZMO_LEDGER_SPOOL"]
        for name in ("PreToolUse", "PostToolUse"):
            with self.subTest(name=name):
                result = self.run_script(hook_input(name))
                self.assertLess(self.elapsed, ledger.LEDGER_TIMEOUT_SECONDS)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
        self.assertEqual(self.recorder.requests, [])
        self.assertFalse((self.dir / ".mezmo").exists())

    def test_a_governance_deny_reaches_the_ledger_as_not_run(self) -> None:
        self.govern()
        result = self.run_script(hook_input("PreToolUse"), script="mezmo_governance_hook.py")
        self.assertEqual((result.returncode, result.stdout), (0, DENY_STDOUT), result.stderr)
        (not_run,) = self.events()
        self.assertEqual(not_run["event"], "agent.tool_call.not_run")
        self.assertEqual(json.loads(not_run["extra"]["output"]), {"outcome": "denied", "reason": DENY_REASON})
        self.assertEqual(not_run["actor"], {"pk": "codex:session-1", "type": "agent"})
        # The ledger gets the personal access token, never the governance service token.
        self.assertEqual(self.recorder.requests[0]["headers"].get("Authorization"), f"Token {LEDGER_KEY}")
        self.assertFalse(self.spool.exists())
        # The ledger hook, run beside governance, sends `started` for the same call.
        result = self.run_script(hook_input("PreToolUse"))
        self.assertEqual((result.returncode, result.stdout), (0, b""), result.stderr)
        _, started = self.events()
        self.assertEqual(started["event"], "agent.tool_call.started")
        self.assertEqual(started["extra"]["call_id"], not_run["extra"]["call_id"])

    # PYTHONSAFEPATH keeps a script's folder off sys.path, where each script finds the other.
    @unittest.skipIf(sys.version_info < (3, 11), "PYTHONSAFEPATH is new in Python 3.11")
    def test_the_ledger_hook_finds_the_governance_hook_with_pythonsafepath_set(self) -> None:
        self.env["PYTHONSAFEPATH"] = "1"

        result = self.run_script(hook_input("PreToolUse"))

        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
        self.assertEqual([event["event"] for event in self.events()], ["agent.tool_call.started"])

    @unittest.skipIf(sys.version_info < (3, 11), "PYTHONSAFEPATH is new in Python 3.11")
    def test_the_governance_hook_finds_the_ledger_with_pythonsafepath_set(self) -> None:
        self.env["PYTHONSAFEPATH"] = "1"
        self.govern()

        result = self.run_script(hook_input("PreToolUse"), script="mezmo_governance_hook.py")

        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, DENY_STDOUT, b""))
        self.assertEqual([event["event"] for event in self.events()], ["agent.tool_call.not_run"])

    def test_the_deny_is_byte_for_byte_the_same_with_the_ledger_on_or_off(self) -> None:
        self.govern()
        on = self.run_script(hook_input("PreToolUse"), script="mezmo_governance_hook.py")
        self.ledger_off()
        off = self.run_script(hook_input("PreToolUse"), script="mezmo_governance_hook.py")
        self.assertEqual((on.returncode, on.stdout, on.stderr), (0, DENY_STDOUT, b""))
        self.assertEqual((off.returncode, off.stdout, off.stderr), (0, DENY_STDOUT, b""))
        self.assertEqual(len(self.recorder.requests), 1)
        self.assertFalse((self.dir / ".mezmo" / "ledger-spool.jsonl").exists())


class StreamFailureTests(ScriptTestCase):
    """Once the governance hook takes the ledger path, a stdout or stderr that fails cannot change
    its exit code. Only a deny that never reached Codex may.
    """

    # Closes stdout, then runs the command after it, so the hook starts with no fd 1.
    WITHOUT_STDOUT = "import os, sys; os.close(1); os.execv(sys.argv[1], sys.argv[1:])"

    def deny_with(self, *, closed_stdout: bool = False, stderr: Any = subprocess.PIPE) -> tuple[int, bytes | None]:
        """Run the governance hook on a call it denies. (exit code, stdout), stdout None when closed."""
        command = [sys.executable, str(self.hooks / "mezmo_governance_hook.py")]
        if closed_stdout:
            command = [sys.executable, "-c", self.WITHOUT_STDOUT, *command]
        process = subprocess.Popen(
            command,
            env=self.env,
            stderr=stderr,
            stdin=subprocess.PIPE,
            stdout=None if closed_stdout else subprocess.PIPE,
        )
        stdout, _ = process.communicate(json.dumps(hook_input("PreToolUse")).encode(), timeout=30)
        return process.returncode, stdout

    def test_a_stderr_whose_reader_is_gone_cannot_change_the_exit_code(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX pipes")
        self.govern()
        # The ledger is told, its send is refused, and it says so on stderr, which nobody reads.
        self.recorder.status = 400
        read, write = os.pipe()
        os.close(read)
        try:
            code, stdout = self.deny_with(stderr=write)
        finally:
            os.close(write)

        self.assertEqual((code, stdout), (0, DENY_STDOUT))
        # The send was refused (HTTP 400), and saying so on the dead stderr changed nothing.
        self.assertEqual(len(self.recorder.requests), 1)

    def test_a_closed_stdout_exits_as_it_does_with_the_ledger_off(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX file descriptors")
        self.govern()

        on = self.deny_with(closed_stdout=True)
        self.ledger_off()
        off = self.deny_with(closed_stdout=True)

        self.assertEqual(on, (0, None))
        self.assertEqual(off, (0, None))
        # The deny reached nobody, so Codex runs the call: it is no `not_run`.
        self.assertEqual(self.recorder.requests, [])
        self.assertEqual(self.saved(), [])


# The governance hook's main(), with its deadline watchdog off. At the deadline the watchdog and
# the poll loop race to deny, and only the poll loop's deny goes through the ledger.
STEADY_DEADLINE = """
import sys
sys.path.insert(0, sys.argv[1])
import mezmo_governance_hook as hook
hook.deadline_watchdog = lambda seconds: (lambda: None)
sys.exit(hook.main())
"""
HOLD_LOCK = """
import fcntl, sys, time
with open(sys.argv[1], "a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    print("locked", flush=True)
    time.sleep(60)
"""


class RefusalBudgetTests(ScriptTestCase):
    """Codex runs the tool when a hook outlives its timeout, so a deny must end within
    LEDGER_REFUSAL_BUDGET_SECONDS of being printed, whatever the ledger is waiting on. Each test
    costs about that long.
    """

    # Room for the interpreter to start and for a busy machine.
    SLACK = 2.0
    # Room for a busy machine, timed from the deny's arrival, so no interpreter start.
    PHASE_SLACK = 1.0

    def deny(self) -> subprocess.CompletedProcess[bytes]:
        result = self.run_script(hook_input("PreToolUse"), script="mezmo_governance_hook.py")
        self.assertEqual((result.returncode, result.stdout), (0, DENY_STDOUT), result.stderr)
        return result

    def test_a_retry_file_lock_held_by_another_process(self) -> None:
        try:
            import fcntl  # noqa: F401
        except ImportError:
            self.skipTest("no fcntl")
        self.govern()
        # Nothing listens, so the send fails at once and the event goes to the retry file.
        self.recorder.status = 503
        self.spool.parent.mkdir(parents=True)
        holder = subprocess.Popen([sys.executable, "-c", HOLD_LOCK, f"{self.spool}.lock"], stdout=subprocess.PIPE)
        self.addCleanup(holder.stdout.close)
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        self.assertEqual(holder.stdout.readline().strip(), b"locked")

        self.deny()

        self.assertIsNone(holder.poll(), "the lock was let go before the hook ended")
        # The timer is what ended it: the save was still waiting for the lock.
        self.assertGreaterEqual(self.elapsed, ledger.LEDGER_REFUSAL_BUDGET_SECONDS - 0.5)
        self.assertLess(self.elapsed, ledger.LEDGER_REFUSAL_BUDGET_SECONDS + self.SLACK)
        self.assertEqual(self.saved(), [])

    def test_a_ledger_send_that_hangs(self) -> None:
        self.govern()
        self.recorder.hang = True

        self.deny()

        self.assertEqual(len(self.recorder.requests), 1)
        self.assertGreaterEqual(self.elapsed, ledger.REFUSED_TIMEOUT_SECONDS - 0.5)
        self.assertLess(self.elapsed, ledger.LEDGER_REFUSAL_BUDGET_SECONDS + self.SLACK)
        (saved,) = self.saved()
        self.assertEqual(saved["event"], "agent.tool_call.not_run")

    def deny_timed(self, *, command: list[str] | None = None, stdout: bytes = DENY_STDOUT) -> float:
        """Run the governance hook on a call it denies, check its deny, and return the seconds from
        the deny's arrival to the hook's exit: the time the ledger adds, without the interpreter's
        start or governance's answer.
        """
        process = subprocess.Popen(
            command or [sys.executable, str(self.hooks / "mezmo_governance_hook.py")],
            env=self.env,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        try:
            process.stdin.write(json.dumps(hook_input("PreToolUse")).encode())
            process.stdin.close()
            process.stdin = None
            # The hook flushes the deny before it tells the ledger.
            deny = process.stdout.readline()
            arrived = time.monotonic()
            rest, stderr = process.communicate(timeout=30)
        except BaseException:
            process.kill()
            process.communicate()
            raise
        phase = time.monotonic() - arrived
        self.assertEqual((process.returncode, deny + rest), (0, stdout), stderr)
        return phase

    def test_a_deny_that_arrives_just_before_the_deadline(self) -> None:
        # The deny lands 1 s into a 2 s deadline, then the ledger hangs. The hook still ends
        # within the budget of printing the deny, as a deny at 590 s stays inside Codex's 600 s.
        self.govern(delay=1.0)
        self.env["MEZMO_GOVERNANCE_TIMEOUT_SECONDS"] = "2"
        self.recorder.hang = True

        phase = self.deny_timed()

        self.assertGreaterEqual(phase, ledger.REFUSED_TIMEOUT_SECONDS - 0.5)
        self.assertLess(phase, ledger.LEDGER_REFUSAL_BUDGET_SECONDS + self.PHASE_SLACK)
        (saved,) = self.saved()
        self.assertEqual(json.loads(saved["extra"]["output"]), {"outcome": "denied", "reason": DENY_REASON})

    def test_a_call_still_pending_at_the_deadline(self) -> None:
        # The poll loop's own "still pending" error is the deny, then the ledger hangs.
        self.env["MEZMO_GOVERNANCE_TIMEOUT_SECONDS"] = "2"
        self.govern(mode="pending")
        self.recorder.hang = True
        reason = "Mezmo Governance: approval still pending"
        deny = (
            json.dumps(
                hook.deny_output(f"Mezmo Governance could not authorize this exact tool call, so Codex blocked it: {reason}"),
                separators=(",", ":"),
            )
            + "\n"
        ).encode()

        phase = self.deny_timed(command=[sys.executable, "-c", STEADY_DEADLINE, str(self.hooks)], stdout=deny)

        self.assertGreaterEqual(phase, ledger.REFUSED_TIMEOUT_SECONDS - 0.5)
        self.assertLess(phase, ledger.LEDGER_REFUSAL_BUDGET_SECONDS + self.PHASE_SLACK)
        (saved,) = self.saved()
        self.assertEqual(json.loads(saved["extra"]["output"]), {"outcome": "error", "reason": reason})

    def test_the_budget_fits_inside_the_handler_timeout(self) -> None:
        self.assertEqual(ledger.LEDGER_REFUSAL_BUDGET_SECONDS, 3.0)
        self.assertLess(ledger.REFUSED_TIMEOUT_SECONDS, ledger.LEDGER_REFUSAL_BUDGET_SECONDS)
        for name in ("hooks.example.json", "hooks/hooks.json"):
            config = json.loads((ADAPTER_DIR / name).read_text(encoding="utf-8"))["hooks"]
            with self.subTest(config=name):
                governance = config["PreToolUse"][0]["hooks"][0]
                self.assertGreater(governance["timeout"], hook.MAX_TIMEOUT_SECONDS + ledger.LEDGER_REFUSAL_BUDGET_SECONDS)
                for event in ("PreToolUse", "PostToolUse"):
                    self.assertGreater(
                        config[event][0]["hooks"][1]["timeout"],
                        ledger.LEDGER_TIMEOUT_SECONDS + ledger.LEDGER_EXIT_MARGIN_SECONDS,
                    )


class LedgerHookBudgetTests(ScriptTestCase):
    """The ledger hook ends within LEDGER_TIMEOUT_SECONDS plus LEDGER_EXIT_MARGIN_SECONDS of starting,
    whatever it is waiting on, so it never holds a call until Codex kills it.
    """

    # Room for the interpreter to start and for a busy machine.
    SLACK = 2.0

    def test_the_ledger_hook_ends_by_its_own_budget_while_another_process_holds_the_lock(self) -> None:
        try:
            import fcntl  # noqa: F401
        except ImportError:
            self.skipTest("no fcntl")
        # Nothing listens, so the send fails at once and the event goes to the retry file.
        self.recorder.status = 503
        self.spool.parent.mkdir(parents=True)
        holder = subprocess.Popen([sys.executable, "-c", HOLD_LOCK, f"{self.spool}.lock"], stdout=subprocess.PIPE)
        self.addCleanup(holder.stdout.close)
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        self.assertEqual(holder.stdout.readline().strip(), b"locked")
        budget = ledger.LEDGER_TIMEOUT_SECONDS + ledger.LEDGER_EXIT_MARGIN_SECONDS

        result = self.run_script(hook_input("PreToolUse"))

        self.assertEqual((result.returncode, result.stdout), (0, b""), result.stderr)
        self.assertIsNone(holder.poll(), "the lock was let go before the hook ended")
        # The timer is what ended it: the save was still waiting for the lock.
        self.assertGreaterEqual(self.elapsed, budget - 0.5)
        self.assertLess(self.elapsed, budget + self.SLACK)
        self.assertEqual(self.saved(), [])


class ResolveTargetTests(unittest.TestCase):
    def test_the_tickets_cases(self) -> None:
        # The rest are in claude-code/tests/test_resolve_target.py: the drift test keeps the copies identical.
        def bash(command: str) -> tuple[str, str, dict[str, Any]]:
            return ledger.AGENT, "Bash", {"command": command}

        cases = [
            (bash("kubectl -n prod logs deploy/checkout"), ("checkout/prod", "read")),
            (bash("kubectl get pods -n prod"), ("unknown", "read")),
            (
                bash("kubectl get pods -n prod && kubectl scale deployment payments --replicas=0 --namespace=staging"),
                ("payments/staging", "write"),
            ),
            (
                bash("kubectl get deploy payments # don't change staging\nkubectl delete svc checkout # team's cleanup"),
                ("checkout/prod", "write"),
            ),
            (bash("kubectl get deploy -o yaml payments -n prod"), ("payments/prod", "read")),
            (bash("kubectl get deploy --sort-by x payments -n prod"), ("payments/prod", "read")),
            (bash("kubectl get deploy -A payments -n prod"), ("payments/prod", "read")),
            (bash("kubectl delete deploy payments -n prod -n stage"), ("payments/stage", "write")),
            (bash("kubectl drain node-1"), ("unknown", "write")),
            (bash("kubectl label deploy payments tier=web -n prod"), ("payments/prod", "write")),
            (bash("kubectl taint nodes node-1 key=value:NoSchedule"), ("unknown", "write")),
            (bash("kubectl rollout undo deploy/checkout -n prod --to-revision=40"), ("checkout/prod", "write")),
            (("demo_server", "get_service_failure_rates", {"service": "checkout"}), ("checkout/prod", "read")),
            (("demo_server", "get_update_history", {"service": "checkout"}), ("checkout/prod", "read")),
            (("demo_server", "getRecentUpdates", {"service": "checkout"}), ("checkout/prod", "read")),
            (("demo_server", "updateService", {"service": "checkout"}), ("checkout/prod", "write")),
        ]
        for call, expected in cases:
            with self.subTest(call=call):
                self.assertEqual(ledger.resolve_target(*call), expected)


# Both plugins read and write ~/.mezmo/ledger-spool.jsonl, so the code that touches the file or
# sends a batch must stay identical to claude-code/scripts/ledger.py: a fix in one reaches the
# other, and neither can leave a line the other misreads. The same holds for how both read an
# investigation tool's reply and a call's references.
CLAUDE_CODE_LEDGER_DEFINITIONS = (
    "DEFAULT_LEDGER_SPOOL",
    "INSIGHTS_ID_FIELDS",
    "INSIGHTS_TOOL_NAMES",
    "LEDGER_DRAIN_BATCH",
    "LEDGER_SPOOL_ENV",
    "LEDGER_SPOOL_MAX_LINES",
    "LEDGER_TIMEOUT_SECONDS",
    "LedgerConfig",
    "LedgerHttp",
    "LAST_SEND_FIELD",
    "LedgerSendResult",
    "MAX_LEDGER_JSON_CHARACTERS",
    "MAX_LEDGER_MESSAGE_CHARACTERS",
    "MAX_REFERENCES",
    "MAX_REFERENCE_ID_CHARACTERS",
    "MAX_REFERENCE_RESPONSE_CHARACTERS",
    "MAX_REFERENCE_VALUES",
    "MAX_REFERENCE_VERSION",
    "MEMORY_BRIEF_TOOL_NAME",
    "SKIP_LEDGER_MCP_TOOL_NAMES",
    "SKIP_MEZMO_TOOL_NAMES",
    "SPOOL_LOCK",
    "_drain_lock",
    "_insights_id",
    "_ledger_statuses",
    "_open_retry_file",
    "_read_lines",
    "_reference",
    "_reference_string",
    "_request_head",
    "_resend_ledger_events",
    "_response_object",
    "_retryable",
    "_skip_ledger_mcp_tool",
    "_spool_ledger_events",
    "_spool_locked",
    "_started_identity",
    "drain_ledger_spool",
    "investigation_change",
    "investigation_reply",
    "_one_line",
    "keep_call_ids",
    "key_fingerprint",
    "last_send",
    "ledger_context",
    "ledger_json",
    "ledger_spool_path",
    "merge_references",
    "post_ledger_events",
    "recording_http",
    "save_ledger_events",
    "send_ledger_events",
    "tool_references",
    "CALL_IDS_FIELD",
    "HOOK_INPUT_FIELDS",
    "INVESTIGATION_TOOL_NAMES",
    "MAX_KEPT_CALL_IDS",
    "MAX_COPY_TITLE_CHARACTERS",
    "MAX_LISTED_ARGUMENT_CHARACTERS",
    "MAX_LISTED_CALLS",
    "NEXT_CALL_NUMBER_FIELD",
    "REWRITTEN_TOOL_NAMES",
    "UNKNOWN_CITE_REASON",
    "call_copy",
    "calls_path",
    "investigation_input",
    "listed_calls",
    "number_call",
    "numbered_calls",
)
# The ledger file's own copies of helpers the Claude Code ledger imports from its governance hook.
CLAUDE_CODE_HOOK_DEFINITIONS = ("_locked", "_setting", "authorization_header")
# Both governance hooks read the investigation the session holds from the state their ledger
# writes, for the authorize scope; both ledgers read it the same way for their events.
CLAUDE_CODE_STATE_DEFINITIONS = ("_session_state", "held_investigation", "session_state_path", "state_dir")
# Both plugins file a call under the same target and access, so the resolver must stay identical to
# claude-code/scripts/ledger.py's. Its tests are in claude-code/tests/test_resolve_target.py.
CLAUDE_CODE_RESOLVER_DEFINITIONS = (
    "DEMO_DEFAULT_ENV",
    "DEMO_TARGETS",
    "KUBECTL_FILE_FLAGS",
    "KUBECTL_KINDS",
    "KUBECTL_READ_ROLLOUTS",
    "KUBECTL_SERVICE_TYPES",
    "KUBECTL_TARGET_VALUE_FLAGS",
    "KUBECTL_VALUE_FLAGS",
    "KUBECTL_WRITE_VERBS",
    "MAX_SHLEX_CHARACTERS",
    "MCP_ENV_ARGUMENTS",
    "MCP_READ_PREFIXES",
    "MCP_SERVICE_ARGUMENTS",
    "MCP_WRITE_WORDS",
    "PLAIN_NAME",
    "SHELL_PUNCTUATION",
    "UNQUOTED_WORD",
    "_command_words",
    "_demo_target",
    "_kubectl_access",
    "_kubectl_calls",
    "_kubectl_parts",
    "_kubectl_target",
    "_kubectl_target_words",
    "_mcp_target",
    "_mcp_access",
    "_name_tokens",
    "_plain_name",
    "_without_shell_comments",
    "resolve_target",
)


class SharedLedgerDriftTests(unittest.TestCase):
    def assert_identical(self, names: tuple[str, ...], path: Path, ours: Path = LEDGER_PATH) -> None:
        reference = top_level_definitions(ours)
        self.assertEqual([name for name in names if name not in reference], [])
        if not path.is_file():
            self.skipTest("the Claude Code plugin is not checked out next to this one")
        claude_code = top_level_definitions(path)
        for name in names:
            with self.subTest(definition=name):
                self.assertEqual(claude_code.get(name), reference[name])

    def test_the_retry_file_and_transport_match_the_claude_code_ledger(self) -> None:
        self.assert_identical(CLAUDE_CODE_LEDGER_DEFINITIONS, CLAUDE_CODE_SCRIPTS / "ledger.py")

    def test_the_helper_copies_match_the_claude_code_hook(self) -> None:
        self.assert_identical(CLAUDE_CODE_HOOK_DEFINITIONS, CLAUDE_CODE_SCRIPTS / "governance_hook.py")

    def test_the_session_state_reads_match_the_claude_code_hook(self) -> None:
        self.assert_identical(CLAUDE_CODE_STATE_DEFINITIONS, CLAUDE_CODE_SCRIPTS / "governance_hook.py", HOOK_PATH)

    def test_the_resolver_matches_the_claude_code_ledger(self) -> None:
        self.assert_identical(CLAUDE_CODE_RESOLVER_DEFINITIONS, CLAUDE_CODE_SCRIPTS / "ledger.py")


if __name__ == "__main__":
    unittest.main()
