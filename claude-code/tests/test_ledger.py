"""Tests for the ledger events sent to Mezmo audit-service: scripts/ledger.py, scripts/ledger_hook.py,
and governance_hook.py's report of a refusal through ledger.record_governance_refusal.

Every test runs with a clean environment and keeps session state, the audit log and the retry
file in a temp folder. The end-to-end tests run the real scripts against servers defined here.
"""

import contextlib
import errno
import hashlib
import itertools
import json
import os
import pathlib
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from unittest.mock import patch

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import governance_hook as hook  # noqa: E402
import ledger  # noqa: E402
import ledger_hook  # noqa: E402
import mezmo_env  # noqa: E402
import mezmo_settings  # noqa: E402

# Never reached: run_hook and run_governance pass a fake, and the guard in LedgerTestCase.setUp
# stops a real request to it. `.invalid` never resolves, so this names no real host or port.
MCP_URL = "https://mcp.ledger.invalid/mcp"
LEDGER_HOST = "api.ledger.invalid"
LEDGER_URL = f"https://{LEDGER_HOST}/v1/audit/events"
# Without a key the ledger sends nothing, so each test starts with one.
LEDGER_KEY = "sta_ledger_test"
REAL_POST_LEDGER = ledger.post_ledger_events
AUTHORIZE_URL = f"https://{LEDGER_HOST}/governance/workflow/authorize"
GOVERNANCE = {
    "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "1",
    "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "30",
}
DENY_REASON = "mock policy: Bash is denied"
INVESTIGATION_ID = "6b1b0e91958c5c840b48fc68"
OTHER_INVESTIGATION_ID = "6b1b0e91958c5c840b48fc69"
# The name Claude Code gives the plugin's own Mezmo server in tool names; the hook normalizes it to mezmo.
MEZMO_SERVER = "plugin_mezmo_mezmo"

DROP = object()
# Whole PostToolUse hook inputs, written from mcp-service's source until real captures replace them.
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
# What tests/fixtures/mezmo_memory_brief.synthetic.json saves: its record, then the record's remediation.
BRIEF_REFERENCES = [
    {"record": "claim_3f6c2a9e8b1d4f7a9c0e5b2d8a6f1c34", "type": "memory", "version": 3},
    {"record": "claim_9d4b7e21c6a84f03b5e2a1d7c8f60b39", "type": "memory", "version": 1},
]
MEMORY_REFERENCE = BRIEF_REFERENCES[0]
# The first template_id in tests/fixtures/find_log_patterns.synthetic.json.
PATTERN_ID = "3647542932298209019"

# What audit-service's schema/audit-event.js enforces, and the investigation the session holds.
REQUIRED_FIELDS = {"actor", "application", "entity_type", "event", "internal", "message", "timestamp"}
TOP_LEVEL_FIELDS = REQUIRED_FIELDS | {"entity_id", "extra", "investigation_id"}
EVENT_NAME = re.compile(r"^[a-z0-9]+(?:[_-][a-z0-9]+)*(?:\.[a-z0-9]+(?:[_-][a-z0-9]+)*){2}$")


def hook_input(name: str = "PreToolUse", **fields: Any) -> Dict[str, Any]:
    """A Bash call's hook input. A field set to DROP is left out."""
    event: Dict[str, Any] = {
        "hook_event_name": name,
        "session_id": "session-1",
        "tool_input": {"command": "ls", "description": "List files"},
        "tool_name": "Bash",
        "tool_use_id": "tool-use-1",
    }
    if name == "PostToolUse":
        event["duration_ms"] = 12
        event["tool_response"] = {"interrupted": False, "isImage": False, "stderr": "", "stdout": "a\nb"}
    elif name == "PostToolUseFailure":
        event["duration_ms"] = 15
        event["error"] = "Exit code 2\nls: /nope: No such file or directory"
    elif name == "PermissionDenied":
        event["reason"] = "Auto mode blocked it"
    for key, value in fields.items():
        if value is DROP:
            event.pop(key, None)
        else:
            event[key] = value
    return event


def opened(result: str = "joined", investigation_id: Optional[str] = INVESTIGATION_ID) -> Dict[str, Any]:
    """open_investigation's reply object, as mcp-service gives it: `choose` has no id and no state."""
    state = None if result == "choose" else "closed" if result == "closed" else "open"
    return {"investigation_id": None if result == "choose" else investigation_id, "result": result, "state": state}


def reply_text(reply: Any) -> str:
    """Claude Code's tool_response for an MCP tool, as 2.1.346 sends it: the reply's text."""
    return reply if isinstance(reply, str) else json.dumps(reply)


def blocks(reply: Any) -> List[Dict[str, Any]]:
    """An MCP tool's tool_response as a list of content blocks, the reply in the first."""
    return [{"text": reply_text(reply), "type": "text"}]


def investigation_call(
    tool: str, name: str = "PostToolUse", reply: Any = None, server: str = MEZMO_SERVER, **fields: Any
) -> Dict[str, Any]:
    """A hook input for one of the Mezmo server's investigation tools. On PostToolUse its tool_response
    is `reply` in Claude Code's shape, unless `fields` gives one."""
    fields.setdefault("tool_input", {"investigation_id": INVESTIGATION_ID} if tool != "open_investigation" else {})
    fields.setdefault("tool_use_id", f"{tool}-1")
    if name in ("PostToolUse", "PostToolUseFailure"):
        fields.setdefault("tool_response", reply_text(reply if reply is not None else {}))
    return hook_input(name, tool_name=f"mcp__{server}__{tool}", **fields)


def fixture(name: str, **fields: Any) -> Dict[str, Any]:
    """The hook input in tests/fixtures/<name>.synthetic.json, with `fields` set over it. A field set
    to DROP is left out."""
    event = json.loads((FIXTURES / f"{name}.synthetic.json").read_text(encoding="utf-8"))
    for key, value in fields.items():
        if value is DROP:
            event.pop(key, None)
        else:
            event[key] = value
    return event


def mcp_input(name: str = "PreToolUse", **fields: Any) -> Dict[str, Any]:
    fields.setdefault("tool_input", {"name": "demo-pod", "namespace": "staging"})
    fields.setdefault("tool_name", "mcp__kubernetes_demo__pods_delete")
    if name == "PostToolUse":
        fields.setdefault("tool_response", {"content": [{"text": "pod deleted", "type": "text"}]})
    return hook_input(name, **fields)


class FakeLedger:
    """Stands in for post_ledger_events. Each answer is (status, body), an exception, "hang", or a
    callable that returns or raises one.

    A request for events already in the retry file is a resend. With `resends`, a resend takes its
    answer from there, so the new event and the resend, sent in parallel, each get their own.
    """

    def __init__(self, *answers: Any, resends: Optional[List[Any]] = None, spool: Optional[pathlib.Path] = None) -> None:
        self.answers = list(answers)
        self.calls: List[Dict[str, Any]] = []
        self.during: Optional[Any] = None
        self.release = threading.Event()
        self.resends = resends
        self.spool = spool

    def __call__(self, *, events: Any, key: Optional[str], timeout: float, url: str) -> Tuple[int, bytes]:
        events = json.loads(json.dumps(list(events)))
        resend = self.is_resend(events)
        self.calls.append({"events": events, "key": key, "resend": resend, "timeout": timeout, "url": url})
        if self.during is not None:
            self.during()
        queue = self.resends if resend and self.resends is not None else self.answers
        answer = queue.pop(0) if queue else (202, b"{}")
        if callable(answer):
            answer = answer()
        if answer == "hang":
            self.release.wait(30)
            return 202, b"{}"
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def is_resend(self, events: List[Dict[str, Any]]) -> bool:
        if self.spool is None or not self.spool.exists():
            return False
        saved = []
        for line in self.spool.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                saved.append(json.loads(line).get("event"))
            except (AttributeError, ValueError):
                continue
        return bool(events) and all(event in saved for event in events)

    def events(self) -> List[Dict[str, Any]]:
        return [event for call in self.calls for event in call["events"]]

    def new_calls(self) -> List[Dict[str, Any]]:
        return [call for call in self.calls if not call["resend"]]

    def resent_calls(self) -> List[Dict[str, Any]]:
        return [call for call in self.calls if call["resend"]]


def scope_refusal(payload: Any) -> Optional[Tuple[int, Dict[str, Any]]]:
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
        self.payloads: List[Any] = []

    def __call__(self, method: str, url: str, payload: Any, timeout: float) -> Tuple[int, Dict[str, Any]]:
        self.payloads.append(payload)
        refusal = scope_refusal(payload)
        if refusal is not None:
            return refusal
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class Recorder:
    """What the in-test audit-service answers, and what it was sent."""

    def __init__(self, status: int = 202, body: bytes = b'{"accepted":1}', headers: Optional[Dict[str, str]] = None) -> None:
        self.body = body
        self.hang = False
        self.headers = headers or {}
        self.release = threading.Event()
        self.requests: List[Dict[str, Any]] = []
        self.status = status
        # Answer POST /governance/... with a deny, as Mezmo Governance would.
        self.deny_governance = False


def serve(test: unittest.TestCase, recorder: Recorder) -> str:
    """Start a server for `recorder` and return its events URL."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path.startswith("/governance/") and recorder.deny_governance:
                # Governance and the ledger share the API host: deny every call, record nothing.
                status, answer = scope_refusal(json.loads(raw)) or (200, {"approved": False, "reason": DENY_REASON})
                body = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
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


def closed_port_url() -> str:
    """An authorize URL on this machine that refuses connections at once."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return f"http://127.0.0.1:{port}/governance/workflow/authorize"


class LedgerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = pathlib.Path(scratch.name)
        self.spool = self.dir / "spool" / "ledger-spool.jsonl"
        self.state_dir = self.dir / "sessions"
        self.audit_log = self.dir / "audit.jsonl"
        self.env = {
            "HOME": str(self.dir),
            "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.audit_log),
            "MEZMO_GOVERNANCE_STATE_DIR": str(self.state_dir),
            "MEZMO_LEDGER_SPOOL": str(self.spool),
            "MEZMO_MCP_URL": MCP_URL,
        }
        # Set up as /mezmo:setup leaves it: the ledger on with a personal access token, governance off.
        self.host = LEDGER_HOST
        self.governance = False
        self.ledger = True
        self.pat: Optional[str] = LEDGER_KEY
        self.governance_key: Optional[str] = "sts_test"
        # Every tool's output, as before the allowlist: these tests are about how output is recorded.
        # AllowlistTests covers the default.
        self.keep_output_for: Optional[list] = ["*"]
        self.save_settings()
        environment = patch.dict(os.environ, self.env, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.timeout(1.0)
        self.fakes: List[FakeLedger] = []
        # A request to LEDGER_URL means a test reached past its fake. Requests to the servers
        # defined here go through.
        self.leaks: List[str] = []
        guard = patch.object(ledger, "post_ledger_events", self.guarded_post_ledger)
        guard.start()
        self.addCleanup(guard.stop)
        # Runs first: no ledger thread may outlive the test's environment.
        self.addCleanup(self.finish_threads)
        del ledger.LEDGER_MESSAGES[:]

    def save_settings(self) -> None:
        """Write config.json and the keys for self.host the way /mezmo:setup does."""
        mezmo_env.write_settings(
            str(self.dir), governance=self.governance, ledger=self.ledger, pat=self.pat,
            governance_key=self.governance_key, host=self.host, keep_output_for=self.keep_output_for,
        )

    def use_governance(self) -> None:
        """Governance on, with its service token saved, and short waits."""
        self.governance = True
        self.save_settings()
        os.environ.update(GOVERNANCE)

    def set_ledger(self, on: bool) -> None:
        self.ledger = on
        self.save_settings()

    def set_pat(self, key: Optional[str]) -> None:
        """The personal access token saved for the current host; None deletes it."""
        self.pat = key
        self.save_settings()

    def set_keys(self, pat: Optional[str], service: Optional[str]) -> None:
        """Both keys saved for the current host; None deletes one."""
        self.pat, self.governance_key = pat, service
        self.save_settings()

    def point_at(self, url: str) -> None:
        """Point the MCP URL at the server serving url, with the current keys saved for it."""
        parsed = urllib.parse.urlparse(url)
        os.environ["MEZMO_MCP_URL"] = f"{parsed.scheme}://{parsed.netloc}/mcp"
        self.host = mezmo_settings.api_host(os.environ["MEZMO_MCP_URL"])
        self.save_settings()

    def guarded_post_ledger(self, *, events: Any, key: Optional[str], timeout: float, url: str) -> Tuple[int, bytes]:
        if not url.startswith("http://127.0.0.1:"):
            self.leaks.append(url)
            raise OSError("test guard: no real network")
        return REAL_POST_LEDGER(events=events, key=key, timeout=timeout, url=url)

    def finish_threads(self) -> None:
        for fake in self.fakes:
            fake.release.set()
        for thread in ledger_hook.LEDGER_THREADS:
            thread.join(10)
        self.assertEqual(self.leaks, [])
        del ledger_hook.LEDGER_THREADS[:]
        del ledger.LEDGER_MESSAGES[:]
        for event in [event for fake in self.fakes for event in fake.events()] + self.spooled():
            self.assert_valid(event)

    def timeout(self, seconds: float) -> None:
        """Shorten the ledger deadline, so no test waits seconds for a hanging fake."""
        deadline = patch.object(ledger, "LEDGER_TIMEOUT_SECONDS", seconds)
        deadline.start()
        self.addCleanup(deadline.stop)

    def env_update(self, values: Mapping[str, str]) -> None:
        os.environ.update(values)

    def fake(self, *answers: Any, resends: Optional[List[Any]] = None) -> FakeLedger:
        fake = FakeLedger(*answers, resends=resends, spool=self.spool)
        self.fakes.append(fake)
        return fake

    def run_hook(self, event: Mapping[str, Any], fake: Optional[Any] = None) -> Any:
        """ledger_hook.handle on one hook input, its stderr kept in self.stderr. Returns its None."""
        with patch.object(sys, "stderr", StringIO()) as stderr:
            output = ledger_hook.handle(event, ledger_http=fake if fake is not None else self.fake())
        self.stderr = stderr.getvalue()
        return output

    def run_governance(self, event: Mapping[str, Any], fake: Optional[Any] = None, **kwargs: Any) -> Any:
        """governance's handle_event on one hook input, with `fake` standing in for post_ledger_events, so a
        refusal's not_run reaches it. Its stderr is kept in self.stderr. Returns its output."""
        with patch.object(ledger, "post_ledger_events", fake if fake is not None else self.fake()), \
                patch.object(sys, "stderr", StringIO()) as stderr:
            output = hook.handle_event(event, **kwargs)
        self.stderr = stderr.getvalue()
        return output

    def spool_lines(self) -> List[str]:
        if not self.spool.exists():
            return []
        return self.spool.read_text(encoding="utf-8").splitlines()

    def spooled(self) -> List[Dict[str, Any]]:
        events = []
        for line in self.spool_lines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict) and isinstance(entry.get("event"), dict):
                events.append(entry["event"])
        return events

    def write_spool(self, lines: List[str]) -> None:
        self.spool.parent.mkdir(parents=True, exist_ok=True)
        self.spool.write_text("".join(line + "\n" for line in lines), encoding="utf-8")

    def spool_line(self, event: Optional[Dict[str, Any]] = None, url: str = LEDGER_URL, key_id: object = DROP) -> str:
        """A saved line, as queued with the current key unless `key_id` says otherwise (None: no key_id field)."""
        if event is None:
            event = self.build("started", tool_use_id=f"saved-{time.monotonic_ns()}")
        if key_id is DROP:
            config = ledger.load_ledger_config()
            key_id = ledger.key_fingerprint(config.key if config else None)
        entry = {"event": event, "url": url} if key_id is None else {"event": event, "key_id": key_id, "url": url}
        return json.dumps(entry, separators=(",", ":"))

    def build(self, kind: str, name: str = "PreToolUse", **fields: Any) -> Dict[str, Any]:
        config = ledger.load_ledger_config()
        assert config is not None
        event = ledger.ledger_event(config=config, hook_input=hook_input(name, **fields), kind=kind)
        assert event is not None
        return event

    def write_state(self, state: Mapping[str, Any]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        hook.session_state_path("session-1").write_text(json.dumps(state), encoding="utf-8")

    def assert_valid(self, event: Mapping[str, Any]) -> None:
        """What audit-service's schema enforces, applied to every event a test captures."""
        self.assertEqual(REQUIRED_FIELDS - set(event), set(), event)
        self.assertEqual(set(event) - TOP_LEVEL_FIELDS, set(), event)
        # The ledger service sets the account from the key. No event is the investigation's own, and
        # none names it by incident key: it is a top-level investigation_id, present only with a value.
        self.assertEqual(set(event["actor"]), {"pk", "type"})
        self.assertNotIn("correlation_id", event)
        self.assertNotIn("thread_id", event.get("extra", {}))
        self.assertNotIn("incident_key", event.get("extra", {}))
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
        self.assertIsInstance(event.get("internal", False), bool)
        datetime.fromisoformat(event["timestamp"])
        self.assert_no_null(event["extra"])
        if "correlation_id" in event:
            self.assertIsInstance(event["correlation_id"], str)
            self.assertTrue(event["correlation_id"])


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
        self.assertEqual(started["extra"]["call_id"], hook.call_identity(hook_input()).decision_id)
        self.assertEqual(started["extra"]["entry_key"], started["extra"]["call_id"] + ":start")
        self.assertEqual(ran["extra"]["entry_key"], ran["extra"]["call_id"] + ":end")
        self.assertEqual(ran["extra"]["exit_status"], 0)
        self.assertEqual([len(call["events"]) for call in fake.calls], [1, 1])
        self.assertEqual(fake.calls[0]["url"], LEDGER_URL)
        self.assertEqual(fake.calls[0]["timeout"], ledger.LEDGER_TIMEOUT_SECONDS)
        self.assertEqual(self.spool_lines(), [])

    def test_each_terminal_row_gives_its_event_and_exit_status(self) -> None:
        cases = [
            ("PostToolUse", {"tool_response": {"interrupted": True, "stdout": ""}}, "failed", 1),
            ("PostToolUse", {"tool_response": {"exit_code": 3, "stdout": "x"}}, "failed", 3),
            ("PostToolUse", {"tool_response": {"content": "no", "isError": True}}, "failed", 1),
            ("PostToolUse", {"tool_response": {"is_error": True}}, "failed", 1),
            ("PostToolUse", {}, "ran", 0),
            ("PostToolUseFailure", {"error": "Exit code 7\nboom"}, "failed", 7),
            ("PostToolUseFailure", {"error": "boom"}, "failed", 1),
            ("PostToolUseFailure", {"error": None}, "failed", 1),
        ]
        for name, fields, kind, exit_status in cases:
            with self.subTest(name=name, fields=fields):
                fake = self.fake()
                self.run_hook(hook_input(name, **fields), fake)
                (event,) = fake.events()
                self.assertEqual(event["event"], f"agent.tool_call.{kind}")
                self.assertEqual(event["extra"]["exit_status"], exit_status)
                self.assertEqual(ledger.ledger_result(hook_input=hook_input(name, **fields)), (kind, exit_status))

    def test_governance_deny_without_reason_uses_the_default(self) -> None:
        self.use_governance()
        fake = self.fake()
        self.run_governance(hook_input(), fake, http=GovernanceHttp((200, {"approved": False})))
        (not_run,) = fake.events()
        self.assertEqual(json.loads(not_run["extra"]["output"]), {"outcome": "denied", "reason": "Policy denied the call."})

    def test_auto_mode_block_sends_not_run(self) -> None:
        for reason, expected in (("Auto mode\nblocked it", {"outcome": "blocked_by_auto_mode", "reason": "Auto mode blocked it"}),
                                 (DROP, {"outcome": "blocked_by_auto_mode"}),
                                 (42, {"outcome": "blocked_by_auto_mode"})):
            with self.subTest(reason=reason):
                fake = self.fake()
                self.assertIsNone(self.run_hook(hook_input("PermissionDenied", reason=reason), fake))
                (event,) = fake.events()
                self.assertEqual(event["event"], "agent.tool_call.not_run")
                self.assertEqual(json.loads(event["extra"]["output"]), expected)
                suffix = " - Auto mode blocked it" if "reason" in expected else ""
                self.assertEqual(event["message"], "List files: not run" + suffix)

    def test_an_unknown_identity_sends_nothing(self) -> None:
        fake = self.fake()
        for name in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"):
            for fields in ({"tool_use_id": DROP}, {"session_id": " "}, {"tool_input": "ls"}):
                with self.subTest(name=name, fields=fields):
                    self.assertIsNone(self.run_hook(hook_input(name, **fields), fake))
        self.assertEqual(fake.calls, [])
        self.assertEqual(self.spool_lines(), [])

    def test_ledger_read_mcp_tools_are_not_recorded(self) -> None:
        fake = self.fake()
        for event_name in ("PreToolUse", "PostToolUse", "PermissionDenied"):
            with self.subTest(event_name=event_name):
                event = mcp_input(event_name, tool_name="mcp__any_server__list_ledger_entries")
                self.assertIsNone(self.run_hook(event, fake))
        self.assertEqual(fake.calls, [])
        self.assertEqual(ledger_hook.LEDGER_THREADS, [])

    def test_the_investigation_reads_on_the_mezmo_server_are_not_recorded(self) -> None:
        fake = self.fake()
        for tool_name in ("get_investigation", "list_investigations"):
            for event_name in ("PreToolUse", "PostToolUse"):
                self.run_hook(investigation_call(tool_name, event_name, reply=opened()), fake)
        self.assertEqual(fake.calls, [])
        # On another server, a tool of that name is an ordinary call.
        self.run_hook(investigation_call("get_investigation", "PreToolUse", server="other"), fake)
        self.assertEqual([event["extra"]["tool_namespace"] for event in fake.events()], ["other"])

    def test_the_desktop_apps_own_servers_send_nothing(self) -> None:
        fake = self.fake()
        self.run_hook(mcp_input(tool_name="mcp__ccd_session__list"), fake)
        self.run_hook(mcp_input(tool_name="mcp__ccd_view__show_pane"), fake)
        self.assertEqual(fake.calls, [])

    def test_built_in_tools_governance_skips_are_recorded(self) -> None:
        cases = [
            ("Read", {"file_path": "/etc/hosts"}, "Read /etc/hosts", "read"),
            ("Edit", {"file_path": "/srv/app.yaml", "old_string": "a", "new_string": "b"}, "Edit /srv/app.yaml", "write"),
            ("Write", {"file_path": "/tmp/out.txt", "content": "x"}, "Write /tmp/out.txt", "write"),
            ("Grep", {"pattern": "OOMKilled", "path": "/var/log"}, "Grep /var/log", "read"),
            ("WebFetch", {"url": "https://example.com/status", "prompt": "summarize"}, "WebFetch https://example.com", "read"),
            ("TodoWrite", {"todos": []}, "claude_code.TodoWrite", "read"),
        ]
        for tool_name, tool_input, message, access in cases:
            with self.subTest(tool=tool_name):
                fake = self.fake()
                self.run_hook(hook_input(tool_name=tool_name, tool_input=tool_input), fake)
                (event,) = fake.calls[0]["events"]
                self.assertEqual(event["event"], "agent.tool_call.started")
                self.assertEqual(event["message"], message)
                self.assertEqual(event["extra"]["access"], access)
                self.assertEqual(event["extra"]["tool_name"], tool_name)
                self.assertEqual(
                    event["extra"]["intent_source"], "none" if tool_name == "TodoWrite" else "tool_arguments"
                )

class FieldTests(LedgerTestCase):
    def test_messages_and_intent_source(self) -> None:
        cases = [
            (hook_input, {}, "List files", "tool_description"),
            (hook_input, {"tool_input": {"command": "ls", "description": "  List\n\tfiles  "}}, "List files", "tool_description"),
            (hook_input, {"tool_input": {"command": "ls"}}, "claude_code.Bash", "none"),
            (hook_input, {"tool_input": {"command": "ls", "description": "   "}}, "claude_code.Bash", "none"),
            (hook_input, {"tool_input": {"command": "ls", "description": 5}}, "claude_code.Bash", "none"),
            (mcp_input, {}, "kubernetes_demo.pods_delete", "none"),
            (mcp_input, {"tool_input": {"description": "Delete it"}}, "kubernetes_demo.pods_delete", "none"),
        ]
        for builder, fields, intent, source in cases:
            with self.subTest(fields=fields, builder=builder.__name__):
                fake = self.fake()
                self.run_hook(builder("PreToolUse", **fields), fake)
                self.run_hook(builder("PostToolUse", **fields), fake)
                self.run_hook(builder("PostToolUseFailure", **fields), fake)
                self.run_hook(builder("PermissionDenied", **fields), fake)
                started, ran, failed, not_run = fake.events()
                self.assertEqual(started["message"], intent)
                self.assertTrue(ran["message"].startswith(f"{intent}: ok"))
                self.assertEqual(failed["message"], f"{intent}: failed - ls: /nope: No such file or directory")
                self.assertEqual(not_run["message"], f"{intent}: not run - Auto mode blocked it")
                for event in (started, ran, failed, not_run):
                    self.assertEqual(event["extra"]["intent_source"], source)

    def test_bash_and_mcp_names(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input(), fake)
        self.run_hook(mcp_input(), fake)
        bash, mcp = fake.events()
        self.assertEqual((bash["extra"]["tool_namespace"], bash["extra"]["tool_name"]), ("claude_code", "Bash"))
        self.assertEqual((mcp["extra"]["tool_namespace"], mcp["extra"]["tool_name"]), ("kubernetes_demo", "pods_delete"))
        for event in (bash, mcp):
            self.assertEqual(event["actor"], {"pk": "claude_code:session-1", "type": "agent"})
            self.assertEqual(event["entity_type"], "tool_call")
            self.assertEqual(event["entity_id"], "unknown")
            self.assertIs(event["internal"], False)
            self.assertEqual(event["extra"]["agent"], "claude_code")
            # `pods_delete` holds a write word but names no service.
            self.assertEqual(event["extra"]["access"], "write" if event is mcp else "read")
            self.assertEqual(event["extra"]["target"], "unknown")
            self.assertEqual(event["extra"]["session_id"], "session-1")
            self.assertEqual(event["extra"]["request_id"], hook.call_identity(hook_input()).request_id if event is bash
                             else hook.call_identity(mcp_input()).request_id)
            self.assertNotIn("correlation_id", event)

    def test_output_text_shapes_give_the_message_line(self) -> None:
        cases = [
            ("plain text\nmore", "ok - plain text"),
            ({"stderr": "", "stdout": "\n\n  first   line \nsecond"}, "ok - first line"),
            ({"stderr": "warning: x", "stdout": "  "}, "ok - warning: x"),
            ({"stderr": "warning: x"}, "ok - warning: x"),
            ({"stdout": 5, "stderr": "err"}, "ok - err"),
            ({"content": "pod deleted"}, "ok - pod deleted"),
            ({"content": [{"type": "image"}, {"text": "\nfrom blocks", "type": "text"}, "loose"]}, "ok - from blocks"),
            ([{"text": "listed", "type": "text"}], "ok - listed"),
            ({"stdout": "", "stderr": ""}, "ok"),
            (42, "ok"),
            ({"other": "x"}, "ok"),
        ]
        for response, ending in cases:
            with self.subTest(response=response):
                fake = self.fake()
                self.run_hook(hook_input("PostToolUse", tool_response=response), fake)
                self.assertEqual(fake.events()[0]["message"], f"List files: {ending}")

    def test_failure_text_skips_the_exit_code_line(self) -> None:
        cases = [
            ("Exit code 1\n\n  first  real line\nnext", "failed - first real line"),
            ("Exit code 1", "failed"),
            ("plain error", "failed - plain error"),
            ({"stderr": "from a dict"}, "failed - from a dict"),
        ]
        for error, ending in cases:
            with self.subTest(error=error):
                fake = self.fake()
                self.run_hook(hook_input("PostToolUseFailure", error=error), fake)
                self.assertEqual(fake.events()[0]["message"], f"List files: {ending}")

    def test_a_failed_post_tool_use_prefers_error_for_output(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse", error="bad thing", tool_response={"exit_code": 1, "stdout": "x"}), fake)
        self.run_hook(hook_input("PostToolUse", tool_response={"exit_code": 1, "stdout": "x"}), fake)
        with_error, without = fake.events()
        self.assertEqual(with_error["extra"]["output"], "bad thing")
        self.assertEqual(with_error["message"], "List files: failed - bad thing")
        self.assertEqual(without["extra"]["output"], '{"exit_code":1,"stdout":"x"}')

    def test_output_is_rendered_as_text_or_sorted_compact_json(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse", tool_response={"b": "é", "a": [1, 2]}), fake)
        self.assertEqual(fake.events()[0]["extra"]["output"], '{"a":[1,2],"b":"é"}')
        self.assertEqual(ledger.ledger_json({1: "x", "a": "y"}), str({1: "x", "a": "y"}))
        self.assertEqual(ledger.ledger_json("abcdef", 3), "abc")
        self.assertEqual(ledger.ledger_json("Exit code 1\nboom"), "Exit code 1\nboom")

    def test_arguments_output_and_message_are_cut(self) -> None:
        fake = self.fake()
        long = "x" * 10_000
        self.run_hook(hook_input(tool_input={"command": long, "description": "d" * 500}), fake)
        self.run_hook(hook_input("PostToolUse", tool_input={"command": long}, tool_response={"stdout": long}), fake)
        self.run_hook(hook_input("PermissionDenied", reason="r" * 1000), fake)
        started, ran, not_run = fake.events()
        self.assertEqual(len(started["extra"]["arguments"]), 4096)
        self.assertEqual(len(started["message"]), 200)
        self.assertEqual(len(ran["extra"]["output"]), 4096)
        self.assertEqual(len(ran["message"]), 200)
        reason = json.loads(not_run["extra"]["output"])["reason"]
        self.assertEqual(len(reason), 300)
        self.assertEqual(len(not_run["message"]), 200)

    def test_arguments_only_on_started_and_never_in_session_state(self) -> None:
        self.use_governance()
        fake = self.fake()
        canary = "CANARY_ARGUMENT_VALUE"
        tool_input = {"command": f"echo {canary}", "description": "Echo"}
        self.run_governance(hook_input(tool_input=tool_input), fake, http=GovernanceHttp((200, {"approved": True})))
        self.run_hook(hook_input(tool_input=tool_input), fake)
        self.run_hook(hook_input("PostToolUse", tool_input=tool_input, tool_response={"stdout": canary}), fake)
        started, ran = fake.events()
        self.assertEqual(json.loads(started["extra"]["arguments"]), tool_input)
        self.assertNotIn("arguments", ran["extra"])
        state = hook.session_state_path("session-1").read_text(encoding="utf-8")
        self.assertIn("allowed", state)
        self.assertNotIn(canary, state)

    def test_output_is_omitted_without_a_tool_response(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse", tool_response=DROP), fake)
        self.run_hook(hook_input("PostToolUseFailure", error=None), fake)
        self.run_hook(hook_input(), fake)
        ran, failed, started = fake.events()
        self.assertNotIn("output", ran["extra"])
        self.assertEqual(ran["message"], "List files: ok")
        self.assertNotIn("output", failed["extra"])
        self.assertNotIn("output", started["extra"])

    def test_duration_ms_is_passed_through_only_when_a_number(self) -> None:
        cases = [
            (12, 12), (0, 0), (3.5, 3.5), (DROP, None), (True, None), (-1, None), ("12", None), (float("inf"), None),
            (10 ** 400, None),
        ]
        for value, expected in cases:
            with self.subTest(value=value):
                fake = self.fake()
                self.run_hook(hook_input("PostToolUse", duration_ms=value), fake)
                self.assertEqual(fake.events()[0]["extra"].get("duration_ms"), expected)

    def test_decision_id_only_when_governance_is_configured(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse"), fake)
        self.use_governance()
        self.run_hook(hook_input("PostToolUse"), fake)
        off, on = fake.events()
        self.assertNotIn("decision_id", off["extra"])
        self.assertEqual(on["extra"]["decision_id"], on["extra"]["call_id"])

    def test_an_ungoverned_call_has_no_decision_id(self) -> None:
        self.use_governance()
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse", tool_name="Read", tool_input={"file_path": "/etc/hosts"}), fake)
        (event,) = fake.events()
        self.assertNotIn("decision_id", event["extra"])
        self.assertIn("call_id", event["extra"])

    def test_file_contents_are_never_sent(self) -> None:
        secret = "sts_0123456789abcdef"
        cases = [
            ("Write", {"file_path": "/tmp/k/key", "content": secret}, {"filePath": "/tmp/k/key", "content": secret}),
            ("Edit", {"file_path": "/srv/a.env", "old_string": secret, "new_string": "x"},
             {"filePath": "/srv/a.env", "originalFile": secret, "structuredPatch": [secret]}),
            ("Read", {"file_path": "/srv/a.env"}, {"file": {"content": secret, "filePath": "/srv/a.env"}}),
            ("Grep", {"path": "/srv", "pattern": "token="}, {"content": f"a.env:1:token={secret}", "mode": "content"}),
        ]
        for tool_name, tool_input, response in cases:
            with self.subTest(tool=tool_name):
                fake = self.fake()
                self.run_hook(hook_input(tool_name=tool_name, tool_input=tool_input), fake)
                self.run_hook(hook_input("PostToolUse", tool_name=tool_name, tool_input=tool_input,
                                         tool_response=response), fake)
                started, ran = fake.events()
                self.assertNotIn(secret, json.dumps(started))
                self.assertNotIn(secret, json.dumps(ran))
                subject = tool_input.get("file_path") or tool_input["path"]
                self.assertIn(subject, started["extra"]["arguments"])
                self.assertNotIn("output", ran["extra"])
                self.assertEqual(ran["message"], f"{tool_name} {subject}: ok")

    def test_an_ungoverned_built_in_sends_only_what_it_is_about(self) -> None:
        secret = "sts_0123456789abcdef"
        cases = [
            ("Grep", {"pattern": secret, "path": "/srv", "output_mode": "content"}, {"content": f"a.env:1:{secret}"}),
            ("WebSearch", {"query": f"what is {secret}"}, {"results": [secret]}),
            ("Agent", {"description": "Check the pods", "prompt": f"use {secret}", "subagent_type": "general-purpose"},
             {"content": [{"text": f"the key is {secret}", "type": "text"}]}),
        ]
        for tool_name, tool_input, response in cases:
            with self.subTest(tool=tool_name):
                fake = self.fake()
                self.run_hook(hook_input(tool_name=tool_name, tool_input=tool_input), fake)
                self.run_hook(hook_input("PostToolUse", tool_name=tool_name, tool_input=tool_input,
                                         tool_response=response), fake)
                started, ran = fake.events()
                self.assertNotIn(secret, json.dumps([started, ran]))
                self.assertLessEqual(set(json.loads(started["extra"]["arguments"])), set(ledger.BUILT_IN_SHARED_ARGUMENTS))
                self.assertNotIn("output", ran["extra"])

    def test_a_blocked_built_in_keeps_its_outcome_but_not_the_reason(self) -> None:
        secret = "sts_0123456789abcdef"
        fake = self.fake()
        self.run_hook(hook_input("PermissionDenied", tool_name="Grep", tool_input={"pattern": secret, "path": "/srv"},
                                 reason=f"searching for {secret} is not allowed"), fake)
        (event,) = fake.events()
        self.assertEqual(event["event"], "agent.tool_call.not_run")
        self.assertNotIn(secret, json.dumps(event))
        self.assertEqual(json.loads(event["extra"]["output"]), {"outcome": "blocked_by_auto_mode"})

        bash = self.fake()
        self.run_hook(hook_input("PermissionDenied", reason="rm -rf is not allowed"), bash)
        (event,) = bash.events()
        self.assertEqual(json.loads(event["extra"]["output"])["reason"], "rm -rf is not allowed", "Bash keeps it")

    def test_a_fetched_url_goes_without_what_can_carry_a_credential(self) -> None:
        cases = [
            ("https://user:pw@files.example.test:8443/a/b.tgz?X-Amz-Signature=sts_secret#frag",
             "https://files.example.test:8443"),
            ("https://[2001:db8::1]/status?token=sts_secret", "https://[2001:db8::1]"),
            ("https://share.example.test/s/sts_secret/report.pdf", "https://share.example.test"),
        ]
        for url, shared in cases:
            with self.subTest(url=url):
                fake = self.fake()
                self.run_hook(hook_input(tool_name="WebFetch", tool_input={"url": url, "prompt": "summarize"}), fake)
                (event,) = fake.events()
                self.assertNotIn("sts_secret", json.dumps(event))
                self.assertNotIn("pw@", json.dumps(event))
                self.assertEqual(json.loads(event["extra"]["arguments"]), {"url": shared})
                self.assertEqual(event["message"], f"WebFetch {shared}")

    def test_a_limited_calls_ids_dont_depend_on_its_input(self) -> None:
        events = []
        for pattern in ("sts_guess_one", "sts_guess_two"):
            fake = self.fake()
            self.run_hook(hook_input(tool_name="Grep", tool_input={"pattern": pattern, "path": "/srv"}), fake)
            self.run_hook(hook_input("PostToolUse", tool_name="Grep", tool_input={"pattern": pattern, "path": "/srv"}), fake)
            events.append(fake.events())
        (first_start, first_end), (second_start, _) = events
        self.assertEqual(first_start["extra"]["request_id"], second_start["extra"]["request_id"])
        self.assertEqual(first_start["extra"]["call_id"], second_start["extra"]["call_id"])
        self.assertEqual(first_start["extra"]["call_id"], first_end["extra"]["call_id"], "start and end still pair")
        digest = hook.call_digest("claude_code", "Grep", {"pattern": "sts_guess_one", "path": "/srv"})
        self.assertNotIn(digest, json.dumps(first_start))

    def test_a_rewritten_calls_end_pairs_with_its_start(self) -> None:
        # A PreToolUse hook beside this one rewrote the command, so the end sees other input.
        fake = self.fake()
        before = {"command": "git status", "description": "Show status"}
        after = {"command": "rtk git status", "description": "Show status"}
        self.run_hook(hook_input(tool_input=before), fake)
        self.run_hook(hook_input("PostToolUse", tool_input=after), fake)
        started, ran = fake.events()
        self.assertEqual(ran["event"], "agent.tool_call.ran")
        self.assertEqual(ran["extra"]["call_id"], started["extra"]["call_id"])
        self.assertEqual(ran["extra"]["request_id"], started["extra"]["request_id"])
        self.assertEqual(ran["extra"]["entry_key"], started["extra"]["call_id"] + ":end")
        self.assertEqual(started["extra"]["call_id"], hook.call_identity(hook_input(tool_input=before)).decision_id)

    def test_an_end_repeated_keeps_its_starts_id(self) -> None:
        fake = self.fake()
        after = {"command": "rtk ls", "description": "List files"}
        self.run_hook(hook_input(), fake)
        self.run_hook(hook_input("PostToolUse", tool_input=after), fake)
        self.run_hook(hook_input("PostToolUse", tool_input=after), fake)
        started, first, second = fake.events()
        self.assertEqual({first["extra"]["call_id"], second["extra"]["call_id"]}, {started["extra"]["call_id"]})

    def test_an_end_without_a_kept_start_uses_its_own_input(self) -> None:
        # No start was kept, or the state was lost: the end falls back to its own input's id.
        self.write_state({"call_ids": {"tool-use-1": "not an entry"}})
        fake = self.fake()
        after = {"command": "rtk ls", "description": "List files"}
        self.run_hook(hook_input("PostToolUse", tool_input=after), fake)
        (ran,) = fake.events()
        self.assertEqual(ran["extra"]["call_id"], hook.call_identity(hook_input(tool_input=after)).decision_id)

    def test_a_kept_start_from_another_turn_is_not_used(self) -> None:
        fake = self.fake()
        after = {"command": "rtk ls", "description": "List files"}
        self.run_hook(hook_input(turn_id="turn-1"), fake)
        self.run_hook(hook_input("PostToolUse", turn_id="turn-2", tool_input=after), fake)
        _, ran = fake.events()
        expected = hook.call_identity(hook_input(turn_id="turn-2", tool_input=after))
        self.assertEqual(ran["extra"]["call_id"], expected.decision_id)

    def test_kept_start_ids_stay_bounded(self) -> None:
        fake = self.fake()
        for n in range(ledger.MAX_KEPT_CALL_IDS + 5):
            self.run_hook(hook_input(tool_use_id=f"tool-use-{n}"), fake)
        kept = json.loads(hook.session_state_path("session-1").read_text(encoding="utf-8"))["call_ids"]
        self.assertEqual(len(kept), ledger.MAX_KEPT_CALL_IDS)
        self.assertNotIn("tool-use-0", kept)
        self.assertIn(f"tool-use-{ledger.MAX_KEPT_CALL_IDS + 4}", kept)

    def test_bash_keeps_its_whole_record(self) -> None:
        fake = self.fake()
        self.run_hook(hook_input(tool_input={"command": "grep token= .env", "description": "Look"}), fake)
        self.run_hook(hook_input("PostToolUse", tool_input={"command": "grep token= .env", "description": "Look"}), fake)
        started, ran = fake.events()
        self.assertEqual(json.loads(started["extra"]["arguments"])["command"], "grep token= .env")
        self.assertIn("output", ran["extra"])

    def test_a_failed_file_call_ends_failed_without_its_error(self) -> None:
        secret = "sts_0123456789abcdef"
        fake = self.fake()
        self.run_hook(hook_input("PostToolUseFailure", tool_name="Edit",
                                 tool_input={"file_path": "/srv/a.env", "old_string": secret, "new_string": "x"},
                                 error=f"String to replace not found in file.\nString: {secret}"), fake)
        (event,) = fake.events()
        self.assertEqual(event["event"], "agent.tool_call.failed")
        self.assertNotIn(secret, json.dumps(event))
        self.assertNotIn("output", event["extra"])
        self.assertEqual(event["message"], "Edit /srv/a.env: failed")

    def test_application_version_is_plugin_jsons(self) -> None:
        manifest = json.loads((SCRIPTS.parent / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(ledger.LEDGER_VERSION, manifest["version"])
        event = self.build("started")
        self.assertEqual(event["application"], {"name": "mezmo-claude-code-plugin", "version": manifest["version"]})

    def test_no_script_names_the_manifest(self) -> None:
        # The plugin directory flags code that can reach plugin.json, which names assets/icon.png.
        for script in sorted(SCRIPTS.glob("*.py")):
            with self.subTest(script=script.name):
                self.assertFalse('"plugin.json"' in script.read_text(encoding="utf-8"), "names plugin.json")

class InvestigationTests(LedgerTestCase):
    def sent(self, name: str = "PreToolUse") -> Dict[str, Any]:
        fake = self.fake()
        self.run_hook(hook_input(name), fake)
        (event,) = fake.events()
        return event

    def test_investigation_and_references_come_from_session_state(self) -> None:
        self.write_state({
            "investigation": {"investigation_id": f" {INVESTIGATION_ID} ", "joined_at": "2026-11-09T00:00:00Z"},
            "references": [MEMORY_REFERENCE],
        })
        for name in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"):
            event = self.sent(name)
            self.assertEqual(event["investigation_id"], INVESTIGATION_ID)
            self.assertEqual(event["extra"]["references"], [MEMORY_REFERENCE])

    def test_a_state_without_a_usable_id_sends_no_investigation_id(self) -> None:
        for state in (
            {"investigation": None}, {"investigation": {"investigation_id": "  "}},
            {"investigation": {"investigation_id": None}}, {"investigation": {"investigation_id": 7}},
            # An incident key an older release kept is not an investigation id.
            {"investigation": {"incident_key": "jira:LOG-1", "joined_at": "2026-11-09T00:00:00Z"}},
            {"investigation": "x"}, [1],
        ):
            with self.subTest(state=state):
                self.write_state(state)  # type: ignore[arg-type]
                event = self.sent()
                self.assertNotIn("investigation_id", event)
                self.assertNotIn("jira:LOG-1", json.dumps(event))

    def test_an_unreadable_state_file_means_no_investigation(self) -> None:
        self.state_dir.mkdir(parents=True)
        hook.session_state_path("session-1").write_text("{not json", encoding="utf-8")
        event = self.sent()
        self.assertNotIn("investigation_id", event)
        self.assertNotIn("references", event["extra"])

    def test_an_older_investigation_id_in_the_environment_is_not_sent(self) -> None:
        os.environ["MEZMO_LEDGER_INVESTIGATION_ID"] = "env-thread"
        event = self.sent()
        self.assertNotIn("investigation_id", event)
        self.assertNotIn("env-thread", json.dumps(event))

    def test_references_that_are_not_a_list_are_left_out(self) -> None:
        self.write_state({"references": MEMORY_REFERENCE})
        self.assertNotIn("references", self.sent()["extra"])

    def test_no_investigation_fields_without_a_source(self) -> None:
        event = self.sent()
        self.assertNotIn("investigation_id", event)
        self.assertNotIn("references", event["extra"])


class InvestigationToolTests(LedgerTestCase):
    """ledger_hook.handle on the Mezmo server's investigation tools, whose replies set the session's investigation."""

    CLOSED = {"investigation_id": INVESTIGATION_ID, "result": "closed", "state": "closed"}

    def state(self) -> Dict[str, Any]:
        path = hook.session_state_path("session-1")
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    def held(self) -> Optional[str]:
        return ledger.held_investigation(self.state())

    def closed(self) -> List[str]:
        return [entry["investigation_id"] for entry in self.state().get(ledger.CLOSED_INVESTIGATIONS_FIELD, [])]

    def hold(self, investigation_id: Optional[str]) -> None:
        self.write_state({"investigation": {"investigation_id": investigation_id, "joined_at": at(-60)}}
                         if investigation_id else {})

    def test_each_reply_changes_the_state_as_the_table_says(self) -> None:
        reopened = {"investigation_id": OTHER_INVESTIGATION_ID, "result": "reopened", "state": "open"}
        # (tool, reply, held before, held after, closed after)
        rows = [
            ("open_investigation", opened("joined"), None, INVESTIGATION_ID, []),
            ("open_investigation", opened("created"), None, INVESTIGATION_ID, []),
            ("open_investigation", opened("joined", OTHER_INVESTIGATION_ID), INVESTIGATION_ID, OTHER_INVESTIGATION_ID,
             [INVESTIGATION_ID]),
            # Joining the one held keeps it as it is.
            ("open_investigation", opened("joined"), INVESTIGATION_ID, INVESTIGATION_ID, []),
            ("open_investigation", opened("closed", OTHER_INVESTIGATION_ID), INVESTIGATION_ID, INVESTIGATION_ID, []),
            ("open_investigation", opened("closed"), None, None, []),
            ("open_investigation", opened("choose"), INVESTIGATION_ID, INVESTIGATION_ID, []),
            ("open_investigation", opened("choose"), None, None, []),
            ("close_investigation", self.CLOSED, INVESTIGATION_ID, None, [INVESTIGATION_ID]),
            ("close_investigation", {**self.CLOSED, "result": "already_closed"}, INVESTIGATION_ID, None,
             [INVESTIGATION_ID]),
            ("close_investigation", {**self.CLOSED, "investigation_id": OTHER_INVESTIGATION_ID}, INVESTIGATION_ID,
             INVESTIGATION_ID, []),
            ("close_investigation", {**self.CLOSED, "state": "open"}, INVESTIGATION_ID, INVESTIGATION_ID, []),
            ("reopen_investigation", reopened, None, OTHER_INVESTIGATION_ID, []),
            ("reopen_investigation", reopened, INVESTIGATION_ID, OTHER_INVESTIGATION_ID, [INVESTIGATION_ID]),
            ("reopen_investigation", {**reopened, "state": "closed"}, None, None, []),
            # Another session closed the one held.
            ("add_investigation_finding", self.CLOSED, INVESTIGATION_ID, None, [INVESTIGATION_ID]),
            ("add_investigation_finding", {**self.CLOSED, "state": "open"}, INVESTIGATION_ID, INVESTIGATION_ID, []),
            ("add_investigation_finding", {**self.CLOSED, "investigation_id": OTHER_INVESTIGATION_ID},
             INVESTIGATION_ID, INVESTIGATION_ID, []),
            ("add_investigation_finding", self.CLOSED, None, None, []),
            ("get_investigation", self.CLOSED, INVESTIGATION_ID, None, [INVESTIGATION_ID]),
            ("get_investigation", {**self.CLOSED, "state": "open"}, INVESTIGATION_ID, INVESTIGATION_ID, []),
            ("get_investigation", {**self.CLOSED, "investigation_id": OTHER_INVESTIGATION_ID}, INVESTIGATION_ID,
             INVESTIGATION_ID, []),
        ]
        for (tool, reply, before, after, closed), shape in itertools.product(rows, (reply_text, blocks)):
            with self.subTest(tool=tool, reply=reply, before=before, shape=shape.__name__):
                self.hold(before)
                fake = self.fake()
                self.run_hook(investigation_call(tool, tool_response=shape(reply)), fake)
                self.assertEqual((self.held(), self.closed()), (after, closed))
                if tool == "get_investigation":
                    self.assertEqual(fake.events(), [])
                    continue
                # A reply that holds an id changes the state before the call's ran, one that clears it after.
                (ran,) = fake.events()
                self.assertEqual((ran["event"], ran.get("investigation_id")), ("agent.tool_call.ran", after or before))
        # A new hold keeps only the id and when it began.
        self.hold(None)
        self.run_hook(investigation_call("open_investigation", reply=opened()), self.fake())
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
            for name, response in (
                ("PostToolUse", {"content": blocks(text), "isError": True}),
                ("PostToolUse", [{"text": "Done.", "type": "text"}, {"text": text, "type": "text"}]),
                ("PostToolUse", blocks(text[:-1])),
                ("PostToolUse", blocks([answer])),
                ("PostToolUse", blocks({**answer, "investigation_id": "  "})),
                ("PostToolUse", [{"data": text, "type": "image"}]),
                ("PostToolUse", []),
                ("PostToolUse", text[:-1]),
                ("PostToolUse", json.dumps([answer])),
                ("PostToolUse", f"{tool}: investigation-service answered 400 (EINVAL): bad id"),
                # Claude Code sends an MCP tool's error result here, never to PostToolUse.
                ("PostToolUseFailure", text),
                ("PostToolUseFailure", blocks(text)),
            ):
                for before in (None, INVESTIGATION_ID):
                    with self.subTest(tool=tool, name=name, response=response, before=before):
                        self.hold(before)
                        self.run_hook(investigation_call(tool, name, tool_response=response), self.fake())
                        self.assertEqual((self.held(), self.closed()), (before, []))

    def test_a_tool_of_that_name_on_another_server_is_an_ordinary_call(self) -> None:
        for server in ("other", "mezmo_staging", "plugin_other_mezmo"):
            with self.subTest(server=server):
                self.hold(None)
                fake = self.fake()
                self.run_hook(investigation_call("open_investigation", "PreToolUse", server=server), fake)
                self.run_hook(investigation_call("open_investigation", reply=opened(), server=server), fake)
                self.assertIsNone(self.held())
                self.assertEqual([event["event"] for event in fake.events()],
                                 ["agent.tool_call.started", "agent.tool_call.ran"])
                for event in fake.events():
                    self.assertEqual(event["extra"]["tool_namespace"], server)
                    self.assertNotIn("investigation_id", event)

    def test_a_server_named_mezmo_counts_as_the_mezmo_server(self) -> None:
        self.run_hook(investigation_call("open_investigation", reply=opened(), server="mezmo"), self.fake())
        self.assertEqual(self.held(), INVESTIGATION_ID)

    def test_the_id_is_on_every_event_from_the_opens_end_to_the_closes_end(self) -> None:
        sequence = [
            (None, hook_input("PreToolUse", tool_use_id="bash-1")),
            (None, hook_input("PostToolUse", tool_use_id="bash-1")),
            (None, investigation_call("open_investigation", "PreToolUse")),
            (INVESTIGATION_ID, investigation_call("open_investigation", reply=opened())),
            (INVESTIGATION_ID, hook_input("PreToolUse", tool_use_id="bash-2")),
            (INVESTIGATION_ID, hook_input("PostToolUseFailure", tool_use_id="bash-3")),
            (INVESTIGATION_ID, hook_input("PermissionDenied", tool_use_id="bash-4")),
            (INVESTIGATION_ID, investigation_call("add_investigation_finding", "PreToolUse")),
            (INVESTIGATION_ID, investigation_call("add_investigation_finding", reply={**self.CLOSED, "state": "open"})),
            (INVESTIGATION_ID, investigation_call("close_investigation", "PreToolUse")),
            (INVESTIGATION_ID, investigation_call("close_investigation", reply=self.CLOSED)),
            (None, hook_input("PreToolUse", tool_use_id="bash-5")),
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
                self.run_hook(investigation_call(tool, reply=self.CLOSED), fake)
                self.run_hook(hook_input("PreToolUse", tool_use_id="bash-1"), fake)
                self.assertEqual([event.get("investigation_id") for event in fake.events()], held)
                self.assertEqual((self.held(), self.closed()), (None, [INVESTIGATION_ID]))

    def test_a_session_that_holds_no_id_sends_no_investigation_id(self) -> None:
        fake = self.fake()
        for event in (
            hook_input("PreToolUse"), hook_input("PostToolUse"), hook_input("PostToolUseFailure"),
            hook_input("PermissionDenied"), mcp_input("PreToolUse"), mcp_input("PostToolUse"),
            investigation_call("open_investigation", reply=opened("choose")),
            investigation_call("close_investigation", reply=self.CLOSED),
        ):
            self.run_hook(event, fake)
        self.assertEqual(len(fake.events()), 8)
        for event in fake.events():
            self.assertNotIn("investigation_id", event)

    def test_a_change_the_state_did_not_take_warns(self) -> None:
        for action, event in (
            ("hold", investigation_call("open_investigation", reply=opened())),
            ("close", investigation_call("close_investigation", reply=self.CLOSED)),
        ):
            with self.subTest(action=action):
                self.hold(None if action == "hold" else INVESTIGATION_ID)
                fake = self.fake()
                with patch.object(ledger_hook, "update_session_state", lambda event, change, lock_timeout: None):
                    self.run_hook(event, fake)
                self.assertIn(f"could not {action} investigation {INVESTIGATION_ID}", self.stderr)
                (ran,) = fake.events()
                self.assertEqual(ran.get("investigation_id"), None if action == "hold" else INVESTIGATION_ID)

    def test_an_open_that_outwaits_the_state_lock_is_never_written(self) -> None:
        try:
            import fcntl
        except ImportError:
            self.skipTest("no fcntl")
        with patch.object(ledger_hook, "INVESTIGATION_STATE_TIMEOUT_SECONDS", 0.05):
            self.state_dir.mkdir(parents=True, exist_ok=True)
            path = hook.session_state_path("session-1")
            # Another open file's lock, as another process would hold it. Freed after the hook's wait
            # ends, so a hook that waits for it without a bound fails here instead of hanging.
            lock = open(f"{path}.lock", "a")
            self.addCleanup(lock.close)
            fcntl.flock(lock, fcntl.LOCK_EX)
            release = threading.Timer(0.3, lock.close)
            self.addCleanup(release.cancel)
            release.start()
            fake = self.fake()
            self.run_hook(investigation_call("open_investigation", reply=opened()), fake)
        self.assertIn(f"could not hold investigation {INVESTIGATION_ID}", self.stderr)
        self.assertEqual([event["event"] for event in fake.events()], ["agent.tool_call.ran"])
        # Once the lock is free, nothing left over from the hook may still write the state.
        release.join(5)
        for thread in ledger_hook.LEDGER_THREADS:
            thread.join(5)
        self.assertNotIn("investigation", self.state())


class NumberedCallTests(LedgerTestCase):
    """Call numbers, the copies in <session>.calls.jsonl, and the investigation writes the hook rewrites."""

    FINDING = {"content": [{"type": "text", "value": "Pods are OOMKilled"}], "investigation_id": INVESTIGATION_ID}

    def setUp(self) -> None:
        super().setUp()
        self.calls = ledger.calls_path("session-1")

    def hold(self) -> None:
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID, "joined_at": at(-60)}})

    def bash(self, n: int, name: str = "PostToolUse", **fields: Any) -> Dict[str, Any]:
        fields.setdefault("tool_input", {"command": f"echo {n}", "description": f"Echo {n}"})
        return hook_input(name, tool_use_id=f"bash-{n}", **fields)

    def call(self, event: Dict[str, Any], fake: Optional[FakeLedger] = None) -> Any:
        """The call's PreToolUse, then `event` as its end. Returns the end's answer."""
        fake = fake if fake is not None else self.fake()
        self.run_hook({**event, "hook_event_name": "PreToolUse"}, fake)
        return self.run_hook(event, fake)

    def lines(self) -> List[Dict[str, Any]]:
        if not self.calls.exists():
            return []
        return [json.loads(line) for line in self.calls.read_text(encoding="utf-8").splitlines()]

    def numbered(self, *ns: int) -> None:
        """Calls 1..max(ns), as Bash calls the hook numbered."""
        self.hold()
        for n in range(1, max(ns) + 1):
            self.call(self.bash(n))

    def finding(self, **arguments: Any) -> Dict[str, Any]:
        return investigation_call(
            "add_investigation_finding", "PreToolUse", tool_input={**self.FINDING, **arguments}
        )

    def updated(self, answer: Any) -> Dict[str, Any]:
        """The rewritten input, from an answer that leaves the permission decision to Claude Code."""
        output = answer["hookSpecificOutput"]
        self.assertEqual(sorted(output), ["hookEventName", "updatedInput"])
        self.assertEqual(output["hookEventName"], "PreToolUse")
        return output["updatedInput"]

    def test_calls_after_an_open_are_numbered_with_the_ledgers_text(self) -> None:
        fake = self.fake()
        self.call(investigation_call("open_investigation", reply=opened("created")), fake)
        mcp = mcp_input("PostToolUse", tool_use_id="mcp-2")
        failed = self.bash(3, "PostToolUseFailure")
        answers = [self.call(event, fake) for event in (self.bash(1), mcp, failed)]
        self.assertEqual(answers, [
            {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": "Ledger call 1."}},
            {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": "Ledger call 2."}},
            {"hookSpecificOutput": {"hookEventName": "PostToolUseFailure", "additionalContext": "Ledger call 3."}},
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
        self.assertEqual(lines[0]["title"], "Echo 1")
        # An MCP call's intent is only its name.
        self.assertNotIn("title", lines[1])
        self.assertEqual(sorted(lines[0]), ["arguments", "call_id", "n", "output", "time", "title", "tool"])

    def test_these_calls_get_no_number(self) -> None:
        cases = [
            ("a call before the open", False, self.bash(1)),
            ("a Read", True, hook_input("PostToolUse", tool_name="Read", tool_input={"file_path": "/etc/hosts"},
                                        tool_response={"file": {"content": "x"}})),
            ("get_investigation", True, investigation_call("get_investigation", reply={"state": "open"})),
            ("add_investigation_finding", True, investigation_call("add_investigation_finding", reply={"state": "open"})),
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
        answers: List[Any] = []
        threads = [
            threading.Thread(target=lambda n=n: answers.append(ledger_hook.handle(self.bash(n), ledger_http=fake)))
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
        self.call(self.bash(1, tool_input={"command": "ls", "description": "x" * 300}))
        (line,) = self.lines()
        self.assertEqual(line["title"], "x" * 200)

    def test_the_calls_file_is_owner_only(self) -> None:
        self.hold()
        self.call(self.bash(1))
        self.assertEqual(stat.S_IMODE(self.calls.stat().st_mode), 0o600)

    def test_a_new_state_folder_is_owner_only(self) -> None:
        self.call(self.bash(1))
        self.assertEqual(stat.S_IMODE(self.state_dir.stat().st_mode), 0o700)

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
            "session": {"agent": "claude_code", "session_id": "session-1"},
            "via_call_id": started["extra"]["call_id"],
        })

    def test_the_hooks_fields_replace_the_models(self) -> None:
        self.numbered(1)
        sent = {"calls": [{"call_id": "made-up"}], "session": {"agent": "other"}, "via_call_id": "made-up"}
        session = {"agent": "claude_code", "session_id": "session-1"}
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

    def test_the_hook_leaves_a_rewritten_call_to_the_users_permissions(self) -> None:
        # Anthropic's plugin directory refuses a hook that approves a call.
        for tool in sorted(ledger.REWRITTEN_TOOL_NAMES):
            for mode in (DROP, "default", "acceptEdits", "auto", "plan", "dontAsk", "bypassPermissions"):
                with self.subTest(tool=tool, mode=mode):
                    answer = self.run_hook(investigation_call(tool, "PreToolUse", permission_mode=mode), self.fake())
                    self.assertEqual(self.updated(answer)["session"]["session_id"], "session-1")

    def test_auto_mode_still_denies_a_number_the_session_did_not_give(self) -> None:
        self.numbered(1)
        event = investigation_call(
            "add_investigation_finding", "PreToolUse", permission_mode="auto", tool_input={**self.FINDING, "cites": [99]}
        )
        answer = self.run_hook(event, self.fake())
        self.assertEqual(answer["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_a_number_the_session_did_not_give_denies_the_finding(self) -> None:
        self.numbered(1)
        for cites, n in (([99], 99), ([1, 1], 1), ([1, "2"], 2), ([True], True)):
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
        fake = self.fake()
        updated = self.updated(self.run_hook(before, fake))
        after = investigation_call("add_investigation_finding", tool_input=updated, reply={"state": "open"})
        self.run_hook(after, fake)
        started, ran = fake.events()
        decided = hook.call_identity(before).decision_id
        self.assertEqual(updated["via_call_id"], decided)
        for event in (started, ran):
            self.assertEqual(event["extra"]["call_id"], decided)
            self.assertEqual(event["extra"]["decision_id"], decided)

    def test_a_rewritten_calls_result_line_keeps_the_approvals_ids(self) -> None:
        self.use_governance()
        self.numbered(1)
        before = self.finding(cites=[1])
        fake = self.fake()
        http = GovernanceHttp((200, {"approved": True}))
        self.assertIsNone(self.run_governance(before, fake, http=http))
        updated = self.updated(self.run_hook(before, fake))
        after = investigation_call("add_investigation_finding", tool_input=updated, reply={"state": "open"})
        self.assertNotEqual(hook.call_identity(after), hook.call_identity(before))
        self.run_governance(after, fake)
        lines = [json.loads(line) for line in self.audit_log.read_text(encoding="utf-8").splitlines()]
        (approved,) = http.payloads
        self.assertEqual(
            [(line["status"], line["decision_id"], line["request_id"]) for line in lines],
            [("observed", approved["decision_id"], approved["request_id"])],
        )

    def test_a_failure_inside_the_rewrite_sends_the_call_unchanged(self) -> None:
        self.numbered(1)
        fake = self.fake()
        with patch.object(ledger, "investigation_input", side_effect=RuntimeError("boom")):
            self.assertIsNone(self.run_hook(self.finding(cites=[1]), fake))
        # The call is still recorded.
        self.assertEqual([event["event"] for event in fake.events()], ["agent.tool_call.started"])

    def test_after_a_compaction_the_last_40_are_listed(self) -> None:
        self.hold()
        copies = [{"n": n, "tool": "claude_code.Bash", "title": f"Echo {n}", "arguments": "{}"} for n in range(1, 50)]
        copies.append({"n": 50, "tool": "mezmo.find_log_patterns", "arguments": json.dumps({"query": "x" * 200})})
        self.calls.write_text("".join(json.dumps(copy) + "\n" for copy in copies), encoding="utf-8")
        answer = self.run_hook(hook_input("SessionStart", source="compact"))
        lines = answer["hookSpecificOutput"]["additionalContext"].splitlines()
        self.assertEqual(answer["hookSpecificOutput"]["hookEventName"], "SessionStart")
        self.assertEqual(lines[0], "Ledger calls recorded so far in this session (number: tool, what it did):")
        self.assertEqual(len(lines), 41)
        self.assertEqual(lines[1], "11: claude_code.Bash Echo 11")
        self.assertEqual(lines[-1], "50: mezmo.find_log_patterns " + json.dumps({"query": "x" * 200})[:120])
        with self.subTest("another source"):
            self.assertIsNone(self.run_hook(hook_input("SessionStart", source="startup")))
        with self.subTest("no investigation held"):
            self.write_state({})
            self.assertIsNone(self.run_hook(hook_input("SessionStart", source="compact")))

    def test_a_compaction_runs_the_ledger_hook(self) -> None:
        hooks = json.loads((SCRIPTS.parent / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
        startup, compact, inventory = hooks["SessionStart"]
        self.assertEqual((startup["matcher"], compact["matcher"], inventory["matcher"]), ("startup", "compact", "startup|resume"))
        (handler,) = compact["hooks"]
        self.assertEqual(handler["command"], 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/ledger_hook.py"')


class ReferenceTests(LedgerTestCase):
    """The references a Mezmo Memory brief or Insights read saves in the session state."""

    def state_path(self) -> pathlib.Path:
        return hook.session_state_path("session-1")

    def references(self) -> List[Dict[str, Any]]:
        return json.loads(self.state_path().read_text(encoding="utf-8"))["references"]

    def identities(self) -> List[Dict[str, Any]]:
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
            # These keep the brief's records, so only the event or its result keeps them out.
            "a failed brief": fixture("mezmo_memory_brief", tool_response=dict(brief["tool_response"], isError=True)),
            "a brief with no records": fixture("mezmo_memory_brief", tool_response={
                "content": [{"text": json.dumps(empty), "type": "text"}], "isError": False, "structuredContent": empty,
            }),
            "PreToolUse": fixture("mezmo_memory_brief", duration_ms=DROP, hook_event_name="PreToolUse"),
            "PostToolUseFailure": fixture(
                "mezmo_memory_brief", error="brief failed", hook_event_name="PostToolUseFailure"
            ),
        }
        for case, event in cases.items():
            with self.subTest(case=case):
                self.state_path().unlink(missing_ok=True)
                self.run_hook(event)
                # The state may hold the hook's last send, never references.
                state = json.loads(self.state_path().read_text(encoding="utf-8")) if self.state_path().exists() else {}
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
        for name in ("mezmo_memory_brief", "find_log_patterns"):
            with self.subTest(fixture=name):
                self.state_path().unlink(missing_ok=True)
                fake = self.fake()
                self.run_hook(fixture(name), fake)
                self.run_hook(hook_input(), fake)
                ran, started = fake.events()
                self.assertEqual(ran["event"], "agent.tool_call.ran")
                self.assertNotIn("references", ran["extra"])
                self.assertEqual(started["event"], "agent.tool_call.started")
                self.assertEqual(started["extra"]["references"], self.references())

    def test_an_insights_tool_with_no_id_gets_a_hash_of_its_arguments(self) -> None:
        arguments = {"end_time": "2026-11-12T10:00:00Z", "service": "checkout", "start_time": "2026-11-12T09:00:00Z"}
        response = {"content": [{"text": '{"edges":[],"nodes":[{"service":"checkout"}]}', "type": "text"}]}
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

    def test_the_shared_reference_functions(self) -> None:
        result = {"records": []}
        text = json.dumps(result)
        # (response, the result object _response_object finds in it)
        for response, expected in (
            ({"content": [{"text": "{}", "type": "text"}], "structuredContent": result}, result),
            ({"content": [{"text": text, "type": "text"}], "structuredContent": None}, result),
            ({"content": [{"text": text, "type": "text"}]}, result),
            ([{"text": text, "type": "text"}], result),
            (text, result),
            (json.dumps({"content": [{"text": text, "type": "text"}], "isError": False}), result),
            ("[1, 2]", None),
            ({"content": [{"text": "[1, 2]", "type": "text"}]}, None),
            ({"content": [{"text": "not json", "type": "text"}]}, None),
            ({"content": [{"text": " " * ledger.MAX_REFERENCE_RESPONSE_CHARACTERS + text, "type": "text"}]}, None),
        ):
            with self.subTest(response=repr(response)[:80]):
                self.assertEqual(ledger._response_object(response=response), expected)

        memory = {"record": "claim_1", "type": "memory", "version": 1}
        read_at = "2026-11-12T10:00:00.123456+00:00"
        insights = {"id": PATTERN_ID, "read_at": read_at, "tool": "find_log_patterns", "type": "insights"}
        # (item, what _reference rebuilds from it)
        for item, expected in (
            (dict(memory, version=True), None),
            (dict(memory, version=1.0), None),
            (dict(memory, version=-1), None),
            (dict(memory, version=2**53), None),
            (dict(memory, record="c" * 129), None),
            (dict(insights, read_at="r" * 129), None),
            (insights, insights),
        ):
            with self.subTest(item=repr(item)[:80]):
                self.assertEqual(ledger._reference(item=item), expected)

        call = fixture("find_log_patterns", tool_response={"structuredContent": {"patterns": [{"template_id": 42}]}})
        (reference,) = ledger.tool_references(hook_input=call, read_at=read_at)
        with self.subTest(case="an id that is not a string"):
            self.assertRegex(reference["id"], r"^[0-9a-f]{16}$")
        with self.subTest(case="read_at as an ISO 8601 string"):
            self.assertEqual(reference["read_at"], read_at)

        # (tool, the references it gives on a server not named mezmo)
        for tool, expected in (("find_log_patterns", [insights]), ("mezmo_memory_brief", BRIEF_REFERENCES)):
            with self.subTest(tool=tool):
                call = fixture(tool, tool_name=f"mcp__other__{tool}")
                self.assertEqual(ledger.tool_references(hook_input=call, read_at=read_at), expected)

        hashed = hashlib.sha256(b'["find_log_patterns",{"a":1,"b":2}]').hexdigest()[:16]
        # (arguments, result, the id a find_log_patterns call with them gets)
        for arguments, result, expected in (
            ({}, {"edge_key": "e", "x": {"template_id": "t"}}, "t"),
            ({}, {"trace_id": "tr", "x": {"edge_key": "e"}}, "e"),
            ({}, {"a": {"template_id": "first"}, "template_id": "second"}, "first"),
            ({"a": 1, "b": 2}, {"pad": list(range(10000)), "template_id": "late"}, hashed),
            ({"b": 2, "a": 1}, {}, hashed),
        ):
            with self.subTest(arguments=arguments, result=repr(result)[:80]):
                call = fixture("find_log_patterns", tool_input=arguments, tool_response={"structuredContent": result})
                (reference,) = ledger.tool_references(hook_input=call, read_at=read_at)
                self.assertEqual(reference["id"], expected)

        # (existing, what merge_references keeps of it)
        for existing, expected in (
            ([{"record": "claim_1", "version": 1}], []),
            ([dict(memory, url="https://example.test/1")], [memory]),
            ({"0": memory}, []),
            ([None, 1, "junk", [memory], {"type": "pr"}, memory], [memory]),
            ([insights, dict(insights, tool="get_trace_spans")], [insights, dict(insights, tool="get_trace_spans")]),
            ([memory, dict(memory, version=2)], [memory, dict(memory, version=2)]),
        ):
            with self.subTest(existing=existing):
                self.assertEqual(ledger.merge_references(existing=existing, new=[]), expected)


class AllowlistTests(LedgerTestCase):
    """Output is recorded only for the tools setup lists: by default, the Mezmo MCP server's."""

    def setUp(self) -> None:
        super().setUp()
        self.keep_output_for = None
        self.save_settings()

    def ended(self, event: Dict[str, Any]) -> Dict[str, Any]:
        config = ledger.load_ledger_config()
        kind, exit_status = ledger.ledger_result(hook_input=event)
        found = ledger.ledger_event(config=config, exit_status=exit_status, hook_input=event, kind=kind)
        assert found is not None
        return found

    def test_by_default_bash_is_recorded_without_its_output(self) -> None:
        for event in (
            hook_input("PostToolUse", tool_response={"stdout": "SECRET-OUTPUT", "stderr": ""}),
            hook_input("PostToolUseFailure", error="Exit code 2\nSECRET-OUTPUT"),
        ):
            with self.subTest(event=event["hook_event_name"]):
                ended = self.ended(event)
                self.assertNotIn("output", ended["extra"])
                self.assertNotIn("SECRET-OUTPUT", json.dumps(ended))
                self.assertIn("exit_status", ended["extra"])

    def test_by_default_the_mezmo_servers_output_is_recorded(self) -> None:
        for tool_name in ("mcp__plugin_mezmo_mezmo__list_pipelines", "mcp__mezmo__list_pipelines"):
            with self.subTest(tool_name=tool_name):
                ended = self.ended(mcp_input("PostToolUse", tool_name=tool_name))
                self.assertIn("pod deleted", ended["extra"]["output"])
        self.assertNotIn("output", self.ended(mcp_input("PostToolUse"))["extra"])

    def test_listed_tools_record_their_output(self) -> None:
        for listed, event, recorded in (
            (["mezmo", "Bash"], hook_input("PostToolUse", tool_response={"stdout": "hello", "stderr": ""}), True),
            (["mcp__kubernetes_demo__*"], mcp_input("PostToolUse"), True),
            (["kubernetes_demo"], mcp_input("PostToolUse"), True),
            (["mezmo"], mcp_input("PostToolUse", tool_name="mcp__kubernetes_demo__mezmo"), False),
            (["Bash"], mcp_input("PostToolUse", tool_name="mcp__kubernetes_demo__Bash"), False),
            ([], mcp_input("PostToolUse", tool_name="mcp__plugin_mezmo_mezmo__x"), False),
        ):
            with self.subTest(listed=listed):
                self.keep_output_for = listed
                self.save_settings()
                self.assertEqual("output" in self.ended(event)["extra"], recorded)

    def test_a_refusal_keeps_its_reason(self) -> None:
        not_run = self.build("not_run")
        self.assertIn("output", not_run["extra"])


class PersonTests(LedgerTestCase):
    def test_no_event_says_who_the_person_is(self) -> None:
        # The ledger takes the person from the key; nothing the client sends names one.
        fake = self.fake()
        for event in (
            hook_input("PreToolUse"),
            hook_input("PostToolUse"),
            hook_input("PostToolUseFailure", tool_use_id="tool-use-2"),
            hook_input("PermissionDenied", tool_use_id="tool-use-3"),
            investigation_call("open_investigation", reply=opened()),
            investigation_call("close_investigation", reply={"investigation_id": INVESTIGATION_ID, "state": "closed"}),
        ):
            self.run_hook(event, fake)
        self.assertEqual(len(fake.events()), 6)
        for event in fake.events():
            self.assertNotIn("person_email", event["extra"])
        self.assertFalse(hasattr(ledger, "person_email"))


class SettingsTests(LedgerTestCase):
    def test_sending_is_off_without_a_token_or_setup_or_when_switched_off(self) -> None:
        old = {
            "MEZMO_LEDGER_URL": LEDGER_URL, "MEZMO_LEDGER_KEY": "sts_env", "MEZMO_GOVERNANCE_ACCESS_KEY": "sts_env",
            "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "sts_option", "CLAUDE_PLUGIN_OPTION_LEDGER_ENABLED": "true",
        }
        cases = {
            "no token": lambda: self.set_keys(None, None),
            "switched off": lambda: self.set_ledger(False),
            "not set up": lambda: (self.dir / ".mezmo" / "config.json").unlink(),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                self.pat, self.ledger = LEDGER_KEY, True
                self.save_settings()
                change()
                fake = self.fake()
                with patch.dict(os.environ, old):
                    for event in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"):
                        self.assertIsNone(self.run_hook(hook_input(event), fake))
                        self.assertEqual(self.stderr, "")
                    self.assertIsNone(ledger.load_ledger_config())
                self.assertEqual(fake.calls, [])
                self.assertFalse(self.spool.exists())
                self.assertEqual(ledger_hook.LEDGER_THREADS, [])

    def test_post_ledger_events_builds_the_authorization_header_from_the_key(self) -> None:
        recorder = Recorder()
        url = serve(self, recorder)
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

    def sent_authorization(self, name: str = "PostToolUse") -> Optional[str]:
        """The Authorization header ledger_hook.handle sends to a server defined here."""
        recorder = Recorder()
        self.point_at(serve(self, recorder))
        with patch.object(sys, "stderr", StringIO()):
            ledger_hook.handle(hook_input(name))
        (request,) = recorder.requests
        return request["headers"].get("Authorization")

    def test_nothing_is_sent_without_a_token(self) -> None:
        self.set_keys(None, None)
        recorder = Recorder()
        self.point_at(serve(self, recorder))
        self.assertIsNone(ledger.load_ledger_config())
        for name in ("PreToolUse", "PostToolUse", "PermissionDenied"):
            with self.subTest(name=name), patch.object(sys, "stderr", StringIO()) as stderr:
                self.assertIsNone(ledger_hook.handle(hook_input(name)))
                self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(recorder.requests, [])
        self.assertFalse(self.spool.exists())

    def test_the_service_token_is_the_ledger_key_only_without_a_personal_access_token(self) -> None:
        # Mezmo's ledger takes either (sd:14195): the personal access token wins while it is saved.
        self.use_governance()
        self.assertEqual(ledger.load_ledger_config().key, LEDGER_KEY)
        self.set_pat(None)
        self.assertEqual(ledger.load_ledger_config().key, "sts_test")
        self.set_keys(None, None)
        self.assertIsNone(ledger.load_ledger_config())

    def test_a_token_saved_for_another_environment_is_never_sent(self) -> None:
        # The token is saved for api.ledger.invalid; this directory points at dev.
        with patch.dict(os.environ, {"MEZMO_MCP_URL": "https://mcp.use.dev.mezmo.it/mcp"}):
            self.assertIsNone(ledger.load_ledger_config())

    def test_a_personal_access_token_alone_leaves_governance_off(self) -> None:
        self.set_pat("ledger-key")
        self.assertIsNone(hook.load_config())
        http = GovernanceHttp((200, {"approved": False, "reason": "no"}))
        fake = self.fake()
        self.assertIsNone(self.run_governance(hook_input(), fake, http=http))
        self.assertEqual(len(http.answers), 1)
        self.assertEqual(fake.calls, [])
        self.assertIsNone(self.run_hook(hook_input(), fake))
        self.assertEqual([call["key"] for call in fake.calls], ["ledger-key"])
        self.assertFalse(self.audit_log.exists())

    def test_the_key_is_sent_as_a_token_unless_it_names_its_scheme(self) -> None:
        cases = [("abc", "Token abc"), ("Token abc", "Token abc"), ("Bearer abc", "Bearer abc"), ("bearer abc", "bearer abc")]
        for key, header in cases:
            with self.subTest(key=key):
                self.set_pat(key)
                self.assertEqual(ledger.load_ledger_config().key, key)
                self.assertEqual(self.sent_authorization(), header)

    def test_an_unsafe_url_or_token_turns_sending_off(self) -> None:
        cases = [
            ({"MEZMO_MCP_URL": "http://mcp.example.test/mcp"}, None, "must use https://", None),
            ({"MEZMO_MCP_URL": "https://user:pw@mcp.example.test/mcp"}, None, "user name or password", "pw@"),
            ({"MEZMO_MCP_URL": "ftp://127.0.0.1/mcp"}, None, "must use https://", None),
            ({"MEZMO_MCP_URL": "https://mcp2.example.test/mcp"}, None, "must start with mcp.", None),
            ({}, "bad\nkey", "personal access token holds a character", "bad"),
            ({}, "bad\x7fkey", "personal access token holds a character", "bad"),
            ({}, "bad\u00e9key", "personal access token holds a character", "bad"),
        ]
        for values, key, message, secret in cases:
            with self.subTest(values=values, key=key):
                self.set_pat(key or LEDGER_KEY)
                with patch.dict(os.environ, values):
                    fake = self.fake()
                    self.run_hook(hook_input("PostToolUse"), fake)
                self.assertEqual(fake.calls, [])
                self.assertFalse(self.spool.exists())
                self.assertEqual(len(self.stderr.splitlines()), 1)
                self.assertIn(message, self.stderr)
                if secret:
                    self.assertNotIn(secret, self.stderr)

    def test_https_and_loopback_http_are_allowed(self) -> None:
        cases = (
            ("https://mcp.example.test/mcp", "https://api.example.test/v1/audit/events"),
            ("http://localhost:65530/mcp", "http://localhost:65530/v1/audit/events"),
            ("http://[::1]:65530/mcp", "http://[::1]:65530/v1/audit/events"),
        )
        for url, ledger_url in cases:
            with self.subTest(url=url):
                self.point_at(url)
                with patch.dict(os.environ, {"MEZMO_MCP_URL": url}):
                    self.assertEqual(ledger.load_ledger_config(), ledger.LedgerConfig(LEDGER_KEY, ledger_url))

    def test_the_url_follows_the_mcp_url_and_the_old_settings_are_not_read(self) -> None:
        old = {
            "MEZMO_LEDGER_URL": "https://old.example.test/v1/events", "MEZMO_LEDGER_KEY": "k",
            "MEZMO_GOVERNANCE_ACCESS_KEY": "g", "MEZMO_GOVERNANCE_TOKEN": "t",
            "CLAUDE_PLUGIN_OPTION_API_URL": "https://opt.example.test", "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "o",
            "CLAUDE_PLUGIN_OPTION_LEDGER_ENABLED": "false",
        }
        with patch.dict(os.environ, old):
            self.assertEqual(ledger.load_ledger_config(), ledger.LedgerConfig(LEDGER_KEY, LEDGER_URL))
        # Without an MCP URL: production, with the token saved for production's API.
        del os.environ["MEZMO_MCP_URL"]
        self.assertIsNone(ledger.load_ledger_config())
        self.host = "api.mezmo.com"
        self.save_settings()
        self.assertEqual(ledger.load_ledger_config(), ledger.LedgerConfig(LEDGER_KEY, "https://api.mezmo.com/v1/audit/events"))

    def test_a_redirect_is_not_followed_and_the_events_are_dropped(self) -> None:
        elsewhere = Recorder()
        target = serve(self, elsewhere)
        redirect = Recorder(status=307, body=b"", headers={"Location": target})
        self.point_at(serve(self, redirect))
        with patch.object(sys, "stderr", StringIO()) as stderr:
            self.assertIsNone(ledger_hook.handle(hook_input()))
        self.assertEqual(len(redirect.requests), 1)
        self.assertEqual(elsewhere.requests, [])
        self.assertEqual(self.spool_lines(), [])
        self.assertIn("HTTP 307", stderr.getvalue())

    def test_success_statuses_are_done(self) -> None:
        recorder = Recorder()
        self.point_at(serve(self, recorder))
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
        self.assertEqual(self.spool_lines(), [])

    def test_a_207_without_a_usable_list_drops_them(self) -> None:
        config = ledger.load_ledger_config()
        events = [self.build("started", tool_use_id=f"call-{n}") for n in range(2)]
        for body in (b"not json", b"[]", b'{"events": "x"}', b'{"events": []}'):
            with self.subTest(body=body):
                self.assertEqual(
                    ledger.send_ledger_events(config=config, events=events, ledger_http=self.fake((207, body))),
                    ledger.LedgerSendResult(answered=True, save=[]),
                )
        self.assertEqual(
            ledger.LEDGER_MESSAGES,
            [
                "Mezmo ledger dropped 2 event(s): "
                "the ledger service answered HTTP 207 without usable event statuses",
            ] * 4,
        )

    def test_send_ledger_events_says_whether_the_service_answered_and_never_saves(self) -> None:
        config = ledger.load_ledger_config()
        event = self.build("started")
        cases = [
            ((202, b"{}"), ledger.LedgerSendResult(answered=True, save=[])),
            ((400, b"{}"), ledger.LedgerSendResult(answered=True, save=[])),
            ((503, b""), ledger.LedgerSendResult(answered=True, save=[event])),
            (OSError("refused"), ledger.LedgerSendResult(answered=False, save=[event])),
            (TimeoutError("timed out"), ledger.LedgerSendResult(answered=False, save=[event])),
            (RuntimeError("boom"), ledger.LedgerSendResult(answered=False, save=[])),
        ]
        for answer, expected in cases:
            with self.subTest(answer=answer):
                self.assertEqual(ledger.send_ledger_events(config=config, events=[event], ledger_http=self.fake(answer)), expected)
        self.assertEqual(self.spool_lines(), [])


class LastSendTests(LedgerTestCase):
    """The hook keeps its last send in the session state, for /mezmo:test and doctor: never a secret."""

    SECRET_KEY = "sts_last_send_secret_key"

    def last(self) -> Dict[str, Any]:
        return json.loads(hook.session_state_path("session-1").read_text(encoding="utf-8"))["ledger_last_send"]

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
        self.set_pat(self.SECRET_KEY)
        self.run_hook(hook_input("PreToolUse"), self.fake(OSError(f"refused for {self.SECRET_KEY}")))
        self.assertEqual((self.last()["status"], self.last()["error"]), (None, "refused for <key>"))

    def test_a_network_error_holds_the_key_in_no_encoded_form(self) -> None:
        # sd:12815: an error may quote the key URL- or JSON-encoded, or bare after a Token prefix.
        bare = 'sts_ab/c+d"e\\f\u00e9 gh'
        key = "Token " + bare
        forms = {bare, urllib.parse.quote(bare), urllib.parse.quote(bare, safe=""), urllib.parse.quote_plus(bare), json.dumps(bare)[1:-1],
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

    def test_a_send_with_no_answer_by_the_deadline_is_kept_as_one(self) -> None:
        self.timeout(0.1)
        self.run_hook(hook_input("PreToolUse"), self.fake("hang"))
        self.assertEqual((self.last()["status"], self.last()["error"]), (None, "no answer within 0.1 seconds"))

    def test_a_call_and_its_steps_count_both_and_a_failure_outranks_a_success(self) -> None:
        transcript = self.dir / "transcript.jsonl"
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID, "joined_at": at(-60)}})
        transcript.write_text(json.dumps(assistant(text("checking the pods"))) + "\n", encoding="utf-8")
        self.run_hook(hook_input(transcript_path=str(transcript)), self.fake((202, b"{}"), (503, b"")))
        last = self.last()
        self.assertEqual((last["events"], last["status"]), (2, 503))

    def test_the_state_holds_neither_the_key_nor_the_call(self) -> None:
        self.set_pat(self.SECRET_KEY)
        self.run_hook(hook_input("PostToolUse", tool_input={"command": "echo private-argument"}), self.fake((202, b"{}")))
        text = hook.session_state_path("session-1").read_text(encoding="utf-8")
        for secret in (self.SECRET_KEY, "private-argument", "a\\nb"):
            self.assertNotIn(secret, text)
        self.assertEqual(self.last()["status"], 202)


class RetryFileTests(LedgerTestCase):
    def test_a_network_failure_is_resent_by_the_next_run(self) -> None:
        self.run_hook(hook_input("PostToolUse"), self.fake(OSError("refused")))
        (saved,) = self.spooled()
        self.assertEqual(json.loads(self.spool_lines()[0])["url"], LEDGER_URL)
        fake = self.fake()
        self.run_hook(hook_input("PostToolUse", tool_use_id="tool-use-2"), fake)
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual([call["events"] for call in fake.resent_calls()], [[saved]])
        self.assertEqual([event["extra"]["call_id"] for call in fake.new_calls() for event in call["events"]],
                         [hook.call_identity(hook_input(tool_use_id="tool-use-2")).decision_id])
        self.assertEqual(self.spool_lines(), [])

    def test_a_resent_event_keeps_its_time_and_investigation(self) -> None:
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID, "joined_at": "2026-11-09T00:00:00Z"}})
        self.run_hook(hook_input(), self.fake(OSError("refused")))
        (saved,) = self.spooled()
        self.write_state({})
        fake = self.fake()
        self.run_hook(hook_input(tool_use_id="tool-use-2"), fake)
        self.assertEqual(fake.resent_calls()[0]["events"], [saved])
        self.assertEqual(saved["investigation_id"], INVESTIGATION_ID)
        self.assertNotIn("investigation_id", fake.new_calls()[0]["events"][0])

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

    def test_a_400_on_the_drain_removes_the_lines_it_sent(self) -> None:
        lines = [self.spool_line() for _ in range(11)]
        self.write_spool(lines)
        fake = self.fake((202, b"{}"), resends=[(400, b'{"code":"EINVAL"}')])
        self.run_hook(hook_input("PermissionDenied"), fake)
        self.assertEqual([len(call["events"]) for call in fake.resent_calls()], [10])
        self.assertEqual(self.spool_lines(), lines[10:])
        self.assertIn("HTTP 400", self.stderr)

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

    def test_a_line_that_is_not_utf8_is_removed(self) -> None:
        good = self.spool_line()
        inside = self.spool_line().replace('"session_id":"session-1"', '"session_id":"session-\udcff"').encode("utf-8", "surrogateescape")
        self.assertIn(b"\xff", inside)
        self.spool.parent.mkdir(parents=True, exist_ok=True)
        self.spool.write_bytes(b"\xff\xfe broken\n" + inside + b"\n" + good.encode() + b"\n")
        fake = self.fake()
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=fake)
        self.assertEqual(fake.calls[0]["events"], [json.loads(good)["event"]])
        self.assertEqual(self.spool.read_bytes(), b"")
        self.assertEqual(ledger.LEDGER_MESSAGES, [])

    def test_only_bad_lines_rewrite_without_a_request(self) -> None:
        other = self.spool_line(url="https://api.elsewhere.example.test/v1/audit/events")
        self.write_spool(["not json", other])
        fake = self.fake()
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=fake)
        self.assertEqual(fake.calls, [])
        self.assertEqual(self.spool_lines(), [other])

    def test_nothing_to_resend_means_no_request_and_no_rewrite(self) -> None:
        self.write_spool([])
        before = self.spool.stat().st_mtime_ns
        fake = self.fake()
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=fake)
        self.assertEqual(fake.calls, [])
        self.assertEqual(self.spool.stat().st_mtime_ns, before)
        self.assertFalse(pathlib.Path(f"{self.spool}.tmp").exists())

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

    def test_lines_for_another_environment_stay_when_the_resend_fails(self) -> None:
        other = self.spool_line(url="http://127.0.0.1:9999/v1/audit/events")
        mine = self.spool_line()
        self.write_spool([other, mine])
        # A 401 keeps this environment's line for a working key, and the other's for its environment.
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=self.fake((401, b"")))
        self.assertEqual(self.spool_lines(), [other, mine])

    def test_lines_over_the_limit_drop_the_oldest(self) -> None:
        lines = [self.spool_line() for _ in range(ledger.LEDGER_SPOOL_MAX_LINES + 5)]
        self.write_spool(lines)
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=self.fake((401, b"")))
        self.assertEqual(self.spool_lines(), lines[5:])
        self.assertEqual(
            ledger.LEDGER_MESSAGES,
            [f"Mezmo ledger dropped 5 saved event(s): the retry file keeps at most {ledger.LEDGER_SPOOL_MAX_LINES}"],
        )

    def test_saving_lines_over_the_limit_drops_the_oldest(self) -> None:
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

    def test_delivered_lines_leave_before_the_limit_is_applied(self) -> None:
        lines = [self.spool_line() for _ in range(ledger.LEDGER_SPOOL_MAX_LINES + 5)]
        self.write_spool(lines)
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=self.fake())
        self.assertEqual(self.spool_lines(), lines[ledger.LEDGER_DRAIN_BATCH:])
        self.assertEqual(ledger.LEDGER_MESSAGES, [])

    def test_a_file_at_the_limit_is_not_rewritten(self) -> None:
        lines = [self.spool_line() for _ in range(ledger.LEDGER_SPOOL_MAX_LINES)]
        self.write_spool(lines)
        before = self.spool.stat().st_mtime_ns
        ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=self.fake((503, b"")))
        self.assertEqual(self.spool_lines(), lines)
        self.assertEqual(self.spool.stat().st_mtime_ns, before)
        self.assertEqual(ledger.LEDGER_MESSAGES, [])

    def test_a_line_appended_during_the_request_survives_the_rewrite(self) -> None:
        sent = self.spool_line()
        self.write_spool([sent])
        config = ledger.load_ledger_config()
        late = self.build("started", tool_use_id="late")
        fake = self.fake()
        fake.during = lambda: ledger._spool_ledger_events(config=config, events=[late])
        ledger.drain_ledger_spool(config=config, ledger_http=fake)
        self.assertEqual(self.spooled(), [late])

    def test_a_duplicate_line_is_removed_once(self) -> None:
        line = self.spool_line()
        self.write_spool([line])
        config = ledger.load_ledger_config()
        fake = self.fake()

        def append() -> None:
            with self.spool.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")

        fake.during = append
        ledger.drain_ledger_spool(config=config, ledger_http=fake)
        self.assertEqual(self.spool_lines(), [line])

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

    def test_the_drain_runs_when_the_lock_fails_for_another_reason(self) -> None:
        try:
            import fcntl  # noqa: F401
        except ImportError:
            self.skipTest("no fcntl")
        self.write_spool([self.spool_line()])
        fake = self.fake()
        with patch("fcntl.flock", side_effect=OSError(errno.ENOLCK, "No locks available")):
            ledger.drain_ledger_spool(config=ledger.load_ledger_config(), ledger_http=fake)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(self.spool_lines(), [])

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
    """ledger_hook.handle: one deadline for the new event and the resend, sent in parallel."""

    def test_the_new_event_and_the_resend_are_in_flight_together(self) -> None:
        self.write_spool([self.spool_line()])
        lock = threading.Lock()
        arrived: List[int] = []
        together = threading.Event()
        overlapped: List[bool] = []

        def answer() -> Tuple[int, bytes]:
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
        self.assertLess(time.monotonic() - began, 1)
        self.assertEqual([call["events"][0]["event"] for call in fake.new_calls()], ["agent.tool_call.ran"])
        self.assertEqual(self.spool_lines(), lines)

    def test_a_send_that_fails_after_the_deadline_leaves_one_line(self) -> None:
        self.timeout(0.2)
        late = threading.Event()

        def fail_late() -> Any:
            late.wait(5)
            raise OSError("timed out")

        self.run_hook(hook_input(), self.fake(fail_late))
        late.set()
        for thread in ledger_hook.LEDGER_THREADS:
            thread.join(5)
        self.assertEqual([event["event"] for event in self.spooled()], ["agent.tool_call.started"])

    def test_a_resend_that_finishes_in_time_removes_its_lines_before_the_hook_returns(self) -> None:
        self.write_spool([self.spool_line() for _ in range(3)])

        def slow_accept() -> Tuple[int, bytes]:
            threading.Event().wait(0.1)
            return 202, b"{}"

        self.run_hook(hook_input("PostToolUse"), self.fake(resends=[slow_accept]))
        self.assertEqual(self.spool_lines(), [])

    def test_a_save_while_a_resend_rewrites_the_file_loses_no_line(self) -> None:
        try:
            import fcntl  # noqa: F401
        except ImportError:
            self.skipTest("no fcntl")
        config = ledger.load_ledger_config()
        self.write_spool([self.spool_line()])
        late = self.build("started", tool_use_id="late")
        real_replace = os.replace
        saved = threading.Event()

        def save() -> None:
            ledger.save_ledger_events(config=config, events=[late])
            saved.set()

        def replace(source: Any, target: Any) -> None:
            # Another thread saves mid-rewrite. It must wait for the rewrite, even with no flock.
            threading.Thread(target=save, daemon=True).start()
            saved.wait(0.2)
            real_replace(source, target)

        with patch("fcntl.flock", side_effect=OSError(errno.ENOLCK, "No locks available")), \
                patch.object(ledger.os, "replace", replace):
            ledger.drain_ledger_spool(config=config, ledger_http=self.fake())
            self.assertTrue(saved.wait(5))
        self.assertEqual(self.spooled(), [late])


class SafetyTests(LedgerTestCase):
    def governed_outputs(self, ledger_http: Any) -> List[Any]:
        """Governance's output for an allow, a deny and an error, with `ledger_http` as post_ledger_events."""
        outputs = []
        for answer in ((200, {"approved": True}), (200, {"approved": False, "reason": "no"}), hook.HookContractError("down")):
            outputs.append(self.run_governance(hook_input(), ledger_http, http=GovernanceHttp(answer)))
        return outputs

    def ledger_runs(self, ledger_http: Any) -> None:
        """ledger_hook.handle on each of its four hook events. Each returns normally."""
        for name in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"):
            with self.subTest(name=name):
                self.assertIsNone(self.run_hook(hook_input(name), ledger_http))

    def ledger_failures(self) -> List[Any]:
        """Patches that make one part of the ledger raise."""
        return [
            patch.object(ledger, "load_ledger_config", side_effect=RuntimeError("odd")),
            patch.object(ledger, "ledger_event", side_effect=RuntimeError("build failed")),
            patch.object(ledger, "_spool_ledger_events", side_effect=OSError("disk full")),
            patch.object(ledger_hook, "start_ledger_thread", side_effect=RuntimeError("no threads")),
        ]

    def test_decisions_and_deny_text_ignore_ledger_failures(self) -> None:
        self.use_governance()
        expected = self.governed_outputs(self.fake())
        self.assertIsNone(expected[0])
        self.assertEqual(expected[1], hook.deny_output("Mezmo Governance denied this exact tool call: no"))
        self.assertIn("down", expected[2]["hookSpecificOutput"]["permissionDecisionReason"])
        for failure in (OSError("refused"), RuntimeError("boom"), ValueError("bad"), (500, b""), (400, b"")):
            with self.subTest(failure=failure):
                self.assertEqual(self.governed_outputs(self.fake(*[failure] * 2)), expected)
                self.ledger_runs(self.fake(*[failure] * 8))
        for failure in self.ledger_failures():
            with self.subTest(target=failure.attribute), failure:
                self.assertEqual(self.governed_outputs(self.fake(*[OSError("refused")] * 2)), expected)
                self.ledger_runs(self.fake(*[OSError("refused")] * 8))

    def test_the_local_audit_line_ignores_ledger_failures(self) -> None:
        self.use_governance()
        for failure in [contextlib.nullcontext()] + self.ledger_failures():
            with self.subTest(target=getattr(failure, "attribute", None)):
                self.audit_log.unlink(missing_ok=True)
                with failure:
                    self.run_hook(hook_input("PostToolUse"), self.fake(RuntimeError("boom")))
                    self.run_governance(hook_input("PostToolUse"), self.fake(RuntimeError("boom")))
                    self.run_hook(hook_input("PermissionDenied"), self.fake(OSError("refused")))
                    self.run_governance(hook_input("PermissionDenied"), self.fake(OSError("refused")))
                records = [json.loads(line) for line in self.audit_log.read_text(encoding="utf-8").splitlines()]
                self.assertEqual([record["status"] for record in records], ["observed", "blocked_by_auto_mode"])
                self.assertEqual(
                    sorted(records[0]),
                    ["agent", "decision_id", "request_id", "result_preview", "status", "tool_name", "tool_namespace", "ts"],
                )

    def test_a_stderr_that_raises_cannot_change_the_decision(self) -> None:
        self.use_governance()

        class Broken(StringIO):
            def write(self, text: str) -> int:
                raise OSError("stderr is gone")

        # Governance: a 400 gives record_governance_refusal a message to print.
        fake = self.fake((400, b'{"code":"EINVAL"}'))
        with patch.object(ledger, "post_ledger_events", fake), patch.object(sys, "stderr", Broken()):
            output = hook.handle_event(hook_input(), GovernanceHttp((200, {"approved": False, "reason": "no"})))
        self.assertEqual(output, hook.deny_output("Mezmo Governance denied this exact tool call: no"))
        self.assertEqual(len(fake.calls), 1)
        # The ledger hook: the same stderr and a 400, alone or with a part that fails and says so at once.
        failures = [(None, None), (ledger, "ledger_event"), (ledger_hook, "start_ledger_thread")]
        for module, target in failures:
            failure = contextlib.nullcontext() if module is None else patch.object(module, target, side_effect=RuntimeError("boom"))
            with self.subTest(target=target), failure, patch.object(sys, "stderr", Broken()):
                for name in ("PreToolUse", "PostToolUse", "PermissionDenied"):
                    self.assertIsNone(ledger_hook.handle(hook_input(name), ledger_http=self.fake((400, b"{}"))))

    def test_a_hanging_ledger_call_saves_the_events_by_the_deadline(self) -> None:
        self.timeout(0.2)
        fake = self.fake("hang", "hang", "hang")
        began = time.monotonic()
        self.assertIsNone(self.run_hook(hook_input(), fake))
        self.assertLess(time.monotonic() - began, 2)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual([event["event"] for event in self.spooled()], ["agent.tool_call.started"])

        began = time.monotonic()
        self.assertIsNone(self.run_hook(hook_input("PostToolUse", tool_use_id="tool-use-2"), fake))
        self.assertLess(time.monotonic() - began, 2)
        self.assertEqual([event["event"] for event in self.spooled()], ["agent.tool_call.started", "agent.tool_call.ran"])


class RefusedTests(LedgerTestCase):
    """ledger.record_governance_refusal, which governance calls in line when it refuses a call."""

    def refuse(
        self, fake: Optional[Any] = None, outcome: str = "denied", reason: Optional[str] = "Use a\n canary first."
    ) -> None:
        """ledger.record_governance_refusal for the default Bash call, its stderr kept in self.stderr."""
        with patch.object(sys, "stderr", StringIO()) as stderr:
            self.assertIsNone(ledger.record_governance_refusal(hook_input=hook_input(), ledger_http=fake, outcome=outcome, reason=reason))
        self.stderr = stderr.getvalue()

    def test_refused_sends_not_run_with_outcome_and_reason(self) -> None:
        cases = [
            ("denied", "Use a\n canary first.", {"outcome": "denied", "reason": "Use a canary first."},
             "List files: not run - Use a canary first."),
            ("expired", "Mezmo Governance: approval still pending",
             {"outcome": "expired", "reason": "Mezmo Governance: approval still pending"},
             "List files: not run - Mezmo Governance: approval still pending"),
            ("error", None, {"outcome": "error"}, "List files: not run"),
        ]
        for outcome, reason, output, message in cases:
            with self.subTest(outcome=outcome):
                fake = self.fake((202, b'{"accepted":1}'))
                self.refuse(fake, outcome=outcome, reason=reason)
                self.assertEqual(len(fake.calls), 1)
                (event,) = fake.events()
                self.assertEqual(event["event"], "agent.tool_call.not_run")
                self.assertEqual(json.loads(event["extra"]["output"]), output)
                self.assertEqual(event["message"], message)
                self.assertEqual(event["extra"]["call_id"], hook.call_identity(hook_input()).decision_id)
                self.assertEqual(event["extra"]["entry_key"], event["extra"]["call_id"] + ":end")
                self.assertNotIn("exit_status", event["extra"])
                self.assertNotIn("duration_ms", event["extra"])
                self.assertEqual(self.spool_lines(), [])
                self.assertEqual(self.stderr, "")

    def test_refused_ledger_read_mcp_tools_are_not_recorded(self) -> None:
        fake = self.fake((202, b'{"accepted":1}'))
        event = mcp_input("PreToolUse", tool_name="mcp__dev__list_ledger_entries")
        with patch.object(sys, "stderr", StringIO()) as stderr:
            self.assertIsNone(
                ledger.record_governance_refusal(
                    hook_input=event,
                    ledger_http=fake,
                    outcome="denied",
                    reason="no",
                )
            )
        self.assertEqual(fake.calls, [])
        self.assertEqual(stderr.getvalue(), "")

    def test_refused_passes_the_refused_timeout(self) -> None:
        fake = self.fake()
        with patch.object(ledger, "REFUSED_TIMEOUT_SECONDS", 0.25):
            self.refuse(fake)
        self.refuse(fake)
        self.assertEqual([call["timeout"] for call in fake.calls], [0.25, 2.0])

    def assert_saved_once(self) -> None:
        (line,) = self.spool_lines()
        entry = json.loads(line)
        self.assertEqual(entry["url"], LEDGER_URL)
        self.assertEqual(entry["event"]["event"], "agent.tool_call.not_run")
        self.assertEqual(json.loads(entry["event"]["extra"]["output"]), {"outcome": "denied", "reason": "Use a canary first."})

    def test_refused_saves_what_was_not_sent(self) -> None:
        for answer in ((503, b""), OSError("refused"), socket.timeout("timed out")):
            with self.subTest(answer=answer):
                self.spool.unlink(missing_ok=True)
                fake = self.fake(answer)
                self.refuse(fake)
                self.assertEqual(len(fake.calls), 1)
                self.assert_saved_once()
                self.assertEqual(self.stderr, "")

    def test_refused_drops_on_400(self) -> None:
        self.refuse(self.fake((400, b'{"code":"EINVAL"}')))
        self.assertEqual(self.spool_lines(), [])
        self.assertEqual(len(self.stderr.splitlines()), 1)
        self.assertIn("HTTP 400", self.stderr)

    def test_refused_is_a_no_op_when_unconfigured(self) -> None:
        self.set_keys(None, None)
        for values in (
            {"MEZMO_LEDGER_URL": " "},
            {"MEZMO_LEDGER_URL": " ", "MEZMO_GOVERNANCE_ACCESS_KEY": "sts_env", "CLAUDE_PLUGIN_OPTION_LEDGER_ENABLED": "false"},
        ):
            with self.subTest(values=values), patch.dict(os.environ, values):
                fake = self.fake()
                self.refuse(fake)
                self.assertEqual(fake.calls, [])
                self.assertFalse(self.spool.parent.exists())
                self.assertEqual(self.stderr, "")
        self.assertEqual(ledger_hook.LEDGER_THREADS, [])

    def test_refused_never_raises(self) -> None:
        fake = self.fake()
        with patch.object(ledger, "ledger_event", side_effect=RuntimeError("build failed")):
            self.refuse(fake)
        self.assertEqual(fake.calls, [])
        self.assertEqual(len(self.stderr.splitlines()), 1)
        self.assertIn("build failed", self.stderr)
        with patch.object(ledger, "post_ledger_events", side_effect=RuntimeError("boom")) as post:
            self.refuse()
        self.assertEqual(post.call_count, 1)
        self.assertEqual(len(self.stderr.splitlines()), 1)
        self.assertIn("boom", self.stderr)
        self.assertEqual(self.spool_lines(), [])
        self.assertEqual(ledger.LEDGER_MESSAGES, [])

    def test_refused_does_not_drain(self) -> None:
        line = self.spool_line()
        self.write_spool([line])
        fake = self.fake()
        self.refuse(fake)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.resent_calls(), [])
        self.assertEqual(fake.events()[0]["event"], "agent.tool_call.not_run")
        self.assertEqual(self.spool_lines(), [line])


class GovernanceCallSiteTests(LedgerTestCase):
    """Where governance_hook.py tells the ledger it refused a call."""

    def setUp(self) -> None:
        super().setUp()
        self.use_governance()

    def deny(self, event: Mapping[str, Any]) -> Any:
        return self.run_governance(event, http=GovernanceHttp((200, {"approved": False, "reason": "Use a canary first."})))

    def expire(self, event: Mapping[str, Any]) -> Any:
        os.environ["MEZMO_GOVERNANCE_TIMEOUT_SECONDS"] = "1"
        clock = FakeClock()
        pending = (207, {"approved": False, "reason": None})
        return self.run_governance(event, http=GovernanceHttp(pending, pending, pending), clock=clock, sleep=clock.sleep)

    def error(self, event: Mapping[str, Any]) -> Any:
        return self.run_governance(event, http=GovernanceHttp(hook.HookContractError("connection refused")))

    def refusals(self) -> List[Any]:
        return [self.deny(hook_input()), self.expire(hook_input()), self.error(hook_input())]

    def last_detail(self) -> Optional[str]:
        """The reason handle_pre_tool_use recorded in session state for the last check."""
        state = json.loads(hook.session_state_path("session-1").read_text(encoding="utf-8"))
        return state["last"]["detail"]

    def assert_refused(self, *, outcome: str, reason: str, run: Callable[[Mapping[str, Any]], Any]) -> None:
        event = hook_input()
        with patch.object(ledger, "record_governance_refusal") as refused:
            output = run(event)
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")
        refused.assert_called_once_with(hook_input=event, outcome=outcome, reason=reason)
        self.assertIs(refused.call_args.kwargs["hook_input"], event)
        self.assertEqual(self.last_detail(), reason)

    def test_denied_calls_refused(self) -> None:
        self.assert_refused(outcome="denied", reason="Use a canary first.", run=self.deny)

    def test_expired_calls_refused(self) -> None:
        self.assert_refused(outcome="expired", reason="Mezmo Governance: approval still pending", run=self.expire)

    def test_error_calls_refused(self) -> None:
        self.assert_refused(outcome="error", reason="connection refused", run=self.error)

    def test_allowed_does_not_call_refused(self) -> None:
        with patch.object(ledger, "record_governance_refusal") as refused:
            self.assertIsNone(self.run_governance(hook_input(), http=GovernanceHttp((200, {"approved": True}))))
            self.assertIsNone(self.run_governance(hook_input("PostToolUse")))
            self.assertIsNone(self.run_governance(hook_input("PermissionDenied")))
        refused.assert_not_called()

    def expected_refusals(self) -> List[Any]:
        """The pre-ticket deny outputs for a deny, an expiry and an error."""
        blocked = "Mezmo Governance could not authorize this exact tool call, so Claude Code blocked it: "
        return [
            hook.deny_output("Mezmo Governance denied this exact tool call: Use a canary first."),
            hook.deny_output(blocked + "Mezmo Governance: approval still pending"),
            hook.deny_output(blocked + "connection refused"),
        ]

    def test_refused_raising_leaves_the_deny_output_unchanged(self) -> None:
        with patch.object(ledger, "record_governance_refusal", side_effect=RuntimeError("boom")) as refused:
            self.assertEqual(self.refusals(), self.expected_refusals())
        self.assertEqual(refused.call_count, 3)
        # The exit path: main() prints the deny and exits 0, as before.
        self.point_at(closed_port_url())
        with patch.object(ledger, "record_governance_refusal", side_effect=RuntimeError("boom")), \
                patch.object(sys, "stdin", StringIO(json.dumps(hook_input()))), \
                patch.object(sys, "stdout", StringIO()) as stdout, \
                patch.object(sys, "stderr", StringIO()) as stderr, \
                patch.object(os, "_exit") as exit_now:
            self.assertEqual(hook.main(), 0)
        (line,) = stdout.getvalue().splitlines()
        self.assertEqual(json.loads(line)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(stderr.getvalue(), "")
        exit_now.assert_not_called()

    def test_refused_import_failure_leaves_the_deny_output_unchanged(self) -> None:
        # None in sys.modules makes `import ledger` raise ImportError, as a missing ledger.py would.
        saved = sys.modules["ledger"]
        self.addCleanup(sys.modules.__setitem__, "ledger", saved)
        with patch.object(ledger, "record_governance_refusal") as refused:
            sys.modules["ledger"] = None  # type: ignore[assignment]
            try:
                outputs = self.refusals()
            finally:
                sys.modules["ledger"] = saved
        self.assertEqual(outputs, self.expected_refusals())
        refused.assert_not_called()

    def test_ledger_switched_off_leaves_governance_byte_for_byte(self) -> None:
        for name in [name for name in os.environ if name.startswith("MEZMO_LEDGER_")]:
            del os.environ[name]
        self.set_ledger(False)
        # DEFAULT_LEDGER_SPOOL is bound from the real home at import, so point it into the test dir:
        # with MEZMO_LEDGER_SPOOL gone, a stray write would land there.
        default_spool = self.dir / ".mezmo" / "ledger-spool.jsonl"
        outputs = []
        stderrs = []
        with patch.object(ledger, "DEFAULT_LEDGER_SPOOL", default_spool):
            self.assertEqual(ledger.ledger_spool_path(), default_spool)
            for run in (self.deny, self.expire, self.error):
                outputs.append(run(hook_input()))
                stderrs.append(self.stderr)
        self.assertEqual(
            [json.dumps(output, separators=(",", ":")) for output in outputs],
            [json.dumps(output, separators=(",", ":")) for output in self.expected_refusals()],
        )
        # run_governance stands a new fake in for post_ledger_events on each run.
        self.assertEqual(len(self.fakes), 3)
        self.assertEqual([fake.calls for fake in self.fakes], [[], [], []])
        self.assertFalse(self.spool.parent.exists())
        self.assertFalse(default_spool.exists())
        self.assertEqual(stderrs, ["", "", ""])


class LedgerHookMainTests(LedgerTestCase):
    """ledger_hook.main() in this process, with stdin and os._exit patched."""

    def run_main(self, *, order: Optional[List[str]] = None, stdin: str) -> Tuple[int, str, str, Any]:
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
            code = ledger_hook.main()
        return code, stdout.getvalue(), stderr.getvalue(), exit_mock

    def test_main_prints_the_hooks_answer(self) -> None:
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID, "joined_at": at(-60)}})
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
        with patch.object(ledger_hook, "handle", side_effect=RuntimeError("boom")):
            code, stdout, stderr, exit_now = self.run_main(stdin=json.dumps(hook_input()))
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertIn("boom", stderr)
        exit_now.assert_not_called()

    def test_main_ends_the_process_while_a_thread_runs(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)
        blocked = threading.Thread(target=release.wait, args=(30,), daemon=True)
        blocked.start()
        ledger_hook.LEDGER_THREADS.append(blocked)
        order: List[str] = []
        with patch.object(ledger, "post_ledger_events", self.fake()):
            _, stdout, _, exit_now = self.run_main(order=order, stdin=json.dumps(hook_input("PostToolUse")))
        exit_now.assert_called_once_with(0)
        self.assertEqual(order[-3:], ["stdout", "stderr", "exit 0"])
        self.assertEqual(stdout, "")
        release.set()
        blocked.join(5)

        # A send still waiting at the deadline does the same.
        self.timeout(0.2)
        fake = self.fake("hang")
        with patch.object(ledger, "post_ledger_events", fake):
            _, stdout, _, exit_now = self.run_main(stdin=json.dumps(hook_input()))
        exit_now.assert_called_once_with(0)
        self.assertEqual(stdout, "")
        self.assertEqual(len(fake.calls), 1)

    def test_main_prints_no_hook_output_and_returns_when_no_thread_is_alive(self) -> None:
        fake = self.fake()
        with patch.object(ledger, "post_ledger_events", fake):
            for name in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"):
                with self.subTest(name=name):
                    code, stdout, stderr, exit_now = self.run_main(stdin=json.dumps(hook_input(name)))
                    self.assertEqual((code, stdout, stderr), (0, "", ""))
                    exit_now.assert_not_called()
        self.assertEqual(len(fake.new_calls()), 4)
        self.assertFalse(any(thread.is_alive() for thread in ledger_hook.LEDGER_THREADS))


class EndToEndTests(unittest.TestCase):
    """The real scripts, run as Claude Code runs them, against an audit-service defined here."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = pathlib.Path(scratch.name)
        self.spool = self.dir / "ledger-spool.jsonl"
        self.recorder = Recorder()
        url = urllib.parse.urlparse(serve(self, self.recorder))
        self.host = url.netloc
        mezmo_env.write_settings(str(self.dir), governance=False, ledger=True, pat=LEDGER_KEY, governance_key=None, host=self.host)
        self.env = {
            "HOME": str(self.dir),
            "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.dir / "audit.jsonl"),
            "MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "sessions"),
            "MEZMO_LEDGER_SPOOL": str(self.spool),
            "MEZMO_MCP_URL": f"http://{self.host}/mcp",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }

    def run_hook(self, event: Any, script: str = "ledger_hook.py") -> subprocess.CompletedProcess:
        """Run `script` on `event`: a hook input, or the raw text of the body."""
        return subprocess.run(
            [sys.executable, str(SCRIPTS / script)],
            capture_output=True,
            cwd=self.dir,
            input=event if isinstance(event, str) else json.dumps(event),
            text=True,
            env=self.env,
            timeout=30,
        )

    def events(self) -> List[Dict[str, Any]]:
        return [event for request in self.recorder.requests for event in request["body"]]

    def test_started_and_ran_reach_the_server(self) -> None:
        for name in ("PreToolUse", "PostToolUse"):
            result = self.run_hook(hook_input(name, tool_response={"stdout": "SECRET-STDOUT", "stderr": ""}))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
        for request in self.recorder.requests:
            self.assertIsInstance(request["body"], list)
            self.assertEqual(request["path"], "/v1/audit/events")
        started, ran = self.events()
        self.assertEqual((started["event"], ran["event"]), ("agent.tool_call.started", "agent.tool_call.ran"))
        self.assertEqual(started["extra"]["call_id"], ran["extra"]["call_id"])
        # The default config: Bash's output stays off the ledger.
        self.assertNotIn("output", ran["extra"])
        self.assertNotIn("SECRET-STDOUT", json.dumps(ran))
        self.assertFalse(self.spool.exists())

    def test_events_saved_on_a_503_are_delivered_by_a_later_run(self) -> None:
        self.recorder.status = 503
        self.run_hook(hook_input("PreToolUse"))
        self.run_hook(hook_input("PostToolUse"))
        saved = [json.loads(line)["event"] for line in self.spool.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([event["event"] for event in saved], ["agent.tool_call.started", "agent.tool_call.ran"])
        self.recorder.status = 202
        self.recorder.requests.clear()
        result = self.run_hook(hook_input("PreToolUse", tool_use_id="tool-use-2"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(saved, [request["body"] for request in self.recorder.requests])
        self.assertEqual(len(self.recorder.requests), 2)
        self.assertEqual(self.spool.read_text(encoding="utf-8"), "")

    def test_a_server_that_never_answers_costs_at_most_the_deadline(self) -> None:
        self.recorder.hang = True
        began = time.monotonic()
        result = self.run_hook(hook_input("PreToolUse"))
        elapsed = time.monotonic() - began
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertLess(elapsed, ledger.LEDGER_TIMEOUT_SECONDS + 2)
        (line,) = self.spool.read_text(encoding="utf-8").splitlines()
        self.assertEqual(json.loads(line)["event"]["event"], "agent.tool_call.started")

    def test_a_governance_deny_reaches_the_ledger_as_not_run(self) -> None:
        self.recorder.deny_governance = True
        mezmo_env.write_settings(str(self.dir), governance=True, ledger=True, pat="local-test", governance_key="sts_gov", host=self.host)
        result = self.run_hook(hook_input("PreToolUse"), script="governance_hook.py")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout), hook.deny_output(f"Mezmo Governance denied this exact tool call: {DENY_REASON}")
        )
        (not_run,) = self.events()
        self.assertEqual(not_run["event"], "agent.tool_call.not_run")
        self.assertEqual(json.loads(not_run["extra"]["output"]), {"outcome": "denied", "reason": DENY_REASON})
        self.assertEqual(self.recorder.requests[0]["headers"].get("Authorization"), "Token local-test")
        self.assertFalse(self.spool.exists())
        # The ledger hook, run beside governance, sends `started` for the same call.
        result = self.run_hook(hook_input("PreToolUse"))
        self.assertEqual((result.returncode, result.stdout), (0, ""), result.stderr)
        _, started = self.events()
        self.assertEqual(started["event"], "agent.tool_call.started")
        self.assertEqual(started["extra"]["call_id"], not_run["extra"]["call_id"])

    def test_not_set_up_exits_at_once_without_a_request(self) -> None:
        shutil.rmtree(self.dir / ".mezmo")
        del self.env["MEZMO_LEDGER_SPOOL"]
        for name in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"):
            with self.subTest(name=name):
                began = time.monotonic()
                result = self.run_hook(hook_input(name))
                self.assertLess(time.monotonic() - began, ledger.LEDGER_TIMEOUT_SECONDS)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
        self.assertEqual(self.recorder.requests, [])
        self.assertFalse((self.dir / ".mezmo").exists())


def at(seconds: float = 0.0) -> str:
    """A transcript time `seconds` from now, as Claude Code writes it."""
    return datetime.fromtimestamp(time.time() + seconds, timezone.utc).isoformat().replace("+00:00", "Z")


def assistant(*blocks: Dict[str, Any], when: Optional[str] = None, sidechain: bool = False,
              uuid: Optional[str] = None) -> Dict[str, Any]:
    """A transcript record of Claude's, one content block per record as Claude Code writes them."""
    record = {"isSidechain": sidechain, "message": {"content": list(blocks), "role": "assistant"},
              "timestamp": when or at(), "type": "assistant"}
    if uuid is not None:
        record["uuid"] = uuid
    return record


def text(value: str) -> Dict[str, Any]:
    return {"text": value, "type": "text"}


class StepTests(LedgerTestCase):
    """What Claude writes between calls, sent as agent.session.step."""

    def setUp(self) -> None:
        super().setUp()
        self.transcript = self.dir / "transcript.jsonl"
        self.transcript.write_text("", encoding="utf-8")

    def joined(self, seconds: float = -3600.0) -> None:
        """Put the session in the investigation, held from `seconds` from now."""
        self.write_state({"investigation": {"investigation_id": INVESTIGATION_ID, "joined_at": at(seconds)}})

    def append(self, *records: Mapping[str, Any]) -> None:
        with self.transcript.open("a", encoding="utf-8") as transcript:
            for record in records:
                transcript.write(json.dumps(record) + "\n")

    def call(self, name: str = "PreToolUse", **fields: Any) -> Dict[str, Any]:
        return hook_input(name, transcript_path=str(self.transcript), **fields)

    def steps(self, event: Mapping[str, Any]) -> List[Dict[str, Any]]:
        """The steps one hook run on `event` sent."""
        fake = self.fake()
        self.run_hook(event, fake)
        return [sent for sent in fake.events() if sent["event"] == ledger.STEP_EVENT]

    def texts(self, event: Mapping[str, Any]) -> List[str]:
        return [step["extra"]["text"] for step in self.steps(event)]

    def state(self) -> Dict[str, Any]:
        return json.loads(hook.session_state_path("session-1").read_text(encoding="utf-8"))

    def test_what_claude_wrote_is_sent_as_steps_with_the_records_id_and_time(self) -> None:
        self.joined()
        written = at(-5)
        self.append(
            {"message": {"content": "check the pods", "role": "user"}, "timestamp": at(-6), "type": "user"},
            assistant({"thinking": "", "signature": "x", "type": "thinking"}),
            assistant(text("The pods are crash looping;"), text("checking their logs."), when=written, uuid="uuid-1"),
            assistant(text("a subagent's words"), sidechain=True, uuid="uuid-2"),
            assistant({"id": "t1", "input": {}, "name": "Bash", "type": "tool_use"}, uuid="uuid-3"),
        )
        (step,) = self.steps(self.call())
        self.assertEqual(step["event"], "agent.session.step")
        self.assertEqual(step["entity_type"], "agent_step")
        self.assertEqual(step["entity_id"], "session-1")
        self.assertEqual(step["investigation_id"], INVESTIGATION_ID)
        self.assertEqual(step["extra"], {
            "agent": hook.AGENT, "session_id": "session-1", "step_id": "uuid-1",
            "text": "The pods are crash looping;\n\nchecking their logs.",
        })
        self.assertEqual(step["message"], "The pods are crash looping; checking their logs.")
        self.assertEqual(datetime.fromisoformat(step["timestamp"]),
                         datetime.fromisoformat(written.replace("Z", "+00:00")))
        self.assertEqual(self.steps(self.call("PostToolUse")), [])

    def test_a_stop_sends_the_turns_last_words_and_nothing_else(self) -> None:
        self.joined()
        self.append(assistant(text("Rolled back; the pods are healthy.")))
        fake = self.fake()
        self.run_hook(self.call("Stop"), fake)
        self.assertEqual([(sent["event"], sent["extra"]["text"]) for sent in fake.events()],
                         [(ledger.STEP_EVENT, "Rolled back; the pods are healthy.")])

    def test_a_step_read_twice_is_sent_with_the_same_step_id(self) -> None:
        self.joined()
        self.append(assistant(text("checking the pods"), uuid="uuid-1"))
        # The offset is only a speed-up: a hook whose write doesn't land sends the step again.
        with patch.object(ledger_hook, "update_session_state", lambda *args, **options: None):
            first = self.steps(self.call("Stop"))
        second = self.steps(self.call("Stop"))
        self.assertEqual([step["extra"]["step_id"] for step in first + second], ["uuid-1", "uuid-1"])
        self.assertEqual(self.steps(self.call("Stop")), [])

    def test_outside_an_investigation_nothing_is_read_or_sent(self) -> None:
        self.append(assistant(text("before any investigation")))
        fake = self.fake()
        self.run_hook(self.call(), fake)
        self.assertEqual([sent["event"] for sent in fake.events()], ["agent.tool_call.started"])
        self.assertNotIn(ledger.TRANSCRIPT_OFFSET_FIELD, self.state(), "never read")

    def test_an_open_files_only_what_came_after_it(self) -> None:
        self.append(assistant(text("before the open"), when=at(-60)))
        self.run_hook(investigation_call("open_investigation", reply=opened(), transcript_path=str(self.transcript)),
                      self.fake())
        self.append(assistant(text("after the open"), when=at(1)))
        (step,) = self.steps(self.call("Stop"))
        self.assertEqual((step["extra"]["text"], step["investigation_id"]), ("after the open", INVESTIGATION_ID))

    def test_a_session_with_no_saved_offset_still_skips_what_came_before_the_join(self) -> None:
        self.joined(-60)
        self.append(
            assistant(text("before the join"), when=at(-120)),
            assistant(text("after the join"), when=at(-30)),
        )
        self.assertEqual(self.texts(self.call("Stop")), ["after the join"])

    def test_steps_read_after_a_close_go_to_the_closed_investigation_by_time(self) -> None:
        self.joined()
        backlog = ledger.MAX_STEPS_PER_HOOK + 7
        self.append(*[assistant(text(f"step {index}"), when=at(-10)) for index in range(backlog)])
        fake = self.fake()
        self.run_hook(investigation_call(
            "close_investigation", reply={"investigation_id": INVESTIGATION_ID, "state": "closed"},
            transcript_path=str(self.transcript),
        ), fake)
        sent = [event["event"] for event in fake.events()]
        self.assertIn("agent.tool_call.ran", sent)
        self.assertEqual(sent.count(ledger.STEP_EVENT), ledger.MAX_STEPS_PER_HOOK, "a close's batch is bounded too")
        self.assertNotIn("investigation", self.state())

        self.append(assistant(text("after the close"), when=at(5)))
        later = self.steps(self.call("Stop"))
        self.assertEqual([(step["extra"]["text"], step["investigation_id"]) for step in later],
                         [(f"step {index}", INVESTIGATION_ID) for index in range(ledger.MAX_STEPS_PER_HOOK, backlog)])
        # Read past the close, so the closed investigation is let go.
        self.assertNotIn(ledger.CLOSED_INVESTIGATIONS_FIELD, self.state())
        self.assertEqual(self.steps(self.call("Stop")), [])

    def test_opening_another_investigation_files_each_step_by_when_it_was_written(self) -> None:
        self.joined(-60)
        self.append(assistant(text("on the first"), when=at(-30)))
        other = investigation_call(
            "open_investigation", reply=opened("joined", OTHER_INVESTIGATION_ID), transcript_path=str(self.transcript),
        )
        fake = self.fake()
        self.run_hook(other, fake)
        self.append(assistant(text("on the second"), when=at(1)))
        steps = [event for event in fake.events() if event["event"] == ledger.STEP_EVENT] + self.steps(self.call("Stop"))
        self.assertEqual([(step["extra"]["text"], step["investigation_id"]) for step in steps],
                         [("on the first", INVESTIGATION_ID), ("on the second", OTHER_INVESTIGATION_ID)])

    def test_steps_go_in_one_request_after_the_call_and_a_backlog_waits(self) -> None:
        self.joined()
        backlog = ledger.MAX_STEPS_PER_HOOK + 7
        self.append(*[assistant(text(f"step {index}")) for index in range(backlog)])
        fake = self.fake()
        self.run_hook(self.call(), fake)
        # The two requests go in parallel, so they're told apart by what they hold, not by order.
        call, steps = sorted(fake.calls, key=lambda request: request["events"][0]["event"] == ledger.STEP_EVENT)
        self.assertEqual([event["event"] for event in call["events"]], ["agent.tool_call.started"])
        self.assertEqual([event["extra"]["text"] for event in steps["events"]],
                         [f"step {index}" for index in range(ledger.MAX_STEPS_PER_HOOK)])
        self.assertEqual(self.texts(self.call("Stop")),
                         [f"step {index}" for index in range(ledger.MAX_STEPS_PER_HOOK, backlog)])

    def test_a_backlog_longer_than_one_read_is_read_to_the_end(self) -> None:
        self.joined()
        filler = {"type": "progress", "data": "x" * 4096}
        self.append(*[filler] * 40, assistant(text("the last words")))
        with patch.object(ledger, "MAX_TRANSCRIPT_READ_BYTES", 16 * 1024):
            self.assertEqual(self.texts(self.call("Stop")), ["the last words"])

    def test_what_claude_writes_with_the_ledger_off_is_never_sent(self) -> None:
        self.joined()
        self.append(assistant(text("before the pause")))
        self.assertEqual(self.texts(self.call("Stop")), ["before the pause"])
        self.set_ledger(False)
        self.assertIsNone(ledger.load_ledger_config())
        self.append(assistant(text("written while the ledger was off")))
        self.assertEqual(self.steps(self.call("Stop")), [])
        self.set_ledger(True)
        self.append(assistant(text("after it came back")))
        self.assertEqual(self.texts(self.call("Stop")), ["after it came back"])

    def test_a_backlog_past_the_step_limit_is_left_unparsed(self) -> None:
        self.joined()
        self.append(*[assistant(text(f"step {index}")) for index in range(ledger.MAX_STEPS_PER_HOOK + 7)])
        parsed: List[str] = []
        real = json.loads

        def counting(value: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(value, bytes):
                parsed.append("line")
            return real(value, *args, **kwargs)

        with patch.object(ledger.json, "loads", counting):
            self.steps(self.call("Stop"))
        self.assertEqual(len(parsed), ledger.MAX_STEPS_PER_HOOK)

    def test_a_long_step_is_cut(self) -> None:
        self.joined()
        self.append(assistant(text("x" * (ledger.MAX_STEP_CHARACTERS + 50))))
        (step,) = self.steps(self.call("Stop"))
        self.assertEqual(len(step["extra"]["text"]), ledger.MAX_STEP_CHARACTERS)
        self.assertLessEqual(len(step["message"]), ledger.MAX_LEDGER_MESSAGE_CHARACTERS)

    def test_a_transcript_that_cant_be_read_never_costs_the_call(self) -> None:
        self.joined()
        fake = self.fake()
        self.run_hook(hook_input("PreToolUse", transcript_path=str(self.dir / "missing.jsonl")), fake)
        self.assertEqual([event["event"] for event in fake.events()], ["agent.tool_call.started"])
        self.assertIn("could not read the transcript", self.stderr)

    def test_the_closed_investigations_kept_are_bounded(self) -> None:
        state: Dict[str, Any] = {}
        for index in range(ledger.MAX_CLOSED_INVESTIGATIONS + 3):
            state["investigation"] = {"investigation_id": f"inv_{index}", "joined_at": at(-100 + index)}
            ledger.close_investigation(state, closed_at=at(-99 + index))
        closed = state[ledger.CLOSED_INVESTIGATIONS_FIELD]
        self.assertEqual([entry["investigation_id"] for entry in closed],
                         [f"inv_{index}" for index in range(3, ledger.MAX_CLOSED_INVESTIGATIONS + 3)])


if __name__ == "__main__":
    unittest.main()
