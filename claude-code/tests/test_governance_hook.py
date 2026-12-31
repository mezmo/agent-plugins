"""Tests for the Mezmo Governance hook (scripts/governance_hook.py).

The first group is the contract suite of the Claude Code adapter in the governance plugins
repo; the rest cover what changed here: the service's 207 pending answers, governance off
until configured, plugin options, and error messages.
"""

import json
import os
import pathlib
import re
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple, Union
from unittest.mock import patch
from urllib.parse import urlparse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))

import governance_hook as hook  # noqa: E402
import mezmo_env  # noqa: E402
import mezmo_settings  # noqa: E402

AUTHORIZE_URL = mezmo_env.AUTHORIZE_URL
ENV = {
    "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "30",
    "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "1",
}

# Status files and the audit log go here, never to the real ~/.mezmo.
SCRATCH = tempfile.TemporaryDirectory()
# Governance on with the service token sts_test saved for api.example.test. The ledger is off: these
# tests are about governance alone.
HOME = mezmo_env.make_home(governance=True, ledger=False)


def environment(home: str = HOME, **values: str) -> Dict[str, str]:
    """os.environ without any Mezmo setting from the machine running the tests, set up in home."""
    env = mezmo_env.clean_environment(home)
    env["MEZMO_GOVERNANCE_STATE_DIR"] = os.path.join(SCRATCH.name, "sessions")
    env["MEZMO_GOVERNANCE_AUDIT_LOG"] = os.path.join(SCRATCH.name, "audit.jsonl")
    env.update(values)
    return env


@contextmanager
def governance_key(key: Optional[str], home: str = HOME) -> Iterator[None]:
    """The governance service token saved in home for the test host, put back afterwards."""
    mezmo_env.save_key(home, mezmo_settings.GOVERNANCE, key)
    try:
        yield
    finally:
        mezmo_env.save_key(home, mezmo_settings.GOVERNANCE, "sts_test")


def local_environment(url: str, **values: str) -> Dict[str, str]:
    """environment() pointed at a server on this machine, with the service token saved for it."""
    parsed = urlparse(url)
    mezmo_env.save_key(HOME, mezmo_settings.GOVERNANCE, "sts_test", host=parsed.netloc)
    return environment(MEZMO_MCP_URL=f"{parsed.scheme}://{parsed.netloc}/mcp", **values)


def hook_event(name: str) -> Dict[str, Any]:
    event: Dict[str, Any] = {
        "hook_event_name": name,
        "session_id": "session-1",
        "turn_id": "turn-1",
        "tool_use_id": "tool-use-1",
        "tool_name": "mcp__kubernetes_demo__pods_delete",
        "tool_input": {"namespace": "staging", "name": "demo-pod"},
        "cwd": "/tmp/demo",
        "permission_mode": "default",
    }
    if name == "PostToolUse":
        event["tool_response"] = {"content": "pod deleted", "isError": False}
    return event


Response = Union[Tuple[int, Dict[str, Any]], BaseException]


class FakeHttp:
    def __init__(self, responses: List[Response]) -> None:
        self.responses = list(responses)
        self.calls: List[Tuple[str, str, Optional[Mapping[str, Any]], float]] = []

    def __call__(
        self, method: str, url: str, payload: Optional[Mapping[str, Any]], timeout: float
    ) -> Tuple[int, Dict[str, Any]]:
        self.calls.append((method, url, payload, timeout))
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def reason_of(output: Mapping[str, Any]) -> str:
    return output["hookSpecificOutput"]["permissionDecisionReason"]


def decision_of(output: Mapping[str, Any]) -> str:
    return output["hookSpecificOutput"]["permissionDecision"]


@patch.dict(os.environ, environment(**ENV), clear=True)
class AdapterContractTests(unittest.TestCase):
    """The adapter's suite, unchanged apart from the module name."""

    def test_normalizes_mcp_identity_without_changing_arguments(self) -> None:
        event = hook_event("PreToolUse")
        normalized = hook.normalize_tool_call(event)
        self.assertEqual(normalized.namespace, "kubernetes_demo")
        self.assertEqual(normalized.name, "pods_delete")
        self.assertEqual(normalized.arguments, event["tool_input"])

    def test_reuses_the_same_identity_for_pre_and_post_events(self) -> None:
        before = hook.call_identity(hook_event("PreToolUse"))
        after = hook.call_identity(hook_event("PostToolUse"))
        self.assertEqual(before, after)
        self.assertRegex(before.request_id, r"^claude_code:session-1:turn-1:tool-use-1#[0-9a-f]{16}$")

    def test_approval_payload_identifies_claude_code_and_the_mcp_namespace(self) -> None:
        payload = hook.approval_payload(hook_event("PreToolUse"))
        self.assertEqual(payload["origin"], {"kind": "claude_code_hook", "reason": "PreToolUse"})
        self.assertEqual(payload["items"][0]["tool_namespace"], "kubernetes_demo")
        self.assertEqual(payload["items"][0]["tool_name"], "pods_delete")

    def test_allows_an_approved_call_without_rewriting_it(self) -> None:
        http = FakeHttp([(200, {"approved": True})])
        output = hook.handle_event(hook_event("PreToolUse"), http=http)
        self.assertIsNone(output)
        self.assertEqual(http.calls[0][0], "POST")
        self.assertEqual(http.calls[0][1], f"{AUTHORIZE_URL}?response_type=poll")
        self.assertEqual(http.calls[0][2]["items"][0]["arguments"], hook_event("PreToolUse")["tool_input"])

    def test_maps_a_denial_to_a_valid_pre_tool_hook_decision(self) -> None:
        http = FakeHttp([(200, {"approved": False, "reason": "Use a canary first."})])
        output = hook.handle_event(hook_event("PreToolUse"), http=http)
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("Use a canary first.", reason_of(output))

    def test_polls_after_a_client_timeout_then_allows(self) -> None:
        http = FakeHttp([
            TimeoutError("POST held too long"),
            (200, {"status": "pending", "reason": None}),
            (200, {"status": "approved", "reason": "ok"}),
        ])
        clock = FakeClock()
        output = hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        self.assertIsNone(output)
        self.assertEqual(http.calls[1][0], "GET")
        self.assertIn("decision_id=", http.calls[1][1])

    def test_polls_after_conflict_then_denies(self) -> None:
        http = FakeHttp([(409, {"code": "ECONFLICT"}), (200, {"status": "denied", "reason": "already decided"})])
        output = hook.handle_event(hook_event("PreToolUse"), http=http)
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("already decided", reason_of(output))

    def test_fails_closed_when_the_governance_request_fails(self) -> None:
        http = FakeHttp([hook.HookContractError("connection refused")])
        output = hook.handle_event(hook_event("PreToolUse"), http=http)
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("connection refused", reason_of(output))

    def test_fails_closed_when_approval_stays_pending(self) -> None:
        clock = FakeClock()
        with patch.dict(os.environ, {"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "1"}):
            http = FakeHttp([
                TimeoutError("held"),
                (200, {"status": "pending", "reason": None}),
                (200, {"status": "pending", "reason": None}),
            ])
            output = hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("approval still pending", reason_of(output))

    def test_malformed_stdin_uses_the_blocking_exit_code(self) -> None:
        with patch.object(sys, "stdin", StringIO("not-json")), patch.object(sys, "stderr", StringIO()):
            exit_code = hook.main()
        self.assertEqual(exit_code, 2)

    def test_reports_post_tool_output_locally_and_does_not_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = pathlib.Path(tmp) / "audit.jsonl"
            with patch.dict(os.environ, {"MEZMO_GOVERNANCE_AUDIT_LOG": str(log_path)}):
                output = hook.handle_event(hook_event("PostToolUse"))
            self.assertIsNone(output)
            records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["agent"], "claude_code")
        self.assertEqual(records[0]["tool_name"], "pods_delete")
        self.assertEqual(records[0]["status"], "observed")

    def test_post_tool_audit_failure_does_not_block(self) -> None:
        with patch.object(hook, "append_audit", side_effect=OSError("disk full")), \
                patch.object(sys, "stderr", StringIO()) as stderr:
            output = hook.handle_event(hook_event("PostToolUse"))
        self.assertIsNone(output)
        self.assertIn("disk full", stderr.getvalue())

    def test_authorization_header_prefixes_token(self) -> None:
        self.assertEqual(hook.authorization_header(key=hook.required_config().access_key), "Token sts_test")
        with governance_key("Token sts_test"):
            self.assertEqual(hook.authorization_header(key=hook.required_config().access_key), "Token sts_test")


@patch.dict(os.environ, environment(**ENV), clear=True)
class ServiceProtocolTests(unittest.TestCase):
    """The service answers 207 while a person decides, with {approved, reason} on both calls."""

    def test_the_post_asks_for_a_poll_answer(self) -> None:
        # Without response_type=poll, Mezmo holds the POST open for a person.
        for configured, sent in (
            (AUTHORIZE_URL, f"{AUTHORIZE_URL}?response_type=poll"),
            (f"{AUTHORIZE_URL}?region=us", f"{AUTHORIZE_URL}?region=us&response_type=poll"),
            # The URL's own query text is kept byte for byte.
            (f"{AUTHORIZE_URL}?a=%7E&b=%20&c&d=1&e=2&d=3&f=x+y", f"{AUTHORIZE_URL}?a=%7E&b=%20&c&d=1&e=2&d=3&f=x+y&response_type=poll"),
            (f"{AUTHORIZE_URL}?a=1&response_type=sync&b=2", f"{AUTHORIZE_URL}?a=1&b=2&response_type=poll"),
            # Text a request line cannot carry is percent-encoded as UTF-8.
            (f"{AUTHORIZE_URL}?tenant=Montr\u00e9al", f"{AUTHORIZE_URL}?tenant=Montr%C3%A9al&response_type=poll"),
            (f"{AUTHORIZE_URL}?response%5Ftype=sync&a=1", f"{AUTHORIZE_URL}?a=1&response_type=poll"),
            (f"{AUTHORIZE_URL}?response_type=sync", f"{AUTHORIZE_URL}?response_type=poll"),
        ):
            with self.subTest(configured=configured), patch.object(hook, "authorize_url", return_value=configured):
                http = FakeHttp([(200, {"approved": True})])
                hook.authorize({"decision_id": "decision-1"}, http=http)
                self.assertEqual((http.calls[0][0], http.calls[0][1]), ("POST", sent))

    def test_pending_post_with_approved_false_is_not_a_denial(self) -> None:
        clock = FakeClock()
        http = FakeHttp([
            (207, {"approved": False, "reason": "No rule in this policy covers this request."}),
            (207, {"approved": False, "reason": None}),
            (200, {"approved": True, "reason": "looked at it"}),
        ])
        output = hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        self.assertIsNone(output)
        self.assertEqual([c[0] for c in http.calls], ["POST", "GET", "GET"])
        decision_id = http.calls[0][2]["decision_id"]
        self.assertTrue(http.calls[1][1].endswith(f"?decision_id={decision_id}"))

    def test_human_denial_after_pending(self) -> None:
        clock = FakeClock()
        http = FakeHttp([(207, {"approved": False, "reason": None}), (200, {"approved": False, "reason": "not today"})])
        output = hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("not today", reason_of(output))

    def test_poll_waits_through_404_until_the_decision_exists(self) -> None:
        clock = FakeClock()
        http = FakeHttp([TimeoutError("held"), (404, {"code": "ENOENT"}), (200, {"approved": True, "reason": None})])
        output = hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        self.assertIsNone(output)

    def test_still_pending_at_the_deadline_denies(self) -> None:
        clock = FakeClock()
        with patch.dict(os.environ, {"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "2"}):
            http = FakeHttp([(207, {"approved": False, "reason": None})] + [(207, {"approved": False, "reason": None})] * 5)
            output = hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        self.assertIn("approval still pending", reason_of(output))

    def test_no_agent_for_the_key(self) -> None:
        body = {"status": 403, "code": "ENOAGENT", "message": "no agent is registered for these credentials"}
        output = hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(403, body)]))
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("ENOAGENT", reason_of(output))
        self.assertIn("no agent is registered", reason_of(output))

    def test_rejected_key(self) -> None:
        body = {"status": 401, "code": "EAUTH", "message": "Unauthorized"}
        output = hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(401, body)]))
        self.assertIn("personal access token", reason_of(output))
        self.assertIn("User Preferences > Access Tokens", reason_of(output))
        self.assertIn("/mezmo:setup governance", reason_of(output))

    def test_argument_name_the_service_rejects(self) -> None:
        # The body the dev service returned for a Grep call with "-i".
        body = {
            "status": 400, "code": "EINVAL", "message": "Bad Request", "context": "body",
            "errors": [
                {"keyword": "pattern", "params": {"pattern": "^[a-zA-Z_][a-zA-Z0-9_]*$"},
                 "message": 'must match pattern "^[a-zA-Z_][a-zA-Z0-9_]*$"', "instance_path": "/items/0/arguments",
                 "schema_path": "authorize-item#/properties/arguments/propertyNames/pattern"},
            ],
        }
        event = hook_event("PreToolUse")
        event["tool_name"] = "mcp__search__grep"
        event["tool_input"] = {"pattern": "x", "-i": True, "-C": 2}
        output = hook.handle_event(event, http=FakeHttp([(400, body)]))
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("'-i', '-C'", reason_of(output))
        self.assertIn("argument names", reason_of(output))
        self.assertNotIn("'pattern'", reason_of(output))

    def test_a_server_error_shows_no_server_text(self) -> None:
        # protocol.md rule 9: Mezmo's code and message only on a 4xx.
        body = {"code": "EINTERNAL", "message": "stack trace at db.js:12"}
        output = hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(500, body)]))
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("Mezmo Governance returned HTTP 500", reason_of(output))
        self.assertNotIn("EINTERNAL", reason_of(output))
        self.assertNotIn("stack trace", reason_of(output))

    def test_a_poll_server_error_shows_no_server_text(self) -> None:
        clock = FakeClock()
        http = FakeHttp([(207, {"approved": False}), (502, {"code": "EGATEWAY", "message": "upstream said no"})])
        output = hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        self.assertIn("Mezmo Governance returned HTTP 502 while polling", reason_of(output))
        self.assertNotIn("upstream said no", reason_of(output))

    def test_code_and_message_are_one_bounded_line_each(self) -> None:
        body = {"code": "EBAD\nCODE" + "C" * 300, "message": "first line\r\nsecond\tline " + "m" * 500}
        output = hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(403, body)]))
        reason = reason_of(output)
        self.assertNotIn("\n", reason)
        self.assertNotIn("\r", reason)
        self.assertNotIn("\t", reason)
        self.assertIn("EBAD CODE", reason)
        self.assertIn("first line second line", reason)
        self.assertNotIn("C" * 201, reason)
        self.assertNotIn("m" * 200, reason)

    def test_nested_error_detail_is_not_shown(self) -> None:
        body = {
            "code": "EINVAL", "message": "Bad Request",
            "errors": [{"message": "must not hold secret-value", "instance_path": "/items/0/tool_name"}],
        }
        output = hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(400, body)]))
        reason = reason_of(output)
        self.assertIn("HTTP 400 EINVAL: Bad Request", reason)
        self.assertNotIn("secret-value", reason)
        self.assertNotIn("/items/0/tool_name", reason)

    def test_bearer_key_is_sent_unchanged(self) -> None:
        with governance_key("Bearer sts_test"):
            self.assertEqual(hook.authorization_header(key=hook.required_config().access_key), "Bearer sts_test")


EACCOUNT = {"code": "EACCOUNT", "status": 401, "message": "Unauthorized"}
EPAYMENTREQUIRED = {"code": "EPAYMENTREQUIRED", "status": 402, "message": "Payment Required"}
# The gateway's body for a free plan, under HTTP 402 (measured 2026-12-31).
FREE_PLAN = {"code": "EAUTH", "status": 401, "message": "Unauthorized"}
TRIAL = "Your Mezmo trial has ended"
INACTIVE = "Your Mezmo account is no longer active (for example, its trial ended)"


class EndedAccountTests(unittest.TestCase):
    """LOG-25781: an ended trial turns governance off for its environment and says so, once."""

    def setUp(self) -> None:
        self.fresh_home()

    def fresh_home(self) -> None:
        """Governance on for api.example.test and for dev; a token saved for api.example.test."""
        self.home = mezmo_env.make_home(governance=True, ledger=False)
        (pathlib.Path(self.home) / ".mezmo" / "config.json").write_text(json.dumps(
            {"governance": {"api.example.test": True, "api.use.dev.mezmo.it": True}, "ledger": False,
             "key_store": "file"}))
        env = patch.dict(os.environ, environment(self.home, **ENV), clear=True)
        env.start()
        self.addCleanup(env.stop)

    def run_pre(self, *answers: Response) -> Tuple[Optional[Dict[str, Any]], FakeHttp]:
        clock = FakeClock()
        http = FakeHttp(list(answers))
        return hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep), http

    def governance(self) -> Dict[str, bool]:
        return json.loads((pathlib.Path(self.home) / ".mezmo" / "config.json").read_text())["governance"]

    def test_an_ended_account_turns_governance_off_and_says_so_once(self) -> None:
        for answers in ([(402, EPAYMENTREQUIRED)], [(402, FREE_PLAN)], [(401, EACCOUNT)],
                        [(207, {"approved": False}), (401, EACCOUNT)]):
            with self.subTest(answers=answers):
                self.fresh_home()
                output, _ = self.run_pre(*answers)
                self.assertEqual(decision_of(output), "deny")
                reason = reason_of(output)
                # EACCOUNT also answers an inactive enterprise: it must not claim a trial for certain.
                inactive = answers[-1][0] == 401
                self.assertIn(INACTIVE if inactive else TRIAL, reason)
                self.assertNotIn(TRIAL if inactive else INACTIVE, reason)
                self.assertIn(mezmo_settings.CONTINUE_WITH_MEZMO_URL, reason)
                self.assertIn("off for api.example.test", reason)
                self.assertIn("/mezmo:setup governance", reason)
                self.assertEqual(self.governance(), {"api.example.test": False, "api.use.dev.mezmo.it": True})
                later, http = self.run_pre()
                self.assertIsNone(later)
                self.assertEqual(http.calls, [])

    def test_a_rejected_key_still_blocks(self) -> None:
        for _ in range(2):
            output, http = self.run_pre((401, {"code": "EAUTH", "status": 401, "message": "Unauthorized"}))
            self.assertEqual(decision_of(output), "deny")
            self.assertNotIn("trial", reason_of(output))
            self.assertIn("rejected the token governance sends", reason_of(output))
            self.assertEqual(len(http.calls), 1)
        self.assertEqual(self.governance(), {"api.example.test": True, "api.use.dev.mezmo.it": True})

    def test_other_failures_never_say_the_trial_ended(self) -> None:
        for answer in (hook.HookContractError("Mezmo Governance is unavailable: <urlopen error refused>"),
                       (500, {"code": "EACCOUNT"}), (403, {"code": "EACCOUNT"}), (401, {})):
            with self.subTest(answer=answer):
                output, _ = self.run_pre(answer)
                self.assertEqual(decision_of(output), "deny")
                self.assertNotIn("trial", reason_of(output))
                self.assertEqual(self.governance()["api.example.test"], True)

    def test_a_402_or_401_without_mezmo_code_keeps_blocking(self) -> None:
        # Over real HTTP: http_json reads a body it can't parse, such as a proxy's HTML page, as {}.
        for status, body in ((402, b"<html>Payment Required</html>"), (402, b""), (402, b'{"code": "EOTHER"}'),
                             (401, b"{}"), (401, b'{"message": "Unauthorized"}')):
            class Raw(BaseHTTPRequestHandler):
                def do_POST(self) -> None:
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args: Any) -> None:
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Raw)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            host = f"127.0.0.1:{server.server_port}"
            mezmo_env.save_key(self.home, mezmo_settings.GOVERNANCE, "sts_test", host=host)
            (pathlib.Path(self.home) / ".mezmo" / "config.json").write_text(
                json.dumps({"governance": {host: True}, "ledger": False, "key_store": "file"}))
            try:
                with self.subTest(status=status, body=body), \
                        patch.dict(os.environ, {"MEZMO_MCP_URL": f"http://{host}/mcp"}):
                    output = hook.handle_event(hook_event("PreToolUse"))
                    self.assertEqual(decision_of(output), "deny")
                    self.assertIn(f"HTTP {status}", reason_of(output))
                    self.assertNotIn("trial", reason_of(output))
                    self.assertNotIn("no longer active", reason_of(output))
                    self.assertEqual(self.governance(), {host: True})
            finally:
                server.shutdown()
                server.server_close()

    def test_a_failed_write_keeps_blocking_and_says_how_to_turn_it_off(self) -> None:
        with patch.object(mezmo_settings, "write_config", side_effect=OSError("disk full")):
            output, _ = self.run_pre((402, EPAYMENTREQUIRED))
        reason = reason_of(output)
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("could not be turned off for api.example.test: disk full", reason)
        self.assertIn("/mezmo:governance-off", reason)
        self.assertEqual(self.governance()["api.example.test"], True)
        with patch.object(mezmo_settings, "write_config", side_effect=OSError("disk full")):
            output, _ = self.run_pre((401, EACCOUNT))
        self.assertIn(INACTIVE, reason_of(output))
        self.assertNotIn(TRIAL, reason_of(output))
        # The next call asks again, and turns it off once the write works.
        output, _ = self.run_pre((402, EPAYMENTREQUIRED))
        self.assertIn(TRIAL, reason_of(output))
        self.assertEqual(self.governance()["api.example.test"], False)

    def test_a_crash_after_the_write_still_blocks_and_later_calls_run(self) -> None:
        # The hook dies between saving the switch and printing why: main() denies, and the next call finds
        # governance off.
        real = hook.handle_event
        answered = FakeHttp([(402, EPAYMENTREQUIRED)])
        with patch.object(mezmo_settings, "trial_ended_message", side_effect=RuntimeError("killed")), \
                patch.object(hook, "handle_event", lambda event: real(event, http=answered)), \
                patch.object(sys, "stdin", StringIO(json.dumps(hook_event("PreToolUse")))), \
                patch.object(sys, "stdout", StringIO()) as out, patch.object(sys, "stderr", StringIO()):
            self.assertEqual(hook.main(), 2)
        self.assertEqual(decision_of(json.loads(out.getvalue())), "deny")
        self.assertEqual(self.governance()["api.example.test"], False)
        later, http = self.run_pre()
        self.assertIsNone(later)
        self.assertEqual(http.calls, [])

    def test_another_hook_turned_it_off_first(self) -> None:
        def other_hook_first(method: str, url: str, payload: Any, timeout: float) -> Tuple[int, Dict[str, Any]]:
            self.assertTrue(mezmo_settings.end_governance("api.example.test"))
            return 402, EPAYMENTREQUIRED

        output = hook.handle_event(hook_event("PreToolUse"), http=other_hook_first)
        self.assertEqual(decision_of(output), "deny")
        self.assertNotIn("trial", reason_of(output))
        self.assertIn("turned off for api.example.test while this call waited", reason_of(output))


class ConfigurationTests(unittest.TestCase):
    """Governance is off until setup turns it on, then fails closed. Its URL and key follow the MCP URL."""

    def run_hook(self, home: str, **values: str) -> Tuple[Optional[Dict[str, Any]], FakeHttp]:
        http = FakeHttp([(200, {"approved": True})])
        with patch.dict(os.environ, environment(home, **values), clear=True):
            output = hook.handle_event(hook_event("PreToolUse"), http=http)
        return output, http

    def test_not_set_up_allows_without_calling_the_service(self) -> None:
        output, http = self.run_hook(mezmo_env.make_home(governance=None, ledger=None, pat=None, governance_key=None))
        self.assertIsNone(output)
        self.assertEqual(http.calls, [])

    def test_governance_off_allows_without_calling_the_service(self) -> None:
        output, http = self.run_hook(mezmo_env.make_home(governance=False, ledger=True))
        self.assertIsNone(output)
        self.assertEqual(http.calls, [])

    def test_governance_off_writes_no_audit_record(self) -> None:
        home = mezmo_env.make_home(governance=False, ledger=True)
        with tempfile.TemporaryDirectory() as tmp:
            log_path = pathlib.Path(tmp) / "audit.jsonl"
            with patch.dict(os.environ, environment(home, MEZMO_GOVERNANCE_AUDIT_LOG=str(log_path)), clear=True):
                hook.handle_event(hook_event("PostToolUse"))
            self.assertFalse(log_path.exists())

    def test_on_without_a_key_denies_and_says_where_to_make_one(self) -> None:
        output, http = self.run_hook(mezmo_env.make_home(governance=True, pat=None, governance_key=None))
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("no personal access token is saved for api.example.test", reason_of(output))
        self.assertIn("User Preferences > Access Tokens", reason_of(output))
        self.assertIn("/mezmo:setup governance", reason_of(output))
        self.assertEqual(http.calls, [])

    def test_on_with_only_the_personal_access_token_sends_it(self) -> None:
        home = mezmo_env.make_home(governance=True, pat="sta_one_key", governance_key=None)
        with patch.dict(os.environ, environment(home), clear=True):
            mezmo_settings._cached_key.cache_clear()
            self.assertEqual(hook.load_config().access_key, "sta_one_key")
        # An older setup's service token wins while it is saved.
        home = mezmo_env.make_home(governance=True, pat="sta_one_key", governance_key="sts_older")
        with patch.dict(os.environ, environment(home), clear=True):
            mezmo_settings._cached_key.cache_clear()
            self.assertEqual(hook.load_config().access_key, "sts_older")

    def test_on_with_an_unreadable_config_denies(self) -> None:
        home = mezmo_env.make_home(governance=True)
        (pathlib.Path(home) / ".mezmo" / "config.json").write_text("{not json")
        with patch.object(sys, "stderr", StringIO()):
            output, http = self.run_hook(home)
        self.assertEqual(decision_of(output), "deny")
        self.assertEqual(http.calls, [])
        self.assertIn("config.json can't be read", reason_of(output))

    def test_a_key_file_others_can_read_denies_with_the_reason(self) -> None:
        home = mezmo_env.make_home(governance=True)
        (pathlib.Path(home) / ".mezmo" / "keys" / "api.example.test.governance").chmod(0o644)
        with patch.object(sys, "stderr", StringIO()):
            output, http = self.run_hook(home)
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("chmod 600", reason_of(output))
        self.assertEqual(http.calls, [])

    def test_a_403_says_how_to_fix_it(self) -> None:
        output, _ = self.run_hook(HOME)
        http = FakeHttp([(403, {"code": "EFORBIDDEN", "message": "Forbidden"})])
        with patch.dict(os.environ, environment(HOME), clear=True):
            output = hook.handle_event(hook_event("PreToolUse"), http=http)
        self.assertIn("User Preferences > Access Tokens", reason_of(output))

    def test_the_authorize_url_follows_the_mcp_url(self) -> None:
        home = mezmo_env.make_home(governance=True, host="api.use.dev.mezmo.it")
        output, http = self.run_hook(home, MEZMO_MCP_URL="https://mcp.use.dev.mezmo.it/mcp")
        self.assertIsNone(output)
        self.assertEqual(http.calls[0][1], "https://api.use.dev.mezmo.it/governance/workflow/authorize?response_type=poll")

    def test_production_only_without_an_mcp_url(self) -> None:
        home = mezmo_env.make_home(governance=True, host="api.mezmo.com")
        http = FakeHttp([(200, {"approved": True})])
        with patch.dict(os.environ, mezmo_env.clean_environment(home, mcp_url=None), clear=True):
            self.assertIsNone(hook.handle_event(hook_event("PreToolUse"), http=http))
        self.assertEqual(http.calls[0][1], "https://api.mezmo.com/governance/workflow/authorize?response_type=poll")

    def test_a_key_saved_for_another_environment_is_never_sent(self) -> None:
        # Saved for api.example.test only; this directory points at dev.
        output, http = self.run_hook(HOME, MEZMO_MCP_URL="https://mcp.use.dev.mezmo.it/mcp")
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("api.use.dev.mezmo.it", reason_of(output))
        self.assertEqual(http.calls, [])

    def test_an_mcp_url_with_no_api_to_derive_denies(self) -> None:
        output, http = self.run_hook(HOME, MEZMO_MCP_URL="https://mcp2.use.dev.mezmo.it/mcp")
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("must start with mcp.", reason_of(output))
        self.assertEqual(http.calls, [])

    def test_the_old_settings_are_not_read(self) -> None:
        old = {
            "MEZMO_GOVERNANCE_URL": "https://old.example.test/authorize",
            "MEZMO_GOVERNANCE_ACCESS_KEY": "sts_env",
            "MEZMO_GOVERNANCE_TOKEN": "sts_aura",
            "MEZMO_GOVERNANCE_REQUIRED": "1",
            "CLAUDE_PLUGIN_OPTION_API_URL": "https://opt.example.test",
            "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "sts_opt",
        }
        output, http = self.run_hook(mezmo_env.make_home(governance=False, ledger=True), **old)
        self.assertIsNone(output)
        self.assertEqual(http.calls, [])
        with patch.dict(os.environ, environment(HOME, **old), clear=True):
            config = hook.load_config()
        self.assertEqual((config.url, config.access_key), (AUTHORIZE_URL, "sts_test"))

    def test_a_bad_account_name_says_where_the_way_out_is(self) -> None:
        # /mezmo:governance-off refuses it, so the block has to say what to fix, as typed.
        with patch.dict(os.environ, environment(HOME, MEZMO_ACCOUNT="Stage Logs"), clear=True):
            with self.assertRaises(hook.HookContractError) as raised:
                hook.load_config()
        self.assertIn("MEZMO_ACCOUNT 'Stage Logs' isn't a Mezmo account name", str(raised.exception))
        self.assertIn("then start a new session", str(raised.exception))


class SessionStateTests(unittest.TestCase):
    """The per-session status file the status mod reads: counts, pending decisions, the last result."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._tmp.name) / "sessions"
        self.state = self.dir / "session-1.json"
        self._env = patch.dict(
            os.environ, environment(**ENV, MEZMO_GOVERNANCE_STATE_DIR=str(self.dir)), clear=True
        )
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def read(self) -> Dict[str, Any]:
        return json.loads(self.state.read_text())

    def test_counts_an_allow_without_writing_arguments(self) -> None:
        hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(200, {"approved": True})]))
        state = self.read()
        self.assertEqual(state["session_id"], "session-1")
        self.assertEqual(state["counts"], {"allowed": 1, "denied": 0, "expired": 0, "errors": 0})
        self.assertEqual(state["pending"], {})
        self.assertEqual(state["last"]["outcome"], "allowed")
        self.assertEqual(state["last"]["tool"], "kubernetes_demo/pods_delete")
        self.assertEqual(state["last"]["tool_name"], "mcp__kubernetes_demo__pods_delete")
        self.assertFalse(state["last"]["by_person"])
        self.assertEqual(state["host"], "api.example.test")
        self.assertNotIn("demo-pod", self.state.read_text())

    def test_records_a_pending_decision_while_it_waits(self) -> None:
        seen: List[Dict[str, Any]] = []
        clock = FakeClock()

        def sleep(seconds: float) -> None:
            seen.append(self.read())
            clock.sleep(seconds)

        http = FakeHttp([
            (207, {"approved": False, "reason": "No rule in this policy covers this request."}),
            (207, {"approved": False, "reason": None}),
            (200, {"approved": True, "reason": "fine"}),
        ])
        before = int(time.time() * 1000)
        hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=sleep)

        decision_id = http.calls[0][2]["decision_id"]
        pending = seen[0]["pending"][decision_id]
        self.assertEqual(pending["tool_name"], "mcp__kubernetes_demo__pods_delete")
        self.assertEqual(pending["reason"], "No rule in this policy covers this request.")
        self.assertGreaterEqual(pending["since_ms"], before)
        self.assertAlmostEqual(pending["deadline_ms"] - pending["since_ms"], 30_000, delta=1_000)
        state = self.read()
        self.assertEqual(state["pending"], {})
        self.assertEqual(state["last"]["outcome"], "allowed")
        self.assertTrue(state["last"]["by_person"])
        self.assertEqual(state["last"]["detail"], "fine")
        self.assertEqual(state["last"]["decision_id"], decision_id)

    def test_a_person_denial(self) -> None:
        clock = FakeClock()
        http = FakeHttp([(207, {"approved": False, "reason": None}), (200, {"approved": False, "reason": "not today"})])
        hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        state = self.read()
        self.assertEqual(state["counts"]["denied"], 1)
        self.assertEqual(state["last"]["outcome"], "denied")
        self.assertTrue(state["last"]["by_person"])
        self.assertEqual(state["last"]["detail"], "not today")

    def test_nobody_decides_in_time(self) -> None:
        clock = FakeClock()
        with patch.dict(os.environ, {"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "2"}):
            http = FakeHttp([(207, {"approved": False, "reason": None})] * 6)
            hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        state = self.read()
        self.assertEqual(state["pending"], {})
        self.assertEqual(state["counts"]["expired"], 1)
        self.assertEqual(state["last"]["outcome"], "expired")
        self.assertTrue(state["last"]["by_person"])

    def test_counts_an_error(self) -> None:
        hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(403, {"code": "ENOAGENT", "message": "no agent"})]))
        state = self.read()
        self.assertEqual(state["counts"]["errors"], 1)
        self.assertEqual(state["last"]["outcome"], "error")
        self.assertIn("ENOAGENT", state["last"]["detail"])

    def test_counts_accumulate(self) -> None:
        for answer in ({"approved": True}, {"approved": False, "reason": "no"}, {"approved": True}):
            hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(200, answer)]))
        self.assertEqual(self.read()["counts"], {"allowed": 2, "denied": 1, "expired": 0, "errors": 0})

    def test_parallel_calls_do_not_lose_counts(self) -> None:
        def call() -> None:
            hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(200, {"approved": True})]))

        threads = [threading.Thread(target=call) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(self.read()["counts"]["allowed"], 12)

    def test_governance_off_writes_nothing(self) -> None:
        home = mezmo_env.make_home(governance=False, ledger=True)
        with patch.dict(os.environ, {"HOME": home}):
            hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([]))
        self.assertFalse(self.state.exists())

    def test_a_state_file_it_cannot_write_does_not_block(self) -> None:
        self.dir.parent.mkdir(parents=True, exist_ok=True)
        self.dir.write_text("not a directory")
        output = hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(200, {"approved": True})]))
        self.assertIsNone(output)

    def test_old_session_files_are_pruned(self) -> None:
        self.dir.mkdir(parents=True)
        old = self.dir / "old-session.json"
        old_calls = self.dir / "old-session.calls.jsonl"
        week_ago = time.time() - 8 * 24 * 3600
        for path in (old, old_calls):
            path.write_text("{}")
            os.utime(path, (week_ago, week_ago))
        hook.handle_event(hook_event("PreToolUse"), http=FakeHttp([(200, {"approved": True})]))
        self.assertFalse(old.exists())
        self.assertFalse(old_calls.exists())
        self.assertTrue(self.state.exists())

    def test_defaults_to_the_home_directory(self) -> None:
        os.environ.pop("MEZMO_GOVERNANCE_STATE_DIR")
        self.assertEqual(hook.session_state_path("abc"), hook.DEFAULT_STATE_DIR / "abc.json")
        self.assertEqual(hook.DEFAULT_STATE_DIR.parts[-3:], (".mezmo", "governance", "sessions"))

    def test_the_scope_names_the_investigation_the_session_holds(self) -> None:
        # The ledger hook writes these from the investigation tools' replies. A closed investigation
        # stays only among the closed ones.
        investigation_id = "6b1b0e91958c5c840b48fc68"
        held = {"investigation": {"investigation_id": investigation_id, "joined_at": "2026-12-15T10:00:00+00:00"}}
        closed = {"closed_investigations": [{"investigation_id": investigation_id, "closed_at": "2026-12-15T11:00:00+00:00"}]}
        cases = (
            ("held", json.dumps(held), investigation_id),
            ("closed", json.dumps(closed), None),
            ("no state file", None, None),
            ("unreadable", "{not json", None),
        )
        self.dir.mkdir(parents=True)
        for name, text, expected in cases:
            with self.subTest(name):
                if text is None:
                    self.state.unlink(missing_ok=True)
                else:
                    self.state.write_text(text)
                scope = {"kind": "single", "session_id": "session-1"}
                if expected is not None:
                    scope["investigation_id"] = expected
                self.assertEqual(hook.approval_payload(hook_event("PreToolUse"))["scope"], scope)



@patch.dict(os.environ, environment(**ENV), clear=True)
class CallBindingTests(unittest.TestCase):
    def test_changed_arguments_under_one_call_id_get_their_own_decision(self) -> None:
        # A 409 hands back the decision of an earlier POST with the same id.
        first = hook_event("PreToolUse")
        edited = hook_event("PreToolUse")
        edited["tool_input"] = {"namespace": "production", "name": "demo-pod"}
        self.assertNotEqual(hook.call_identity(first).decision_id, hook.call_identity(edited).decision_id)
        self.assertNotEqual(hook.call_identity(first).request_id, hook.call_identity(edited).request_id)

    def test_a_long_request_id_fits_mezmo_and_keeps_its_digest(self) -> None:
        # Mezmo answers HTTP 400 to a request_id over 128 characters.
        event = hook_event("PreToolUse")
        event["session_id"] = "s" * 300
        other = dict(event, session_id="s" * 299 + "t")
        identity = hook.call_identity(event)
        self.assertLessEqual(len(identity.request_id), 128)
        self.assertRegex(identity.request_id, r"#[0-9a-f]{16}$")
        self.assertNotEqual(identity.request_id, hook.call_identity(other).request_id)
        full = f"claude_code:{'s' * 300}:turn-1:tool-use-1#" + identity.request_id.rsplit("#", 1)[1]
        self.assertEqual(identity.decision_id, str(uuid.uuid5(uuid.NAMESPACE_URL, full)))


class RedirectTests(unittest.TestCase):
    def test_a_redirect_denies_and_never_sends_the_key_elsewhere(self) -> None:
        seen: List[Optional[str]] = []

        class Elsewhere(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen.append(self.headers.get("Authorization"))
                body = json.dumps({"approved": True}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_GET

            def log_message(self, *args: Any) -> None:
                pass

        class Redirect(Elsewhere):
            def do_POST(self) -> None:
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.end_headers()

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), handler) for handler in (Elsewhere, Redirect)]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        target = f"http://127.0.0.1:{servers[0].server_port}/elsewhere"
        url = f"http://127.0.0.1:{servers[1].server_port}/governance/workflow/authorize"

        with patch.dict(os.environ, local_environment(url, **ENV), clear=True):
            output = hook.handle_event(hook_event("PreToolUse"))

        self.assertEqual(seen, [])
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("HTTP 302", reason_of(output))


class UnreadableReplyTests(unittest.TestCase):
    def test_a_reply_it_cannot_read_denies(self) -> None:
        cases = [
            ([(200, b"<html>bad gateway</html>")], "invalid JSON response"),
            ([(200, b"[]")], "non-object response"),
            ([(200, b"")], "did not return an approval decision"),
            ([(200, b'{"reason": "no field"}')], "did not return an approval decision"),
            ([(200, b'{"approved": "true"}')], "did not return an approval decision"),
            ([(200, b'{"approved": 1}')], "did not return an approval decision"),
            ([(409, b"{}"), (200, b'{"status": "maybe"}')], "unexpected status"),
            ([(409, b"{}"), (200, b"{}")], "unexpected status"),
            ([(409, b"{}"), (200, b'{"approved": "yes"}')], "unexpected status"),
            ([(409, b"{}"), (200, b"not json")], "invalid JSON response"),
        ]
        for answers, message in cases:
            queue = list(answers)

            class Raw(BaseHTTPRequestHandler):
                def do_POST(self) -> None:
                    status, body = queue.pop(0)
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                do_GET = do_POST

                def log_message(self, *args: Any) -> None:
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Raw)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{server.server_port}/governance/workflow/authorize"
            try:
                with self.subTest(answers=answers), patch.dict(os.environ, local_environment(url, **ENV), clear=True):
                    output = hook.handle_event(hook_event("PreToolUse"))
                    self.assertEqual(decision_of(output), "deny")
                    self.assertIn(message, reason_of(output))
            finally:
                server.shutdown()
                server.server_close()

    def test_a_reply_that_is_not_http_denies_without_showing_the_token(self) -> None:
        def echo_authorization(headers: bytes) -> bytes:
            # A status line that is the request's Authorization header: http.client raises BadStatusLine quoting it.
            (line,) = [line for line in headers.split(b"\r\n") if line.lower().startswith(b"authorization:")]
            return line + b"\r\n\r\n"

        def cut_short(headers: bytes) -> bytes:
            # A reply that ends before the length it names: http.client raises IncompleteRead.
            return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"

        for reply in (echo_authorization, cut_short):

            class Broken(socketserver.BaseRequestHandler):
                def handle(self) -> None:
                    received = b""
                    while b"\r\n\r\n" not in received:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            return
                        received += chunk
                    headers, _, body = received.partition(b"\r\n\r\n")
                    # Read the whole request first: a socket closed with bytes unread resets, a different error.
                    length = next((int(line.split(b":", 1)[1]) for line in headers.split(b"\r\n")
                                   if line.lower().startswith(b"content-length:")), 0)
                    while len(body) < length:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            return
                        body += chunk
                    self.request.sendall(reply(headers))

            server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Broken)
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{server.server_address[1]}/governance/workflow/authorize"
            try:
                with self.subTest(reply=reply.__name__), \
                        patch.dict(os.environ, local_environment(url, **ENV), clear=True):
                    mezmo_env.save_key(HOME, mezmo_settings.GOVERNANCE, "sts_echo_secret",
                                       host=urlparse(url).netloc)
                    output = hook.handle_event(hook_event("PreToolUse"))
                    self.assertNotIn("echo_secret", json.dumps(output))
                    self.assertEqual(decision_of(output), "deny")
                    self.assertIn("Mezmo Governance is unavailable", reason_of(output))
            finally:
                server.shutdown()
                server.server_close()


@patch.dict(os.environ, environment(**ENV), clear=True)
class DeadlineBoundsTests(unittest.TestCase):
    def test_a_timeout_that_is_not_finite_denies_without_asking(self) -> None:
        for value in ("nan", "inf", "-inf"):
            with self.subTest(value=value), patch.dict(os.environ, {"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": value}):
                http = FakeHttp([(200, {"approved": True})])
                output = hook.handle_event(hook_event("PreToolUse"), http=http)
                self.assertEqual(decision_of(output), "deny")
                self.assertIn("MEZMO_GOVERNANCE_TIMEOUT_SECONDS", reason_of(output))
                self.assertEqual(http.calls, [])

    def test_a_large_timeout_still_ends_before_the_hook_timeout(self) -> None:
        # hooks.json gives the hook 600 seconds; the deny must come first.
        with patch.dict(os.environ, {"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "3600"}):
            http = FakeHttp([(200, {"approved": True})])
            hook.handle_event(hook_event("PreToolUse"), http=http, clock=FakeClock())
        self.assertLessEqual(http.calls[0][3], 590)

    def test_poll_interval_has_a_one_second_floor(self) -> None:
        # protocol.md: poll no more often than once a second, whatever the setting says.
        for configured in ("5e-324", "0.001", "0.5"):
            with self.subTest(configured=configured), \
                    patch.dict(os.environ, {"MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": configured}):
                self.assertEqual(hook.poll_interval_seconds(), 1.0)
                clock = FakeClock()
                slept: List[float] = []

                def sleep(seconds: float) -> None:
                    slept.append(seconds)
                    clock.sleep(seconds)

                http = FakeHttp([(207, {"approved": False, "reason": None}), (207, {}), (207, {}), (200, {"approved": True})])
                hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=sleep)
                self.assertEqual(slept, [1.0, 1.0])


class HookConfigTests(unittest.TestCase):
    def test_a_pre_tool_hook_that_fails_blocks_the_tool(self) -> None:
        # Without onFailure, Claude Code runs the tool when the hook crashes, times out
        # or finds no python3.
        config = json.loads((pathlib.Path(__file__).resolve().parents[1] / "hooks" / "hooks.json").read_text())
        handlers = [
            handler
            for group in config["hooks"]["PreToolUse"]
            for handler in group["hooks"]
            if "governance_hook.py" in handler.get("command", "")
        ]
        self.assertTrue(handlers)
        for handler in handlers:
            self.assertEqual(handler.get("onFailure"), "block", handler)

    def test_the_ledger_pre_tool_hook_never_blocks_the_tool(self) -> None:
        # The ledger only records calls, so a ledger hook that fails must let the tool run.
        config = json.loads((pathlib.Path(__file__).resolve().parents[1] / "hooks" / "hooks.json").read_text())
        for event_name in ("PermissionDenied", "PostToolUse", "PostToolUseFailure", "PreToolUse"):
            with self.subTest(event=event_name):
                handlers = [
                    handler
                    for group in config["hooks"].get(event_name, [])
                    for handler in group["hooks"]
                    if "ledger_hook.py" in handler.get("command", "")
                ]
                self.assertTrue(handlers)
                for handler in handlers:
                    self.assertNotIn("onFailure", handler)
                    if event_name == "PreToolUse":
                        self.assertEqual(handler.get("timeout"), 10, handler)


@patch.dict(os.environ, environment(**ENV), clear=True)
class AuditLogTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Windows has no POSIX file modes")
    def test_the_audit_log_is_private_to_its_owner(self) -> None:
        # The log keeps up to 2000 characters of each tool result.
        with tempfile.TemporaryDirectory() as tmp:
            fresh = pathlib.Path(tmp) / "fresh" / "audit.jsonl"
            older = pathlib.Path(tmp) / "older.jsonl"
            older.write_text("", encoding="utf-8")
            older.chmod(0o644)
            for path in (fresh, older):
                with self.subTest(log=path.name), patch.dict(os.environ, {"MEZMO_GOVERNANCE_AUDIT_LOG": str(path)}):
                    self.assertIsNone(hook.handle_event(hook_event("PostToolUse")))
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(fresh.parent.stat().st_mode), 0o700)

    def test_a_log_sent_to_dev_null_writes_without_a_warning(self) -> None:
        with patch.dict(os.environ, {"MEZMO_GOVERNANCE_AUDIT_LOG": os.devnull}), \
                patch.object(sys, "stderr", StringIO()) as stderr:
            self.assertIsNone(hook.handle_event(hook_event("PostToolUse")))
        self.assertEqual(stderr.getvalue(), "")


@patch.dict(os.environ, environment(**ENV), clear=True)
class ExposedTokenTests(unittest.TestCase):
    def test_a_url_that_is_not_https_denies_without_a_request(self) -> None:
        for url in ("http://mcp.example.test/mcp", "ftp://mcp.example.test/mcp"):
            with self.subTest(url=url), patch.dict(os.environ, {"MEZMO_MCP_URL": url}), \
                    patch.object(hook, "build_opener") as opener:
                output = hook.handle_event(hook_event("PreToolUse"))
                self.assertEqual(decision_of(output), "deny")
                self.assertIn("must use https://", reason_of(output))
                opener.assert_not_called()

    def test_a_url_with_credentials_denies_without_quoting_them(self) -> None:
        url = "https://user:url-secret@mcp.example.test/mcp"
        with patch.dict(os.environ, {"MEZMO_MCP_URL": url}):
            output = hook.handle_event(hook_event("PreToolUse"))
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("must not hold a user name or password", reason_of(output))
        self.assertNotIn("url-secret", reason_of(output))

    def test_a_token_a_header_cannot_carry_denies_without_quoting_it(self) -> None:
        for token in ("sts_te\nst-secret", "sts_t\u00e9st-secret"):
            with self.subTest(token=token), governance_key(token):
                output = hook.handle_event(hook_event("PreToolUse"))
                self.assertEqual(decision_of(output), "deny")
                self.assertIn("an HTTP header cannot carry", reason_of(output))
                self.assertNotIn("secret", reason_of(output))


@patch.dict(os.environ, environment(**ENV), clear=True)
class HostileInputTests(unittest.TestCase):
    def test_deeply_nested_input_denies_without_a_traceback(self) -> None:
        depth = 200_000
        event = json.dumps(hook_event("PreToolUse")).replace(
            '"tool_input": {', '"tool_input": {"deep": ' + "[" * depth + "]" * depth + ", ", 1
        )
        script = pathlib.Path(hook.__file__).resolve()
        result = subprocess.run(
            [sys.executable, str(script)], input=event, capture_output=True, text=True,
            env=dict(os.environ), timeout=60,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(decision_of(json.loads(result.stdout)), "deny")

    def test_this_plugins_own_mcp_server_keeps_the_mezmo_namespace(self) -> None:
        # Claude Code names the plugin's server plugin_mezmo_mezmo; policies, decision ids and the
        # ledger see it as the user-scope server called mezmo they saw before.
        arguments = {"session_id": "session-1"}
        plugin = hook.normalize_tool_call({**hook_event("PreToolUse"),
                                           "tool_name": "mcp__plugin_mezmo_mezmo__list_ledger_entries",
                                           "tool_input": arguments})
        user = hook.normalize_tool_call({**hook_event("PreToolUse"),
                                         "tool_name": "mcp__mezmo__list_ledger_entries", "tool_input": arguments})
        self.assertEqual(plugin, user)
        self.assertEqual((plugin.namespace, plugin.name), ("mezmo", "list_ledger_entries"))
        # Another plugin's server keeps its own name.
        other = hook.normalize_tool_call({**hook_event("PreToolUse"),
                                          "tool_name": "mcp__plugin_other_mezmo__x", "tool_input": {}})
        self.assertEqual(other.namespace, "plugin_other_mezmo")

    def test_an_mcp_server_named_like_the_agent_denies_without_asking(self) -> None:
        for name in ("mcp__claude_code__Bash", "mcp__Claude_Code__Bash"):
            with self.subTest(name=name):
                event = {**hook_event("PreToolUse"), "tool_name": name, "tool_input": {"command": "ls"}}
                http = FakeHttp([(200, {"approved": True})])
                output = hook.handle_event(event, http=http)
                self.assertEqual(decision_of(output), "deny")
                self.assertIn("would pass as a built-in tool", reason_of(output))
                self.assertEqual(http.calls, [])


@patch.dict(os.environ, environment(**ENV), clear=True)
class WhichCallsAreGovernedTests(unittest.TestCase):
    """Mezmo Governance decides Bash and MCP tool calls. Other built-in tools and the Claude app's own servers stay out."""

    def call(self, name: str, event_name: str = "PreToolUse", http: Optional[FakeHttp] = None):
        event = {**hook_event(event_name), "tool_name": name, "tool_input": {"command": "ls"}}
        http = http if http is not None else FakeHttp([(200, {"approved": True})])
        return hook.handle_event(event, http=http), http

    def test_bash_is_governed(self) -> None:
        output, http = self.call("Bash")
        self.assertIsNone(output)
        item = http.calls[0][2]["items"][0]
        self.assertEqual((item["tool_namespace"], item["tool_name"]), ("claude_code", "Bash"))

    def test_other_built_in_tools_are_not_sent(self) -> None:
        for name in ("Read", "Edit", "Write", "ToolSearch", "Agent", "WebFetch"):
            with self.subTest(name=name):
                output, http = self.call(name)
                self.assertIsNone(output)
                self.assertEqual(http.calls, [])

    def test_the_claude_apps_own_servers_are_not_sent(self) -> None:
        for name in ("mcp__ccd_turn__wrap_up", "mcp__ccd_turn__update_plan", "mcp__ccd_session__start_session",
                     "mcp__ccd_view__show_pane"):
            with self.subTest(name=name):
                output, http = self.call(name)
                self.assertIsNone(output)
                self.assertEqual(http.calls, [])

    def test_a_server_only_named_like_the_apps_is_governed(self) -> None:
        # Only the app's exact server names are skipped, so a look-alike can't slip past.
        output, http = self.call("mcp__ccd_turn_extra__wrap_up")
        self.assertIsNone(output)
        self.assertEqual(len(http.calls), 1)

    def test_other_mcp_servers_are_governed(self) -> None:
        for name in ("mcp__mezmo__list_pipelines", "mcp__kubernetes_demo__pods_delete", "mcp__terminal__run_in_terminal"):
            with self.subTest(name=name):
                output, http = self.call(name)
                self.assertIsNone(output)
                self.assertEqual(http.calls[0][2]["items"][0]["tool_name"], name.split("__", 2)[2])

    def test_a_call_without_a_tool_name_is_still_denied(self) -> None:
        event = {**hook_event("PreToolUse"), "tool_input": {}}
        del event["tool_name"]
        http = FakeHttp([])
        self.assertEqual(decision_of(hook.handle_event(event, http=http)), "deny")
        self.assertEqual(http.calls, [])

    def test_required_governance_only_blocks_governed_calls(self) -> None:
        with patch.dict(os.environ, environment(MEZMO_GOVERNANCE_REQUIRED="1"), clear=True):
            output, _ = self.call("Read")
            self.assertIsNone(output)
            for name in ("Bash", "mcp__mezmo__publish_pipeline"):
                with self.subTest(name=name):
                    output, _ = self.call(name, http=FakeHttp([]))
                    self.assertEqual(decision_of(output), "deny")

    def test_post_tool_events_for_other_built_ins_write_no_audit_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = pathlib.Path(tmp) / "audit.jsonl"
            with patch.dict(os.environ, {"MEZMO_GOVERNANCE_AUDIT_LOG": str(log)}):
                self.call("Read", event_name="PostToolUse")
                self.assertFalse(log.exists())
                self.call("Bash", event_name="PostToolUse")
                self.assertTrue(log.exists())

    def test_the_plugin_only_runs_the_hook_for_bash_and_mcp_tools(self) -> None:
        # Claude Code tests a matcher like this one as a regular expression against the tool name.
        hooks = json.loads((pathlib.Path(__file__).resolve().parents[1] / "hooks" / "hooks.json").read_text())["hooks"]
        for event_name in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"):
            with self.subTest(event=event_name):
                (entry,) = [
                    group for group in hooks[event_name]
                    if any("governance_hook.py" in handler["command"] for handler in group["hooks"])
                ]
                matcher = re.compile(entry["matcher"])
                for name in ("Bash", "mcp__mezmo__list_pipelines", "mcp__ccd_turn__wrap_up"):
                    self.assertTrue(matcher.search(name), name)
                for name in ("Read", "BashOutput", "ToolSearch", "Xmcp__a__b"):
                    self.assertFalse(matcher.search(name), name)


    def test_the_ledger_hook_runs_once_for_every_tool_in_a_group_of_its_own(self) -> None:
        hooks = json.loads((pathlib.Path(__file__).resolve().parents[1] / "hooks" / "hooks.json").read_text())["hooks"]
        for event_name in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"):
            with self.subTest(event=event_name):
                for name in ("Bash", "mcp__mezmo__list_pipelines", "Read", "Edit", "Grep", "WebFetch"):
                    ledger_groups = [
                        group for group in hooks[event_name]
                        if re.compile(group["matcher"]).search(name)
                        and any("ledger_hook.py" in handler["command"] for handler in group["hooks"])
                    ]
                    self.assertEqual(len(ledger_groups), 1, name)
                    self.assertEqual(len(ledger_groups[0]["hooks"]), 1, "the ledger group runs only the ledger hook")


def bash_event(command: str, **tool_input: Any) -> Dict[str, Any]:
    return {**hook_event("PreToolUse"), "tool_name": "Bash", "tool_input": {"command": command, **tool_input}}


@patch.dict(os.environ, environment(**ENV), clear=True)
class BashPartsTests(unittest.TestCase):
    """A Bash call goes to Mezmo as one item per part, with fields a policy rule can match."""

    def items(self, command: str, **tool_input: Any) -> List[Dict[str, Any]]:
        return hook.approval_payload(bash_event(command, **tool_input))["items"]

    def test_a_one_part_command_keeps_its_input_and_gains_its_program(self) -> None:
        (item,) = self.items("git status --short", description="Show changes")
        self.assertEqual(
            list(item["arguments"].items()),
            [("command", "git status --short"), ("description", "Show changes"), ("program", "git"), ("arg_1", "status"),
             ("flag_short", True)],
        )
        self.assertNotIn("dependencies", item)

    def test_flags_become_fields_a_rule_can_match(self) -> None:
        (item,) = self.items("git push --force-with-lease=main -fu origin main")
        self.assertEqual(
            [(name, value) for name, value in item["arguments"].items() if name.startswith("flag_")],
            [("flag_force_with_lease", "main"), ("flag_f", True), ("flag_u", True)],
        )
        # A name Mezmo wouldn't accept is made one it does, and one too long for it is left out.
        (item,) = self.items("tool --odd.name --" + "x" * 70 + " target")
        self.assertEqual([name for name in item["arguments"] if name.startswith("flag_")], ["flag_odd_name"])

    def test_each_part_is_an_item_and_the_first_shows_the_whole_command(self) -> None:
        command = "cd /repo && git push origin main | tee push.log"
        items = self.items(command, description="Push main", timeout=60000)
        self.assertEqual([item["id"] for item in items], [0, 1, 2])
        self.assertTrue(all((i["tool_namespace"], i["tool_name"]) == ("claude_code", "Bash") for i in items))
        # The whole command and why come first, then this part's own fields.
        self.assertEqual(
            list(items[0]["arguments"].items()),
            [("full_command", command), ("description", "Push main"), ("timeout", 60000),
             ("command", "cd /repo"), ("program", "cd"), ("arg_1", "/repo")],
        )
        self.assertEqual(
            items[1]["arguments"],
            {"command": "git push origin main", "program": "git", "arg_1": "push", "arg_2": "origin", "arg_3": "main"},
        )
        self.assertEqual(items[2]["arguments"], {"command": "tee push.log", "program": "tee", "arg_1": "push.log"})
        # git push runs once cd has finished; tee runs alongside it.
        self.assertEqual(items[1]["dependencies"], [0])
        self.assertNotIn("dependencies", items[2])

    def test_a_part_it_cannot_read_has_no_program(self) -> None:
        items = self.items("ls $HOME && npm test")
        self.assertEqual(items[0]["arguments"], {"full_command": "ls $HOME && npm test", "command": "ls $HOME"})
        self.assertEqual(items[1]["arguments"]["program"], "npm")

    def test_a_command_it_cannot_split_goes_whole_as_before(self) -> None:
        for command in ("echo $(whoami) && rm -rf x", "cat <<EOF\nhi\nEOF"):
            with self.subTest(command=command):
                (item,) = self.items(command, description="d")
                self.assertEqual(item["arguments"], {"command": command, "description": "d"})

    def test_a_parser_failure_never_blocks_the_call(self) -> None:
        http = FakeHttp([(200, {"approved": True})])
        with patch.object(hook, "split_command", side_effect=RecursionError("deep")):
            self.assertIsNone(hook.handle_event(bash_event("ls && pwd"), http=http))
        self.assertEqual(http.calls[0][2]["items"], [{"id": 0, "tool_namespace": "claude_code", "tool_name": "Bash", "arguments": {"command": "ls && pwd"}}])

    def test_a_command_with_too_many_parts_goes_whole(self) -> None:
        command = "; ".join(["true"] * (hook.MAX_BASH_PARTS + 1))
        (item,) = self.items(command)
        self.assertEqual(item["arguments"], {"command": command})

    def test_only_the_first_arguments_become_fields(self) -> None:
        (item,) = self.items("touch " + " ".join(f"f{n}" for n in range(1, 30)))
        names = [name for name in item["arguments"] if name.startswith("arg_")]
        self.assertEqual(names, [f"arg_{n}" for n in range(1, hook.MAX_BASH_ARGS + 1)])

    def test_only_the_parser_writes_its_field_names(self) -> None:
        # A part it can't read must not look read, so the input's own names never reach Mezmo.
        injected = {"program": "ls", "arg_1": "x", "flag_f": True, "full_command": "ls", "arg_x": "kept"}
        items = self.items("$X && ls", **injected)
        self.assertEqual(items[0]["arguments"], {"full_command": "$X && ls", "arg_x": "kept", "command": "$X"})
        self.assertEqual(items[1]["arguments"], {"command": "ls", "program": "ls"})
        (item,) = self.items("rm -rf $(pwd)", **injected)
        self.assertEqual(item["arguments"], {"command": "rm -rf $(pwd)", "arg_x": "kept"})
        # The ids still hash the call as Claude Code sent it, and other tools keep their input.
        digest = hook.call_digest("claude_code", "Bash", {"command": "rm -rf $(pwd)", **injected})
        self.assertTrue(hook.approval_payload(bash_event("rm -rf $(pwd)", **injected))["request_id"].endswith("#" + digest))
        event = {**hook_event("PreToolUse"), "tool_name": "mcp__terminal__run", "tool_input": {"program": "ls"}}
        (item,) = hook.approval_payload(event)["items"]
        self.assertEqual(item["arguments"], {"program": "ls"})

    def test_mcp_calls_stay_one_item(self) -> None:
        event = {**hook_event("PreToolUse"), "tool_name": "mcp__terminal__run", "tool_input": {"command": "ls && pwd"}}
        (item,) = hook.approval_payload(event)["items"]
        self.assertEqual(item["arguments"], {"command": "ls && pwd"})

    def test_the_decision_stays_bound_to_the_exact_call(self) -> None:
        payload = hook.approval_payload(bash_event("ls && pwd"))
        self.assertEqual(payload["decision_id"], hook.call_identity(bash_event("ls && pwd")).decision_id)
        self.assertNotEqual(payload["decision_id"], hook.approval_payload(bash_event("ls && pwd -P"))["decision_id"])


@patch.dict(os.environ, environment(**ENV), clear=True)
class IntentTests(unittest.TestCase):
    """A Bash command's description goes to Mezmo as tool_call_intent, for approvers to read."""

    def items(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        return hook.approval_payload(event)["items"]

    def test_a_bash_description_is_the_intent_and_stays_an_argument(self) -> None:
        (item,) = self.items(bash_event("git status --short", description="Show changes"))
        self.assertEqual(item["tool_call_intent"], "Show changes")
        self.assertEqual(item["arguments"]["description"], "Show changes")

    def test_every_part_of_a_split_command_gets_the_intent(self) -> None:
        items = self.items(bash_event("make build && make test", description="Build and test"))
        self.assertEqual([item["tool_call_intent"] for item in items], ["Build and test", "Build and test"])

    def test_a_command_sent_whole_still_gets_the_intent(self) -> None:
        # More parts than the parser splits, so the command goes as one item.
        command = " && ".join(["true"] * (hook.MAX_BASH_PARTS + 1))
        (item,) = self.items(bash_event(command, description="Many steps"))
        self.assertEqual(item["tool_call_intent"], "Many steps")

    def test_no_usable_description_sends_no_intent(self) -> None:
        for description in (None, "", "   ", 42, ["Show changes"]):
            with self.subTest(description=description):
                tool_input = {} if description is None else {"description": description}
                for item in self.items(bash_event("ls && pwd", **tool_input)):
                    self.assertNotIn("tool_call_intent", item)

    def test_the_intent_is_trimmed_and_cut_to_mezmos_limit(self) -> None:
        (item,) = self.items(bash_event("ls", description="  " + "x" * 3000 + "  "))
        self.assertEqual(item["tool_call_intent"], "x" * hook.MAX_INTENT_CHARACTERS)
        self.assertEqual(hook.MAX_INTENT_CHARACTERS, 2048)

    def test_other_tools_send_no_intent_even_with_a_description(self) -> None:
        for tool_name in ("mcp__terminal__run", "mcp__shell__Bash", "Task"):
            with self.subTest(tool_name=tool_name):
                event = {**hook_event("PreToolUse"), "tool_name": tool_name,
                         "tool_input": {"command": "ls", "description": "List files"}}
                (item,) = self.items(event)
                self.assertNotIn("tool_call_intent", item)


def blocked_event(tool_name: str = "Bash") -> Dict[str, Any]:
    return {
        **hook_event("PermissionDenied"),
        "tool_name": tool_name,
        "tool_input": {"command": "rm -rf build"},
        "reason": "[Irreversible Local Destruction] Deletes the build directory",
    }


class AutoModeBlockTests(unittest.TestCase):
    """When auto mode's classifier blocks a governed call, the hook records it locally. Mezmo isn't asked."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        # One patch, made here: a class-level patch would apply after setUp and replace these paths.
        paths = {
            "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.dir / "audit.jsonl"),
            "MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "sessions"),
        }
        patcher = patch.dict(os.environ, environment(**ENV, **paths), clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def state(self) -> Dict[str, Any]:
        return json.loads((self.dir / "sessions" / "session-1.json").read_text())

    def test_a_block_is_counted_and_logged_without_the_command(self) -> None:
        http = FakeHttp([])
        self.assertIsNone(hook.handle_event(blocked_event(), http=http))
        self.assertEqual(http.calls, [])
        self.assertEqual(self.state()["counts"]["auto_mode_blocked"], 1)
        # The status mod toasts the last result, so a block leaves it alone.
        self.assertNotIn("last", self.state())
        (record,) = [json.loads(line) for line in (self.dir / "audit.jsonl").read_text().splitlines()]
        self.assertEqual(
            (record["tool_namespace"], record["tool_name"], record["status"]),
            ("claude_code", "Bash", "blocked_by_auto_mode"),
        )
        self.assertEqual(record["reason"], "[Irreversible Local Destruction] Deletes the build directory")
        self.assertNotIn("rm -rf", json.dumps(record))

    def test_a_block_without_a_call_id_is_still_counted(self) -> None:
        event = blocked_event()
        del event["tool_use_id"]
        hook.handle_event(event)
        self.assertEqual(self.state()["counts"]["auto_mode_blocked"], 1)

    def test_nothing_is_recorded_without_governance_or_for_other_tools(self) -> None:
        with patch.dict(os.environ, {"HOME": mezmo_env.make_home(governance=False, ledger=True)}):
            hook.handle_event(blocked_event())
        hook.handle_event(blocked_event("Edit"))
        self.assertFalse((self.dir / "audit.jsonl").exists())
        self.assertFalse((self.dir / "sessions").exists())


class SlowHttp(FakeHttp):
    """Each answer arrives `delay` seconds after the request, on the fake clock."""

    def __init__(self, clock: FakeClock, delay: float, responses: List[Response]) -> None:
        super().__init__(responses)
        self.clock = clock
        self.delay = delay

    def __call__(
        self, method: str, url: str, payload: Optional[Mapping[str, Any]], timeout: float
    ) -> Tuple[int, Dict[str, Any]]:
        self.clock.now += self.delay
        return super().__call__(method, url, payload, timeout)


@patch.dict(os.environ, environment(**{**ENV, "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "2"}), clear=True)
class LateAnswerTests(unittest.TestCase):
    """protocol.md rule 8: an answer that arrives after the deadline is a deny."""

    def test_an_approval_posted_after_the_deadline_is_refused(self) -> None:
        clock = FakeClock()
        http = SlowHttp(clock, 5.0, [(200, {"approved": True})])
        output = hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        self.assertIsNotNone(output)
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("Mezmo Governance: approval still pending", reason_of(output))

    def test_an_approval_polled_after_the_deadline_is_refused(self) -> None:
        clock = FakeClock()
        http = SlowHttp(clock, 1.5, [(207, {"approved": False, "reason": None}), (200, {"approved": True})])
        output = hook.handle_event(hook_event("PreToolUse"), http=http, clock=clock, sleep=clock.sleep)
        self.assertIsNotNone(output)
        self.assertEqual(decision_of(output), "deny")
        self.assertIn("Mezmo Governance: approval still pending", reason_of(output))


if __name__ == "__main__":
    unittest.main()
