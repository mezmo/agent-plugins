"""Tests for the LangChain Mezmo Governance client."""

from __future__ import annotations

import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mezmo_governance.client import (  # noqa: E402
    GovernanceError,
    approval_payload,
    authorize,
    call_digest,
    call_identity,
    httpx_json,
    poll_interval_seconds,
    split_tool_name,
    timeout_seconds,
)

ENV = {
    "MEZMO_GOVERNANCE_URL": "https://api.example.test/governance/workflow/authorize",
    "MEZMO_GOVERNANCE_TOKEN": "sts_test",
    "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "30",
    "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "1",
}


class FakeHttp:
    def __init__(self, responses: list[tuple[int, dict[str, Any]] | BaseException]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str, Mapping[str, Any] | None, float]] = []

    async def __call__(
        self,
        method: str,
        url: str,
        payload: Mapping[str, Any] | None,
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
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

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


class ClientTests(unittest.IsolatedAsyncioTestCase):
    def test_split_mcp_names(self) -> None:
        self.assertEqual(
            split_tool_name("mcp__kubernetes_demo__pods_delete"),
            ("kubernetes_demo", "pods_delete"),
        )
        self.assertEqual(split_tool_name("echo"), ("langchain", "echo"))

    def test_an_mcp_tool_name_keeps_the_double_underscores_after_the_server(self) -> None:
        self.assertEqual(split_tool_name("mcp__files__read__all"), ("files", "read__all"))

    def test_an_mcp_server_named_like_the_agent_is_refused(self) -> None:
        # Its tools would pass as the agent's own, such as its shell tool.
        for name in ("mcp__langchain__Bash", "mcp__LangChain__Bash", "mcp__LANGCHAIN__x__y"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(GovernanceError, "built-in"):
                    split_tool_name(name)
                with self.assertRaisesRegex(GovernanceError, "built-in"):
                    approval_payload(
                        session_id="sess-1",
                        tool_call_id="call-1",
                        tool_name=name,
                        arguments={},
                        tool_namespace="files",
                    )
        # A server whose name only contains the agent's is its own namespace.
        self.assertEqual(split_tool_name("mcp__langchain_files__read"), ("langchain_files", "read"))

    def test_identity_and_payload(self) -> None:
        decision_id, request_id = call_identity("sess-1", "call-1", "langchain", "echo", {"text": "hi"})
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
            matched_pattern="*",
        )
        self.assertEqual(
            request_id,
            "langchain:sess-1:call-1#" + call_digest("langchain", "echo", {"text": "hi"}),
        )
        self.assertEqual(payload["decision_id"], decision_id)
        self.assertEqual(payload["origin"]["kind"], "langchain_middleware")
        self.assertEqual(payload["origin"]["matched_pattern"], "*")
        self.assertEqual(payload["items"][0]["tool_namespace"], "langchain")

    def test_an_mcp_tool_is_renamed_in_the_request_item_only(self) -> None:
        for given, options, sent in (
            ("mcp__files__pods.list", {}, ("files", "pods_list")),
            ("pods.list", {"tool_namespace": "files", "mcp_tool": True}, ("files", "pods_list")),
            # Not known to be an MCP tool, so it goes as it is.
            ("pods.list", {}, ("langchain", "pods.list")),
        ):
            with self.subTest(given=given, options=options):
                payload = approval_payload(session_id="s", tool_call_id="c", tool_name=given, arguments={}, **options)
                item = payload["items"][0]
                self.assertEqual((item["tool_namespace"], item["tool_name"]), sent)
                self.assertTrue(payload["request_id"].endswith("#" + call_digest(sent[0], "pods.list", {})))

    def test_default_payload_has_only_protocol_fields(self) -> None:
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
            matched_pattern="*",
        )
        self.assertEqual(
            set(payload),
            {"version", "decision_id", "request_id", "scope", "origin", "items"},
        )
        self.assertEqual(
            set(payload["items"][0]),
            {"id", "tool_namespace", "tool_name", "arguments"},
        )

    def test_long_ids_and_intent_fit_mezmo_limits(self) -> None:
        # Mezmo answers HTTP 400 to a request_id over 128 or an intent over 2048 characters.
        decision_id, request_id = call_identity("s" * 150, "call-1", "langchain", "echo", {})
        other_id, other_request = call_identity("s" * 150, "call-2", "langchain", "echo", {})
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={},
            intent="x" * 3000,
        )
        self.assertEqual(len(request_id), 128)
        self.assertTrue(request_id.endswith("#" + call_digest("langchain", "echo", {})))
        self.assertNotEqual(decision_id, other_id)
        self.assertNotEqual(request_id, other_request)
        self.assertEqual(len(payload["items"][0]["tool_call_intent"]), 2048)

    def test_intent_is_sent_only_when_given(self) -> None:
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
            intent="say hi",
        )
        self.assertEqual(payload["items"][0]["tool_call_intent"], "say hi")

    def test_a_blank_intent_is_not_sent(self) -> None:
        for intent in ("", "   ", None):
            with self.subTest(intent=intent):
                payload = approval_payload(
                    session_id="sess-1",
                    tool_call_id="call-1",
                    tool_name="echo",
                    arguments={"text": "hi"},
                    intent=intent,
                )
                self.assertNotIn("tool_call_intent", payload["items"][0])
                padded = approval_payload(
                    session_id="sess-1",
                    tool_call_id="call-1",
                    tool_name="echo",
                    arguments={"text": "hi"},
                    intent="  say hi  ",
                )
                self.assertEqual(padded["items"][0]["tool_call_intent"], "say hi")

    async def test_the_post_asks_for_a_poll_answer(self) -> None:
        # Without response_type=poll, Mezmo holds the POST open for a person.
        url = "https://api.example.test/governance/workflow/authorize"
        for configured, sent in (
            (url, f"{url}?response_type=poll"),
            (f"{url}?region=us", f"{url}?region=us&response_type=poll"),
            # The URL's own query text is kept byte for byte.
            (f"{url}?a=%7E&b=%20&c&d=1&e=2&d=3&f=x+y", f"{url}?a=%7E&b=%20&c&d=1&e=2&d=3&f=x+y&response_type=poll"),
            (f"{url}?a=1&response_type=sync&b=2", f"{url}?a=1&b=2&response_type=poll"),
            # Text a request line cannot carry is percent-encoded as UTF-8.
            (f"{url}?tenant=Montr\u00e9al", f"{url}?tenant=Montr%C3%A9al&response_type=poll"),
            (f"{url}?response%5Ftype=sync&a=1", f"{url}?a=1&response_type=poll"),
            (f"{url}?response_type=sync", f"{url}?response_type=poll"),
        ):
            with self.subTest(configured=configured), patch.dict(
                os.environ, {**ENV, "MEZMO_GOVERNANCE_URL": configured}
            ):
                http = FakeHttp([(200, {"approved": True})])
                await authorize({"decision_id": "decision-1"}, http=http)
                self.assertEqual((http.calls[0][0], http.calls[0][1]), ("POST", sent))

    @patch.dict(os.environ, ENV)
    async def test_allows(self) -> None:
        http = FakeHttp([(200, {"approved": True})])
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
        )
        decision = await authorize(payload, http=http)
        self.assertTrue(decision.approved)
        self.assertEqual(http.calls[0][0], "POST")

    @patch.dict(os.environ, ENV)
    async def test_denies(self) -> None:
        http = FakeHttp([(200, {"approved": False, "reason": "nope"})])
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
        )
        decision = await authorize(payload, http=http)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.reason, "nope")

    @patch.dict(os.environ, ENV)
    async def test_polls_after_timeout(self) -> None:
        http = FakeHttp(
            [
                TimeoutError("held"),
                (200, {"status": "pending", "reason": None}),
                (200, {"status": "approved", "reason": "ok"}),
            ]
        )
        clock = FakeClock()
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
        )
        decision = await authorize(
            payload,
            http=http,
            clock=clock,
            sleep=clock.sleep,
        )
        self.assertTrue(decision.approved)
        self.assertEqual(http.calls[1][0], "GET")

    @patch.dict(os.environ, ENV)
    async def test_a_call_sent_for_approval_polls_until_mezmo_decides(self) -> None:
        # Live Mezmo, 2026-10-16: a call sent for approval answers 207 with
        # approved false, polls 207 while pending, then 200 once decided.
        sent = {"approved": False, "reason": "No rule in this policy covers this request."}
        for approved in (True, False):
            with self.subTest(approved=approved):
                http = FakeHttp([(207, sent), (207, {"approved": False, "reason": None}), (200, {"approved": approved})])
                clock = FakeClock()

                decision = await authorize({"decision_id": "d"}, http=http, clock=clock, sleep=clock.sleep)

                self.assertIs(decision.approved, approved)
                self.assertEqual([call[0] for call in http.calls], ["POST", "GET", "GET"])

    @patch.dict(os.environ, ENV)
    async def test_polls_after_409(self) -> None:
        http = FakeHttp(
            [
                (409, {"code": "ECONFLICT"}),
                (200, {"status": "denied", "reason": "already decided"}),
            ]
        )
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
        )
        decision = await authorize(payload, http=http)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.reason, "already decided")

    @patch.dict(os.environ, ENV)
    async def test_waits_for_a_person_after_207(self) -> None:
        http = FakeHttp(
            [
                (207, {"approved": False}),
                (200, {"status": "pending", "reason": None}),
                (200, {"status": "approved", "reason": "looked it over"}),
            ]
        )
        clock = FakeClock()
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
        )
        decision = await authorize(
            payload,
            http=http,
            clock=clock,
            sleep=clock.sleep,
        )
        self.assertTrue(decision.approved)
        self.assertEqual(decision.reason, "looked it over")
        poll_url = f"{ENV['MEZMO_GOVERNANCE_URL']}?decision_id={payload['decision_id']}"
        self.assertEqual(
            [(method, url) for method, url, _, _ in http.calls],
            [("POST", ENV["MEZMO_GOVERNANCE_URL"] + "?response_type=poll"), ("GET", poll_url), ("GET", poll_url)],
        )
        self.assertEqual(clock.now, 1.0)

    @patch.dict(os.environ, ENV)
    async def test_polls_through_207_until_a_person_approves(self) -> None:
        # What Mezmo answers while a person decides: 207 with "approved": false,
        # on the POST and on each poll. Then 200 with the decision.
        http = FakeHttp(
            [
                (207, {"approved": False, "reason": "No rule in this policy covers this request."}),
                (207, {"approved": False, "reason": None}),
                (200, {"approved": True, "reason": "looked it over"}),
            ]
        )
        clock = FakeClock()
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
        )
        decision = await authorize(payload, http=http, clock=clock, sleep=clock.sleep)
        self.assertTrue(decision.approved)
        self.assertEqual(decision.reason, "looked it over")
        poll_url = f"{ENV['MEZMO_GOVERNANCE_URL']}?decision_id={payload['decision_id']}"
        self.assertEqual(
            [(method, url) for method, url, _, _ in http.calls],
            [("POST", ENV["MEZMO_GOVERNANCE_URL"] + "?response_type=poll"), ("GET", poll_url), ("GET", poll_url)],
        )
        self.assertEqual(clock.now, 1.0)

    @patch.dict(os.environ, ENV)
    async def test_a_person_denies_through_the_poll(self) -> None:
        http = FakeHttp([(207, {"approved": False}), (200, {"approved": False, "reason": "not today"})])
        clock = FakeClock()
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
        )
        decision = await authorize(payload, http=http, clock=clock, sleep=clock.sleep)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.reason, "not today")

    @patch.dict(os.environ, ENV)
    async def test_http_error_fails_closed(self) -> None:
        http = FakeHttp([(500, {})])
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
        )
        with self.assertRaises(GovernanceError):
            await authorize(payload, http=http)


    @patch.dict(os.environ, ENV)
    async def test_a_mezmo_error_shows_its_code_and_message(self) -> None:
        enoagent = {
            "status": 403,
            "code": "ENOAGENT",
            "message": "no agent is registered for these credentials",
        }
        noisy = {"code": "EINVAL", "message": "bad\nline\x1b[2J " + "x" * 500, "errors": ["secret-arg"]}
        cases = [
            (
                [(403, enoagent)],
                "Mezmo Governance returned HTTP 403 ENOAGENT: "
                "no agent is registered for these credentials",
            ),
            (
                [(409, {}), (401, {"code": "EAUTH", "message": "Unauthorized"})],
                "Mezmo Governance returned HTTP 401 EAUTH while polling: Unauthorized",
            ),
            ([(400, noisy)], "Mezmo Governance returned HTTP 400 EINVAL: bad line [2J xxx"),
        ]
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="echo",
            arguments={"text": "hi"},
        )
        for answers, message in cases:
            with self.subTest(answers=answers):
                with self.assertRaises(GovernanceError) as caught:
                    await authorize(payload, http=FakeHttp(answers))
                shown = str(caught.exception)
                self.assertIn(message, shown)
                # One line, bounded, and nothing beyond code and message.
                self.assertNotIn("\n", shown)
                self.assertNotIn("\x1b", shown)
                self.assertNotIn("x" * 201, shown)
                self.assertNotIn("secret-arg", shown)

class PolicyGovernance:
    """Keeps decisions by decision_id as Mezmo does: a second POST gets 409."""

    def __init__(self, denied_command: str) -> None:
        self.denied_command = denied_command
        self.decisions: dict[str, str] = {}

    async def __call__(
        self,
        method: str,
        url: str,
        payload: Mapping[str, Any] | None,
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        if method == "GET":
            return 200, {"status": self.decisions[url.split("decision_id=")[1]]}
        assert payload is not None
        decision_id = str(payload["decision_id"])
        if decision_id in self.decisions:
            return 409, {}
        command = payload["items"][0]["arguments"].get("command")
        status = "denied" if command == self.denied_command else "approved"
        self.decisions[decision_id] = status
        return 200, {"approved": status == "approved"}


class CallBindingTests(unittest.IsolatedAsyncioTestCase):
    """One tool call id with other arguments is another call, not a retry."""

    async def ask(self, governance: PolicyGovernance, command: str) -> bool:
        payload = approval_payload(
            session_id="sess-1",
            tool_call_id="call-1",
            tool_name="shell",
            arguments={"command": command},
        )
        with patch.dict(os.environ, ENV):
            return (await authorize(payload, http=governance)).approved

    async def test_changed_arguments_under_one_call_id_get_their_own_decision(self) -> None:
        governance = PolicyGovernance(denied_command="delete-important-data")

        self.assertTrue(await self.ask(governance, "ls"))
        self.assertFalse(await self.ask(governance, "delete-important-data"))
        self.assertEqual(sorted(governance.decisions.values()), ["approved", "denied"])

    async def test_a_retry_with_the_same_arguments_reuses_the_decision(self) -> None:
        governance = PolicyGovernance(denied_command="delete-important-data")

        self.assertTrue(await self.ask(governance, "ls"))
        self.assertTrue(await self.ask(governance, "ls"))
        self.assertEqual(list(governance.decisions.values()), ["approved"])


class LateHttp(FakeHttp):
    """Each response takes ``delay`` seconds on the fake clock."""

    def __init__(self, responses: list[tuple[int, dict[str, Any]]], clock: FakeClock, delay: float) -> None:
        super().__init__(responses)
        self.clock = clock
        self.delay = delay

    async def __call__(self, method: str, url: str, payload: Any, timeout: float) -> tuple[int, dict[str, Any]]:
        self.clock.now += self.delay
        return await super().__call__(method, url, payload, timeout)


PAYLOAD = approval_payload(
    session_id="sess-1",
    tool_call_id="call-1",
    tool_name="echo",
    arguments={"text": "hi"},
)


class LateResponseTests(unittest.IsolatedAsyncioTestCase):
    # A transport that ignores its timeout stands in for a response that lands
    # after the deadline: the decision must still be refused.
    @patch.dict(os.environ, ENV)
    async def test_approval_after_the_deadline_is_refused(self) -> None:
        clock = FakeClock()
        http = LateHttp([(200, {"approved": True})], clock, 31.0)
        with self.assertRaises(GovernanceError):
            await authorize(PAYLOAD, http=http, clock=clock, sleep=clock.sleep)

    @patch.dict(os.environ, ENV)
    async def test_poll_approval_after_the_deadline_is_refused(self) -> None:
        clock = FakeClock()
        http = LateHttp([(409, {}), (200, {"status": "approved"})], clock, 16.0)
        with self.assertRaises(GovernanceError):
            await authorize(PAYLOAD, http=http, clock=clock, sleep=clock.sleep)

    @patch.dict(os.environ, ENV)
    async def test_a_late_not_yet_answer_never_sleeps_past_the_deadline(self) -> None:
        # The 30 second deadline: a 404 or 207 that lands 0.6 s before it must
        # not sleep the full 1 s interval, measured before the request.
        for status in (404, 207):
            with self.subTest(status=status):
                clock = FakeClock()
                http = LateHttp([(409, {}), (status, {})], clock, 14.7)
                with self.assertRaisesRegex(GovernanceError, "still pending"):
                    await authorize(PAYLOAD, http=http, clock=clock, sleep=clock.sleep)
                self.assertLessEqual(clock.now, 30.0)


BODY = b'{"approved": true}' + b" " * 40


class DripHandler(BaseHTTPRequestHandler):
    """Sends a valid approval one byte every 50 ms."""

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        try:
            for index in range(len(BODY)):
                self.wfile.write(BODY[index : index + 1])
                self.wfile.flush()
                time.sleep(0.05)
        except OSError:
            pass

    def log_message(self, *args: object) -> None:
        pass


try:
    import httpx  # noqa: F401
except ImportError:
    httpx = None  # type: ignore[assignment]


@unittest.skipUnless(httpx is not None, "httpx is not installed")
class DripTests(unittest.IsolatedAsyncioTestCase):
    # httpx timeouts apply to each read; the deadline must bound the whole body.
    async def test_server_dripping_its_body_is_refused_at_the_deadline(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), DripHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = {
            **ENV,
            "MEZMO_GOVERNANCE_URL": f"http://127.0.0.1:{server.server_port}/governance/workflow/authorize",
            "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "0.5",
        }
        try:
            with patch.dict(os.environ, env):
                started = time.monotonic()
                with self.assertRaises(GovernanceError):
                    await authorize(PAYLOAD)
                self.assertLess(time.monotonic() - started, 2.0)
        finally:
            server.shutdown()
            server.server_close()



class RawHandler(BaseHTTPRequestHandler):
    """Replays the server's queued (status, body bytes) answers as they are."""

    def answer(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        status, body = self.server.answers.pop(0)  # type: ignore[attr-defined]
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = answer
    do_POST = answer

    def log_message(self, *args: object) -> None:
        pass


@unittest.skipUnless(httpx is not None, "httpx is not installed")
class UnreadableReplyTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_reply_it_cannot_read_fails_closed(self) -> None:
        cases = [
            ([(200, b"<html>bad gateway</html>")], "invalid JSON response"),
            ([(200, b"[]")], "non-object response"),
            ([(200, b"")], "invalid JSON response"),
            ([(200, b'{"reason": "no field"}')], "did not return an approval decision"),
            ([(200, b'{"approved": "true"}')], "did not return an approval decision"),
            ([(200, b'{"approved": 1}')], "did not return an approval decision"),
            ([(409, b"{}"), (200, b'{"status": "maybe"}')], "unexpected status"),
            ([(409, b"{}"), (200, b"{}")], "unexpected status"),
            ([(409, b"{}"), (200, b'{"approved": "yes"}')], "unexpected status"),
            ([(409, b"{}"), (200, b"not json")], "invalid JSON response"),
        ]
        for answers, message in cases:
            with self.subTest(answers=answers):
                server = ThreadingHTTPServer(("127.0.0.1", 0), RawHandler)
                server.answers = list(answers)  # type: ignore[attr-defined]
                threading.Thread(target=server.serve_forever, daemon=True).start()
                url = f"http://127.0.0.1:{server.server_port}/governance/workflow/authorize"
                try:
                    with patch.dict(os.environ, {**ENV, "MEZMO_GOVERNANCE_URL": url}):
                        with self.assertRaisesRegex(GovernanceError, message):
                            await authorize(PAYLOAD)
                finally:
                    server.shutdown()
                    server.server_close()


class RedirectHandler(BaseHTTPRequestHandler):
    """Replays queued (status, body, location) answers and records each request."""

    def answer(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append(self.headers.get("Authorization"))  # type: ignore[attr-defined]
        status, body, location = self.server.answers.pop(0)  # type: ignore[attr-defined]
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = answer
    do_POST = answer

    def log_message(self, *args: object) -> None:
        pass


def redirect_server(answers: list[tuple[int, bytes, str | None]]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    server.answers = list(answers)  # type: ignore[attr-defined]
    server.seen = []  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@unittest.skipUnless(httpx is not None, "httpx is not installed")
class RedirectTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_redirect_denies_and_never_sends_the_key_elsewhere(self) -> None:
        cases = [
            ([], b'{"approved": true}'),
            ([(409, b"{}", None)], b'{"status": "approved"}'),
        ]
        for before, approval in cases:
            with self.subTest(after_conflict=bool(before)):
                elsewhere = redirect_server([(200, approval, None)])
                target = f"http://127.0.0.1:{elsewhere.server_port}/governance/workflow/authorize"
                governance = redirect_server([*before, (302, b"{}", target)])
                url = f"http://127.0.0.1:{governance.server_port}/governance/workflow/authorize"
                try:
                    with patch.dict(os.environ, {**ENV, "MEZMO_GOVERNANCE_URL": url}):
                        with self.assertRaisesRegex(GovernanceError, "HTTP 302"):
                            await authorize(PAYLOAD)
                    self.assertEqual(len(governance.seen), len(before) + 1)  # type: ignore[attr-defined]
                    self.assertEqual(elsewhere.seen, [])  # type: ignore[attr-defined]
                finally:
                    for server in (governance, elsewhere):
                        server.shutdown()
                        server.server_close()


APPROVED = (200, {"approved": True})
SECRET = "hunter2"


class TransportSafetyTests(unittest.IsolatedAsyncioTestCase):
    async def test_plain_http_to_a_remote_host_is_refused_before_any_request(self) -> None:
        for url in (
            "http://api.example.test/governance/workflow/authorize",
            "http://192.0.2.10:8080/authorize",
            "ftp://api.example.test/authorize",
            "api.example.test/authorize",
            "https:///authorize",
        ):
            with self.subTest(url=url):
                http = FakeHttp([APPROVED])
                with patch.dict(os.environ, {**ENV, "MEZMO_GOVERNANCE_URL": url}):
                    with self.assertRaisesRegex(GovernanceError, "https://"):
                        await authorize(PAYLOAD, http=http)
                self.assertEqual(http.calls, [])

    async def test_plain_http_to_loopback_still_works(self) -> None:
        for url in (
            "http://127.0.0.1:8799/governance/workflow/authorize",
            "http://127.0.0.2/authorize",
            "http://localhost:8799/authorize",
            "http://[::1]:8799/authorize",
            "HTTP://LOCALHOST/authorize",
        ):
            with self.subTest(url=url):
                http = FakeHttp([APPROVED])
                with patch.dict(os.environ, {**ENV, "MEZMO_GOVERNANCE_URL": url}):
                    self.assertTrue((await authorize(PAYLOAD, http=http)).approved)

    async def test_a_url_with_a_password_is_refused_without_echoing_it(self) -> None:
        for url in (
            f"https://user:{SECRET}@api.example.test/authorize",
            f"http://user:{SECRET}@127.0.0.1:8799/authorize",
            f"https://user:{SECRET}@[::1/authorize",
        ):
            with self.subTest(url=url):
                http = FakeHttp([APPROVED])
                with patch.dict(os.environ, {**ENV, "MEZMO_GOVERNANCE_URL": url}):
                    with self.assertRaises(GovernanceError) as raised:
                        await authorize(PAYLOAD, http=http)
                self.assertNotIn(SECRET, str(raised.exception))
                self.assertEqual(http.calls, [])


@unittest.skipUnless(httpx is not None, "httpx is not installed")
class SecretInErrorTests(unittest.IsolatedAsyncioTestCase):
    async def test_no_failure_text_carries_the_token_or_the_url_secret(self) -> None:
        server = redirect_server([(200, b'{"approved": true}', None)] * 4)
        live = f"http://127.0.0.1:{server.server_port}/governance/workflow/authorize"
        cases = [
            (live, f"sts_{SECRET}\n# second line"),
            (live, f"sts_{SECRET}\r\nX-Injected: 1"),
            (f"http://127.0.0.1:{closed_port()}/a?token={SECRET}", "sts_test"),
        ]
        try:
            for url, token in cases:
                with self.subTest(url=url, token=token):
                    env = {**ENV, "MEZMO_GOVERNANCE_URL": url, "MEZMO_GOVERNANCE_TOKEN": token}
                    with patch.dict(os.environ, env):
                        with self.assertRaises(GovernanceError) as raised:
                            await authorize(PAYLOAD)
                    self.assertNotIn(SECRET, str(raised.exception))
            self.assertEqual(server.seen, [])  # type: ignore[attr-defined]
        finally:
            server.shutdown()
            server.server_close()


def closed_port() -> int:
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# Same bounds as the Python hooks: finish before a 600 s runtime kill, and
# never poll more than once a second.
MAX_TIMEOUT_SECONDS = 590.0
MIN_POLL_INTERVAL_SECONDS = 1.0
TIMEOUT = "MEZMO_GOVERNANCE_TIMEOUT_SECONDS"
POLL = "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS"


class DeadlineBoundsTests(unittest.TestCase):
    def seconds(self, name: str, configured: str) -> float:
        with patch.dict(os.environ, {**ENV, name: configured}):
            return timeout_seconds() if name == TIMEOUT else poll_interval_seconds()

    def test_timeout_at_or_above_the_hook_budget_is_capped(self) -> None:
        for configured in ("590", "600", "3600", "1e308"):
            with self.subTest(configured=configured):
                self.assertEqual(self.seconds(TIMEOUT, configured), MAX_TIMEOUT_SECONDS)

    def test_small_positive_timeouts_are_kept(self) -> None:
        for configured, expected in (("30", 30.0), ("5e-324", 5e-324)):
            with self.subTest(configured=configured):
                self.assertEqual(self.seconds(TIMEOUT, configured), expected)

    def test_rejects_seconds_that_are_not_finite_and_positive(self) -> None:
        for name in (TIMEOUT, POLL):
            for configured in ("0", "-0", "-1", "nan", "inf", "-inf", "", "ten"):
                with self.subTest(name=name, configured=configured):
                    with self.assertRaises(GovernanceError):
                        self.seconds(name, configured)

    def test_poll_interval_has_a_floor(self) -> None:
        for configured in ("5e-324", "0.001"):
            with self.subTest(configured=configured):
                self.assertEqual(self.seconds(POLL, configured), MIN_POLL_INTERVAL_SECONDS)
        self.assertEqual(self.seconds(POLL, "1e308"), 1e308)


class FakeHttpx:
    """Stands in for the httpx module: each request gets the next (status, body bytes)."""

    class TimeoutException(Exception):
        pass

    def __init__(self, answers: list[tuple[int, bytes]]) -> None:
        self.answers = list(answers)
        fake = self

        class Response:
            def __init__(self, status: int, content: bytes) -> None:
                self.status_code = status
                self.content = content

            def json(self) -> Any:
                import json

                return json.loads(self.content)

        class AsyncClient:
            def __init__(self, **_: Any) -> None:
                pass

            async def __aenter__(self) -> "AsyncClient":
                return self

            async def __aexit__(self, *_: Any) -> None:
                return None

            async def request(self, method: str, url: str, **_: Any) -> Response:
                return Response(*fake.answers.pop(0))

        self.AsyncClient = AsyncClient


class UnreadableErrorBodyTests(unittest.IsolatedAsyncioTestCase):
    """An empty or HTML body on a status other than 200 reads as {}, as in the hooks."""

    @patch.dict(os.environ, ENV)
    async def test_an_error_body_that_is_not_json_reads_as_empty(self) -> None:
        for status in (207, 401, 404, 409, 429, 500, 502, 503):
            for body in (b"", b"<html><body>Bad gateway</body></html>", b"[]", b"\n"):
                with self.subTest(status=status, body=body):
                    with patch.dict(sys.modules, {"httpx": FakeHttpx([(status, body)])}):
                        got = await httpx_json("GET", ENV["MEZMO_GOVERNANCE_URL"], None, 5.0)
                    self.assertEqual(got, (status, {}))

    @patch.dict(os.environ, ENV)
    async def test_a_200_body_that_is_not_a_json_object_still_fails(self) -> None:
        for body, message in ((b"", "invalid JSON"), (b"<html></html>", "invalid JSON"), (b"[]", "non-object")):
            with self.subTest(body=body):
                with patch.dict(sys.modules, {"httpx": FakeHttpx([(200, body)])}):
                    with self.assertRaisesRegex(GovernanceError, message):
                        await httpx_json("GET", ENV["MEZMO_GOVERNANCE_URL"], None, 5.0)

    @patch.dict(os.environ, ENV)
    async def test_a_503_with_an_html_body_names_the_status(self) -> None:
        fake = FakeHttpx([(503, b"<html>Service Unavailable</html>")])
        with patch.dict(sys.modules, {"httpx": fake}):
            with self.assertRaisesRegex(GovernanceError, "HTTP 503"):
                await authorize(PAYLOAD)

    @patch.dict(os.environ, ENV)
    async def test_a_207_with_an_empty_body_polls(self) -> None:
        fake = FakeHttpx([(207, b""), (200, b'{"approved": true}')])
        with patch.dict(sys.modules, {"httpx": fake}):
            decision = await authorize(PAYLOAD, sleep=FakeClock().sleep)
        self.assertTrue(decision.approved)


if __name__ == "__main__":
    unittest.main()
