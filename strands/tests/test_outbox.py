"""Ledger events that are turned away at first, and sent again."""
import atexit
import importlib.util
import os
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

if importlib.util.find_spec("strands") is None:
    raise unittest.SkipTest("Install strands/requirements.txt to run the Strands plugin tests")

import httpx
from strands import Agent
from test_investigation import Calls, claude_code_ledger, inspect
from test_plugin import server

from mezmo_strands import MezmoStrands, outbox

BUSY = (429, {}, {"Retry-After": "1"})


def setUpModule():
    atexit.unregister(outbox.flush_at_exit)


def events(requests):
    """The events of each Ledger request."""
    return [request[3] for request in requests if request[1] == "/v1/audit/events"]


def reply(status, body=None, headers=None):
    return httpx.Response(status, json=body, headers=headers)


class ResendTest(unittest.TestCase):
    def run_agent(self, url, *calls):
        plugin = MezmoStrands(mcp_url=url, ledger_token="ledger-key")
        agent = Agent(model=Calls(*(calls or [("inspect", {})])), tools=[inspect], callback_handler=None, plugins=[plugin])
        agent("Work the incident.")
        return plugin

    def test_events_ledger_turns_away_are_sent_again_together_and_unchanged(self):
        with server(audit_replies=[BUSY, BUSY]) as (url, requests):
            with self.assertLogs("mezmo_strands", "WARNING") as logs:
                plugin = self.run_agent(url)
            self.assertTrue(plugin.flush(5))
            started, ended, again = events(requests)
        self.assertEqual(again, [*started, *ended])
        self.assertEqual([event["event"] for event in again], ["agent.tool_call.started", "agent.tool_call.ran"])
        self.assertEqual({request[2] for request in requests}, {"Token ledger-key"})
        self.assertEqual(len(logs.output), 2)
        self.assertTrue(all("(HTTP 429)" in line and "sent again" in line for line in logs.output), logs.output)

    def test_they_are_sent_again_without_being_asked(self):
        with server(audit_replies=[BUSY, BUSY]) as (url, requests), patch.object(outbox, "FIRST_DELAY", 0.01):
            with self.assertLogs("mezmo_strands", "WARNING"):
                self.run_agent(url)
            deadline = time.monotonic() + 10
            while len(events(requests)) < 3 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(events(requests)[2]), 2)

    def test_the_agent_does_not_wait_for_the_resend(self):
        with server(audit_status=503) as (url, requests), self.assertLogs("mezmo_strands", "WARNING"):
            with patch.object(outbox, "FIRST_DELAY", 30.0):
                began = time.monotonic()
                plugin = self.run_agent(url)
                self.assertLess(time.monotonic() - began, 10)
                self.assertFalse(plugin.flush(0))

    def test_an_event_with_no_answer_is_sent_again(self):
        with server() as (url, requests):
            unanswered = httpx.AsyncClient.post

            async def lost(*args, **kwargs):
                await unanswered(*args, **kwargs)
                raise httpx.ReadTimeout("no answer")

            with patch.object(httpx.AsyncClient, "post", lost), self.assertLogs("mezmo_strands", "WARNING"):
                plugin = self.run_agent(url)
            self.assertTrue(plugin.flush(5))
            started, ended, again = events(requests)
        self.assertEqual(again, [*started, *ended])

    def test_events_ledger_refuses_for_good_are_not_sent_again(self):
        for status in (302, 400, 401, 403):
            with self.subTest(status=status), server(audit_status=status) as (url, requests):
                with self.assertLogs("mezmo_strands", "WARNING") as logs:
                    plugin = self.run_agent(url)
                self.assertTrue(plugin.flush(0))
                # Counted with the rest, so a redirect followed with the key would show.
                self.assertEqual([request[1] for request in requests], ["/v1/audit/events"] * 2)
                self.assertTrue(all("lost" in line for line in logs.output), logs.output)

    def test_only_the_rejected_events_of_a_resent_batch_go_again(self):
        partly = (207, {"events": [{"index": 0, "status": "accepted"}, {"index": 1, "status": "rejected"}]}, {})
        with server(audit_replies=[BUSY, BUSY, partly]) as (url, requests), patch.object(outbox, "FIRST_DELAY", 0.01):
            with self.assertLogs("mezmo_strands", "WARNING"):
                plugin = self.run_agent(url)
            self.assertTrue(plugin.flush(5))
            _, ended, both, last = events(requests)
        self.assertEqual((len(both), last), (2, ended))

    def test_a_resent_batch_refused_for_good_is_dropped_and_said(self):
        with server(audit_replies=[BUSY, BUSY, (400, {}, {})]) as (url, requests):
            with self.assertLogs("mezmo_strands", "WARNING") as logs:
                plugin = self.run_agent(url)
                self.assertTrue(plugin.flush(5))
            self.assertEqual(len(events(requests)), 3)
        self.assertIn("2 event(s)", logs.output[-1])
        self.assertIn("(HTTP 400)", logs.output[-1])

    def test_nothing_runs_in_the_background_while_ledger_takes_every_event(self):
        before = set(threading.enumerate())
        with server() as (url, _):
            plugin = self.run_agent(url)
            names = {thread.name for thread in set(threading.enumerate()) - before}
            self.assertNotIn(outbox.THREAD_NAME, names)
            self.assertTrue(plugin.flush(0))

    def test_what_is_left_is_sent_when_the_process_ends(self):
        script = (
            "import sys; from strands import Agent; from mezmo_strands import MezmoStrands\n"
            "from test_investigation import Calls, inspect\n"
            "plugin = MezmoStrands(mcp_url=sys.argv[1], ledger_token='ledger-key')\n"
            "Agent(model=Calls(('inspect', {})), tools=[inspect], callback_handler=None, plugins=[plugin])('Work.')\n"
        )
        tests = Path(__file__).resolve().parent
        with server(audit_replies=[BUSY, BUSY]) as (url, requests):
            done = subprocess.run(
                [sys.executable, "-c", script, url], capture_output=True, text=True, timeout=60, check=False,
                env={**os.environ, "PYTHONPATH": os.pathsep.join([str(tests.parent), str(tests)])},
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            started, ended, again = events(requests)
        self.assertEqual(again, [*started, *ended])


class OutboxTest(unittest.TestCase):
    def test_the_same_replies_are_worth_another_try_as_in_the_claude_code_plugin(self):
        ledger = claude_code_ledger()
        for status in range(200, 600):
            if status == 207:
                continue
            # A running application cannot change its key, so sending again after a 401 gets another 401.
            expected = ledger._retryable(status) and status != 401
            again, refused = outbox.sort_reply(reply(status), ["event"])
            self.assertEqual((bool(again), bool(refused)), (expected, not expected and status >= 300), status)
        self.assertEqual((outbox.MAX_KEPT_EVENTS, outbox.BATCH),
                         (ledger.LEDGER_SPOOL_MAX_LINES, ledger.LEDGER_DRAIN_BATCH))

    def test_a_partial_reply_is_read_event_by_event(self):
        entries = [{"index": 0, "status": "accepted"}, {"index": 1, "status": "rejected"}, {"index": 2, "status": "duplicate"}]
        self.assertEqual(outbox.sort_reply(reply(207, {"events": entries}), ["a", "b", "c", "d"]), (["b"], ["d"]))
        for body in (None, [], {"events": 3}, {"events": [1, {"index": [], "status": "accepted"}]}):
            self.assertEqual(outbox.sort_reply(reply(207, body), ["a"]), ([], ["a"]), body)
        self.assertEqual(outbox.sort_reply(httpx.Response(207, text="not JSON"), ["a"]), ([], ["a"]))

    def test_each_failure_waits_longer_and_never_less_than_ledger_asks(self):
        self.assertEqual([outbox.retry_delay(None, failures) for failures in (0, 1, 2, 5, 6, 5000)], [1, 2, 4, 32, 60, 60])
        for asked, failures, delay in (("7", 0, 7), ("0", 0, 1), ("1", 3, 8), ("99999", 0, 60), ("9" * 5000, 0, 60),
                                       ("-5", 0, 1), ("soon", 1, 2), ("Wed, 21 Oct 2026 07:28:00 GMT", 0, 1)):
            with self.subTest(asked=asked[:30]):
                self.assertEqual(outbox.retry_delay(reply(429, headers={"Retry-After": asked}), failures), delay)

    def test_a_batch_that_keeps_failing_stays_in_order_and_waits_longer_each_time(self):
        tries, replies = [], iter([reply(503), None, reply(503)])

        def post(batch):
            tries.append((time.monotonic(), list(batch)))
            return next(replies, reply(202))

        with patch.object(outbox, "FIRST_DELAY", 0.05), patch.object(outbox, "THREAD_NAME", "resend-test"):
            kept = outbox.Outbox(post)
            for number in range(3):
                kept.keep(number, None)
            thread = next(thread for thread in threading.enumerate() if thread.name == "resend-test")
            thread.join(10)
        # It ends by itself once nothing is left.
        self.assertFalse(thread.is_alive())
        self.assertEqual([batch for _, batch in tries], [[0, 1, 2]] * 4)
        times = [at for at, _ in tries]
        for waited, least in zip([later - at for at, later in zip(times, times[1:])], (0.05, 0.1, 0.2)):
            self.assertGreaterEqual(waited, least)

    def test_flush_tries_at_once_and_waits_for_what_is_on_its_way(self):
        posting, gate = threading.Event(), threading.Event()

        def post(batch):
            posting.set()
            gate.wait(10)
            return reply(202)

        with patch.object(outbox, "FIRST_DELAY", 30.0):
            kept = outbox.Outbox(post)
            kept.keep({}, None)
            self.assertFalse(kept.flush(0))
            self.assertTrue(posting.wait(10))
            self.assertFalse(kept.flush(0.05))
            gate.set()
            self.assertTrue(kept.flush(10))

    def test_it_keeps_the_latest_events_only(self):
        sent, gate = [], threading.Event()

        def post(batch):
            gate.wait(10)
            sent.extend(batch)
            return reply(202)

        kept = outbox.Outbox(post)
        total = outbox.MAX_KEPT_EVENTS + 30
        with self.assertLogs("mezmo_strands", "WARNING") as logs:
            for number in range(total):
                kept.keep({"number": number}, None)
        gate.set()
        self.assertTrue(kept.flush(10))
        self.assertEqual([event["number"] for event in sent], list(range(30, total)))
        self.assertIn("lost", logs.output[0])

    def test_new_events_do_not_put_off_the_resend(self):
        # Otherwise an agent that keeps being turned away would never send again.
        sent = []
        with patch.object(outbox, "FIRST_DELAY", 0.3):
            kept = outbox.Outbox(lambda batch: sent.append(len(batch)) or reply(202))
            began = time.monotonic()
            while not sent and time.monotonic() - began < 10:
                kept.keep({}, None)
                time.sleep(0.05)
        self.assertLess(time.monotonic() - began, 5)

    def test_events_kept_from_several_threads_are_each_sent_once(self):
        sent, replies = [], iter([reply(503), reply(503)])

        def post(batch):
            answer = next(replies, None) or reply(202)
            if answer.status_code == 202:
                sent.extend(event["number"] for event in batch)
            return answer

        with patch.object(outbox, "FIRST_DELAY", 0.001):
            kept = outbox.Outbox(post)
            threads = [
                threading.Thread(target=lambda first=first: [kept.keep({"number": first + n}, None) for n in range(40)])
                for first in (0, 40, 80, 120)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertTrue(kept.flush(10))
        self.assertEqual(sorted(sent), list(range(160)))

    def test_the_process_waits_for_all_of_them_together_when_it_ends(self):
        stuck = [outbox.Outbox(lambda batch: reply(503)) for _ in range(8)]
        for kept in stuck:
            kept.keep({}, None)
        began = time.monotonic()
        with patch.object(outbox, "EXIT_WAIT", 0.5), self.assertLogs("mezmo_strands", "WARNING") as logs:
            outbox.flush_at_exit()
        self.assertLess(time.monotonic() - began, 2.5)
        self.assertIn("8 event(s)", logs.output[-1])


if __name__ == "__main__":
    unittest.main()
