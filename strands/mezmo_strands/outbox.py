"""Ledger events that did not get through, kept in memory and sent again from a thread of their own."""

from __future__ import annotations

import atexit
import logging
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from typing import Any

import httpx

LOG = logging.getLogger(__name__)
THREAD_NAME = "mezmo-ledger-resend"
# The same limits as the Claude Code plugin's retry file.
MAX_KEPT_EVENTS = 200
BATCH = 10
# Seconds before the first try, doubled after each failure up to the longest wait.
FIRST_DELAY = 1.0
MAX_DELAY = 60.0
# How long the process may stay open at its end to send what is left.
EXIT_WAIT = 3.0


def sort_reply(response: httpx.Response, events: Sequence[Any]) -> tuple[list[Any], list[Any]]:
    """The events to send again and the events refused for good, by Ledger's reply to them."""
    status = response.status_code
    if status == 207:
        try:
            body = response.json()
        except ValueError:
            body = None
        entries = body.get("events") if isinstance(body, dict) else None
        statuses = {
            entry["index"]: entry.get("status") for entry in (entries if isinstance(entries, list) else [])
            if isinstance(entry, dict) and type(entry.get("index")) is int
        }
        # Ledger calls an event rejected when it could not queue it, and then keeps nothing of it.
        return (
            [event for index, event in enumerate(events) if statuses.get(index) == "rejected"],
            [event for index, event in enumerate(events)
             if statuses.get(index) not in ("accepted", "duplicate", "rejected")],
        )
    if 200 <= status < 300:
        return [], []
    if status in (408, 429) or status >= 500:
        return list(events), []
    return [], list(events)


def retry_delay(response: httpx.Response | None, failures: int) -> float:
    """Seconds to wait after a try that failed, when `failures` tries before it did too."""
    asked = response.headers.get("Retry-After", "") if response is not None else ""
    seconds = int(asked[:6]) if asked.isascii() and asked.isdigit() else 0
    return min(max(seconds, FIRST_DELAY * 2 ** min(failures, 10)), MAX_DELAY)


class Outbox:
    """Sends what it is given again until Ledger takes it or refuses it for good.

    `post` sends a batch and returns the reply, or None when there was no answer. It must not raise. The thread runs
    only while there is something to send.
    """

    def __init__(self, post: Callable[[list[Any]], httpx.Response | None]) -> None:
        self._post = post
        self._events: deque[Any] = deque()
        self._sending = 0
        self._failures = 0
        # When to try next, on the monotonic clock.
        self._due = 0.0
        self._thread: threading.Thread | None = None
        self._changed = threading.Condition()

    def keep(self, event: Any, response: httpx.Response | None) -> None:
        """Take an event that did not get through, with Ledger's reply to it if there was one."""
        with self._changed:
            if self._thread is None:
                self._due = time.monotonic() + retry_delay(response, 0)
            self._events.append(event)
            self._drop_oldest()
            if self._thread is None:
                # A daemon, so that a Ledger that stays down never holds the process open.
                thread = threading.Thread(target=self._run, name=THREAD_NAME, daemon=True)
                thread.start()
                self._thread = thread
                _running.add(self)

    def flush(self, timeout: float) -> bool:
        """Try now, and wait until nothing is left or the time is up. Returns whether nothing is left."""
        self.hurry()
        with self._changed:
            return self._changed.wait_for(lambda: not self.left(), timeout)

    def hurry(self) -> None:
        with self._changed:
            self._due = 0.0
            self._failures = 0
            self._changed.notify_all()

    def left(self) -> int:
        return len(self._events) + self._sending

    def _drop_oldest(self) -> None:
        over = len(self._events) - MAX_KEPT_EVENTS
        for _ in range(over):
            self._events.popleft()
        if over > 0:
            LOG.warning("Mezmo Ledger has not taken events for a while. The oldest %s event(s) are lost", over)

    def _run(self) -> None:
        while True:
            with self._changed:
                while self._events and (wait := self._due - time.monotonic()) > 0:
                    self._changed.wait(wait)
                if not self._events:
                    self._thread = None
                    _running.discard(self)
                    return
                batch = [self._events.popleft() for _ in range(min(BATCH, len(self._events)))]
                self._sending = len(batch)
            response = self._post(batch)
            again, refused = (batch, []) if response is None else sort_reply(response, batch)
            if refused:
                LOG.warning("Mezmo Ledger refused %s event(s) sent again (HTTP %s). They are lost",
                            len(refused), response.status_code)
            with self._changed:
                self._sending = 0
                if again:
                    self._events.extendleft(reversed(again))
                    self._drop_oldest()
                    self._due = time.monotonic() + retry_delay(response, self._failures)
                    self._failures += 1
                else:
                    self._failures = 0
                self._changed.notify_all()


# The outboxes with something to send.
_running: set[Outbox] = set()


@atexit.register
def flush_at_exit() -> None:
    """Give every outbox the same few seconds to finish."""
    deadline = time.monotonic() + EXIT_WAIT
    outboxes = list(_running)
    for outbox in outboxes:
        outbox.hurry()
    for outbox in outboxes:
        outbox.flush(max(0.0, deadline - time.monotonic()))
    left = sum(outbox.left() for outbox in outboxes)
    if left:
        LOG.warning("The process ended before Mezmo Ledger took %s event(s). They are lost", left)
