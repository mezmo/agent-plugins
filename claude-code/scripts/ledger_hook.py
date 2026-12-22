#!/usr/bin/env python3
"""Claude Code hook that records each tool call in the Mezmo ledger.

hooks/hooks.json registers it for every tool, in a group of its own beside governance_hook.py's
Bash and MCP group, and Claude Code runs the two in parallel:

- PreToolUse sends `started`. PostToolUse and PostToolUseFailure send `ran` or `failed`.
  PermissionDenied, auto mode's block, sends `not_run`. A call governance refuses gets its
  `not_run` from governance_hook.py (ledger.record_governance_refusal), because no hook runs
  after a deny.
- Off until /mezmo:setup turns the ledger on and saves a personal access token for the API host
  (ledger.load_ledger_config): then it exits at once.
- The Mezmo server's open_investigation, close_investigation and reopen_investigation replies
  put the session in an investigation, or take it out, in the session state, before the call's
  end event is built. Every event sent while the session holds an investigation carries its
  `investigation_id`.
- A Mezmo Memory brief or Insights read that ran adds its references to the session state, so
  the next call's `started` carries what the agent knew when it acted.
- Each run, and a Stop hook at the end of each turn, reads the transcript from where the last run
  stopped and sends what Claude wrote as `agent.session.step`, at most MAX_STEPS_PER_HOOK a run,
  each under the investigation the session held when Claude wrote it. Text written outside every
  investigation isn't sent. With the ledger off, it only moves past what is there.
- While the session holds an investigation, each Bash or MCP call that ends, other than the
  investigation tools, gets the session's next number, which goes back to the model as
  `Ledger call <n>.`, and a copy of what the ledger got for it in <session>.calls.jsonl beside the
  session state. After a compaction the model is given the last of them again.
- Before the Mezmo server's open, add finding, close and reopen investigation calls it adds the
  session, and on a finding turns the numbers the model cites into those copies. A cited number
  the session didn't give denies the call. Any other failure lets the call go out as written.
- It never approves a call. Whether a rewritten one runs is up to the user's own permissions. Auto
  mode can't review an input a hook changed, so there the call needs an allow rule.
- It always exits 0. Apart from that deny it never blocks a call.
- Each run sends its events and resends saved ones on their own threads, waits for all of them up
  to one short deadline, and saves what it couldn't send to ~/.mezmo/ledger-spool.jsonl for a
  later run.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from functools import partial
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import ledger
from governance_hook import (
    CLAUDE_APP_SERVERS,
    MCP_TOOL_PREFIX,
    _session_state,
    governed,
    held_investigation,
    normalize_tool_call,
    update_session_state,
)

LEDGER_EVENTS = frozenset({"PermissionDenied", "PostToolUse", "PostToolUseFailure", "PreToolUse"})
# The longest an investigation change or a reference write waits for the session state's lock.
# Past it the change is not made.
INVESTIGATION_STATE_TIMEOUT_SECONDS = 1.0

# The longest the last send's record waits for the session state's lock. Past it, it isn't kept.
LAST_SEND_STATE_TIMEOUT_SECONDS = 0.25

# Every ledger thread this process started, so main() knows whether one is still running.
LEDGER_THREADS: List[threading.Thread] = []


def start_ledger_thread(*, work: Callable[[], None]) -> threading.Thread:
    """Run `work` on a daemon thread that can't raise, and remember the thread."""

    def run() -> None:
        try:
            work()
        except Exception as error:
            ledger.LEDGER_MESSAGES.append(f"Mezmo ledger failed: {str(error) or type(error).__name__}")

    thread = threading.Thread(target=run, name="mezmo-ledger", daemon=True)
    LEDGER_THREADS.append(thread)
    thread.start()
    return thread


def _recorded(event: Mapping[str, Any]) -> bool:
    """Whether the ledger records this call: every tool but the Claude desktop app's own servers,
    whose session, pane and task-list calls aren't work on anything."""
    name = event.get("tool_name")
    if not isinstance(name, str) or not name:
        return False
    if not name.startswith(MCP_TOOL_PREFIX):
        return True
    parts = name.split("__", 2)
    return len(parts) != 3 or parts[1] not in CLAUDE_APP_SERVERS


def _new_event(*, config: ledger.LedgerConfig, hook_input: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The event this hook input gives, or None when there's nothing new to send. Never raises."""
    name = hook_input.get("hook_event_name")
    fields: Dict[str, Any]
    if name == "PreToolUse":
        fields = {"kind": "started"}
    elif name == "PermissionDenied":
        reason = hook_input.get("reason")
        fields = {
            "kind": "not_run",
            "outcome": "blocked_by_auto_mode",
            "reason": reason if isinstance(reason, str) else None,
        }
    else:
        try:
            kind, exit_status = ledger.ledger_result(hook_input=hook_input)
        except Exception:
            kind, exit_status = "failed", 1
        fields = {"exit_status": exit_status, "kind": kind}
    try:
        return ledger.ledger_event(config=config, hook_input=hook_input, **fields)
    except Exception as error:
        ledger.ledger_warn(message=f"Mezmo ledger could not build an event: {str(error) or type(error).__name__}")
        return None


def _lock_timeout(*, deadline: float) -> float:
    """How long a state change may wait for the session state's lock: never past `deadline`."""
    return max(0.0, min(INVESTIGATION_STATE_TIMEOUT_SECONDS, deadline - time.monotonic()))


def _apply_investigation_reply(*, change: Tuple[str, str], deadline: float, hook_input: Mapping[str, Any]) -> None:
    """Apply what this call's investigation tool reply changes to the session state. Never raises.

    Holding another investigation closes the one held before. The first investigation a session
    holds moves the transcript offset to the end: nothing written before it is filed under one.
    """
    action, investigation_id = change
    at = datetime.now(timezone.utc).isoformat()
    path = hook_input.get("transcript_path")

    def apply(state: Dict[str, Any]) -> None:
        if (held_investigation(state) == investigation_id) == (action == "hold"):
            return
        if action == "hold" and not ledger.investigation_windows(state) and isinstance(path, str) and path:
            try:
                state[ledger.TRANSCRIPT_OFFSET_FIELD] = os.path.getsize(path)
            except OSError:
                pass
        ledger.close_investigation(state, closed_at=at)
        if action == "hold":
            state["investigation"] = {"investigation_id": investigation_id, "joined_at": at}

    update_session_state(hook_input, apply, lock_timeout=_lock_timeout(deadline=deadline))
    held = held_investigation(_session_state(hook_input=hook_input))
    if (held == investigation_id) != (action == "hold"):
        ledger.ledger_warn(
            message=f"Mezmo ledger could not {action} investigation {investigation_id}: the session state was not written"
        )


def _steps(*, deadline: float, hook_input: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The step events for what Claude wrote since the last read, at most MAX_STEPS_PER_HOOK. Never raises.

    Each goes to the investigation whose hold and close bracket the time Claude wrote it. The
    offset is saved without the lock having to be won: two runs reading the same text send it with
    the same step_id, and readers keep one.
    """
    try:
        path = hook_input.get("transcript_path")
        if not isinstance(path, str) or not path:
            return []
        state = _session_state(hook_input=hook_input)
        windows = ledger.investigation_windows(state)
        if not windows:
            return []
        offset = state.get(ledger.TRANSCRIPT_OFFSET_FIELD)
        offset = offset if isinstance(offset, int) and not isinstance(offset, bool) and offset >= 0 else 0
        read_to = offset
        events: List[Dict[str, Any]] = []
        last_read: Optional[datetime] = None
        for record, read_to in ledger.transcript_records(path=path, offset=offset):
            if record is None:
                continue
            last_read = ledger._parse_time(record.get("timestamp")) or last_read
            step = ledger.transcript_step(record)
            if step is not None:
                text, step_id, written_at = step
                for investigation_id, joined_at, closed_at in reversed(windows):
                    if joined_at <= written_at and (closed_at is None or written_at <= closed_at):
                        event = ledger.step_event(
                            hook_input=hook_input,
                            investigation_id=investigation_id,
                            step_id=step_id,
                            text=text,
                            written_at=written_at,
                        )
                        if event is not None:
                            events.append(event)
                        break
            if len(events) >= ledger.MAX_STEPS_PER_HOOK:
                # The rest wait for the next hook, unread, so a backlog can't crowd out this call's record.
                break

        def advance(state: Dict[str, Any]) -> None:
            state[ledger.TRANSCRIPT_OFFSET_FIELD] = read_to
            closed = state.get(ledger.CLOSED_INVESTIGATIONS_FIELD)
            if last_read is None or not isinstance(closed, list):
                return
            # A closed investigation the read has passed can't get another step.
            kept = [entry for entry in closed if isinstance(entry, dict) and (
                (ledger._parse_time(entry.get("closed_at")) or last_read) >= last_read
            )]
            if kept:
                state[ledger.CLOSED_INVESTIGATIONS_FIELD] = kept
            else:
                state.pop(ledger.CLOSED_INVESTIGATIONS_FIELD, None)

        update_session_state(hook_input, advance, lock_timeout=_lock_timeout(deadline=deadline))
        return events
    except Exception as error:
        ledger.ledger_warn(message=f"Mezmo ledger could not read the transcript: {str(error) or type(error).__name__}")
        return []


def _skip_transcript(*, hook_input: Mapping[str, Any]) -> None:
    """With the ledger off, move past what Claude wrote, so turning it back on doesn't send what
    was written while it was off. Only for a session that has steps to send. Never raises."""
    try:
        path = hook_input.get("transcript_path")
        if not isinstance(path, str) or not path:
            return
        if not ledger.investigation_windows(_session_state(hook_input=hook_input)):
            return

        def change(state: Dict[str, Any]) -> None:
            state.pop(ledger.CLOSED_INVESTIGATIONS_FIELD, None)
            state[ledger.TRANSCRIPT_OFFSET_FIELD] = os.path.getsize(path)

        update_session_state(hook_input, change, lock_timeout=LAST_SEND_STATE_TIMEOUT_SECONDS)
    except Exception:
        pass


def _record_references(*, deadline: float, hook_input: Mapping[str, Any]) -> None:
    """Add the references this call gives to the session state. Never raises, and never warns.

    A call that gives none writes nothing, so it never creates or rewrites a state file. The merge
    runs on the state update_session_state read under its lock, which it waits for as an
    investigation change does.
    """
    try:
        references = ledger.tool_references(hook_input=hook_input, read_at=datetime.now(timezone.utc).isoformat())
        if not references:
            return

        def add(state: Dict[str, Any]) -> None:
            state["references"] = ledger.merge_references(existing=state.get("references"), new=references)

        update_session_state(hook_input, add, lock_timeout=_lock_timeout(deadline=deadline))
    except Exception:
        pass


def _keep_call_ids(*, deadline: float, event: Mapping[str, Any], hook_input: Mapping[str, Any]) -> None:
    """Keep a `started` event's ids in the session state, so the call's end pairs with it even when
    its input was rewritten in between. Without the lock by the deadline nothing is kept, and the
    end falls back to the ids of the input it sees. Never raises."""
    try:
        tool_use_id = hook_input.get("tool_use_id")
        if not isinstance(tool_use_id, str) or not tool_use_id:
            return
        update_session_state(
            hook_input,
            partial(ledger.keep_call_ids, event=event, tool_use_id=tool_use_id),
            lock_timeout=_lock_timeout(deadline=deadline),
        )
    except Exception:
        pass


def _investigation_answer(*, event: Mapping[str, Any], started: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """PreToolUse's answer for one of the Mezmo server's investigation writes: its input with the
    hook's fields, or a deny for a number the session didn't give. It never approves the call: the
    user's own permissions decide. Auto mode blocks a call whose input a hook changed unless a rule
    or a skill allows it; an "ask" here would override that rule. None when the input can't be built,
    and the call goes out as the model wrote it. Never raises."""
    try:
        if started is None:
            return None
        extra = started["extra"]
        result = ledger.investigation_input(
            arguments=event["tool_input"],
            call_id=extra["call_id"],
            name=extra["tool_name"],
            session_id=extra["session_id"],
        )
    except Exception as error:
        ledger.ledger_warn(message=f"Mezmo ledger could not add the session to this call: {str(error) or type(error).__name__}")
        return None
    if isinstance(result, str):
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": result,
        }}
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": result}}


def _number_call(*, deadline: float, ended: Mapping[str, Any], event: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Give a call that ended the session's next number and keep its copy, while the session holds
    an investigation, and tell the model the number. The copy's arguments are the ones this end
    sees. None without a number, as when the state's lock isn't won by the deadline. Never raises."""
    try:
        tool = normalize_tool_call(event)
        copy = ledger.call_copy(
            arguments=ledger.ledger_json(tool.arguments), ended=ended, title=ledger.call_intent(tool)[0]
        )
        numbered: List[int] = []
        update_session_state(
            event,
            partial(ledger.number_call, copy=copy, numbered=numbered, path=ledger.calls_path(event["session_id"].strip())),
            lock_timeout=_lock_timeout(deadline=deadline),
        )
    except Exception as error:
        ledger.ledger_warn(message=f"Mezmo ledger could not number this call: {str(error) or type(error).__name__}")
        return None
    if not numbered:
        return None
    return {"hookSpecificOutput": {
        "hookEventName": event["hook_event_name"], "additionalContext": f"Ledger call {numbered[0]}.",
    }}


def _listed_calls(*, event: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """SessionStart's answer after a compaction: the session's numbered calls, while it holds an
    investigation. Never raises."""
    try:
        if held_investigation(_session_state(hook_input=event)) is None:
            return None
        listed = ledger.listed_calls(ledger.calls_path(event["session_id"].strip()))
    except Exception:
        return None
    if listed is None:
        return None
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": listed}}


def _send(
    *,
    config: ledger.LedgerConfig,
    events: List[Dict[str, Any]],
    ledger_http: ledger.LedgerHttp,
    outcome: Dict[str, Any],
    sent: List[ledger.LedgerSendResult],
) -> None:
    """Send `events` in a request of their own, keep the result in `sent` and the HTTP status or error in `outcome`."""
    recording = ledger.recording_http(ledger_http=ledger_http, outcome=outcome)
    sent.append(ledger.send_ledger_events(config=config, events=events, ledger_http=recording))


def _record_last_send(
    *, config: ledger.LedgerConfig, hook_input: Mapping[str, Any], sends: List[Tuple[int, Dict[str, Any]]]
) -> None:
    """Keep this run's sends as the session's last send, for /mezmo:test and doctor. Never raises."""
    try:
        if not sends:
            return
        entry = ledger.last_send(config=config, sends=sends)
        update_session_state(
            hook_input,
            lambda state: state.__setitem__(ledger.LAST_SEND_FIELD, entry),
            lock_timeout=LAST_SEND_STATE_TIMEOUT_SECONDS,
        )
    except Exception:
        pass


def handle(event: Mapping[str, Any], *, ledger_http: Optional[ledger.LedgerHttp] = None) -> Optional[Dict[str, Any]]:
    """Send this call's events while resending saved ones, and wait up to one deadline. Returns the
    hook output to print, or None. Never raises.

    An investigation tool's reply that holds an investigation changes the session state before the
    call's end event is built and one that closes it after, so both `ran`s carry it. A call that ran and read
    Mezmo Memory or Insights adds its references to the state once the requests are started, so its
    own `ran` doesn't carry them. Each waits for the state's lock at most
    INVESTIGATION_STATE_TIMEOUT_SECONDS and never past the deadline. The call's event goes in a
    request of its own, so a refusal or retry of the steps never touches it, and the steps go
    together in one more. Only this thread saves the new events, each
    request's by its own result, so each is saved at most once and never by a thread os._exit
    could cut off. A thread still running at the deadline is abandoned, and the duplicate it may
    still deliver is accepted.

    Before one of the Mezmo server's investigation writes it answers with the rewritten input, or
    a deny, which sends no `started`. A call numbered at its end is answered with its number.
    """
    try:
        # Looked up per call, not bound at definition, so tests can stand in for it.
        ledger_http = ledger_http or ledger.post_ledger_events
        name = event.get("hook_event_name")
        stop = name == "Stop"
        compacted = name == "SessionStart" and event.get("source") == "compact"
        if not (stop or compacted) and (name not in LEDGER_EVENTS or not _recorded(event)):
            return None
        # A skipped read still closes the investigation its reply says another session closed.
        skip = not stop and ledger._skip_ledger_mcp_tool(hook_input=event)
        change = ledger.investigation_change(hook_input=event)
        if skip and change is None:
            return None
        try:
            config = ledger.load_ledger_config()
        except Exception:
            return None
        if config is None:
            _skip_transcript(hook_input=event)
            return None
        if compacted:
            return _listed_calls(event=event)
        # Real monotonic time, so nothing a caller passes can stretch the deadline. From before the
        # events are built and the state written, so a slow git lookup or lock can't push the save
        # past it.
        deadline = time.monotonic() + ledger.LEDGER_TIMEOUT_SECONDS
        if change is not None and change[0] == "hold":
            _apply_investigation_reply(change=change, deadline=deadline, hook_input=event)
        new_event = None if stop or skip else _new_event(config=config, hook_input=event)
        answer: Optional[Dict[str, Any]] = None
        tool_name = ledger._mezmo_tool_name(hook_input=event)
        if name == "PreToolUse" and tool_name in ledger.REWRITTEN_TOOL_NAMES:
            answer = _investigation_answer(event=event, started=new_event)
            if answer is not None and answer["hookSpecificOutput"].get("permissionDecision") == "deny":
                new_event = None
        if change is not None and change[0] == "close":
            _apply_investigation_reply(change=change, deadline=deadline, hook_input=event)
        steps = _steps(deadline=deadline, hook_input=event)
        # The call's own record first, in a request of its own; the steps together in one more.
        batches = ([[new_event]] if new_event is not None else []) + ([steps] if steps else [])
        sends: List[Tuple[List[Dict[str, Any]], List[ledger.LedgerSendResult], Dict[str, Any]]] = [
            (batch, [], {}) for batch in batches
        ]
        threads: List[threading.Thread] = []
        try:
            # Requests that never share a body, so a bad saved event can't cost a new one.
            for new, sent, outcome in sends:
                threads.append(
                    start_ledger_thread(
                        work=partial(
                            _send, config=config, events=new, ledger_http=ledger_http, outcome=outcome, sent=sent
                        )
                    )
                )
            threads.append(
                start_ledger_thread(work=lambda: ledger.drain_ledger_spool(config=config, ledger_http=ledger_http))
            )
        except Exception as error:
            ledger.ledger_warn(message=f"Mezmo ledger could not start: {str(error) or type(error).__name__}")
        # While the requests run: the call's end reads them only after this hook has returned.
        if new_event is not None and new_event.get("event") == "agent.tool_call.started":
            _keep_call_ids(deadline=deadline, event=new_event, hook_input=event)
        # While the requests run, and after this call's own event was built, so its `ran` never
        # claims what it read and the next call's `started` does.
        if event.get("hook_event_name") == "PostToolUse" and new_event is not None \
                and new_event.get("event") == "agent.tool_call.ran":
            _record_references(deadline=deadline, hook_input=event)
        # Bash and MCP calls: the other built-ins are recorded without what they read or ran.
        if name in ("PostToolUse", "PostToolUseFailure") and new_event is not None and governed(event) \
                and tool_name not in ledger.INVESTIGATION_TOOL_NAMES:
            answer = _number_call(deadline=deadline, ended=new_event, event=event)
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        for new, sent, _ in sends:
            result = sent[0] if sent else ledger.LedgerSendResult(answered=False, save=list(new))
            ledger.save_ledger_events(config=config, events=result.save)
        # A copy of each outcome, so a thread still running can't change it while it is read.
        _record_last_send(config=config, hook_input=event, sends=[(len(new), dict(outcome)) for new, _, outcome in sends])
        ledger.print_ledger_messages()
        return answer
    except Exception as error:
        ledger.ledger_warn(message=f"Mezmo ledger failed: {str(error) or type(error).__name__}")
        return None


def main() -> int:
    try:
        event = json.load(sys.stdin)
        if isinstance(event, dict):
            answer = handle(event)
            if answer is not None:
                sys.stdout.write(json.dumps(answer))
        else:
            ledger.ledger_warn(message="Mezmo ledger skipped this call: hook input must be a JSON object")
    except Exception as error:
        # Such as a body that isn't JSON, or a RecursionError on deeply nested input.
        ledger.ledger_warn(message=f"Mezmo ledger skipped this call: {str(error) or type(error).__name__}")
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass
    # A ledger thread still waiting on the network would hold up the interpreter's exit.
    if any(thread.is_alive() for thread in LEDGER_THREADS):
        os._exit(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
