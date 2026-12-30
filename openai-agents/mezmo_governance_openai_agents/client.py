"""Mezmo Governance authorize client used by the OpenAI Agents SDK guardrail."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import os
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, NamedTuple
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse, urlunparse

AGENT = "openai_agents"
DEFAULT_TIMEOUT_SECONDS = 590.0
# Finish before a runtime's 600 second hook timeout, whatever is configured.
MAX_TIMEOUT_SECONDS = 590.0
DEFAULT_POLL_INTERVAL_SECONDS = 5.0
MIN_POLL_INTERVAL_SECONDS = 1.0
MCP_TOOL_PREFIX = "mcp__"

HttpJson = Callable[
    [str, str, Mapping[str, Any] | None, float],
    Awaitable[tuple[int, dict[str, Any]]],
]
Clock = Callable[[], float]
Sleeper = Callable[[float], Awaitable[None]]


class GovernanceError(RuntimeError):
    pass


class Decision(NamedTuple):
    approved: bool
    reason: str | None


def required_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GovernanceError(f"{field} must be a non-empty string")
    return value.strip()


def authorize_url() -> str:
    return required_string(os.environ.get("MEZMO_GOVERNANCE_URL"), "MEZMO_GOVERNANCE_URL")


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def checked_url(url: str) -> str:
    """Refuse a URL that would send the key in clear text or that carries a password.

    No message quotes the URL, which may hold a secret.
    """
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        parsed.port
    except ValueError:
        raise GovernanceError("MEZMO_GOVERNANCE_URL is not a valid URL") from None
    if parsed.username is not None or parsed.password is not None:
        raise GovernanceError("MEZMO_GOVERNANCE_URL must not carry a user name or password")
    scheme = parsed.scheme.lower()
    if host and (scheme == "https" or (scheme == "http" and is_loopback(host))):
        return url
    raise GovernanceError(
        "MEZMO_GOVERNANCE_URL must use https://, or http:// to a loopback address"
    )


def authorization_header(access_key: str | None = None) -> str:
    key = access_key or os.environ.get("MEZMO_GOVERNANCE_TOKEN")
    key = required_string(key, "MEZMO_GOVERNANCE_TOKEN")
    # A line break would split the header, and httpx would quote the key in its error.
    if not (key.isascii() and key.isprintable()):
        raise GovernanceError("MEZMO_GOVERNANCE_TOKEN must be one line of printable ASCII")
    if key.lower().startswith("token ") or key.lower().startswith("bearer "):
        return key
    return f"Token {key}"


def positive_seconds(name: str, default: float) -> float:
    configured = os.environ.get(name)
    if configured is None:
        return default
    try:
        timeout = float(configured)
    except ValueError as error:
        raise GovernanceError(f"{name} must be a number") from error
    if not math.isfinite(timeout) or timeout <= 0:
        raise GovernanceError(f"{name} must be a finite number greater than zero")
    return timeout


def timeout_seconds() -> float:
    return min(
        positive_seconds("MEZMO_GOVERNANCE_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS),
        MAX_TIMEOUT_SECONDS,
    )


def poll_interval_seconds() -> float:
    return max(
        positive_seconds(
            "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS",
            DEFAULT_POLL_INTERVAL_SECONDS,
        ),
        MIN_POLL_INTERVAL_SECONDS,
    )


def post_url(base: str | None = None) -> str:
    """The authorize URL for the POST: Mezmo holds one without response_type=poll open.

    The URL's own query text is kept as written, but for text a request line cannot carry, such as
    a space or é, which is percent-encoded as UTF-8. Only response_type, however encoded, is replaced.
    """
    parsed = urlparse(base or authorize_url())
    kept = [
        "".join(character if "!" <= character <= "~" else quote(character) for character in part)
        for part in parsed.query.split("&")
        if part and unquote(part.split("=", 1)[0]) != "response_type"
    ]
    return urlunparse(parsed._replace(query="&".join([*kept, "response_type=poll"])))


def status_url(decision_id: str, base: str | None = None) -> str:
    parsed = urlparse(base or authorize_url())
    query = parse_qs(parsed.query, keep_blank_values=True)
    query["decision_id"] = [decision_id]
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def server_namespace(name: str) -> str:
    """Refuse a server named like the agent: its tools would pass as built-ins."""
    if name.lower() == AGENT:
        raise GovernanceError(f"a tool namespace named {name!r} would pass as a built-in tool")
    return name


def split_tool_name(tool_name: str) -> tuple[str, str]:
    if tool_name.startswith(MCP_TOOL_PREFIX):
        parts = tool_name.split("__", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            raise GovernanceError("MCP tool names must use mcp__<server>__<tool>")
        return server_namespace(parts[1]), parts[2]
    return AGENT, tool_name


def normalized_tool_name(name: str) -> str:
    """The name Mezmo knows an MCP tool by, the same for every agent: Aura's rule. A character that is not a letter, a
    digit, "_" or "-" becomes "_", then "_" goes from both ends, "tool_" goes before nothing or a digit, and 64 bytes
    are kept. str.isalnum lacks some of what Unicode calls alphabetic, such as vowel signs, so those become "_" here."""
    kept = "".join(letter if letter.isalnum() or letter in "_-" else "_" for letter in name).strip("_")
    if not kept or kept[0] in "0123456789":
        kept = f"tool_{kept}"
    return kept.encode("utf-8")[:64].decode("utf-8", "ignore")


def call_digest(namespace: str, name: str, arguments: Mapping[str, Any]) -> str:
    """Hash the exact call, so an edited call never reuses an earlier decision."""
    canonical = json.dumps(
        [namespace, name, dict(arguments)], sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


# Mezmo answers HTTP 400 to a longer request_id or tool_call_intent. The decision_id hashes the full id,
# so a cut id still gets its own decision.
MAX_REQUEST_ID_CHARACTERS = 128
MAX_INTENT_CHARACTERS = 2048


def bounded_request_id(request_id: str) -> str:
    if len(request_id) <= MAX_REQUEST_ID_CHARACTERS:
        return request_id
    # A hash of the whole head keeps two cut ids apart.
    head, digest = request_id.rsplit("#", 1)
    tail = "~" + hashlib.sha256(head.encode()).hexdigest()[:16] + "#" + digest
    return head[: MAX_REQUEST_ID_CHARACTERS - len(tail)] + tail


def call_identity(
    session_id: str,
    tool_call_id: str,
    namespace: str,
    name: str,
    arguments: Mapping[str, Any],
) -> tuple[str, str]:
    """Return (decision_id, request_id). A retry of the same call gets the same pair."""
    digest = call_digest(namespace, name, arguments)
    request_id = f"{AGENT}:{session_id}:{tool_call_id}#{digest}"
    return str(uuid.uuid5(uuid.NAMESPACE_URL, request_id)), bounded_request_id(request_id)


def approval_payload(
    *,
    session_id: str,
    tool_call_id: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    matched_pattern: str | None = None,
    intent: str | None = None,
    decision_id: str | None = None,
    tool_namespace: str | None = None,
    mcp_tool: bool = False,
) -> dict[str, Any]:
    """Build one authorize request. ``tool_namespace`` wins over the one in ``tool_name``.

    An MCP tool, which ``mcp_tool`` or an ``mcp__`` name marks, goes to Mezmo under its normalized name.
    Its ids still come from the name the caller gave.
    """
    namespace, name = split_tool_name(tool_name)
    namespace = tool_namespace or namespace
    generated_id, request_id = call_identity(session_id, tool_call_id, namespace, name, arguments)
    origin: dict[str, Any] = {
        "kind": "openai_agents_guardrail",
        "reason": "tool_input_guardrail",
    }
    if matched_pattern:
        origin["matched_pattern"] = matched_pattern
    item: dict[str, Any] = {
        "id": 0,
        "tool_namespace": namespace,
        "tool_name": normalized_tool_name(name) if mcp_tool or tool_name.startswith(MCP_TOOL_PREFIX) else name,
        "arguments": dict(arguments),
    }
    # The agent's own reason, shown to approvers. A blank one sends none.
    intent = intent.strip() if isinstance(intent, str) else None
    if intent:
        item["tool_call_intent"] = intent[:MAX_INTENT_CHARACTERS]
    return {
        "version": 1,
        "decision_id": decision_id or generated_id,
        "request_id": request_id,
        "scope": {"kind": "single", "session_id": session_id},
        "origin": origin,
        "items": [item],
    }


def without_key(value: Any, authorization: str) -> Any:
    """`value` with the key replaced wherever a reply echoes it, so no message shows it."""
    key = authorization.split(" ", 1)[-1].strip()
    if isinstance(value, str):
        return value.replace(key, "<redacted>") if key else value
    if isinstance(value, dict):
        return {name: without_key(item, authorization) for name, item in value.items()}
    if isinstance(value, list):
        return [without_key(item, authorization) for item in value]
    return value


async def httpx_json(
    method: str,
    url: str,
    payload: Mapping[str, Any] | None,
    timeout: float,
    *,
    access_key: str | None = None,
) -> tuple[int, dict[str, Any]]:
    import httpx

    authorization = authorization_header(access_key)
    headers = {
        "Authorization": authorization,
        "Accept": "application/json",
    }

    def redacted(error: BaseException) -> str:
        # Error text reaches the agent as a deny reason: keep the key and URL out.
        text = str(error)
        for secret in (url, authorization, authorization.split(" ", 1)[-1]):
            text = text.replace(secret, "<redacted>")
        return text

    async def request() -> tuple[int, Any]:
        # A 3xx comes back as itself and denies, so the key never goes elsewhere.
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            response = await client.request(
                method,
                url,
                json=None if payload is None else dict(payload),
                headers=headers,
            )
            try:
                body = response.json()
            except ValueError as error:
                # An error page, such as a proxy's HTML: the status decides.
                if response.status_code != 200:
                    return response.status_code, {}
                raise GovernanceError(
                    "Mezmo Governance returned an invalid JSON response"
                ) from error
            if response.status_code != 200 and not isinstance(body, dict):
                return response.status_code, {}
            return response.status_code, body

    try:
        # httpx timeouts apply to each read; wait_for bounds the whole response,
        # so a server that drips its body cannot outlast the deadline.
        status, body = await asyncio.wait_for(request(), timeout)
    except (httpx.TimeoutException, asyncio.TimeoutError) as error:
        raise TimeoutError(redacted(error) or "Mezmo Governance request timed out") from error
    except GovernanceError:
        raise
    except Exception as error:
        raise GovernanceError(f"Mezmo Governance is unavailable: {redacted(error)}") from error
    if not isinstance(body, dict):
        raise GovernanceError("Mezmo Governance returned a non-object response")
    return status, without_key(body, authorization)


MAX_ERROR_DETAIL_CHARACTERS = 200


def error_detail(value: Any) -> str:
    """Mezmo's own error text on one bounded line, or "" when there is none."""
    if not isinstance(value, str):
        return ""
    printable = "".join(ch if ch.isprintable() else " " for ch in value)
    return " ".join(printable.split())[:MAX_ERROR_DETAIL_CHARACTERS]


def http_failure(status: int, body: Mapping[str, Any], when: str = "") -> str:
    """Name the status and, on a 4xx, Mezmo's code and message; nothing else."""
    code = message = ""
    if 400 <= status < 500:
        code = error_detail(body.get("code"))
        message = error_detail(body.get("message"))
    text = f"Mezmo Governance returned HTTP {status}"
    if code:
        text += f" {code}"
    text += when
    if message:
        text += f": {message}"
    return text


def remaining_seconds(deadline: float, clock: Clock) -> float:
    leftover = deadline - clock()
    if leftover <= 0:
        raise GovernanceError("Mezmo Governance: approval still pending")
    return leftover


def in_time(deadline: float, clock: Clock) -> None:
    """Refuse a response that lands after the deadline, even an approval."""
    if clock() >= deadline:
        raise GovernanceError("Mezmo Governance answered after the deadline")


def decision_from_post(body: Mapping[str, Any]) -> Decision:
    approved = body.get("approved")
    if not isinstance(approved, bool):
        raise GovernanceError("Mezmo Governance did not return an approval decision")
    reason = body.get("reason")
    return Decision(approved, reason if isinstance(reason, str) else None)


def decision_from_status(body: Mapping[str, Any]) -> Decision | None:
    reason = body.get("reason")
    detail = reason if isinstance(reason, str) else None
    # Mezmo answers the poll with {approved, reason}. A status field is the older shape.
    approved = body.get("approved")
    if isinstance(approved, bool):
        return Decision(True, detail) if approved else Decision(False, detail or "Policy denied the call.")
    status = body.get("status")
    if status == "approved":
        return Decision(True, detail)
    if status == "denied":
        return Decision(False, detail or "Policy denied the call.")
    if status == "pending":
        return None
    raise GovernanceError(f"Mezmo Governance returned an unexpected status: {status!r}")


async def poll_decision(
    decision_id: str,
    deadline: float,
    http: HttpJson,
    clock: Clock,
    sleep: Sleeper,
    base_url: str | None = None,
) -> Decision:
    url = status_url(decision_id, base_url)
    interval = poll_interval_seconds()
    while True:
        leftover = remaining_seconds(deadline, clock)
        try:
            status, body = await http("GET", url, None, leftover)
        except TimeoutError as error:
            raise GovernanceError(f"Mezmo Governance is unavailable: {error}") from error
        in_time(deadline, clock)
        # The request took time: wait only what is left of the deadline.
        leftover = remaining_seconds(deadline, clock)
        # 404: not recorded yet. 207: Mezmo still waits for a person.
        if status in (404, 207):
            await sleep(min(interval, leftover))
            continue
        if status != 200:
            raise GovernanceError(http_failure(status, body, " while polling"))
        decided = decision_from_status(body)
        if decided is not None:
            return decided
        await sleep(min(interval, leftover))


async def authorize(
    payload: Mapping[str, Any],
    *,
    http: HttpJson | None = None,
    clock: Clock = time.monotonic,
    sleep: Sleeper | None = None,
    url: str | None = None,
) -> Decision:
    """Ask Mezmo about one call. ``url`` overrides ``MEZMO_GOVERNANCE_URL``."""
    http_fn = http or httpx_json
    sleep_fn = sleep or asyncio.sleep
    base_url = checked_url(url or authorize_url())
    deadline = clock() + timeout_seconds()
    leftover = remaining_seconds(deadline, clock)
    try:
        status, body = await http_fn("POST", post_url(base_url), payload, leftover)
    except TimeoutError:
        return await poll_decision(
            str(payload["decision_id"]),
            deadline,
            http_fn,
            clock,
            sleep_fn,
            base_url,
        )
    in_time(deadline, clock)
    # 207: sent for approval; its approved: false is not the decision.
    if status in (207, 409):
        return await poll_decision(
            str(payload["decision_id"]),
            deadline,
            http_fn,
            clock,
            sleep_fn,
            base_url,
        )
    if status != 200:
        raise GovernanceError(http_failure(status, body))
    return decision_from_post(body)
