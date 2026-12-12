"""Sign in to Mezmo in the browser and mint a personal access token, so nobody copies one (a preview).

`mezmo_setup.py save-key --kind pat --sign-in` runs it:

1. Find the environment's authorization server from the MCP URL's protected resource metadata
   (RFC 9728), then its endpoints (RFC 8414).
2. Register a public client (RFC 7591) whose redirect is a loopback port on 127.0.0.1, and sign in
   with an authorization code and PKCE (S256) in the browser.
3. With the sign-in's token, look up the system Readonly role and create a personal access token
   that holds only that role: POST /v3/auth/token on the API host.
4. Hand the new token to save, which checks it with the ledger and saves it. Delete the new token
   again if it wasn't saved, then revoke the sign-in's own tokens (RFC 7009).

The registered client is not deleted: that takes service_account:manage, far more than this needs.
With its tokens revoked it can do nothing, and the auth service replaces it with the next sign-in's
client (same software_id and redirect path), so one is left per user and account at most.

The client asks only for `access_token:write role:read`, and the auth service gives a client that
registered for scopes no more than those, whichever roles the person checks. Readonly holds both.
A token created with no roles inherits all of its user's rights, an admin's policy:manage and
access_token:manage included, so the new token names the Readonly role.

No token is printed, logged, written to a file other than the key store, or put in a command line.
Every line the sign-in prints goes through Hidden, which blanks each token in hand, so an error
answer that echoes one shows only the blank. Cleanup steps never raise: each runs on its own, and
the error that stopped the sign-in is the one reported.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import dataclasses
import datetime
import hashlib
import hmac
import http.client
import http.server
import json
import re
import secrets
import sys
import threading
import urllib.parse
import webbrowser
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import mezmo_common as mc
import mezmo_settings as ms

SCOPES = "access_token:write role:read"
CLIENT_NAME = "Mezmo plugin for Claude Code"
# The auth service replaces a user's earlier client with the same software_id and redirect path
# (the loopback port aside) once a new one signs in, so clients don't pile up.
SOFTWARE_ID = "mezmo-claude-code-setup"
CALLBACK_PATH = "/callback"
ROLE_SLUG = "readonly"
ROLE_PATH = "/v3/auth/role"
TOKEN_PATH = "/v3/auth/token"
DEFAULT_DAYS = 30
MAX_DAYS = 365
# The service refuses an expiry under a day from when it gets the request: keep a margin.
EXPIRY_MARGIN = datetime.timedelta(minutes=5)
SIGN_IN_SECONDS = 300.0
# How long the callback server waits on one connection's request before it drops it.
READ_SECONDS = 10.0
TIMEOUT = 20.0

Transport = Callable[..., Tuple[int, str]]
# Only some Mezmo environments offer OAuth sign-in yet: one that doesn't has no resource metadata.
# A cut-short read raises http.client.IncompleteRead, which is no OSError.
NETWORK = (OSError, http.client.HTTPException)
NOT_OFFERED = ("Sign-in isn't available for this Mezmo environment yet. Use the key file or paste a token from "
               "User Preferences > Access Tokens instead.")


class SignInError(Exception):
    pass


class Hidden:
    """The tokens in hand. redact blanks each, and any start of one a cut-short text kept, and anything
    shaped like a Mezmo token, known or not: st[asero]_ and 40 hex digits (auth-provider-service
    lib/tokens/constants.js), or a start of one."""

    SHAPE = re.compile(r"st[asero]_[0-9a-fA-F]+")

    SHORTEST = 8
    BLANK = "[hidden]"

    def __init__(self) -> None:
        self.values: List[str] = []

    def add(self, *values: Optional[str]) -> None:
        self.values.extend(v for v in values if v and len(v) >= self.SHORTEST and v not in self.values)

    def redact(self, text: str) -> str:
        for value in sorted(self.values, key=len, reverse=True):
            text = text.replace(value, self.BLANK)
        for value in self.values:
            # A reason cut at 200 characters can end inside a token: blank its start too.
            for size in range(len(value) - 1, self.SHORTEST - 1, -1):
                text = text.replace(value[:size], self.BLANK)
        return self.SHAPE.sub(self.BLANK, text)


class _Redacting:
    """A text stream that writes through Hidden."""

    def __init__(self, stream: Any, hidden: Hidden) -> None:
        self._stream, self._hidden = stream, hidden

    def write(self, text: str) -> int:
        return self._stream.write(self._hidden.redact(text))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


@contextlib.contextmanager
def hidden_output(hidden: Hidden) -> Iterator[Hidden]:
    """Send stdout and stderr through hidden for the whole sign-in, its error line included."""
    out, err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = _Redacting(out, hidden), _Redacting(err, hidden)
    try:
        yield hidden
    finally:
        sys.stdout, sys.stderr = out, err


@dataclasses.dataclass
class Endpoints:
    authorization: str
    token: str
    registration: str
    revocation: Optional[str]


@dataclasses.dataclass
class Grant:
    access: str
    refresh: Optional[str]
    scope: Optional[str]


@dataclasses.dataclass
class Minted:
    key: str
    token_id: str
    name: str


# --- answers -------------------------------------------------------------------------------------


def _reason(body: str) -> str:
    """The reason an error answer gives, short and printable: only a reason field that is plain text, never
    an object, which can hold a token Hidden doesn't know yet."""
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    text = ""
    if isinstance(data, dict):
        parts = [data.get(name) for name in ("error", "error_description", "message")]
        parts = [part for part in parts if isinstance(part, str)]
        text = ": ".join(part for part in parts if part)
    elif not isinstance(data, (dict, list)):
        text = body
    # A JSON answer with no reason may hold anything, a new token included: say nothing of it.
    text = "".join(c for c in text if c.isprintable()).strip()
    return text[:200] or "no reason given"


def _header_safe(value: Any) -> bool:
    """Whether value is a token an HTTP header can carry: printable ASCII text with no space."""
    return isinstance(value, str) and bool(value) and value.isascii() and value.isprintable() and " " not in value


def _json(status: int, body: str, what: str) -> Dict[str, Any]:
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise SignInError(f"{what} answered HTTP {status} with something that isn't a JSON object.")
    return data


def _secure(url: Any, what: str) -> str:
    """url when it is https://, or http:// to this machine. The error never quotes a URL with a query."""
    if not isinstance(url, str) or not url:
        raise SignInError(f"Mezmo named no {what}.")
    parts = urllib.parse.urlsplit(url)
    if parts.username or parts.password or not parts.hostname:
        raise SignInError(f"Mezmo's {what} isn't a usable URL.")
    if not (parts.scheme == "https" or (parts.scheme == "http" and mc.is_loopback(parts.hostname))):
        raise SignInError(f"Mezmo's {what} must use https://; refusing {parts.scheme}://{parts.netloc}.")
    return url


def _well_known(url: str, name: str) -> str:
    """RFC 8414 and RFC 9728: the well-known name goes between the host and the path."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path.rstrip("/")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, f"/.well-known/{name}{path}", "", ""))


def _get(url: str, what: str, send: Transport, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    try:
        status, body = send("GET", url, {"Accept": "application/json", **(headers or {})}, None, TIMEOUT)
    except NETWORK as error:
        raise SignInError(f"Couldn't reach {what}: {error}") from error
    if status != 200:
        raise SignInError(f"{what} answered HTTP {status}: {_reason(body)}")
    return _json(status, body, what)


def _form(values: Dict[str, str]) -> bytes:
    return urllib.parse.urlencode(values).encode()


FORM = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
JSON = {"Accept": "application/json", "Content-Type": "application/json"}


# --- steps ---------------------------------------------------------------------------------------


def discover(mcp_url: str, send: Transport) -> Endpoints:
    """The authorization server the MCP URL names, and its endpoints."""
    lookup = _well_known(mcp_url, "oauth-protected-resource")
    try:
        status, body = send("GET", lookup, {"Accept": "application/json"}, None, TIMEOUT)
    except NETWORK as error:
        raise SignInError(f"Couldn't reach Mezmo MCP's sign-in metadata: {error}") from error
    if status == 404:
        raise SignInError(NOT_OFFERED)
    if status != 200:
        raise SignInError(f"Mezmo MCP's sign-in metadata answered HTTP {status}: {_reason(body)}")
    servers = _json(status, body, "Mezmo MCP's sign-in metadata").get("authorization_servers")
    if not isinstance(servers, list) or not servers:
        raise SignInError(NOT_OFFERED)
    issuer = _secure(servers[0], "authorization server")
    issuer = issuer.rstrip("/")
    meta = _get(_well_known(issuer, "oauth-authorization-server"), "Mezmo's authorization server", send)
    named = meta.get("issuer")
    if not isinstance(named, str) or named.rstrip("/") != issuer:
        raise SignInError("Mezmo's authorization server names another issuer than the one asked; not signing in.")
    methods = meta.get("code_challenge_methods_supported")
    if isinstance(methods, list) and "S256" not in methods:
        raise SignInError("Mezmo's authorization server doesn't offer PKCE with S256; not signing in.")
    registration = meta.get("registration_endpoint")
    if not registration:
        raise SignInError(no_registration())
    revocation = meta.get("revocation_endpoint")
    return Endpoints(
        authorization=_secure(meta.get("authorization_endpoint"), "authorization endpoint"),
        token=_secure(meta.get("token_endpoint"), "token endpoint"),
        registration=_secure(registration, "registration endpoint"),
        revocation=_secure(revocation, "revocation endpoint") if revocation else None,
    )


def no_registration() -> str:
    return (f"This Mezmo environment doesn't let apps register for sign-in. Use a token made by hand: "
            f"{ms.PAT_WHERE}.")


def register(endpoints: Endpoints, redirect_uri: str, send: Transport, hidden: Optional[Hidden] = None) -> str:
    """Register a public client for the loopback redirect. Returns its client_id. A client secret or
    registration access token Mezmo hands out anyway goes to hidden, though the sign-in never uses one."""
    body = {
        "client_name": CLIENT_NAME, "software_id": SOFTWARE_ID, "redirect_uris": [redirect_uri],
        "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"],
        "response_types": ["code"], "scope": SCOPES,
    }
    try:
        status, answer = send("POST", endpoints.registration, JSON, json.dumps(body).encode(), TIMEOUT)
    except NETWORK as error:
        raise SignInError(f"Couldn't reach Mezmo's authorization server: {error}") from error
    if status == 404:
        raise SignInError(no_registration())
    if status not in (200, 201):
        raise SignInError(f"Mezmo refused to register the sign-in (HTTP {status}): {_reason(answer)}")
    data = _json(status, answer, "Client registration")
    if hidden is not None:
        hidden.add(*(v for v in (data.get("client_secret"), data.get("registration_access_token"))
                     if isinstance(v, str)))
    client_id = data.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        raise SignInError("Mezmo registered the sign-in but gave no client_id.")
    return client_id


def pkce_pair() -> Tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def authorization_url(endpoints: Endpoints, client_id: str, redirect_uri: str, state: str, challenge: str) -> str:
    parts = urllib.parse.urlsplit(endpoints.authorization)
    query = urllib.parse.parse_qsl(parts.query) + [
        ("response_type", "code"), ("client_id", client_id), ("redirect_uri", redirect_uri),
        ("scope", SCOPES), ("state", state), ("code_challenge", challenge), ("code_challenge_method", "S256"),
    ]
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


PAGE = ("<!doctype html><meta charset=utf-8><title>Mezmo sign-in</title>"
        "<body style='font-family:system-ui;margin:3rem'><h1>{title}</h1><p>{text}</p></body>")


class Callback:
    """A one-shot HTTP server on 127.0.0.1 that waits for the browser to bring back the code.

    Each connection gets its own thread and READ_SECONDS to send its request, so a connection that
    sends nothing, or half a request, neither keeps the browser's callback out nor outlasts the wait."""

    def __init__(self) -> None:
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            timeout = READ_SECONDS

            def do_GET(self) -> None:  # noqa: N802
                owner._handle(self)

            def log_message(self, *args: Any) -> None:
                # The default logs each request line, code and state included, to stderr.
                pass

        self.state = ""
        self.result: Optional[Tuple[str, str]] = None
        self._lock = threading.Lock()
        self._done = threading.Event()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        # The default report of a handler's error quotes the exception, which can hold the request's code;
        # wait() reports the sign-in's outcome.
        self.server.handle_error = lambda *args: None  # type: ignore[method-assign]
        self.redirect_uri = f"http://127.0.0.1:{self.server.server_address[1]}{CALLBACK_PATH}"

    def __enter__(self) -> "Callback":
        return self

    def __exit__(self, *args: Any) -> None:
        self.server.server_close()

    def _reply(self, request: http.server.BaseHTTPRequestHandler, status: int, title: str, text: str) -> None:
        page = PAGE.format(title=title, text=text).encode()
        request.send_response(status)
        request.send_header("Content-Type", "text/html; charset=utf-8")
        request.send_header("Content-Length", str(len(page)))
        request.send_header("Cache-Control", "no-store")
        request.end_headers()
        request.wfile.write(page)

    def _handle(self, request: http.server.BaseHTTPRequestHandler) -> None:
        parts = urllib.parse.urlsplit(request.path)
        if parts.path != CALLBACK_PATH:
            self._reply(request, 404, "Not found", "This is the Mezmo setup's sign-in callback.")
            return
        query = dict(urllib.parse.parse_qsl(parts.query))
        # As bytes: compare_digest refuses a str that isn't ASCII, and a browser can send any state.
        if not hmac.compare_digest(query.get("state", "").encode("utf-8"), self.state.encode("utf-8")):
            # Not this sign-in's answer: keep waiting for the one that is.
            self._reply(request, 400, "Not this sign-in", "Start the sign-in again from Claude Code.")
            return
        if query.get("error"):
            self._finish(request, ("error", "".join(c for c in query["error"] if c.isprintable())[:100]),
                         "Sign-in cancelled", "Nothing was set up. You can close this tab.")
            return
        if query.get("code"):
            self._finish(request, ("code", query["code"]),
                         "Signed in", "Return to Claude Code; you can close this tab.")
            return
        self._reply(request, 400, "No code", "Mezmo sent no code back. Start the sign-in again.")

    def _finish(self, request: http.server.BaseHTTPRequestHandler, result: Tuple[str, str],
                title: str, text: str) -> None:
        """Keep the first answer; wake wait() once the page is sent, or failed to send."""
        with self._lock:
            first = self.result is None
            if first:
                self.result = result
        if not first:
            self._reply(request, 409, "Already answered", "This sign-in has its answer. You can close this tab.")
            return
        try:
            self._reply(request, 200, title, text)
        finally:
            self._done.set()

    def wait(self, state: str, seconds: float) -> str:
        """The authorization code, once the browser brings it back with state. Raises SignInError."""
        self.state = state
        serving = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        serving.start()
        try:
            self._done.wait(seconds)
        finally:
            self.server.shutdown()
            serving.join()
        with self._lock:
            result = self.result
        if result is None:
            raise SignInError(f"The sign-in didn't finish within {int(seconds)} seconds. Nothing was saved.")
        kind, value = result
        if kind == "error":
            raise SignInError(f"The sign-in was not approved ({value}). Nothing was saved.")
        return value


def exchange(endpoints: Endpoints, client_id: str, code: str, redirect_uri: str, verifier: str,
             send: Transport) -> Grant:
    form = {"grant_type": "authorization_code", "client_id": client_id, "code": code,
            "redirect_uri": redirect_uri, "code_verifier": verifier}
    try:
        status, body = send("POST", endpoints.token, FORM, _form(form), TIMEOUT)
    except NETWORK as error:
        raise SignInError(f"Couldn't reach Mezmo's authorization server: {error}") from error
    if status != 200:
        # An error answer holds no token.
        raise SignInError(f"Mezmo refused the sign-in's code (HTTP {status}): {_reason(body)}")
    data = _json(status, body, "Mezmo's token endpoint")
    access = data.get("access_token")
    if not _header_safe(access):
        raise SignInError("Mezmo's token endpoint gave no usable access token. Nothing was saved.")
    refresh = data.get("refresh_token") if isinstance(data.get("refresh_token"), str) else None
    scope = data.get("scope") if isinstance(data.get("scope"), str) else None
    return Grant(access, refresh, scope)


def require_scope(grant: Grant) -> None:
    granted = set((grant.scope or SCOPES).split())
    if not set(SCOPES.split()) <= granted:
        raise SignInError("The role you checked can't create access tokens or read roles. Run setup again and "
                          "check only Readonly. Nothing was saved.")


def _bearer(grant: Grant) -> Dict[str, str]:
    return {"Authorization": f"Bearer {grant.access}"}


def readonly_role(base: str, grant: Grant, send: Transport) -> str:
    """The role_id of the system Readonly role."""
    data = _get(base + ROLE_PATH, "Mezmo's role list", send, _bearer(grant)).get("data")
    for role in data if isinstance(data, list) else []:
        if isinstance(role, dict) and role.get("system") is True and role.get("slug") == ROLE_SLUG:
            if isinstance(role.get("role_id"), str) and role["role_id"]:
                return role["role_id"]
    raise SignInError("Mezmo lists no built-in Readonly role here, so no narrow token can be made. Use a token "
                      f"made by hand: {ms.PAT_WHERE}.")


def mint(base: str, grant: Grant, role_id: str, days: int, send: Transport,
         now: Optional[datetime.datetime] = None) -> Minted:
    """Create a personal access token that holds only role_id and expires in days."""
    now = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)
    name = f"Claude Code setup {now:%Y-%m-%d %H:%M} UTC"
    expire_at = (now + datetime.timedelta(days=days) + EXPIRY_MARGIN).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = json.dumps({"name": name, "expire_at": expire_at, "roles": [role_id]}).encode()
    try:
        status, answer = send("POST", base + TOKEN_PATH, {**JSON, **_bearer(grant)}, body, TIMEOUT)
    except NETWORK as error:
        # The token may have been made anyway; it expires on its own.
        raise SignInError(f"Couldn't reach Mezmo to create the token: {error}. If one named '{name}' was made, "
                          f"delete it in Mezmo under User Preferences > Access Tokens.") from error
    if status >= 500:
        # A gateway can fail after the API made the token.
        raise SignInError(f"Mezmo answered HTTP {status} to creating the token: {_reason(answer)}. If one named "
                          f"'{name}' was made, delete it in Mezmo under User Preferences > Access Tokens.")
    if status != 201:
        raise SignInError(f"Mezmo didn't create the token (HTTP {status}): {_reason(answer)}. Nothing was saved.")
    try:
        data = json.loads(answer).get("data")
        key, token_id = data.get("access_key"), data.get("token_id")
    except (ValueError, AttributeError):
        key = token_id = None
    if not _header_safe(key):
        raise SignInError(f"Mezmo's answer held no usable token. Delete '{name}' in Mezmo under User "
                          "Preferences > Access Tokens.")
    if not isinstance(token_id, str) or not token_id.isascii() or not token_id.isprintable():
        token_id = ""  # Not one a URL can carry: the token can't be deleted, only named.
    return Minted(key, token_id, name)


def delete_token(base: str, grant: Grant, minted: Minted, send: Transport) -> bool:
    """Delete the new token. False when it may still work. No Content-Type: the API refuses a bodiless
    JSON DELETE. Never raises: it runs while another error is on its way out."""
    if not minted.token_id:
        return False
    try:
        url = f"{base}{TOKEN_PATH}/{urllib.parse.quote(minted.token_id, safe='')}"
        status, _ = send("DELETE", url, {"Accept": "application/json", **_bearer(grant)}, None, TIMEOUT)
    except Exception:  # noqa: BLE001 - an unknown answer: the token may still work, and is named
        return False
    return status in (200, 204, 404)


def revoke(endpoints: Endpoints, client_id: str, grant: Grant, send: Transport) -> bool:
    """Revoke the sign-in's refresh and access tokens (RFC 7009), each on its own. True when both went.
    Never raises."""
    if not endpoints.revocation:
        return False
    done = True
    for token, hint in ((grant.refresh, "refresh_token"), (grant.access, "access_token")):
        if not token:
            continue
        form = {"token": token, "token_type_hint": hint, "client_id": client_id}
        try:
            status, _ = send("POST", endpoints.revocation, FORM, _form(form), TIMEOUT)
        except Exception:  # noqa: BLE001 - one failed revocation doesn't stop the other
            status = 0
        done = done and status == 200
    return done


# --- the whole sign-in ---------------------------------------------------------------------------


def sign_in(mcp_url: str, save: Callable[[str, str], Any], stored: Callable[[str], Optional[bool]], days: int = DEFAULT_DAYS,
            send: Transport = mc.http_request, open_browser: Optional[Callable[[str], Any]] = None,
            wait_seconds: Optional[float] = None, hidden: Optional[Hidden] = None) -> None:
    """Sign in, mint a Readonly token and hand it to save(key, name), which checks and saves it or raises.

    A token save raised on, Ctrl-C included, is deleted again only when stored(key) is False: the store write
    never started. stored(key) is True when a store reads it back, None when that is unknown.
    hidden gets each token as it comes in hand, for the caller's hidden_output.
    """
    hidden = hidden if hidden is not None else Hidden()
    base = ms.api_base(mcp_url)
    endpoints = discover(mcp_url, send)
    with Callback() as callback:
        client_id = register(endpoints, callback.redirect_uri, send, hidden)
        verifier, challenge = pkce_pair()
        # The exchange sends the verifier and the code; an error answer can echo either.
        hidden.add(verifier)
        state = secrets.token_urlsafe(24)
        url = authorization_url(endpoints, client_id, callback.redirect_uri, state, challenge)
        print("Sign in to Mezmo in the browser. On the consent page, choose the account, then check only "
              "Readonly. The new token gets only Readonly whatever you check, and the sign-in itself can only "
              "create tokens and read roles.")
        print("If no browser opens, open this URL in a browser on this machine:")
        print(url)
        # The browser needs the state in the URL above; any later line blanks it.
        hidden.add(state)
        try:
            (open_browser or webbrowser.open)(url)
        except Exception:  # noqa: BLE001 - any browser failure leaves the printed URL
            pass
        code = callback.wait(state, SIGN_IN_SECONDS if wait_seconds is None else wait_seconds)
        hidden.add(code)
    grant = exchange(endpoints, client_id, code, callback.redirect_uri, verifier, send)
    hidden.add(grant.access, grant.refresh)
    minted: Optional[Minted] = None
    try:
        require_scope(grant)
        minted = mint(base, grant, readonly_role(base, grant, send), days, send)
        hidden.add(minted.key)
        print(f"ok    created the personal access token '{minted.name}' (Readonly, {days} days)")
        save(minted.key, minted.name)
        minted = None
    finally:
        # Neither step raises, so the error that stopped the sign-in is the one reported.
        if minted is not None:
            _drop_unsaved(base, grant, minted, stored, send)
        if not revoke(endpoints, client_id, grant, send):
            print("Note: the sign-in's own token wasn't revoked; it expires on its own.")


def _drop_unsaved(base: str, grant: Grant, minted: Minted, stored: Callable[[str], Optional[bool]],
                  send: Transport) -> None:
    """Delete the new token only when the key store surely doesn't hold it; otherwise keep and name it."""
    held = _stored(stored, minted.key)
    if held:
        print(f"Note: '{minted.name}' is saved here although setup didn't finish; it stays in Mezmo.")
    elif held is None:
        # Deleting a token the store holds would leave a dead key saved over the one before it.
        print(f"Note: '{minted.name}' may be saved here: setup couldn't read the key store back. Run setup's "
              "status to check, or delete it in Mezmo under User Preferences > Access Tokens.")
    elif delete_token(base, grant, minted, send):
        print(f"ok    deleted '{minted.name}' in Mezmo again, since it wasn't saved")
    else:
        print(f"Warning: '{minted.name}' may still work in Mezmo; setup couldn't delete it. Delete it under "
              "User Preferences > Access Tokens.")


def _stored(stored: Callable[[str], Optional[bool]], key: str) -> Optional[bool]:
    """True when a key store read back key, False when no store write started, None when that is unknown."""
    try:
        return stored(key)
    except Exception:  # noqa: BLE001 - an unknown answer
        return None


def parse_days(text: str) -> int:
    """argparse type for --expire-days: a whole number of days, 1 to 365."""
    try:
        days = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number of days: {text!r}") from None
    if not 1 <= days <= MAX_DAYS:
        raise argparse.ArgumentTypeError(f"must be 1 to {MAX_DAYS} days, not {days}")
    return days
