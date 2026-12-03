"""Mezmo login: an OAuth token for the hooks and the plugin's MCP server.

The same file is in the Claude Code and Codex plugins, so one sign-in serves both on a machine.

Claude Code keeps the token it gets for an MCP server to itself, so the governance and ledger
hooks can't use it. This logs in the same way, for the plugin: it reads the MCP URL's protected
resource metadata (RFC 9728) and its authorization server's metadata (RFC 8414), registers a
public client (RFC 7591), and signs the user in with the authorization code flow and PKCE,
through the browser and a callback on this machine. The token names the person who signed in,
so governance decisions and ledger entries name them too.

Tokens are kept per MCP host, so each Mezmo environment has its own login: in the macOS
Keychain, else in a file only this user can read. A token about to expire is refreshed.

    python3 mezmo_oauth.py login [--mcp-url URL]
    python3 mezmo_oauth.py logout [--mcp-url URL]
    python3 mezmo_oauth.py status [--mcp-url URL]
    python3 mezmo_oauth.py headers     # for the MCP server's headersHelper
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import http.server as http_server
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Mapping, Optional, Tuple


PRODUCTION_MCP_URL = "https://mcp.mezmo.com/mcp"
MCP_URL_ENV = "MEZMO_MCP_URL"
MCP_URL_OPTION = "CLAUDE_PLUGIN_OPTION_MCP_URL"
MCP_KEY_ENV = "MEZMO_MCP_KEY"
# What Claude Code tells a headersHelper about the server it is for.
HELPER_URL_ENV = "CLAUDE_CODE_MCP_SERVER_URL"
KEYCHAIN_SERVICE = "mezmo-oauth"
STORE_DIR_ENV = "MEZMO_OAUTH_DIR"
CLIENT_NAME = "Mezmo plugin for Claude Code"
CALLBACK_PATH = "/callback"
LOGIN_TIMEOUT_SECONDS = 300.0
HTTP_TIMEOUT_SECONDS = 10.0
# Whether an MCP server offers a sign-in is checked with one short request and kept: an answer of
# yes for a week, and no for an hour, so an environment that gains a sign-in is noticed soon.
OFFERS_PROBE_SECONDS = 3.0
OFFERS_YES_SECONDS = 7 * 24 * 3600
OFFERS_NO_SECONDS = 3600
# A server that can't be reached is asked again after this long, so working offline doesn't make
# every call wait for the probe.
OFFERS_DOWN_SECONDS = 60
# `security -i` reads a command line of about 4 KB; a login too big for that is kept in the file.
KEYCHAIN_MAX_CHARACTERS = 3500
# Refresh a token this close to expiring, so a call never goes out with one that lapses on the way.
REFRESH_MARGIN_SECONDS = 60
RESOURCE_METADATA = re.compile(r'resource_metadata="([^"]+)"')
MAX_BODY_BYTES = 1 << 20

class LoginError(Exception):
    """A login step failed. The message never quotes a token."""


class LoginRejected(LoginError):
    """The authorization server refused the login for good, such as a revoked refresh token."""


class SignInPending(LoginError):
    """A sign-in is still open in the browser after the call that needs it stopped waiting."""


class LoginUnavailable(LoginError):
    """A login is kept but can't be used right now: its refresh failed for a reason that may pass,
    or the Keychain can't be read. Governance treats this as a configured key that fails, and
    denies, rather than as no login, which would let calls through unchecked."""


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    """Hand a 3xx back as the answer, so a request never goes to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def _refuse_unsafe(url: str) -> None:
    """Only https, or http to this machine, and no user name or password in the URL."""
    parsed = urllib.parse.urlparse(url)
    loopback = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if parsed.username is not None or parsed.password is not None:
        raise LoginError("the URL must not hold a user name or password")
    if not (parsed.scheme == "https" or (parsed.scheme == "http" and loopback)):
        raise LoginError(f"{parsed.hostname or 'the URL'} must use https://")


def _is_macos() -> bool:
    return sys.platform == "darwin"


def _security(args: list, stdin: Optional[str] = None) -> Tuple[int, str]:
    """macOS's `security`: (exit code, stdout). Its stderr is dropped."""
    try:
        done = subprocess.run(
            ["security", *args], input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return done.returncode, done.stdout or ""


def _keychain_quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


Http = Callable[[str, str, Mapping[str, str], Optional[bytes]], Tuple[int, Dict[str, Any]]]


def mcp_url(environ: Mapping[str, str] = os.environ) -> str:
    """The MCP URL the plugin's server uses: MEZMO_MCP_URL, else the option, else production.

    "" when Mezmo MCP is turned off (`off`): there's then no environment to sign in to, and
    nothing that takes a URL signs in or finds a login.
    """
    for name in (MCP_URL_ENV, MCP_URL_OPTION):
        value = (environ.get(name) or "").strip()
        if value.lower() == "off":
            return ""
        if value:
            return value
    return PRODUCTION_MCP_URL


def api_host_for(url: str) -> Optional[str]:
    """The Mezmo API host beside an MCP URL's host (api.use.dev.mezmo.it beside
    mcp.use.dev.mezmo.it), or None when the host isn't an `mcp.` one."""
    try:
        host = host_of(url)
    except LoginError:
        return None
    return "api." + host[len("mcp."):] if host.startswith("mcp.") else None


def serves(url: str, destination: str) -> bool:
    """Whether a login for MCP URL `url` may be sent to `destination`: only to its own
    environment's API host, so a token is never sent to another environment."""
    try:
        return api_host_for(url) is not None and host_of(destination) == api_host_for(url)
    except LoginError:
        return False


def host_of(url: str) -> str:
    """The URL's host, lowercase: what a login is kept under."""
    host = urllib.parse.urlparse(url).hostname
    if not host:
        raise LoginError("the Mezmo MCP URL has no host")
    return host.lower()


# Talking to the authorization server


def http_json(
    method: str, url: str, headers: Mapping[str, str], body: Optional[bytes], timeout: float = HTTP_TIMEOUT_SECONDS,
) -> Tuple[int, Dict[str, Any]]:
    """(status, JSON body) without following redirects. A body that isn't a JSON object is {}."""
    _refuse_unsafe(url)
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        with urllib.request.build_opener(_RefuseRedirect).open(request, timeout=timeout) as response:
            status, raw, reply_headers = response.status, response.read(MAX_BODY_BYTES), response.headers
    except urllib.error.HTTPError as err:
        status, raw, reply_headers = err.code, err.read(MAX_BODY_BYTES), err.headers
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
    except ValueError:
        parsed = {}
    data = parsed if isinstance(parsed, dict) else {}
    challenge = reply_headers.get("WWW-Authenticate") if reply_headers else None
    if challenge:
        data["_www_authenticate"] = challenge
    return status, data


def offers_login(url: str, probe: Optional[Http] = None) -> bool:
    """Whether url's MCP server offers a Mezmo sign-in. See offers_state."""
    return offers_state(url, probe) == "yes"


def offers_state(url: str, probe: Optional[Http] = None) -> str:
    """"yes" when url's MCP server offers a Mezmo sign-in: it answers a request with no token with a
    401 that names its OAuth metadata. "no" when it answers without one, "down" when it can't be
    reached or is busy or failing. Not every Mezmo environment does yet; where one doesn't, the
    plugin works with a service key, as it did before the sign-in, and never opens a browser.

    One short request, kept per host: yes for a week, no for an hour. A server that can't be
    reached, or is busy or failing (5xx, 408, 429), counts as no for a minute only.
    """
    try:
        host = host_of(url)
        path = store_dir() / f"{host}.offers"
        try:
            kept = path.read_text(encoding="utf-8").strip()
            age = time.time() - path.stat().st_mtime
        except OSError:
            kept, age = "", 0.0
        for answer, lifetime in (("yes", OFFERS_YES_SECONDS), ("no", OFFERS_NO_SECONDS), ("down", OFFERS_DOWN_SECONDS)):
            if kept == answer and age < lifetime:
                return answer
        try:
            status, body = (probe or _probe)(
                "POST", url, {"Content-Type": "application/json", "Accept": "application/json"}, b"{}"
            )
        except (OSError, ValueError, urllib.error.URLError):
            status, body = 0, {}
        offers = status == 401 and bool(RESOURCE_METADATA.search(str(body.get("_www_authenticate") or "")))
        # A no is kept only when the server answered for itself. A busy or failing one (5xx, 408,
        # 429) says nothing about the sign-in, so it isn't kept, and the next call asks again.
        definite = offers or (400 <= status < 500 and status not in (408, 429))
        answer = ("yes" if offers else "no") if definite else "down"
        store_dir().mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(answer, encoding="utf-8")
        return answer
    except (LoginError, OSError, ValueError, urllib.error.URLError):
        return "down"


def _probe(method: str, url: str, headers: Mapping[str, str], body: Optional[bytes]) -> Tuple[int, Dict[str, Any]]:
    """http_json with a short timeout, for checks that run while a session starts."""
    return http_json(method, url, headers, body, timeout=OFFERS_PROBE_SECONDS)


def discover(url: str, http: Http = http_json) -> Dict[str, Any]:
    """The MCP server's resource and its authorization server's endpoints.

    The MCP server answers a request with no token with a 401 that names its protected resource
    metadata, which names the authorization server, whose own metadata lists its endpoints.
    """
    status, body = http("POST", url, {"Content-Type": "application/json", "Accept": "application/json"}, b"{}")
    found = RESOURCE_METADATA.search(str(body.get("_www_authenticate") or ""))
    if status != 401 or not found:
        raise LoginError(
            f"{host_of(url)} doesn't offer a Mezmo sign-in (HTTP {status}): not every Mezmo environment"
            " does yet. Use a Mezmo service key there instead"
        )
    status, resource = http("GET", found.group(1), {"Accept": "application/json"}, None)
    servers = resource.get("authorization_servers")
    if status != 200 or not isinstance(servers, list) or not servers or not isinstance(servers[0], str):
        raise LoginError(f"{host_of(url)} did not name an authorization server (HTTP {status})")
    issuer = servers[0].rstrip("/")
    status, metadata = http("GET", f"{issuer}/.well-known/oauth-authorization-server", {"Accept": "application/json"}, None)
    endpoints = {name: metadata.get(name) for name in ("authorization_endpoint", "token_endpoint", "registration_endpoint")}
    if status != 200 or not all(isinstance(value, str) and value for value in endpoints.values()):
        raise LoginError(f"{host_of(issuer)} did not describe its login endpoints (HTTP {status})")
    for endpoint in endpoints.values():
        _refuse_unsafe(endpoint)  # the browser opens the authorization endpoint, so it's checked too
    if "S256" not in (metadata.get("code_challenge_methods_supported") or ["S256"]):
        raise LoginError(f"{host_of(issuer)} does not support PKCE with S256")
    resource_url = resource.get("resource") if isinstance(resource.get("resource"), str) else url
    return {"issuer": issuer, "resource": resource_url, **endpoints}


def register(endpoints: Mapping[str, Any], redirect_uri: str, http: Http = http_json) -> str:
    """Register a public client for this login and return its id."""
    payload = {
        "client_name": CLIENT_NAME,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
    status, body = http(
        "POST", endpoints["registration_endpoint"],
        {"Content-Type": "application/json", "Accept": "application/json"}, json.dumps(payload).encode(),
    )
    client_id = body.get("client_id")
    if status not in (200, 201) or not isinstance(client_id, str) or not client_id:
        raise LoginError(f"registering this login failed (HTTP {status})")
    return client_id


def _form(values: Mapping[str, str]) -> bytes:
    return urllib.parse.urlencode(values).encode()


def _tokens(body: Mapping[str, Any], login: Mapping[str, Any]) -> Dict[str, Any]:
    access = body.get("access_token")
    if not isinstance(access, str) or not access:
        raise LoginError("the authorization server answered without a token")
    expires_in = body.get("expires_in")
    lifetime = expires_in if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool) else 3600
    refresh = body.get("refresh_token") if isinstance(body.get("refresh_token"), str) else login.get("refresh_token")
    return {**login, "access_token": access, "refresh_token": refresh, "expires_at": int(time.time() + lifetime)}


def exchange_code(login: Mapping[str, Any], code: str, verifier: str, redirect_uri: str, http: Http = http_json) -> Dict[str, Any]:
    status, body = http(
        "POST", login["token_endpoint"], {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        _form({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": login["client_id"],
            "code_verifier": verifier,
            "resource": login["resource"],
        }),
    )
    if status != 200:
        raise LoginError(f"exchanging the login code failed (HTTP {status})")
    return _tokens(body, login)


def refresh(login: Mapping[str, Any], http: Http = http_json) -> Dict[str, Any]:
    """A new token for the login. LoginRejected when the server refuses it for good (400 or 401,
    as for a revoked or expired refresh token); LoginError for anything that may pass."""
    if not login.get("refresh_token"):
        raise LoginRejected("the login has expired. Run /mezmo:login again")
    status, body = http(
        "POST", login["token_endpoint"], {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        _form({
            "grant_type": "refresh_token",
            "refresh_token": login["refresh_token"],
            "client_id": login["client_id"],
            "resource": login["resource"],
        }),
    )
    if status in (400, 401):
        raise LoginRejected(f"the login has expired (HTTP {status}). Run /mezmo:login again")
    if status != 200:
        raise LoginError(f"the login couldn't be refreshed (HTTP {status})")
    return _tokens(body, login)


# The browser half of the login


def pkce_pair() -> Tuple[str, str]:
    """(verifier, S256 challenge)."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def authorization_url(login: Mapping[str, Any], redirect_uri: str, challenge: str, state: str) -> str:
    query = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": login["client_id"],
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
        "resource": login["resource"],
    })
    return f"{login['authorization_endpoint']}?{query}"


class _Callback(http_server.BaseHTTPRequestHandler):
    result: Dict[str, str] = {}
    done = threading.Event()

    def do_GET(self) -> None:  # noqa: N802 (the handler's name is http.server's)
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != CALLBACK_PATH:
            self.send_response(404)
            self.end_headers()
            return
        query = {name: values[0] for name, values in urllib.parse.parse_qs(parsed.query).items()}
        type(self).result.update(query)
        ok = "code" in query
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        message = "You're signed in to Mezmo. You can close this tab." if ok else "Mezmo sign-in did not finish."
        self.wfile.write(f"<html><body><p>{message}</p></body></html>".encode())
        type(self).done.set()

    def log_message(self, *args: Any) -> None:
        pass


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def login(
    url: str,
    http: Http = http_json,
    open_browser: Callable[[str], Any] = webbrowser.open,
    replace: bool = True,
) -> Optional[Dict[str, Any]]:
    """Sign in through the browser and keep the token for url's host.

    Asked for by a person (/mezmo:login, setup), it replaces a sign-in already under way for the
    host, so they get a fresh browser tab. Started by a hook (`replace=False`), it leaves one
    under way alone and returns None.
    """
    host = host_of(url)
    # First, so an environment with no Mezmo login fails before anything is written or replaced.
    endpoints = discover(url, http)
    with _sign_in_lock(host):
        pending = running_sign_in(host)
        if pending and not replace:
            return None
        if pending:
            # This process's id goes in first, so a call waiting on the sign-in never sees none
            # under way between the old one ending and this one taking over.
            _attempt(host).write_text(str(os.getpid()), encoding="utf-8")
            with contextlib.suppress(OSError):
                os.kill(pending, 15)
        _claim_sign_in(host)
    try:
        return _login(url, endpoints, http, open_browser)
    finally:
        _release_sign_in(host)


def _login(url: str, endpoints: Dict[str, Any], http: Http, open_browser: Callable[[str], Any]) -> Dict[str, Any]:
    port = _free_port()
    redirect_uri = f"http://127.0.0.1:{port}{CALLBACK_PATH}"
    record = {**endpoints, "mcp_url": url, "client_id": register(endpoints, redirect_uri, http)}
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(24)

    handler = type("Callback", (_Callback,), {"result": {}, "done": threading.Event()})
    server = http_server.HTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        address = authorization_url(record, redirect_uri, challenge, state)
        print(f"Opening your browser to sign in to Mezmo. If it doesn't open, visit:\n{address}", flush=True)
        open_browser(address)
        if not handler.done.wait(LOGIN_TIMEOUT_SECONDS):
            raise LoginError("the sign-in did not finish within 5 minutes")
    finally:
        server.shutdown()
        server.server_close()
    result = handler.result
    if result.get("state") != state:
        raise LoginError("the sign-in answered for another request")
    if "code" not in result:
        raise LoginError(f"the sign-in was refused: {result.get('error_description') or result.get('error') or 'no code'}")
    tokens = exchange_code(record, result["code"], verifier, redirect_uri, http)
    with _refresh_lock(host_of(url)):
        save(host_of(url), tokens)
    return tokens


# Where logins are kept


def store_dir() -> Path:
    return Path(os.environ.get(STORE_DIR_ENV) or Path.home() / ".mezmo" / "oauth").expanduser()


def _use_keychain() -> bool:
    return _is_macos() and not os.environ.get(STORE_DIR_ENV)


def _file(host: str) -> Path:
    return store_dir() / f"{host}.json"


def _marker(host: str) -> Path:
    """Says a login for host is in the Keychain, so the hooks, which run on every tool call,
    ask the Keychain only when there is one. It holds nothing secret."""
    return store_dir() / f"{host}.keychain"


def stored(host: str) -> bool:
    """Whether a login for host is kept, whether or not it can be read right now."""
    return _marker(host).exists() or _file(host).exists()


def load(host: str) -> Optional[Dict[str, Any]]:
    """The login kept for host, or None: none kept, or it can't be read (see `stored`)."""
    if _use_keychain() and _marker(host).exists():
        code, output = _security(["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", host, "-w"])
        raw = output.strip() if code == 0 else ""
    else:
        try:
            raw = _file(host).read_text(encoding="utf-8")
        except OSError:
            raw = ""
    try:
        record = json.loads(raw) if raw else None
    except ValueError:
        return None
    return record if isinstance(record, dict) and isinstance(record.get("access_token"), str) else None


def save(host: str, record: Mapping[str, Any]) -> None:
    """Keep host's login: in the macOS Keychain when it fits a `security -i` command line, else in
    a file only this user can read."""
    text = json.dumps(record, separators=(",", ":"), sort_keys=True)
    if _use_keychain() and len(text) <= KEYCHAIN_MAX_CHARACTERS:
        # `add-generic-password -w <token>` would put the token in the process list, so `security -i`
        # reads the same command from stdin, and its argv is only `security -i`. -U replaces an item.
        command = " ".join([
            "add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", _keychain_quote(host),
            "-l", _keychain_quote(f"Mezmo login ({host})"), "-w", _keychain_quote(text),
        ])
        _security(["-i"], stdin=command + "\n")
        # security -i exits 0 even when the command fails, so read the login back.
        code, output = _security(["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", host, "-w"])
        if code != 0 or output.strip() != text:
            raise LoginError("the login could not be saved in the macOS Keychain")
        store_dir().mkdir(mode=0o700, parents=True, exist_ok=True)
        _marker(host).touch(mode=0o600)
        with contextlib.suppress(FileNotFoundError):
            _file(host).unlink()
        return
    folder = store_dir()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = _file(host)
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(temporary, path)
    if _use_keychain() and _marker(host).exists():
        # Too big for the Keychain this time: drop the older Keychain copy, so the file is what's read.
        _marker(host).unlink()
        _security(["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", host])


def forget(host: str) -> bool:
    """Remove host's login. True if there was one.

    Under the refresh lock, so a refresh under way can't save the login back after it's removed.
    """
    with _refresh_lock(host):
        return _forget(host)


def _forget(host: str) -> bool:
    removed = False
    if _marker(host).exists():
        _marker(host).unlink()
        removed = True
    if _use_keychain():
        removed = _security(["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", host])[0] == 0 or removed
    with contextlib.suppress(FileNotFoundError):
        _file(host).unlink()
        removed = True
    return removed


def forget_rejected(url: str, token: str) -> bool:
    """Remove url's login when Mezmo rejected its token, unless it has been replaced since. A
    rejected login can't sign anything in, and while it's kept it blocks the commands, such as
    /mezmo:login, that would replace it. True when it removed it."""
    host = host_of(url)
    with _refresh_lock(host):
        record = load(host)
        if record is None or record.get("access_token") != token:
            return False
        return _forget(host)


def restore(host: str, replaced_by: Mapping[str, Any], previous: Optional[Mapping[str, Any]]) -> bool:
    """Put `previous` back, or remove the login when it's None, only while the stored login is still
    `replaced_by`. A sign-out or sign-in since then is left alone. True when it restored."""
    with _refresh_lock(host):
        if load(host) != dict(replaced_by):
            return False
        if previous is None:
            _forget(host)
        else:
            save(host, previous)
        return True


@contextlib.contextmanager
def _refresh_lock(host: str) -> Iterator[None]:
    """One change to host's stored login at a time, across processes, where flock exists: a
    refresh, a sign-in's save or a sign-out."""
    with _file_lock(f"{host}.lock"):
        yield


@contextlib.contextmanager
def _sign_in_lock(host: str) -> Iterator[None]:
    """One process at a time checks for and starts host's sign-in."""
    with _file_lock(f"{host}.sign-in.lock"):
        yield


@contextlib.contextmanager
def _file_lock(name: str) -> Iterator[None]:
    folder = store_dir()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(folder / name, "a", encoding="utf-8") as handle:
        try:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX)
        except (ImportError, OSError):
            pass
        yield


# Which login each token this process handed out came from, read from the same stored record as the
# token itself, so naming its retries never mixes one login's token with another's name.
_handed: Dict[str, str] = {}


def _handed_out(host: str, record: Mapping[str, Any]) -> str:
    token = record["access_token"]
    client = record.get("client_id")
    if isinstance(client, str):
        _handed[token] = f"login:{host}:{client}"
    return token


def access_token(
    url: Optional[str] = None, http: Http = http_json, strict: bool = False, min_seconds: float = REFRESH_MARGIN_SECONDS,
) -> Optional[str]:
    """A current token for the MCP URL's host, refreshed if it is about to expire, or None.

    A login the authorization server refuses for good is removed, as if never kept, so the next
    call can sign in again. With `strict`, a login that's kept but can't be used now (a refresh
    that failed for a reason that may pass, or a Keychain that can't be read) raises
    LoginUnavailable rather than counting as no login, so governance denies rather than lets
    calls through unchecked. The token returned is good for at least `min_seconds` more, refreshed
    first if it isn't, so a call that may wait that long never sends one that lapses on the way.
    """
    try:
        host = host_of(url if url else mcp_url())
    except LoginError:
        return None

    def missing() -> None:
        if strict and stored(host):
            raise LoginUnavailable(f"the Mezmo login for {host} is kept but can't be read; is the Keychain locked?")

    try:
        record = load(host)
        if record is None:
            missing()
            return None
        if record.get("expires_at", 0) - time.time() > min_seconds:
            return _handed_out(host, record)
        with _refresh_lock(host):
            # Read again under the lock: another process may have refreshed it, signed out, or
            # signed in as someone else while this one waited. Only what is stored now is refreshed.
            record = load(host)
            if record is None:
                missing()
                return None
            if record.get("expires_at", 0) - time.time() > min_seconds:
                return _handed_out(host, record)
            try:
                record = refresh(record, http)
            except LoginRejected:
                _forget(host)
                return None
            save(host, record)
            return _handed_out(host, record)
    except LoginUnavailable:
        raise
    except (LoginError, OSError, KeyError, TypeError, ValueError, urllib.error.URLError) as error:
        if strict:
            raise LoginUnavailable(f"the Mezmo login for {host} couldn't be refreshed: {error}") from None
        return None


def _attempt(host: str) -> Path:
    """Holds the process id of the sign-in under way for host, while there is one. The sign-in
    holds a lock on it for as long as it runs, so a process id left behind by one that was killed,
    and since reused by another program, isn't mistaken for a sign-in."""
    return store_dir() / f"{host}.attempt"


# How long a just-started sign-in counts as under way before it has taken the attempt's lock: it
# first finds the login server, which can take a few requests.
SIGN_IN_START_SECONDS = 60
# The attempt files this process holds the lock on, while its sign-in runs.
_held: Dict[str, Any] = {}


def _locked(path: Path) -> bool:
    """Whether another process holds the lock on path. True where locks can't be checked."""
    try:
        import fcntl
    except ImportError:
        return True
    try:
        with open(path, "a", encoding="utf-8") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(handle, fcntl.LOCK_UN)
            return False
    except OSError:
        return True


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def running_sign_in(host: str) -> Optional[int]:
    """The process id of a sign-in for host that is still under way, or None.

    Only a live process counts: a sign-in someone canceled, or one whose process ended any other way,
    is over, so the next call that needs Mezmo opens a new one.
    """
    path = _attempt(host)
    try:
        pid = int(path.read_text(encoding="utf-8").strip() or "0")
        age = time.time() - path.stat().st_mtime
    except (OSError, ValueError):
        return None
    if pid <= 0 or pid == os.getpid() or not _alive(pid):
        return None
    # Under way: it holds the lock, or it started moments ago and hasn't taken it yet.
    return pid if _locked(path) or age < SIGN_IN_START_SECONDS else None


def _claim_sign_in(host: str) -> None:
    """Record this process as host's sign-in under way, and hold the attempt's lock while it runs."""
    store_dir().mkdir(mode=0o700, parents=True, exist_ok=True)
    handle = open(_attempt(host), "a+", encoding="utf-8")  # noqa: SIM115 (held until the sign-in ends)
    try:
        import fcntl

        fcntl.flock(handle, fcntl.LOCK_EX)
    except (ImportError, OSError):
        pass
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()))
    handle.flush()
    _held[host] = handle


def _release_sign_in(host: str) -> None:
    """Clear the record, unless another sign-in has replaced this one since, and let the lock go."""
    with contextlib.suppress(OSError):
        if _attempt(host).read_text(encoding="utf-8").strip() == str(os.getpid()):
            _attempt(host).unlink()
    handle = _held.pop(host, None)
    if handle is not None:
        handle.close()


def start_background_login(url: str) -> bool:
    """Start a sign-in for url's environment in a process of its own, which opens the browser.

    The hooks and the settings save call this, so nobody has to know to run /mezmo:login. One
    already under way for the environment is left to finish rather than opened twice. True when
    a sign-in is under way now.
    """
    if not offers_login(url):
        return False
    try:
        host = host_of(url)
        # Checking and claiming are one step, so two first calls can't both open a sign-in.
        with _sign_in_lock(host):
            if running_sign_in(host):
                return True
            folder = store_dir()
            log = open(folder / f"{host}.login.log", "w", encoding="utf-8")  # noqa: SIM115 (the child owns it)
            with log:
                process = subprocess.Popen(
                    [sys.executable, str(Path(__file__).resolve()), "login", "--background", "--mcp-url", url],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    start_new_session=True, close_fds=True,
                )
            # Recorded before the lock is let go, so the next call finds it.
            if getattr(process, "pid", None):
                _attempt(host).write_text(str(process.pid), encoding="utf-8")
        return True
    except (LoginError, OSError):
        return False


def hold_sign_in(url: str, session_id: Optional[str]) -> None:
    """Don't open a sign-in on this session's own again, as after Mezmo rejected the login it got:
    signing in again by itself would only be rejected again. /mezmo:login still signs in."""
    if not session_id:
        return
    with contextlib.suppress(LoginError, OSError):
        marker = _session_marker(host_of(url), session_id)
        marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        marker.touch()


def sign_in_held(url: str, session_id: Optional[str]) -> bool:
    """Whether this session closed a sign-in to url's environment, or had its login rejected, so
    it doesn't open another on its own."""
    if not session_id:
        return False
    try:
        return _session_marker(host_of(url), session_id).exists()
    except (LoginError, OSError):
        return False


def login_id(url: str, token: str) -> Optional[str]:
    """A name for the login `token` came from that stays the same across that login's refreshes:
    its host and client (each sign-in registers its own client). It's the name recorded when this
    process got the token, from the same stored record, so a refresh or another session's sign-in
    since can't change it. None for a token this process didn't get from the store: the caller
    then keys on the token itself, so nothing is ever resent with another login's token."""
    named = _handed.get(token)
    try:
        host = host_of(url if url else mcp_url())
    except LoginError:
        return None
    return named if named and named.startswith(f"login:{host}:") else None


def _session_marker(host: str, session_id: str) -> Path:
    name = hashlib.sha256(f"{host}\n{session_id}".encode("utf-8")).hexdigest()[:24]
    return store_dir() / "sessions" / name


def sign_in_when_needed(
    url: str,
    session_id: Optional[str] = None,
    wait_seconds: float = LOGIN_TIMEOUT_SECONDS,
    poll_seconds: float = 1.0,
) -> Optional[str]:
    """A token for url's environment, signing in through the browser if there is none, or None.

    For the hooks: the first call that needs Mezmo opens the sign-in and waits up to
    `wait_seconds` for it. A sign-in already under way, from another call or the settings save, is
    waited on rather than opened twice. A sign-in this session opened and that ended without a
    login, because it was canceled or closed, isn't opened again in the same session, so the calls
    after it go on without a login. The next session opens one again. SignInPending when a
    sign-in is still open when the wait ends.
    """
    token = access_token(url)
    if token:
        return token
    marker: Optional[Path] = None
    try:
        host = host_of(url)
        marker = _session_marker(host, session_id) if session_id else None
        if not running_sign_in(host):
            if marker is not None and marker.exists():
                return None
            if not start_background_login(url):
                return None
            if marker is not None:
                marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                marker.touch()
    except (LoginError, OSError):
        return None
    deadline = time.time() + wait_seconds
    token = None
    while time.time() < deadline:
        time.sleep(poll_seconds)
        token = access_token(url)
        if token:
            break
        if not running_sign_in(host):
            token = access_token(url)  # It ended: canceled, failed, or signed in just now.
            break
    else:
        token = access_token(url)
        if not token and running_sign_in(host):
            # Still open in the browser: the call must not go on as if there were no login.
            raise SignInPending(f"the Mezmo sign-in to {host} is still open in the browser; finish it, then try again")
    if token and marker is not None:
        # The marker only holds back a sign-in that was closed. One that worked leaves the session
        # free to sign in again, as after Mezmo rejects this login and the plugin removes it.
        with contextlib.suppress(OSError):
            marker.unlink()
    return token


# The command line


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Sign the Mezmo plugin in, out, or check it.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("login", "logout", "status"):
        command = commands.add_parser(name)
        command.add_argument("--mcp-url", help="The Mezmo MCP URL (default: MEZMO_MCP_URL, the plugin option, else production)")
        if name == "login":
            # How a hook starts it: leave a sign-in already under way alone, rather than replace it.
            command.add_argument("--background", action="store_true", help=argparse.SUPPRESS)
    commands.add_parser("headers", help="Print the MCP server's Authorization header, for its headersHelper")
    args = parser.parse_args(argv)

    if args.command == "headers":
        # A key set for the MCP server (MEZMO_MCP_KEY) wins over the login, as keys do in the hooks:
        # printing nothing leaves the server's static Authorization header in place.
        if os.environ.get(MCP_KEY_ENV, "").strip():
            print("{}")
            return 0
        token = access_token(os.environ.get(HELPER_URL_ENV) or None)
        print(json.dumps({"Authorization": f"Bearer {token}"} if token else {}))
        return 0

    url = args.mcp_url or mcp_url()
    if not url:
        print("Mezmo MCP is turned off (its URL is `off`), so there's no Mezmo environment to sign in to.", file=sys.stderr)
        return 1
    try:
        return _command(args, url)
    except (LoginError, OSError, ValueError, urllib.error.URLError) as error:
        print(f"Mezmo sign-in failed: {error}", file=sys.stderr)
        return 1


def _command(args: argparse.Namespace, url: str) -> int:
    host = host_of(url)
    if args.command == "logout":
        print(f"Signed out of {host}." if forget(host) else f"No login for {host}.")
        return 0
    if args.command == "status":
        record = load(host)
        if record is None:
            print(f"Not signed in to {host}. Run /mezmo:login.")
            return 1
        left = int(record.get("expires_at", 0) - time.time())
        state = f"token valid for {left // 60} more minutes" if left > 0 else "token expired, refreshed on next use"
        print(f"Signed in to {host} ({state}).")
        return 0
    try:
        if login(url, replace=not args.background) is None:
            print(f"A sign-in to {host} is already under way.")
            return 0
    except LoginError as error:
        print(f"Mezmo sign-in failed: {error}", file=sys.stderr)
        return 1
    print(f"Signed in to {host}. In Claude Code, run /mcp reconnect all so Mezmo MCP uses this login;"
          " in Codex, start a new session.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
