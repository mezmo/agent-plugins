"""`mezmo-governance signup`: a Mezmo trial and a personal access token saved for the plugins, with no paste.

A dev and preview path: sign-up is not public in production, so signup refuses the production API
unless --allow-prod says Mezmo has opened it there.

Steps, in the Mezmo web app's own routes: sign up, sign in, the mailed 6-digit code, org create and
activate. The signed-in web session then mints a personal access token (POST /v3/auth/token, named
mezmo-setup-<run>, TOKEN_DAYS days) and hands it straight to /mezmo:setup's save path
(claude-code/scripts/mezmo_setup.py save_key) in this process: the token is never printed, logged,
put in a command line or written to a file. An address that already has an account signs in instead
and mints the token in the account it lands on, or the one --account names.

A new token is refused (403) for its first seconds, so signup asks the ledger again with backoff,
up to TOKEN_WAIT_S seconds, before it saves. A failure before the save deletes the token it minted;
once the save path runs the store may hold it, so a failure there keeps it and names it.

Then signup sets up each agent this machine has (--agents picks them): Claude Code reads the saved
token as it is; Codex runs its own setup (codex/mezmo_setup.py --keep-key) for the same MCP URL, which
reads the token from the shared key store, so it is in no command line or environment either; OpenCode
2.x gets an MCP entry whose header reads the token's 0600 file (mezmo_settings.set_opencode_mcp). The
report says, per agent, set up, skipped or failed with the reason; one failing undoes no other, and
the token stays saved.

Signup makes no service key, Governance agent or policy: Governance stays its own optional step,
/mezmo:setup governance.

The environment is --mcp-url, else MEZMO_MCP_URL in the user's own Claude Code settings, else
production: never a project's settings or the shell, which a cloned repository can set. Its API
must be on a Mezmo host (*.mezmo.com, *.mezmo.it). The API is the MCP URL's api. sibling and the
web app its app. sibling, or MEZMO_APP_URL, which must be of the same environment. Every check runs
before the password is sent anywhere.

--test-run RUN tags the address (you+RUN@domain) and the token's name for test runs.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import html.parser
import http.client
import http.cookies
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple, Union

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup_output as so  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
CLAUDE_SCRIPTS = REPO / "claude-code" / "scripts"
# The Claude Code plugin's own modules: appended, so a tools module of the same name still wins.
if str(CLAUDE_SCRIPTS) not in sys.path:
    sys.path.append(str(CLAUDE_SCRIPTS))
import mezmo_common as mc  # noqa: E402
import mezmo_settings as ms  # noqa: E402
import setup_notice  # noqa: E402


def load_setup() -> Any:
    """claude-code/scripts/mezmo_setup.py by its path: codex/ holds another mezmo_setup.py."""
    spec = importlib.util.spec_from_file_location("claude_code_mezmo_setup", CLAUDE_SCRIPTS / "mezmo_setup.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


setup = load_setup()

APP_ENV = "MEZMO_APP_URL"
PASSWORD_ENV = "MEZMO_SIGNUP_PASSWORD"
CODE_CMD_ENV = "MEZMO_SIGNUP_CODE_CMD"
LOOPBACK = ("127.0.0.1", "localhost", "::1")
TIMEOUT_S = 30
CODE_TRIES = 3
CODE_CMD_S = 600  # the command waits for the mail itself
MAX_REDIRECTS = 5
# A new owner's rights lag org activate: a write answers 403 at once and passes minutes later. A
# refused mint makes nothing, so a trial retries it. Count tries, not clock time.
MINT_RETRY_WAIT_S = 5
MINT_RETRY_S = 60
# The token lives this long; Mezmo refuses an expiry under one day.
TOKEN_DAYS = 30
# A new token answers 403 for its first ~1-6 s: the pauses before each next ledger check.
TOKEN_WAITS = (1, 2, 4, 8)
TOKEN_WAIT_S = sum(TOKEN_WAITS)
TAG_PREFIX = "mezmo-setup-"
RUN_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
TOKEN_RE = re.compile(r"[\x21-\x7e]{1,512}")
CSRF_META = ("csrf-token", "_csrf", "csrf")
# Where a session that is not signed in ends up: the sign-in page holds a CSRF token too.
NOT_SIGNED_IN = ("/account/signin", "/account/signup", "/auth/")
# The web app serves an account's pages under /<account id>/ (10 hex digits).
LANDED_ACCT_RE = re.compile(r"/([0-9a-f]{10})(?:/|$)")
EXISTS = "already have an account"
TOKENS_PAGE = "User Preferences > Access Tokens"
# Every next step is a command a person can paste. It names the launcher by its absolute path: the
# guided setup runs signup from the person's own folder.
LAUNCHER = shlex.quote(str(REPO / "mezmo-governance"))
AGAIN = f"{LAUNCHER} signup"
RELOAD = "/reload-plugins in Claude Code, or a new session"
CODEX_RESTART = "quit Codex completely and start it again"
OPENCODE_RESTART = "quit OpenCode and start it again"
# What a person does once each agent is set up, in the order the top-level next step prefers them.
RESTARTS = {"claude-code": RELOAD, "codex": CODEX_RESTART, "opencode": OPENCODE_RESTART,
            **{a.name: f"quit {a.label} and start it again" for a in ms.MCP_AGENTS}}
# The agents signup sets up, in the order it sets them up.
# Then the agents that read the token from MEZMO_MCP_TOKEN: mezmo_settings.MCP_AGENTS, in its order.
AGENTS = ("claude-code", "codex", "opencode", *(a.name for a in ms.MCP_AGENTS))
AGENT_NAMES = {"claude-code": "Claude Code", "codex": "Codex", "opencode": "OpenCode",
               **{a.name: a.label for a in ms.MCP_AGENTS}}
CODEX_SETUP = REPO / "codex" / "mezmo_setup.py"
# Codex's setup asks the ledger (15 s) and runs codex --version (20 s): room for both and its writes.
CODEX_SETUP_S = 120
SET_UP, SKIPPED, FAILED = "set up", "skipped", "failed"


def run_tag(run: str) -> str:
    """The name of what a run makes in Mezmo: mezmo-setup-<run>."""
    if not RUN_RE.fullmatch(run):
        raise ValueError("a run is 1-32 of a-z, 0-9 and -, starting with a letter or digit")
    return TAG_PREFIX + run


def again_line(args: Optional[argparse.Namespace], account: Optional[str] = None, replace_key: bool = False) -> str:
    """signup again with every option ARGS gave but --email, so a test run's retry stays a test run; --json
    only shapes the output. The address is never printed, so the retry asks for it again. ACCOUNT names the
    account to add to; REPLACE_KEY adds --replace-key."""
    if args is None:
        return AGAIN
    words: List[str] = []
    for flag, value in (("--account", account or args.account),
                        ("--mcp-url", args.mcp_url and safe_url(args.mcp_url)), ("--test-run", args.test_run),
                        ("--agents", args.agents)):
        if value is not None:
            words += [flag, value]
    words += [flag for flag, on in (("--allow-prod", args.allow_prod),
                                    ("--replace-key", replace_key or args.replace_key)) if on]
    return " ".join([AGAIN, *(shlex.quote(word) for word in words)])


class Stop(Exception):
    """A step failed; STOP says what failed, what is needed and who can give it."""

    def __init__(self, failed: str, need: str, who: str = so.WHO_YOU, next_step: Optional[str] = None) -> None:
        super().__init__(failed)
        self.stop = so.Stop(failed, need, who, next_step)


class Output:
    """Progress to stderr, with every secret once known masked: no echoed reply or URL prints one.
    The secrets live in setup_output, so every cut line and every stop masks them first."""

    args: Optional[argparse.Namespace] = None  # the options given, which every retry keeps

    def keep(self, value: Optional[str]) -> Optional[str]:
        return so.keep_secret(value)

    def mask(self, text: str) -> str:
        return hide(text)

    def say(self, text: str) -> None:
        print(self.mask(text), file=sys.stderr, flush=True)

    def again(self, **change: Any) -> str:
        return again_line(self.args, **change)


# A Mezmo token, known to this run or not, or the start of one: st[asero]_ and hex digits
# (auth-provider-service lib/tokens/constants.js), as /mezmo:setup's sign-in blanks it.
TOKEN_SHAPE = re.compile(r"st[asero]_[0-9a-fA-F]+")


def hide(text: str) -> str:
    """TEXT with every kept secret masked and anything shaped like a Mezmo token blanked: done before any
    cut, so no cut can leave the start of one."""
    return TOKEN_SHAPE.sub("***", so.mask(text))


def hiding(send: "Send") -> "Send":
    """SEND, with each reply body hidden before its caller reads it: /mezmo:setup's checks cut a reply at
    200 characters, which could end inside a token the reply echoes."""
    def hidden(*args: Any, **kwargs: Any) -> Tuple[int, str]:
        status, body = send(*args, **kwargs)
        return status, hide(body) if isinstance(body, str) else body
    return hidden


def clean(value: object, limit: int = 200) -> str:
    return so.one_line(hide(str(value)), limit)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # type: ignore[no-untyped-def]
        return None


class MetaParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: Optional[str] = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        a = dict(attrs)
        if tag == "meta" and a.get("name") in CSRF_META and self.found is None:
            self.found = a.get("content")

    @classmethod
    def token(cls, text: str) -> Optional[str]:
        p = cls()
        p.feed(text)
        t = p.found
        return t if isinstance(t, str) and TOKEN_RE.fullmatch(t) else None


def answer(raw: object) -> dict:
    """A JSON object reply, or {} when the body is not one."""
    try:
        d = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else str(raw))
    except (UnicodeDecodeError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def why(raw: object, hide: Optional[str] = None) -> str:
    """The reply's error or message, one line; HIDE, when given, becomes <code> before the cut."""
    d = answer(raw)
    for f in ("error", "message"):
        if isinstance(d.get(f), str):
            return ": " + clean(d[f].replace(hide, "<code>") if hide else d[f])
    return ""


def says_exists(raw: bytes) -> bool:
    """Whether a sign-up refusal is Mezmo's "You already have an account": its message starts with those words.
    A text that only holds them, such as "could not check if you already have an account", proves nothing."""
    return why(raw).lower().startswith(": you " + EXISTS)


def field(d: dict, path: str, label: str, pattern: "re.Pattern[str]" = ID_RE) -> str:
    """d[a][b]..., a plain string matching PATTERN, or a stop naming LABEL."""
    v: object = d
    for k in path.split("."):
        v = v.get(k) if isinstance(v, dict) else None
    if not isinstance(v, str) or not pattern.fullmatch(v):
        raise Stop(f"{label}: the answer lacks a usable {path}", "Mezmo to answer as it documents", so.WHO_MEZMO)
    return v


class Session:
    """One origin, its cookies by name, and the latest CSRF token."""

    def __init__(self, app: str) -> None:
        self.app = app
        self.cookies: Dict[str, str] = {}
        self.csrf: Optional[str] = None
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))

    def call(self, method: str, path: str, body: object = None, form: Optional[dict] = None, xhr: bool = True,
             shown: Optional[str] = None, account: Optional[str] = None) -> Tuple[int, Mapping, bytes]:
        headers = {"Accept": "application/json, text/html"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        elif form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if xhr:
            headers["X-Requested-With"] = "XMLHttpRequest"
            if account is not None:
                # The web app picks and checks an XHR's account by this header.
                headers["x-account-context"] = account
        if self.csrf and method != "GET":
            headers["x-csrf-token"] = self.csrf
        if self.cookies:
            headers["Cookie"] = "; ".join("%s=%s" % kv for kv in self.cookies.items())
        req = urllib.request.Request(self.app + path, data=data, method=method, headers=headers)
        try:
            try:
                resp = self.opener.open(req, timeout=TIMEOUT_S)
                status, hdrs, raw = resp.status, resp.headers, resp.read()
            except urllib.error.HTTPError as e:
                # An error's body is read here too: a cut connection must stop like any other.
                try:
                    status, hdrs, raw = e.code, e.headers, e.read()
                finally:
                    e.close()
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
            # A ValueError from building the request quotes the URL or a header, a cookie too, and an
            # HTTPException can quote the server's bytes: name each by its type only.
            cause = clean(e) if isinstance(e, OSError) else type(e).__name__
            raise Stop(f"{method} {shown or path}: no answer from {self.app} ({cause})",
                       "the Mezmo web app to answer: check the network, then run signup again",
                       so.WHO_YOU, AGAIN) from None
        for line in hdrs.get_all("Set-Cookie") or []:
            jar: http.cookies.SimpleCookie = http.cookies.SimpleCookie()
            try:
                jar.load(line)
            except http.cookies.CookieError:
                continue
            for name, morsel in jar.items():
                # A session cookie signs every later call: masked now, as a reply may quote it.
                self.cookies[name] = so.keep_secret(morsel.value) or ""
        return status, hdrs, raw

    def same_origin_path(self, location: str) -> Optional[str]:
        """The path and query of a redirect inside the app, else None: a Location urlsplit cannot read too.
        Python 3.9 and 3.10 urllib follows no 308, so its Location comes here unread."""
        try:
            loc = urllib.parse.urlsplit(location)
        except ValueError:
            return None
        if loc.netloc and "%s://%s" % (loc.scheme, loc.netloc) != self.app:
            return None
        if not loc.path.startswith("/") or loc.path.startswith("//"):
            return None
        return urllib.parse.urlunsplit(("", "", loc.path, loc.query, ""))

    def page_csrf(self, path: str, label: str) -> str:
        """Follow redirects inside the app from PATH to a page that answers 200; its CSRF meta goes to
        self.csrf. A redirect off the app, with no Location or no end, and any other status, stop."""
        self.csrf = None
        for _ in range(MAX_REDIRECTS + 1):
            status, hdrs, raw = self.call("GET", path, xhr=False)
            if status in (301, 302, 303, 307, 308):
                target = self.same_origin_path(hdrs.get("Location") or "")
                if target is None:
                    raise Stop(f"{label}: a redirect off the app or with no Location", "the right web app origin",
                               so.WHO_YOU, AGAIN)
                path = target
                continue
            if status != 200:
                raise Stop(f"{label} answered HTTP {status}", "the Mezmo web app to serve its sign-in page",
                           so.WHO_MEZMO)
            # The CSRF token goes into each write's header: masked now, as a reply may quote it.
            self.csrf = so.keep_secret(MetaParser.token(raw.decode("utf-8", "replace")))
            return urllib.parse.urlsplit(path).path
        raise Stop(f"{label}: did not end in {MAX_REDIRECTS} redirects", "the right web app origin", so.WHO_YOU,
                   AGAIN)


# --- the environment ---------------------------------------------------------------------------


def safe_url(url: str) -> Optional[str]:
    """URL as scheme://host[:port]/path, or None when it cannot be read: its user, password, query and
    fragment may hold a secret, so no message, JSON field or next step carries them."""
    try:
        u = urllib.parse.urlsplit(url.strip())
        host, port = u.hostname or "", u.port
    except ValueError:
        return None
    if not u.scheme or not host:
        return None
    netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port is not None else "")
    return urllib.parse.urlunsplit((u.scheme, netloc, u.path, "", ""))


def shown_url(url: str) -> str:
    """URL for a message: its safe_url form, or fixed words when it cannot be read."""
    return clean(safe_url(url) or "(a URL that cannot be read)", 120)


def is_production(api: str) -> bool:
    """Whether the API origin API is production's, however its host case or default port is written."""
    try:
        u = urllib.parse.urlsplit(api)
        return u.scheme == "https" and (u.hostname or "").lower() == "api.mezmo.com" and u.port in (None, 443)
    except ValueError:
        return False


def origin(url: str, label: str) -> Tuple[str, str]:
    """(origin, host) of an https URL, or a loopback http one for tests; anything else stops."""
    try:
        u = urllib.parse.urlsplit(url.strip())
        u.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError:
        u = None
    host = (u.hostname or "") if u else ""
    loopback = host in LOOPBACK
    if not u or not host or "@" in u.netloc or not (u.scheme == "https" or (u.scheme == "http" and loopback)):
        credentials = " has a user or password in it, or" if u and "@" in u.netloc else ""
        raise Stop(f"{label} {shown_url(url)}{credentials} is not an https URL", f"{label} set to an https URL "
                   "with no user or password in it", so.WHO_YOU, AGAIN)
    return f"{u.scheme}://{u.netloc}", host


class Env(NamedTuple):
    app: str
    api: str
    mcp: str  # the MCP URL the token is saved for, as /mezmo:setup saves it


def sibling(url: str, have: str, want: str, label: str) -> str:
    """The origin of the WANT host beside URL's HAVE host (app., api.) in one environment. A loopback
    origin is its own sibling: a test serves every route from one place."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname or ""
    if host in LOOPBACK:
        return f"{u.scheme}://{u.netloc}"
    if not host.startswith(have + "."):
        raise Stop(f"the {label} host {clean(host, 80)} does not start with {have}., so its environment's "
                   f"{want}. host cannot be derived", f"{APP_ENV} set to this environment's web app origin",
                   so.WHO_ADMIN, AGAIN)
    return f"{u.scheme}://{want}.{u.netloc[len(have) + 1:]}"


MEZMO_DOMAINS = ("mezmo.com", "mezmo.it")


def mezmo_host(url: str) -> bool:
    """Whether URL is https on a host under a Mezmo domain: the only place signup sends a password."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    return parts.scheme == "https" and any(host.endswith("." + domain) for domain in MEZMO_DOMAINS)


def resolve_env(mcp_url: str, environ: Mapping[str, str], serves_signin: Callable[[str], bool],
                allow_prod: bool, trusted: Callable[[str], bool] = mezmo_host) -> Env:
    """The one Mezmo environment of MCP_URL, the URL /mezmo:setup saves keys for; checked before any
    password is sent. A token made in one environment must never be saved for another."""
    try:
        api = ms.api_base(mcp_url)
    except ms.SettingsError:
        # The parser's text quotes the whole URL, so a fixed message stands in for it.
        raise Stop(f"the Mezmo MCP URL {shown_url(mcp_url)} is not one /mezmo:setup takes: an https URL whose "
                   "host starts with mcp., with no user or password", "MEZMO_MCP_URL or --mcp-url set to the "
                   "environment's MCP URL", so.WHO_YOU, AGAIN) from None
    mcp_url = safe_url(mcp_url) or mcp_url  # api_base read it, so safe_url does too
    if not trusted(api):
        raise Stop(f"the Mezmo MCP URL {shown_url(mcp_url)} is not a Mezmo host (*.{', *.'.join(MEZMO_DOMAINS)}); "
                   "signup sends your password only to Mezmo, so nothing was sent", "--mcp-url set to a Mezmo "
                   "environment's MCP URL", so.WHO_YOU)
    if is_production(api) and not allow_prod:
        raise Stop("signup is a dev and preview path, and Mezmo sign-up is not public in production; nothing "
                   "was sent", "--mcp-url set to a dev or preview environment's MCP URL, or --allow-prod once "
                   "Mezmo opens sign-up in production", so.WHO_YOU)
    set_app = (environ.get(APP_ENV) or "").strip()
    if set_app:
        app, _ = origin(set_app, APP_ENV)
        parts = urllib.parse.urlsplit(set_app)
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise Stop(f"{APP_ENV} {shown_url(set_app)} has a path or query", f"{APP_ENV} set to the origin only",
                       so.WHO_YOU, AGAIN)
        if sibling(app, "app", "api", APP_ENV) != api or not trusted(app):
            raise Stop(f"{APP_ENV} {shown_url(app)} and the MCP URL {shown_url(mcp_url)} name two Mezmo "
                       "environments", f"{APP_ENV} unset, or set to the MCP URL's environment", so.WHO_YOU, AGAIN)
        return Env(app, api, mcp_url)
    app = sibling(api, "api", "app", "API")
    if not serves_signin(app):
        raise Stop(f"{app}, guessed from the API host, does not serve the Mezmo sign-in page",
                   f"{APP_ENV} set to this environment's web app origin", so.WHO_ADMIN, AGAIN)
    return Env(app, api, mcp_url)


def serves_signin(app: str) -> bool:
    try:
        s = Session(app)
        s.page_csrf("/account/signin", "the sign-in page")
        return bool(s.csrf)
    except Stop:
        return False


def setup_url(override: Optional[str], cwd: Optional[Path] = None) -> str:
    """Where the password may go: --mcp-url, else MEZMO_MCP_URL in the user's own Claude Code settings, else
    production. Never a project's settings, which a cloned repository supplies, nor the shell, which such a
    project can set; CWD is taken only to name the user's file the way Claude Code does."""
    if override:
        return override.strip()
    user = setup_notice.settings_files(str(cwd or Path.cwd()), os.environ)[-1]
    try:
        env = setup._read_settings(user).get("env")
    except setup.SetupError as e:
        raise Stop(clean(str(e)), "--mcp-url set to the environment's MCP URL", so.WHO_YOU, AGAIN) from None
    value = str(env.get(ms.MCP_URL_ENV) or "").strip() if isinstance(env, dict) else ""
    return value or ms.PRODUCTION_MCP_URL


# --- talking to the person ---------------------------------------------------------------------


class Prompt:
    """Answers from the terminal. The password may come once from MEZMO_SIGNUP_PASSWORD, which leaves
    the environment at once, so no child process inherits it."""

    def __init__(self, environ: Dict[str, str]) -> None:
        self.password = so.keep_secret(environ.pop(PASSWORD_ENV, "")) or None

    def ask(self, text: str, secret: bool = False) -> str:
        if secret and self.password is not None:
            return self.password
        if secret:
            try:
                return getpass.getpass(text)
            except (EOFError, OSError):
                raise Stop(f"no terminal to ask: {text.strip()}", "signup run in a plain terminal", so.WHO_YOU,
                           AGAIN) from None
        try:
            with open("/dev/tty", encoding="utf-8") as tty:
                sys.stderr.write(text)
                sys.stderr.flush()
                return tty.readline().rstrip("\r\n")
        except OSError:
            raise Stop(f"no terminal to ask: {text.strip()}", "signup run in a plain terminal", so.WHO_YOU,
                       AGAIN) from None


def mailed_code(email: str, environ: Mapping[str, str], out: Output) -> Optional[str]:
    """The code MEZMO_SIGNUP_CODE_CMD prints for EMAIL, or None: any failure falls back to the prompt.
    It runs in its own process group, so a timeout ends its children too."""
    cmd = environ.get(CODE_CMD_ENV, "")
    if not cmd:
        return None
    out.say(f"wait  code: {CODE_CMD_ENV} looks for the verification mail")
    try:
        # Bytes that are not UTF-8 read as replacement characters: no code, so the prompt takes over.
        proc = subprocess.Popen(shlex.split(cmd) + [email], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                encoding="utf-8", errors="replace", start_new_session=True)
    except (OSError, ValueError) as e:
        out.say(f"code: {CODE_CMD_ENV} did not run ({type(e).__name__}); type the code")
        return None
    try:
        stdout, _ = proc.communicate(timeout=CODE_CMD_S)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.communicate()
        out.say(f"code: {CODE_CMD_ENV} gave no code in {CODE_CMD_S} s; type the code")
        return None
    m = re.fullmatch(r"\s*([0-9]{6})\s*", stdout or "")
    if proc.returncode != 0 or not m:
        out.say(f"code: {CODE_CMD_ENV} gave no 6-digit code (exit {proc.returncode}); type the code")
        return None
    return m.group(1)


# --- the web app steps -------------------------------------------------------------------------


def sign_in(s: Session, email: str, password: str) -> str:
    """Sign in, then prove it: the session must land on a page of the app's own that is not a sign-in
    page and holds the token writes need. Returns the landed path."""
    wrong = Stop("sign in: the web app refused it", "the right password, or two-factor and lockouts cleared",
                 so.WHO_YOU, AGAIN)
    s.page_csrf("/account/signin", "sign in: the sign-in page")
    if not s.csrf:
        raise Stop("sign in: the sign-in page holds no CSRF token", "the Mezmo web app origin", so.WHO_YOU,
                   AGAIN)
    form = {"email": email, "password": password, "_csrf": s.csrf}
    status, hdrs, _ = s.call("POST", "/auth/localsignin/account", form=form, xhr=False)
    s.csrf = None  # sign-in renews the session, so the old token is void
    target = s.same_origin_path(hdrs.get("Location") or "")
    loc = urllib.parse.urlsplit(target or "").path
    if status != 302 or not loc or loc.startswith(NOT_SIGNED_IN) or not s.cookies:
        raise wrong
    landed = s.page_csrf("/", "sign in: the page after sign-in")
    if landed.startswith(NOT_SIGNED_IN) or not s.csrf:
        raise wrong
    return landed


def verify(s: Session, prompt: Prompt, email: str, environ: Mapping[str, str], out: Output,
           resume: bool = False) -> None:
    """Take the mailed code. On a resumed sign-up, an empty answer skips it: an earlier run may have verified."""
    auto = mailed_code(email, environ, out)
    ask = "6-digit code from the verification mail" + (" (Enter if already verified): " if resume else ": ")
    for i in range(CODE_TRIES):
        # The code is single-use and never printed; it is not masked, so an id that holds its digits stays whole.
        code = auto if i == 0 and auto else prompt.ask(ask).strip()
        if resume and not code:
            out.say("info  verification skipped: an earlier run took the code")
            return
        if not re.fullmatch(r"[0-9]{6}", code):
            out.say("not 6 digits; try again")
            continue
        status, _, raw = s.call("GET", "/account/verify-email/" + code, shown="/account/verify-email/<code>")
        if status == 200 and answer(raw).get("verified") is True:
            out.say("ok    email verified")
            return
        # A reply may echo the code: only this message hides it, so an id elsewhere keeps its digits.
        said = why(raw, hide=code)
        if status != 400:
            raise Stop(f"verify: HTTP {status}{said}", "the Mezmo web app to take the code", so.WHO_MEZMO)
        out.say(f"verify: the code was refused{said} (try {i + 1} of {CODE_TRIES})")
    raise Stop(f"verify: no valid code in {CODE_TRIES} tries", "a new code: mail one from the web app",
               so.WHO_YOU, AGAIN)


class Made(NamedTuple):
    account: str
    trial: bool  # this run made the account


def new_account(s: Session, email: str, password: str, run: str, prompt: Prompt, environ: Mapping[str, str],
                out: Output) -> Optional[Made]:
    """Sign up and make the trial; None when the address already has an account."""
    status, _, raw = s.call("POST", "/ext/account-signup/log-analysis", body={"email": email, "password": password})
    # Only a refusal says the address has an account: a 5xx is an outage, and a 408 or 429 a timeout or a
    # rate limit, whatever its text says.
    if 400 <= status < 500 and status not in (408, 429) and says_exists(raw):
        return None
    if status != 200:
        raise Stop(f"sign up: HTTP {status}{why(raw)}", "the Mezmo web app to take the sign-up", so.WHO_MEZMO)
    if answer(raw).get("user") != email.lower():
        raise Stop("sign up: the answer names no such user; nothing more was sent",
                   "Mezmo to answer as it documents", so.WHO_MEZMO)
    out.say("ok    user signed up")
    sign_in(s, email, password)
    out.say("ok    signed in")
    verify(s, prompt, email, environ, out)
    return make_account(s, run, out)


def make_account(s: Session, run: str, out: Output) -> Made:
    """The signed-in, verified user's trial account, activated."""
    status, _, raw = s.call("PUT", "/account/org/create", body={"company": f"Mezmo agent setup {run}"})
    if status != 200:
        raise Stop(f"org create: HTTP {status}{why(raw)}", "the Mezmo web app to make the account", so.WHO_MEZMO,
                   AGAIN)
    org = answer(raw)
    if isinstance(org.get("key"), str):
        out.keep(org["key"])  # the account's own key: read for the id only, masked if echoed
    acct = field(org, "account", "org create")
    out.say(f"ok    account {acct}")
    status, _, raw = s.call("PUT", "/account/org/activate/" + acct)
    if status != 200 or answer(raw).get("success") is not True:
        raise Stop(f"org activate {acct}: HTTP {status}{why(raw)}", f"account {acct} activated in the web app; "
                   "signup --account then adds the token in it", so.WHO_MEZMO, out.again(account=acct))
    return Made(acct, True)


def existing_account(s: Session, email: str, password: str, acct: Optional[str], run: str, prompt: Prompt,
                     environ: Mapping[str, str], out: Output) -> Made:
    """Sign in to an existing account. A user with no account is a sign-up an earlier run left unfinished:
    with a yes, verify and make the trial now."""
    landed = sign_in(s, email, password)
    m = LANDED_ACCT_RE.match(landed)
    if acct is None and not m:
        ok = prompt.ask("Sign-in found no Mezmo account for this address. Finish the sign-up and make one now? "
                        "[y/N] ")
        if ok.strip().lower() not in ("y", "yes"):
            raise Stop(f"sign-in landed on {clean(landed, 80)}, which names no account; nothing was made",
                       "the account id to add the token in (signup --account ID), or a yes to finish the sign-up",
                       so.WHO_YOU, AGAIN)
        out.say("info  no account yet: finishing the sign-up an earlier run left")
        verify(s, prompt, email, environ, out, resume=True)
        return make_account(s, run, out)
    acct = acct if acct is not None else m.group(1)  # type: ignore[union-attr]
    out.say(f"ok    signed in to account {acct}")
    return Made(acct, False)


# --- the token ---------------------------------------------------------------------------------


class Token(NamedTuple):
    key: str
    id: str
    name: str


def expiry(now: float, days: int = TOKEN_DAYS) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + days * 86400))


def mint_token(s: Session, made: Made, run: str, out: Output) -> Token:
    """A personal access token for the signed-in user in MADE's account, named with the run. In a trial the
    run just activated, a 403 is retried: it makes nothing while the new owner's rights lag. No answer is
    never retried: the token may exist, and a second POST would make another."""
    name = run_tag(run)
    body = {"name": name, "expire_at": expiry(time.time())}
    tries = MINT_RETRY_S // MINT_RETRY_WAIT_S + 1 if made.trial else 1
    maybe = f"; token {name} may exist all the same: delete it in the Mezmo web app under {TOKENS_PAGE}"
    for i in range(tries):
        try:
            status, _, raw = s.call("POST", "/v3/auth/token", body=body, account=made.account)
        except Stop as e:
            raise Stop(e.stop.failed + maybe, e.stop.need, e.stop.who, out.again(account=made.account)) from None
        if status != 403 or i == tries - 1:
            break
        out.say(f"wait  personal access token: HTTP 403{why(raw)}; the new owner's rights lag activate, "
                f"retry {i + 1} of {tries - 1} in {MINT_RETRY_WAIT_S} s")
        time.sleep(MINT_RETRY_WAIT_S)
    if status != 201:
        lost = status >= 500
        raise Stop(f"personal access token: HTTP {status}{why(raw)}{maybe if lost else ''}", "a sign-in whose role "
                   f"may create access tokens in account {made.account}", so.WHO_ADMIN,
                   out.again(account=made.account))
    d = answer(raw)
    # Kept before any check, so no later line, stop or echo shows it.
    given = d["data"].get("access_key") if isinstance(d.get("data"), dict) else None
    key = out.keep(given) if isinstance(given, str) else None
    try:
        tid = field(d, "data.token_id", "personal access token")
    except Stop as e:
        if not key:
            raise
        # The token exists and works, but without its ID it cannot be deleted here.
        raise Stop(f"{e.stop.failed}; token {name} exists and works but is unsaved: revoke it under {TOKENS_PAGE}",
                   e.stop.need, e.stop.who) from None
    if not key or not TOKEN_RE.fullmatch(key):
        gone = delete_token(s, made.account, tid)
        raise Stop("personal access token: the answer lacks a usable data.access_key" + (
            "; the token was deleted" if gone else f"; delete token {name} ({tid}) under {TOKENS_PAGE}"),
            "Mezmo to answer as it documents", so.WHO_MEZMO)
    out.say(f"ok    personal access token {name} ({tid}), {TOKEN_DAYS} days")
    return Token(key, tid, name)


def delete_token(s: Session, acct: str, tid: str) -> bool:
    """Whether the token is gone after a delete; a failed delete or an interrupt is not gone."""
    try:
        status, _, _ = s.call("DELETE", "/v3/auth/token/" + tid, account=acct)
    except (Stop, KeyboardInterrupt):
        return False
    return status in (200, 204, 404)


Check = Callable[[str, str], Any]  # (key, API base) -> mezmo_setup.CheckResult


def wait_accepted(key: str, api: str, check: Check, out: Output) -> None:
    """Ask the ledger until it takes the new token: an empty batch, so nothing is recorded. Only a 403 is
    waited out, TOKEN_WAITS apart; any other refusal stops at once."""
    for pause in (0,) + TOKEN_WAITS:
        if pause:
            out.say(f"wait  the new token is not accepted yet (HTTP 403); asking again in {pause} s")
            time.sleep(pause)
        result = check(key, api)
        if result.ok:
            out.say("ok    the ledger accepts the new token")
            return
        if result.status != 403:
            raise Stop(f"the ledger refused the new token: {clean(result.detail)}", "the ledger to take it",
                       so.WHO_MEZMO)
    raise Stop(f"the ledger still refuses the new token after {TOKEN_WAIT_S} s (HTTP 403)",
               "the ledger to take it", so.WHO_MEZMO)


Save = Callable[[str, str, str], None]  # (kind, key, MCP URL)


def save_key(kind: str, key: str, mcp_url: str) -> None:
    """/mezmo:setup's save path, in this process: the key goes in no command line and no file. Its lines
    go to stderr, masked, so --json output stays one object."""
    so.keep_secret(mc.mask(key))  # setup prints the key's first and last four characters: not here
    lines = io.StringIO()
    try:
        with contextlib.redirect_stdout(lines):
            setup.save_key(kind, key, mcp_url, send=hiding(mc.http_request))
    except setup.SetupError as e:
        # setup raises exactly this only when its own check refuses the key, before any write; it printed
        # FAIL and the check's reason first, which can run over several lines.
        said = lines.getvalue()
        if str(e) == "Nothing was saved." and said.startswith("FAIL  "):
            raise CheckRefused(" ".join(said[6:].split())) from None
        raise
    finally:
        for line in lines.getvalue().splitlines():
            print(hide(line), file=sys.stderr, flush=True)


class CheckRefused(Exception):
    """The save path's own check refused the key, so it wrote nothing."""


SAVE_ERRORS = (setup.SetupError, ms.SettingsError, ValueError, OSError, subprocess.SubprocessError)


def failure(e: BaseException, doing: str) -> str:
    """What failed, for a stop. Only the save path's own errors show their text; any other exception, such as
    an http.client error or a bug, shows its type alone, as its text may quote a reply."""
    if isinstance(e, Stop):
        return e.stop.failed
    if isinstance(e, KeyboardInterrupt):
        return "interrupted"
    return f"{doing} failed: {clean(e)}" if isinstance(e, SAVE_ERRORS) else f"{doing} failed ({type(e).__name__})"


def status_line(mcp_url: str) -> str:
    """/mezmo:setup's status for MCP_URL, as one line that runs from any folder."""
    script = CLAUDE_SCRIPTS / "mezmo_setup.py"
    return " ".join(shlex.quote(word) for word in (sys.executable, str(script), "status", "--mcp-url", mcp_url))


def save_token(s: Session, made: Made, token: Token, env: Env, check: Check, save: Save, out: Output,
               held: Held) -> None:
    """Wait until the ledger takes the token, then save it. A stop or crash before the save deletes the token,
    which nothing else holds, and the retry mints a new one; so does a refusal by the save path's own check,
    which writes nothing. Once the save path writes, the key store may hold the token, so a failure there
    never deletes it: deleting would leave a dead key saved."""

    def unsaved(failed: str, need: str, who: str, retry: str) -> Stop:
        gone = delete_token(s, made.account, token.id)
        left = (f"; token {token.name} was deleted, so nothing is saved" if gone else
                f"; token {token.name} ({token.id}) is unsaved and could not be deleted: delete it under {TOKENS_PAGE}")
        return Stop(failed + left, need, who, retry)

    try:
        wait_accepted(token.key, env.api, check, out)
        # A key saved while signup waited for the mailed code must not be lost to this save.
        problem = None if getattr(out.args, "replace_key", False) else held_key_problem(env, held)
    except (KeyboardInterrupt, Exception) as e:
        need, who = (e.stop.need, e.stop.who) if isinstance(e, Stop) else ("the cause above fixed", so.WHO_YOU)
        raise unsaved(failure(e, "checking the token"), need + ", then signup run again: it signs in and mints a "
                      "new token", who, out.again(account=made.account)) from None
    if problem:
        raise unsaved(problem, HELD_NEED, so.WHO_YOU, out.again(account=made.account, replace_key=True))
    try:
        save(ms.PAT, token.key, env.mcp)
    except CheckRefused as e:
        raise unsaved(f"the save path's own check refused the token: {clean(e, 120)}", "the cause above fixed, then "
                      "signup run again: it signs in and mints a new token", so.WHO_YOU,
                      out.again(account=made.account)) from None
    except (KeyboardInterrupt, Exception) as e:
        raise Stop(failure(e, "saving the token") + f"; token {token.name} ({token.id}) may be saved here, so it "
                   "was kept", "the status to show whether a personal access token is saved; if none is, delete "
                   f"token {token.name} under {TOKENS_PAGE} and run signup again", so.WHO_YOU,
                   status_line(env.mcp)) from None


Send = Callable[..., Tuple[int, str]]  # mezmo_common.http_request


# --- the agents --------------------------------------------------------------------------------


class AgentResult(NamedTuple):
    agent: str
    state: str  # SET_UP, SKIPPED or FAILED
    detail: str
    next_step: Optional[str] = None  # a command that finishes a failed setup
    token_env: bool = False  # set up to read the token from MEZMO_MCP_TOKEN, which the user sets


AgentSetup = Callable[[Env, Output], AgentResult]


def detected(agent: str) -> bool:
    """Whether AGENT is on this machine: its binary on PATH, or its config folder, each where its own
    setup looks (CLAUDE_CONFIG_DIR, CODEX_HOME, else the home folder)."""
    if agent == "codex":
        return bool(shutil.which("codex")) or ms.codex_config_path().parent.is_dir()
    if agent == "opencode":
        return bool(shutil.which("opencode")) or ms.opencode_config_path().parent.is_dir()
    row = next((a for a in ms.MCP_AGENTS if a.name == agent), None)
    if row is not None:
        return any(shutil.which(b) for b in row.binaries) or any(f.is_dir() for f in row.folders())
    return bool(shutil.which("claude")) or setup.user_settings_path().parent.is_dir()


def codex_again(mcp_url: str) -> str:
    """Codex's setup for MCP_URL with the saved token, as a person can paste it."""
    return f"{LAUNCHER} setup codex --mcp-url {shlex.quote(mcp_url)} --keep-key"


def set_up_claude_code(env: Env, out: Output) -> AgentResult:
    """The saved token is all the Claude Code plugin needs: it reads the key store for the MCP URL's API."""
    return AgentResult("claude-code", SET_UP, "it reads the saved token after /reload-plugins")


def set_up_codex(env: Env, out: Output, script: Path = CODEX_SETUP, timeout: float = CODEX_SETUP_S) -> AgentResult:
    """Codex's own setup for the MCP URL, with --keep-key: it reads the token from the shared key store, so
    the token is in no argument or variable. Its lines go to stderr, masked. It runs in its own process
    group, with no terminal to ask at, so a timeout or an interrupt ends its children too."""
    again = codex_again(env.mcp)
    # The password never reaches a child; nor does anything else that is not this process's own environment.
    child_env = {name: value for name, value in os.environ.items() if name != PASSWORD_ENV}
    out.say("wait  codex: setting up Mezmo for Codex")
    try:
        proc = subprocess.Popen([sys.executable, str(script), "--mcp-url", env.mcp, "--keep-key"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=child_env, encoding="utf-8", errors="replace", start_new_session=True)
    except (OSError, ValueError) as e:
        return AgentResult("codex", FAILED, f"Codex setup did not start ({type(e).__name__})", again)
    failed = None
    try:
        output, _ = proc.communicate(timeout=timeout)
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as e:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        output, _ = proc.communicate()
        failed = "interrupted" if isinstance(e, KeyboardInterrupt) else f"Codex setup gave no answer in {timeout:g} s"
    lines = [clean(line, 400) for line in (output or "").splitlines()]
    for line in lines:
        print(f"codex  {line}", file=sys.stderr, flush=True)
    if failed is None and proc.returncode == 0:
        return AgentResult("codex", SET_UP, "restart Codex to use the Mezmo MCP")
    fails = [line[line.find("FAIL  ") + 6:].strip() for line in lines if "FAIL  " in line]
    return AgentResult("codex", FAILED, failed or "; ".join(fails) or f"Codex setup exited {proc.returncode}", again)


def opencode_version() -> Optional[tuple]:
    """OpenCode's version, or None when its binary is not on PATH or does not say."""
    import doctor  # only here: the doctor is large, and only this step needs it

    binary = shutil.which("opencode")
    return doctor.binary_version(binary) if binary else None


def set_up_opencode(env: Env, out: Output, version: Callable[[], Optional[tuple]] = opencode_version) -> AgentResult:
    """OpenCode 2.x's mcp.servers.mezmo entry for the MCP URL. Its header names the 0600 file that holds the
    saved token, so opencode.json holds no token. 1.x reads another shape, so it is refused."""
    found = version()
    if found is not None and found[0] < 2:
        return AgentResult("opencode", FAILED, f"OpenCode {'.'.join(map(str, found))} is 1.x, and signup sets up only"
                           " OpenCode 2.x, so OpenCode has no Mezmo MCP")
    out.say("wait  opencode: adding the Mezmo MCP to OpenCode")
    try:
        path = ms.set_opencode_mcp(env.mcp, ms.api_host(env.mcp))
    except ms.SettingsError as e:
        return AgentResult("opencode", FAILED, clean(str(e), 300))
    except OSError as e:
        return AgentResult("opencode", FAILED, f"opencode.json could not be written ({type(e).__name__})")
    return AgentResult("opencode", SET_UP, f"restart OpenCode to use the Mezmo MCP in {path}")


def set_up_env_agent(name: str) -> AgentSetup:
    """The setup for an agent that reads an MCP header only from the environment: its entry names
    MEZMO_MCP_TOKEN, and the report says how to set it from the key store."""

    def set_up(env: Env, out: Output) -> AgentResult:
        label = AGENT_NAMES[name]
        out.say(f"wait  {name}: adding the Mezmo MCP to {label}")
        try:
            path = ms.set_agent_mcp(name, env.mcp)
        except ms.SettingsError as e:
            return AgentResult(name, FAILED, clean(str(e), 300))
        except OSError as e:
            return AgentResult(name, FAILED, f"its config could not be written ({type(e).__name__})")
        return AgentResult(name, SET_UP, f"its Mezmo MCP in {path} reads the token from {ms.MCP_TOKEN_ENV}",
                           token_env=True)

    return set_up


SETUPS: Mapping[str, AgentSetup] = {"claude-code": set_up_claude_code, "codex": set_up_codex,
                                    "opencode": set_up_opencode,
                                    **{a.name: set_up_env_agent(a.name) for a in ms.MCP_AGENTS}}


def set_up_agents(chosen: Optional[Sequence[str]], env: Env, setups: Mapping[str, AgentSetup],
                  out: Output) -> List[AgentResult]:
    """Each agent in turn, once the token is saved: the chosen ones (None: all) that this machine has."""
    results = []
    for agent in AGENTS:
        if chosen is not None and agent not in chosen:
            result = AgentResult(agent, SKIPPED, "not chosen with --agents")
        elif not detected(agent):
            result = AgentResult(agent, SKIPPED, "not installed")
        else:
            result = setups[agent](env, out)
        results.append(result)
    return results


# --- the command -------------------------------------------------------------------------------


URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+")  # a URL in argparse's text, shown without its secrets


class Usage(Exception):
    """A bad option: a usage stop, exit 2, and with --json still one object."""


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        raise Usage(message)


def parser() -> argparse.ArgumentParser:
    p = Parser(prog="mezmo-governance signup", description=__doc__.splitlines()[0], allow_abbrev=False)
    p.add_argument("--email", help="your address (asked when left out)")
    p.add_argument("--account", help="an existing account to add the token in, when you have several")
    p.add_argument("--mcp-url", help="the Mezmo MCP URL of the environment, as /mezmo:setup takes it")
    p.add_argument("--allow-prod", action="store_true", help="sign up in production, once Mezmo opens sign-up there")
    p.add_argument("--test-run", metavar="RUN", help="test runs only: sign up as you+RUN@domain and tag with RUN")
    p.add_argument("--replace-key", action="store_true", help="save the new token even when one is already "
                   "saved for this environment")
    p.add_argument("--agents", metavar="LIST", help=f"the agents to set up after the token is saved, comma-separated "
                   f"from {', '.join(AGENTS)} (default: each one installed)")
    p.add_argument("--json", action="store_true", help="print the result, or the stop, as one JSON object")
    return p


def utc_run() -> str:
    return time.strftime("%Y%m%d%H%M%S", time.gmtime())


def resolve_email(args: argparse.Namespace, prompt: Prompt) -> str:
    email = args.email if args.email is not None else prompt.ask("Your email address for Mezmo: ").strip()
    if not EMAIL_RE.fullmatch(email):
        raise Stop("that is not a plain email address", "a plain email address", so.WHO_YOU, AGAIN)
    if args.test_run:
        local, domain = email.split("@")
        email = f"{local}+{args.test_run}@{domain}"
    # The address is never printed: masked now, as a reply may quote it.
    so.keep_secret(args.email)
    return so.keep_secret(email) or email


def check_args(args: argparse.Namespace) -> None:
    def usage(text: str) -> Stop:
        return Stop(text, "the command corrected", so.WHO_YOU, f"{AGAIN} --help")

    if args.test_run is not None and not RUN_RE.fullmatch(args.test_run):
        raise usage("--test-run must be 1-32 of a-z, 0-9 and -")
    if args.account is not None and not ID_RE.fullmatch(args.account):
        raise usage("--account takes an account id")
    if args.agents is not None:
        names = [name.strip() for name in args.agents.split(",")]
        if not any(names) or not set(names) <= set(AGENTS):
            raise usage(f"--agents takes a comma-separated list of {', '.join(AGENTS)}")


def chosen_agents(args: argparse.Namespace) -> Optional[Tuple[str, ...]]:
    """The agents --agents names, or None: every one installed."""
    return None if args.agents is None else tuple(name.strip() for name in args.agents.split(","))


Held = Callable[[str, str], Union[bool, str]]  # (kind, API host) -> a key is saved, or why the store can't tell


def held_key(kind: str, host: str) -> Union[bool, str]:
    """Whether a key of KIND is saved for HOST, or why that cannot be told. mezmo_settings reads an unreadable
    config.json or key store as no key; here that is unknown, never no."""
    try:
        # Read afresh: signup asks again before its save, and a key saved since its first ask must show.
        ms._cached_key.cache_clear()
        ms.KEY_PROBLEMS.clear()
        config = ms.read_config()
        if config is not None and config.get("unreadable"):
            return ms.missing_key_reason(kind, host)
        if ms.saved_key(kind, host).value:
            return True
        if ms.KEY_PROBLEMS.get((kind, host, str(ms.settings_dir()))):
            return ms.missing_key_reason(kind, host)
        if ms.key_store() == ms.SECRET_TOOL:
            return secret_tool_error(kind, host) or False
    except (OSError, ValueError, ms.SettingsError, subprocess.SubprocessError) as e:
        return f"the key store couldn't be read ({type(e).__name__})"
    return False


def secret_tool_error(kind: str, host: str) -> Optional[str]:
    """Why secret-tool could not read the keyring, or None. mezmo_settings reads every failed lookup as no key,
    as secret-tool exits 1 both when the item is missing and when the keyring is locked or unreachable; only
    the second writes an error, so a lookup that fails with one is unknown. A locked keyring that fails
    silently still reads as no key: nothing tells it apart."""
    result = subprocess.run(["secret-tool", "lookup", *ms.secret_tool_attributes(kind, host)],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=ms.STORE_SECONDS,
                            check=False)
    error = (result.stderr or "").strip()
    return f"secret-tool could not read the keyring ({clean(error, 120)})" if result.returncode and error else None


def held_key_problem(env: Env, held: Held) -> Optional[str]:
    """Why a token this run would save could overwrite one already saved, or that cannot be told, or None:
    no script reads a saved key back."""
    host = urllib.parse.urlsplit(env.api).netloc
    state = held(ms.PAT, host)
    if state is False:
        return None
    if state is True:
        return (f"this machine already holds a personal access token for {host}; this sign-up would save its new "
                "token over it, and the old key cannot be shown again")
    return f"this machine may hold a personal access token for {host}: {clean(str(state))}"


HELD_NEED = "the store fixed, or your yes to replace any saved key"


def refuse_held_key(env: Env, held: Held, out: Output) -> None:
    """Stop before anything is made while held_key_problem names one. Only the person's --replace-key lets the
    run save over a key."""
    problem = held_key_problem(env, held)
    if problem:
        raise Stop(f"{problem}; nothing was made", HELD_NEED, so.WHO_YOU, out.again(replace_key=True))


def account_for(s: Session, args: argparse.Namespace, email: str, run: str, prompt: Prompt,
                environ: Mapping[str, str], out: Output) -> Made:
    """A new trial, or, for an address that has one, the existing account."""
    if args.account is None:
        password = out.keep(prompt.ask("Password (new, or your current one): ", secret=True)) or ""
        if not password or password != prompt.ask("Again: ", secret=True):
            raise Stop("the passwords are empty or differ; nothing was sent", "the same password twice", so.WHO_YOU,
                       AGAIN)
        made = new_account(s, email, password, run, prompt, environ, out)
        if made is not None:
            return made
        out.say("info  this address already has an account: signing in")
    else:
        password = out.keep(prompt.ask("Password: ", secret=True)) or ""
    return existing_account(s, email, password, args.account, run, prompt, environ, out)


def main(argv: Optional[Sequence[str]] = None, environ: Optional[Dict[str, str]] = None,
         prompt: Optional[Prompt] = None, app_probe: Callable[[str], bool] = serves_signin,
         url_source: Callable[[Optional[str]], str] = setup_url, held: Held = held_key,
         check: Optional[Check] = None, save: Save = save_key, send: Send = mc.http_request,
         trusted: Callable[[str], bool] = mezmo_host, setups: Mapping[str, AgentSetup] = SETUPS) -> int:
    env: Dict[str, str] = os.environ if environ is None else environ  # type: ignore[assignment]
    try:
        args = parser().parse_args(argv)
    except Usage as e:
        stop = so.Stop(clean(URL_RE.sub(lambda m: shown_url(m.group()), str(e))), "the command corrected",
                       so.WHO_YOU, f"{AGAIN} --help")
        as_json = "--json" in (sys.argv[1:] if argv is None else argv)
        so.emit_stop(stop, "signup", as_json, None if as_json else sys.stderr)
        return 2
    out = Output()
    out.args = args
    check = check or (lambda key, base: setup.check_pat(key, base, hiding(send)))
    try:
        check_args(args)
        where = resolve_env(url_source(args.mcp_url), env, app_probe, args.allow_prod, trusted)
        if not args.replace_key:
            refuse_held_key(where, held, out)
        so.emit_notice()  # on stderr, so --json output stays one object and an agent still sees it
        out.say(f"info  Mezmo web app {where.app}, API {where.api}")
        prompt = prompt or Prompt(env)  # type: ignore[arg-type]
        email = resolve_email(args, prompt)
        s = Session(where.app)
        run = args.test_run or utc_run()
        made = account_for(s, args, email, run, prompt, env, out)
        token = mint_token(s, made, run, out)
        save_token(s, made, token, where, check, save, out, held)
        # The token is saved: from here on a failure is one agent's, and undoes nothing.
        agents = set_up_agents(chosen_agents(args), where, setups, out)
        result = report(made, token, where, agents)
    except Stop as e:
        retry = out.again() if e.stop.next_step == AGAIN else e.stop.next_step
        so.emit_stop(e.stop._replace(failed=out.mask(e.stop.failed), next_step=retry), "signup", args.json)
        return 1
    except KeyboardInterrupt:
        so.emit_stop(so.Stop("interrupted", "signup run again: it signs in and finishes what is left, so no "
                             "second trial is made", so.WHO_YOU, out.again()), "signup", args.json)
        return 130
    if args.json:
        print(json.dumps(result), flush=True)
    else:
        for line in token_env_lines(result["agents"]):
            print(line, flush=True)
        for agent in result["agents"]:
            if agent["state"] == FAILED:
                print(f"FAIL  {agent['agent']}: {agent['detail']}", flush=True)
                if agent.get("nextStep"):
                    print(f"next  {agent['nextStep']}", flush=True)
            else:
                label = "ok   " if agent["state"] == SET_UP else "skip "
                print(f"{label} {agent['agent']}: {agent['state']}: {agent['detail']}", flush=True)
        print(f"ok    {result['userMessage']}", flush=True)
        print(f"next  {result['nextStep']}", flush=True)
    return 0


# Signup sets up no Governance; this says what it takes today, in the words of the setup skill's section 5.
GOVERNANCE_LATER = (
    "Governance is optional and can come later. It needs a second key for now: Mezmo Governance can't register "
    "an agent with a personal access token yet, and has no default policy that new agents get on their own. To "
    "turn it on, create a service account and its token under Organization > API Keys, register an agent in "
    "Governance bound to that service account, and assign it a policy in Mezmo, then run /mezmo:setup governance. "
    "This step goes away once Governance takes the personal access token and gives each new agent the account's "
    "default policy.")


def token_command(host: str, store: Optional[str]) -> str:
    """A command that prints the saved token from the store that holds it: the token is never shown."""
    if store == ms.KEYCHAIN:
        account = shlex.quote(ms.keychain_account(ms.PAT, host))
        return f"security find-generic-password -s {ms.KEYCHAIN_SERVICE} -a {account} -w"
    if store == ms.SECRET_TOOL:
        return " ".join(["secret-tool", "lookup", *(shlex.quote(w) for w in ms.secret_tool_attributes(ms.PAT, host))])
    return f"cat {shlex.quote(str(ms.key_path(ms.PAT, host)))}"


def startup_file() -> str:
    shell = Path(os.environ.get("SHELL", "")).name
    bash = "~/.bash_profile" if sys.platform == "darwin" else "~/.bashrc"
    return {"zsh": "~/.zshrc", "bash": bash}.get(shell, "your shell's startup file")


def token_env(host: str) -> Dict[str, str]:
    """How to set MEZMO_MCP_TOKEN from the key store, as commands: for the agents that read it."""
    command = token_command(host, ms.key_store())
    shown = {"name": ms.MCP_TOKEN_ENV, "startupFile": startup_file(),
             "export": f'export {ms.MCP_TOKEN_ENV}="$({command})"'}
    if sys.platform == "darwin":
        # An app started from the Dock or a menu sees launchd's variables, not the shell's.
        shown["launchctl"] = f'launchctl setenv {ms.MCP_TOKEN_ENV} "$({command})"'
    return shown


def token_env_steps(env: Mapping[str, str]) -> List[str]:
    """The three steps, in words with their commands: set it, reach GUI editors, restart."""
    steps = [f"add this line to {env['startupFile']}: {env['export']}"]
    if "launchctl" in env:
        steps.append("an editor started from the Dock or a menu doesn't see shell variables: start it from a "
                     f"terminal, or run {env['launchctl']} (it lasts until you log out)")
    else:
        steps.append("start an editor from a terminal that has it, so the editor sees it")
    steps.append("then quit each of these agents and start it again")
    return steps


def token_env_lines(agents: Sequence[Mapping[str, Any]]) -> List[str]:
    """The text report's one block for every agent that reads MEZMO_MCP_TOKEN, before the per-agent lines."""
    readers = [a for a in agents if a.get("tokenEnv")]
    if not readers:
        return []
    names = ", ".join(AGENT_NAMES[a["agent"]] for a in readers)
    lines = [f"info  {names} read the token from {ms.MCP_TOKEN_ENV}. To set it:"]
    return lines + [f"info  {n}. {step}" for n, step in enumerate(token_env_steps(readers[0]["tokenEnv"]), 1)]


def agents_message(agents: Sequence[AgentResult], env: Optional[Mapping[str, str]] = None) -> str:
    """One sentence per agent: set up and what to do next, or why it failed and how to finish it."""
    said = []
    readers = [AGENT_NAMES[a.agent] for a in agents if a.state == SET_UP and a.token_env]
    for a in agents:
        name = AGENT_NAMES[a.agent]
        if a.state == SET_UP and a.token_env:
            continue  # said once, below
        if a.state == SET_UP:
            said.append(f"{name} is set up: " + ("run /reload-plugins." if a.agent == "claude-code" else
                                                   f"{RESTARTS[a.agent]}."))
        elif a.state == FAILED:
            said.append(f"{name} failed: {clean(a.detail, 300)}" + (f"; finish it with {a.next_step}" if a.next_step
                                                                       else "."))
        elif a.detail == "not installed":
            said.append(f"{name} is not installed, so it was skipped.")
    if readers and env:
        said.append(f"{', '.join(readers)} {'is' if len(readers) == 1 else 'are'} set up and read the token from "
                    f"{ms.MCP_TOKEN_ENV}: " + "; ".join(token_env_steps(env)) + ".")
    return " ".join(said)


def report(made: Made, token: Token, env: Env, agents: Sequence[AgentResult] = ()) -> dict:
    host = urllib.parse.urlsplit(env.api).netloc
    readers = token_env(ms.api_host(env.mcp)) if any(a.token_env for a in agents) else None
    message = (f"Mezmo account {made.account} is ready, and personal access token {token.name} is saved for "
               f"{host}: the ledger and Mezmo MCP use it. {agents_message(agents, readers)} {GOVERNANCE_LATER}")
    states = {a.agent: a.state for a in agents}
    # What to do now: reload Claude Code where it was set up, else restart the first agent that was.
    next_step = next((RESTARTS[agent] for agent in AGENTS if states.get(agent) == SET_UP), RELOAD)
    shown = [{"agent": a.agent, "state": a.state, "detail": clean(a.detail, 300),
              **({"nextStep": a.next_step} if a.next_step else {}),
              **({"tokenEnv": readers} if readers and a.token_env else {})} for a in agents]
    return {"ok": True, "command": "signup", "account": made.account, "token": token.name, "tokenId": token.id,
            "api": env.api, "app": env.app, "agents": shown, "nextStep": next_step, "userMessage": message}


if __name__ == "__main__":
    sys.exit(main())
