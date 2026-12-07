"""`mezmo-governance signup`: one Mezmo trial and the agent's own key, in any environment.

Steps, in the Mezmo web app's own routes: sign up, sign in, the mailed 6-digit code, org create and
activate, a readonly service account with workflow:read, and a Governance agent with no policy, both
named with this run's tag (mezmo-setup-<run>). An address that already has an account signs in
instead and adds only this run's service account and agent to the account it lands on.

The environment comes from configuration only, never a flag, and production is the default. Every
URL signup uses or wires is of that one environment: app.<domain>, api.<domain> and mcp.<domain>.
- MEZMO_APP_URL, when set, is the web app origin (https, or loopback for tests, which is its own
  API); the API is its api. sibling;
- else, with no MEZMO_GOVERNANCE_URL or MEZMO_LEDGER_URL, production;
- else the app host is guessed from the API host (api. -> app.) and used only if it serves the
  sign-in page; otherwise signup stops and asks for MEZMO_APP_URL.
A set URL of another environment, or a host whose siblings cannot be derived, stops; so does one in a
settings file whose env the wired agent reads (managed, user, and this folder's project settings).
Every check runs before the password is sent anywhere.

The key never goes to the screen or a command line: it goes to a private 0600 file, which
governance_config.py configure reads as it saves the key in the plugin's options, with the
Governance check off while the agent has no policy. Signup removes the file only after a save. If
that step fails, the file stays and the stop names the one line that finishes the wiring; that line
keeps the file until it succeeds, so no second trial is needed.

--test-run RUN tags the address (you+RUN@domain) for test runs; --teardown ACCOUNT --test-run RUN
removes what that run made, as the run's agent note records it: the agent whose whole description is
that note, and the service account whose id it names; a name alone proves nothing, and an earlier
build's note, which names no service account id, deletes no service account. It reads every page of
each list first, and closes the account only when
it holds nothing else: no other service account or agent, no pipeline, policy, view or alert (nor a
policy assigned to its agent), no member but the run's user, and no ingestion key but the trial's own,
by the id the run's agent records. A list it cannot read, or a run with no recorded key id, refuses the
close.
"""

from __future__ import annotations

import argparse
import getpass
import html.parser
import http.client
import http.cookies
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup_output as so  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
CONFIG_SCRIPT = REPO / "claude-code" / "scripts" / "governance_config.py"
PROD_API = "https://api.mezmo.com"
PROD_APP = "https://app.mezmo.com"
APP_ENV = "MEZMO_APP_URL"
API_ENVS = ("MEZMO_GOVERNANCE_URL", "MEZMO_LEDGER_URL")
MCP_ENV = "MEZMO_MCP_URL"
# The URL settings the wired agent reads (hooks, ledger, MCP), each checked against the environment.
AGENT_API_ENVS = ("MEZMO_GOVERNANCE_URL", "MEZMO_LEDGER_URL", "CLAUDE_PLUGIN_OPTION_API_URL")
AGENT_MCP_ENVS = ("MEZMO_MCP_URL", "CLAUDE_PLUGIN_OPTION_MCP_URL")
# Where Claude Code reads managed settings, as claude_code_otel.MANAGED_SETTINGS_DIRS names it.
MANAGED_SETTINGS_DIRS = {
    "darwin": "/Library/Application Support/ClaudeCode",
    "linux": "/etc/claude-code",
    "win32": r"C:\Program Files\ClaudeCode",
}
PASSWORD_ENV = "MEZMO_SIGNUP_PASSWORD"
CODE_CMD_ENV = "MEZMO_SIGNUP_CODE_CMD"
LOOPBACK = ("127.0.0.1", "localhost", "::1")
TIMEOUT_S = 30
CODE_TRIES = 3
CODE_CMD_S = 600  # the command waits for the mail itself
MAX_REDIRECTS = 5
# A new owner's right to make a service account lags org activate: 403 at once, 201 minutes later.
# Count tries, not clock time, so a clock step neither cuts nor stretches the wait.
SVC_RETRY_WAIT_S = 5
SVC_RETRY_S = 60
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
SVC_ID_RE = re.compile(r"[a-f0-9]{24}")
TOKEN_RE = re.compile(r"[\x21-\x7e]{1,512}")
CSRF_META = ("csrf-token", "_csrf", "csrf")
# Where a session that is not signed in ends up: the sign-in page holds a CSRF token too.
NOT_SIGNED_IN = ("/account/signin", "/account/signup", "/auth/")
# The web app serves an account's pages under /<account id>/ (10 hex digits).
LANDED_ACCT_RE = re.compile(r"/([0-9a-f]{10})(?:/|$)")
EXISTS = "already have an account"
# Every next step is a command a person can paste: prose about what to fix goes in the need. It names
# the launcher by its absolute path: the guided setup runs signup from the person's own folder.
LAUNCHER = shlex.quote(str(REPO / "mezmo-governance"))
# A stop's next step AGAIN means this signup again as the person gave it: main swaps in again_line, built
# from the parsed options. A retry that changes an option builds its own line with again_line.
AGAIN = f"{LAUNCHER} signup"


def again_line(args: Optional[argparse.Namespace], account: Optional[str] = None,
               teardown: Optional[str] = None, keep_account: bool = False, key_restored: bool = False,
               replace_key: bool = False) -> str:
    """signup again with every option ARGS gave, so a test run's retry stays a test run; --json only shapes
    the output. ACCOUNT names the account to add to; TEARDOWN makes it that account's teardown, which takes
    no --account or --replace-key; REPLACE_KEY adds --replace-key. Only what the retry must change differs
    from ARGS."""
    if args is None:
        return AGAIN
    teardown = teardown or args.teardown
    words: List[str] = []
    if args.email is not None:
        words += ["--email", args.email]
    if teardown is None and (account or args.account):
        words += ["--account", account or args.account]
    if args.test_run is not None:
        words += ["--test-run", args.test_run]
    if teardown is None and (replace_key or args.replace_key):
        words.append("--replace-key")
    if teardown is not None:
        words += ["--teardown", teardown]
        words += ["--keep-account"] if keep_account or args.keep_account else []
        words += ["--key-restored"] if key_restored or args.key_restored else []
    return " ".join([AGAIN, *(shlex.quote(word) for word in words)])


class Stop(Exception):
    """A step failed; STOP says what failed, what is needed and who can give it."""

    def __init__(self, failed: str, need: str, who: str = so.WHO_YOU, next_step: Optional[str] = None) -> None:
        super().__init__(failed)
        self.stop = so.Stop(failed, need, who, next_step)


class Output:
    """Progress to stderr, with every secret once known masked: no echoed reply or URL prints one.
    The secrets live in setup_output, so every cut line and every stop masks them first."""

    tested = False  # a --test-run run, which its own teardown can clean up
    args: Optional[argparse.Namespace] = None  # the options given, which every retry keeps
    wires = True  # the run saves its key in Claude Code; a test run over a saved key does not

    def keep(self, value: Optional[str]) -> Optional[str]:
        return so.keep_secret(value)

    def mask(self, text: str) -> str:
        return so.mask(text)

    def say(self, text: str) -> None:
        print(self.mask(text), file=sys.stderr, flush=True)

    def again(self, **change: Any) -> str:
        return again_line(self.args, **change)


def clean(value: object, limit: int = 200) -> str:
    return so.one_line(value, limit)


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


def answer(raw: bytes) -> dict:
    """A JSON object reply, or {} when the body is not one."""
    try:
        d = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def why(raw: bytes, hide: Optional[str] = None) -> str:
    """The reply's error or message, one line; HIDE, when given, becomes <code> before the cut."""
    d = answer(raw)
    for f in ("error", "message"):
        if isinstance(d.get(f), str):
            return ": " + clean(d[f].replace(hide, "<code>") if hide else d[f])
    return ""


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
                self.cookies[name] = morsel.value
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
            self.csrf = MetaParser.token(raw.decode("utf-8", "replace"))
            return urllib.parse.urlsplit(path).path
        raise Stop(f"{label}: did not end in {MAX_REDIRECTS} redirects", "the right web app origin", so.WHO_YOU,
                   AGAIN)


# --- the environment ---------------------------------------------------------------------------


def shown_url(url: str) -> str:
    """Only the scheme and host of URL, for a message: its user, password, path and query may hold a secret."""
    try:
        u = urllib.parse.urlsplit(url.strip())
        host = u.hostname or ""
    except ValueError:
        return "(a URL that cannot be read)"
    return clean(f"{u.scheme}://{host}" if u.scheme and host else "(a URL with no scheme or host)", 80)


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
    mcp: Optional[str]  # a set MEZMO_MCP_URL, checked to be of this environment


def sibling(url: str, have: str, want: str, label: str) -> str:
    """The origin of the WANT host beside URL's HAVE host (app., api., mcp.) in one environment. A
    loopback origin is its own sibling: a test serves every route from one place."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname or ""
    if host in LOOPBACK:
        return f"{u.scheme}://{u.netloc}"
    if not host.startswith(have + "."):
        raise Stop(f"the {label} host {clean(host, 80)} does not start with {have}., so its environment's "
                   f"{want}. host cannot be derived", f"{APP_ENV} set to this environment's web app origin",
                   so.WHO_ADMIN, AGAIN)
    return f"{u.scheme}://{want}.{u.netloc[len(have) + 1:]}"


def resolve_env(environ: Mapping[str, str], serves_signin: Callable[[str], bool]) -> Env:
    """The one Mezmo environment the URL settings name; checked before any password is sent. Every
    URL must agree: a key made in one environment must never go to another's API."""
    found = {}
    for name in API_ENVS:
        value = (environ.get(name) or "").strip()
        if value:
            found[name] = origin(value, name)[0]
    if len(set(found.values())) > 1:
        raise Stop(f"{' and '.join(found)} name two Mezmo environments "
                   f"({', '.join(shown_url(v) for v in sorted(set(found.values())))})",
                   "the URL settings to name one environment", so.WHO_YOU,
                   AGAIN)
    set_api = next(iter(found.values()), None)
    set_app = (environ.get(APP_ENV) or "").strip()
    if set_app:
        app, _ = origin(set_app, APP_ENV)
        parts = urllib.parse.urlsplit(set_app.strip())
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise Stop(f"{APP_ENV} {shown_url(set_app)} has a path or query", f"{APP_ENV} set to the origin only",
                       so.WHO_YOU, AGAIN)
        api = sibling(app, "app", "api", APP_ENV)
        if set_api is not None and set_api != api:
            raise Stop(f"{APP_ENV} {shown_url(app)} and {' and '.join(found)} {shown_url(set_api)} name two Mezmo "
                       "environments", "the URL settings to name one environment", so.WHO_YOU,
                       AGAIN)
    elif set_api is None or set_api == PROD_API:
        app, api = PROD_APP, PROD_API
    else:
        api = set_api
        app = sibling(api, "api", "app", "API")
        if not serves_signin(app):
            raise Stop(f"{app}, guessed from the API host, does not serve the Mezmo sign-in page",
                       f"{APP_ENV} set to this environment's web app origin", so.WHO_ADMIN,
                       AGAIN)
    mcp = (environ.get(MCP_ENV) or "").strip() or None
    if mcp is not None:
        mcp_origin = origin(mcp, MCP_ENV)[0]
        # The whole URL goes into the wiring command, which signup prints: a query or fragment may hold
        # a credential (origin() already refuses a user or password), so neither goes, and none is shown.
        parts = urllib.parse.urlsplit(mcp)
        if parts.query or parts.fragment or "?" in mcp or "#" in mcp:
            raise Stop(f"{MCP_ENV} {shown_url(mcp)} has a query or fragment, which may hold a credential",
                       f"{MCP_ENV} set to the MCP URL with no query or fragment", so.WHO_YOU, AGAIN)
        if mcp_origin != sibling(api, "api", "mcp", "API"):
            raise Stop(f"{MCP_ENV} {shown_url(mcp)} is not of the environment of API {shown_url(api)}",
                       f"{MCP_ENV} unset, or set to this environment's mcp. host", so.WHO_YOU,
                       AGAIN)
    return Env(app, api, mcp)


def managed_settings_dir() -> Optional[Path]:
    base = MANAGED_SETTINGS_DIRS.get(sys.platform)
    return Path(base) if base else None


def agent_settings_files(environ: Mapping[str, str]) -> List[Path]:
    """The settings files whose env block Claude Code puts in the wired agent's environment, as they
    exist: managed (with its drop-ins), the user's ($CLAUDE_CONFIG_DIR or ~/.claude), and the project's
    in this folder (shared and local)."""
    files: List[Path] = []
    managed = managed_settings_dir()
    if managed is not None:
        files.append(managed / "managed-settings.json")
        dropins = managed / "managed-settings.d"
        if dropins.is_dir():
            files += sorted(dropins.glob("*.json"))
    config_dir = (environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    home = Path(config_dir).expanduser() if config_dir else Path(environ.get("HOME") or Path.home()) / ".claude"
    files.append(home / "settings.json")
    project = Path.cwd() / ".claude"
    files += [project / "settings.json", project / "settings.local.json"]
    return [f for f in files if f.is_file()]


def check_agent_settings(env: Env, files: Sequence[Path]) -> None:
    """Stop when a settings file names a Mezmo URL of another environment: after the reload the hooks,
    the ledger and MCP read it, and the key made here would go there. A file it cannot read may name
    one, so it stops too."""
    want_mcp = sibling(env.api, "api", "mcp", "API")
    for path in files:
        try:
            block = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as e:
            raise Stop(f"the settings file {path} cannot be read ({type(e).__name__}), so the Mezmo URLs the agent "
                       "will use cannot be checked", f"{path} readable JSON", so.WHO_YOU,
                       AGAIN) from None
        block = block.get("env") if isinstance(block, dict) else None
        if not isinstance(block, dict):
            continue
        for names, want in ((AGENT_API_ENVS, env.api), (AGENT_MCP_ENVS, want_mcp)):
            for name in names:
                value = block.get(name)
                if not isinstance(value, str) or not value.strip():
                    continue
                label = f"{name} in {path}"
                if origin(value, label)[0] != want:
                    raise Stop(f"{label} names {shown_url(value)}, another Mezmo environment than the API "
                               f"{shown_url(env.api)} this key is made in", f"{name} removed from {path}, or the URL "
                               "settings in this terminal set to its environment", so.WHO_YOU, AGAIN)


def serves_signin(app: str) -> bool:
    try:
        s = Session(app)
        s.page_csrf("/account/signin", "the sign-in page")
        return bool(s.csrf)
    except Stop:
        return False


# --- talking to the person ---------------------------------------------------------------------


class Prompt:
    """Answers from the terminal. The password may come once from MEZMO_SIGNUP_PASSWORD, which leaves
    the environment at once, so no child process inherits it."""

    def __init__(self, environ: Dict[str, str]) -> None:
        self.password = environ.pop(PASSWORD_ENV, "") or None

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
    out.say(f"wait  code: {CODE_CMD_ENV} looks for the mail to {email}")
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


def make_service_account(s: Session, name: str, account: Optional[str], out: Output,
                         trial: bool) -> Tuple[int, bytes]:
    """POST the readonly service account; in a TRIAL the run just activated, retry a 403, which makes
    nothing while the new owner's rights lag. In an existing account a 403 is a refusal, answered at
    once. No answer is never retried: the account may exist, and a second POST would make another."""
    tries = SVC_RETRY_S // SVC_RETRY_WAIT_S + 1 if trial else 1
    for i in range(tries):
        status, _, raw = s.call("POST", "/v3/auth/service-account", account=account,
                                body={"name": name, "roles": ["readonly"],
                                      "permissions": {"workflow": {"read": True}}})
        if status != 403 or i == tries - 1:
            return status, raw
        out.say(f"wait  service account: HTTP 403{why(raw)}; the new owner's rights lag activate, "
                f"retry {i + 1} of {tries - 1} in {SVC_RETRY_WAIT_S} s")
        time.sleep(SVC_RETRY_WAIT_S)
    raise AssertionError("unreachable")


AGENT_PAGE = 50  # the most agents one list call answers
LIST_PAGES = 200  # a list longer than this many pages is not read to its end: it stops as incomplete
MADE_ACCOUNT = "with its trial account"


NOTE_HEAD = "Made by mezmo-governance signup, run "
NOTE_TAIL = "; the owner assigns its policy"
IN_EXISTING = "in an existing account"
TRIAL_KEY = ", trial ingestion key "
SVC_NOTE = ", service account "


def agent_note(run: str, trial: bool, ingestion_key: Optional[str] = None,
               service_account: Optional[str] = None) -> str:
    """The agent's description, the run's one record of what it made. It records whether the run also
    made the account: a full teardown deactivates an account only on that record, never on a name or on
    where a sign-in lands. A trial's note also records the id of the ingestion key the trial came with: a
    full teardown closes the account only while that key is its only one. It records the id of the run's
    service account, never its key: teardown deletes only that one, never one by its name. It says nothing
    of where the run's own key went: a printed step can save it later, so teardown asks the machine."""
    where = MADE_ACCOUNT if trial else IN_EXISTING
    if trial and ingestion_key:
        where += TRIAL_KEY + ingestion_key
    if service_account:
        where += SVC_NOTE + service_account
    return f"{NOTE_HEAD}{run}, {where}{NOTE_TAIL}"


class Record(NamedTuple):
    made_account: bool
    ingestion_key: Optional[str]  # None: an earlier build's note, or a run that could not read the key
    service_account: Optional[str]  # None: an earlier build's note, which names no service account


def run_record(run: str, note: str) -> Optional[Record]:
    """What NOTE records that RUN made, or None when NOTE is not RUN's agent note. The whole description
    must be a note signup writes for RUN: text that only holds its words proves nothing."""
    head = f"{NOTE_HEAD}{run}, "
    legacy = f"{head}{MADE_ACCOUNT}; "
    if note in (legacy + "its key is saved in the Claude Code plugin where it ran" + NOTE_TAIL,
                legacy + "its key was kept in a file" + NOTE_TAIL):
        return Record(True, None, None)
    if len(note) < len(head) + len(NOTE_TAIL) or not note.startswith(head) or not note.endswith(NOTE_TAIL):
        return None
    body, svc = note[len(head):len(note) - len(NOTE_TAIL)], None
    rest, sep, tail = body.rpartition(SVC_NOTE)
    if sep:
        if not ID_RE.fullmatch(tail):
            return None
        body, svc = rest, tail
    if body in (MADE_ACCOUNT, IN_EXISTING):
        return Record(body == MADE_ACCOUNT, None, svc)
    trial, sep, key = body.partition(TRIAL_KEY)
    return Record(True, key, svc) if sep and trial == MADE_ACCOUNT and ID_RE.fullmatch(key) else None


def saved_key_state() -> Optional[bool]:
    """Whether Claude Code already holds a Mezmo key (plugin options or settings), from governance_config
    status: True, False, or None when it cannot tell. The answer is parsed, never printed."""
    try:
        r = subprocess.run([sys.executable, str(CONFIG_SCRIPT), "status", "--json"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=120, check=False)
        report = json.loads(r.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0 or not isinstance(report, dict) or report.get("configured") is None \
            or report.get("plugin_error"):
        return None
    ledger = report.get("ledger") if isinstance(report.get("ledger"), dict) else {}
    return bool(report.get("configured") or report.get("switched_off") or ledger.get("source"))


class Made:
    def __init__(self, account: str, service_account: str, agent: str, key_file: Path) -> None:
        self.account, self.service_account, self.agent, self.key_file = account, service_account, agent, key_file


def cleanup_step(account: str, out: Output, key_file: Optional[Path] = None) -> str:
    """The step that removes what the run made in ACCOUNT so far, then runs it again as given. While the
    run's key still waits in KEY_FILE the plugin cannot hold it, so its teardown says --key-restored.
    The key file goes only after that teardown, which exits 0 only once the run's service account is
    gone. A run with no test name has no teardown: its account goes in the web app (cleanup_need), so
    the step is the plain retry and KEY_FILE, the only copy of a live key, stays."""
    if not out.tested:
        return out.again()
    keep = {"teardown": account, "keep_account": True, "key_restored": key_file is not None}
    steps = [out.again(**keep)]
    if key_file is not None:
        steps += [f"rm {shlex.quote(str(key_file))}", f"rmdir {shlex.quote(str(key_file.parent))}"]
    return " && ".join(steps + [out.again()])


def cleanup_need(run: str, account: str, tested: bool) -> str:
    """What cleanup_step cannot run: a run with no test name is removed in the web app."""
    name = so.run_tag(run)
    return ("the run's part removed" if tested else
            f"service account {name}, and agent {name} if it is listed, removed from account {account} in the web app")


def make_key(s: Session, run: str, account: str, out: Output, trial: bool,
             ingestion_key: Optional[str] = None) -> Made:
    """This run's readonly service account and its Governance agent, both tagged with the run. TRIAL
    says the run also made the account, and the agent's description records it. The key goes to a
    private file before the agent is asked for; any stop after the service account names the cleanup."""
    name = so.run_tag(run)
    # A lost answer (none, or a 5xx) may follow a service account Mezmo made: no id came back, so signup
    # cannot remove it (a ruled limit, sd:12552), and the stop says so and names its tag.
    maybe = f"; service account {name} may exist in account {account} all the same"
    look = (f"; before the retry, service account {name} removed from account {account} in the Mezmo web app if "
            "it is listed")
    # Until the agent's note exists, nothing records that this run made the trial: the retry signs in and adds
    # its agent to the account, and its note says so. A stop before the note says the account goes by hand.
    unrecorded = (f"; a teardown cannot close account {account}: no agent records that this run made it, so "
                  "close it by hand in the Mezmo web app, signed in as its owner, when it is no longer needed"
                  if trial else "")
    try:
        status, raw = make_service_account(s, name, account, out, trial)
    except Stop as e:
        raise Stop(e.stop.failed + maybe, e.stop.need + look + unrecorded, e.stop.who, e.stop.next_step) from None
    if status != 201:
        lost = status >= 500
        raise Stop(f"service account: HTTP {status}{why(raw)}{maybe if lost else ''}", "an owner or admin sign-in "
                   f"for this account; signup run again then signs in and adds the key to account {account}"
                   f"{look if lost else ''}{unrecorded}", so.WHO_ADMIN, AGAIN)
    key_file: Optional[Path] = None
    svc: Optional[str] = None

    def stranded(failed: str, need: str, who: str) -> Stop:
        # No agent note exists yet, so no teardown can prove the service account the run's: only this
        # run, which holds its id, can. It deletes it now, and the retry is the run as given.
        gone = svc is not None and delete_service_account(s, account, svc)
        if gone:
            # The key of a deleted service account is dead: its private file goes too.
            kept = drop_key_file(key_file)
            left = f"only account {account}" if trial else "nothing"
            return Stop(f"{failed}; service account {name} ({svc}) was deleted, so this run left {left}{kept}",
                        f"{need}, then the run again{unrecorded}", who, out.again())
        what = f"service account {name} ({svc})" if svc else f"service account {name}, for which Mezmo returned no id,"
        # The service account lives on, and this file holds the only copy of its key: it stays.
        # A stop line is cut at 300 characters, so the file's place comes right after the account it belongs to.
        kept = f"; the only copy of its key stays in {key_file}" if key_file is not None else ""
        return Stop(f"{failed}; {what} exists in account {account} and could not be deleted{kept}",
                    f"{need}, then {what} and agent {name} if it is listed removed from account {account} in the "
                    f"Mezmo web app, then the run again{unrecorded}", who, out.again())

    try:
        d = answer(raw)
        svc = field(d, "data.service_account_id", "service account")
        key = out.keep(field(d, "data.access_key", "service account", TOKEN_RE)) or ""
        out.say(f"ok    service account {name} ({svc}), role readonly + workflow:read")
        try:
            key_file = write_key_file(key)
        except OSError as e:
            raise Stop(f"the key could not be put in a private file ({clean(e)})", "room for a private temporary "
                       "file", so.WHO_YOU) from None
        status, _, raw = s.call("POST", "/v3/governance/agent", account=account, body={
            "name": name, "instance_id": name, "service_account_id": svc,
            "description": agent_note(run, trial, ingestion_key, svc)})
        if status != 201:
            raise Stop(f"governance agent: HTTP {status}{why(raw)}", "Governance on for this account", so.WHO_MEZMO)
    except Stop as e:
        raise stranded(e.stop.failed, e.stop.need, e.stop.who) from None
    except KeyboardInterrupt:
        raise stranded("interrupted", "signup left to finish", so.WHO_YOU) from None
    try:
        agent = field(answer(raw), "data.agent_id", "governance agent")
    except Stop as e:
        # The 201 says the agent and its note exist: the note proves both parts the run's to its teardown.
        # Without a test name no printed step removes the service account, so its key's file stays until
        # the person has removed the account in the web app.
        folder = "" if out.tested else f", then its key folder {key_file.parent} deleted"
        raise Stop(f"{e.stop.failed}; agent {name} and service account {name} exist in account {account} and "
                   "its key waits in a private file, so this run is not finished", f"{e.stop.need}, then "
                   f"{cleanup_need(run, account, out.tested)}{folder} and the run again", e.stop.who,
                   cleanup_step(account, out, key_file)) from None
    out.say(f"ok    governance agent {name} ({agent}), no policy")
    return Made(account, svc, agent, key_file)


class Item(NamedTuple):
    id: str
    name: str
    note: str  # the description, "" when the list answers none
    policy: bool = False  # the list names a policy for it: any value but an absent, null or empty policy_id
    holder: str = ""  # an agent's service_account_id as the list answers it, "" when it answers none


def next_link(d: dict, label: str) -> Optional[str]:
    """The next page's link, or None at the end. Only an absent or null next ends a list: a meta or
    page that is not an object, or a next that is not a non-empty string, may hide a later page."""
    bad = Stop(f"list {label}: the answer's meta.page is malformed, so the list may have another page",
               "Mezmo to answer as it documents", so.WHO_MEZMO)
    if "meta" not in d:
        return None
    meta = d["meta"]
    if not isinstance(meta, dict):
        raise bad
    if "page" not in meta:
        return None
    page = meta["page"]
    if not isinstance(page, dict):
        raise bad
    link = page.get("next")
    if link is None:
        return None
    if not isinstance(link, str) or not link:
        raise bad
    return link


def list_all(s: Session, acct: str, path: str, label: str) -> list:
    """Every item of a list route, following meta.page.next to the end. Teardown and the duplicate check
    decide on the whole list, so a page it cannot read or a link it cannot follow is a stop, never a
    shorter list."""
    items: list = []
    url, seen = path, set()
    for _ in range(LIST_PAGES):
        status, _, raw = s.call("GET", url, account=acct)
        if status != 200:
            raise Stop(f"list {label} in {acct}: HTTP {status}{why(raw)}", "an owner or admin sign-in for this "
                       "account", so.WHO_ADMIN)
        d = answer(raw)
        page = d.get("data")
        if not isinstance(page, list):
            raise Stop(f"list {label}: the answer lacks a usable data", "Mezmo to answer as it documents",
                       so.WHO_MEZMO)
        items += page
        link = next_link(d, label)
        if link is None:
            return items
        try:
            after = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query).get("after")
        except ValueError:
            raise Stop(f"list {label}: a next page link cannot be read, so the list is incomplete",
                       "Mezmo to answer as it documents", so.WHO_MEZMO) from None
        if not after:
            raise Stop(f"list {label}: a next page link has no after cursor, so the list is incomplete",
                       "Mezmo to answer as it documents", so.WHO_MEZMO)
        if after[0] in seen:
            raise Stop(f"list {label}: a next page link repeats its cursor, so the list is incomplete",
                       "Mezmo to answer as it documents", so.WHO_MEZMO)
        seen.add(after[0])
        url = f"{path}{'&' if '?' in path else '?'}after={urllib.parse.quote(after[0], safe='')}"
    raise Stop(f"list {label}: more than {LIST_PAGES} pages, so the list is incomplete",
               "the list made shorter in the web app", so.WHO_YOU)


def list_tagged(s: Session, acct: str, path: str, id_field: str, label: str) -> List[Item]:
    """Each item of a list route, every page, each id checked."""
    found = []
    for i in list_all(s, acct, path, label):
        i = i if isinstance(i, dict) else {}
        name, note = i.get("name"), i.get("description")
        holder = i.get("service_account_id") if id_field != "service_account_id" else None
        found.append(Item(field(i, id_field, "list " + label, SVC_ID_RE), name if isinstance(name, str) else "",
                          note if isinstance(note, str) else "", i.get("policy_id") not in (None, ""),
                          holder if isinstance(holder, str) else ""))
    return found


def service_accounts(s: Session, acct: str) -> List[Item]:
    return list_tagged(s, acct, "/v3/auth/service-account", "service_account_id", "service accounts")


def agents(s: Session, acct: str) -> List[Item]:
    return list_tagged(s, acct, f"/v3/governance/agent?limit={AGENT_PAGE}", "agent_id", "governance agents")


def policies(s: Session, acct: str) -> List[str]:
    """The name or id of each Governance policy, every page: signup makes none, so any one is work done
    after it, as policy apply does."""
    names = []
    for i in list_all(s, acct, f"/v3/governance/policy?limit={AGENT_PAGE}", "policies"):
        i = i if isinstance(i, dict) else {}
        names.append(next((i[k] for k in ("name", "policy_id") if isinstance(i.get(k), str) and i[k]), "a policy"))
    return names


def pipelines(s: Session, acct: str) -> List[str]:
    """The name or id of each pipeline: signup makes none, so any one is work done after it."""
    names = []
    for i in list_all(s, acct, "/v3/pipeline", "pipelines"):
        i = i if isinstance(i, dict) else {}
        name = next((i[k] for k in ("title", "name", "id") if isinstance(i.get(k), str) and i[k]), "a pipeline")
        names.append(name)
    return names


def delete_service_account(s: Session, acct: str, sid: str) -> bool:
    """Whether service account SID is gone from ACCT after a delete. A delete is settled by listing again;
    a failed delete or list, or an interrupt, is not gone."""
    try:
        s.call("DELETE", "/v3/auth/service-account/" + sid, account=acct)
        return sid not in {x.id for x in service_accounts(s, acct)}
    except (Stop, KeyboardInterrupt):
        return False


def drop_key_file(key_file: Optional[Path]) -> str:
    """Remove the run's private key file and its folder; what the stop must add when that fails."""
    if key_file is None:
        return ""
    try:
        key_file.unlink(missing_ok=True)
        key_file.parent.rmdir()
    except OSError:
        return f"; remove its key file with: rm -r {shlex.quote(str(key_file.parent))}"
    return ""


def run_parts(run: str, svcs: List[Item], agts: List[Item]) -> Tuple[List[Record], List[Item], List[Item], List[Item]]:
    """What the run's own agent notes prove its in the lists: the records, its service accounts and its
    agents; then what only the name ties to the run, which no teardown deletes."""
    own = [(x, r) for x, r in ((x, run_record(run, x.note)) for x in agts) if r is not None]
    records = [r for _, r in own]
    # An earlier build's note names no service account: then no service account is the run's to delete.
    svc_ids = set() if any(r.service_account is None for r in records) else {r.service_account for r in records}
    own_svcs, own_agts = [x for x in svcs if x.id in svc_ids], [x for x, _ in own]
    named = [x for x in svcs + agts if so.tag_run(x.name) == run and x not in own_svcs + own_agts]
    return records, own_svcs, own_agts, named


# What else a full teardown must rule out, by the config API's documented list routes. The web app may
# not serve one: any answer but 200 with a JSON list refuses the close, since unknown is not empty.
OTHER_KINDS = (("views", "/v1/config/view"), ("alerts", "/v1/config/presetalert"),
               ("members", "/v1/config/members"), ("ingestion keys", "/v1/config/keys?type=ingestion"))


def not_made(s: Session, acct: str, email: str, label: str, path: str, own_key: Optional[str] = None) -> List[str]:
    """The name of each item of a config list that signup did not make: every view and alert, each
    member but the run's own user, and each ingestion key but OWN_KEY, the trial's own by the id the
    run recorded. Without that id, each key past one; the teardown then refuses on the missing record."""
    status, _, raw = s.call("GET", path, account=acct)
    try:
        items = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        items = None
    if status != 200 or not isinstance(items, list):
        shape = f"HTTP {status}{why(raw)}" if status != 200 else "the answer is not a list"
        raise Stop(f"list {label} in {acct}: {shape}", "Mezmo to answer as it documents", so.WHO_MEZMO)

    def name(i: object) -> str:
        i = i if isinstance(i, dict) else {}
        return next((i[k] for k in ("name", "email", "id", "viewid", "presetid") if isinstance(i.get(k), str)
                     and i[k]), f"one of its {label}")

    if label == "members":
        return [name(i) for i in items if not (isinstance(i, dict) and isinstance(i.get("email"), str)
                                               and i["email"].lower() == email.lower())]
    if label == "ingestion keys":
        if own_key is None:
            return [name(i) for i in items] if len(items) > 1 else []
        ids = [i.get("id") if isinstance(i, dict) else None for i in items]
        # A replacement made and the trial's own removed still counts one key: only the recorded id is the trial's.
        if own_key not in ids:
            raise Stop(f"list {label} in {acct}: the trial's own key {own_key} is not listed",
                       "the trial's own ingestion key", so.WHO_YOU)
        return [name(i) for i, key in zip(items, ids) if key != own_key]
    return [name(i) for i in items]


def new_account(s: Session, email: str, password: str, run: str, prompt: Prompt, environ: Mapping[str, str],
                out: Output) -> Optional[Made]:
    """Sign up and make the trial; None when the address already has an account."""
    status, _, raw = s.call("POST", "/ext/account-signup/log-analysis", body={"email": email, "password": password})
    # Only a refusal says the address has an account: a 5xx is an outage, whatever its text says.
    if 400 <= status < 500 and EXISTS in why(raw):
        return None
    if status != 200:
        raise Stop(f"sign up {email}: HTTP {status}{why(raw)}", "the Mezmo web app to take the sign-up",
                   so.WHO_MEZMO)
    if answer(raw).get("user") != email.lower():
        raise Stop(f"sign up {email}: the answer names no such user; nothing more was sent",
                   "Mezmo to answer as it documents", so.WHO_MEZMO)
    out.say(f"ok    user {email}")
    sign_in(s, email, password)
    out.say("ok    signed in")
    verify(s, prompt, email, environ, out)
    return make_account(s, run, out)


def make_account(s: Session, run: str, out: Output) -> Made:
    """The signed-in, verified user's trial account, activated, with this run's key."""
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
        # The trial record is the agent's note, and no agent exists yet: the retry adds to an existing account.
        raise Stop(f"org activate {acct}: HTTP {status}{why(raw)}", f"account {acct} activated in the web app; "
                   "signup --account then adds the key to it. --teardown cannot close account "
                   f"{acct}: no trial record was written, so close it by hand in the Mezmo web app, signed in "
                   "as its owner, when it is no longer needed",
                   so.WHO_MEZMO, out.again(account=acct))
    key = trial_key(s, acct)
    if key is None:
        out.say("info  the trial's ingestion key could not be read: a later --teardown closes no account, and "
                "only --keep-account removes the run's part")
    return make_key(s, run, acct, out, trial=True, ingestion_key=key)


def trial_key(s: Session, acct: str) -> Optional[str]:
    """The id of the one ingestion key a fresh trial comes with; None when the list shows not exactly one."""
    try:
        status, _, raw = s.call("GET", "/v1/config/keys?type=ingestion", account=acct)
        items = json.loads(raw.decode("utf-8"))
    except (Stop, UnicodeDecodeError, ValueError):
        return None
    if status != 200 or not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        return None
    key = items[0].get("id")
    return key if isinstance(key, str) and ID_RE.fullmatch(key) else None


def existing_account(s: Session, email: str, password: str, acct: Optional[str], run: str, prompt: Prompt,
                     environ: Mapping[str, str], out: Output) -> Made:
    """Sign in to an existing account and add only this run's service account and agent. A user with no
    account is a sign-up an earlier run left unfinished: with a yes, verify and make the trial now."""
    landed = sign_in(s, email, password)
    m = LANDED_ACCT_RE.match(landed)
    if acct is None and not m:
        ok = prompt.ask(f"Sign-in found no Mezmo account for {email}. Finish the sign-up and make one now? [y/N] ")
        if ok.strip().lower() not in ("y", "yes"):
            raise Stop(f"sign-in landed on {clean(landed, 80)}, which names no account; nothing was made",
                       "the account id to add the agent to (signup --account ID), or a yes to finish the sign-up",
                       so.WHO_YOU, AGAIN)
        out.say(f"info  {email} has no account yet: finishing the sign-up an earlier run left")
        verify(s, prompt, email, environ, out, resume=True)
        return make_account(s, run, out)
    acct = acct if acct is not None else m.group(1)  # type: ignore[union-attr]
    mine = so.run_tag(run)
    # A twin of the same name would leave the run's teardown to stop on it: refuse before anything is made.
    _, own_svcs, own_agts, named = run_parts(run, service_accounts(s, acct), agents(s, acct))
    if own_svcs or own_agts or named:
        failed = f"account {acct} already holds {mine}: an earlier try of this run stopped partway"
        if not named:
            raise Stop(failed, f"{cleanup_need(run, acct, out.tested)}, or another run name", so.WHO_YOU,
                       cleanup_step(acct, out))
        # No note of this run proves these its, so its teardown cannot remove them: the web app can.
        shown = ", ".join(f"{clean(x.name, 80)} ({x.id})" for x in named)
        rest = f", then {cleanup_need(run, acct, out.tested)}" if own_svcs or own_agts else ""
        raise Stop(failed, f"{shown} removed from account {acct} in the Mezmo web app{rest}, or another run name",
                   so.WHO_YOU, cleanup_step(acct, out) if own_svcs or own_agts else out.again())
    out.say(f"ok    signed in to account {acct}; adding this run's service account and agent")
    return make_key(s, run, acct, out, trial=False)


# --- the key handoff ---------------------------------------------------------------------------


# configure's exit when --governance-off saves nothing: a key the hook reads first keeps the check on,
# or MEZMO_GOVERNANCE_REQUIRED makes the hook deny every call once the switch is off.
KEY_IN_EFFECT = 7


def write_key_file(key: str) -> Path:
    """A 0600 file in a private 0700 folder, as mezmo_common.py create-key-file makes, holding the key."""
    folder = Path(tempfile.mkdtemp(prefix="mezmo-key-"))
    os.chmod(folder, 0o700)
    path = folder / "key"
    fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key + "\n")
    return path


def wire_command(key_file: Path, api: str, mcp_url: Optional[str]) -> List[str]:
    """configure with the key file, and no --delete-key-file: configure deletes with it even when it
    fails, and the key cannot be shown again. The file goes only after a save.

    The API URL always goes: without it configure takes a governance_url an older install saved.
    A set MCP URL goes on any API; with none, production's own is configure's default, and
    another environment's MCP stays off."""
    command = [sys.executable, str(CONFIG_SCRIPT), "configure", "--key-file", str(key_file), "--governance-off",
               "--api-url", api]
    if mcp_url:
        command += ["--mcp-url", mcp_url]
    elif api != PROD_API:
        command.append("--no-mcp")
    return command


def recovery_line(command: List[str], key_file: Path) -> str:
    """One shell line that finishes the wiring, and removes the key file only once the key is saved."""
    quoted = " ".join(shlex.quote(part) for part in command)
    return f"{quoted} && rm {shlex.quote(str(key_file))} && rmdir {shlex.quote(str(key_file.parent))}"


def run_wire(command: List[str]) -> int:
    """Run the wiring with its output read here, each line masked before it reaches the terminal: a reply
    the child prints may echo the key."""
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace", check=False)
    for line in (result.stdout or "").splitlines():
        print(so.mask(line), file=sys.stderr, flush=True)
    return result.returncode


def wire(made: Made, api: str, mcp_url: Optional[str], runner: Callable[[List[str]], int], out: Output) -> None:
    """Save the key in the plugin's options with the Governance check off. Every failure leaves the key
    file and names the line that finishes the wiring; that line may fail and run again."""
    again = out.again()
    key_file = made.key_file
    command = wire_command(key_file, api, mcp_url)
    shown = recovery_line(command, key_file)
    if so.whole_command(shown, line=True):
        out.say(f"info  if this stops, finish the wiring with: {shown}")
    # The file is temporary and the system may clear it: every stop also names the way on without it.
    renamed = f", with a new name in place of --test-run {out.args.test_run}" if out.tested and out.args else ""
    lost = f"; if the file is gone, {again} adds a new key{renamed}"
    try:
        code = runner(command)
    except KeyboardInterrupt:
        raise Stop("interrupted while saving the key in the plugin's options; the account and key exist, and the "
                   "key waits in a private file", "the wiring run again" + lost, so.WHO_YOU, shown) from None
    except OSError as e:
        raise Stop(f"saving the key in the plugin's options did not start ({clean(e)}); the account and key "
                   "exist, and the key waits in a private file", "the wiring run again" + lost, so.WHO_YOU,
                   shown) from None
    if code == 0:
        try:
            key_file.unlink()
            key_file.parent.rmdir()
        except OSError:
            out.say(f"warn  the key is saved, but its private file is still there: remove {key_file.parent}")
        return
    failed = f"saving the key in the plugin's options failed (exit {code})"
    if code == 4:
        need = "the Claude Code plugin installed, then the wiring run again"
        next_step = f"{LAUNCHER} install claude-code && {shown}"
    elif code == KEY_IN_EFFECT:
        # The hook would check every call with that key, and a new agent has no policy: each call blocked.
        # With MEZMO_GOVERNANCE_REQUIRED on, it denies every call while the switch is off.
        failed = ("the key was not saved: a Mezmo Governance key in the environment or a settings env block keeps "
                  "the check on, or MEZMO_GOVERNANCE_REQUIRED there requires it, so the Governance switch "
                  "cannot be turned off")
        need = ("the key variables the lines above name removed, or MEZMO_GOVERNANCE_REQUIRED unset (or "
                "Governance turned on once the agent has a policy), then the wiring run again")
        next_step = shown
    else:
        need = "the wiring run again once the cause above is fixed"
        next_step = shown
    raise Stop(f"{failed}; the account and key exist, and the key waits in a private file", need + lost,
               so.WHO_YOU, next_step)


# --- teardown, for test runs -------------------------------------------------------------------


def teardown(s: Session, email: str, password: str, acct: str, run: str, keep_account: bool, out: Output,
             key_restored: bool = False) -> None:
    """Remove what RUN made in ACCT. Nothing is deleted on an inference or a name: an agent goes only when
    its whole description is RUN's note, a service account only when that note records its id and the
    agent holds that same one, and the account only when the note records that the run made it, the
    run's user lands in it, and nothing else is in it."""
    if not ID_RE.fullmatch(acct):
        raise Stop(f"--teardown {clean(acct, 80)} is not an account id", "the account id signup printed")
    keep = out.again(teardown=acct, keep_account=True)
    again = keep if keep_account else out.again(teardown=acct)
    landed = sign_in(s, email, password)
    # Read both lists before any delete, so an odd answer changes nothing.
    svcs, agts = service_accounts(s, acct), agents(s, acct)
    # Deleting the run's key while the plugin holds it would leave the plugin on a dead key. The plugin keeps
    # its key as a sensitive option no script can read back, and a run that kept its key in a file printed
    # the step that saves it later, so no record here can tell whose key is saved. Only a plugin that holds
    # no key, or the person's word that it is not this run's, lets a delete go on.
    if not key_restored and saved_key_state() is not False:
        raise Stop("a key is saved in this machine's Claude Code plugin (or that cannot be checked), and no script "
                   f"can read it back to tell whether it is run {run}'s; teardown changed nothing",
                   "the plugin holding your own key, not this run's (if you saved this run's key, save yours again "
                   "with /plugin configure mezmo@mezmo, or remove it with governance_config.py remove), then the "
                   "teardown run again with --key-restored", so.WHO_YOU)
    # Only the run's own note proves what it made: a name that carries the run's tag proves nothing, and
    # what only the name ties to the run is never deleted, but named for the web app.
    records, own_svcs, own_agts, named = run_parts(run, svcs, agts)
    unrecorded = any(r.service_account is None for r in records)
    # The note is the agent's description, which anyone who may edit the agent can write: the service
    # account it names is the run's only while the agent holds that same one. On any other, or none the
    # list answers, teardown touches neither.
    crossed = [(x, r.service_account) for x in own_agts for r in [run_record(run, x.note)]
               if r is not None and r.service_account is not None and x.holder != r.service_account]
    if crossed:
        shown = "; ".join(f"agent {clean(x.name, 80)} ({x.id}) holds service account "
                          f"{clean(x.holder, 80) or 'none the list names'}, but its note names service account {sid}"
                          for x, sid in crossed)
        raise Stop(f"{shown}; teardown changed nothing", "each checked, and removed in the web app if this run "
                   "made it", so.WHO_YOU)
    if not keep_account:
        def refuse(why_not: str) -> Stop:
            return Stop(f"{why_not}; teardown changed nothing", "--keep-account, to remove only this run's part, "
                        "and the account closed in the web app if it is yours to close", so.WHO_YOU, keep)

        m = LANDED_ACCT_RE.match(landed)
        if not m or m.group(1) != acct:
            raise refuse(f"{email} lands in {m.group(1) if m else 'no account'}, not the account {acct}")
        # Work done in the trial after signup, such as a pipeline, is not signup's to remove; an account
        # whose pipelines cannot be read may hold some.
        try:
            pipes = pipelines(s, acct)
        except Stop as e:
            raise refuse(f"{e.stop.failed}, so its pipelines cannot be ruled out") from None
        if pipes:
            raise refuse(f"account {acct} holds pipeline {', '.join(clean(p, 80) for p in pipes[:5])}"
                         f"{' and more' if len(pipes) > 5 else ''}, which signup did not make")
        # A policy, such as one policy apply made and assigned to the run's agent, is not signup's to remove.
        try:
            held = policies(s, acct)
        except Stop as e:
            raise refuse(f"{e.stop.failed}, so its policies cannot be ruled out") from None
        held += [f"the one assigned to agent {x.name or x.id}" for x in agts if x.policy]
        if held:
            raise refuse(f"account {acct} holds policy {', '.join(clean(p, 80) for p in held[:5])}"
                         f"{' and more' if len(held) > 5 else ''}, which signup did not make")
        own_key = next((r.ingestion_key for r in records if r.made_account and r.ingestion_key), None)
        for label, path in OTHER_KINDS:
            try:
                extra = not_made(s, acct, email, label, path, own_key)
            except Stop as e:
                raise refuse(f"{e.stop.failed}, so its {label} cannot be ruled out") from None
            if extra:
                raise refuse(f"account {acct} holds {label} {', '.join(clean(x, 80) for x in extra[:5])}"
                             f"{' and more' if len(extra) > 5 else ''}, which signup did not make")
        if unrecorded:
            raise refuse(f"run {run}'s agent records no service account id (an earlier build wrote its note), "
                         "so the run's service account cannot be told from another of the same name")
        # Every object must be the run's by its note: a name, even the run's own tag, is not proof.
        foreign = [x.name or x.id for x in svcs + agts if x not in own_svcs + own_agts]
        if foreign:
            raise refuse(f"account {acct} holds {', '.join(clean(f, 80) for f in foreign)}, which signup did not "
                         "make in this run")
        # A run that only added its agent to an account its address already had did not make that account.
        if not any(r.made_account for r in records):
            raise refuse(f"no agent in account {acct} records that run {run} made the account: signup did not "
                         "make it, or an earlier teardown already removed that agent")
        if own_key is None:
            raise refuse(f"run {run}'s agent records no id for the trial's own ingestion key, so a key made "
                         "since cannot be told from it")
    svcs, agts = own_svcs, own_agts
    close = f"account {acct} closed in the web app, signed in as {email}"

    def with_names(items: List[Item]) -> str:
        return ", ".join(f"{x.id} ({clean(x.name, 80)})" for x in items)

    def partway(failed: str) -> Stop:
        # A 5xx or no answer may come after Mezmo committed the delete, and with the run's agent went its
        # record of the account and of the service account: the step below removes what the agent still
        # records, and the need names each service account a rerun can no longer prove the run's.
        held = with_names(svcs)
        rest = (f"; if it cannot find the run's part, service account {held} removed in the web app: the "
                "agent, the run's record of it, may be gone while it keeps a live key") if held else ""
        return Stop(f"{failed}; teardown stopped partway, once a delete began, and that delete may have landed",
                    "the teardown run again with --keep-account" + rest + ("" if keep_account else f", then {close}"),
                    so.WHO_YOU, keep)

    refused: Optional[Stop] = None
    left: List[Item] = []
    ids = [x.id for x in svcs]
    try:
        # Agents first: Mezmo refuses to delete a service account an active agent holds (HTTP 412).
        for n, agent in enumerate(agts):
            status, _, raw = s.call("DELETE", "/v3/governance/agent/" + agent.id, account=acct)
            if status not in (204, 404):
                failed = f"deactivate governance agent {agent.id}: HTTP {status}{why(raw)}"
                if n or status >= 500:
                    # A 5xx may come after Mezmo committed the delete: not "nothing changed".
                    raise Stop(failed, "")
                # A refusal of the first delete changed nothing, so the same teardown still works.
                refused = Stop(f"{failed}; nothing else changed", "the teardown run again", so.WHO_YOU, again)
                break
            out.say(f"ok    governance agent {agent.id} deactivated")
        else:
            for sid in ids:
                s.call("DELETE", "/v3/auth/service-account/" + sid, account=acct)
            # A delete is settled by listing again: one answered 403 yet deleted the account.
            left = [x for x in service_accounts(s, acct) if x.id in ids]
    except Stop as e:
        raise partway(e.stop.failed) from None
    except KeyboardInterrupt:
        raise partway("interrupted") from None
    if refused is not None:
        raise refused
    # From here the record that this run made the account is gone with its agent, so no stop below names
    # the full teardown again: each names a step that still works.
    if left:
        # The agent, the run's record of them, is gone: no teardown can prove them the run's again.
        raise Stop(f"account {acct} still lists {with_names(left)} after the delete; the run's agent, its "
                   "record of them, is gone", f"service account {with_names(left)} removed in the web app"
                   + ("" if keep_account else f", then {close}"), so.WHO_YOU)
    out.say(f"ok    {len(ids)} service account(s) deleted, and so their keys")
    if named:
        # Only --keep-account reaches here: a full teardown refused them before any delete.
        why_left = (f"run {run}'s agent records no service account id (an earlier build wrote its note), so "
                    "teardown deleted no service account; ") if unrecorded else ""
        shown = ", ".join(f"{clean(x.name, 80)} ({x.id})" for x in named)
        raise Stop(f"{why_left}account {acct} still holds {shown}: its name carries run {run}'s tag, but no "
                   "record of this run names it, so teardown left it", "each removed in the web app, if this "
                   "run made it", so.WHO_YOU)
    if keep_account:
        out.say(f"ok    account {acct} kept; run {run}'s part is removed")
        return
    q = urllib.parse.urlencode({"validation": acct})
    gone = "the run's agent and keys are gone"
    try:
        status, _, raw = s.call("DELETE", f"/manage/profile/account/{acct}?{q}", account=acct)
    except Stop as e:
        raise Stop(f"{e.stop.failed}; {gone}", f"{close}, if it is still open: it holds nothing of this run",
                   so.WHO_YOU) from None
    except KeyboardInterrupt:
        raise Stop(f"interrupted; {gone}", f"{close}, if it is still open: it holds nothing of this run",
                   so.WHO_YOU) from None
    if status != 200 or answer(raw).get("success") is not True:
        # A 5xx may come after the close landed.
        maybe = ", and the close may have landed" if status >= 500 else ""
        still = ", if it is still open" if status >= 500 else ""
        raise Stop(f"deactivate account {acct}: HTTP {status}{why(raw)}; {gone}{maybe}",
                   f"{close}{still}: it holds nothing of this run", so.WHO_YOU)
    out.say(f"ok    account {acct} deactivated")


# --- the command -------------------------------------------------------------------------------


class Usage(Exception):
    """A bad option: a usage stop, exit 2, and with --json still one object."""


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        raise Usage(message)


def parser() -> argparse.ArgumentParser:
    p = Parser(prog="mezmo-governance signup", description=__doc__.splitlines()[0])
    p.add_argument("--email", help="your address (asked when left out)")
    p.add_argument("--account", help="an existing account to add the agent to, when you have several")
    p.add_argument("--test-run", metavar="RUN", help="test runs only: sign up as you+RUN@domain and tag with RUN")
    p.add_argument("--teardown", metavar="ACCOUNT", help="test runs only, with --test-run: remove what that run made")
    p.add_argument("--keep-account", action="store_true", help="with --teardown: keep the account, remove the run's part")
    p.add_argument("--replace-key", action="store_true", help="save this run's key even when Claude Code "
                   "already holds one, which no script can read back")
    p.add_argument("--key-restored", action="store_true", help="with --teardown: the plugin does not hold the "
                   "run's key, so teardown may delete it")
    p.add_argument("--json", action="store_true", help="print the result, or the stop, as one JSON object")
    return p


def utc_run() -> str:
    return time.strftime("%Y%m%d%H%M%S", time.gmtime())


def resolve_email(args: argparse.Namespace, prompt: Prompt) -> str:
    email = args.email if args.email is not None else prompt.ask("Your email address for Mezmo: ").strip()
    if not EMAIL_RE.fullmatch(email):
        raise Stop(f"{clean(email, 80)!r} is not a plain email address", "a plain email address", so.WHO_YOU,
                   AGAIN)
    if args.test_run:
        local, domain = email.split("@")
        email = f"{local}+{args.test_run}@{domain}"
    return email


def check_args(args: argparse.Namespace) -> None:
    def usage(text: str) -> Stop:
        return Stop(text, "the command corrected", so.WHO_YOU, f"{AGAIN} --help")

    if args.test_run is not None and not so.RUN_RE.fullmatch(args.test_run):
        raise usage("--test-run must be 1-32 of a-z, 0-9 and -")
    if args.teardown is not None and args.test_run is None:
        raise usage("--teardown is for test runs: give the run's --test-run")
    if args.keep_account and args.teardown is None:
        raise usage("--keep-account goes with --teardown")
    if args.key_restored and args.teardown is None:
        raise usage("--key-restored goes with --teardown")
    if args.replace_key and args.teardown is not None:
        raise usage("--replace-key goes with a sign-up, not with --teardown")
    if args.account is not None and (args.teardown is not None or not ID_RE.fullmatch(args.account)):
        raise usage("--account takes an account id, and does not go with --teardown")


def main(argv: Optional[Sequence[str]] = None, environ: Optional[Dict[str, str]] = None,
         prompt: Optional[Prompt] = None, runner: Callable[[List[str]], int] = run_wire,
         app_probe: Callable[[str], bool] = serves_signin) -> int:
    env: Dict[str, str] = os.environ if environ is None else environ  # type: ignore[assignment]
    try:
        args = parser().parse_args(argv)
    except Usage as e:
        stop = so.Stop(clean(e), "the command corrected", so.WHO_YOU, f"{AGAIN} --help")
        as_json = "--json" in (sys.argv[1:] if argv is None else argv)
        so.emit_stop(stop, "signup", as_json, None if as_json else sys.stderr)
        return 2
    out = Output()
    out.args = args
    try:
        check_args(args)
        app, api, mcp_url = resolve_env(env, app_probe)
        if args.teardown is None:
            check_agent_settings(Env(app, api, mcp_url), agent_settings_files(env))
        out.tested = args.test_run is not None
        so.emit_notice()  # on stderr, so --json output stays one object and an agent still sees it
        out.say(f"info  Mezmo web app {app}, API {api}")
        prompt = prompt or Prompt(env)  # type: ignore[arg-type]
        email = resolve_email(args, prompt)
        s = Session(app)
        run = args.test_run or utc_run()
        if args.teardown is not None:
            password = out.keep(prompt.ask(f"Owner password for {email}: ", secret=True)) or ""
            teardown(s, email, password, args.teardown, run, args.keep_account, out, args.key_restored)
            result = {"ok": True, "command": "signup --teardown", "account": args.teardown, "run": run,
                      "nextStep": None, "userMessage": f"Removed what test run {run} made."}
        else:
            # A test run never replaces a key Claude Code already holds: decided before anything is made, so
            # the agent's record says whether its key went into the plugin.
            if args.test_run is not None and not args.replace_key:
                out.wires = saved_key_state() is False
            elif not args.replace_key:
                refuse_held_key(out)
            made = account_and_key(s, args, email, run, prompt, env, out)
            if out.wires:
                result = wire_and_report(made, run, app, api, mcp_url, runner, out)
            else:
                result = kept_report(made, run, app, api, mcp_url)
    except Stop as e:
        retry = out.again() if e.stop.next_step == AGAIN else e.stop.next_step
        so.emit_stop(e.stop._replace(failed=out.mask(e.stop.failed), next_step=retry), "signup", args.json)
        return 1
    except KeyboardInterrupt:
        so.emit_stop(so.Stop("interrupted", "signup run again: it signs in and finishes what is left, a sign-up "
                             "or the agent, so no second trial is made", so.WHO_YOU,
                             out.again()), "signup", args.json)
        return 130
    if args.json:
        print(json.dumps(result), flush=True)
    else:
        print(f"ok    {result['userMessage']}", flush=True)
        # A message that names the next step is no use without it: print it as a stop prints its own.
        next_step = so.whole_command(result.get("nextStep"), line=True)
        if next_step:
            print(f"next  {next_step}", flush=True)
    return 0


def refuse_held_key(out: Output) -> None:
    """A real sign-up saves its key in the plugin: while Claude Code holds a key, or that cannot be
    checked, it stops before anything is made. No script can read a saved key back, a sensitive
    plugin option included, so only the person's --replace-key lets the run save over it."""
    held = saved_key_state()
    if held is False:
        return
    what = "already holds a Mezmo key" if held else "may hold a Mezmo key (governance_config status could not tell)"
    raise Stop(f"Claude Code {what}; this sign-up would save its own key over it, and the plugin cannot give "
               "the old key back; nothing was made", "your yes to replace that key, or a copy of it kept "
               "first", so.WHO_YOU, out.again(replace_key=True))


def wire_and_report(made: Made, run: str, app: str, api: str, mcp_url: Optional[str],
                    runner: Callable[[List[str]], int], out: Output) -> dict:
    out.say(f"wait  saving the key in the Claude Code plugin's options (the Governance check off: "
            f"agent {made.agent} has no policy yet)")
    wire(made, api, mcp_url, runner, out)
    return {
        "ok": True, "command": "signup", "account": made.account, "serviceAccount": made.service_account,
        "agent": made.agent, "tag": so.run_tag(run), "api": api, "app": app,
        "nextStep": "/reload-plugins in Claude Code, or a new session",
        "userMessage": (f"Mezmo account {made.account} is ready, with agent {so.run_tag(run)} and its own "
                        "readonly key saved in the plugin. Run /reload-plugins. The Governance check stays "
                        "off until you publish and assign a policy to the agent."),
    }


def kept_report(made: Made, run: str, app: str, api: str, mcp_url: Optional[str]) -> dict:
    """A test run over a key Claude Code already holds: the run's key stays in its private file."""
    return {
        "ok": True, "command": "signup", "account": made.account, "serviceAccount": made.service_account,
        "agent": made.agent, "tag": so.run_tag(run), "api": api, "app": app, "keyFile": str(made.key_file),
        "nextStep": recovery_line(wire_command(made.key_file, api, mcp_url), made.key_file),
        "userMessage": (f"Mezmo account {made.account} has agent {so.run_tag(run)} and its key, but Claude Code "
                        "already holds a key (or that could not be checked), so this test run did not replace it. "
                        f"This run's key waits in {made.key_file}; the next step saves it instead. The run's "
                        "teardown deletes the key once the plugin holds a key other than this run's, but not "
                        "its file, which it has no record of: after that teardown, remove the file with "
                        f"rm -r {shlex.quote(str(made.key_file.parent))}"),
    }


def account_and_key(s: Session, args: argparse.Namespace, email: str, run: str, prompt: Prompt,
                    environ: Mapping[str, str], out: Output) -> Made:
    """A new trial, or, for an address that has one, this run's key in the existing account."""
    if args.account is None:
        password = out.keep(prompt.ask(f"Password for {email} (new, or your current one): ", secret=True)) or ""
        if not password or password != prompt.ask("Again: ", secret=True):
            raise Stop("the passwords are empty or differ; nothing was sent", "the same password twice", so.WHO_YOU,
                       AGAIN)
        made = new_account(s, email, password, run, prompt, environ, out)
        if made is not None:
            return made
        out.say(f"info  {email} already has an account: signing in to add this run's agent")
    else:
        password = out.keep(prompt.ask(f"Password for {email}: ", secret=True)) or ""
    return existing_account(s, email, password, args.account, run, prompt, environ, out)


if __name__ == "__main__":
    sys.exit(main())
