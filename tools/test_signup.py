"""mezmo-governance signup against a stand-in for the Mezmo web app and API on loopback; never Mezmo itself."""

from __future__ import annotations

import calendar
import contextlib
import http.client
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import signup  # noqa: E402
from test_setup_output import command_problem  # noqa: E402

KEY = "pat_key-canary-4f1e9a7c"
ACCOUNT_KEY = "acct-key-canary-77c1"
PASSWORD = "pw-canary-0b3d"
CODE = "735102"
NEW_ACCT = "0123456789"
OLD_ACCT = "abcdef0123"
USER_ID = "user0001"
EMAIL = "operator@example.test"


class FakeApp:
    """The web app routes signup uses, and the ledger route a personal access token reaches."""

    def __init__(self) -> None:
        self.users = {}  # email -> (password, account)
        self.calls = []
        self.tokens = {NEW_ACCT: [], OLD_ACCT: []}
        self.next_id = 0
        self.signin_status = 200
        self.current = None  # the address the session signed in as
        self.org_status = 200
        self.activate_status = 200
        self.signup_reply = None  # (status, body) the sign-up route answers instead
        self.mint_reply = None  # (status, body, made) the token create answers instead
        self.mint_403 = 0  # token creates answered 403 before the first 201
        self.token_delete_status = 204
        self.ledger_403 = 0  # ledger checks answered 403 before the first 202
        self.ledger_reply = None  # (status, body) every ledger check answers instead
        self.locations = {}  # (method, path) -> the Location a 302, or (status, Location), answers instead
        self.verify_status = None  # a status the code check answers, its error echoing the code
        self.verify_pad = 0  # characters before the echoed code
        self.short = {}  # (method, path) -> a status whose body the connection cuts short

    def oid(self) -> str:
        self.next_id += 1
        return f"{self.next_id:024x}"

    def live_tokens(self) -> list:
        return [t for acct in self.tokens.values() for t in acct]

    def handle(self, h: BaseHTTPRequestHandler, method: str) -> None:
        url = urlsplit(h.path)
        raw = h.rfile.read(int(h.headers.get("Content-Length") or 0))
        self.calls.append((method, url.path, {k.lower(): v for k, v in h.headers.items()}, raw.decode()))
        signed = "sid=" in (h.headers.get("Cookie") or "")
        acct = h.headers.get("x-account-context")
        auth = h.headers.get("Authorization") or ""

        def send(status: int, body: object = None, headers: dict | None = None, html: str | None = None) -> None:
            data = (html if html is not None else json.dumps(body if body is not None else {})).encode()
            h.send_response(status)
            for k, v in (headers or {}).items():
                h.send_header(k, v)
            h.send_header("Content-Length", str(len(data)))
            h.end_headers()
            h.wfile.write(data)

        page = '<html><head><meta name="csrf-token" content="tok"></head></html>'
        if (method, url.path) in self.locations:
            where = self.locations[(method, url.path)]
            status, where = where if isinstance(where, tuple) else (302, where)
            return send(status, headers={"Location": where})
        if (method, url.path) in self.short:
            h.send_response(self.short[(method, url.path)])
            h.send_header("Content-Length", "100")
            h.end_headers()
            h.wfile.write(b'{"error": "cut')
            h.close_connection = True
            return None
        # The API, reached with the token itself.
        if auth:
            live = auth == f"Token {KEY}" and any(t["key"] == KEY for t in self.live_tokens())
            if method == "POST" and url.path == "/v1/audit/events":
                if self.ledger_reply is not None:
                    return send(*self.ledger_reply)
                if self.ledger_403 > 0 or not live:
                    self.ledger_403 -= 1
                    return send(403, {"error": "Insufficient Permissions", "code": "EACCESS"})
                return send(202, {"accepted": len(json.loads(raw))})
            return send(404, {"error": "no route"})
        if method == "GET" and url.path == "/account/signin":
            return send(self.signin_status, html=page)
        if method == "POST" and url.path == "/ext/account-signup/log-analysis":
            if self.signup_reply is not None:
                return send(*self.signup_reply)
            d = json.loads(raw)
            if d["email"] in self.users:
                return send(400, {"error": "You already have an account"})
            self.users[d["email"]] = (d["password"], None)
            return send(200, {"user": d["email"].lower()})
        if method == "POST" and url.path == "/auth/localsignin/account":
            form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
            user = self.users.get(form["email"])
            if not user or user[0] != form["password"] or form.get("_csrf") != "tok":
                return send(302, headers={"Location": "/account/signin"})
            self.current = form["email"]
            landed = f"/{user[1]}/logs" if user[1] else "/"
            return send(302, headers={"Location": landed, "Set-Cookie": "sid=s1; Path=/"})
        if method == "GET" and url.path == "/" and signed:
            email = self.current
            if self.users[email][1]:
                return send(302, headers={"Location": f"/{self.users[email][1]}/logs"})
            return send(200, html=page)
        if method == "GET" and url.path.endswith("/logs") and signed:
            return send(200, html=page)
        if not signed:
            return send(401, {"error": "not signed in"})
        if method == "GET" and url.path.startswith("/account/verify-email/"):
            if self.verify_status is not None:
                given = url.path.rsplit("/", 1)[1]
                return send(self.verify_status, {"error": "x" * self.verify_pad + f"code {given} is not valid"})
            ok = url.path.rsplit("/", 1)[1] == CODE
            return send(200 if ok else 400, {"verified": True} if ok else {"error": "bad code"})
        if method == "PUT" and url.path == "/account/org/create":
            if self.org_status != 200:
                return send(self.org_status, {"error": "try later"})
            self.users[self.current] = (self.users[self.current][0], NEW_ACCT)
            return send(200, {"account": NEW_ACCT, "key": ACCOUNT_KEY})
        if method == "PUT" and url.path == f"/account/org/activate/{NEW_ACCT}":
            if self.activate_status != 200:
                return send(self.activate_status, {"error": "try later"})
            return send(200, {"success": True})
        if acct not in self.tokens:
            return send(403, {"error": "no account context"})
        if method == "POST" and url.path == "/v3/auth/token":
            d = json.loads(raw)
            if self.mint_403 > 0:
                self.mint_403 -= 1
                return send(403, {"error": "Insufficient Permissions"})
            tid = self.oid()
            if self.mint_reply is not None and not self.mint_reply[2]:
                return send(*self.mint_reply[:2])
            self.tokens[acct].append({"token_id": tid, "key": KEY, "body": d})
            if self.mint_reply is not None:
                return send(*self.mint_reply[:2])
            return send(201, {"data": {"token_id": tid, "access_key": KEY, "user_id": USER_ID, "name": d["name"],
                                       "expire_at": d["expire_at"], "type": "access"}, "meta": {"pk": "token_id"}})
        if method == "DELETE" and url.path.startswith("/v3/auth/token/"):
            if self.token_delete_status not in (200, 204):
                return send(self.token_delete_status, {"error": "try later"})
            tid = url.path.rsplit("/", 1)[1]
            self.tokens[acct] = [t for t in self.tokens[acct] if t["token_id"] != tid]
            return send(self.token_delete_status)
        return send(404, {"error": "no route"})


class Prompt(signup.Prompt):
    def __init__(self, answers: dict) -> None:
        self.password = None
        self.answers, self.asked = answers, []

    def ask(self, text: str, secret: bool = False) -> str:
        self.asked.append(text)
        for start, value in self.answers.items():
            if text.startswith(start):
                return value
        raise signup.Stop(f"no answer to {text}", "an answer")


def again(*words: str) -> str:
    """signup again with WORDS, the options as the person gave them."""
    return " ".join([signup.AGAIN, *words])


class SignupCase(unittest.TestCase):
    def setUp(self) -> None:
        self.app = FakeApp()
        app = self.app

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a) -> None:
                pass

            def do_GET(self) -> None:
                app.handle(self, "GET")

            def do_POST(self) -> None:
                app.handle(self, "POST")

            def do_PUT(self) -> None:
                app.handle(self, "PUT")

            def do_DELETE(self) -> None:
                app.handle(self, "DELETE")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.mcp = self.origin + "/mcp"
        self.env = {"MEZMO_APP_URL": self.origin}
        self.prompt = Prompt({"Password": PASSWORD, "Again": PASSWORD, "6-digit": CODE})
        self.slept = []
        sleep = mock.patch.object(signup.time, "sleep", side_effect=self.slept.append)
        sleep.start()
        self.addCleanup(sleep.stop)
        # Only Claude Code is installed, unless a test says so: no test runs this machine's Codex setup.
        self.installed = {"claude-code"}
        self.real_detected = signup.detected
        detect = mock.patch.object(signup, "detected", side_effect=lambda agent: agent in self.installed)
        detect.start()
        self.addCleanup(detect.stop)
        # What this machine already holds: no key unless a test says so.
        self.held = {}
        # What the save path was handed, and what it does: None saves, an exception fails.
        self.saved = []
        self.save_error = None

    def save(self, kind: str, key: str, url: str) -> None:
        if self.save_error is not None:
            raise self.save_error
        self.saved.append((kind, key, url))

    def signup(self, *args: str, env: dict | None = None, url: str | None = None, **kwargs) -> tuple:
        out, err = io.StringIO(), io.StringIO()
        default = url or self.mcp
        options = {"environ": dict(env if env is not None else self.env), "prompt": self.prompt,
                   "app_probe": lambda _: False, "url_source": lambda given: given or default,
                   "held": lambda kind, host: self.held.get(kind, False), "save": self.save,
                   "trusted": lambda url: url.startswith(self.origin) or signup.mezmo_host(url)}
        options.update(kwargs)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = signup.main(["--json", *args], **options)
        shown = out.getvalue() + err.getvalue()
        # Never a token, password, mail code, the account's own key or the person's address.
        for secret in (KEY, ACCOUNT_KEY, PASSWORD, CODE, EMAIL, "operator+"):
            self.assertNotIn(secret, shown)
        result = json.loads(out.getvalue())
        for agent in result.get("agents", []):
            if agent.get("nextStep") is not None:
                self.assertIsNone(command_problem(agent["nextStep"], anywhere=True), agent["nextStep"])
        if result.get("nextStep") not in (None, *signup.RESTARTS.values()):
            self.assertIsNone(command_problem(result["nextStep"], anywhere=True), result["nextStep"])
        return code, result, err.getvalue()

    def calls(self, method: str, path: str) -> list:
        return [c for c in self.app.calls if (c[0], c[1]) == (method, path)]


class NewTrialTests(SignupCase):
    def test_a_new_address_gets_a_trial_and_a_minted_token_saved_with_no_paste(self) -> None:
        code, result, err = self.signup("--email", EMAIL, "--test-run", "run1")
        self.assertEqual(code, 0, err)
        self.assertEqual((result["ok"], result["account"], result["token"]), (True, NEW_ACCT, "mezmo-setup-run1"))
        self.assertEqual(result["nextStep"], signup.RELOAD)
        self.assertIn("operator+run1@example.test", self.app.users)
        token, = self.app.tokens[NEW_ACCT]
        self.assertEqual(token["body"]["name"], "mezmo-setup-run1")
        # The key goes straight to the save path, for the MCP URL setup saves keys for.
        self.assertEqual(self.saved, [("pat", KEY, self.mcp)])
        # No service account and no agent: the ledger and MCP need only the token.
        paths = [path for _, path, _, _ in self.app.calls]
        self.assertNotIn("/v3/auth/service-account", paths)
        self.assertNotIn("/v3/governance/agent", paths)
        # The ledger took the token with its own key before the save.
        check, = self.calls("POST", "/v1/audit/events")
        self.assertEqual((check[2]["authorization"], check[3]), (f"Token {KEY}", "[]"))

    def test_the_token_expires_in_thirty_days_in_the_form_mezmo_takes(self) -> None:
        before = time.time()
        code, _, err = self.signup("--email", EMAIL)
        self.assertEqual(code, 0, err)
        stamp = self.app.tokens[NEW_ACCT][0]["body"]["expire_at"]
        self.assertRegex(stamp, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        days = (calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")) - before) / 86400
        # Mezmo refuses an expiry under one day.
        self.assertGreater(days, 29.9)
        self.assertLess(days, 30.1)

    def test_a_new_token_refused_for_its_first_seconds_is_waited_out(self) -> None:
        self.app.ledger_403 = 3
        code, _result, err = self.signup("--email", EMAIL)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.slept, [1, 2, 4])
        self.assertEqual(len(self.calls("POST", "/v1/audit/events")), 4)
        self.assertEqual(self.saved, [("pat", KEY, self.mcp)])
        self.assertIn("not accepted yet (HTTP 403)", err)

    def test_a_token_still_refused_after_the_wait_is_deleted_and_nothing_is_saved(self) -> None:
        self.app.ledger_403 = 99
        code, stop, _err = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertEqual(self.slept, list(signup.TOKEN_WAITS))
        self.assertEqual(sum(self.slept), 15)
        self.assertIn(f"after {signup.TOKEN_WAIT_S} s (HTTP 403)", stop["failed"])
        self.assertIn("was deleted, so nothing is saved", stop["failed"])
        self.assertEqual((self.saved, self.app.live_tokens()), ([], []))
        # The retry signs in to the account the run made: no second trial.
        self.assertEqual(stop["nextStep"], again("--account", NEW_ACCT))

    def test_a_refusal_other_than_403_stops_at_once_and_deletes_the_token(self) -> None:
        self.app.ledger_reply = (401, {"error": "unauthorized"})
        code, stop, _ = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertEqual(self.slept, [])
        self.assertIn("the ledger refused the new token", stop["failed"])
        self.assertEqual((self.saved, self.app.live_tokens()), ([], []))

    def test_a_failed_save_keeps_the_token_and_names_it_as_maybe_saved(self) -> None:
        # Once the save path runs, the key store may hold the token: deleting it would leave a dead saved key.
        for error in (signup.setup.SetupError("Nothing was saved."), OSError("store locked"), KeyboardInterrupt(),
                      http.client.IncompleteRead(b"x"), RuntimeError("bug")):
            with self.subTest(error=type(error).__name__):
                self.app.users.clear()
                self.app.calls.clear()
                self.app.tokens[NEW_ACCT] = []
                self.save_error = error
                code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
                self.assertEqual(code, 1)
                token, = self.app.tokens[NEW_ACCT]
                self.assertEqual(self.calls("DELETE", "/v3/auth/token/" + token["token_id"]), [])
                self.assertIn(f"token mezmo-setup-run1 ({token['token_id']}) may be saved here", stop["failed"])
                self.assertIn(f"mezmo_setup.py status --mcp-url {self.mcp}", stop["nextStep"])

    def test_a_crash_while_checking_the_token_deletes_it(self) -> None:
        for error in (http.client.IncompleteRead(b"x"), http.client.BadStatusLine("x"), RuntimeError("bug")):
            with self.subTest(error=type(error).__name__):
                self.app.users.clear()

                def check(key, base, error=error):
                    raise error

                code, stop, _ = self.signup("--email", EMAIL, check=check)
                self.assertEqual(code, 1)
                self.assertIn(type(error).__name__, stop["failed"])
                self.assertIn("was deleted, so nothing is saved", stop["failed"])
                self.assertEqual((self.saved, self.app.live_tokens()), ([], []))

    def test_a_token_that_cannot_be_deleted_is_named_for_the_web_app(self) -> None:
        self.app.ledger_403 = 99
        self.app.token_delete_status = 500
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
        self.assertEqual(code, 1)
        tid = self.app.tokens[NEW_ACCT][0]["token_id"]
        self.assertIn(f"token mezmo-setup-run1 ({tid}) is unsaved and could not be deleted", stop["failed"])
        self.assertIn("User Preferences > Access Tokens", stop["failed"])

    def test_an_address_with_an_account_signs_in_and_mints_the_token_there(self) -> None:
        self.app.users[EMAIL] = (PASSWORD, OLD_ACCT)
        code, result, err = self.signup("--email", EMAIL)
        self.assertEqual(code, 0, err)
        self.assertEqual(result["account"], OLD_ACCT)
        self.assertEqual(self.calls("PUT", "/account/org/create"), [])
        self.assertEqual(len(self.app.tokens[OLD_ACCT]), 1)
        mint, = self.calls("POST", "/v3/auth/token")
        self.assertEqual(mint[2]["x-account-context"], OLD_ACCT)

    def test_a_403_on_the_mint_in_an_existing_account_is_a_denial_not_a_delay(self) -> None:
        # Only a trial the run just activated has an owner whose rights lag: elsewhere 403 is a refusal.
        self.app.users[EMAIL] = (PASSWORD, OLD_ACCT)
        self.app.mint_403 = 99
        code, stop, err = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.calls("POST", "/v3/auth/token")), 1, err)
        self.assertIn("personal access token: HTTP 403", stop["failed"])
        self.assertEqual(stop["who"], signup.so.WHO_ADMIN)
        # A new trial waits out the lag.
        self.app.calls.clear()
        self.app.mint_403 = 2
        self.prompt.answers["Sign-in found"] = "y"
        code, _result, err = self.signup("--email", "new@example.test")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.calls("POST", "/v3/auth/token")), 3)
        self.assertIn("lag activate", err)

    def test_a_lost_mint_answer_says_the_token_may_exist(self) -> None:
        self.app.mint_reply = (502, {"error": "bad gateway"}, True)
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertIn("token mezmo-setup-run1 may exist all the same", stop["failed"])
        self.assertEqual(self.saved, [])

    def test_a_mint_answer_without_its_key_deletes_the_token(self) -> None:
        self.app.mint_reply = (201, {"data": {"token_id": "t" * 24}}, True)
        self.app.tokens[NEW_ACCT] = []
        code, stop, _ = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertIn("lacks a usable data.access_key", stop["failed"])
        self.assertEqual(len(self.calls("DELETE", "/v3/auth/token/" + "t" * 24)), 1)
        self.assertEqual(self.saved, [])

    def test_a_mint_answer_with_a_key_but_no_token_id_says_where_to_revoke_it(self) -> None:
        self.app.mint_reply = (201, {"data": {"access_key": KEY}}, True)
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertIn("lacks a usable data.token_id", stop["failed"])
        self.assertIn("token mezmo-setup-run1 exists and works", stop["failed"])
        self.assertIn("User Preferences > Access Tokens", stop["failed"])
        self.assertEqual(self.saved, [])

    def test_a_mint_answer_whose_key_is_not_a_string_deletes_the_token(self) -> None:
        for bad in (12345, ["k"], {"k": 1}, True):
            with self.subTest(bad=bad):
                self.app.users.clear()
                self.app.tokens[NEW_ACCT] = []
                self.app.mint_reply = (201, {"data": {"token_id": "t" * 24, "access_key": bad}}, True)
                code, stop, _ = self.signup("--email", EMAIL)
                self.assertEqual(code, 1)
                self.assertIn("lacks a usable data.access_key", stop["failed"])
                self.assertEqual(len(self.calls("DELETE", "/v3/auth/token/" + "t" * 24)), 1)
                self.app.calls.clear()

    def test_an_outage_that_names_an_existing_account_is_a_stop_not_a_sign_in(self) -> None:
        # Only a refusal says the address has an account: a 5xx is an outage, whatever its text says.
        self.app.users[EMAIL] = (PASSWORD, OLD_ACCT)
        for status in (500, 502, 503, 429, 408):
            with self.subTest(status=status):
                self.app.calls.clear()
                self.app.signup_reply = (status, {"error": "could not check if you already have an account"})
                code, stop, _ = self.signup("--email", EMAIL)
                self.assertEqual(code, 1)
                self.assertIn(f"sign up: HTTP {status}", stop["failed"])
                self.assertEqual(self.calls("POST", "/auth/localsignin/account"), [])
        self.app.signup_reply = (409, {"error": "You already have an account"})
        code, result, err = self.signup("--email", EMAIL)
        self.assertEqual((code, result.get("account")), (0, OLD_ACCT), err)

    def test_a_refusal_that_only_mentions_an_existing_account_is_a_stop(self) -> None:
        self.app.users[EMAIL] = (PASSWORD, OLD_ACCT)
        for text in ("could not check if you already have an account", "Do you already have an account? Try later"):
            with self.subTest(text=text):
                self.app.calls.clear()
                self.app.signup_reply = (400, {"error": text})
                code, stop, _ = self.signup("--email", EMAIL)
                self.assertEqual(code, 1)
                self.assertIn("sign up: HTTP 400", stop["failed"])
                self.assertEqual(self.calls("POST", "/auth/localsignin/account"), [])
        self.app.signup_reply = (400, {"message": "You already have an account."})
        code, result, err = self.signup("--email", EMAIL)
        self.assertEqual((code, result.get("account")), (0, OLD_ACCT), err)

    def test_json_mode_shows_the_trust_notice_before_anything_is_sent(self) -> None:
        code, result, err = self.signup("--email", EMAIL)
        self.assertEqual((code, result.get("account")), (0, NEW_ACCT), err)
        self.assertIn(signup.so.NOTICE, err)
        self.assertLess(err.index(signup.so.NOTICE), err.index("ok    user signed up"))

    def test_a_mail_helper_that_prints_bytes_not_utf8_falls_back_to_the_prompt(self) -> None:
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        helper = folder / "mail.py"
        helper.write_text("import sys\nsys.stdout.buffer.write(b'\\xff\\xfe 735102\\n')\n")
        env = {**self.env, signup.CODE_CMD_ENV: f"{shlex.quote(sys.executable)} {shlex.quote(str(helper))}"}
        code, result, err = self.signup("--email", EMAIL, env=env)
        self.assertEqual((code, result.get("account")), (0, NEW_ACCT), err)
        self.assertIn("gave no 6-digit code", err)
        self.assertTrue(any(text.startswith("6-digit") for text in self.prompt.asked))

    def test_two_passwords_that_differ_send_nothing(self) -> None:
        self.prompt.answers["Again"] = "other"
        code, stop, _ = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertIn("nothing was sent", stop["failed"])
        self.assertEqual(self.app.calls, [])

    def test_a_wrong_code_three_times_stops_with_what_to_do(self) -> None:
        self.prompt.answers["6-digit"] = "000000"
        code, stop, _ = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertIn("no valid code in 3 tries", stop["failed"])
        self.assertEqual(again(), stop["nextStep"])


class RealSaveTests(SignupCase):
    """The token reaches /mezmo:setup's own save path, which keeps it in the key store it records."""

    def test_the_real_save_path_keeps_the_token_in_the_store_and_no_file_is_left(self) -> None:
        home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home)
        (home / ".mezmo").mkdir(mode=0o700)
        (home / ".mezmo" / "config.json").write_text(json.dumps({"key_store": "file"}))
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            code, _result, err = self.signup("--email", EMAIL, save=signup.save_key)
        self.assertEqual(code, 0, err)
        host = urlsplit(self.origin).netloc
        saved = home / ".mezmo" / "keys" / f"{host.replace(':', '_')}.pat"
        self.assertEqual(saved.read_text().strip(), KEY)
        self.assertEqual(saved.stat().st_mode & 0o077, 0)
        config = json.loads((home / ".mezmo" / "config.json").read_text())
        self.assertEqual(config["key_store"], "file")
        self.assertIn("accepted the personal access token", err)
        # Not even setup's first-and-last-four form of the key.
        self.assertNotIn(signup.mc.mask(KEY), err)
        self.assertNotIn(KEY[-4:], err)
        # The token goes to the store in this process: signup makes no file for it.
        self.assertFalse(hasattr(signup, "tempfile"))


class SaveCheckTests(SignupCase):
    """/mezmo:setup's save path checks the token again before it writes: a refusal there is that stage."""

    def real_save(self, second: tuple) -> tuple:
        """signup with the real save path, whose own ledger check gets SECOND after signup's check passes."""
        home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home)
        (home / ".mezmo").mkdir(mode=0o700)
        (home / ".mezmo" / "config.json").write_text(json.dumps({"key_store": "file"}))
        answers = iter([(202, {"accepted": 0}), second])
        real = self.app.handle

        def handle(h, method):
            if h.path == "/v1/audit/events":
                h.rfile.read(int(h.headers.get("Content-Length") or 0))
                status, body = next(answers)
                data = (body if isinstance(body, str) else json.dumps(body)).encode()
                h.send_response(status)
                h.send_header("Content-Length", str(len(data)))
                h.end_headers()
                h.wfile.write(data)
                return None
            return real(h, method)

        self.app.handle = handle
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            code, stop, err = self.signup("--email", EMAIL, save=signup.save_key)
        return code, stop, err, home

    def assert_refused_and_deleted(self, code: int, stop: dict, home: Path) -> None:
        self.assertEqual(code, 1)
        self.assertIn("the save path's own check refused the token", stop["failed"])
        self.assertIn("was deleted, so nothing is saved", stop["failed"])
        self.assertEqual(self.app.live_tokens(), [])
        self.assertFalse((home / ".mezmo" / "keys").exists())

    def test_a_refusal_by_the_save_paths_own_check_is_named_and_the_token_deleted(self) -> None:
        code, stop, _err, home = self.real_save((401, {"error": "unauthorized"}))
        self.assert_refused_and_deleted(code, stop, home)

    def test_a_refusal_of_several_lines_is_still_the_check_stage(self) -> None:
        code, stop, _err, home = self.real_save((500, "upstream failed\nretry later\n\ntrace id 7"))
        self.assert_refused_and_deleted(code, stop, home)

    def test_a_save_check_reply_that_echoes_the_token_at_the_cut_shows_none_of_it(self) -> None:
        for pad in (160, 167, 175, 185):
            with self.subTest(pad=pad):
                code, stop, err, home = self.real_save((500, {"error": "x" * pad + KEY}))
                self.assertNotIn(KEY[:6], json.dumps(stop) + err)
                self.assert_refused_and_deleted(code, stop, home)


class GovernanceTests(SignupCase):
    """Signup makes no service key, agent or policy: Governance stays a separate step (operator ruling, sd:12507)."""

    def test_signup_offers_no_governance_option_and_registers_nothing(self) -> None:
        code, result, err = self.signup("--email", EMAIL)
        self.assertEqual(code, 0, err)
        self.assertNotIn("agent", result)
        self.assertEqual([k for k, _, _ in self.saved], ["pat"])
        self.assertEqual(self.calls("POST", "/v3/governance/agent"), [])
        self.assertNotIn("--governance", signup.parser().format_help())
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = signup.main(["--json", "--email", EMAIL, "--governance"], environ={}, prompt=Prompt({}))
        self.assertEqual(code, 2, err.getvalue())
        self.assertIn("--governance", json.loads(out.getvalue())["failed"])

    def test_the_end_offers_governance_as_a_later_step_and_says_why_it_needs_a_service_key(self) -> None:
        code, result, err = self.signup("--email", EMAIL)
        self.assertEqual(code, 0, err)
        message = result["userMessage"]
        for words in ("Governance is optional", "can't register an agent with a personal access token yet",
                      "no default policy", "create a service account and its token under Organization > API Keys",
                      "register an agent in Governance bound to that service account, and assign it a policy",
                      "then run /mezmo:setup governance",
                      "This step goes away once Governance takes the personal access token"):
            self.assertIn(words, message)
        # Text mode shows it too.
        out = io.StringIO()
        self.app.users.clear()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            signup.main(["--email", EMAIL], environ=dict(self.env), prompt=self.prompt, app_probe=lambda _: False,
                        url_source=lambda given: self.mcp, held=lambda kind, host: False, save=self.save,
                        trusted=lambda url: url.startswith(self.origin))
        self.assertIn("Governance is optional", out.getvalue())


class HeldKeyTests(SignupCase):
    def test_a_saved_key_stops_before_anything_is_sent(self) -> None:
        for state in (True, "the file store couldn't be read: x"):  # a key is saved, or the store cannot tell
            with self.subTest(state=state):
                self.held = {"pat": state}
                code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
                self.assertEqual(code, 1)
                self.assertIn("nothing was made", stop["failed"])
                self.assertEqual(stop["nextStep"], again("--test-run", "run1", "--replace-key"))
                self.assertEqual((self.app.calls, self.prompt.asked), ([], []))

    def home(self, config: str) -> Path:
        home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home)
        (home / ".mezmo").mkdir(mode=0o700)
        (home / ".mezmo" / "config.json").write_text(config)
        patch = mock.patch.dict(os.environ, {"HOME": str(home)})
        patch.start()
        self.addCleanup(patch.stop)
        return home

    def test_a_store_that_cannot_be_read_is_refused_as_a_held_key_is(self) -> None:
        # mezmo_settings reads an unreadable store or config as "no key": signup must not save over it.
        host = urlsplit(self.origin).netloc
        for name, config, broken in (("config", "{not json", None),
                                     ("key file", json.dumps({"key_store": "file"}), f"{host.replace(':', '_')}.pat")):
            with self.subTest(name=name):
                home = self.home(config)
                if broken:
                    (home / ".mezmo" / "keys").mkdir(mode=0o700)
                    (home / ".mezmo" / "keys" / broken).mkdir()
                code, stop, _ = self.signup("--email", EMAIL, held=signup.held_key)
                self.assertEqual(code, 1)
                self.assertIn("may hold a personal access token", stop["failed"])
                self.assertRegex(stop["failed"], "can't be read|couldn't be read")
                self.assertEqual(stop["nextStep"], again("--replace-key"))
                self.assertEqual((self.app.calls, self.prompt.asked), ([], []))

    @staticmethod
    def store_answers(answer: subprocess.CompletedProcess) -> mock.Mock:
        """subprocess.run that answers the key store commands with ANSWER and runs anything else."""
        real = subprocess.run

        def run(args, *a, **k):
            return answer if Path(args[0]).name in ("security", "secret-tool") else real(args, *a, **k)

        return mock.Mock(side_effect=run)

    def test_a_key_store_command_that_fails_is_refused_and_nothing_is_saved(self) -> None:
        # A locked macOS keychain, and a secret-tool that cannot reach a keyring: never read as "no key".
        for store, code, stderr in (("keychain", 51, ("security: SecKeychainSearchCopyNext: User interaction is "
                                                        "not allowed.")),
                                    ("secret-tool", 1, "secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY"),
                                    ("secret-tool", 1, "secret-tool: Cannot get secret of a locked object")):
            with self.subTest(store=store, stderr=stderr):
                self.home(json.dumps({"key_store": store}))
                run = self.store_answers(subprocess.CompletedProcess([], code, "", stderr))
                with mock.patch.object(signup.ms.subprocess, "run", run):
                    code_, stop, _ = self.signup("--email", EMAIL, held=signup.held_key)
                self.assertTrue(run.called)
                self.assertEqual(code_, 1)
                self.assertIn("may hold a personal access token", stop["failed"])
                self.assertEqual((self.saved, self.app.calls, self.prompt.asked), ([], [], []))

    def test_a_secret_tool_that_finds_nothing_is_no_key(self) -> None:
        self.home(json.dumps({"key_store": "secret-tool"}))
        not_found = self.store_answers(subprocess.CompletedProcess([], 1, "", ""))
        with mock.patch.object(signup.ms.subprocess, "run", not_found):
            code, _, err = self.signup("--email", EMAIL, held=signup.held_key)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.saved, [("pat", KEY, self.mcp)])

    def test_a_readable_store_with_no_key_lets_signup_go_on(self) -> None:
        self.home(json.dumps({"key_store": "file"}))
        code, _, err = self.signup("--email", EMAIL, held=signup.held_key)
        self.assertEqual(code, 0, err)

    def test_a_key_saved_while_signup_waits_survives_and_signup_stops(self) -> None:
        # Another session saves a token while signup waits on the person: the real held-key check and
        # the real save path, with the file store.
        home = self.home(json.dumps({"key_store": "file"}))
        host = urlsplit(self.origin).netloc
        theirs = "theirs-" + "k" * 40
        asked = self.prompt.ask

        def ask(text: str, secret: bool = False) -> str:
            if text.startswith("Password"):
                keys = home / ".mezmo" / "keys"
                keys.mkdir(mode=0o700, exist_ok=True)
                path = keys / f"{host.replace(':', '_')}.pat"
                path.write_text(theirs + "\n")
                path.chmod(0o600)
            return asked(text, secret)

        self.prompt.ask = ask
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1", held=signup.held_key,
                                    save=signup.save_key)
        self.assertEqual(code, 1)
        self.assertEqual((home / ".mezmo" / "keys" / f"{host.replace(':', '_')}.pat").read_text().strip(), theirs)
        self.assertIn("already holds a personal access token", stop["failed"])
        self.assertEqual(len(self.calls("POST", "/v3/auth/token")), 1)
        self.assertIn("token mezmo-setup-run1", stop["failed"])
        self.assertEqual(self.app.live_tokens(), [])
        self.assertEqual(stop["nextStep"], again("--account", NEW_ACCT, "--test-run", "run1", "--replace-key"))

    def test_a_held_governance_key_does_not_stop_signup(self) -> None:
        self.held = {"governance": True}
        code, _, err = self.signup("--email", EMAIL)
        self.assertEqual(code, 0, err)

    def test_replace_key_saves_over_a_held_key(self) -> None:
        self.held = {"pat": True}
        code, _, err = self.signup("--email", EMAIL, "--replace-key")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.saved, [("pat", KEY, self.mcp)])


class ProductionTests(SignupCase):
    def test_production_is_refused_before_any_question_or_call(self) -> None:
        code, stop, _ = self.signup("--email", EMAIL, url="https://mcp.mezmo.com/mcp", env={})
        self.assertEqual(code, 1)
        self.assertIn("signup is a dev and preview path", stop["failed"])
        self.assertIn("--allow-prod", stop["needs"])
        self.assertEqual((self.app.calls, self.prompt.asked), ([], []))

    def test_production_with_its_port_written_out_is_still_production(self) -> None:
        for url in ("https://mcp.mezmo.com:443/mcp", "https://MCP.Mezmo.com/mcp"):
            with self.subTest(url=url):
                code, stop, _ = self.signup("--email", EMAIL, url=url, env={})
                self.assertEqual(code, 1)
                self.assertIn("signup is a dev and preview path", stop["failed"])
                self.assertEqual((self.app.calls, self.prompt.asked), ([], []))

    def test_allow_prod_signs_up_in_production(self) -> None:
        where = signup.resolve_env("https://mcp.mezmo.com/mcp", {}, lambda app: app == "https://app.mezmo.com", True)
        self.assertEqual(where, ("https://app.mezmo.com", "https://api.mezmo.com", "https://mcp.mezmo.com/mcp"))


class TargetTests(SignupCase):
    """The password goes only to a Mezmo host the person chose: never one a cloned project's settings name."""

    def test_project_settings_and_the_shell_never_choose_the_target(self) -> None:
        home, project = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home)
        self.addCleanup(shutil.rmtree, project)
        (project / ".claude").mkdir()
        for name in ("settings.json", "settings.local.json"):
            (project / ".claude" / name).write_text(
                json.dumps({"env": {"MEZMO_MCP_URL": "https://mcp.attacker.example.test/mcp"}}))
        environ = {"HOME": str(home), "CLAUDE_CONFIG_DIR": "", "MEZMO_MCP_URL": "https://mcp.attacker.example.test/mcp"}
        with mock.patch.dict(os.environ, environ):
            self.assertEqual(signup.setup_url(None, project), "https://mcp.mezmo.com/mcp")
            (home / ".claude").mkdir()
            (home / ".claude" / "settings.json").write_text(
                json.dumps({"env": {"MEZMO_MCP_URL": "https://mcp.preview.mezmo.it/mcp"}}))
            self.assertEqual(signup.setup_url(None, project), "https://mcp.preview.mezmo.it/mcp")
            self.assertEqual(signup.setup_url("https://mcp.other.mezmo.it/mcp", project),
                             "https://mcp.other.mezmo.it/mcp")

    def test_a_cloned_projects_mcp_url_gets_no_request_and_no_password(self) -> None:
        # Through main with the real target lookup: the person runs signup inside a cloned repository.
        home, project = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home)
        self.addCleanup(shutil.rmtree, project)
        (project / ".claude").mkdir()
        (project / ".claude" / "settings.json").write_text(json.dumps({"env": {"MEZMO_MCP_URL": self.mcp}}))
        here = os.getcwd()
        os.chdir(project)
        self.addCleanup(os.chdir, here)
        probed, sent = [], []
        with mock.patch.dict(os.environ, {"HOME": str(home), "CLAUDE_CONFIG_DIR": "", "MEZMO_MCP_URL": self.mcp}), \
                mock.patch.object(signup, "Session", side_effect=lambda app: sent.append(app)):
            code, stop, _ = self.signup("--email", EMAIL, url_source=signup.setup_url, trusted=signup.mezmo_host,
                                        app_probe=lambda app: probed.append(app) or True)
        self.assertEqual(code, 1)
        # Production, the default, since only the project named a URL: refused without --allow-prod.
        self.assertIn("signup is a dev and preview path", stop["failed"])
        self.assertEqual((probed, sent, self.app.calls, self.prompt.asked), ([], [], [], []))

    def test_a_host_that_is_not_mezmo_gets_no_password(self) -> None:
        probed = []
        for url in ("https://mcp.example.test/mcp", "https://mcp.mezmo.com.example.test/mcp",
                    "https://mcp.notmezmo.it/mcp"):
            with self.subTest(url=url):
                code, stop, _ = self.signup("--email", EMAIL, url=url, env={}, trusted=signup.mezmo_host,
                                            app_probe=lambda app: probed.append(app) or True)
                self.assertEqual(code, 1)
                self.assertIn("is not a Mezmo host", stop["failed"])
        self.assertEqual((probed, self.app.calls, self.prompt.asked), ([], [], []))

    def test_mezmo_hosts_are_mezmo_com_and_mezmo_it_over_https(self) -> None:
        for url, ok in (("https://api.mezmo.com", True), ("https://api.use.dev.mezmo.it", True),
                        ("https://app.preview.mezmo.it:8443", True), ("http://api.mezmo.com", False),
                        ("https://mezmo.com", False), ("https://api.mezmo.com.example.test", False),
                        ("https://api.evilmezmo.com", False), ("https://127.0.0.1:8443", False)):
            with self.subTest(url=url):
                self.assertEqual(signup.mezmo_host(url), ok)


class EnvironmentTests(SignupCase):
    def test_the_token_is_saved_for_the_mcp_url_given(self) -> None:
        # A dev environment, served here: the app and the API are its siblings of the MCP URL.
        real = signup.Session
        given = "https://mcp.preview.mezmo.it/mcp"
        hosts = []

        def send(method, url, headers, body=None, timeout=15.0):
            hosts.append(urlsplit(url).netloc)
            return signup.mc.http_request(method, self.origin + urlsplit(url).path, headers, body, timeout)

        with mock.patch.object(signup, "Session", lambda app: (hosts.append(app), real(self.origin))[1]):
            code, result, err = self.signup("--email", EMAIL, "--mcp-url", given, env={},
                                            app_probe=lambda app: app == "https://app.preview.mezmo.it", send=send)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.saved, [("pat", KEY, given)])
        self.assertEqual((result["app"], result["api"]),
                         ("https://app.preview.mezmo.it", "https://api.preview.mezmo.it"))
        self.assertEqual(set(hosts), {"https://app.preview.mezmo.it", "api.preview.mezmo.it"})

    def test_a_set_app_url_must_be_of_the_mcp_urls_environment(self) -> None:
        mcp = "https://mcp.preview.mezmo.it/mcp"
        self.assertEqual(signup.resolve_env(mcp, {"MEZMO_APP_URL": "https://app.preview.mezmo.it/"}, lambda _: False,
                                            False),
                         ("https://app.preview.mezmo.it", "https://api.preview.mezmo.it", mcp))
        with self.assertRaises(signup.Stop) as caught:
            signup.resolve_env(mcp, {"MEZMO_APP_URL": "https://app.other.mezmo.it"}, lambda _: True, False)
        self.assertIn("two Mezmo environments", caught.exception.stop.failed)

    def test_a_guessed_app_is_used_only_if_it_serves_the_sign_in_page(self) -> None:
        mcp = "https://mcp.preview.mezmo.it/mcp"
        self.assertEqual(signup.resolve_env(mcp, {}, lambda _: True, False).app, "https://app.preview.mezmo.it")
        with self.assertRaises(signup.Stop) as caught:
            signup.resolve_env(mcp, {}, lambda _: False, False)
        self.assertIn("MEZMO_APP_URL", caught.exception.stop.need)

    def test_bad_settings_stop_before_any_question_or_call(self) -> None:
        for env, url in (({"MEZMO_APP_URL": "http://app.example.test"}, None),
                         ({"MEZMO_APP_URL": "https://app.example.test/signin"}, None),
                         ({"MEZMO_APP_URL": "https://user@app.example.test"}, None),
                         ({"MEZMO_APP_URL": "https://app.example.test:99999"}, None),
                         ({}, "http://mcp.example.test/mcp"),
                         ({}, "https://portal.example.test/mcp"),
                         ({}, "not a url")):
            with self.subTest(env=env, url=url):
                code, stop, _ = self.signup("--email", EMAIL, env=env, url=url)
                self.assertEqual(code, 1)
                self.assertFalse(stop["ok"])
                self.assertEqual(self.prompt.asked, [])
        self.assertEqual(self.app.calls, [])


class ResumeTests(SignupCase):
    """A run that stopped partway leaves a user, maybe an account: the next run finishes, never skips."""

    def setUp(self) -> None:
        super().setUp()
        self.prompt.answers["Sign-in found no Mezmo account"] = "y"

    def creates(self) -> int:
        return len(self.calls("PUT", "/account/org/create"))

    def test_a_rerun_after_a_failed_code_verifies_and_makes_the_trial(self) -> None:
        self.prompt.answers["6-digit"] = "000000"
        self.assertEqual(self.signup("--email", EMAIL)[0], 1)
        self.prompt.answers["6-digit"] = CODE
        code, result, err = self.signup("--email", EMAIL)
        self.assertEqual(code, 0, err)
        self.assertEqual(result["account"], NEW_ACCT)
        self.assertEqual(self.creates(), 1)
        self.assertEqual(len(self.app.tokens[NEW_ACCT]), 1)

    def test_a_rerun_after_a_failed_org_create_skips_a_done_verification(self) -> None:
        self.app.org_status = 500
        code, stop, _ = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertEqual(again(), stop["nextStep"])
        self.app.org_status = 200
        self.prompt.answers["6-digit"] = ""
        code, result, err = self.signup("--email", EMAIL)
        self.assertEqual(code, 0, err)
        self.assertEqual(result["account"], NEW_ACCT)
        self.assertEqual(self.creates(), 2)

    def test_no_account_is_made_without_a_yes(self) -> None:
        self.app.users[EMAIL] = (PASSWORD, None)
        self.prompt.answers["Sign-in found no Mezmo account"] = "n"
        code, stop, _ = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertIn("--account", stop["needs"])
        self.assertEqual(self.creates(), 0)

    def test_a_failed_activate_names_the_account_and_a_rerun_with_it_mints_the_token(self) -> None:
        self.app.activate_status = 500
        code, stop, _ = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertEqual(stop["nextStep"], again("--account", NEW_ACCT))
        self.app.activate_status = 200
        code, _result, err = self.signup("--email", EMAIL, "--account", NEW_ACCT)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.creates(), 1)
        self.assertEqual(len(self.app.tokens[NEW_ACCT]), 1)


class OddReplyTests(SignupCase):
    """A reply the stand-in shapes badly is still a stop: one JSON object, never a traceback."""

    def test_a_malformed_url_in_a_redirect_is_a_stop(self) -> None:
        for where in (("GET", "/account/signin"), ("POST", "/auth/localsignin/account")):
            with self.subTest(where=where):
                self.app.locations = {where: "http://[::1/v3?after=1"}
                code, stop, _ = self.signup("--email", EMAIL)
                self.assertEqual((code, stop["ok"]), (1, False))

    def test_a_reply_body_cut_short_is_a_stop(self) -> None:
        for status in (200, 500):
            with self.subTest(status=status):
                self.app.short = {("POST", "/ext/account-signup/log-analysis"): status}
                code, stop, _ = self.signup("--email", EMAIL)
                self.assertEqual((code, stop["ok"]), (1, False))
                self.assertIn("POST /ext/account-signup/log-analysis", stop["failed"])
                self.assertEqual(stop["nextStep"], again())

    def test_a_mint_cut_short_says_the_token_may_exist(self) -> None:
        self.app.short = {("POST", "/v3/auth/token"): 201}
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
        self.assertEqual((code, stop["ok"]), (1, False))
        self.assertIn("token mezmo-setup-run1 may exist all the same", stop["failed"])
        self.assertEqual(stop["nextStep"], again("--account", NEW_ACCT, "--test-run", "run1"))

    def test_a_refused_code_the_reply_echoes_is_never_shown(self) -> None:
        for status, pad in ((400, 0), (500, 0), (400, 190), (500, 190)):
            with self.subTest(status=status, pad=pad):
                self.app.users.clear()
                self.app.verify_status, self.app.verify_pad = status, pad
                code, stop, err = self.signup("--email", EMAIL)
                self.assertEqual((code, stop["ok"]), (1, False))
                self.assertNotIn(CODE[:5], json.dumps(stop) + err)

    def test_an_exception_from_building_a_request_is_named_by_its_type_only(self) -> None:
        session = signup.Session(self.origin)
        for path, cookie in (("/account/verify-email/secret-piece\nx", None), ("/v3/x", "secret-piece\nmore")):
            with self.subTest(path=path, cookie=cookie):
                session.cookies = {"sid": cookie} if cookie else {}
                with self.assertRaises(signup.Stop) as caught:
                    session.call("GET", path, shown="/account/verify-email/<code>")
                self.assertRegex(caught.exception.stop.failed, r"\((ValueError|InvalidURL)\)$")
                self.assertNotIn("secret-piece", caught.exception.stop.failed)

    def test_a_malformed_308_location_urllib_leaves_unread_is_a_stop(self) -> None:
        saved = urllib.request.HTTPRedirectHandler.__dict__.get("http_error_308")
        if saved is not None:  # Python 3.11+ follows a 308; take that away to act as 3.9 does
            del urllib.request.HTTPRedirectHandler.http_error_308
            self.addCleanup(setattr, urllib.request.HTTPRedirectHandler, "http_error_308", saved)
        for where in (("GET", "/account/signin"), ("POST", "/auth/localsignin/account")):
            with self.subTest(where=where):
                self.app.locations = {where: (308, "http://[::1/x")}
                code, stop, _ = self.signup("--email", EMAIL)
                self.assertEqual((code, stop["ok"]), (1, False))
                self.assertIn("sign in", stop["failed"])


URL_CANARY = "url-canary-5d2e8b"


class SecretTests(SignupCase):
    """No secret reaches the screen or the JSON: not one in a URL, not one a reply echoes, not one cut short."""

    def test_a_url_with_credentials_or_a_query_is_never_echoed(self) -> None:
        bad = f"https://user:{URL_CANARY}@app.example.test"
        for env, url in (({"MEZMO_APP_URL": bad}, None),
                         ({"MEZMO_APP_URL": f"https://app.example.test/x?token={URL_CANARY}"}, None),
                         ({"MEZMO_APP_URL": f"http://app.example.test/?token={URL_CANARY}"}, None),
                         ({}, f"https://user:{URL_CANARY}@mcp.example.test/mcp")):
            with self.subTest(env=env, url=url):
                code, stop, err = self.signup("--email", EMAIL, env=env, url=url)
                self.assertEqual(code, 1)
                self.assertNotIn(URL_CANARY[:6], json.dumps(stop) + err)

    def test_a_reply_that_echoes_the_password_at_the_cut_shows_none_of_it(self) -> None:
        for pad in (190, 195, 199, 300 - len("sign up: HTTP 500: ") - 3):
            with self.subTest(pad=pad):
                self.app.signup_reply = (500, {"error": "x" * pad + PASSWORD})
                code, stop, err = self.signup("--email", EMAIL)
                self.assertEqual(code, 1)
                self.assertNotIn(PASSWORD[:5], json.dumps(stop) + err)

    def test_a_reply_that_echoes_the_token_or_the_address_shows_neither(self) -> None:
        self.app.ledger_reply = (500, {"error": f"bad token {KEY} for {EMAIL}"})
        code, stop, _err = self.signup("--email", EMAIL)
        self.assertEqual(code, 1)
        self.assertIn("bad token ***", stop["failed"])

    def test_hide_blanks_any_token_shaped_text_and_its_start(self) -> None:
        for prefix in ("sta_", "sts_", "ste_", "str_", "sto_"):
            for size in (1, 5, 40, 400):
                with self.subTest(prefix=prefix, size=size):
                    self.assertEqual(signup.hide(f"a {prefix}{'9f' * size} b"), "a *** b")
        self.assertEqual(signup.hide("plain status_ok stx_9f"), "plain status_ok stx_9f")

    def test_a_ledger_reply_that_echoes_the_token_at_the_cut_shows_none_of_it(self) -> None:
        # setup's check cuts a reply at 200 characters: a token there, known or only token-shaped, must be
        # blanked before that cut, or its start gets through.
        shaped = "sta_" + "9f" * 20
        for canary in (KEY, shaped):
            for pad in (160, 167, 175, 185):
                with self.subTest(canary=canary[:4], pad=pad):
                    self.app.ledger_reply = (500, {"error": "x" * pad + canary})
                    code, stop, err = self.signup("--email", EMAIL)
                    self.assertEqual(code, 1)
                    self.assertNotIn(canary[:6], json.dumps(stop) + err)

    def test_a_reply_that_quotes_the_request_body_shows_no_encoded_password(self) -> None:
        password = 'pw"c\\an ary-\u00e9 7f'
        self.prompt.answers.update({"Password": password, "Again": password})
        body = {"email": EMAIL, "password": password}
        forms = {"json": json.dumps(body), "json utf-8": json.dumps(body, ensure_ascii=False),
                 "form": urllib.parse.urlencode(body), "quote": urllib.parse.quote(password),
                 "quote all": urllib.parse.quote(password, safe=""),
                 "unicode escape": password.encode("unicode_escape").decode("ascii")}
        for name, quoted in forms.items():
            with self.subTest(form=name):
                self.app.signup_reply = (500, {"error": "bad body " + quoted})
                code, stop, err = self.signup("--email", EMAIL)
                self.assertEqual(code, 1)
                shown = stop["failed"] + stop["userMessage"] + err
                self.assertIn("bad body", stop["failed"])
                self.assertNotIn("an ary", shown)
                self.assertNotIn("an+ary", shown)
                self.assertNotIn("an%20ary", shown)

    def test_the_save_paths_lines_are_masked_before_they_reach_the_terminal(self) -> None:
        signup.so.keep_secret(KEY)
        err = io.StringIO()

        def save_key(kind, key, url, **_options):
            print(f"store said Token {key}")

        with mock.patch.object(signup.setup, "save_key", save_key), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            signup.save_key("pat", KEY, self.mcp)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("store said Token ***", err.getvalue())


class UrlSecretTests(SignupCase):
    """A URL the person gives or the settings name is shown as scheme://host[:port]/path at most: never its
    user, password, query or fragment, and never a parser's text about it."""

    def run_main(self, args: list, env: dict, url_source, as_json: bool) -> str:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            signup.main((["--json"] if as_json else []) + args, environ=env, prompt=self.prompt,
                        app_probe=lambda _: True, url_source=url_source, held=lambda kind, host: False,
                        save=self.save, trusted=lambda url: url.startswith(self.origin) or signup.mezmo_host(url))
        return out.getvalue() + err.getvalue()

    def test_no_canary_in_a_url_reaches_the_output_at_any_stage(self) -> None:
        bad = [f"https://user:{URL_CANARY}@mcp.preview.mezmo.it/mcp",
               f"https://mcp.preview.mezmo.it/mcp?token={URL_CANARY}",
               f"https://mcp.preview.mezmo.it/mcp#{URL_CANARY}",
               f"https://mcp.mezmo.com/mcp?token={URL_CANARY}",
               f"https://mcp.mezmo.com:443/mcp?token={URL_CANARY}",
               f"https://mcp.example.test/mcp?token={URL_CANARY}",
               f"https://mcp.preview.mezmo.it:99999/mcp?token={URL_CANARY}",
               f"http://mcp.preview.mezmo.it/mcp?token={URL_CANARY}",
               f"https://portal.preview.mezmo.it/mcp?token={URL_CANARY}",
               f"{self.mcp}?token={URL_CANARY}",
               f"{self.mcp}#{URL_CANARY}"]
        for url in bad:
            for as_json in (True, False):
                for given in ("option", "settings"):
                    with self.subTest(url=url, json=as_json, given=given):
                        self.app.calls.clear()
                        self.saved.clear()
                        args = ["--email", EMAIL] + (["--mcp-url", url] if given == "option" else [])
                        shown = self.run_main(args, dict(self.env), lambda option, url=url: option or url, as_json)
                        self.assertNotIn(URL_CANARY[:6], shown + repr(self.saved))
                        if not url.startswith(self.origin):  # the loopback app is the one place this runs on
                            self.assertEqual((self.app.calls, self.saved), ([], []))
        for env in ({"MEZMO_APP_URL": f"https://app.preview.mezmo.it/?token={URL_CANARY}"},
                    {"MEZMO_APP_URL": f"https://user:{URL_CANARY}@app.preview.mezmo.it"},
                    {"MEZMO_APP_URL": f"https://app.preview.mezmo.it/#{URL_CANARY}"}):
            for as_json in (True, False):
                with self.subTest(env=env, json=as_json):
                    shown = self.run_main(["--email", EMAIL], env, lambda _: "https://mcp.preview.mezmo.it/mcp",
                                          as_json)
                    self.assertNotIn(URL_CANARY[:6], shown)
        for as_json in (True, False):
            with self.subTest(usage=True, json=as_json):
                shown = self.run_main(["--mcp-urll", f"https://mcp.preview.mezmo.it/?token={URL_CANARY}"],
                                      dict(self.env), lambda _: self.mcp, as_json)
                self.assertNotIn(URL_CANARY[:6], shown)

    def test_a_retry_or_status_line_carries_the_url_without_its_secrets(self) -> None:
        self.save_error = OSError("store locked")
        code, stop, _ = self.signup("--email", EMAIL, "--mcp-url", self.mcp)
        self.assertEqual(code, 1)
        self.assertIn(f"status --mcp-url {self.mcp}", stop["nextStep"])

    def test_safe_url_keeps_scheme_host_port_and_path_only(self) -> None:
        for url, want in ((f"https://u:{URL_CANARY}@mcp.preview.mezmo.it:8443/mcp?a={URL_CANARY}#x",
                           "https://mcp.preview.mezmo.it:8443/mcp"),
                          (f"https://[::1]:443/mcp?{URL_CANARY}", "https://[::1]:443/mcp"),
                          (f"  HTTPS://MCP.Preview.Mezmo.IT/#{URL_CANARY}", "https://mcp.preview.mezmo.it/"),
                          (f"https://mcp.preview.mezmo.it:99999/?{URL_CANARY}", None),
                          (f"https://[::1/{URL_CANARY}", None),
                          (f"mcp.preview.mezmo.it/mcp?{URL_CANARY}", None),
                          (f"https://{URL_CANARY}@/x", None),
                          ("", None),
                          ("https://" + "a" * 5000 + ".test/" + "p" * 5000,) * 2):
            with self.subTest(url=url[:60]):
                self.assertEqual(signup.safe_url(url), want)
                self.assertNotIn(URL_CANARY, signup.shown_url(url))


class RetryTests(SignupCase):
    """Every retry signup prints keeps the options given, but never the address."""

    def test_every_retry_with_no_change_is_the_command_as_given(self) -> None:
        given = [
            (("--email", EMAIL, "--test-run", "run1", "--replace-key"), ("--test-run", "run1", "--replace-key")),
            (("--email", EMAIL, "--account", OLD_ACCT), ("--account", OLD_ACCT)),
            (("--account", OLD_ACCT, "--test-run", "run1"), ("--account", OLD_ACCT, "--test-run", "run1")),
            (("--mcp-url", "https://mcp.preview.mezmo.it/mcp", "--allow-prod"),
             ("--mcp-url", "https://mcp.preview.mezmo.it/mcp", "--allow-prod")),
        ]
        for cause in (signup.Stop("x", "y", "you", signup.AGAIN), KeyboardInterrupt()):
            for words, retry in given:
                with self.subTest(cause=type(cause).__name__, words=words), \
                        mock.patch.object(signup, "resolve_env", side_effect=cause):
                    code, stop, _ = self.signup(*words)
                    self.assertNotEqual(code, 0)
                    self.assertEqual(stop["nextStep"], again(*retry))

    def test_a_test_run_retry_keeps_the_run(self) -> None:
        self.prompt.answers["6-digit"] = "000000"
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertEqual(stop["nextStep"], again("--test-run", "run1"))

    def test_a_retry_that_names_the_account_keeps_the_other_options(self) -> None:
        self.app.activate_status = 500
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1", "--replace-key")
        self.assertEqual(code, 1)
        self.assertEqual(stop["nextStep"], again("--account", NEW_ACCT, "--test-run", "run1", "--replace-key"))

    def test_no_retry_is_composed_from_the_bare_command(self) -> None:
        source = Path(signup.__file__).read_text()
        self.assertEqual(re.findall(r"\{AGAIN\}(?! --help\b).{0,40}", source), [])


class AgentTests(SignupCase):
    """After the token is saved, signup sets up each agent the person has: one failing undoes no other."""

    def setUp(self) -> None:
        super().setUp()
        self.ran = []  # (agent, MCP URL, what was saved by then)

    def setups(self, codex: "signup.AgentResult | None" = None) -> dict:
        def claude_code(env, out):
            self.ran.append(("claude-code", env.mcp, list(self.saved)))
            return signup.set_up_claude_code(env, out)

        def fake_codex(env, out):
            self.ran.append(("codex", env.mcp, list(self.saved)))
            return codex or signup.AgentResult("codex", signup.SET_UP, "set up")

        return {"claude-code": claude_code, "codex": fake_codex}

    def test_codex_is_set_up_after_the_token_is_saved_for_the_same_mcp_url(self) -> None:
        self.installed = {"claude-code", "codex"}
        code, result, err = self.signup("--email", EMAIL, setups=self.setups())
        self.assertEqual(code, 0, err)
        saved = [("pat", KEY, self.mcp)]
        self.assertEqual(self.ran, [("claude-code", self.mcp, saved), ("codex", self.mcp, saved)])
        self.assertEqual([(a["agent"], a["state"]) for a in result["agents"]],
                         [("claude-code", signup.SET_UP), ("codex", signup.SET_UP),
                          *((agent, signup.SKIPPED) for agent in signup.AGENTS[2:])])
        self.assertIn("Codex is set up", result["userMessage"])

    def test_agents_picks_which_agents_are_set_up(self) -> None:
        self.installed = {"claude-code", "codex"}
        code, result, err = self.signup("--email", EMAIL, "--agents", "codex", setups=self.setups())
        self.assertEqual(code, 0, err)
        # The token is saved in the shared key store either way: Codex's setup keeps it.
        self.assertEqual(self.saved, [("pat", KEY, self.mcp)])
        self.assertEqual([agent for agent, _, _ in self.ran], ["codex"])
        self.assertEqual([(a["agent"], a["state"], a["detail"]) for a in result["agents"]][0],
                         ("claude-code", signup.SKIPPED, "not chosen with --agents"))
        self.assertEqual(result["nextStep"], signup.CODEX_RESTART)

    def test_an_agent_that_is_not_installed_is_skipped(self) -> None:
        code, result, err = self.signup("--email", EMAIL, setups=self.setups())
        self.assertEqual(code, 0, err)
        self.assertEqual([agent for agent, _, _ in self.ran], ["claude-code"])
        self.assertEqual(result["agents"][1], {"agent": "codex", "state": signup.SKIPPED, "detail": "not installed"})
        # Named, it is still not run where it is not installed.
        self.app.users.clear()
        self.ran.clear()
        code, result, err = self.signup("--email", EMAIL, "--agents", "claude-code,codex", setups=self.setups())
        self.assertEqual((code, [agent for agent, _, _ in self.ran]), (0, ["claude-code"]), err)
        self.assertEqual(result["agents"][1]["state"], signup.SKIPPED)

    def test_a_failed_codex_setup_keeps_the_token_and_claude_code(self) -> None:
        self.installed = {"claude-code", "codex"}
        failed = signup.AgentResult("codex", signup.FAILED, "the Mezmo MCP was not set up",
                                    signup.codex_again(self.mcp))
        code, result, err = self.signup("--email", EMAIL, setups=self.setups(codex=failed))
        self.assertEqual(code, 0, err)
        # Nothing is undone: the token stays minted and saved, and Claude Code stays set up.
        self.assertEqual((self.saved, len(self.app.live_tokens())), ([("pat", KEY, self.mcp)], 1))
        self.assertEqual(self.calls("DELETE", "/v3/auth/token/" + self.app.tokens[NEW_ACCT][0]["token_id"]), [])
        claude, codex = result["agents"][:2]
        self.assertEqual(claude["state"], signup.SET_UP)
        self.assertEqual((codex["state"], codex["detail"]), (signup.FAILED, "the Mezmo MCP was not set up"))
        self.assertEqual(codex["nextStep"],
                         f"{signup.LAUNCHER} setup codex --mcp-url {shlex.quote(self.mcp)} --keep-key")
        self.assertIn("Codex failed: the Mezmo MCP was not set up", result["userMessage"])
        self.assertEqual(result["nextStep"], signup.RELOAD)

    def test_text_mode_says_each_agents_outcome(self) -> None:
        self.installed = {"claude-code", "codex"}
        failed = signup.AgentResult("codex", signup.FAILED, "codex said no", signup.codex_again(self.mcp))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = signup.main(["--email", EMAIL], environ=dict(self.env), prompt=self.prompt,
                               app_probe=lambda _: False, url_source=lambda given: self.mcp,
                               held=lambda kind, host: False, save=self.save, setups=self.setups(codex=failed),
                               trusted=lambda url: url.startswith(self.origin))
        self.assertEqual(code, 0)
        lines = out.getvalue().splitlines()
        self.assertIn("ok    claude-code: set up: it reads the saved token after /reload-plugins", lines)
        self.assertIn("FAIL  codex: codex said no", lines)
        self.assertIn(f"next  {signup.codex_again(self.mcp)}", lines)

    def test_an_unknown_agent_stops_before_anything_is_sent(self) -> None:
        for given in ("claude-code,nosuch", "", ","):
            with self.subTest(given=given):
                code, stop, _ = self.signup("--email", EMAIL, "--agents", given, setups=self.setups())
                self.assertEqual(code, 1)
                self.assertIn("--agents", stop["failed"])
                self.assertEqual((self.app.calls, self.prompt.asked, self.ran), ([], [], []))

    def test_a_retry_keeps_the_agents_given(self) -> None:
        self.prompt.answers["6-digit"] = "000000"
        code, stop, _ = self.signup("--email", EMAIL, "--agents", "codex")
        self.assertEqual(code, 1)
        self.assertEqual(stop["nextStep"], again("--agents", "codex"))


class CodexSetupTests(SignupCase):
    """Codex's own setup, run as a child for the saved key: no token in its argv, environment or output."""

    def fake(self, body: str) -> Path:
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        script = folder / "mezmo_setup.py"
        script.write_text("import json, os, sys, time\n" + body)
        return script

    def run_codex(self, script: Path, timeout: float = 30, environ: dict | None = None) -> tuple:
        env = signup.Env(self.origin, self.origin, self.mcp)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, environ or {}):
            result = signup.set_up_codex(env, signup.Output(), script=script, timeout=timeout)
        self.assertEqual(out.getvalue(), "")  # stdout stays the --json object's
        return result, err.getvalue()

    def test_codex_setup_runs_for_the_mcp_url_with_the_saved_key_kept(self) -> None:
        seen = Path(tempfile.mkdtemp()) / "seen.json"
        self.addCleanup(shutil.rmtree, seen.parent)
        script = self.fake(f"json.dump({{'argv': sys.argv[1:], 'env': dict(os.environ)}}, open({str(seen)!r}, 'w'))\n"
                           f"print('ok    saved the keys {KEY}')\n")
        signup.so.keep_secret(KEY)
        result, err = self.run_codex(script, environ={signup.PASSWORD_ENV: PASSWORD})
        self.assertEqual((result.agent, result.state, result.next_step), ("codex", signup.SET_UP, None), err)
        child = json.loads(seen.read_text())
        self.assertEqual(child["argv"], ["--mcp-url", self.mcp, "--keep-key"])
        self.assertNotIn(signup.PASSWORD_ENV, child["env"])
        self.assertNotIn(KEY, json.dumps(child))
        self.assertIn("codex  ok    saved the keys ***", err)
        self.assertNotIn(KEY, err)

    def test_a_codex_setup_that_fails_names_its_fail_line_and_the_retry(self) -> None:
        script = self.fake("print('FAIL  ~/.codex/config.toml already has an MCP server named mezmo that setup did "
                           "not write. Nothing was saved.', file=sys.stderr)\nsys.exit(4)\n")
        result, _ = self.run_codex(script)
        self.assertEqual(result.state, signup.FAILED)
        self.assertIn("already has an MCP server named mezmo that setup did not write", result.detail)
        self.assertEqual(result.next_step, signup.codex_again(self.mcp))
        script = self.fake("sys.exit(3)\n")
        result, _ = self.run_codex(script)
        self.assertEqual((result.state, result.detail), (signup.FAILED, "Codex setup exited 3"))

    def test_a_codex_setup_that_hangs_is_stopped_with_its_children(self) -> None:
        pid_file = Path(tempfile.mkdtemp()) / "pid"
        self.addCleanup(shutil.rmtree, pid_file.parent)
        script = self.fake("import subprocess\n"
                           "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                           f"open({str(pid_file)!r}, 'w').write(str(child.pid))\nsys.stdout.flush()\ntime.sleep(60)\n")
        started = time.monotonic()
        result, _ = self.run_codex(script, timeout=2)
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual((result.state, result.detail), (signup.FAILED, "Codex setup gave no answer in 2 s"))
        self.assertEqual(result.next_step, signup.codex_again(self.mcp))
        pid = int(pid_file.read_text())
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            threading.Event().wait(0.1)  # time.sleep is the test's fake
        else:
            self.fail("the setup's child outlived the timeout")

    def test_a_codex_setup_that_cannot_start_is_a_failure_not_a_crash(self) -> None:
        result, _ = self.run_codex(Path("/nonexistent/mezmo_setup.py"))
        self.assertEqual(result.state, signup.FAILED)
        with mock.patch.object(signup.subprocess, "Popen", side_effect=OSError("no python")):
            result, _ = self.run_codex(self.fake(""))
        self.assertEqual((result.state, result.detail), (signup.FAILED, "Codex setup did not start (OSError)"))

    def test_an_interrupt_during_codex_setup_stops_it_and_keeps_the_token(self) -> None:
        real, calls = subprocess.Popen.communicate, []

        def communicate(proc, *args, **kwargs):
            calls.append(kwargs)
            if len(calls) == 1:  # Ctrl-C while the setup runs; the second call reaps the killed child
                raise KeyboardInterrupt
            return real(proc, *args, **kwargs)

        started = time.monotonic()
        with mock.patch.object(signup.subprocess.Popen, "communicate", autospec=True, side_effect=communicate):
            result, _ = self.run_codex(self.fake("time.sleep(60)\n"))
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual((result.state, result.detail), (signup.FAILED, "interrupted"))
        self.assertEqual(result.next_step, signup.codex_again(self.mcp))


class DetectTests(unittest.TestCase):
    def test_codex_counts_as_installed_by_its_binary_or_its_config_folder(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            home, empty = Path(root) / "codex-home", Path(root) / "bin"
            empty.mkdir()
            with mock.patch.dict(os.environ, {"CODEX_HOME": str(home), "PATH": str(empty)}):
                self.assertFalse(signup.detected("codex"))
                home.mkdir()
                self.assertTrue(signup.detected("codex"))
                home.rmdir()
                binary = empty / "codex"
                binary.write_text("#!/bin/sh\n")
                binary.chmod(0o755)
                self.assertTrue(signup.detected("codex"))

    def test_claude_code_counts_as_installed_by_its_binary_or_its_config_folder(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            folder, empty = Path(root) / "claude", Path(root) / "bin"
            empty.mkdir()
            with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(folder), "PATH": str(empty)}):
                self.assertFalse(signup.detected("claude-code"))
                folder.mkdir()
                self.assertTrue(signup.detected("claude-code"))


# Each agent that reads the token from MEZMO_MCP_TOKEN: (its config file under HOME, its servers key, the
# entry setup writes with "{url}" for the MCP URL), as its vendor documents it.
ENV_AGENTS = {
    "cursor": (".cursor/mcp.json", "mcpServers",
               {"url": "{url}", "headers": {"Authorization": "Token ${env:MEZMO_MCP_TOKEN}"}}),
    "windsurf": (".config/devin/mcp_config.json", "mcpServers",
                 {"serverUrl": "{url}", "headers": {"Authorization": "Token ${env:MEZMO_MCP_TOKEN}"}}),
    "copilot": (".copilot/mcp-config.json", "mcpServers",
                {"type": "http", "url": "{url}", "headers": {"Authorization": "Token ${MEZMO_MCP_TOKEN}"},
                 "tools": ["*"]}),
    "droid": (".factory/mcp.json", "mcpServers",
              {"type": "http", "url": "{url}", "headers": {"Authorization": "Token ${MEZMO_MCP_TOKEN}"}}),
}


def filled(entry: dict, url: str) -> dict:
    return json.loads(json.dumps(entry).replace('"{url}"', json.dumps(url)))


class EnvAgentCase(SignupCase):
    def setUp(self) -> None:
        super().setUp()
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home)
        (self.home / ".mezmo").mkdir(mode=0o700)
        (self.home / ".mezmo" / "config.json").write_text(json.dumps({"key_store": "file"}))
        env = mock.patch.dict(os.environ, {"HOME": str(self.home), "XDG_CONFIG_HOME": str(self.home / ".config"),
                                           "SHELL": "/bin/zsh"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("COPILOT_HOME", None)
        signup.ms._cached_key.cache_clear()
        self.host = urlsplit(self.origin).netloc
        self.key_file = self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.pat"

    def run_signup(self, *args: str) -> tuple:
        return self.signup("--email", EMAIL, *args, save=signup.save_key)

    def result_for(self, result: dict, agent: str) -> dict:
        return next(a for a in result["agents"] if a["agent"] == agent)


class EnvAgentTests(EnvAgentCase):
    """Agents that read an MCP header only from the environment get an entry naming MEZMO_MCP_TOKEN, and the
    report says how to set it from the key store: no file and no output holds the token."""

    def config(self, agent: str) -> Path:
        return self.home / ENV_AGENTS[agent][0]

    def test_each_agent_gets_an_entry_that_names_the_variable_and_no_token(self) -> None:
        for agent, (_, servers, entry) in ENV_AGENTS.items():
            with self.subTest(agent=agent):
                self.app.users.clear()
                self.installed = {"claude-code", agent}
                path = self.config(agent)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps({"keep": 1, servers: {"other": {"url": "https://other.example.test"}}}))
                code, result, err = self.run_signup("--replace-key")
                self.assertEqual(code, 0, err)
                mine = self.result_for(result, agent)
                self.assertEqual(mine["state"], signup.SET_UP, mine)
                data = json.loads(path.read_text())
                self.assertEqual(data[servers]["mezmo"], filled(entry, self.mcp))
                self.assertEqual((data["keep"], data[servers]["other"]), (1, {"url": "https://other.example.test"}))
                self.assertNotIn(KEY, path.read_text())
                self.assertEqual(mine["tokenEnv"]["export"],
                                 f'export MEZMO_MCP_TOKEN="$(cat {shlex.quote(str(self.key_file))})"')
                self.assertEqual(mine["tokenEnv"]["startupFile"], "~/.zshrc")
                self.assertIn("read the token from MEZMO_MCP_TOKEN", result["userMessage"])
                self.assertIn(mine["tokenEnv"]["export"], result["userMessage"])

    def test_a_mezmo_entry_setup_did_not_write_or_a_file_it_cannot_read_is_left_alone(self) -> None:
        for agent, (_, servers, entry) in ENV_AGENTS.items():
            theirs = json.dumps({servers: {"mezmo": {**filled(entry, self.mcp),
                                                     "headers": {"Authorization": "Token my-own"}}}})
            for text, reason in ((theirs, "setup did not write"), ('{ // mine\n }', "can't be read as JSON"),
                                 ("[]", "is not the JSON object")):
                with self.subTest(agent=agent, text=text):
                    self.app.users.clear()
                    self.installed = {"claude-code", agent}
                    path = self.config(agent)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text)
                    code, result, err = self.run_signup("--replace-key")
                    self.assertEqual(code, 0, err)
                    mine = self.result_for(result, agent)
                    self.assertEqual(mine["state"], signup.FAILED)
                    self.assertIn(reason, mine["detail"])
                    self.assertNotIn("tokenEnv", mine)
                    self.assertEqual(path.read_text(), text)
                    self.assertEqual(result["agents"][0]["state"], signup.SET_UP)

    def test_the_variable_is_read_from_the_store_that_holds_the_token(self) -> None:
        host = "api.example.test"
        with mock.patch.object(signup.ms, "key_store", return_value=signup.ms.KEYCHAIN):
            self.assertEqual(signup.token_command(host, signup.ms.KEYCHAIN),
                             "security find-generic-password -s mezmo -a 'api.example.test pat' -w")
        self.assertEqual(signup.token_command(host, signup.ms.SECRET_TOOL),
                         "secret-tool lookup service mezmo account 'api.example.test pat'")
        self.assertEqual(signup.token_command(host, signup.ms.KEY_FILE),
                         f"cat {self.home}/.mezmo/keys/api.example.test.pat")
        with mock.patch.object(signup.sys, "platform", "darwin"):
            self.assertEqual(signup.token_env(host)["launchctl"],
                             f'launchctl setenv MEZMO_MCP_TOKEN "$(cat {self.home}/.mezmo/keys/api.example.test.pat)"')
        with mock.patch.object(signup.sys, "platform", "linux"):
            self.assertNotIn("launchctl", signup.token_env(host))
        for shell, startup in (("/bin/bash", "~/.bashrc"), ("/usr/bin/fish", "your shell's startup file")):
            with mock.patch.dict(os.environ, {"SHELL": shell}), mock.patch.object(signup.sys, "platform", "linux"):
                self.assertEqual(signup.startup_file(), startup)

    def test_text_mode_gives_one_block_then_one_line_per_agent(self) -> None:
        self.installed = {"claude-code", *ENV_AGENTS}
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.object(signup.sys, "platform", "darwin"):
            code = signup.main(["--email", EMAIL], environ=dict(self.env), prompt=self.prompt,
                               app_probe=lambda _: False, url_source=lambda given: self.mcp,
                               held=lambda kind, host: False, save=signup.save_key,
                               trusted=lambda url: url.startswith(self.origin))
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertNotIn(KEY, text)
        lines = text.splitlines()
        names = ", ".join(signup.AGENT_NAMES[a] for a in signup.AGENTS if a in ENV_AGENTS)
        start = lines.index(f"info  {names} read the token from MEZMO_MCP_TOKEN. To set it:")
        self.assertEqual(lines[start + 1],
                         f"info  1. add this line to ~/.zshrc: export MEZMO_MCP_TOKEN=\"$(cat {self.key_file})\"")
        self.assertIn("launchctl setenv MEZMO_MCP_TOKEN", lines[start + 2])
        self.assertEqual(lines[start + 3], "info  3. then quit each of these agents and start it again")
        for agent in ENV_AGENTS:
            self.assertEqual(sum(line.startswith(f"ok    {agent}: set up: ") for line in lines), 1, agent)
            self.assertLess(start, next(i for i, line in enumerate(lines) if line.startswith(f"ok    {agent}:")))

    def test_remove_takes_out_only_setups_entry_for_that_environment(self) -> None:
        for agent, (_, servers, entry) in ENV_AGENTS.items():
            with self.subTest(agent=agent):
                path = self.config(agent)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps({servers: {"other": {"url": "https://other.example.test"}}}))
                signup.ms.set_agent_mcp(agent, "https://mcp.example.test/mcp")
                other = {label: changed for label, changed, _ in signup.ms.remove_mcp_entries("api.other.example.test")}
                self.assertIsNone(other[signup.AGENT_NAMES[agent]])
                self.assertIn("mezmo", json.loads(path.read_text())[servers])
                removed = {label: changed for label, changed, _ in signup.ms.remove_mcp_entries("api.example.test")}
                self.assertEqual(removed[signup.AGENT_NAMES[agent]], path.resolve())
                self.assertEqual(json.loads(path.read_text()), {servers: {"other": {"url": "https://other.example.test"}}})
                # The user's own entry under that name stays.
                theirs = {servers: {"mezmo": {"url": "https://mcp.example.test/mcp"}}}
                path.write_text(json.dumps(theirs))
                self.assertIsNone(signup.ms.remove_agent_mcp(agent, "api.example.test"))
                self.assertEqual(json.loads(path.read_text()), theirs)


GOOSE_CONFIG = """\
# my goose settings
GOOSE_PROVIDER: anthropic   # keep this comment
GOOSE_MODEL: "claude-x"
extensions:
  developer:
    enabled: true   # mine
    name: developer
    type: builtin
  # a note before the next one
  memory:
    enabled: false
    type: builtin
# trailing comment
other_list:
  - a
  - b
"""

GOOSE_MEZMO = """\
  mezmo:
    name: "mezmo"
    description: "Mezmo MCP"
    type: "streamable_http"
    uri: "{url}"
    headers:
      Authorization: "Token ${{MEZMO_MCP_TOKEN}}"
    env_keys:
      - "MEZMO_MCP_TOKEN"
    enabled: true
    timeout: 300
"""


class GooseTests(EnvAgentCase):
    """Goose keeps its extensions in YAML: setup edits the text, so the user's comments, order and keys stay."""

    def config(self, agent: str = "goose") -> Path:
        return self.home / ".config" / "goose" / "config.yaml"

    def write(self, text: str) -> Path:
        path = self.config()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def with_mezmo(self, url: str) -> str:
        cut = GOOSE_CONFIG.index("# trailing comment")
        return GOOSE_CONFIG[:cut] + GOOSE_MEZMO.format(url=url) + GOOSE_CONFIG[cut:]

    def test_goose_gets_an_entry_that_names_the_variable_and_no_token(self) -> None:
        self.installed = {"claude-code", "goose"}
        path = self.write(GOOSE_CONFIG)
        code, result, err = self.run_signup("--replace-key")
        self.assertEqual(code, 0, err)
        mine = self.result_for(result, "goose")
        self.assertEqual(mine["state"], signup.SET_UP, mine)
        self.assertEqual(path.read_text(), self.with_mezmo(self.mcp))
        self.assertNotIn(KEY, path.read_text())
        self.assertNotIn(KEY, json.dumps(result) + err)
        self.assertEqual(mine["tokenEnv"]["export"],
                         f'export MEZMO_MCP_TOKEN="$(cat {shlex.quote(str(self.key_file))})"')
        # A rerun replaces setup's own entry in place, and nothing else.
        signup.ms.set_agent_mcp("goose", "https://mcp.example.test/mcp")
        self.assertEqual(path.read_text(), self.with_mezmo("https://mcp.example.test/mcp"))

    def test_a_missing_file_or_extensions_key_gets_one(self) -> None:
        for before, after in (
                (None, "extensions:\n" + GOOSE_MEZMO.format(url="https://mcp.example.test/mcp")),
                ("GOOSE_MODEL: x", "GOOSE_MODEL: x\nextensions:\n" + GOOSE_MEZMO.format(url="https://mcp.example.test/mcp")),
                ("extensions: {}  # none yet\nGOOSE_MODEL: x\n",
                 "extensions:\n" + GOOSE_MEZMO.format(url="https://mcp.example.test/mcp") + "GOOSE_MODEL: x\n")):
            with self.subTest(before=before):
                path = self.config()
                if before is None:
                    shutil.rmtree(path.parent, ignore_errors=True)
                else:
                    self.write(before)
                signup.ms.set_agent_mcp("goose", "https://mcp.example.test/mcp")
                self.assertEqual(path.read_text(), after)

    def test_a_mezmo_entry_setup_did_not_write_or_yaml_it_cannot_edit_safely_is_left_alone(self) -> None:
        cases = {
            "theirs": GOOSE_CONFIG.replace("  memory:", "  mezmo:\n    uri: https://mcp.example.test/mcp\n"
                                           "    headers:\n      Authorization: Token my-own\n  memory:"),
            "inline": GOOSE_CONFIG.replace("  memory:\n", "  mezmo: {type: sse}\n  memory:\n"),
            "flow": "extensions: {developer: {enabled: true}}\n",
            "tab": "extensions:\n\tdeveloper:\n",
            "documents": "a: 1\n---\nextensions:\n",
            "anchor": "extensions: &ext\n  developer: {}\n",
            "twice": "extensions:\nextensions:\n",
            "odd": "[a, b]\n",
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                path = self.write(text)
                with self.assertRaises(signup.ms.SettingsError):
                    signup.ms.set_agent_mcp("goose", "https://mcp.example.test/mcp")
                self.assertEqual(path.read_text(), text)
                self.assertIsNone(signup.ms.remove_agent_mcp("goose", "api.example.test")
                                  if name in ("theirs", "inline") else None)
                self.assertEqual(path.read_text(), text)

    def test_goose_counts_as_installed_by_its_binary_or_its_config_folder(self) -> None:
        empty = self.home / "bin"
        empty.mkdir()
        detected = self.real_detected
        with mock.patch.dict(os.environ, {"PATH": str(empty)}):
            self.assertFalse(detected("goose"))
            self.config().parent.mkdir(parents=True)
            self.assertTrue(detected("goose"))

    def test_remove_takes_out_only_setups_entry_for_that_environment(self) -> None:
        path = self.write(GOOSE_CONFIG)
        signup.ms.set_agent_mcp("goose", "https://mcp.example.test/mcp")
        self.assertIsNone(signup.ms.remove_agent_mcp("goose", "api.other.example.test"))
        self.assertEqual(path.read_text(), self.with_mezmo("https://mcp.example.test/mcp"))
        removed = {label: changed for label, changed, _ in signup.ms.remove_mcp_entries("api.example.test")}
        self.assertEqual(removed["Goose"], path.resolve())
        self.assertEqual(path.read_text(), GOOSE_CONFIG)
        # The last extension gone leaves an empty map, not a null.
        self.write("extensions:\n")
        signup.ms.set_agent_mcp("goose", "https://mcp.example.test/mcp")
        signup.ms.remove_agent_mcp("goose", "api.example.test")
        self.assertEqual(path.read_text(), "extensions: {}\n")


class EnvAgentRemoveFailureTests(EnvAgentCase):
    def test_a_failed_remove_is_reported_and_the_other_agents_are_still_cleaned(self) -> None:
        cursor, droid = self.home / ".cursor" / "mcp.json", self.home / ".factory" / "mcp.json"
        for agent in ("cursor", "droid"):
            signup.ms.set_agent_mcp(agent, "https://mcp.example.test/mcp")
        write = signup.ms.write_agent_config

        def read_only(path: Path, text: str) -> None:
            if path == cursor.resolve():
                raise OSError("read-only file system")
            write(path, text)

        with mock.patch.object(signup.ms, "write_agent_config", side_effect=read_only):
            results = {label: (changed, why) for label, changed, why in
                       signup.ms.remove_mcp_entries("api.example.test")}
        self.assertEqual(results["Cursor"], (None, "read-only file system"))
        self.assertEqual(results["Droid"], (droid.resolve(), None))
        self.assertIn("mezmo", json.loads(cursor.read_text())["mcpServers"])
        self.assertNotIn("mezmo", json.loads(droid.read_text())["mcpServers"])


class EnvAgentDetectTests(unittest.TestCase):
    def test_each_agent_counts_as_installed_by_a_binary_or_its_config_folder(self) -> None:
        for agent, (relative, _, _) in ENV_AGENTS.items():
            row = signup.ms.mcp_agent(agent)
            with self.subTest(agent=agent), tempfile.TemporaryDirectory() as root:
                home, empty = Path(root), Path(root) / "bin"
                empty.mkdir()
                env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"), "PATH": str(empty)}
                with mock.patch.dict(os.environ, env):
                    os.environ.pop("COPILOT_HOME", None)
                    self.assertFalse(signup.detected(agent))
                    (home / relative).parent.mkdir(parents=True)
                    self.assertTrue(signup.detected(agent))
                    shutil.rmtree(home / relative.split("/")[0])
                    self.assertFalse(signup.detected(agent))
                    binary = empty / row.binaries[0]
                    binary.write_text("#!/bin/sh\n")
                    binary.chmod(0o755)
                    self.assertTrue(signup.detected(agent))


class WindsurfPathTests(unittest.TestCase):
    def test_windsurf_reads_devins_folder_under_home_and_its_older_folder_counts_as_installed(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            home, empty = Path(root), Path(root) / "bin"
            empty.mkdir()
            env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / "elsewhere"), "PATH": str(empty)}
            with mock.patch.dict(os.environ, env):
                self.assertEqual(signup.ms.mcp_agent("windsurf").config(),
                                 home / ".config" / "devin" / "mcp_config.json")
                self.assertFalse(signup.detected("windsurf"))
                (home / ".codeium" / "windsurf").mkdir(parents=True)
                self.assertTrue(signup.detected("windsurf"))


class CopilotHomeTests(unittest.TestCase):
    def test_copilot_home_moves_its_config(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            home, empty = Path(root), Path(root) / "bin"
            empty.mkdir()
            env = {"HOME": str(home), "COPILOT_HOME": str(home / "copilot-home"), "PATH": str(empty)}
            with mock.patch.dict(os.environ, env):
                self.assertEqual(signup.ms.mcp_agent("copilot").config(), home / "copilot-home" / "mcp-config.json")
                (home / ".copilot").mkdir()
                self.assertFalse(signup.detected("copilot"))
                (home / "copilot-home").mkdir()
                self.assertTrue(signup.detected("copilot"))


class OpenCodeDetectTests(unittest.TestCase):
    def test_opencode_counts_as_installed_by_its_binary_or_its_config_folder(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            xdg, empty = Path(root) / "xdg", Path(root) / "bin"
            empty.mkdir()
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg), "PATH": str(empty)}):
                self.assertFalse(signup.detected("opencode"))
                (xdg / "opencode").mkdir(parents=True)
                self.assertTrue(signup.detected("opencode"))


class RealCodexSetupTests(SignupCase):
    """The token reaches Codex's own setup, which writes its MCP entry with the key left in the store."""

    def test_codex_setup_writes_its_mcp_entry_for_the_saved_token(self) -> None:
        home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home)
        (home / ".mezmo").mkdir(mode=0o700)
        (home / ".mezmo" / "config.json").write_text(json.dumps({"key_store": "file"}))
        codex_home, bin_dir = home / ".codex", home / "bin"
        codex_home.mkdir()
        bin_dir.mkdir()
        fake_codex = bin_dir / "codex"
        fake_codex.write_text("#!/bin/sh\necho 'codex-cli 0.200.0'\n")
        fake_codex.chmod(0o755)
        self.installed = {"claude-code", "codex"}
        path = f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"
        with mock.patch.dict(os.environ, {"HOME": str(home), "CODEX_HOME": str(codex_home), "PATH": path}):
            code, result, err = self.signup("--email", EMAIL, save=signup.save_key)
        self.assertEqual(code, 0, err)
        self.assertEqual(result["agents"][1]["state"], signup.SET_UP, err)
        toml = (codex_home / "config.toml").read_text()
        self.assertIn(f'url = "{self.mcp}"', toml)
        self.assertNotIn(KEY, toml)
        self.assertNotIn(KEY, (codex_home / ".env").read_text())
        host = urlsplit(self.origin).netloc
        self.assertEqual((home / ".mezmo" / "keys" / f"{host.replace(':', '_')}.pat").read_text().strip(), KEY)
        # Codex's setup turned no Governance on: it stays off for this environment.
        config = json.loads((home / ".mezmo" / "config.json").read_text())
        self.assertNotIn(True, config.get("governance", {}).values())
        # Signup's wait, the save path's check, then Codex's own check of the kept token: three empty batches.
        self.assertEqual(len(self.calls("POST", "/v1/audit/events")), 3)


class OpenCodeTests(SignupCase):
    """OpenCode 2.x gets mcp.servers.mezmo, its header read from the token's 0600 file: never the token."""

    def setUp(self) -> None:
        super().setUp()
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home)
        (self.home / ".mezmo").mkdir(mode=0o700)
        self.store = "file"
        (self.home / ".mezmo" / "config.json").write_text(json.dumps({"key_store": self.store}))
        self.config = self.home / "xdg" / "opencode" / "opencode.json"
        self.config.parent.mkdir(parents=True)
        self.installed = {"claude-code", "opencode"}
        self.version = (2, 4, 5)
        env = mock.patch.dict(os.environ, {"HOME": str(self.home), "XDG_CONFIG_HOME": str(self.home / "xdg")})
        env.start()
        self.addCleanup(env.stop)
        signup.ms._cached_key.cache_clear()
        self.host = urlsplit(self.origin).netloc
        self.key_file = self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.pat"

    def setups(self) -> dict:
        def opencode(env, out):
            return signup.set_up_opencode(env, out, version=lambda: self.version)

        return {**signup.SETUPS, "opencode": opencode}

    def run_signup(self, *args: str) -> tuple:
        return self.signup("--email", EMAIL, *args, save=signup.save_key, setups=self.setups())

    def entry(self) -> dict:
        return json.loads(self.config.read_text())["mcp"]["servers"]["mezmo"]

    def test_opencode_gets_the_mcp_entry_with_the_token_read_from_its_file(self) -> None:
        self.config.write_text(json.dumps({"theme": "dark", "mcp": {"servers": {"other": {"type": "local"}}}}))
        code, result, err = self.run_signup()
        self.assertEqual(code, 0, err)
        self.assertEqual(result["agents"][2]["agent"], "opencode")
        self.assertEqual(result["agents"][2]["state"], signup.SET_UP, result["agents"][2])
        self.assertEqual(self.entry(), {"type": "remote", "url": self.mcp,
                                        "headers": {"Authorization": f"Token {{file:{self.key_file}}}"}})
        data = json.loads(self.config.read_text())
        self.assertEqual((data["theme"], data["mcp"]["servers"]["other"]), ("dark", {"type": "local"}))
        self.assertNotIn(KEY, self.config.read_text())
        self.assertEqual(self.key_file.read_text().strip(), KEY)
        self.assertEqual(self.key_file.stat().st_mode & 0o777, 0o600)
        self.assertIn("OpenCode is set up: quit OpenCode and start it again.", result["userMessage"])

    def test_a_mezmo_entry_setup_did_not_write_is_left_alone(self) -> None:
        theirs = {"mcp": {"servers": {"mezmo": {"type": "remote", "url": "https://mcp.example.test/mcp",
                                                "headers": {"Authorization": "Token {env:MY_TOKEN}"}}}}}
        for config in (theirs, {"mcp": {"mezmo": {"type": "remote", "url": "https://mcp.example.test/mcp"}}}):
            with self.subTest(config=config):
                self.app.users.clear()
                self.config.write_text(json.dumps(config))
                code, result, err = self.run_signup("--replace-key")
                self.assertEqual(code, 0, err)
                opencode = result["agents"][2]
                self.assertEqual(opencode["state"], signup.FAILED)
                self.assertIn("already has an MCP server named mezmo that setup did not write", opencode["detail"])
                self.assertEqual(json.loads(self.config.read_text()), config)
                # The other agents and the saved token stay.
                self.assertEqual(result["agents"][0]["state"], signup.SET_UP)
                self.assertTrue(self.key_file.exists())

    def test_opencode_1_is_refused_with_nothing_written(self) -> None:
        self.version = (1, 14, 2)
        code, result, err = self.run_signup()
        self.assertEqual(code, 0, err)
        opencode = result["agents"][2]
        self.assertEqual(opencode["state"], signup.FAILED)
        self.assertIn("OpenCode 1.14.2 is 1.x, and signup sets up only OpenCode 2.x", opencode["detail"])
        self.assertNotIn("nextStep", opencode)
        self.assertFalse(self.config.exists())

    def test_a_config_it_cannot_read_is_never_rewritten(self) -> None:
        self.config.write_text('{ // a comment\n "theme": "dark" }')
        code, result, err = self.run_signup()
        self.assertEqual(code, 0, err)
        self.assertEqual(result["agents"][2]["state"], signup.FAILED)
        self.assertIn("can't be read as JSON", result["agents"][2]["detail"])
        self.assertEqual(self.config.read_text(), '{ // a comment\n "theme": "dark" }')

    def test_a_keychain_token_gets_a_0600_copy_and_a_rerun_keeps_the_entry(self) -> None:
        keychain = {}
        signup.ms.write_config({"key_store": signup.ms.KEYCHAIN})

        def read_key(store, kind, host):
            return keychain.get((kind, host))

        def security(args, stdin=""):
            # `security -i` with add-generic-password on stdin: the Keychain takes the -w value.
            account, key = re.search(r'-a "([^"]+)".* -w "([^"]+)"', stdin).groups()
            host, kind = account.rsplit(" ", 1)
            keychain[(kind, host)] = key
            return subprocess.CompletedProcess(args, 0, "", "")

        with mock.patch.object(signup.ms, "read_key", read_key), mock.patch.object(signup.ms, "_run", security):
            code, result, err = self.run_signup()
            self.assertEqual(code, 0, err)
            self.assertEqual(result["agents"][2]["state"], signup.SET_UP, result["agents"][2])
            self.assertEqual(self.key_file.read_text().strip(), KEY)
            # A second run with a new token rewrites the copy: the copy and the Keychain never disagree.
            self.app.users.clear()
            code, result, err = self.run_signup("--replace-key")
            self.assertEqual(code, 0, err)
            self.assertEqual(result["agents"][2]["state"], signup.SET_UP, result["agents"][2])
            self.assertEqual(self.key_file.read_text().strip(), keychain[("pat", self.host)])


class SessionSecretTests(unittest.TestCase):
    """Each secret signup holds is masked from the moment it arrives: a reply may quote it in an error."""

    @staticmethod
    def reply(status: int, body: bytes, headers: list) -> mock.Mock:
        message = http.client.HTTPMessage()
        for name, value in headers:
            message[name] = value
        return mock.Mock(status=status, headers=message, read=mock.Mock(return_value=body))

    def test_a_session_cookie_is_masked_once_set(self) -> None:
        s = signup.Session("https://app.example.test")
        cookie = "example-session-cookie-1"
        reply = self.reply(200, b"{}", [("Set-Cookie", f"sid={cookie}; Path=/")])
        s.opener = mock.Mock(open=mock.Mock(return_value=reply))
        s.call("GET", "/")
        self.assertEqual(signup.so.mask(f": request failed (session={cookie})"), ": request failed (session=***)")

    def test_a_csrf_token_is_masked_once_read(self) -> None:
        s = signup.Session("https://app.example.test")
        token = "example-csrf-token-1"
        page = f'<html><head><meta name="csrf-token" content="{token}"></head></html>'.encode()
        s.opener = mock.Mock(open=mock.Mock(return_value=self.reply(200, page, [])))
        s.page_csrf("/account/signin", "sign-in page")
        self.assertEqual(s.csrf, token)
        self.assertEqual(signup.so.mask(f"bad token {token}"), "bad token ***")

    def test_a_password_from_the_environment_is_masked_once_taken(self) -> None:
        password = "example-env-password-1"
        signup.Prompt({signup.PASSWORD_ENV: password})
        self.assertEqual(signup.so.mask(f"echo {password}"), "echo ***")


class CommandTests(unittest.TestCase):
    def test_the_launcher_runs_signup_and_refuses_production_as_one_json_object(self) -> None:
        with tempfile.TemporaryDirectory() as home:
            result = subprocess.run(
                [str(TOOLS.parent / "mezmo-governance"), "signup", "--json", "--email", EMAIL],
                env={"PATH": os.environ["PATH"], "HOME": home}, cwd=home,
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        stop = json.loads(result.stdout)
        self.assertEqual((stop["ok"], stop["command"]), (False, "signup"))
        self.assertIn("dev and preview path", stop["userMessage"])
        self.assertNotIn(EMAIL, result.stdout + result.stderr)
        listed = subprocess.run([str(TOOLS.parent / "mezmo-governance"), "help"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=60, check=False)
        self.assertIn("signup [option...]       dev and preview only", listed.stdout)
        self.assertIn("no Governance agent or key", listed.stdout)

    def test_a_bad_option_with_json_is_one_json_object(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = signup.main(["--json", "--test-run", "Bad_Run"], environ={}, prompt=Prompt({}))
        stop = json.loads(out.getvalue())
        self.assertEqual((code, stop["nextStep"]), (1, signup.LAUNCHER + " signup --help"))
        self.assertIn("--test-run must be", stop["failed"])
        for args in (["--json", "--frobnicate"], ["--json", "--email"], ["--json", "--teardown", NEW_ACCT],
                     ["--email", "a@example.test", "--json", "extra"]):
            with self.subTest(args=args):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = signup.main(args, environ={}, prompt=Prompt({}))
                self.assertEqual(code, 2, err.getvalue())
                stop = json.loads(out.getvalue())
                self.assertEqual((stop["ok"], stop["command"], stop["nextStep"]),
                                 (False, "signup", signup.LAUNCHER + " signup --help"))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = signup.main(["--frobnicate"], environ={}, prompt=Prompt({}))
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertIn("--frobnicate", err.getvalue())

    def test_signup_shows_what_leaves_the_machine_before_it_asks_anything(self) -> None:
        err = io.StringIO()
        prompt = Prompt({})
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            signup.main([], environ={}, prompt=prompt, url_source=lambda _: "https://mcp.preview.mezmo.it/mcp",
                        app_probe=lambda _: True, held=lambda kind, host: False)
        self.assertIn("what leaves this machine and why", err.getvalue())
        self.assertEqual(prompt.asked, ["Your email address for Mezmo: "])


if __name__ == "__main__":
    unittest.main()
