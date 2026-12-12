"""Tests for save-key --kind pat --sign-in: sign in in the browser, mint a personal access token, save it.

Mezmo and the browser are fakes. The browser fake calls the loopback callback for real, on 127.0.0.1.
"""

import contextlib
import datetime
import hashlib
import http.client
import io
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import mezmo_env  # noqa: E402
import mezmo_settings as ms  # noqa: E402
import mezmo_setup as setup  # noqa: E402
import setup_notice  # noqa: E402

MCP_URL = mezmo_env.MCP_URL
API = mezmo_env.API_URL
HOST = mezmo_env.API_HOST
IDENTITY = "https://identity.example.test"
MINTED = "sta_" + "a1" * 20
OAUTH = "sto_" + "b2" * 20
REFRESH = "str_" + "c3" * 20
SECRETS = (MINTED, OAUTH, REFRESH)


def account_id(name):  # type: ignore[no-untyped-def]
    """The 24-hex account_id Mezmo lists for the account with short id NAME."""
    return hashlib.sha256(name.encode()).hexdigest()[:24]


class FakeMezmo:
    """Mezmo's discovery, OAuth, role, token and ledger answers, by method and URL; records every call."""

    def __init__(self, ledger=((202, '{"accepted": 0}'),), scope="access_token:write role:read", answers=None,
                 accounts=None):
        self.calls = []
        # The account each key belongs to, for GET /v3/auth/token with that key; any other key gets 401.
        self.accounts = dict(accounts or {})
        self.ledger = list(ledger)
        self.answers = {
            ("GET", "https://mcp.example.test/.well-known/oauth-protected-resource/mcp"):
                (200, json.dumps({"resource": MCP_URL, "authorization_servers": [IDENTITY]})),
            ("GET", IDENTITY + "/.well-known/oauth-authorization-server"): (200, json.dumps({
                "issuer": IDENTITY, "authorization_endpoint": IDENTITY + "/authorize",
                "token_endpoint": IDENTITY + "/token", "registration_endpoint": IDENTITY + "/register",
                "revocation_endpoint": IDENTITY + "/revoke", "code_challenge_methods_supported": ["S256"],
            })),
            ("POST", IDENTITY + "/register"): (201, json.dumps({"client_id": "client-1"})),
            ("POST", IDENTITY + "/token"): (200, json.dumps({
                "access_token": OAUTH, "refresh_token": REFRESH, "token_type": "Bearer", "scope": scope,
            })),
            ("GET", API + "/v3/auth/role"): (200, json.dumps({"data": [
                {"role_id": "role-admin", "slug": "admin", "system": True},
                {"role_id": "role-custom", "slug": "readonly", "system": False},
                {"role_id": "role-readonly", "slug": "readonly", "system": True},
            ]})),
            ("POST", API + "/v3/auth/token"): (201, json.dumps({"data": {"token_id": "token-1", "access_key": MINTED}})),
            ("DELETE", API + "/v3/auth/token/token-1"): (204, ""),
            ("POST", IDENTITY + "/revoke"): (200, ""),
        }
        self.answers.update(answers or {})

    def __call__(self, method, url, headers, body=None, timeout=None):  # type: ignore[no-untyped-def]
        self.calls.append((method, url, dict(headers), body))
        if (method, url) == ("POST", API + ms.LEDGER_PATH):
            answer = self.ledger.pop(0) if len(self.ledger) > 1 else self.ledger[0]
        elif (method, url) == ("GET", API + "/v3/auth/token") and (method, url) not in self.answers:
            account = self.accounts.get(dict(headers).get("Authorization", "").partition(" ")[2])
            answer = (200, json.dumps({"data": [{"token_id": "t", "account_id": account_id(account)}]})) \
                if account else (401, '{"error": "Unauthorized"}')
        elif method == "GET" and url.startswith(API + "/v3/auth/account/") and (method, url) not in self.answers:
            # The account a token's account_id names, by its short id.
            names = {account_id(name): name for name in self.accounts.values()}
            name = names.get(url.rsplit("/", 1)[1])
            answer = (200, json.dumps({"data": {"account": name, "company": ""}})) if name else \
                (404, '{"error": "Not Found"}')
        elif (method, url) not in self.answers:
            raise AssertionError(f"unexpected call {method} {url}")
        else:
            answer = self.answers[(method, url)]
        if isinstance(answer, list):
            # One answer per call, the last one repeated.
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if callable(answer):
            # An answer made from the request, such as one that echoes it.
            answer = answer(method, url, headers, body)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def called(self, method, url):  # type: ignore[no-untyped-def]
        return [call for call in self.calls if call[0] == method and call[1] == url]

    def form(self, url):  # type: ignore[no-untyped-def]
        return [urllib.parse.parse_qs(call[3].decode()) for call in self.called("POST", url)]


class FakeBrowser:
    """Opens nothing: calls the redirect URI the way the browser would after consent."""

    def __init__(self, answer=None, state=None):
        self.answer, self.state, self.opened, self.replies = answer, state, [], []

    def __call__(self, url):  # type: ignore[no-untyped-def]
        self.opened.append(url)
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        params = dict(self.answer or {"code": "code-1"})
        params["state"] = self.state or query["state"][0]
        target = query["redirect_uri"][0] + "?" + urllib.parse.urlencode(params)

        def visit() -> None:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(target, timeout=10) as reply:
                    self.replies.append((reply.status, reply.read().decode()))
            except urllib.error.HTTPError as error:
                self.replies.append((error.code, error.read().decode()))

        threading.Thread(target=visit, daemon=True).start()
        return True


class SignInTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.home = pathlib.Path(tempfile.mkdtemp())
        self.cwd = self.home / "project"
        self.cwd.mkdir()
        env = patch.dict(os.environ, mezmo_env.clean_environment(
            str(self.home), CLAUDE_CONFIG_DIR=str(self.home / ".claude"),
            MEZMO_GOVERNANCE_STATE_DIR=str(self.home / "sessions"),
        ), clear=True)
        env.start()
        self.addCleanup(env.stop)
        ms._cached_key.cache_clear()
        managed = patch.object(setup_notice, "managed_dir", lambda: self.home / "managed")
        managed.start()
        self.addCleanup(managed.stop)
        # Keys go to the file store under this HOME, never the Keychain.
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        sleep = patch("time.sleep")
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)

    def sign_in(self, *extra, mezmo=None, browser=None):  # type: ignore[no-untyped-def]
        self.mezmo = mezmo or FakeMezmo()
        self.browser = browser or FakeBrowser()
        out, err = io.StringIO(), io.StringIO()
        with patch("webbrowser.open", self.browser), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = setup.main(["save-key", "--kind", "pat", "--sign-in", *extra], send=self.mezmo, cwd=self.cwd)
        self.out, self.err = out.getvalue(), err.getvalue()
        return code

    def assert_no_secret_shown(self) -> None:
        for secret in SECRETS:
            self.assertNotIn(secret, self.out + self.err)
            self.assertNotIn(secret[:4] + "…" + secret[-4:], self.out + self.err)

    def saved(self):  # type: ignore[no-untyped-def]
        ms._cached_key.cache_clear()
        return ms.read_key(ms.KEY_FILE, ms.PAT, HOST)


class SignInTests(SignInTestCase):
    def test_sign_in_mints_a_readonly_token_and_saves_it_without_showing_it(self) -> None:
        now = datetime.datetime.now(datetime.timezone.utc)
        self.assertEqual(self.sign_in(), 0, self.err)
        self.assertEqual(self.saved(), MINTED)
        self.assert_no_secret_shown()

        # The browser was sent to the authorization endpoint with PKCE, for the two scopes only.
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.browser.opened[0]).query)
        self.assertTrue(self.browser.opened[0].startswith(IDENTITY + "/authorize?"))
        self.assertEqual(query["scope"], ["access_token:write role:read"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["response_type"], ["code"])
        self.assertIn(self.browser.opened[0], self.out, "the URL is printed for a browser that doesn't open")
        self.assertEqual(self.browser.replies[0][0], 200)

        # A public client on a loopback redirect, for those two scopes.
        registered = json.loads(self.mezmo.called("POST", IDENTITY + "/register")[0][3])
        self.assertEqual(registered["token_endpoint_auth_method"], "none")
        self.assertEqual(registered["scope"], "access_token:write role:read")
        redirect = urllib.parse.urlsplit(registered["redirect_uris"][0])
        self.assertEqual((redirect.scheme, redirect.hostname, redirect.path), ("http", "127.0.0.1", "/callback"))

        # The code is exchanged with the verifier whose challenge the browser carried.
        exchange = self.mezmo.form(IDENTITY + "/token")[0]
        self.assertEqual(exchange["grant_type"], ["authorization_code"])
        self.assertEqual(exchange["code"], ["code-1"])
        self.assertEqual(exchange["client_id"], ["client-1"])
        import base64
        challenge = base64.urlsafe_b64encode(hashlib.sha256(exchange["code_verifier"][0].encode()).digest())
        self.assertEqual(query["code_challenge"], [challenge.decode().rstrip("=")])

        # The new token carries the system Readonly role, not the user's own rights, and expires in 30 days.
        method, url, headers, body = self.mezmo.called("POST", API + "/v3/auth/token")[0]
        self.assertEqual(headers["Authorization"], "Bearer " + OAUTH)
        minted = json.loads(body)
        self.assertEqual(minted["roles"], ["role-readonly"])
        expires = datetime.datetime.strptime(minted["expire_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
        self.assertGreater(expires - now, datetime.timedelta(days=30))
        self.assertLess(expires - now, datetime.timedelta(days=30, hours=1))

        # The ledger check used the new token; the sign-in's tokens were revoked; nothing was deleted.
        self.assertEqual(self.mezmo.called("POST", API + ms.LEDGER_PATH)[0][2]["Authorization"], "Token " + MINTED)
        revoked = [form["token"][0] for form in self.mezmo.form(IDENTITY + "/revoke")]
        self.assertEqual(sorted(revoked), sorted([OAUTH, REFRESH]))
        self.assertEqual(self.mezmo.called("DELETE", API + "/v3/auth/token/token-1"), [])
        self.assertIn("Readonly", self.out)

    def test_a_new_token_refused_at_first_is_checked_again(self) -> None:
        refused = (403, '{"code": "EACCESS", "error": "Insufficient Permissions"}')
        mezmo = FakeMezmo(ledger=(refused, refused, (202, '{"accepted": 0}')))
        self.assertEqual(self.sign_in(mezmo=mezmo), 0, self.err)
        self.assertEqual(self.saved(), MINTED)
        self.assertEqual(len(mezmo.called("POST", API + ms.LEDGER_PATH)), 3)
        self.assertEqual([call.args[0] for call in self.sleep.call_args_list], [1.0, 2.0])
        self.assert_no_secret_shown()

    def test_a_token_still_refused_after_15_seconds_is_deleted_and_nothing_is_saved(self) -> None:
        mezmo = FakeMezmo(ledger=((403, '{"code": "EACCESS"}'),))
        self.assertEqual(self.sign_in(mezmo=mezmo), 1)
        self.assertIsNone(self.saved())
        self.assertEqual(sum(call.args[0] for call in self.sleep.call_args_list), 15.0)
        delete = mezmo.called("DELETE", API + "/v3/auth/token/token-1")
        self.assertEqual(len(delete), 1)
        # A bodiless DELETE with a JSON content type is refused (FST_ERR_CTP_EMPTY_JSON_BODY).
        self.assertNotIn("Content-Type", delete[0][2])
        self.assertIsNone(delete[0][3])
        self.assertEqual(len(mezmo.called("POST", IDENTITY + "/revoke")), 2)
        self.assertIn("Nothing was saved", self.err)
        self.assert_no_secret_shown()

    def test_a_token_the_store_write_was_called_for_is_never_deleted(self) -> None:
        # Once the store write runs, the store may hold the new token over the old one, whatever it returned or
        # what a read says later: secret-tool's lookup exits 1 for a locked keyring as for a missing key.
        for name, patches in (
                ("store took it, lookup says absent", (patch.object(ms, "write_config", side_effect=OSError("disk")),
                                                       patch.object(ms, "read_key", return_value=None))),
                ("store write refused", (patch.object(ms, "write_key", side_effect=ms.SettingsError("locked")),))):
            with self.subTest(name):
                ms.delete_key(ms.KEY_FILE, ms.PAT, HOST)
                with contextlib.ExitStack() as stack:
                    for each in patches:
                        stack.enter_context(each)
                    self.assertEqual(self.sign_in(), 1)
                self.assertEqual(self.mezmo.called("DELETE", API + "/v3/auth/token/token-1"), [])
                self.assertIn("may be saved here", self.out)
                self.assertEqual(len(self.mezmo.called("POST", IDENTITY + "/revoke")), 2)
                self.assert_no_secret_shown()

    def test_a_token_the_store_took_is_kept_when_a_later_step_fails(self) -> None:
        # The Keychain has it; deleting it in Mezmo would leave a dead token saved.
        with patch.object(ms, "write_config", side_effect=OSError("disk full")):
            self.assertEqual(self.sign_in(), 1)
        self.assertEqual(self.saved(), MINTED)
        self.assertEqual(self.mezmo.called("DELETE", API + "/v3/auth/token/token-1"), [])
        self.assertIn("disk full", self.err)
        self.assert_no_secret_shown()

    def test_an_interrupt_after_the_mint_deletes_the_new_token(self) -> None:
        with patch.object(setup, "save_key", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.sign_in()
        self.assertEqual(len(self.mezmo.called("DELETE", API + "/v3/auth/token/token-1")), 1)
        self.assertEqual(len(self.mezmo.called("POST", IDENTITY + "/revoke")), 2)

    def test_expiry_is_a_flag_of_one_to_365_days(self) -> None:
        now = datetime.datetime.now(datetime.timezone.utc)
        self.assertEqual(self.sign_in("--expire-days", "1"), 0, self.err)
        minted = json.loads(self.mezmo.called("POST", API + "/v3/auth/token")[0][3])
        expires = datetime.datetime.strptime(minted["expire_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
        # The service refuses under one day, counted when it gets the request: a few minutes to spare.
        self.assertGreater(expires - now, datetime.timedelta(days=1, minutes=1))
        for days in ("0", "366", "x"):
            with self.subTest(days=days), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    self.sign_in("--expire-days", days)
                self.assertEqual(self.mezmo.calls, [])

    def test_sign_in_is_only_for_the_personal_access_token(self) -> None:
        self.assertEqual(self.sign_in_kind("governance"), 1)
        self.assertIn("--kind pat", self.err)
        self.assertEqual(self.mezmo.calls, [])

    def sign_in_kind(self, kind):  # type: ignore[no-untyped-def]
        self.mezmo = FakeMezmo()
        err = io.StringIO()
        with patch("webbrowser.open", FakeBrowser()), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(err):
            code = setup.main(["save-key", "--kind", kind, "--sign-in"], send=self.mezmo, cwd=self.cwd)
        self.err = err.getvalue()
        return code

    def test_sign_in_here_saves_for_the_token_s_account_and_names_it(self) -> None:
        # --here works as with a copied token: the token's own account, named in this project's settings.
        self.assertEqual(self.sign_in("--here", mezmo=FakeMezmo(accounts={MINTED: "acct-a"})), 0, self.err)
        ms._cached_key.cache_clear()
        self.assertEqual(ms.read_key(ms.KEY_FILE, ms.PAT, HOST + "#acct-a"), MINTED)
        self.assertIsNone(self.saved(), "saved for the account, not for the environment alone")
        local = json.loads((self.cwd / ".claude" / "settings.local.json").read_text())["env"]
        self.assertEqual(local, {"MEZMO_ACCOUNT": "acct-a", "MEZMO_MCP_URL": MCP_URL})
        self.assert_no_secret_shown()

    def test_sign_in_here_without_the_token_s_account_deletes_it(self) -> None:
        # The account can't be named without Mezmo's answer: nothing is saved, and the new token goes again.
        self.assertEqual(self.sign_in("--here"), 1)
        self.assertIsNone(self.saved())
        self.assertFalse((self.cwd / ".claude" / "settings.local.json").exists())
        self.assertEqual(len(self.mezmo.called("DELETE", API + "/v3/auth/token/token-1")), 1)
        self.assert_no_secret_shown()

    def test_a_key_file_and_sign_in_are_not_both_taken(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.sign_in("--key-file", str(self.home / "key"))


class SignInRefusalTests(SignInTestCase):
    def test_a_role_that_cannot_make_tokens_asks_for_readonly_and_mints_nothing(self) -> None:
        mezmo = FakeMezmo(scope="board:read")
        self.assertEqual(self.sign_in(mezmo=mezmo), 1)
        self.assertIn("Readonly", self.err)
        self.assertEqual(mezmo.called("POST", API + "/v3/auth/token"), [])
        self.assertEqual(len(mezmo.called("POST", IDENTITY + "/revoke")), 2)
        self.assertIsNone(self.saved())

    def test_a_denied_consent_stops_before_any_token(self) -> None:
        browser = FakeBrowser(answer={"error": "access_denied"})
        self.assertEqual(self.sign_in(browser=browser), 1)
        self.assertIn("access_denied", self.err)
        self.assertEqual(self.mezmo.called("POST", IDENTITY + "/token"), [])

    def test_a_callback_with_a_non_ascii_state_is_refused_cleanly(self) -> None:
        browser = FakeBrowser(state="\u00e9tat")
        with patch("mezmo_signin.SIGN_IN_SECONDS", 1.0):
            self.assertEqual(self.sign_in(browser=browser), 1)
        self.assertEqual(browser.replies[0][0], 400)
        self.assertNotIn("Traceback", self.err)
        self.assertEqual(self.mezmo.called("POST", IDENTITY + "/token"), [])

    def test_a_callback_with_another_state_is_refused(self) -> None:
        browser = FakeBrowser(state="not-the-state")
        with patch("mezmo_signin.SIGN_IN_SECONDS", 1.0):
            self.assertEqual(self.sign_in(browser=browser), 1)
        self.assertEqual(browser.replies[0][0], 400)
        self.assertEqual(self.mezmo.called("POST", IDENTITY + "/token"), [])
        self.assertIn("didn't finish", self.err)

    def test_an_authorization_server_that_names_another_issuer_is_refused(self) -> None:
        mezmo = FakeMezmo(answers={("GET", IDENTITY + "/.well-known/oauth-authorization-server"): (200, json.dumps({
            "issuer": "https://identity.other.test", "authorization_endpoint": IDENTITY + "/authorize",
            "token_endpoint": IDENTITY + "/token", "registration_endpoint": IDENTITY + "/register",
        }))})
        self.assertEqual(self.sign_in(mezmo=mezmo), 1)
        self.assertIn("issuer", self.err)
        self.assertEqual(mezmo.called("POST", IDENTITY + "/register"), [])

    def test_an_environment_that_does_not_offer_sign_in_says_so_in_one_line(self) -> None:
        resource = ("GET", "https://mcp.example.test/.well-known/oauth-protected-resource/mcp")
        ms.write_key(ms.KEY_FILE, ms.PAT, HOST, "sta_kept")
        for name, answer in (("404", (404, '{"error": "Not Found"}')),
                             ("no servers", (200, json.dumps({"resource": MCP_URL}))),
                             ("empty servers", (200, json.dumps({"authorization_servers": []})))):
            with self.subTest(name):
                mezmo = FakeMezmo(answers={resource: answer})
                self.assertEqual(self.sign_in(mezmo=mezmo), 1)
                lines = self.err.strip().splitlines()
                self.assertEqual(lines, [
                    "Error: Sign-in isn't available for this Mezmo environment yet. Use the key file or paste a "
                    "token from User Preferences > Access Tokens instead."])
                self.assertEqual(len(mezmo.calls), 1, "no call after the lookup")
                self.assertEqual(self.browser.opened, [])
                self.assertEqual(self.saved(), "sta_kept")

    def test_a_plain_http_authorization_server_is_refused(self) -> None:
        mezmo = FakeMezmo(answers={("GET", "https://mcp.example.test/.well-known/oauth-protected-resource/mcp"): (
            200, json.dumps({"authorization_servers": ["http://identity.example.test"]}))})
        self.assertEqual(self.sign_in(mezmo=mezmo), 1)
        self.assertIn("https://", self.err)
        self.assertEqual(len(mezmo.calls), 1)

    def test_an_environment_without_client_registration_says_to_make_a_token_by_hand(self) -> None:
        mezmo = FakeMezmo(answers={("POST", IDENTITY + "/register"): (404, json.dumps({
            "error": "not_found", "error_description": "Dynamic client registration is not enabled"}))})
        self.assertEqual(self.sign_in(mezmo=mezmo), 1)
        self.assertIn("User Preferences > Access Tokens", self.err)

    def test_a_user_without_the_readonly_role_is_told_and_nothing_is_saved(self) -> None:
        mezmo = FakeMezmo(answers={("POST", API + "/v3/auth/token"): (403, json.dumps({
            "code": "EACCESS", "error": "Access denied to some of the roles"}))})
        self.assertEqual(self.sign_in(mezmo=mezmo), 1)
        self.assertIn("Access denied to some of the roles", self.err)
        self.assertEqual(len(mezmo.called("POST", IDENTITY + "/revoke")), 2)
        self.assertIsNone(self.saved())
        self.assert_no_secret_shown()

class SignInFailurePathTests(SignInTestCase):
    """The minted token on failure paths: never shown, always cleaned up, the original error kept."""

    def test_a_ledger_answer_that_echoes_the_token_is_shown_redacted(self) -> None:
        for name, body in (("whole", f'{{"error": "bad header", "authorization": "Token {MINTED}"}}'),
                           ("cut at 200", "x" * 190 + MINTED)):
            with self.subTest(name):
                mezmo = FakeMezmo(ledger=((500, body),))
                self.assertEqual(self.sign_in(mezmo=mezmo), 1)
                self.assert_no_secret_shown()
                self.assertNotIn(MINTED[:8], self.out + self.err)
                self.assertEqual(len(mezmo.called("DELETE", API + "/v3/auth/token/token-1")), 1)

    def test_oauth_error_answers_that_echo_a_token_are_shown_redacted(self) -> None:
        echo = json.dumps({"error": "bad request", "message": f"Bearer {OAUTH} refresh {REFRESH}"})
        for name, call, answer in (
                ("role list", ("GET", API + "/v3/auth/role"), (500, echo)),
                ("mint", ("POST", API + "/v3/auth/token"), (500, echo)),
                ("mint, token in a refusal", ("POST", API + "/v3/auth/token"),
                 (400, json.dumps({"data": {"token_id": "token-1", "access_key": MINTED}})))):
            with self.subTest(name):
                mezmo = FakeMezmo(answers={call: answer})
                self.assertEqual(self.sign_in(mezmo=mezmo), 1)
                self.assertTrue(self.err.startswith("Error: "), self.err)
                self.assert_no_secret_shown()
                self.assertEqual(len(mezmo.called("POST", IDENTITY + "/revoke")), 2)

    def test_a_cleanup_error_keeps_the_original_error_and_still_revokes(self) -> None:
        refused = (403, '{"code": "EACCESS"}')
        delete = ("DELETE", API + "/v3/auth/token/token-1")
        token = ("POST", API + "/v3/auth/token")
        revoke = ("POST", IDENTITY + "/revoke")
        for name, answers in (
                ("delete cut short", {delete: http.client.IncompleteRead(b"")}),
                ("token id that can't go in a URL", {token: (201, json.dumps(
                    {"data": {"token_id": "\ud800", "access_key": MINTED}}))}),
                ("first revocation cut short", {revoke: [http.client.IncompleteRead(b""), (200, "")]})):
            with self.subTest(name):
                mezmo = FakeMezmo(ledger=(refused,), answers=answers)
                self.assertEqual(self.sign_in(mezmo=mezmo), 1)
                self.assertIn("rejected the personal access token", self.out)
                self.assertTrue(self.err.startswith("Error: Nothing was saved."), self.err)
                self.assertEqual(len(mezmo.called(*revoke)), 2)
                if name != "first revocation cut short":
                    self.assertIn("Claude Code setup", self.out)
                    self.assertIn("User Preferences > Access Tokens", self.out)
                self.assert_no_secret_shown()

    def test_a_key_store_that_cannot_be_read_back_keeps_the_token_and_says_it_may_be_saved(self) -> None:
        # Deleting a token the store may hold would leave a dead key saved over the old one: unknown deletes
        # nothing, and never claims the token is saved.
        mezmo = FakeMezmo()
        with patch.object(ms, "write_config", side_effect=OSError("disk full")), \
                patch.object(ms, "read_key", side_effect=OSError("security exited 51")):
            self.assertEqual(self.sign_in(mezmo=mezmo), 1)
        self.assertEqual(mezmo.called("DELETE", API + "/v3/auth/token/token-1"), [])
        self.assertNotIn("is saved here", self.out)
        self.assertIn("may be saved here", self.out)
        self.assertIn("status", self.out)
        self.assertIn("User Preferences > Access Tokens", self.out)
        self.assertEqual(len(mezmo.called("POST", IDENTITY + "/revoke")), 2)
        self.assert_no_secret_shown()

    def test_a_locked_store_before_any_write_deletes_and_never_says_saved(self) -> None:
        # The ledger refused the token, so no store write started: delete it, whatever a read says.
        mezmo = FakeMezmo(ledger=((403, '{"code": "EACCESS"}'),))
        with patch.object(ms, "read_key", side_effect=OSError("security exited 51")):
            self.assertEqual(self.sign_in(mezmo=mezmo), 1)
        self.assertEqual(len(mezmo.called("DELETE", API + "/v3/auth/token/token-1")), 1)
        self.assertNotIn("saved here", self.out)

    def test_a_token_nested_in_an_error_answer_is_never_shown(self) -> None:
        # Mint's error comes before the new token is known, the exchange's before the sign-in's tokens are.
        mint, token = ("POST", API + "/v3/auth/token"), ("POST", IDENTITY + "/token")
        for name, call, body in (
                ("mint, under message", mint, {"message": {"access_key": MINTED}}),
                ("mint, under error.reason", mint, {"error": {"reason": {"data": {"access_key": MINTED}}}}),
                ("exchange, under message", token, {"message": {"access_token": OAUTH, "refresh_token": REFRESH}}),
                ("exchange, under error.reason", token, {"error": {"reason": f"{OAUTH} {REFRESH}"}})):
            with self.subTest(name):
                mezmo = FakeMezmo(answers={call: (500 if call == mint else 400, json.dumps(body))})
                self.assertEqual(self.sign_in(mezmo=mezmo), 1)
                self.assertTrue(self.err.startswith("Error: "), self.err)
                self.assert_no_secret_shown()

    def test_a_gateway_failure_on_the_mint_names_the_token_it_may_have_made(self) -> None:
        for status in (502, 503, 504):
            with self.subTest(status=status):
                mezmo = FakeMezmo(answers={("POST", API + "/v3/auth/token"): (status, "Bad Gateway")})
                self.assertEqual(self.sign_in(mezmo=mezmo), 1)
                self.assertIn("If one named 'Claude Code setup ", self.err)
                self.assertIn("User Preferences > Access Tokens", self.err)
                self.assertNotIn("Nothing was saved", self.err)

    def test_a_ledger_answer_cut_short_is_a_plain_failure(self) -> None:
        mezmo = FakeMezmo(ledger=(http.client.IncompleteRead(b""),))
        self.assertEqual(self.sign_in(mezmo=mezmo), 1)
        self.assertIn("Couldn't reach Mezmo", self.out)
        self.assertTrue(self.err.startswith("Error: Nothing was saved."), self.err)
        self.assertEqual(len(mezmo.called("DELETE", API + "/v3/auth/token/token-1")), 1)

    def test_hidden_blanks_a_token_wherever_a_text_is_cut(self) -> None:
        import mezmo_signin
        hidden = mezmo_signin.Hidden()
        hidden.add(MINTED, OAUTH, None, "", "short")
        self.assertEqual(hidden.values, [MINTED, OAUTH], "nothing empty or under 8 characters")
        for cut in range(len(MINTED) + 1):
            with self.subTest(cut=cut):
                text = hidden.redact("x" * 3 + MINTED[:cut] + " then " + OAUTH + OAUTH)
                self.assertNotIn(MINTED[:max(cut, 8)], text)
                self.assertNotIn(OAUTH[:8], text)
        self.assertEqual(hidden.redact(""), "")
        self.assertEqual(mezmo_signin.Hidden().redact("plain"), "plain")
        # A Mezmo token none was told of, whole or cut short, of each kind.
        for prefix in ("sta_", "sts_", "ste_", "str_", "sto_"):
            for size in (1, 8, 40, 41):
                with self.subTest(prefix=prefix, size=size):
                    self.assertEqual(mezmo_signin.Hidden().redact(f"a {prefix}{'9f' * size} b"), "a [hidden] b")
        self.assertEqual(mezmo_signin._reason(json.dumps({"message": {"access_key": MINTED}})), "no reason given")
        self.assertEqual(mezmo_signin._reason(json.dumps({"error": "denied", "message": ["x"]})), "denied")

    def test_an_issuer_with_a_trailing_slash_is_taken(self) -> None:
        meta = json.loads(FakeMezmo().answers[("GET", IDENTITY + "/.well-known/oauth-authorization-server")][1])
        mezmo = FakeMezmo(answers={
            ("GET", "https://mcp.example.test/.well-known/oauth-protected-resource/mcp"):
                (200, json.dumps({"authorization_servers": [IDENTITY + "/"]})),
            ("GET", IDENTITY + "/.well-known/oauth-authorization-server"):
                (200, json.dumps({**meta, "issuer": IDENTITY + "/"})),
        })
        self.assertEqual(self.sign_in(mezmo=mezmo), 0, self.err)
        self.assertEqual(self.saved(), MINTED)




CODE = "authorization-code-" + "5e" * 16
CLIENT_SECRET = "client-secret-" + "7a" * 16
REGISTRATION_TOKEN = "registration-access-" + "6f" * 16


class SignInEchoTests(SignInTestCase):
    """Every credential the sign-in holds (the code, PKCE verifier, state, a client secret or registration
    access token Mezmo hands out, the OAuth and minted tokens) is blanked before a line can quote a Mezmo
    error answer or a network error that echoes the request."""

    REGISTER = ("POST", IDENTITY + "/register")
    EXCHANGE = ("POST", IDENTITY + "/token")
    ROLES = ("GET", API + "/v3/auth/role")
    MINT = ("POST", API + "/v3/auth/token")

    @staticmethod
    def echo(status, shape, extra=()):  # type: ignore[no-untyped-def]
        """An answer that quotes the request's body and Authorization header back, plus extra."""

        def answer(method, url, headers, body=None):  # type: ignore[no-untyped-def]
            text = " ".join([(body or b"").decode(), dict(headers).get("Authorization", ""), *extra])
            if shape == "network":
                raise OSError(f"connection reset after {text}")
            if shape == "json":
                return status, json.dumps({"error": "invalid_request", "error_description": text})
            return status, text

        return answer

    def in_hand(self):  # type: ignore[no-untyped-def]
        """The credentials this sign-in held by the time it stopped."""
        values = list(SECRETS)
        if self.browser.opened:
            values += [CODE, urllib.parse.parse_qs(urllib.parse.urlsplit(self.browser.opened[0]).query)["state"][0]]
        for form in self.mezmo.form(IDENTITY + "/token"):
            values += form["code_verifier"]
        return values

    def test_no_credential_shows_when_an_answer_echoes_the_request(self) -> None:
        registered = (201, json.dumps({"client_id": "client-1", "client_secret": CLIENT_SECRET,
                                       "registration_access_token": REGISTRATION_TOKEN}))
        issued = (CLIENT_SECRET, REGISTRATION_TOKEN)
        cases = [(self.REGISTER, 400, ())] + [(call, 400, issued) for call in (self.EXCHANGE, self.ROLES, self.MINT)]
        cases.append((self.MINT, 500, issued))
        for call, status, extra in cases:
            for shape in ("text", "json", "network"):
                with self.subTest(call=call, status=status, shape=shape):
                    answers = {call: self.echo(status, shape, extra)}
                    if call != self.REGISTER:
                        answers[self.REGISTER] = registered
                    code = self.sign_in(mezmo=FakeMezmo(answers=answers), browser=FakeBrowser(answer={"code": CODE}))
                    self.assertEqual(code, 1, self.err)
                    self.assertTrue(self.err.startswith("Error: "), self.err)
                    # The authorization URL carries the state by design: the browser needs it.
                    shown = "\n".join(line for line in (self.out + self.err).splitlines()
                                      if not self.browser.opened or line != self.browser.opened[0])
                    held = self.in_hand() + ([*issued] if call != self.REGISTER else [])
                    self.assertEqual(len(held), len(SECRETS) if call == self.REGISTER else len(SECRETS) + 5)
                    for value in held:
                        self.assertNotIn(value, shown)
                        self.assertNotIn(value[:12], shown)


class SavedEventsFollowTheNewTokenTests(SignInTestCase):
    """save-key that replaces a host's token moves the retry file's events for it to the new token."""

    OLD = "sta_" + "d4" * 20
    LEDGER = API + ms.LEDGER_PATH
    EVENT = {"event_id": "e-1", "kind": "tool"}

    def setUp(self) -> None:
        super().setUp()
        import ledger
        self.ledger = ledger
        self.spool = self.home / "spool.jsonl"
        os.environ["MEZMO_LEDGER_SPOOL"] = str(self.spool)
        ms.write_key(ms.KEY_FILE, ms.PAT, HOST, self.OLD)

    def queue(self, key, url=None, event=None):  # type: ignore[no-untyped-def]
        config = self.ledger.LedgerConfig(key, url or self.LEDGER)
        self.ledger._spool_ledger_events(config=config, events=[event or self.EVENT])

    def lines(self):  # type: ignore[no-untyped-def]
        return [json.loads(line) for line in self.spool.read_text().splitlines()]

    def same_account(self, *keys):  # type: ignore[no-untyped-def]
        return FakeMezmo(accounts={key: "account-a" for key in (self.OLD, *keys)})

    def paste(self, key, mezmo=None):  # type: ignore[no-untyped-def]
        folder = pathlib.Path(tempfile.mkdtemp(prefix="mezmo-key-"))
        folder.chmod(0o700)
        path = folder / "key"
        path.write_text(key)
        path.chmod(0o600)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = setup.main(["save-key", "--kind", "pat", "--key-file", str(path)],
                              send=mezmo or self.same_account(key), cwd=self.cwd)
        self.out = out.getvalue()
        return code

    def drained_with(self, key):  # type: ignore[no-untyped-def]
        sent = []

        def http(*, events, key, timeout, url):  # type: ignore[no-untyped-def]
            sent.append((key, url, list(events)))
            return 202, b'{"accepted": %d}' % len(events)

        self.ledger.drain_ledger_spool(config=self.ledger.LedgerConfig(key, self.LEDGER), ledger_http=http)
        return sent

    def test_an_expired_token_s_events_are_sent_with_the_token_sign_in_saved(self) -> None:
        self.queue(self.OLD)
        self.queue(self.OLD, url="https://api.other.example.test" + ms.LEDGER_PATH, event={"event_id": "e-2"})
        self.assertEqual(self.sign_in(mezmo=self.same_account(MINTED)), 0, self.err)
        self.assertIn("1 saved ledger event", self.out)
        self.assert_no_secret_shown()
        self.assertEqual(self.drained_with(MINTED), [(MINTED, self.LEDGER, [self.EVENT])])
        # The event for another ledger keeps the old token's id, byte for byte.
        other = [line for line in self.lines() if line["url"] != self.LEDGER]
        self.assertEqual([line["key_id"] for line in other], [self.ledger.key_fingerprint(self.OLD)])

    def test_a_pasted_token_takes_over_the_old_one_s_events_too(self) -> None:
        self.queue(self.OLD)
        self.spool.write_text(self.spool.read_text() + "not json\n")
        self.assertEqual(self.paste("sta_" + "e5" * 20), 0)
        self.assertIn("1 saved ledger event", self.out)
        self.assertEqual(self.spool.read_text().splitlines()[-1], "not json", "a bad line stays as it was")
        self.assertEqual(len(self.drained_with("sta_" + "e5" * 20)), 1)

    def test_events_never_move_to_another_account_s_token(self) -> None:
        # Account A's tool arguments and output must never go out under account B's key. An old key Mezmo no
        # longer answers for (expired) can't show its account either: its events stay, as before.
        for name, accounts in (("another account", {self.OLD: "account-a", MINTED: "account-b"}),
                               ("old key expired", {MINTED: "account-a"}),
                               ("new key unknown", {self.OLD: "account-a"})):
            with self.subTest(name):
                self.spool.unlink(missing_ok=True)
                ms.write_key(ms.KEY_FILE, ms.PAT, HOST, self.OLD)
                self.queue(self.OLD)
                self.assertEqual(self.sign_in(mezmo=FakeMezmo(accounts=accounts)), 0, self.err)
                self.assertEqual([line["key_id"] for line in self.lines()], [self.ledger.key_fingerprint(self.OLD)])
                self.assertEqual(self.drained_with(MINTED), [])
                self.assertNotIn("saved ledger event", self.out)

    def test_an_old_key_file_that_can_t_be_read_is_no_old_key(self) -> None:
        ms.key_path(ms.PAT, HOST).chmod(0o644)
        self.assertEqual(self.paste("sta_" + "e5" * 20), 0)
        ms._cached_key.cache_clear()
        self.assertEqual(ms.read_key(ms.KEY_FILE, ms.PAT, HOST), "sta_" + "e5" * 20)

    def test_nothing_moves_without_an_old_token_or_when_it_can_t_be_read(self) -> None:
        self.queue(self.OLD)
        before = self.spool.read_text()
        ms.delete_key(ms.KEY_FILE, ms.PAT, HOST)
        self.assertEqual(self.paste("sta_" + "e5" * 20), 0)
        self.assertEqual(self.spool.read_text(), before)
        ms.write_key(ms.KEY_FILE, ms.PAT, HOST, self.OLD)
        with patch.object(ms, "read_key", side_effect=OSError("security exited 51")):
            self.assertEqual(self.paste("sta_" + "f6" * 20), 0)
        self.assertEqual(self.spool.read_text(), before)

    def test_a_writer_holding_the_lock_is_waited_for(self) -> None:
        self.queue(self.OLD)
        held, release = threading.Event(), threading.Event()

        def writer() -> None:
            with self.ledger._spool_locked(self.spool):
                held.set()
                release.wait(10)
                # Appended while save-key waits: it is moved too, so save-key read the file under the lock.
                with open(self.spool, "a") as handle:
                    handle.write(json.dumps({"event": {"event_id": "e-3"}, "key_id":
                                             self.ledger.key_fingerprint(self.OLD), "url": self.LEDGER},
                                            separators=(",", ":")) + "\n")

        thread = threading.Thread(target=writer)
        thread.start()
        held.wait(10)
        moved = []
        mover = threading.Thread(target=lambda: moved.append(
            setup.carry_saved_events(self.LEDGER, self.OLD, MINTED)))
        mover.start()
        mover.join(0.3)
        self.assertTrue(mover.is_alive(), "save-key waits for the writer's lock")
        release.set()
        thread.join(10)
        mover.join(10)
        self.assertEqual(moved, [2])
        self.assertEqual({line["key_id"] for line in self.lines()}, {self.ledger.key_fingerprint(MINTED)})


    def test_a_running_drain_is_waited_for(self) -> None:
        # A drain removes the lines it resent by their text: one moved under it would be sent twice.
        import fcntl
        self.queue(self.OLD)
        with open(f"{self.spool}.drain.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            moved = []
            mover = threading.Thread(target=lambda: moved.append(
                setup.carry_saved_events(self.LEDGER, self.OLD, MINTED)))
            mover.start()
            mover.join(0.5)
            self.assertTrue(mover.is_alive(), "save-key waits while a drain runs")
            fcntl.flock(lock, fcntl.LOCK_UN)
        mover.join(10)
        self.assertEqual(moved, [1])

    def test_a_drain_that_outlasts_the_wait_leaves_the_lines_alone(self) -> None:
        # Moving a line under a drain that is still resending could send a delivered event twice.
        import fcntl
        self.queue(self.OLD)
        before = self.spool.read_text()
        with open(f"{self.spool}.drain.lock", "a") as lock, patch.object(self.ledger, "DRAIN_WAIT_SECONDS", 0.2):
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(setup.carry_saved_events(self.LEDGER, self.OLD, MINTED), 0)
            fcntl.flock(lock, fcntl.LOCK_UN)
        self.assertEqual(self.spool.read_text(), before)



MISSING = object()
SHAPES = ([], {}, 7, None, MISSING)


def reshaped(body, path, value):  # type: ignore[no-untyped-def]
    """body with the value at path (keys and list indexes) set to value, or removed for MISSING."""
    body = json.loads(json.dumps(body))
    if not path:
        return value
    node = body
    for step in path[:-1]:
        node = node[step]
    if value is MISSING:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return body


class MezmoReplyShapeTests(SignInTestCase):
    """Every value the sign-in and save-key read from a Mezmo reply, in every wrong shape: each reads as
    unknown or stops with one plain line, never a traceback, and never shows a token."""

    OLD = "sta_" + "d4" * 20
    RESOURCE = ("GET", "https://mcp.example.test/.well-known/oauth-protected-resource/mcp")
    METADATA = ("GET", IDENTITY + "/.well-known/oauth-authorization-server")
    REGISTER = ("POST", IDENTITY + "/register")
    EXCHANGE = ("POST", IDENTITY + "/token")
    ROLES = ("GET", API + "/v3/auth/role")
    MINT = ("POST", API + "/v3/auth/token")
    ACCOUNT = ("GET", API + "/v3/auth/token")

    def body(self, call):  # type: ignore[no-untyped-def]
        if call == self.ACCOUNT:
            return {"data": [{"token_id": "t", "account_id": "account-a"}]}
        if call == "ledger":
            return {"accepted": 0}
        return json.loads(FakeMezmo().answers[call][1])

    def run_shape(self, call, path, value, status=None):  # type: ignore[no-untyped-def]
        answer = json.dumps(reshaped(self.body(call), path, value)) if value is not MISSING or path else ""
        if call == "ledger":
            mezmo = FakeMezmo(ledger=((202, answer),))
        else:
            mezmo = FakeMezmo(answers={call: (status or {self.REGISTER: 201, self.MINT: 201}.get(call, 200), answer)})
        code = self.sign_in(mezmo=mezmo)
        self.assertIn(code, (0, 1), self.err)
        self.assertNotIn("Traceback", self.err)
        if code:
            self.assertTrue(self.err.startswith("Error: "), self.err)
            self.assertEqual(len(self.err.strip().splitlines()), 1, self.err)
        self.assert_no_secret_shown()
        return code, mezmo

    def test_each_value_read_from_a_reply_is_narrowed(self) -> None:
        cases = [
            (self.RESOURCE, ("authorization_servers",)), (self.RESOURCE, ("authorization_servers", 0)),
            (self.METADATA, ("issuer",)), (self.METADATA, ("code_challenge_methods_supported",)),
            (self.METADATA, ("authorization_endpoint",)), (self.METADATA, ("token_endpoint",)),
            (self.METADATA, ("registration_endpoint",)), (self.METADATA, ("revocation_endpoint",)),
            (self.REGISTER, ("client_id",)),
            (self.EXCHANGE, ("access_token",)), (self.EXCHANGE, ("refresh_token",)), (self.EXCHANGE, ("scope",)),
            (self.ROLES, ("data",)), (self.ROLES, ("data", 2)), (self.ROLES, ("data", 2, "role_id")),
            (self.ROLES, ("data", 2, "system")), (self.ROLES, ("data", 2, "slug")),
            (self.MINT, ("data",)), (self.MINT, ("data", "access_key")), (self.MINT, ("data", "token_id")),
            ("ledger", ("accepted",)),
        ]
        for call, path in cases:
            for value in SHAPES:
                with self.subTest(call=call, path=path, value=value):
                    ms.delete_key(ms.KEY_FILE, ms.PAT, HOST)
                    self.run_shape(call, path, value)
        for call in (self.RESOURCE, self.METADATA, self.REGISTER, self.EXCHANGE, self.ROLES, self.MINT):
            for value in ([], 7, None, "text"):
                with self.subTest(call=call, whole_body=value):
                    ms.delete_key(ms.KEY_FILE, ms.PAT, HOST)
                    self.assertEqual(self.run_shape(call, (), value)[0], 1)

    def test_a_ledger_check_takes_only_the_number_zero(self) -> None:
        for value in (False, 0.0, "0", [0]):
            with self.subTest(value=value):
                ms.delete_key(ms.KEY_FILE, ms.PAT, HOST)
                code, mezmo = self.run_shape("ledger", ("accepted",), value)
                self.assertEqual(code, 1)
                self.assertIsNone(self.saved())

    def test_an_access_token_no_header_can_carry_stops_cleanly(self) -> None:
        for value in ("sto_with space", "sto_\u00e9", "sto_line\nbreak", ""):
            with self.subTest(value=value):
                code, mezmo = self.run_shape(self.EXCHANGE, ("access_token",), value)
                self.assertEqual(code, 1)
                self.assertEqual(mezmo.called(*self.MINT), [])

    def test_an_account_reply_of_any_shape_is_unknown_and_moves_nothing(self) -> None:
        import ledger
        spool = self.home / "spool.jsonl"
        os.environ["MEZMO_LEDGER_SPOOL"] = str(spool)
        ledger_url = API + ms.LEDGER_PATH
        for path in (("data",), ("data", 0), ("data", 0, "account_id")):
            for value in SHAPES:
                with self.subTest(path=path, value=value):
                    spool.unlink(missing_ok=True)
                    ms.write_key(ms.KEY_FILE, ms.PAT, HOST, self.OLD)
                    ledger._spool_ledger_events(config=ledger.LedgerConfig(self.OLD, ledger_url), events=[{"e": 1}])
                    code, _ = self.run_shape(self.ACCOUNT, path, value)
                    self.assertEqual(code, 0, self.err)
                    self.assertEqual(self.saved(), MINTED)
                    keys = [json.loads(line)["key_id"] for line in spool.read_text().splitlines()]
                    self.assertEqual(keys, [ledger.key_fingerprint(self.OLD)])
                    self.assertNotIn("saved ledger event", self.out)


class CallbackTests(unittest.TestCase):
    """A loopback connection that sends nothing, or half a request, neither keeps the browser's callback
    out nor holds the sign-in past its limit."""

    def setUp(self) -> None:
        import mezmo_signin
        self.signin = mezmo_signin

    def callback(self):  # type: ignore[no-untyped-def]
        callback = self.signin.Callback()
        self.addCleanup(callback.__exit__)
        return callback

    def connect(self, callback, data=b""):  # type: ignore[no-untyped-def]
        sock = socket.create_connection(("127.0.0.1", callback.server.server_address[1]), timeout=3)
        self.addCleanup(sock.close)
        if data:
            sock.sendall(data)
        return sock

    def wait(self, callback, seconds):  # type: ignore[no-untyped-def]
        outcome = {}

        def run() -> None:
            try:
                outcome["code"] = callback.wait("state-1", seconds)
            except self.signin.SignInError as error:
                outcome["error"] = str(error)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, outcome

    def visit(self, callback):  # type: ignore[no-untyped-def]
        target = callback.redirect_uri + "?" + urllib.parse.urlencode({"code": "code-1", "state": "state-1"})
        replies = []

        def run() -> None:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(target, timeout=10) as reply:
                replies.append(reply.status)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, replies

    def test_an_idle_connection_does_not_keep_the_callback_out(self) -> None:
        for first in (b"", b"GET /callback?sta"):
            with self.subTest(first=first):
                callback = self.callback()
                started = time.monotonic()
                waiting, outcome = self.wait(callback, 30.0)
                self.connect(callback, first)
                visiting, replies = self.visit(callback)
                waiting.join(5)
                self.assertFalse(waiting.is_alive(), "wait() still blocked behind the idle connection")
                self.assertEqual(outcome, {"code": "code-1"})
                self.assertLess(time.monotonic() - started, 5)
                visiting.join(5)
                self.assertEqual(replies, [200])

    def test_a_wait_whose_only_connection_idles_ends_at_its_limit(self) -> None:
        for first in (b"", b"GET /callback?sta"):
            with self.subTest(first=first):
                callback = self.callback()
                waiting, outcome = self.wait(callback, 1.0)
                self.connect(callback, first)
                waiting.join(5)
                self.assertFalse(waiting.is_alive(), "wait() ran past its limit")
                self.assertIn("didn't finish within 1 seconds", outcome.get("error", ""))

    def test_an_error_in_the_callback_page_prints_nothing(self) -> None:
        # The callback server's default error report quotes the exception, which can hold the request's code.
        def fail(owner, request, status, title, text):  # type: ignore[no-untyped-def]
            raise RuntimeError(f"could not answer {request.path}")

        callback = self.callback()
        err = io.StringIO()
        with patch.object(self.signin.Callback, "_reply", fail), contextlib.redirect_stderr(err):
            waiting, outcome = self.wait(callback, 10.0)
            target = callback.redirect_uri + "?" + urllib.parse.urlencode({"code": CODE, "state": "state-1"})

            def visit() -> None:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with contextlib.suppress(OSError, http.client.HTTPException):
                    opener.open(target, timeout=10).close()

            visiting = threading.Thread(target=visit, daemon=True)
            visiting.start()
            waiting.join(5)
            # The server closes the connection only after its error report.
            visiting.join(5)
        self.assertEqual(outcome, {"code": CODE})
        self.assertEqual(err.getvalue(), "")

    def test_the_server_drops_a_connection_that_stops_sending(self) -> None:
        with patch.object(self.signin, "READ_SECONDS", 0.5, create=True):
            callback = self.callback()
        self.wait(callback, 10.0)
        sock = self.connect(callback, b"GET /callback?sta")
        self.assertEqual(sock.recv(1024), b"")


if __name__ == "__main__":
    unittest.main()
