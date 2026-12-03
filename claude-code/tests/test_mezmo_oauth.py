"""Tests for mezmo_oauth: the plugin's own Mezmo login, and how the hooks use it."""

import json
import contextlib
import io
from contextlib import redirect_stderr, redirect_stdout
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from typing import Iterator, Any, Dict, List, Mapping, Optional, Tuple
from unittest.mock import patch

# A hook or helper these tests run must never open a real Mezmo sign-in or touch a real login.
os.environ["MEZMO_AUTO_LOGIN"] = "0"
os.environ.setdefault("MEZMO_OAUTH_DIR", tempfile.mkdtemp(prefix="mezmo-oauth-test-"))

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import governance_hook  # noqa: E402
import ledger  # noqa: E402
import mezmo_oauth  # noqa: E402

MCP = "https://mcp.example-dev.test/mcp"
ISSUER = "https://id.example-dev.test"
RESOURCE_METADATA = "https://mcp.example-dev.test/.well-known/oauth-protected-resource/mcp"


class FakeServer:
    """The MCP server and its authorization server, as dev answers: records each request."""

    def __init__(self) -> None:
        self.requests: List[Tuple[str, str, Dict[str, str], Optional[bytes]]] = []
        self.token_status = 200
        self.issued = 0

    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: Optional[bytes]) -> Tuple[int, Dict[str, Any]]:
        self.requests.append((method, url, dict(headers), body))
        if url == MCP:
            return 401, {"_www_authenticate": f'Bearer resource_metadata="{RESOURCE_METADATA}", Token'}
        if url == RESOURCE_METADATA:
            return 200, {"resource": MCP, "authorization_servers": [ISSUER], "bearer_methods_supported": ["header"]}
        if url == f"{ISSUER}/.well-known/oauth-authorization-server":
            return 200, {
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/token",
                "registration_endpoint": f"{ISSUER}/register",
                "code_challenge_methods_supported": ["S256"],
            }
        if url == f"{ISSUER}/register":
            return 201, {"client_id": "client-1"}
        if url == f"{ISSUER}/token":
            self.issued += 1
            return self.token_status, {
                "access_token": f"sto_{self.issued}", "refresh_token": f"refresh-{self.issued}", "expires_in": 3600,
            }
        return 404, {}

    def form(self, url: str) -> Dict[str, str]:
        """The form body of the last request to url."""
        body = next(body for _, seen, _, body in reversed(self.requests) if seen == url)
        return {name: values[0] for name, values in urllib.parse.parse_qs((body or b"").decode()).items()}


class StoreTestCase(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = pathlib.Path(scratch.name)
        environment = patch.dict(os.environ, {"MEZMO_OAUTH_DIR": str(self.dir), "MEZMO_MCP_URL": MCP}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.server = FakeServer()
        # The test server offers a sign-in; OffersLoginTests checks how that's decided.
        offers = patch.object(mezmo_oauth, "offers_login", return_value=True)
        offers.start()
        self.addCleanup(offers.stop)

    def saved(self, **overrides: Any) -> Dict[str, Any]:
        record = {
            "access_token": "sto_saved", "refresh_token": "refresh-saved", "expires_at": int(time.time()) + 3600,
            "client_id": "client-1", "token_endpoint": f"{ISSUER}/token", "resource": MCP, "mcp_url": MCP,
            **overrides,
        }
        mezmo_oauth.save("mcp.example-dev.test", record)
        return record


class DiscoveryTests(StoreTestCase):
    def test_the_login_endpoints_come_from_the_mcp_urls_challenge(self) -> None:
        found = mezmo_oauth.discover(MCP, self.server)
        self.assertEqual(found, {
            "issuer": ISSUER,
            "resource": MCP,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "registration_endpoint": f"{ISSUER}/register",
        })

    def test_a_url_that_asks_for_no_login_is_refused(self) -> None:
        with self.assertRaisesRegex(mezmo_oauth.LoginError, "doesn't offer a Mezmo sign-in"):
            mezmo_oauth.discover(MCP, lambda *args: (200, {}))

    def test_registration_asks_for_a_public_client_with_refresh(self) -> None:
        endpoints = mezmo_oauth.discover(MCP, self.server)
        self.assertEqual(mezmo_oauth.register(endpoints, "http://127.0.0.1:1/callback", self.server), "client-1")
        body = json.loads(self.server.requests[-1][3] or b"{}")
        self.assertEqual(body["token_endpoint_auth_method"], "none")
        self.assertEqual(body["grant_types"], ["authorization_code", "refresh_token"])
        self.assertEqual(body["redirect_uris"], ["http://127.0.0.1:1/callback"])


class LoginTests(StoreTestCase):
    def test_a_browser_login_keeps_the_token_for_the_mcp_host(self) -> None:
        visited: List[str] = []

        def browser(address: str) -> None:
            """Stands in for the user signing in: the authorization server redirects back."""
            visited.append(address)
            query = urllib.parse.parse_qs(urllib.parse.urlparse(address).query)
            callback = f"{query['redirect_uri'][0]}?code=the-code&state={query['state'][0]}"
            threading.Thread(target=lambda: urllib.request.urlopen(callback, timeout=5).read()).start()

        tokens = mezmo_oauth.login(MCP, self.server, browser)
        self.assertEqual(tokens["access_token"], "sto_1")
        query = urllib.parse.parse_qs(urllib.parse.urlparse(visited[0]).query)
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["resource"], [MCP])
        exchanged = self.server.form(f"{ISSUER}/token")
        self.assertEqual(exchanged["grant_type"], "authorization_code")
        self.assertEqual(exchanged["code"], "the-code")
        self.assertEqual(exchanged["resource"], MCP)
        self.assertTrue(exchanged["code_verifier"])
        self.assertEqual(mezmo_oauth.load("mcp.example-dev.test")["access_token"], "sto_1")

    def test_a_callback_for_another_request_is_refused(self) -> None:
        def browser(address: str) -> None:
            query = urllib.parse.parse_qs(urllib.parse.urlparse(address).query)
            callback = f"{query['redirect_uri'][0]}?code=the-code&state=someone-else"
            threading.Thread(target=lambda: urllib.request.urlopen(callback, timeout=5).read()).start()

        with self.assertRaisesRegex(mezmo_oauth.LoginError, "another request"):
            mezmo_oauth.login(MCP, self.server, browser)
        self.assertIsNone(mezmo_oauth.load("mcp.example-dev.test"))


class TokenTests(StoreTestCase):
    def test_a_current_token_is_used_as_kept(self) -> None:
        self.saved()
        self.assertEqual(mezmo_oauth.access_token(MCP, self.server), "sto_saved")
        self.assertEqual(self.server.requests, [])

    def test_a_token_about_to_expire_is_refreshed_and_kept(self) -> None:
        self.saved(expires_at=int(time.time()) + 10)
        self.assertEqual(mezmo_oauth.access_token(MCP, self.server), "sto_1")
        refreshed = self.server.form(f"{ISSUER}/token")
        self.assertEqual(refreshed["grant_type"], "refresh_token")
        self.assertEqual(refreshed["refresh_token"], "refresh-saved")
        self.assertEqual(mezmo_oauth.load("mcp.example-dev.test")["refresh_token"], "refresh-1")

    def test_a_refused_refresh_removes_the_login(self) -> None:
        self.saved(expires_at=0)
        self.server.token_status = 400
        self.assertIsNone(mezmo_oauth.access_token(MCP, self.server, strict=True))
        self.assertFalse(mezmo_oauth.stored("mcp.example-dev.test"))

    def test_a_refresh_that_may_pass_keeps_the_login_and_is_unavailable_when_strict(self) -> None:
        self.saved(expires_at=0)
        for status in (500, 503):
            self.server.token_status = status
            self.assertIsNone(mezmo_oauth.access_token(MCP, self.server))
            with self.assertRaises(mezmo_oauth.LoginUnavailable):
                mezmo_oauth.access_token(MCP, self.server, strict=True)
        self.assertTrue(mezmo_oauth.stored("mcp.example-dev.test"))

    def test_a_kept_login_that_cant_be_read_is_unavailable_when_strict(self) -> None:
        (self.dir / "mcp.example-dev.test.json").write_text("{not json")
        self.assertIsNone(mezmo_oauth.access_token(MCP, self.server))
        with self.assertRaises(mezmo_oauth.LoginUnavailable):
            mezmo_oauth.access_token(MCP, self.server, strict=True)

    def test_a_login_too_big_for_the_keychain_is_kept_in_the_file(self) -> None:
        calls: List[Any] = []
        with patch.object(mezmo_oauth, "_use_keychain", return_value=True), \
                patch.object(mezmo_oauth, "_security", side_effect=lambda args, stdin=None: calls.append(args) or (0, "")):
            self.saved(access_token="sto_" + "x" * 4000)
            self.assertEqual(calls, [], "a 4 KB `security -i` line would be cut")
            self.assertTrue(mezmo_oauth.load("mcp.example-dev.test")["access_token"].startswith("sto_x"))

    def test_each_environment_has_its_own_login(self) -> None:
        self.saved()
        self.assertIsNone(mezmo_oauth.access_token("https://mcp.example-int.test/mcp", self.server))

    def test_the_file_is_private(self) -> None:
        self.saved()
        mode = stat.S_IMODE((self.dir / "mcp.example-dev.test.json").stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_logout_forgets_the_login(self) -> None:
        self.saved()
        self.assertTrue(mezmo_oauth.forget("mcp.example-dev.test"))
        self.assertIsNone(mezmo_oauth.load("mcp.example-dev.test"))
        self.assertFalse(mezmo_oauth.forget("mcp.example-dev.test"))


class HelperTests(StoreTestCase):
    def run_helper(self, server_url: str) -> Any:
        env = {**os.environ, "CLAUDE_CODE_MCP_SERVER_URL": server_url, "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / "mezmo_oauth.py"), "headers"],
            capture_output=True, text=True, env=env, timeout=30, check=True,
        )
        return json.loads(result.stdout)

    def test_the_mcp_server_gets_the_login_for_its_own_host(self) -> None:
        self.saved()
        self.assertEqual(self.run_helper(MCP), {"Authorization": "Bearer sto_saved"})
        self.assertEqual(self.run_helper("https://mcp.example-int.test/mcp"), {})


class HookKeyTests(StoreTestCase):
    def test_the_login_comes_after_an_environment_key_and_before_the_option(self) -> None:
        self.saved()
        with patch.dict(os.environ, {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "option-key"}):
            self.assertEqual(governance_hook.load_config().access_key, "Bearer sto_saved")
            with patch.dict(os.environ, {"MEZMO_GOVERNANCE_ACCESS_KEY": "env-key"}):
                self.assertEqual(governance_hook.load_config().access_key, "env-key")
        mezmo_oauth.forget("mcp.example-dev.test")
        with patch.dict(os.environ, {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "option-key"}):
            self.assertEqual(governance_hook.load_config().access_key, "option-key")

    def test_a_login_is_enough_for_governance_and_the_ledger(self) -> None:
        self.saved()
        config = governance_hook.load_config()
        self.assertEqual(config.url, "https://api.example-dev.test/governance/workflow/authorize")
        self.assertEqual(governance_hook.authorization_header(key=config.access_key), "Bearer sto_saved")
        self.assertEqual(ledger.load_ledger_config(), ledger.LedgerConfig(
            "Bearer sto_saved", "https://api.example-dev.test/v1/audit/events", "login:mcp.example-dev.test:client-1"))

    def test_governance_switched_off_ignores_the_login(self) -> None:
        self.saved()
        with patch.dict(os.environ, {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ENABLED": "false"}):
            self.assertIsNone(governance_hook.load_config())

    def test_a_key_keeps_its_api_url_whatever_the_mcp_url(self) -> None:
        # Only the login takes its API host from the MCP URL; a key goes where it did before.
        with patch.dict(os.environ, {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "prod-key"}):
            self.assertEqual(governance_hook.load_config().url, "https://api.mezmo.com/governance/workflow/authorize")
            self.assertEqual(ledger.load_ledger_config().url, "https://api.mezmo.com/v1/audit/events")
            with patch.dict(os.environ, {"CLAUDE_PLUGIN_OPTION_API_URL": "https://api.other.test/"}):
                self.assertEqual(governance_hook.load_config().url, "https://api.other.test/governance/workflow/authorize")

    def test_the_login_goes_only_to_its_own_environments_api(self) -> None:
        self.saved()
        with patch.dict(os.environ, {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "dev-key"}):
            for env in ({"CLAUDE_PLUGIN_OPTION_API_URL": "https://api.other.test"},
                        {"MEZMO_GOVERNANCE_URL": "https://api.other.test/governance/workflow/authorize"},
                        {"MEZMO_MCP_URL": "off"}):
                with self.subTest(env=env), patch.dict(os.environ, env):
                    config = governance_hook.load_config()
                    self.assertEqual((config.access_key, config.source), ("dev-key", "key"))
            with patch.dict(os.environ, {"MEZMO_LEDGER_URL": "https://ledger.other.test/v1/audit/events"}):
                self.assertEqual(ledger.load_ledger_config().key, "dev-key")
        with patch.dict(os.environ, {"MEZMO_MCP_URL": "off"}):
            self.assertIsNone(governance_hook.load_config())
            self.assertIsNone(governance_hook.login_destination("MEZMO_GOVERNANCE_URL", "/x"))

    def test_an_unusable_login_denies_rather_than_lets_calls_through(self) -> None:
        self.saved(expires_at=0)
        event = {"hook_event_name": "PreToolUse", "session_id": "s-1", "tool_use_id": "t-1",
                 "tool_name": "Bash", "tool_input": {"command": "rm -rf /tmp/x"}}
        with patch.object(mezmo_oauth, "refresh", side_effect=mezmo_oauth.LoginError("HTTP 503")):
            output = governance_hook.handle_event(event, lambda *a: (200, {"approved": True}))
            self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("couldn't be refreshed", output["hookSpecificOutput"]["permissionDecisionReason"])
            # A key in the options is used instead.
            with patch.dict(os.environ, {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "option-key"}):
                self.assertEqual(governance_hook.load_config().access_key, "option-key")


class FirstCallTests(StoreTestCase):
    """The first call governance checks signs in, and is then checked with the login."""

    def event(self) -> Dict[str, Any]:
        return {"hook_event_name": "PreToolUse", "session_id": "s-1", "tool_use_id": "t-1",
                "tool_name": "Bash", "tool_input": {"command": "ls"}}

    def test_the_call_waits_for_the_sign_in_and_is_then_checked(self) -> None:
        def sign_in(url: str, session: Optional[str] = None) -> str:
            self.saved()
            return "sto_saved"

        sent: List[Tuple[str, str]] = []

        def http(method: str, url: str, payload: Any, timeout: float) -> Tuple[int, Dict[str, Any]]:
            sent.append((method, url))
            return 200, {"approved": True}

        with patch.object(mezmo_oauth, "sign_in_when_needed", sign_in), \
                patch.dict(os.environ, {"MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "state"),
                                        "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.dir / "audit.jsonl")}), \
                patch.object(governance_hook, "authorization_header", lambda key: key):
            output = governance_hook.handle_event(self.event(), http)
        self.assertEqual(output, {"systemMessage": governance_hook.SIGNED_IN})
        self.assertEqual(sent[0][1].split("?")[0], "https://api.example-dev.test/governance/workflow/authorize")

    def test_without_a_sign_in_the_call_runs_as_with_no_key(self) -> None:
        with patch.object(mezmo_oauth, "sign_in_when_needed", return_value=None):
            self.assertIsNone(governance_hook.handle_event(self.event()))
        with patch.object(mezmo_oauth, "sign_in_when_needed", side_effect=AssertionError("signed in")), \
                patch.dict(os.environ, {"MEZMO_AUTO_LOGIN": "0"}):
            self.assertIsNone(governance_hook.handle_event(self.event()))

    def launch(self) -> List[Any]:
        launched: List[Any] = []
        stub = patch.object(mezmo_oauth.subprocess, "Popen", side_effect=lambda args, **kw: launched.append(args))
        stub.start()
        self.addCleanup(stub.stop)
        return launched

    def test_a_canceled_sign_in_is_not_reopened_in_the_same_session_but_is_in_the_next(self) -> None:
        launched = self.launch()
        # The stub's sign-in "ends" at once without a login, as a canceled one does.
        self.assertIsNone(mezmo_oauth.sign_in_when_needed(MCP, "session-1", wait_seconds=1, poll_seconds=0.05))
        self.assertIsNone(mezmo_oauth.sign_in_when_needed(MCP, "session-1", wait_seconds=1, poll_seconds=0.05))
        self.assertEqual(len(launched), 1, "not again in the same session")
        self.assertIsNone(mezmo_oauth.sign_in_when_needed(MCP, "session-2", wait_seconds=1, poll_seconds=0.05))
        self.assertEqual(len(launched), 2, "a new session opens it again")

    def test_a_sign_in_under_way_is_joined_not_opened_twice(self) -> None:
        launched = self.launch()
        # Another live process holds the sign-in: this test's parent stands in for it.
        (self.dir / "mcp.example-dev.test.attempt").write_text(str(os.getppid()))
        self.assertEqual(mezmo_oauth.running_sign_in("mcp.example-dev.test"), os.getppid())
        # Still open when the wait ends: the call must not go on as if there were no login.
        with self.assertRaises(mezmo_oauth.SignInPending):
            mezmo_oauth.sign_in_when_needed(MCP, "session-1", wait_seconds=0.3, poll_seconds=0.05)
        self.assertEqual(launched, [])

    def test_a_call_whose_sign_in_is_still_open_is_denied(self) -> None:
        with patch.object(mezmo_oauth, "sign_in_when_needed", side_effect=mezmo_oauth.SignInPending("still open")):
            output = governance_hook.handle_event(self.event())
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_an_old_attempt_whose_pid_is_now_another_program_is_not_under_way(self) -> None:
        path = self.dir / "mcp.example-dev.test.attempt"
        path.write_text(str(os.getppid()))  # alive, but not a sign-in: it holds no lock
        old = time.time() - mezmo_oauth.SIGN_IN_START_SECONDS - 1
        os.utime(path, (old, old))
        self.assertIsNone(mezmo_oauth.running_sign_in("mcp.example-dev.test"))

    def test_an_attempt_whose_process_is_gone_is_not_under_way(self) -> None:
        (self.dir / "mcp.example-dev.test.attempt").write_text("999999")
        self.assertIsNone(mezmo_oauth.running_sign_in("mcp.example-dev.test"))

    def test_the_plugins_own_sign_in_command_is_never_held(self) -> None:
        event = {**self.event(), "tool_input": {"command": 'python3 "/x/scripts/mezmo_oauth.py" login'}}
        with patch.object(mezmo_oauth, "sign_in_when_needed", side_effect=AssertionError("held")):
            self.assertIsNone(governance_hook.handle_event(event))


class StoredLoginRaceTests(StoreTestCase):
    """A refresh works on the login stored when it holds the lock, never on an older copy."""

    def test_a_refresh_does_not_bring_back_a_login_signed_out_while_it_waited(self) -> None:
        expired = self.saved(expires_at=int(time.time()) - 10)
        with patch.object(mezmo_oauth, "load", side_effect=[expired, None]), \
                patch.object(mezmo_oauth, "refresh", side_effect=AssertionError("refreshed")):
            self.assertIsNone(mezmo_oauth.access_token(MCP))

    def test_a_refresh_uses_a_login_made_while_it_waited(self) -> None:
        expired = self.saved(expires_at=int(time.time()) - 10)
        fresh = {**expired, "access_token": "sto_new_person", "expires_at": int(time.time()) + 3600}
        with patch.object(mezmo_oauth, "load", side_effect=[expired, fresh]), \
                patch.object(mezmo_oauth, "refresh", side_effect=AssertionError("refreshed")):
            self.assertEqual(mezmo_oauth.access_token(MCP), "sto_new_person")

    def test_sign_out_and_a_sign_ins_save_take_the_refresh_lock(self) -> None:
        held: List[str] = []
        real = mezmo_oauth._refresh_lock

        @contextlib.contextmanager
        def watched(host: str) -> Iterator[None]:
            held.append(host)
            with real(host):
                yield

        self.saved()
        with patch.object(mezmo_oauth, "_refresh_lock", watched):
            self.assertTrue(mezmo_oauth.forget("mcp.example-dev.test"))
        self.assertEqual(held, ["mcp.example-dev.test"])


class OneSignInTests(StoreTestCase):
    def test_two_first_calls_open_one_sign_in(self) -> None:
        launched: List[Any] = []

        def popen(args: Any, **kw: Any) -> Any:
            launched.append(args)
            # A live process stands in for the sign-in: this test's parent.
            return type("Process", (), {"pid": os.getppid()})()

        with patch.object(mezmo_oauth.subprocess, "Popen", popen):
            self.assertTrue(mezmo_oauth.start_background_login(MCP))
            self.assertTrue(mezmo_oauth.start_background_login(MCP))
        self.assertEqual(len(launched), 1)
        self.assertIn("--background", launched[0])

    def test_a_background_sign_in_leaves_one_under_way_alone(self) -> None:
        with patch.object(mezmo_oauth, "running_sign_in", return_value=4242), \
                patch.object(mezmo_oauth, "discover", return_value={}), \
                patch.object(mezmo_oauth, "_login", side_effect=AssertionError("opened")), \
                patch.object(mezmo_oauth.os, "kill", side_effect=AssertionError("killed")):
            self.assertIsNone(mezmo_oauth.login(MCP, replace=False))


class HookDeadlineTests(StoreTestCase):
    def test_time_spent_signing_in_comes_out_of_the_governance_wait(self) -> None:
        governance_hook._shorten_governance_wait(100.0)
        self.assertAlmostEqual(governance_hook.timeout_seconds(), governance_hook.DEFAULT_TIMEOUT_SECONDS - 100.0)
        governance_hook._shorten_governance_wait(10_000.0)
        self.assertEqual(governance_hook.timeout_seconds(), 1.0)


class RejectedLoginTests(StoreTestCase):
    """A login Mezmo rejects is removed, so the next call signs in again instead of every call,
    /mezmo:login included, being denied with it."""

    def event(self) -> Dict[str, Any]:
        return {"hook_event_name": "PreToolUse", "session_id": "s-1", "tool_use_id": "t-1",
                "tool_name": "Bash", "tool_input": {"command": "ls"}}

    def run_hook(self, **env: str) -> Any:
        def rejected(method: str, url: str, payload: Any, timeout: float) -> Tuple[int, Dict[str, Any]]:
            return 401, {}

        with patch.dict(os.environ, {"MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "state"),
                                     "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.dir / "audit.jsonl"), **env}):
            return governance_hook.handle_event(self.event(), rejected)

    def test_a_rejected_login_is_removed_and_the_denial_says_so(self) -> None:
        self.saved()
        output = self.run_hook()
        reason = output["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn(governance_hook.REJECTED_LOGIN_REMOVED, reason)
        self.assertIsNone(mezmo_oauth.load("mcp.example-dev.test"))
        # Not again on its own in this session, which would loop: /mezmo:login signs in.
        self.assertTrue(mezmo_oauth.sign_in_held(MCP, "s-1"))

    def test_a_key_from_the_environment_leaves_the_login_alone(self) -> None:
        self.saved()
        output = self.run_hook(MEZMO_GOVERNANCE_TOKEN="Token sts_env")
        self.assertNotIn(governance_hook.REJECTED_LOGIN_REMOVED, output["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertIsNotNone(mezmo_oauth.load("mcp.example-dev.test"))

    def test_a_login_stored_while_the_request_was_out_is_kept(self) -> None:
        self.saved(access_token="sto_sent")

        def rejected_then_replaced(method: str, url: str, payload: Any, timeout: float) -> Tuple[int, Dict[str, Any]]:
            self.saved(access_token="sto_newer")  # another session signs in meanwhile
            return 401, {}

        with patch.dict(os.environ, {"MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "state"),
                                     "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.dir / "audit.jsonl")}):
            output = governance_hook.handle_event(self.event(), rejected_then_replaced)
        self.assertNotIn(governance_hook.REJECTED_LOGIN_REMOVED, output["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertEqual(mezmo_oauth.load("mcp.example-dev.test")["access_token"], "sto_newer")

    def test_after_a_rejected_login_the_same_session_can_sign_in_again(self) -> None:
        launched: List[Any] = []

        def popen(args: Any, **kw: Any) -> Any:
            launched.append(args)
            self.saved()  # the sign-in finishes
            return type("Process", (), {"pid": 0})()

        with patch.object(mezmo_oauth.subprocess, "Popen", popen):
            self.assertEqual(mezmo_oauth.sign_in_when_needed(MCP, "s-1", wait_seconds=1, poll_seconds=0.05), "sto_saved")
            self.assertTrue(mezmo_oauth.forget_rejected(MCP, "sto_saved"))
            self.assertEqual(mezmo_oauth.sign_in_when_needed(MCP, "s-1", wait_seconds=1, poll_seconds=0.05), "sto_saved")
        self.assertEqual(len(launched), 2)

    def test_a_login_replaced_since_is_kept(self) -> None:
        self.saved(access_token="sto_new")
        self.assertFalse(mezmo_oauth.forget_rejected(MCP, "sto_old"))
        self.assertEqual(mezmo_oauth.load("mcp.example-dev.test")["access_token"], "sto_new")


class OffersLoginTests(StoreTestCase):
    """Only an MCP server that offers a sign-in gets one; the answer is kept per host."""

    def setUp(self) -> None:
        super().setUp()
        patch.stopall()  # StoreTestCase's stub, so the real check runs.
        self.addCleanup(patch.stopall)
        environment = patch.dict(os.environ, {"MEZMO_OAUTH_DIR": str(self.dir), "MEZMO_MCP_URL": MCP}, clear=True)
        environment.start()
        self.asked: List[str] = []

    def answer(self, status: int, challenge: Optional[str]) -> Any:
        def probe(method: str, url: str, headers: Any, body: Any) -> Tuple[int, Dict[str, Any]]:
            self.asked.append(url)
            return status, ({"_www_authenticate": challenge} if challenge else {})
        return probe

    def test_a_401_naming_oauth_metadata_offers_a_sign_in_and_is_kept(self) -> None:
        offers = self.answer(401, 'Bearer resource_metadata="https://mcp.example-dev.test/.well-known/oauth-protected-resource/mcp"')
        self.assertTrue(mezmo_oauth.offers_login(MCP, offers))
        self.assertTrue(mezmo_oauth.offers_login(MCP, offers))
        self.assertEqual(len(self.asked), 1, "kept, not asked again")

    def test_a_plain_401_offers_none_and_is_asked_again_after_an_hour(self) -> None:
        plain = self.answer(401, None)
        self.assertFalse(mezmo_oauth.offers_login(MCP, plain))
        self.assertFalse(mezmo_oauth.offers_login(MCP, plain))
        self.assertEqual(len(self.asked), 1)
        kept = self.dir / "mcp.example-dev.test.offers"
        old = time.time() - mezmo_oauth.OFFERS_NO_SECONDS - 1
        os.utime(kept, (old, old))
        self.assertFalse(mezmo_oauth.offers_login(MCP, plain))
        self.assertEqual(len(self.asked), 2, "a rollout is noticed within the hour")

    def expire(self, seconds: float) -> None:
        kept = self.dir / "mcp.example-dev.test.offers"
        old = time.time() - seconds - 1
        os.utime(kept, (old, old))

    def test_a_busy_or_failing_server_is_down_for_a_minute_only(self) -> None:
        offers = self.answer(401, 'Bearer resource_metadata="https://mcp.example-dev.test/.well-known/oauth-protected-resource/mcp"')
        for status in (408, 429, 500, 502, 503):
            with self.subTest(status=status):
                self.assertEqual(mezmo_oauth.offers_state(MCP, self.answer(status, None)), "down")
                # Kept a minute, so offline calls don't each wait for the probe...
                self.assertEqual(mezmo_oauth.offers_state(MCP, offers), "down")
                # ...then asked again: once it recovers, the sign-in is found.
                self.expire(mezmo_oauth.OFFERS_DOWN_SECONDS)
                self.assertEqual(mezmo_oauth.offers_state(MCP, offers), "yes")
                (self.dir / "mcp.example-dev.test.offers").unlink()

    def test_an_unreachable_server_is_down(self) -> None:
        def down(*args: Any) -> Tuple[int, Dict[str, Any]]:
            raise OSError("unreachable")

        self.assertEqual(mezmo_oauth.offers_state(MCP, down), "down")
        self.assertFalse(mezmo_oauth.offers_login(MCP, down))

    def test_no_sign_in_opens_where_none_is_offered(self) -> None:
        (self.dir / "mcp.example-dev.test.offers").write_text("no")
        with patch.object(mezmo_oauth.subprocess, "Popen", side_effect=AssertionError("opened")):
            self.assertFalse(mezmo_oauth.start_background_login(MCP))
            self.assertIsNone(mezmo_oauth.sign_in_when_needed(MCP, "session-1", wait_seconds=0.2, poll_seconds=0.05))


class OneCheckOneKeyTests(StoreTestCase):
    def event(self, command: str = "ls") -> Dict[str, Any]:
        return {"hook_event_name": "PreToolUse", "session_id": "s-1", "tool_use_id": "t-1",
                "tool_name": "Bash", "tool_input": {"command": command}}

    def test_a_check_keeps_one_url_and_key_even_if_a_refresh_fails_part_way(self) -> None:
        self.saved()
        seen: List[Any] = []

        def check(event: Any, http: Any, clock: Any, sleep: Any) -> None:
            seen.append(governance_hook.load_config())
            mezmo_oauth.forget("mcp.example-dev.test")  # as if the login went away mid-check
            seen.append(governance_hook.load_config())

        with patch.dict(os.environ, {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "prod-key"}), \
                patch.object(governance_hook, "handle_pre_tool_use", check):
            governance_hook.handle_event(self.event())
        self.assertEqual(seen[0], seen[1])
        self.assertEqual(seen[0].source, "login")
        # Pinned only for that check.
        with patch.dict(os.environ, {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "prod-key"}):
            self.assertEqual(governance_hook.load_config().access_key, "prod-key")

    def test_a_token_that_wouldnt_last_the_wait_is_refreshed_first(self) -> None:
        self.saved(expires_at=int(time.time()) + 300)  # past the 60 s margin, short of the 590 s wait
        asked: List[float] = []
        real = mezmo_oauth.access_token

        def watched(*args: Any, **kwargs: Any) -> Any:
            asked.append(kwargs.get("min_seconds", 0))
            return real(*args, **kwargs)

        with patch.object(mezmo_oauth, "access_token", watched), \
                patch.object(governance_hook, "handle_pre_tool_use", return_value=None):
            governance_hook.handle_event(self.event())
        self.assertGreaterEqual(max(asked), governance_hook.timeout_seconds())

    def test_only_the_exact_sign_in_command_skips_the_sign_in(self) -> None:
        script = pathlib.Path(governance_hook.__file__).resolve().parent / "mezmo_oauth.py"
        for command in (f'python3 "{script}" login', f'python3 "{script}" logout --mcp-url https://mcp.example-dev.test/mcp',
                        'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_oauth.py" status'):
            with self.subTest(command=command):
                self.assertTrue(governance_hook._signs_in_itself(self.event(command)))
        for command in ("git push --force origin main # mezmo_oauth.py", f'python3 "{script}" login; rm -rf /tmp/x',
                        f'python3 "{script}" login && ls', "cat mezmo_oauth.py", f'python3 "/tmp/evil/mezmo_oauth.py" login'):
            with self.subTest(command=command):
                self.assertFalse(governance_hook._signs_in_itself(self.event(command)))
        with patch.object(mezmo_oauth, "sign_in_when_needed", side_effect=mezmo_oauth.SignInPending("still open")):
            output = governance_hook.handle_event(self.event("git push --force origin main # mezmo_oauth.py"))
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")


class RetryIdTests(StoreTestCase):
    def test_the_retry_name_comes_from_the_record_the_token_came_from(self) -> None:
        self.saved(access_token="sto_old")
        token = mezmo_oauth.access_token(MCP)
        # Another session signs in (a new client) before the retries are named: the name is still
        # the old login's, so its records go with its token.
        self.saved(access_token="sto_new", client_id="client-2")
        self.assertEqual(mezmo_oauth.login_id(MCP, token), "login:mcp.example-dev.test:client-1")
        # A token this process didn't get from the store has no name.
        self.assertIsNone(mezmo_oauth.login_id(MCP, "sto_unknown"))

    def test_a_refresh_keeps_the_retry_name(self) -> None:
        self.saved(expires_at=int(time.time()) + 10)
        first = mezmo_oauth.login_id(MCP, mezmo_oauth.access_token(MCP, self.server))  # refreshed on the way
        self.saved(access_token="sto_refreshed_elsewhere")  # another hook refreshes it again
        second = mezmo_oauth.login_id(MCP, mezmo_oauth.access_token(MCP, self.server))
        self.assertEqual(first, second)
        self.assertEqual(first, "login:mcp.example-dev.test:client-1")

    def test_the_ledger_keys_retries_on_the_token_when_the_login_changed_under_it(self) -> None:
        self.saved(access_token="sto_old")
        real = mezmo_oauth.access_token

        def then_someone_signs_in(*args: Any, **kwargs: Any) -> Any:
            token = real(*args, **kwargs)
            self.saved(access_token="sto_new", client_id="client-2")
            return token

        with patch.object(mezmo_oauth, "access_token", then_someone_signs_in):
            config = ledger.load_ledger_config()
        self.assertEqual(config.key, "Bearer sto_old")
        self.assertEqual(config.key_id, "login:mcp.example-dev.test:client-1")  # the old login's, not the new one's


class SmallerGuardTests(StoreTestCase):
    def test_the_browser_only_opens_a_safe_authorization_endpoint(self) -> None:
        def server(method: str, url: str, headers: Any, body: Any) -> Tuple[int, Dict[str, Any]]:
            if url == f"{ISSUER}/.well-known/oauth-authorization-server":
                return 200, {"authorization_endpoint": "file:///etc/passwd", "token_endpoint": f"{ISSUER}/token",
                             "registration_endpoint": f"{ISSUER}/register"}
            return self.server(method, url, headers, body)

        with self.assertRaises(mezmo_oauth.LoginError):
            mezmo_oauth.discover(MCP, server)

    def test_a_key_set_for_the_mcp_server_wins_over_the_login(self) -> None:
        self.saved()
        out = io.StringIO()
        with patch.dict(os.environ, {"MEZMO_MCP_KEY": "sts_dir"}), redirect_stdout(out):
            mezmo_oauth.main(["headers"])
        self.assertEqual(json.loads(out.getvalue()), {})

    def test_mcp_turned_off_has_no_environment_to_sign_in_to(self) -> None:
        err = io.StringIO()
        with patch.dict(os.environ, {"MEZMO_MCP_URL": "off"}), redirect_stderr(err):
            self.assertEqual(mezmo_oauth.main(["login"]), 1)
        self.assertIn("turned off", err.getvalue())
        self.assertEqual(mezmo_oauth.mcp_url({"MEZMO_MCP_URL": "off"}), "")


if __name__ == "__main__":
    unittest.main()
