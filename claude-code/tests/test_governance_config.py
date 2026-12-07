import contextlib
import http.client
import io
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))

import governance_config as gc  # noqa: E402

KEY = "sts_0123456789abcdef0123456789abcdef"
OTHER_API = "https://api.example.test"
OTHER_URL = "https://api.example.test/governance/workflow/authorize"
OTHER_LEDGER_URL = "https://api.example.test/v1/audit/events"
PROD_URL = "https://api.mezmo.com/governance/workflow/authorize"
PROD_LEDGER_URL = "https://api.mezmo.com/v1/audit/events"


class FakeHttp:
    """Governance answers a GET with `status` and a POST with `authorize`; the ledger answers a POST with `ledger`."""

    def __init__(self, status=404, body='{"status":404,"code":"ENOENT","message":"workflow not found"}', error=None,
                 ledger=(202, '{"accepted":0}'), mcp=(200, "{}"), authorize=(200, '{"approved":true}')):
        self.calls = []
        self.status, self.body, self.error, self.ledger, self.mcp = status, body, error, ledger, mcp
        self.authorize = authorize

    def __call__(self, method, url, headers, body=None, timeout=15.0):
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        if self.error:
            raise self.error
        if url.endswith("/mcp"):
            return self.mcp
        if method == "POST" and url.split("?")[0].endswith("/authorize"):
            if isinstance(self.authorize, Exception):
                raise self.authorize
            return self.authorize
        return self.ledger if method == "POST" else (self.status, self.body)


class FakeClaude:
    """Stands in for `claude plugin configure`. Like the real one, it keeps a sensitive value
    when given an empty string, and `inputs` carries only non-sensitive values."""

    def __init__(self, installed=True, saved_url=None, key_set=False, enabled=None, refuse=None, ledger_enabled=None,
                 legacy_url=None):
        self.calls = []
        self.installed, self.saved_url, self.key_set, self.refuse = installed, saved_url, key_set, refuse
        # None: never saved, so the manifest default (on) applies
        self.enabled, self.ledger_enabled = enabled, ledger_enabled
        # A governance_url an older release saved, shown only while the CLI still lists it.
        self.legacy_url = legacy_url
        # The MCP server called mezmo: {"scope", "url"}, or None.
        self.mcp = None
        # The plugin's mcp_url option, or None when never saved.
        self.mcp_url = None

    def __call__(self, args, stdin=None):
        self.calls.append({"args": list(args), "stdin": stdin})
        if args == ["--version"]:
            return 0, "2.1.301 (Claude Code)"
        if args[:1] == ["mcp"]:
            if args[1] == "get":
                if self.mcp is None:
                    return 1, 'No MCP server found with name: "mezmo".'
                return 0, f"mezmo:\n  Scope: {self.mcp['scope']} config\n  Status: ✔ Connected\n  URL: {self.mcp['url']}\n"
            if args[1] == "remove":
                self.mcp = None
                return 0, "Removed"
            if args[1] == "add":
                self.mcp = {"scope": "user", "url": args[args.index("mezmo") + 1]}
                return 0, "Added"
        if not self.installed:
            return 1, f'No installed plugin has the id "{args[2]}".'
        if "--values-stdin" in args:
            if self.refuse:
                return 1, json.dumps({"refused": {"message": self.refuse}})
            values = json.loads(stdin)
            if "api_url" in values:
                self.saved_url = values["api_url"] or None
            if values.get("governance_access_key"):
                self.key_set = True
            if "governance_enabled" in values:
                self.enabled = values["governance_enabled"] == "true"
            if "ledger_enabled" in values:
                self.ledger_enabled = values["ledger_enabled"] == "true"
            if "mcp_url" in values:
                self.mcp_url = values["mcp_url"]
            return 0, json.dumps({"saved": sorted(values)})
        configured = ((["governance_access_key"] if self.key_set else [])
                      + (["api_url"] if self.saved_url else [])
                      + (["governance_enabled"] if self.enabled is not None else [])
                      + (["ledger_enabled"] if self.ledger_enabled is not None else [])
                      + (["governance_url"] if self.legacy_url else [])
                      + (["mcp_url"] if self.mcp_url is not None else []))
        inputs = {
            "governance_enabled": True if self.enabled is None else self.enabled,
            "ledger_enabled": True if self.ledger_enabled is None else self.ledger_enabled,
        }
        if self.saved_url:
            inputs["api_url"] = self.saved_url
        if self.legacy_url:
            inputs["governance_url"] = self.legacy_url
        if self.mcp_url is not None:
            inputs["mcp_url"] = self.mcp_url
        names = ("governance_access_key", "api_url", "governance_enabled", "ledger_enabled")
        return 0, json.dumps({
            "configured": configured,
            "unconfigured": [k for k in names if k not in configured],
            "inputs": inputs,
        })


def saved(claude):
    """What the last `claude plugin configure --values-stdin` was given."""
    return [call for call in claude.calls if "--values-stdin" in call["args"]][-1]["stdin"]


class PluginOptionsShapeTest(unittest.TestCase):
    def test_a_configure_reply_without_its_configured_list_is_no_proof_of_no_key(self):
        # Read as empty, a reply with no configured field says no key is saved: remove would then report
        # success without overwriting the key, and signup's teardown would delete a key the plugin holds.
        for reply in ({"inputs": {}}, {"configured": None, "inputs": {}}):
            with self.subTest(reply=reply):
                with self.assertRaises(RuntimeError):
                    gc.plugin_options(lambda args, stdin: (0, json.dumps(reply)), "mezmo@mezmo")
        options = gc.plugin_options(lambda args, stdin: (0, json.dumps({"configured": [], "inputs": {}})), "mezmo@mezmo")
        self.assertFalse(options["key_set"])


class CheckTest(unittest.TestCase):
    def test_unknown_decision_404_means_the_key_works(self):
        http = FakeHttp()
        result = gc.check_access(KEY, OTHER_URL, send=http)
        self.assertTrue(result.ok)
        call = http.calls[0]
        self.assertEqual(call["method"], "GET")
        self.assertTrue(call["url"].startswith(OTHER_URL + "?decision_id="))
        self.assertEqual(call["headers"]["Authorization"], f"Token {KEY}")

    def test_rejected_key(self):
        result = gc.check_access(KEY, OTHER_URL, send=FakeHttp(401, '{"code":"EAUTH","message":"Unauthorized"}'))
        self.assertFalse(result.ok)
        self.assertIn("rejected", result.detail)

    def test_network_error(self):
        result = gc.check_access(KEY, OTHER_URL, send=FakeHttp(error=OSError("nodename nor servname provided")))
        self.assertFalse(result.ok)
        self.assertIn("nodename", result.detail)

    def test_a_cut_off_reply_is_a_failed_check_not_a_crash(self):
        # A reply cut off mid-body or mid-status line raises http.client.HTTPException, not OSError.
        for error in (http.client.IncompleteRead(b"{"), http.client.BadStatusLine("")):
            with self.subTest(error=type(error).__name__):
                result = gc.check_access(KEY, OTHER_URL, send=FakeHttp(error=error))
                self.assertFalse(result.ok)
                self.assertIn("Couldn't reach Mezmo Governance", result.detail)
                result = gc.check_ledger(KEY, OTHER_LEDGER_URL, send=FakeHttp(error=error))
                self.assertFalse(result.ok)
                self.assertIn("Couldn't reach the Mezmo ledger", result.detail)

    def test_bearer_key_is_sent_unchanged(self):
        http = FakeHttp()
        gc.check_access("Bearer " + KEY, OTHER_URL, send=http)
        self.assertEqual(http.calls[0]["headers"]["Authorization"], "Bearer " + KEY)

    def test_the_ledger_takes_an_empty_batch_and_records_nothing(self):
        http = FakeHttp()
        result = gc.check_ledger(KEY, OTHER_LEDGER_URL, send=http)
        self.assertTrue(result.ok, result.detail)
        self.assertEqual(result.status, 202)
        (call,) = http.calls
        self.assertEqual((call["method"], call["url"], call["body"]), ("POST", OTHER_LEDGER_URL, b"[]"))
        self.assertEqual(call["headers"]["Authorization"], f"Token {KEY}")
        self.assertEqual(call["headers"]["Content-Type"], "application/json")

    def test_the_ledger_check_fails_on_anything_but_202_with_nothing_accepted(self):
        for answer, expected in (
            ((401, '{"code":"EAUTH"}'), "rejected"),
            ((202, '{"accepted":1}'), "Unexpected"),
            # False == 0 and 0.0 == 0 in Python; only the number 0 says the ledger took the key.
            ((202, '{"accepted":false}'), "Unexpected"),
            ((202, '{"accepted":0.0}'), "Unexpected"),
            ((202, "not json"), "Unexpected"),
            ((404, "{}"), "HTTP 404"),
        ):
            with self.subTest(answer=answer):
                result = gc.check_ledger(KEY, OTHER_LEDGER_URL, send=FakeHttp(ledger=answer))
                self.assertFalse(result.ok)
                self.assertIn(expected, result.detail)
        result = gc.check_ledger(KEY, OTHER_LEDGER_URL, send=FakeHttp(error=OSError("refused")))
        self.assertFalse(result.ok)
        self.assertIn("Couldn't reach the Mezmo ledger", result.detail)

    def test_no_probe_or_check_message_shows_the_key_even_at_the_cut(self):
        # A reply or a transport error may echo the Authorization value; a cut before the mask leaves its head.
        canary = KEY[:8]
        for padding in (0, 186, 190, 194):
            echoed = "x" * padding + f"Token {KEY}"
            body = json.dumps({"code": "EFORBIDDEN", "message": echoed})
            for name, check in (
                ("agent 403", lambda: gc.check_agent(KEY, OTHER_URL, send=FakeHttp(authorize=(403, body)))),
                ("agent 400", lambda: gc.check_agent(KEY, OTHER_URL, send=FakeHttp(authorize=(400, body)))),
                ("agent error", lambda: gc.check_agent(KEY, OTHER_URL, send=FakeHttp(authorize=OSError(echoed)))),
                ("access", lambda: gc.check_access(KEY, OTHER_URL, send=FakeHttp(status=500, body=echoed))),
                ("access error", lambda: gc.check_access(KEY, OTHER_URL, send=FakeHttp(error=OSError(echoed)))),
                ("ledger", lambda: gc.check_ledger(KEY, OTHER_LEDGER_URL, send=FakeHttp(ledger=(500, echoed)))),
                ("ledger error", lambda: gc.check_ledger(KEY, OTHER_LEDGER_URL, send=FakeHttp(error=OSError(echoed)))),
            ):
                with self.subTest(check=name, padding=padding):
                    self.assertNotIn(canary, check().detail)
        for padding in (0, 286, 292):
            output = "x" * padding + KEY
            for refused in (None, output):
                answer = json.dumps({"refused": {"message": refused}}) if refused else output
                with self.subTest(configure=padding, refused=bool(refused)):
                    with self.assertRaises(RuntimeError) as caught:
                        gc.save_plugin_options(lambda args, stdin: (1, answer), "mezmo@mezmo", {gc.KEY_OPTION: KEY})
                    self.assertNotIn(canary, str(caught.exception))

    def test_the_agent_check_posts_to_the_poll_url_so_a_held_call_does_not_wait(self):
        # Without response_type=poll, Mezmo holds the POST open while a person decides: setup waited 20 s.
        http = FakeHttp(authorize=(207, '{"approved":false,"reason":"held"}'))
        result = gc.check_agent(KEY, OTHER_URL, send=http)
        (call,) = http.calls
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["url"], OTHER_URL + "?response_type=poll")
        self.assertTrue(result.ok, result.detail)
        self.assertIn("waits for a person", result.detail)

    def test_the_agent_check_takes_only_a_reply_the_live_hook_reads(self):
        # The hook reads the raw bytes and fails on a byte that is not UTF-8, so every Bash and MCP call
        # would be blocked. A UTF-8 BOM and a literal U+FFFD are valid text the hook reads: they pass.
        for status, text, ok in ((200, b'{"approved":true,"reason":"\xff"}', False),
                                 (207, b'{"approved":false,"reason":"\xff"}', False),
                                 (200, '{"approved":true,"reason":"\ufffd"}', True),
                                 (200, '\ufeff{"approved":true}', True),
                                 (200, '{"approved":true}', True)):
            with self.subTest(status=status, text=text):
                result = gc.check_agent(KEY, OTHER_URL, send=FakeHttp(authorize=(status, text)))
                self.assertEqual(result.ok, ok, result.detail)
                if not ok:
                    self.assertIn("the hook cannot read", result.detail)

    def test_the_agent_check_reads_the_raw_bytes_on_the_real_transport(self):
        # configure passes the text transport, which turns a byte that is not UTF-8 into U+FFFD: the
        # agent check must read the raw bytes instead, as the hook does.
        for raw, ok in ((b'{"approved":true,"reason":"\xff"}', False),
                        ('{"approved":true,"reason":"\ufffd"}'.encode(), True)):
            with self.subTest(raw=raw), patch.object(gc.mc, "http_request_bytes", return_value=(200, raw)):
                result = gc.check_agent(KEY, OTHER_URL, send=gc.mc.http_request)
                self.assertEqual(result.ok, ok, result.detail)

    def test_the_api_url_is_the_scheme_and_host_of_any_url_on_it(self):
        for url in (OTHER_API, OTHER_API + "/", OTHER_URL, f" {OTHER_LEDGER_URL}?x=1 "):
            with self.subTest(url=url):
                self.assertEqual(gc.api_base(url), OTHER_API)
        self.assertEqual(gc.api_base("http://127.0.0.1:8080/governance/workflow/authorize"), "http://127.0.0.1:8080")
        for url in ("api.example.test", "ftp://api.example.test", ""):
            with self.subTest(url=url), self.assertRaises(ValueError):
                gc.api_base(url)


class CliCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._tmp.name)
        self.settings = self.dir / "settings.json"
        self.sessions = self.dir / "sessions"

    def tearDown(self):
        self._tmp.cleanup()

    def run_cli(self, *args, environ=None, http=None, claude=None, managed_files=(), project_dir=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gc.main(
                ["--settings-file", str(self.settings), *args],
                environ=environ or {},
                send=http or FakeHttp(),
                claude=claude or FakeClaude(),
                managed_files=list(managed_files),
                # No test reads the project settings of the folder the tests run in.
                project_dir=project_dir or self.dir,
            )
        return code, out.getvalue(), err.getvalue()


class CliTest(CliCase):
    def test_preflight_failures_do_not_touch_tokens_network_or_settings(self):
        cases = [
            ((0, "2.1.212 (Claude Code)"), (0, "{}"), 5),
            ((1, ""), (0, "{}"), 5),
            ((127, "not on PATH"), (0, "{}"), 5),
            ((0, "2.1.301"), (1, "error: unknown command 'configure'"), 5),
            ((0, "2.1.301"), (1, 'No installed plugin has the id "mezmo@mezmo".'), 4),
            ((0, "2.1.301"), (1, "configuration unavailable"), 1),
            ((0, "2.1.301"), (0, "not-json"), 1),
            ((0, "2.1.301"), (0, '{"inputs": ["bad"]}'), 1),
        ]
        for version, options, expected in cases:
            def claude(args, stdin=None):
                self.assertIsNone(stdin)
                return version if args == ["--version"] else options
            with self.subTest(version=version, options=options), \
                    patch.object(gc, "_key_from", side_effect=AssertionError("read token")), \
                    patch.object(gc.cco, "read_settings", side_effect=AssertionError("read settings")), \
                    patch.object(gc.cco, "write_settings", side_effect=AssertionError("write settings")):
                http = FakeHttp()
                code, _, _ = self.run_cli("configure", "--key", KEY, claude=claude, http=http)
                self.assertEqual(code, expected)
                self.assertEqual(http.calls, [])
                self.assertFalse(self.settings.exists())

    def test_old_python_or_missing_claude_stops_before_token_access(self):
        with patch.object(gc.sys, "version_info", (3, 8)), \
                patch.object(gc, "_key_from", side_effect=AssertionError("read token")):
            self.assertEqual(self.run_cli("configure", "--key", KEY)[0], 5)
        def missing(args, stdin=None):
            raise FileNotFoundError("claude")
        self.assertEqual(self.run_cli("preflight", claude=missing)[0], 5)

    def test_settings_fallback_does_not_bypass_runtime_minimum(self):
        def old(args, stdin=None):
            return 0, "2.1.212"
        http = FakeHttp()
        code, _, _ = self.run_cli("configure", "--store", "settings", "--key", KEY, claude=old, http=http)
        self.assertEqual(code, 5)
        self.assertEqual(http.calls, [])
        self.assertFalse(self.settings.exists())

    def test_supported_plugin_dir_can_explicitly_use_settings(self):
        code, _, err = self.run_cli("configure", "--store", "settings", "--key", KEY,
                                    claude=FakeClaude(installed=False))
        self.assertEqual(code, 0, err)
        self.assertTrue(self.settings.exists())

    def test_unavailable_plugin_status_is_unknown_or_uses_readable_settings(self):
        for message in ["Error: could not reach the keychain", "unknown command configure"]:
            def unavailable(args, stdin=None):
                return 1, message
            code, out, err = self.run_cli("status", "--json", claude=unavailable)
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertIsNone(report["configured"])
            self.assertIsNone(report["plugin_installed"])
            self.assertIn("unknown", report["plugin_error"])
            code, out, err = self.run_cli("status", claude=unavailable, environ={"MEZMO_GOVERNANCE_TOKEN": KEY})
            self.assertEqual(code, 0, err)
            self.assertIn("Governance token is configured", out)
            self.assertNotIn("Setup stopped", out + err)

    def test_remove_cleans_settings_when_plugin_read_or_write_fails(self):
        def unavailable(args, stdin=None):
            return 1, "Error: could not reach the keychain"
        for claude in [unavailable, FakeClaude(key_set=True, refuse="keychain locked")]:
            self.settings.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_TOKEN": KEY, "KEEP": "yes"}}))
            code, out, err = self.run_cli("remove", claude=claude)
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(self.settings.read_text()), {"env": {"KEEP": "yes"}})
            self.assertIn("Removal incomplete", err)
            self.assertNotIn(KEY, out + err)

    def test_check_readable_token_works_when_plugin_is_unavailable(self):
        def unavailable(args, stdin=None):
            return 1, "Error: could not reach the keychain"
        for args, environ in [(("--key", KEY), {}), ((), {"MEZMO_GOVERNANCE_TOKEN": KEY})]:
            http = FakeHttp()
            code, _, err = self.run_cli("check", *args, environ=environ, claude=unavailable, http=http)
            self.assertEqual(code, 0, err)
            self.assertEqual([call["method"] for call in http.calls], ["GET", "POST"])
        self.settings.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_TOKEN": KEY}}))
        self.assertEqual(self.run_cli("check", claude=unavailable)[0], 0)

    def test_check_without_token_reports_unknown_not_off(self):
        code, out, err = self.run_cli("check", claude=lambda args, stdin: (1, "unknown command configure"))
        self.assertEqual(code, 1)
        self.assertIn("unknown", err)
        self.assertNotIn("Setup stopped", out + err)

    def test_preflight_names_selected_executable_and_version(self):
        with patch.object(gc.mc, "claude_executable", return_value="/test/claude"):
            code, out, err = self.run_cli("preflight")
        self.assertEqual(code, 0, err)
        self.assertIn("/test/claude: version 2.1.301", out)

    def test_configure_checks_both_endpoints_then_saves_to_the_plugin(self):
        claude = FakeClaude()
        http = FakeHttp()
        code, out, err = self.run_cli("configure", "--key", KEY, "--api-url", OTHER_API + "/", "--no-mcp",
                                      claude=claude, http=http)
        self.assertEqual(code, 0, err)
        self.assertEqual([(call["method"], call["url"].split("?")[0]) for call in http.calls],
                         [("GET", OTHER_URL), ("POST", OTHER_LEDGER_URL), ("POST", OTHER_URL)])
        save = [call for call in claude.calls if "--values-stdin" in call["args"]][-1]
        self.assertEqual(save["args"][:4], ["plugin", "configure", "mezmo@mezmo", "--values-stdin"])
        self.assertEqual(json.loads(save["stdin"]), {
            "governance_access_key": KEY, "api_url": OTHER_API, "governance_enabled": "true", "ledger_enabled": "true",
            "mcp_url": "off",
        })
        self.assertNotIn(KEY, out + err)
        self.assertIn("sts_…cdef", out)
        self.assertIn(f"recorded at {OTHER_LEDGER_URL}", out)
        self.assertIn("ledger_enabled", out)
        self.assertNotIn("Warning", out)

    def test_configure_warns_before_saving_a_key_mezmo_has_no_agent_for(self):
        # The real mock server: the key works, but no agent uses it, or the agent has no policy.
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "tools"))
        import mock_governance

        cases = {
            "ENOAGENT": [],
            "EPOLICYUNASSIGNED": [{"agent_id": "a1", "name": "Claude Code on example.test", "policy_id": None}],
        }
        for code, agents in cases.items():
            with self.subTest(code=code):
                state = mock_governance.governance_state()
                state["agents"] = agents
                server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler([], [], state))
                threading.Thread(target=server.serve_forever, daemon=True).start()
                self.addCleanup(server.server_close)
                self.addCleanup(server.shutdown)
                claude = FakeClaude()
                code_, out, err = self.run_cli("configure", "--key", KEY, "--api-url",
                                               f"http://127.0.0.1:{server.server_port}", "--no-mcp",
                                               claude=claude, http=gc.mc.http_request)
                self.assertEqual(code_, 0, err)
                self.assertIn(f"Warning: Mezmo Governance returned HTTP 403 {code}", out)
                self.assertIn("blocks every Bash and MCP tool call", out)
                self.assertIn("Register an agent", out)
                self.assertLess(out.index("Warning: Mezmo Governance"), out.index("Saved Mezmo service account token"))
                self.assertTrue(claude.key_set)

    def test_configure_names_an_agent_check_it_could_not_finish(self):
        for authorize, said in (
            ((200, '{"approved":true}'), "found the service account's agent and its policy"),
            ((207, '{"approved":false}'), "waits for a person"),
            ((500, "<html>\nboom</html>"), "Couldn't check the service account's Governance agent: Mezmo Governance returned HTTP 500."),
            ((403, '{"code":"EAUTH","message":"x"}'), "Couldn't check the service account's Governance agent"),
            ((200, "[]"), "Couldn't check"),
            # A reply cut off mid-body, or no status line: http.client raises these, not OSError.
            (http.client.IncompleteRead(b'{"appr', 40), "Couldn't check the service account's Governance agent"),
            (http.client.BadStatusLine(""), "Couldn't check the service account's Governance agent"),
            (ConnectionResetError("reset"), "Couldn't check the service account's Governance agent: reset"),
        ):
            with self.subTest(authorize=authorize):
                claude = FakeClaude()
                code, out, err = self.run_cli("configure", "--key", KEY, "--no-mcp", claude=claude,
                                              http=FakeHttp(authorize=authorize))
                self.assertEqual(code, 0, err)
                self.assertIn(said, out)
                self.assertNotIn("Warning: Mezmo Governance", out)
                self.assertTrue(claude.key_set)

    def test_configure_skip_check_sends_no_test_call(self):
        http = FakeHttp()
        code, _, err = self.run_cli("configure", "--key", KEY, "--no-mcp", "--skip-check", http=http)
        self.assertEqual(code, 0, err)
        self.assertEqual(http.calls, [])

    def test_configure_saves_when_only_the_ledger_check_fails(self):
        claude = FakeClaude()
        code, out, err = self.run_cli("configure", "--key", KEY, claude=claude, http=FakeHttp(ledger=(401, "{}")))
        self.assertEqual(code, 0, err)
        self.assertIn("ledger rejected", out)
        self.assertIn("Warning: the ledger check failed", out)
        self.assertTrue(claude.key_set)

    def test_configure_moves_an_older_governance_url_option_to_the_api_url(self):
        self.settings.write_text(json.dumps({"model": "opus", "pluginConfigs": {"mezmo@mezmo": {"options": {
            "governance_url": OTHER_URL, "other": "kept",
        }}}}))
        for claude in (FakeClaude(), FakeClaude(legacy_url=OTHER_URL)):
            with self.subTest(shown_by_the_cli=bool(claude.legacy_url)):
                http = FakeHttp()
                code, out, err = self.run_cli("configure", "--key", KEY, "--no-mcp", claude=claude, http=http)
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(saved(claude))["api_url"], OTHER_API)
                self.assertTrue(http.calls[0]["url"].startswith(OTHER_URL))
                self.assertIn(f"to api_url ({OTHER_API})", out)
                self.assertEqual(json.loads(self.settings.read_text()),
                                 {"model": "opus", "pluginConfigs": {"mezmo@mezmo": {"options": {"other": "kept"}}}})
                if claude.legacy_url is None:
                    self.settings.write_text(json.dumps({"model": "opus", "pluginConfigs": {"mezmo@mezmo": {"options": {
                        "other": "kept"}}}}))
        # An API URL given on the command line wins over the older option.
        claude = FakeClaude(legacy_url=OTHER_URL)
        self.run_cli("configure", "--key", KEY, "--api-url", "https://api.mezmo.com", claude=claude)
        self.assertEqual(json.loads(saved(claude))["api_url"], "")

    def test_configure_refuses_a_rejected_key(self):
        claude = FakeClaude()
        code, _, err = self.run_cli("configure", "--key", KEY, http=FakeHttp(401, "{}"), claude=claude)
        self.assertEqual(code, 3)
        self.assertFalse(any("--values-stdin" in call["args"] for call in claude.calls))
        self.assertIn("rejected", err)

    def test_configure_production_url_saves_an_empty_url(self):
        claude = FakeClaude()
        self.run_cli("configure", "--key", KEY, claude=claude)
        self.assertEqual(json.loads(saved(claude))["api_url"], "")

    def test_configure_names_environment_variables_that_override_the_saved_options(self):
        shell = {"MEZMO_GOVERNANCE_TOKEN": "sts_shell-admin-key", "MEZMO_GOVERNANCE_URL": OTHER_URL}
        code, out, err = self.run_cli("configure", "--key", KEY, environ=shell)
        self.assertEqual(code, 0, err)
        self.assertIn("Warning: MEZMO_GOVERNANCE_TOKEN and MEZMO_GOVERNANCE_URL in your environment override "
                      "the plugin's saved Mezmo key or URL.", out)
        self.assertNotIn("sts_shell-admin-key", out + err)
        self.assertNotIn("example.test", out + err)
        # Variables that say what was saved override nothing.
        same = {"MEZMO_GOVERNANCE_URL": PROD_URL + " ", "MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"}
        code, out, err = self.run_cli("configure", "--key", KEY, environ=same)
        self.assertEqual(code, 0, err)
        self.assertNotIn("override", out)
        # The MCP server connects to MEZMO_MCP_URL as written, so a trailing slash is another URL.
        code, out, err = self.run_cli("configure", "--key", KEY, environ={**same, "MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp/"})
        self.assertEqual(code, 0, err)
        self.assertIn("Warning: MEZMO_MCP_URL in your environment override", out)

    def test_configure_when_the_plugin_isnt_installed(self):
        code, _, err = self.run_cli("configure", "--key", KEY, claude=FakeClaude(installed=False))
        self.assertEqual(code, 4)
        self.assertIn("--store settings", err)

    def test_configure_into_the_settings_file(self):
        code, out, err = self.run_cli("configure", "--key", KEY, "--api-url", OTHER_API, "--store", "settings", "--no-mcp")
        self.assertEqual(code, 0, err)
        env = json.loads(self.settings.read_text())["env"]
        self.assertEqual(env, {
            "MEZMO_GOVERNANCE_URL": OTHER_URL, "MEZMO_LEDGER_URL": OTHER_LEDGER_URL, "MEZMO_GOVERNANCE_ACCESS_KEY": KEY,
        })
        self.assertNotIn(KEY, out + err)

    def test_configure_names_settings_env_that_overrides_the_saved_key_or_url(self):
        managed = self.dir / "managed-settings.json"
        managed.write_text(json.dumps({"env": {"MEZMO_LEDGER_URL": "https://ledger.example.test/x"}}))
        self.settings.write_text(json.dumps({"env": {
            "MEZMO_GOVERNANCE_ACCESS_KEY": "sts_other0000000000000000000000000",
            "MEZMO_MCP_URL": "https://mcp.example.test/mcp",
            "MEZMO_GOVERNANCE_URL": PROD_URL,
            "MEZMO_LEDGER_KEY": " " + KEY + "\n",
            "MEZMO_GOVERNANCE_TOKEN": "  ",
            "MEZMO_MCP_KEY": "",
        }}))
        code, out, err = self.run_cli("configure", "--key", KEY, managed_files=[managed])
        self.assertEqual(code, 0, err)
        warnings = [line for line in out.splitlines() if line.startswith("Warning:")]
        self.assertEqual(len(warnings), 2, out)
        self.assertIn(f"managed settings ({managed})", warnings[0])
        self.assertIn("MEZMO_LEDGER_URL ", warnings[0])
        self.assertIn(f"user settings ({self.settings})", warnings[1])
        self.assertIn("MEZMO_GOVERNANCE_ACCESS_KEY and MEZMO_MCP_URL ", warnings[1])
        # The same key or URL (the hooks strip whitespace) and an empty value are no override; values never show.
        for quiet in ("MEZMO_GOVERNANCE_URL", "MEZMO_LEDGER_KEY", "MEZMO_GOVERNANCE_TOKEN", "MEZMO_MCP_KEY",
                      "sts_other", "example.test"):
            self.assertNotIn(quiet, "\n".join(warnings))

    def test_configure_names_a_value_its_reader_uses_differently(self):
        # Each value differs from the saved one only in a way the hooks or the MCP server act on.
        cases = {
            # The hook posts to the URL as given, so a trailing slash is another endpoint.
            "MEZMO_GOVERNANCE_URL": PROD_URL + "/",
            "MEZMO_LEDGER_URL": PROD_LEDGER_URL + "/",
            # A key naming its scheme is sent as given: Bearer, not the saved key's Token.
            "MEZMO_GOVERNANCE_ACCESS_KEY": "Bearer " + KEY,
            "MEZMO_GOVERNANCE_TOKEN": "Bearer " + KEY,
            "MEZMO_LEDGER_KEY": "bearer " + KEY,
            # The MCP server reads its variables raw and adds "Bearer " itself.
            "MEZMO_MCP_KEY": "Bearer " + KEY,
            "MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp/",
        }
        raw = {
            # Not stripped: whitespace is part of the header or URL.
            "MEZMO_MCP_KEY": " " + KEY,
            "MEZMO_MCP_URL": " ",
        }
        for name, value in list(cases.items()) + list(raw.items()) + [("MEZMO_MCP_KEY", 7), ("MEZMO_GOVERNANCE_URL", 7)]:
            with self.subTest(name=name, value=value):
                self.settings.write_text(json.dumps({"env": {name: value}}))
                code, out, err = self.run_cli("configure", "--key", KEY)
                self.assertEqual(code, 0, err)
                warnings = [line for line in out.splitlines() if line.startswith("Warning:")]
                self.assertEqual(len(warnings), 1, out)
                self.assertIn(f"Warning: {name} in the env of user settings", warnings[0])
                self.assertNotIn(KEY, warnings[0])

    def test_configure_saves_a_pasted_scheme_prefix_off_the_plugin_key(self):
        # plugin.json sends the MCP header as "Bearer ${governance_access_key}": a saved "Bearer <key>"
        # would reach Mezmo MCP as "Bearer Bearer <key>".
        for pasted in ("Bearer " + KEY, "token " + KEY, "  Bearer  " + KEY + "\n"):
            with self.subTest(pasted=pasted):
                claude, http = FakeClaude(), FakeHttp()
                code, _, err = self.run_cli("configure", "--key", pasted, claude=claude, http=http)
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(saved(claude))["governance_access_key"], KEY)
                # Each check sends the header the saved key gives.
                self.assertEqual({call["headers"]["Authorization"] for call in http.calls}, {f"Token {KEY}", f"Bearer {KEY}"})

    def test_configure_takes_a_key_sent_as_the_same_header_as_no_override(self):
        # The hooks send a key as "Token <key>" unless it names its scheme, so "Token <key>" is the
        # header the saved key gives: setup_notice.read_as says so, and configure must agree.
        for name in ("MEZMO_GOVERNANCE_ACCESS_KEY", "MEZMO_GOVERNANCE_TOKEN", "MEZMO_LEDGER_KEY"):
            for value in ("Token " + KEY, " Token " + KEY + "\n"):
                with self.subTest(name=name, value=value):
                    self.settings.write_text(json.dumps({"env": {name: value}}))
                    code, out, err = self.run_cli("configure", "--key", KEY)
                    self.assertEqual(code, 0, err)
                    self.assertNotIn("Warning:", out)

    def test_configure_names_project_settings_and_unreadable_files_that_may_override(self):
        # Claude Code started in this folder lays the project's settings env over the user settings,
        # so a key or URL there wins over the one just saved, as a managed or user one does.
        managed = self.dir / "managed-settings.json"
        managed.write_text(json.dumps({"env": {"MEZMO_LEDGER_URL": "https://ledger.example.test/x"}}))
        folder = self.dir / "project"
        project = folder / ".claude"
        project.mkdir(parents=True)
        local, shared = project / "settings.local.json", project / "settings.json"
        local.write_text(json.dumps({"env": {"MEZMO_MCP_URL": "https://mcp.example.test/mcp"}}))
        shared.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_ACCESS_KEY": "sts_other0000000000000000000000000",
                                              "MEZMO_GOVERNANCE_URL": PROD_URL}}))
        self.settings.write_text(json.dumps({"env": {"MEZMO_LEDGER_KEY": "sts_other0000000000000000000000000"}}))
        code, out, err = self.run_cli("configure", "--key", KEY, managed_files=[managed], project_dir=folder)
        self.assertEqual(code, 0, err)
        warnings = [line for line in out.splitlines() if line.startswith("Warning:")]
        # Highest precedence first, as Claude Code applies them.
        self.assertEqual([w.split(" override ")[0] for w in warnings], [
            f"Warning: MEZMO_LEDGER_URL in the env of managed settings ({managed})",
            f"Warning: MEZMO_MCP_URL in the env of local project settings ({local})",
            f"Warning: MEZMO_GOVERNANCE_ACCESS_KEY in the env of project settings ({shared})",
            f"Warning: MEZMO_LEDGER_KEY in the env of user settings ({self.settings})",
        ], out)
        self.assertNotIn("sts_other", out + err)
        # A file that exists but can't be read may hold an override: it is named, never skipped.
        # A managed file that isn't there is no warning.
        managed.write_text("{not json")
        local.write_text("{not json")
        shared.write_text("{}")
        self.settings.write_text("{}")
        code, out, err = self.run_cli("configure", "--key", KEY, managed_files=[managed, self.dir / "absent.json"],
                                      project_dir=folder)
        self.assertEqual(code, 0, err)
        warnings = [line for line in out.splitlines() if line.startswith("Warning:")]
        self.assertEqual(len(warnings), 2, out)
        self.assertIn(f"managed settings ({managed}), which can't be read", warnings[0])
        self.assertIn(f"{local}, which can't be read", warnings[1])
        for warning in warnings:
            self.assertIn("may override the key or URL just saved", warning)
        self.assertNotIn("absent.json", out)

    def test_configure_into_the_settings_file_names_a_managed_override_only(self):
        managed = self.dir / "managed-settings.json"
        managed.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_TOKEN": "sts_other0000000000000000000000000"}}))
        self.settings.write_text(json.dumps({"env": {"MEZMO_MCP_URL": "https://mcp.example.test/mcp"}}))
        code, out, err = self.run_cli("configure", "--key", KEY, "--store", "settings", "--no-mcp",
                                      managed_files=[managed])
        self.assertEqual(code, 0, err)
        warnings = [line for line in out.splitlines() if line.startswith("Warning:")]
        self.assertEqual(len(warnings), 1, out)
        self.assertIn("MEZMO_GOVERNANCE_TOKEN", warnings[0])

    def test_configure_says_nothing_of_matching_settings_env(self):
        self.settings.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_ACCESS_KEY": KEY, "MEZMO_LEDGER_URL": PROD_LEDGER_URL}}))
        code, out, err = self.run_cli("configure", "--key", KEY)
        self.assertEqual(code, 0, err)
        self.assertNotIn("Warning:", out)

    def test_key_from_environment(self):
        claude = FakeClaude()
        code, _, err = self.run_cli("configure", environ={"MEZMO_GOVERNANCE_TOKEN": KEY}, claude=claude)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(saved(claude))["governance_access_key"], KEY)

    def test_remove_clears_plugin_options_and_settings(self):
        self.settings.write_text(json.dumps({"model": "opus", "env": {"MEZMO_GOVERNANCE_ACCESS_KEY": KEY, "FOO": "1"}}))
        claude = FakeClaude(key_set=True, saved_url=OTHER_URL)
        code, out, err = self.run_cli("remove", claude=claude)
        self.assertEqual(code, 0, err)
        # An empty string can't clear a sensitive option, so the key is overwritten and the switch turned off.
        self.assertEqual(json.loads(saved(claude)), {
            "governance_access_key": "off", "api_url": "", "governance_enabled": "false", "ledger_enabled": "false",
            # The plugin's MCP server would otherwise keep connecting with "Bearer off"; "removed", which
            # no configure saves, tells status the key is the placeholder (sd:12828).
            "mcp_url": "removed",
        })
        self.assertEqual(json.loads(self.settings.read_text()), {"model": "opus", "env": {"FOO": "1"}})
        code, out, _ = self.run_cli("status", "--json", claude=claude)
        self.assertFalse(json.loads(out)["configured"])
        self.assertFalse(json.loads(out)["ledger"]["on"])

    def test_status_after_remove_shows_no_saved_key(self):
        # remove leaves the "off" placeholder in the key option, which no hook reads: status must not
        # call it a key switched off, or signup takes it for a saved key and refuses (sd:12819).
        claude = FakeClaude(key_set=True)
        code, _, err = self.run_cli("remove", claude=claude)
        self.assertEqual(code, 0, err)
        code, out, _ = self.run_cli("status", "--json", claude=claude)
        report = json.loads(out)
        self.assertIs(report["configured"], False)
        self.assertIs(report["switched_off"], False)
        self.assertIsNone(report["source"])
        self.assertIsNone(report["ledger"]["source"])
        # A key the person saved again over the placeholder, with one switch on, is a saved key again.
        claude.enabled = True
        report = json.loads(self.run_cli("status", "--json", claude=claude)[1])
        self.assertEqual(report["source"], "plugin options")
        claude.enabled, claude.mcp_url = False, None
        self.assertIs(json.loads(self.run_cli("status", "--json", claude=claude)[1])["switched_off"], True)

    def test_a_real_key_with_mcp_removed_is_still_a_saved_key(self):
        # configure --mcp-only on production, then remove --mcp-only, leaves a real key with both switches
        # off, no API URL and MCP off: the options remove saves looked the same but for the key, which the
        # CLI hides. Read as no key, signup would save over it and teardown revoke it (sd:12828).
        claude = FakeClaude()
        self.assertEqual(self.run_cli("configure", "--key", KEY, "--mcp-only", claude=claude)[0], 0)
        code, _, err = self.run_cli("remove", "--mcp-only", claude=claude)
        self.assertEqual(code, 0, err)
        code, out, _ = self.run_cli("status", "--json", claude=claude)
        report = json.loads(out)
        self.assertIs(report["switched_off"], True)
        self.assertEqual(report["source"], "plugin options")
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "tools"))
        import signup

        done = signup.subprocess.CompletedProcess([], 0, out, "")
        with patch.object(signup.subprocess, "run", return_value=done):
            self.assertIs(signup.saved_key_state(), True)
            with self.assertRaises(signup.Stop):
                signup.refuse_held_key(signup.Output())

    def test_remove_mcp_only_after_a_full_remove_keeps_the_removed_marker(self):
        # remove leaves the placeholder key and the removed marker; remove --mcp-only after it must not turn the
        # marker into off, which would make the placeholder read as a real key with every switch off.
        claude = FakeClaude()
        self.assertEqual(self.run_cli("configure", "--key", KEY, claude=claude)[0], 0)
        self.assertEqual(self.run_cli("remove", claude=claude)[0], 0)
        before = json.loads(self.run_cli("status", "--json", claude=claude)[1])
        self.assertIsNone(before["source"])
        claude.calls.clear()
        code, out, err = self.run_cli("remove", "--mcp-only", claude=claude)
        self.assertEqual(code, 0, err)
        self.assertEqual(claude.mcp_url, gc.MCP_REMOVED)
        self.assertIn("already off", out)
        report = json.loads(self.run_cli("status", "--json", claude=claude)[1])
        self.assertIsNone(report["source"])
        self.assertIsNone(report["ledger"]["source"])

    def test_remove_mcp_only_turns_off_the_plugins_server_and_an_earlier_one(self):
        claude = FakeClaude(key_set=True)
        claude.mcp = {"scope": "user", "url": PROD_MCP_URL}
        code, out, err = self.run_cli("remove", "--mcp-only", claude=claude)
        self.assertEqual(code, 0, err)
        # Only the MCP URL changes: governance and the ledger keep their key.
        self.assertEqual(json.loads(saved(claude)), {"mcp_url": "off"})
        self.assertIsNone(claude.mcp)
        self.assertIn("connects nowhere", out)
        self.assertEqual(out.splitlines()[-1], "Run /reload-plugins (or start a new Claude Code session) to apply it.")

    def test_remove_mcp_only_reports_a_server_it_couldnt_remove(self):
        claude = FakeClaude(key_set=True)
        claude.mcp = {"scope": "user", "url": PROD_MCP_URL}
        real = claude.__call__

        def refuse_remove(args, stdin=None):
            if args[:2] == ["mcp", "remove"]:
                claude.calls.append({"args": list(args), "stdin": stdin})
                return 1, "permission denied"
            return real(args, stdin)

        code, out, err = self.run_cli("remove", "--mcp-only", claude=refuse_remove)
        self.assertEqual(code, gc.EXIT_ERROR)
        self.assertNotIn("Removed the user-scope", out)
        self.assertIn("Removal incomplete: the user-scope mezmo MCP server is still there", err)

    def test_remove_mcp_only_still_removes_an_earlier_server_without_plugin_options(self):
        # Loaded with --plugin-dir, the plugin has no options to save; the old server still goes.
        claude = FakeClaude(installed=False)
        claude.mcp = {"scope": "user", "url": PROD_MCP_URL}
        code, out, err = self.run_cli("remove", "--mcp-only", claude=claude)
        self.assertEqual(code, 0, err)
        self.assertIsNone(claude.mcp)
        self.assertIn("isn't installed from a marketplace", out)
        self.assertIn("Removed the user-scope mezmo MCP server", out)

    def test_remove_overwrites_key_even_when_governance_is_disabled(self):
        claude = FakeClaude(key_set=True, enabled=False)
        code, out, _ = self.run_cli("remove", claude=claude)
        self.assertEqual(code, 0)
        self.assertIn("saved key is overwritten", out)
        self.assertEqual(json.loads(saved(claude))["governance_access_key"], "off")
        # The CLI cannot distinguish a removed placeholder from a saved secret.
        code, out, err = self.run_cli("remove", claude=claude)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(saved(claude))["governance_access_key"], "off")

    def test_remove_reports_disabled_key_cleanup_failure_and_cleans_settings(self):
        self.settings.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_TOKEN": KEY}}))
        claude = FakeClaude(key_set=True, enabled=False, refuse="keychain locked")
        code, out, err = self.run_cli("remove", claude=claude)
        self.assertEqual(code, gc.EXIT_ERROR)
        self.assertIn("Removal incomplete", err)
        self.assertNotIn("env", json.loads(self.settings.read_text()))

    def test_status_switched_off_but_key_kept(self):
        code, out, _ = self.run_cli("status", "--json", claude=FakeClaude(key_set=True, enabled=False))
        report = json.loads(out)
        self.assertFalse(report["configured"])
        self.assertTrue(report["switched_off"])

    def test_status_reports_sources_and_the_newest_session(self):
        self.sessions.mkdir()
        older = self.sessions / "older.json"
        older.write_text(json.dumps({"session_id": "older", "counts": {"allowed": 9}, "pending": {}}))
        os.utime(older, (1, 1))
        (self.sessions / "s-2.json").write_text(json.dumps({
            "session_id": "s-2", "updated": "2026-10-15T20:00:00+00:00",
            "counts": {"allowed": 4, "denied": 1, "expired": 0, "errors": 0},
            "pending": {"d-1": {"tool": "claude_code/Bash", "since_ms": 1}},
            "last": {"ts": "2026-10-15T20:00:00+00:00", "tool": "claude_code/Bash", "outcome": "denied",
                     "detail": "shell is not allowed", "by_person": True},
        }))
        code, out, _ = self.run_cli("status", "--json", "--state-dir", str(self.sessions),
                                    claude=FakeClaude(key_set=True, saved_url=OTHER_API))
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertTrue(report["configured"])
        self.assertEqual(report["source"], "plugin options")
        self.assertEqual(report["url"], OTHER_URL)
        self.assertEqual(report["latest_session"]["session_id"], "s-2")
        self.assertEqual(report["latest_session"]["counts"]["allowed"], 4)
        self.assertEqual(report["latest_session"]["pending"], 1)
        self.assertEqual(report["last_result"]["outcome"], "denied")
        code, text, _ = self.run_cli("status", "--state-dir", str(self.sessions),
                                     claude=FakeClaude(key_set=True, saved_url=OTHER_API))
        self.assertIn("4 allowed, 1 denied", text)
        self.assertIn("1 waiting for a person", text)
        self.assertIn("decided by a person", text)

    def test_status_names_the_calling_session_for_the_ledger_read(self):
        sid = "3f1c2b9e-5a7d-4e10-9c3b-0d2e8f6a1b44"
        code, out, _ = self.run_cli("status", "--json", environ={"CLAUDE_CODE_SESSION_ID": f" {sid}\n"})
        self.assertEqual((code, json.loads(out)["this_session"]), (0, sid))
        code, text, _ = self.run_cli("status", environ={"CLAUDE_CODE_SESSION_ID": sid})
        self.assertIn(f"This session: {sid}", text)
        self.assertIn(f"list_ledger_entries with session_id {sid}", text)

    def test_status_says_when_the_calling_session_is_unknown(self):
        # Absent, empty, or not an id shape (markup, a newline inside, too long): never echoed.
        for value in (None, "", "   ", "<b>x</b>", "a\nb", "x" * 300, "ünï"):
            with self.subTest(value=value):
                environ = {} if value is None else {"CLAUDE_CODE_SESSION_ID": value}
                code, out, _ = self.run_cli("status", "--json", environ=environ)
                self.assertIsNone(json.loads(out)["this_session"])
                code, text, _ = self.run_cli("status", environ=environ)
                self.assertIn("This session: unknown", text)
                if value and value.strip():
                    self.assertNotIn(value.strip(), text)

    def test_status_without_session_files(self):
        code, out, _ = self.run_cli("status", "--json", "--state-dir", str(self.sessions), claude=FakeClaude())
        self.assertIsNone(json.loads(out)["latest_session"])

    def test_status_environment_wins(self):
        self.settings.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_ACCESS_KEY": KEY}}))
        code, out, _ = self.run_cli("status", "--json", claude=FakeClaude(key_set=True))
        report = json.loads(out)
        self.assertEqual(report["source"], "user settings")
        self.assertEqual(report["key"], "sts_…cdef")
        self.assertEqual(report["url"], PROD_URL)
        self.assertNotIn(KEY, out)

    def test_status_warns_of_ledger_variables_the_hooks_ignore(self):
        marker = "0123456789abcdef" * 2
        code, out, _ = self.run_cli("status", "--json")
        self.assertEqual((code, json.loads(out)["warnings"]), (0, []))
        environ = {"MEZMO_LEDGER_INCIDENT_KEY": "pagerduty:TEST-1", "MEZMO_LEDGER_ACCOUNT": "leftover"}
        code, out, _ = self.run_cli("status", environ=environ)
        self.assertEqual(code, 0)
        self.assertIn("Warning: MEZMO_LEDGER_INCIDENT_KEY=pagerduty:TEST-1 is set (from environment), but not by "
                      "ledger_investigation.py launch, so the ledger hooks ignore it", out)
        self.assertIn("Warning: MEZMO_LEDGER_ACCOUNT is set (from environment), but unused since 0.6.0. Remove it.", out)
        # Set by launch: nothing to warn of.
        code, out, _ = self.run_cli("status", "--json", environ={**environ, "MEZMO_LEDGER_LAUNCHED": marker})
        self.assertEqual(json.loads(out)["warnings"], [
            "MEZMO_LEDGER_ACCOUNT is set (from environment), but unused since 0.6.0. Remove it.",
        ])
        # A marker that isn't launch's shape vouches for nothing.
        code, out, _ = self.run_cli("status", "--json", environ={**environ, "MEZMO_LEDGER_LAUNCHED": "1"})
        self.assertEqual(len(json.loads(out)["warnings"]), 2)
        # Another key in user settings wins, and the launch marker does not vouch for it.
        self.settings.write_text(json.dumps({"env": {"MEZMO_LEDGER_INCIDENT_KEY": "jira:LOG-1"}}))
        code, out, _ = self.run_cli("status", "--json", environ={"MEZMO_LEDGER_LAUNCHED": marker})
        (warning,) = json.loads(out)["warnings"]
        self.assertIn("MEZMO_LEDGER_INCIDENT_KEY=jira:LOG-1 is set (from user settings)", warning)

    def test_status_shows_the_ledger_and_its_retry_file(self):
        spool = self.dir / "ledger-spool.jsonl"
        spool.write_text('{"event":{},"url":"x"}\n{"event":{},"url":"x"}\n')
        environ = {"MEZMO_LEDGER_SPOOL": str(spool)}
        cases = [
            # (plugin, environment, on, url)
            (FakeClaude(key_set=True, saved_url=OTHER_API), {}, True, OTHER_LEDGER_URL),
            # The ledger has its own switch: governance's leaves it on.
            (FakeClaude(key_set=True, enabled=False), {}, True, PROD_LEDGER_URL),
            (FakeClaude(key_set=True, ledger_enabled=False), {}, False, None),
            # The switch wins over MEZMO_LEDGER_URL, and no key means nothing is sent.
            (FakeClaude(key_set=True, ledger_enabled=False), {"MEZMO_LEDGER_URL": OTHER_LEDGER_URL}, False, None),
            (FakeClaude(), {"MEZMO_LEDGER_URL": OTHER_LEDGER_URL}, False, None),
            (FakeClaude(), {}, False, None),
            (FakeClaude(), {"MEZMO_GOVERNANCE_TOKEN": KEY}, True, PROD_LEDGER_URL),
        ]
        for claude, env, on, url in cases:
            with self.subTest(env=env, ledger_enabled=claude.ledger_enabled, key_set=claude.key_set):
                code, out, err = self.run_cli("status", "--json", environ={**environ, **env}, claude=claude)
                self.assertEqual(code, 0, err)
                ledger = json.loads(out)["ledger"]
                self.assertEqual((ledger["on"], ledger["url"], ledger["waiting"]), (on, url, 2))
                self.assertNotIn("readable_key", ledger)
                self.assertNotIn(KEY, out)
        code, out, _ = self.run_cli("status", environ=environ, claude=FakeClaude(key_set=True, ledger_enabled=False))
        self.assertIn("The Mezmo ledger is off: the plugin's ledger_enabled option is off.", out)
        self.assertIn("Waiting in the retry file", out)

    def test_status_unconfigured(self):
        code, out, _ = self.run_cli("status", claude=FakeClaude(installed=False))
        self.assertEqual(code, 0)
        self.assertIn("off", out)

    def test_check_uses_the_settings_key(self):
        self.settings.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_ACCESS_KEY": KEY, "MEZMO_GOVERNANCE_URL": OTHER_URL}}))
        http = FakeHttp()
        code, out, _ = self.run_cli("check", http=http)
        self.assertEqual(code, 0)
        self.assertTrue(http.calls[0]["url"].startswith(OTHER_URL))
        # MEZMO_GOVERNANCE_URL names governance only: the ledger URL comes from the API URL option or production.
        self.assertEqual(http.calls[1]["url"], PROD_LEDGER_URL)

    def test_check_fails_when_the_ledger_does_and_skips_a_ledger_switched_off(self):
        environ = {"MEZMO_GOVERNANCE_TOKEN": KEY}
        code, out, _ = self.run_cli("check", environ=environ, http=FakeHttp(ledger=(401, "{}")))
        self.assertEqual(code, gc.EXIT_REJECTED)
        self.assertIn(f"FAIL  {PROD_LEDGER_URL}", out)
        http = FakeHttp(ledger=(401, "{}"))
        code, out, _ = self.run_cli("check", environ=environ, http=http, claude=FakeClaude(ledger_enabled=False))
        self.assertEqual(code, 0, out)
        self.assertIn("skip  the Mezmo ledger is off", out)
        self.assertEqual([call["method"] for call in http.calls], ["GET"])

    def test_configure_warns_when_the_ledger_or_mcp_reply_is_cut_off(self):
        # Governance answers; the ledger and MCP replies break off. Both only warn, so setup still saves.
        def send(method, url, headers, body=None, timeout=15.0):
            if method == "GET":
                return 404, "{}"
            raise http.client.IncompleteRead(b"")

        claude = FakeClaude()
        code, out, err = self.run_cli("configure", "--key", KEY, claude=claude, http=send)
        self.assertEqual(code, 0, err)
        self.assertIn("Warning: the ledger check failed", out)
        self.assertIn(f"Warning: Mezmo MCP at {PROD_MCP_URL} didn't accept the key", out)
        self.assertTrue(saved(claude))

    def test_check_skips_a_key_kept_as_a_sensitive_option(self):
        # /mezmo:test runs check; an unreadable key is not a failure, so it exits 0 and sends nothing.
        http = FakeHttp()
        code, out, err = self.run_cli("check", claude=FakeClaude(key_set=True), http=http)
        self.assertEqual(code, 0, err)
        self.assertIn("skip  the service account token is a sensitive plugin option", out)
        self.assertIn("--key-file", out)
        self.assertEqual((err, http.calls), ("", []))

    def test_check_skips_a_sensitive_option_key_with_governance_off(self):
        # configure --governance-off and --mcp-only save the key with the switch off: the key is still set.
        http = FakeHttp()
        code, out, err = self.run_cli("check", claude=FakeClaude(key_set=True, enabled=False), http=http)
        self.assertEqual(code, 0, err)
        self.assertNotIn("isn't configured", err)
        self.assertIn("skip  the service account token is a sensitive plugin option", out)
        self.assertEqual(http.calls, [])

    def test_check_after_remove_reports_no_saved_key(self):
        # remove saves the "off" placeholder over the key; check must not take it for a key kept as a
        # sensitive option and skip, as status already doesn't (sd:12834).
        claude, http = FakeClaude(key_set=True), FakeHttp()
        self.assertEqual(self.run_cli("remove", claude=claude)[0], 0)
        code, out, err = self.run_cli("check", claude=claude, http=http)
        self.assertEqual(code, gc.EXIT_USAGE, out)
        self.assertNotIn("sensitive plugin option", out)
        self.assertIn("isn't configured", err)
        self.assertEqual(http.calls, [])
        # A real key with every switch off and MCP off, from configure --mcp-only then remove --mcp-only,
        # is still a saved key.
        claude = FakeClaude()
        self.assertEqual(self.run_cli("configure", "--key", KEY, "--mcp-only", claude=claude)[0], 0)
        self.assertEqual(self.run_cli("remove", "--mcp-only", claude=claude)[0], 0)
        code, out, err = self.run_cli("check", claude=claude, http=http)
        self.assertEqual(code, 0, err)
        self.assertIn("skip  the service account token is a sensitive plugin option", out)

    def test_check_without_any_key_still_fails(self):
        code, _, err = self.run_cli("check")
        self.assertEqual(code, gc.EXIT_USAGE)
        self.assertIn("isn't configured", err)

    def test_managed_merges_into_an_existing_document(self):
        doc = self.dir / "managed.json"
        doc.write_text(json.dumps({"env": {"CLAUDE_CODE_ENABLE_TELEMETRY": "1"}}))
        code, out, err = self.run_cli("managed", "--key", KEY, "--api-url", OTHER_API, "--required", "--output", str(doc))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(doc.read_text())["env"], {
            "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
            "MEZMO_GOVERNANCE_URL": OTHER_URL,
            "MEZMO_GOVERNANCE_ACCESS_KEY": KEY,
            "MEZMO_GOVERNANCE_REQUIRED": "1",
            "MEZMO_LEDGER_URL": OTHER_LEDGER_URL,
        })
        self.assertNotIn(KEY, out)

    def test_managed_rerun_drops_a_stale_required(self):
        doc = self.dir / "managed.json"
        self.run_cli("managed", "--key", KEY, "--required", "--output", str(doc))
        self.run_cli("managed", "--key", KEY, "--output", str(doc))
        self.assertNotIn("MEZMO_GOVERNANCE_REQUIRED", json.loads(doc.read_text())["env"])


PROD_MCP_URL = "https://mcp.mezmo.com/mcp"
OTHER_MCP_URL = "https://mcp.example.test/mcp"


class FakeSecurity:
    """Stands in for macOS's `security`: `key` is the Keychain item's password, or None for no item."""

    def __init__(self, key=None):
        self.key, self.calls = key, []

    def __call__(self, args):
        self.calls.append(list(args))
        if self.key is None:
            return 44, ""
        return 0, (self.key + "\n") if "-w" in args else 'keychain: "login.keychain-db"\n'


class SetupConnectsMcpTest(CliCase):
    """The plugin declares the mezmo MCP server from its options, so configure saves the MCP URL with
    the key, checks the key against it, and adds no server of its own."""

    def mcp_calls(self, claude, verb):
        return [call["args"] for call in claude.calls if call["args"][:2] == ["mcp", verb]]

    def test_production_saves_the_mcp_url_and_checks_the_key_without_adding_a_server(self):
        claude, http = FakeClaude(), FakeHttp()
        code, out, err = self.run_cli("configure", "--key", KEY, claude=claude, http=http)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(saved(claude))["mcp_url"], PROD_MCP_URL)
        self.assertEqual(self.mcp_calls(claude, "add"), [])
        (check,) = [call for call in http.calls if call["url"] == PROD_MCP_URL]
        self.assertEqual(check["headers"]["Authorization"], f"Bearer {KEY}")
        self.assertIn(f"Mezmo MCP: the plugin connects to {PROD_MCP_URL} with this key.", out)
        self.assertEqual(out.splitlines()[-1], "Run /reload-plugins (or start a new Claude Code session) to apply it.")
        self.assertNotIn(KEY, out + err)

    def test_another_api_url_needs_its_mcp_url_before_anything_is_checked_or_saved(self):
        claude, http = FakeClaude(), FakeHttp()
        code, _, err = self.run_cli("configure", "--key", KEY, "--api-url", OTHER_API, claude=claude, http=http)
        self.assertEqual(code, gc.EXIT_USAGE)
        self.assertIn("--mcp-url", err)
        self.assertEqual(http.calls, [])
        self.assertFalse(any("--values-stdin" in call["args"] for call in claude.calls))

    def test_another_api_url_saves_the_mcp_url_given(self):
        claude = FakeClaude()
        code, _, err = self.run_cli("configure", "--key", KEY, "--api-url", OTHER_API, "--mcp-url", OTHER_MCP_URL,
                                    claude=claude)
        self.assertEqual(code, 0, err)
        values = json.loads(saved(claude))
        self.assertEqual((values["api_url"], values["mcp_url"]), (OTHER_API, OTHER_MCP_URL))

    def test_an_mcp_url_that_is_not_https_is_refused(self):
        code, _, err = self.run_cli("configure", "--key", KEY, "--mcp-url", "http://mcp.example.test/mcp")
        self.assertEqual(code, gc.EXIT_ERROR)
        self.assertIn("https://", err)

    def test_no_reply_that_echoes_the_key_prints_it_even_cut_at_the_limit(self):
        # A reply may echo the Authorization value; the detail is cut at 200 characters, so a key
        # masked after the cut would leave its first characters on screen.
        for pad in (0, 190, 196):
            echo = "x" * pad + f"Authorization: Bearer {KEY}"
            cases = [
                ("ledger, governance off", ("--governance-off", "--no-mcp"), {"status": 403, "ledger": (400, echo)}),
                ("ledger warning", ("--no-mcp",), {"ledger": (400, echo)}),
                ("governance", ("--no-mcp",), {"status": 500, "body": echo}),
                ("mcp warning", (), {"mcp": (500, echo)}),
            ]
            for name, args, http_args in cases:
                with self.subTest(case=name, pad=pad):
                    code, out, err = self.run_cli("configure", "--key", KEY, *args, http=FakeHttp(**http_args))
                    self.assertNotIn(KEY[:10], out + err)
                    self.assertNotIn(KEY[-10:], out + err)

    def test_a_rejected_mcp_key_still_saves_and_warns(self):
        claude = FakeClaude()
        code, out, err = self.run_cli("configure", "--key", KEY, claude=claude, http=FakeHttp(mcp=(401, "{}")))
        self.assertEqual(code, 0, err)
        self.assertTrue(claude.key_set)
        self.assertIn(f"Warning: Mezmo MCP at {PROD_MCP_URL} didn't accept the key", out)

    def test_an_earlier_user_scope_server_is_removed_and_a_project_one_is_named(self):
        claude = FakeClaude()
        claude.mcp = {"scope": "user", "url": PROD_MCP_URL}
        code, out, err = self.run_cli("configure", "--key", KEY, claude=claude)
        self.assertEqual((code, claude.mcp), (0, None), err)
        self.assertEqual(self.mcp_calls(claude, "remove"), [["mcp", "remove", "mezmo", "-s", "user"]])
        self.assertIn("the plugin brings its own", out)
        claude = FakeClaude()
        claude.mcp = {"scope": "project", "url": OTHER_MCP_URL}
        code, out, err = self.run_cli("configure", "--key", KEY, claude=claude)
        self.assertEqual((code, self.mcp_calls(claude, "remove")), (0, []), err)
        self.assertIn("Remove it there to avoid duplicate tools", out)

    def test_a_user_scope_server_at_another_url_is_never_removed(self):
        # sd:12857: a dev server the person uses is no earlier setup of this URL; signup runs the
        # --governance-off form, so both forms keep it, and name it with the command that removes it.
        dev = "https://mcp.dev.example.test/mcp"
        for args in ((), ("--governance-off",)):
            with self.subTest(args=args):
                claude = FakeClaude()
                claude.mcp = {"scope": "user", "url": dev}
                code, out, err = self.run_cli("configure", "--key", KEY, *args, claude=claude)
                self.assertEqual(code, 0, err)
                self.assertEqual(self.mcp_calls(claude, "remove"), [])
                self.assertEqual(claude.mcp, {"scope": "user", "url": dev})
                self.assertIn(f"Kept the user-scope mezmo MCP server at {dev}: it connects to another "
                              f"Mezmo MCP than {PROD_MCP_URL}", out)
                self.assertIn("claude mcp remove mezmo -s user", out)
                self.assertNotIn("Removed the user-scope", out)
        # The same URL, case and a trailing slash aside, is the earlier setup's and still goes.
        claude = FakeClaude()
        claude.mcp = {"scope": "user", "url": PROD_MCP_URL.upper() + "/"}
        code, out, err = self.run_cli("configure", "--key", KEY, claude=claude)
        self.assertEqual((code, claude.mcp), (0, None), err)
        self.assertIn("Removed the user-scope mezmo MCP server", out)

    def test_the_settings_store_never_replaces_a_user_scope_server_at_another_url(self):
        dev = "https://mcp.dev.example.test/mcp"
        claude = FakeClaude()
        claude.mcp = {"scope": "user", "url": dev}
        code, out, err = self.run_cli("configure", "--key", KEY, "--store", "settings", claude=claude)
        self.assertEqual(code, 0, err)
        self.assertEqual((self.mcp_calls(claude, "remove"), self.mcp_calls(claude, "add")), ([], []))
        self.assertEqual(claude.mcp, {"scope": "user", "url": dev})
        self.assertIn(f"Warning: Kept the user-scope mezmo MCP server at {dev}", out)
        self.assertIn(f"then run /mezmo:setup mcp to connect {PROD_MCP_URL}", out)
        # One at this run's URL is replaced, so it carries the new key.
        claude = FakeClaude()
        claude.mcp = {"scope": "user", "url": PROD_MCP_URL}
        code, out, err = self.run_cli("configure", "--key", KEY, "--store", "settings", claude=claude)
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.mcp_calls(claude, "add")), 1)
        self.assertEqual(claude.mcp, {"scope": "user", "url": PROD_MCP_URL})

    def test_a_failed_mcp_check_keeps_the_earlier_user_scope_server(self):
        # The plugin's server is not proven to work, so the one that may still work stays.
        def cut_off(method, url, headers, body=None, timeout=15.0):
            if url == PROD_MCP_URL:
                raise http.client.IncompleteRead(b"")
            return (404, "{}") if method == "GET" else (202, '{"accepted":0}')

        for name, send in (("cut off", cut_off), ("rejected", FakeHttp(mcp=(401, "{}")))):
            with self.subTest(name):
                claude = FakeClaude()
                claude.mcp = {"scope": "user", "url": PROD_MCP_URL}
                code, out, err = self.run_cli("configure", "--key", KEY, claude=claude, http=send)
                self.assertEqual(code, 0, err)
                self.assertEqual(self.mcp_calls(claude, "remove"), [])
                self.assertEqual(claude.mcp, {"scope": "user", "url": PROD_MCP_URL})
                self.assertIn("Kept the user-scope mezmo MCP server", out)
                self.assertIn("claude mcp remove mezmo -s user", out)

    def test_no_mcp_turns_the_plugins_server_off_so_the_key_goes_nowhere(self):
        # The plugin's server always sends the saved key; an empty URL would mean production's.
        for args in ((), ("--api-url", OTHER_API)):
            with self.subTest(args=args):
                claude, http = FakeClaude(), FakeHttp()
                code, out, err = self.run_cli("configure", "--key", KEY, "--no-mcp", *args, claude=claude, http=http)
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(saved(claude))["mcp_url"], "off")
                self.assertFalse(any(call["args"][:1] == ["mcp"] for call in claude.calls))
                self.assertNotIn(PROD_MCP_URL, [call["url"] for call in http.calls])
                self.assertIn("Mezmo MCP is off", out)

    def test_mcp_only_saves_the_key_with_governance_and_the_ledger_off(self):
        claude, http = FakeClaude(), FakeHttp()
        code, out, err = self.run_cli("configure", "--key", KEY, "--mcp-only", claude=claude, http=http)
        self.assertEqual(code, 0, err)
        values = json.loads(saved(claude))
        self.assertEqual((values["governance_enabled"], values["ledger_enabled"]), ("false", "false"))
        self.assertEqual([call["url"] for call in http.calls], [PROD_MCP_URL])
        self.assertIn("Mezmo Governance and the ledger are off", out)
        for args in (("--no-mcp",), ("--store", "settings")):
            with self.subTest(args=args):
                self.assertEqual(self.run_cli("configure", "--key", KEY, "--mcp-only", *args)[0], gc.EXIT_USAGE)


    def test_governance_off_saves_a_key_whose_agent_has_no_policy_yet(self):
        # A new sign-up's agent has no policy: governance answers 403 EPOLICYUNASSIGNED, and a hook with the
        # check on would block every Bash and MCP call, the agent's own setup included.
        claude = FakeClaude()
        http = FakeHttp(status=403, body='{"code":"EPOLICYUNASSIGNED"}')
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp", claude=claude, http=http)
        self.assertEqual(code, 0, err)
        values = json.loads(saved(claude))
        self.assertEqual((values["governance_enabled"], values["ledger_enabled"]), ("false", "true"))
        self.assertEqual([call["method"] for call in http.calls], ["POST"])
        self.assertIn("The Mezmo Governance check is off until this agent has a policy", out)
        for args in (("--mcp-only",), ("--store", "settings")):
            with self.subTest(args=args):
                self.assertEqual(self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp", *args)[0],
                                 gc.EXIT_USAGE)

    def test_a_step_after_the_save_that_fails_still_reports_the_key_saved(self):
        # signup reads a non-zero exit as no key saved and keeps the key file: a warning-class step after
        # the save must not turn a saved key into a reported failure.
        unassigned = '{"code":"EPOLICYUNASSIGNED"}'
        for args, fake in ((("--governance-off", "--no-mcp"), FakeHttp(status=403, body=unassigned)),
                           (("--store", "settings", "--no-mcp"), FakeHttp())):
            with self.subTest(args=args), patch.object(gc, "settings_overrides", side_effect=OSError("disk gone")):
                code, out, err = self.run_cli("configure", "--key", KEY, *args, claude=FakeClaude(), http=fake)
                self.assertEqual(code, 0, err)
                self.assertIn("Saved Mezmo service account token", out)
                self.assertIn("Warning: the key is saved, but a step after the save stopped: disk gone", out + err)

    def test_governance_off_saves_nothing_when_the_ledger_answers_accepted_false(self):
        # The ledger is the sole check with governance off: a boolean is no proof it took the key.
        claude = FakeClaude()
        http = FakeHttp(ledger=(202, '{"accepted":false}'))
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp", claude=claude, http=http)
        self.assertEqual(code, gc.EXIT_REJECTED, out)
        self.assertIn("Not saved. Unexpected answer from the Mezmo ledger", err)
        self.assertEqual([call for call in claude.calls if "--values-stdin" in call["args"]], [])

    def test_governance_off_stops_while_an_env_key_keeps_the_check_on(self):
        # The hook takes a key from its environment, which a settings env block feeds, before it reads
        # the plugin's switch: with one in effect, the switch turns nothing off, so nothing is saved.
        other = "sts_" + "envkeydummy0000000000"
        managed = self.dir / "managed-settings.json"
        cases = [
            ("shell env", {"MEZMO_GOVERNANCE_ACCESS_KEY": other}, None, None, "the environment"),
            ("shell env token", {"MEZMO_GOVERNANCE_TOKEN": " " + KEY + " "}, None, None, "the environment"),
            ("settings env", {}, {"MEZMO_GOVERNANCE_ACCESS_KEY": other}, None, f"user settings ({self.settings})"),
            ("same key in settings", {}, {"MEZMO_GOVERNANCE_TOKEN": KEY}, None, f"user settings ({self.settings})"),
            ("managed env", {}, None, {"MEZMO_GOVERNANCE_ACCESS_KEY": other}, f"managed settings ({managed})"),
        ]
        for name, environ, user_env, managed_env, source in cases:
            with self.subTest(case=name):
                self.settings.write_text(json.dumps({"env": user_env} if user_env else {}))
                managed.write_text(json.dumps({"env": managed_env} if managed_env else {}))
                claude, http = FakeClaude(), FakeHttp(status=403)
                code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                              environ=environ, claude=claude, http=http, managed_files=[managed])
                self.assertEqual(code, gc.EXIT_KEY_IN_EFFECT, out + err)
                self.assertNotIn("check is off", out + err)
                self.assertIn("Not saved.", err)
                self.assertIn(source, err)
                self.assertIn(next(iter((environ or user_env or managed_env))), err)
                self.assertIn("keep the Mezmo Governance check on", err)
                self.assertFalse(any("--values-stdin" in call["args"] for call in claude.calls))
                self.assertEqual(http.calls, [])
                for shown in (KEY, other):
                    self.assertNotIn(shown, out + err)
        # An empty value is no key: the hook strips it and reads the plugin's switch.
        self.settings.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_ACCESS_KEY": "  "}}))
        managed.write_text("{}")
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                      environ={"MEZMO_GOVERNANCE_TOKEN": ""}, http=FakeHttp(status=403),
                                      managed_files=[managed])
        self.assertEqual(code, 0, err)
        self.assertIn("The Mezmo Governance check is off until this agent has a policy", out)

    def test_governance_off_stops_while_governance_is_required(self):
        # With MEZMO_GOVERNANCE_REQUIRED on and no key, the hook denies every governed call
        # (governance_hook.handle_event), so the switch turned off would block, not open, them.
        managed = self.dir / "managed-settings.json"
        folder = self.dir / "project"
        project = folder / ".claude"
        project.mkdir(parents=True)
        local = project / "settings.local.json"
        cases = [
            ("shell", {"MEZMO_GOVERNANCE_REQUIRED": "1"}, None, None, None, "the environment"),
            ("shell padded", {"MEZMO_GOVERNANCE_REQUIRED": " TRUE "}, None, None, None, "the environment"),
            ("user", {}, {"MEZMO_GOVERNANCE_REQUIRED": "yes"}, None, None, f"user settings ({self.settings})"),
            ("user bool", {}, {"MEZMO_GOVERNANCE_REQUIRED": True}, None, None, f"user settings ({self.settings})"),
            ("managed", {}, None, {"MEZMO_GOVERNANCE_REQUIRED": "1"}, None, f"managed settings ({managed})"),
            ("project", {}, None, None, {"MEZMO_GOVERNANCE_REQUIRED": "true"}, f"local project settings ({local})"),
        ]
        for name, environ, user_env, managed_env, project_env, source in cases:
            with self.subTest(case=name):
                self.settings.write_text(json.dumps({"env": user_env} if user_env else {}))
                managed.write_text(json.dumps({"env": managed_env} if managed_env else {}))
                local.write_text(json.dumps({"env": project_env} if project_env else {}))
                claude, http = FakeClaude(), FakeHttp(status=403)
                code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                              environ=environ, claude=claude, http=http, managed_files=[managed],
                                              project_dir=folder)
                self.assertEqual(code, gc.EXIT_KEY_IN_EFFECT, out + err)
                self.assertIn("Not saved.", err)
                self.assertIn(f"MEZMO_GOVERNANCE_REQUIRED in {source}", err)
                self.assertIn("unset it", err)
                self.assertIn("turn Governance on", err)
                self.assertNotIn("check is off", out + err)
                self.assertFalse(any("--values-stdin" in call["args"] for call in claude.calls))
                self.assertEqual(http.calls, [])
                self.assertNotIn(KEY, out + err)
        # A value the hook reads as off is no requirement.
        managed.write_text("{}")
        local.write_text("{}")
        for value in ("0", "false", "", " ", "no", "on"):
            with self.subTest(value=value):
                self.settings.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_REQUIRED": value}}))
                code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                              environ={"MEZMO_GOVERNANCE_REQUIRED": value},
                                              http=FakeHttp(status=403), managed_files=[managed],
                                              project_dir=folder)
                self.assertEqual(code, 0, err)

    def test_required_reads_as_the_hook_reads_it(self):
        for value in ("1", "true", "TRUE", " yes ", "Yes", "0", "false", "", " ", "no", "on", "2", "y"):
            with self.subTest(value=value):
                with patch.dict(os.environ, {"MEZMO_GOVERNANCE_REQUIRED": value}):
                    expected = gc.gh.governance_required()
                self.assertEqual(gc.required_on(value), expected)
                self.assertEqual(bool(gc.is_required([("here", {"MEZMO_GOVERNANCE_REQUIRED": value})])), expected)

    def test_governance_off_saves_when_a_higher_source_drops_a_lower_ones_value(self):
        # Claude Code takes each env name from its highest source: managed, local project, project,
        # user settings, then the shell. "" there drops a lower key, and "0" a lower requirement, so
        # only the winning value keeps the check on.
        expired = "sts_" + "expiredkeydummy000000"
        managed = self.dir / "managed-settings.json"
        managed.write_text("{}")
        folder = self.dir / "project"
        project = folder / ".claude"
        project.mkdir(parents=True)
        local = project / "settings.local.json"
        self.settings.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_TOKEN": expired,
                                                     "MEZMO_GOVERNANCE_REQUIRED": "1",
                                                     "MEZMO_GOVERNANCE_ACCESS_KEY": ""}}))
        local.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_TOKEN": "", "MEZMO_GOVERNANCE_REQUIRED": "0"}}))
        claude = FakeClaude()
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                      environ={"MEZMO_GOVERNANCE_ACCESS_KEY": expired}, claude=claude,
                                      http=FakeHttp(status=403), managed_files=[managed], project_dir=folder)
        self.assertEqual(code, 0, out + err)
        self.assertEqual(json.loads(saved(claude))["governance_enabled"], "false")
        # A key in a source above the one that drops it still wins.
        managed.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_TOKEN": expired}}))
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                      http=FakeHttp(status=403), managed_files=[managed], project_dir=folder)
        self.assertEqual(code, gc.EXIT_KEY_IN_EFFECT, out + err)
        self.assertIn(f"MEZMO_GOVERNANCE_TOKEN in managed settings ({managed})", err)
        self.assertNotIn("user settings", err)
        self.assertNotIn(expired, out + err)

    def test_governance_off_stops_on_a_key_in_the_project_settings(self):
        # Claude Code started in this folder puts the project's settings env in the hook's
        # environment: a key there keeps the check on, though the shell and user settings hold none.
        folder = self.dir / "project"
        project = folder / ".claude"
        project.mkdir(parents=True)
        expired = "sts_" + "expiredkeydummy000000"
        for name, label in (("settings.local.json", "local project settings"), ("settings.json", "project settings")):
            with self.subTest(file=name):
                for old in project.iterdir():
                    old.unlink()
                (project / name).write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_TOKEN": expired}}))
                claude, http = FakeClaude(), FakeHttp(status=403)
                code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                              claude=claude, http=http, project_dir=folder)
                self.assertEqual(code, gc.EXIT_KEY_IN_EFFECT, out + err)
                self.assertIn(f"MEZMO_GOVERNANCE_TOKEN in {label} ({project / name})", err)
                self.assertFalse(any("--values-stdin" in call["args"] for call in claude.calls))
                self.assertEqual(http.calls, [])
                self.assertNotIn(expired, out + err)
        # A project file that can't be read may hold a key: an unknown is no "none".
        for old in project.iterdir():
            old.unlink()
        (project / "settings.local.json").write_text("{not json")
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                      http=FakeHttp(status=403), project_dir=folder)
        self.assertEqual(code, gc.EXIT_KEY_IN_EFFECT, out + err)
        self.assertIn(f"{project / 'settings.local.json'}, which can't be read", err)
        # An empty value there is no key: the hook strips it and reads the plugin's switch.
        (project / "settings.local.json").write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_TOKEN": " "}}))
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                      http=FakeHttp(status=403), project_dir=folder)
        self.assertEqual(code, 0, err)

    def test_governance_off_stops_on_an_unreadable_managed_settings_file(self):
        # A managed file that exists but can't be read may hold a key: an unknown is no "none".
        managed = self.dir / "managed-settings.json"
        managed.write_text("{not json")
        claude, http = FakeClaude(), FakeHttp(status=403)
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                      claude=claude, http=http, managed_files=[managed])
        self.assertEqual(code, gc.EXIT_KEY_IN_EFFECT, out + err)
        self.assertIn(f"managed settings ({managed}), which can't be read", err)
        self.assertFalse(any("--values-stdin" in call["args"] for call in claude.calls))
        self.assertEqual(http.calls, [])
        # A readable one with no key lets it through.
        managed.write_text("{}")
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                      http=FakeHttp(status=403), managed_files=[managed])
        self.assertEqual(code, 0, err)

    def test_governance_off_saves_nothing_when_its_one_check_fails(self):
        # With --governance-off the ledger is the only check: a key it rejects, or a ledger it can't
        # reach, must not be saved as if it worked. --skip-check stays the deliberate offline save.
        cases = [
            ("401", {"ledger": (401, '{"code":"EAUTH"}')}, "rejected"),
            ("403", {"ledger": (403, '{"code":"EFORBIDDEN"}')}, "rejected"),
            ("500", {"ledger": (500, "oops")}, "Unexpected answer"),
            ("echo", {"ledger": (400, f'{{"bad token":"{KEY}"}}')}, "Unexpected answer"),
            ("unreachable", {"error": OSError("connection refused")}, "Couldn't reach"),
        ]
        for name, http_args, words in cases:
            with self.subTest(case=name):
                claude = FakeClaude()
                code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp",
                                              claude=claude, http=FakeHttp(status=403, **http_args))
                self.assertEqual(code, gc.EXIT_REJECTED, out + err)
                self.assertFalse(any("--values-stdin" in call["args"] for call in claude.calls))
                self.assertIn("Not saved.", err)
                self.assertIn(words, err)
                self.assertNotIn(KEY, out + err)
                self.assertNotIn("Saved", out)
        claude = FakeClaude()
        code, out, err = self.run_cli("configure", "--key", KEY, "--governance-off", "--no-mcp", "--skip-check",
                                      claude=claude, http=FakeHttp(error=OSError("offline")))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(saved(claude))["governance_enabled"], "false")
        self.assertNotIn(KEY, out + err)

class SavedKeyTest(CliCase):
    """The key the Codex setup saved in the macOS Keychain, used only when asked and never printed."""

    def keychain(self, key, macos=True):
        security = FakeSecurity(key)
        for started in (patch.object(gc.mc, "run_security", security), patch.object(gc.mc, "is_macos", lambda: macos)):
            started.start()
            self.addCleanup(started.stop)
        return security

    def test_saved_key_says_whether_there_is_one_without_reading_it(self):
        security = self.keychain(KEY)
        (self.dir / ".mezmo").mkdir()
        (self.dir / ".mezmo" / "codex.json").write_text(json.dumps({"api_url": OTHER_API + "/"}))
        code, out, err = self.run_cli("saved-key", environ={"HOME": str(self.dir)})
        self.assertEqual(code, 0, err)
        self.assertIn("A Mezmo key is saved on this machine", out)
        self.assertIn(f"Mezmo API URL {OTHER_API}.", out)
        self.assertEqual(security.calls, [["find-generic-password", "-s", "mezmo-ai-governance", "-a", "codex"]])
        self.assertNotIn(KEY, out + err)

    def test_saved_key_without_one_or_off_macos(self):
        self.keychain(None)
        code, out, _ = self.run_cli("saved-key", environ={"HOME": str(self.dir)})
        self.assertEqual((code, out.strip()), (gc.EXIT_NO_SAVED_KEY, "No Mezmo key is saved on this machine."))
        security = self.keychain(KEY, macos=False)
        self.assertEqual(self.run_cli("saved-key")[0], gc.EXIT_NO_SAVED_KEY)
        self.assertEqual(security.calls, [])

    def test_configure_uses_the_saved_key_for_governance_the_ledger_and_mcp(self):
        security = self.keychain(KEY)
        claude, http = FakeClaude(), FakeHttp()
        code, out, err = self.run_cli("configure", "--use-saved-key", claude=claude, http=http)
        self.assertEqual(code, 0, err)
        self.assertEqual(security.calls, [["find-generic-password", "-s", "mezmo-ai-governance", "-a", "codex", "-w"]])
        self.assertEqual(json.loads(saved(claude))["governance_access_key"], KEY)
        self.assertEqual({call["headers"]["Authorization"] for call in http.calls}, {f"Token {KEY}", f"Bearer {KEY}"})
        self.assertNotIn(KEY, out + err)

    def test_configure_with_no_saved_key_saves_nothing(self):
        self.keychain(None)
        claude, http = FakeClaude(), FakeHttp()
        code, _, err = self.run_cli("configure", "--use-saved-key", claude=claude, http=http)
        self.assertEqual(code, gc.EXIT_ERROR)
        self.assertIn("No usable Mezmo key", err)
        self.assertEqual(http.calls, [])
        self.assertFalse(claude.key_set)


class LedgerLastSendTest(CliCase):
    """status reports the ledger hook's last send from the session state."""

    def session(self, name, last, age=0):
        self.sessions.mkdir(exist_ok=True)
        path = self.sessions / f"{name}.json"
        path.write_text(json.dumps({"session_id": name, "counts": {}, "pending": {}, **({"ledger_last_send": last} if last else {})}))
        if age:
            os.utime(path, (path.stat().st_mtime - age,) * 2)

    def status(self):
        code, out, err = self.run_cli("status", "--state-dir", str(self.sessions), claude=FakeClaude(key_set=True),
                                      environ={"MEZMO_LEDGER_SPOOL": str(self.dir / "spool.jsonl")})
        self.assertEqual(code, 0, err)
        return out

    def last(self, status, error=None, events=2):
        return {"ts": "2026-11-18T16:14:40.500000+00:00", "host": "api.mezmo.com", "status": status, "error": error,
                "events": events}

    def test_a_202_is_reported(self):
        self.session("s-1", self.last(202), age=60)
        # The newest session without a send doesn't hide an older one with it.
        self.session("s-2", None)
        self.assertIn("  Ledger: last send 2026-11-18 16:14:40 UTC to api.mezmo.com, HTTP 202, 2 events\n", self.status())
        # Today's send shows only its time.
        today = gc.datetime.datetime(2026, 11, 18, 18, 0, tzinfo=gc.datetime.timezone.utc)
        self.assertEqual(gc.describe_last_send(self.last(202), now=today),
                         (True, "last send 16:14:40 UTC to api.mezmo.com, HTTP 202, 2 events"))

    def test_the_newest_send_wins_whatever_file_changed_last(self):
        # Governance rewrites session files too, so file times don't order the sends.
        old_ok = {**self.last(202), "ts": "2026-11-18T10:00:00+00:00"}
        new_fail = {**self.last(401, events=1), "ts": "2026-11-18T12:00:00+00:00"}
        self.session("s-new", new_fail, age=3600)
        self.session("s-old", old_ok)
        self.assertEqual(gc.latest_ledger_send(self.sessions), new_fail)

    def test_a_401_is_a_failure_with_the_fix(self):
        self.session("s-1", self.last(401, events=1))
        out = self.status()
        self.assertIn("FAIL: Ledger: last send 2026-11-18 16:14:40 UTC to api.mezmo.com, HTTP 401, 1 event:", out)
        self.assertIn("Rerun /mezmo:setup governance", out)
        code, text, _ = self.run_cli("status", "--json", "--state-dir", str(self.sessions), claude=FakeClaude(key_set=True),
                                     environ={"MEZMO_LEDGER_SPOOL": str(self.dir / "spool.jsonl")})
        ledger = json.loads(text)["ledger"]
        self.assertEqual((ledger["last_send"]["status"], ledger["last_send_ok"]), (401, False))

    def test_a_network_error_and_another_status_are_failures(self):
        self.session("s-1", self.last(None, error="timed out"))
        self.assertIn("failed, 2 events: timed out", self.status())
        self.session("s-1", self.last(404))
        self.assertIn("HTTP 404, 2 events, not 202", self.status())

    def hook_writes(self, session_id, change):
        """Write a session's state the way the hooks do, through governance_hook's own path."""
        with patch.dict(os.environ, {"MEZMO_GOVERNANCE_STATE_DIR": str(self.sessions)}):
            gc.gh.update_session_state({"session_id": session_id}, change)

    def this_session_report(self, sid):
        code, out, err = self.run_cli("status", "--json", "--state-dir", str(self.sessions),
                                      claude=FakeClaude(key_set=True),
                                      environ={"MEZMO_LEDGER_SPOOL": str(self.dir / "spool.jsonl"),
                                               **({"CLAUDE_CODE_SESSION_ID": sid} if sid else {})})
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def test_this_sessions_fields_read_only_this_sessions_state_file(self):
        # Several sessions run at once: another, newer session's 202 and allowed result must not
        # stand in for this session, whose hooks wrote nothing yet.
        allowed = {"ts": "2026-11-18T16:14:41+00:00", "tool": "claude_code/Bash", "outcome": "allowed"}
        self.hook_writes("other:1", lambda s: s.update(ledger_last_send=self.last(202), last=allowed))
        report = self.this_session_report("this:1")
        self.assertEqual((report["ledger"]["last_send"]["status"], report["last_result"]["outcome"]),
                         (202, "allowed"))
        self.assertIsNone(report["ledger"]["this_session_last_send"])
        self.assertIsNone(report["this_session_last_result"])
        # Unknown session: nothing is this session's.
        report = self.this_session_report(None)
        self.assertIsNone(report["ledger"]["this_session_last_send"])
        self.assertIsNone(report["this_session_last_result"])
        # This session's own send and result, in the file its hooks name, are reported.
        own = {**self.last(401, events=1), "ts": "2026-11-18T16:00:00+00:00"}
        denied = {**allowed, "outcome": "denied"}
        self.hook_writes("this:1", lambda s: s.update(ledger_last_send=own, last=denied))
        report = self.this_session_report("this:1")
        self.assertEqual(report["ledger"]["this_session_last_send"], own)
        self.assertEqual(report["this_session_last_result"], denied)
        self.assertEqual(report["ledger"]["last_send"]["status"], 202)
        # A file that cannot be read gives nothing, never another session's answer.
        (self.sessions / "this_1.json").write_text("{not json")
        report = self.this_session_report("this:1")
        self.assertIsNone(report["ledger"]["this_session_last_send"])
        self.assertIsNone(report["this_session_last_result"])

    def test_no_send_yet_suggests_a_harmless_command(self):
        out = self.status()
        self.assertIn("Ledger: no send recorded yet", out)
        self.assertIn("printf 'mezmo-onboarding-test\\n'", out)


if __name__ == "__main__":
    unittest.main()
