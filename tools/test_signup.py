"""mezmo-governance signup against a stand-in for the Mezmo web app on loopback; never Mezmo itself."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import re
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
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

KEY = "sts_key-canary-4f1e9a"
ACCOUNT_KEY = "acct-key-canary-77c1"
PASSWORD = "pw-canary-0b3d"
CODE = "735102"
NEW_ACCT = "0123456789"
OLD_ACCT = "abcdef0123"


class FakeApp:
    """The web app routes signup uses, with users, accounts and the objects made in them."""

    def __init__(self) -> None:
        self.users = {}  # email -> (password, account)
        self.calls = []
        self.objects = {NEW_ACCT: {"svc": [], "agent": []}, OLD_ACCT: {"svc": [], "agent": []}}
        self.next_id = 0
        self.signin_status = 200
        self.current = None  # the address the session signed in as
        self.org_status = 200
        self.activate_status = 200
        self.svc_delete_sticks = False  # a service account delete that changes nothing
        self.deactivate_status = 200
        self.page_size = None  # list routes answer this many a page, with meta.page.next
        self.next_link = None  # a next link every list page answers, for a broken cursor
        self.pipelines = {NEW_ACCT: [], OLD_ACCT: []}
        self.pipeline_status = 200
        self.policies = {NEW_ACCT: [], OLD_ACCT: []}  # Governance policies, as policy apply makes them
        self.policy_status = 200
        self.signup_reply = None  # (status, body) the sign-up route answers instead
        self.bad_meta = {}  # list path -> the meta its pages answer instead
        self.agent_reply = None  # (status, body, made) the agent create answers instead
        self.svc_reply = None  # (status, body, made) the service account create answers instead
        self.locations = {}  # (method, path) -> the Location a 302, or (status, Location), answers instead
        self.verify_status = None  # a status the code check answers, its error echoing the code
        self.verify_pad = 0  # characters before the echoed code
        self.config = {NEW_ACCT: {}, OLD_ACCT: {}}  # config list path -> the items it answers instead
        self.config_status = {}  # config list path -> a status it answers instead, as for a route not served
        self.drops = ()  # (method, path prefix) pairs the connection drops on, unanswered
        self.short = {}  # (method, path) -> a status whose body the connection cuts short

    def oid(self) -> str:
        self.next_id += 1
        return f"{self.next_id:024x}"

    def listing(self, url, items: list) -> dict:
        """One page of ITEMS from the after cursor, and the next page's link while more are left."""
        start = int(parse_qs(url.query).get("after", ["0"])[0])
        size = self.page_size or max(len(items), 1)
        more = start + size < len(items)
        link = self.next_link if self.next_link is not None else (
            f"{url.path}?after={start + size}" if more else None)
        if url.path in self.bad_meta:
            return {"data": items[start:start + size], "meta": self.bad_meta[url.path]}
        return {"data": items[start:start + size], "meta": {"page": {"next": link}}}

    def handle(self, h: BaseHTTPRequestHandler, method: str) -> None:
        url = urlsplit(h.path)
        raw = h.rfile.read(int(h.headers.get("Content-Length") or 0))
        self.calls.append((method, url.path, dict(h.headers), raw.decode()))
        signed = "sid=" in (h.headers.get("Cookie") or "")
        acct = h.headers.get("x-account-context")

        def send(status: int, body: object = None, headers: dict = None, html: str = None) -> None:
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
        if any(method == m and url.path.startswith(prefix) for m, prefix in self.drops):
            h.close_connection = True  # the network drops: no answer at all
            return None
        if (method, url.path) in self.short:
            h.send_response(self.short[(method, url.path)])
            h.send_header("Content-Length", "100")
            h.end_headers()
            h.wfile.write(b'{"error": "cut')
            h.close_connection = True
            return None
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
        if acct not in self.objects:
            return send(403, {"error": "no account context"})
        objs = self.objects[acct]
        if method == "POST" and url.path == "/v3/auth/service-account":
            d = json.loads(raw)
            sid = self.oid()
            if self.svc_reply is not None and not self.svc_reply[2]:
                return send(*self.svc_reply[:2])
            objs["svc"].append({"service_account_id": sid, "name": d["name"], "body": d})
            if self.svc_reply is not None:
                return send(*self.svc_reply[:2])
            return send(201, {"data": {"service_account_id": sid, "access_key": KEY}})
        if method == "POST" and url.path == "/v3/governance/agent":
            d = json.loads(raw)
            aid = self.oid()
            if self.agent_reply is not None:
                status, body, made = self.agent_reply
                if made:
                    objs["agent"].append({"agent_id": aid, "name": d["name"], "body": d})
                return send(status, body)
            objs["agent"].append({"agent_id": aid, "name": d["name"], "body": d})
            return send(201, {"data": {"agent_id": aid}})
        if method == "GET" and url.path == "/v3/auth/service-account":
            return send(200, self.listing(url, [{"service_account_id": o["service_account_id"], "name": o["name"]}
                                                for o in objs["svc"]]))
        if method == "GET" and url.path == "/v3/governance/agent":
            return send(200, self.listing(url, [{"agent_id": o["agent_id"], "name": o["name"],
                                                 "description": o.get("body", {}).get("description"),
                                                 "service_account_id": o.get("body", {}).get("service_account_id"),
                                                 "policy_id": o.get("policy_id")}
                                                for o in objs["agent"]]))
        if method == "GET" and url.path.startswith("/v1/config/"):
            if url.path in self.config_status:
                return send(self.config_status[url.path], {"error": "no route"})
            items = self.config[acct].get(url.path)
            if items is None and url.path == "/v1/config/members":
                items = [{"email": e, "role": "owner"} for e, (_, a) in self.users.items() if a == acct]
            if items is None and url.path == "/v1/config/keys":
                # A trial comes with one ingestion key.
                items = [{"id": "ingest0", "type": "ingestion"}] if parse_qs(url.query).get("type") == ["ingestion"] else []
            return send(200, items if items is not None else [])
        if method == "GET" and url.path == "/v3/governance/policy":
            if self.policy_status != 200:
                return send(self.policy_status, {"error": "try later"})
            return send(200, self.listing(url, self.policies[acct]))
        if method == "GET" and url.path == "/v3/pipeline":
            if self.pipeline_status != 200:
                return send(self.pipeline_status, {"error": "try later"})
            return send(200, self.listing(url, self.pipelines[acct]))
        if method == "DELETE" and url.path.startswith("/v3/governance/agent/"):
            objs["agent"] = [o for o in objs["agent"] if o["agent_id"] != url.path.rsplit("/", 1)[1]]
            return send(204)
        if method == "DELETE" and url.path.startswith("/v3/auth/service-account/"):
            if self.svc_delete_sticks:
                return send(500, {"error": "try later"})
            objs["svc"] = [o for o in objs["svc"] if o["service_account_id"] != url.path.rsplit("/", 1)[1]]
            return send(204)
        if method == "DELETE" and url.path == f"/manage/profile/account/{acct}":
            ok = self.deactivate_status == 200
            return send(self.deactivate_status, {"success": True} if ok else {"error": "try later"})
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


# Runs governance_config's main with the managed settings files a test names, so no test reads the
# machine's own: Claude Code reads those for every user, and one with a key would change the outcome.
WIRE_SHIM = ("import json, pathlib, sys; sys.path.insert(0, sys.argv[1]); config = __import__(sys.argv[2]); "
             "files = [pathlib.Path(f) for f in json.loads(sys.argv[3])]; "
             "sys.exit(config.main(sys.argv[4:], managed_files=files))")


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
        self.env = {"MEZMO_APP_URL": self.origin}
        self.wired = []
        self.wire_code = 0
        self.prompt = Prompt({"Password for": PASSWORD, "Again": PASSWORD, "Owner password": PASSWORD,
                              "6-digit": CODE})
        sleep = mock.patch.object(signup.time, "sleep")
        sleep.start()
        self.addCleanup(sleep.stop)
        # The settings files the wired agent reads URLs from: none unless a test writes one, so no
        # test reads this machine's own settings.
        self.settings_files = []
        self.real_files = getattr(signup, "agent_settings_files", None)
        files = mock.patch.object(signup, "agent_settings_files", lambda environ: list(self.settings_files),
                                  create=True)
        files.start()
        self.addCleanup(files.stop)
        # The managed settings files the real wiring reads: none unless a test writes one.
        self.managed_files: list = []
        # Claude Code's own settings: an empty folder unless a test writes one, never this machine's.
        claude = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, claude)
        config = mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(claude)})
        config.start()
        self.addCleanup(config.stop)
        # What Claude Code already holds: no key unless a test says so.
        self.saved = False
        saved = mock.patch.object(signup, "saved_key_state", lambda: self.saved, create=True)
        saved.start()
        self.addCleanup(saved.stop)

    def settings(self, env: object, name: str = "settings.json") -> Path:
        """A settings file with ENV as its env block, among those the wired agent reads."""
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        path = folder / name
        path.write_text(json.dumps({"env": env}) if not isinstance(env, str) else env)
        self.settings_files.append(path)
        return path

    def runner(self, command: list) -> int:
        path = Path(command[command.index("--key-file") + 1])
        self.wired.append((command, path.read_text(), stat.S_IMODE(path.stat().st_mode),
                           stat.S_IMODE(path.parent.stat().st_mode)))
        self.addCleanup(lambda: path.exists() and (path.unlink(), path.parent.rmdir()))
        # As governance_config.py does: --delete-key-file removes the file after the action, failed or not.
        if "--delete-key-file" in command:
            path.unlink()
            path.parent.rmdir()
        if self.wire_code == "interrupt":
            raise KeyboardInterrupt
        if self.wire_code == "no python":
            raise FileNotFoundError("no such interpreter")
        return self.wire_code

    def signup(self, *args: str, env: dict = None) -> tuple:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = signup.main(["--json", *args], environ=dict(env if env is not None else self.env), prompt=self.prompt,
                               runner=self.runner, app_probe=lambda _: False)
        for secret in (KEY, ACCOUNT_KEY, PASSWORD, CODE):
            self.assertNotIn(secret, out.getvalue() + err.getvalue())
        result = json.loads(out.getvalue())
        # Every command signup gives a person to run is one they can paste: the stop's or result's next
        # step, and the line that finishes the wiring.
        lines = [result.get("nextStep")] + re.findall(r"finish the wiring with: (.*)", err.getvalue())
        for line in lines:
            if line is not None and line != "/reload-plugins in Claude Code, or a new session":
                self.assertIsNone(command_problem(line, anywhere=True), line)
        return code, result, err.getvalue()


class NewTrialTests(SignupCase):
    def test_a_new_address_gets_a_trial_a_tagged_agent_and_a_key_saved_with_the_check_off(self) -> None:
        code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual(code, 0, err)
        self.assertEqual((result["ok"], result["account"], result["tag"]), (True, NEW_ACCT, "mezmo-setup-run1"))
        self.assertIn("/reload-plugins", result["nextStep"])
        self.assertIn("operator+run1@example.test", self.app.users)
        svc, = self.app.objects[NEW_ACCT]["svc"]
        agent, = self.app.objects[NEW_ACCT]["agent"]
        self.assertEqual((svc["name"], agent["name"], agent["body"]["instance_id"]), ("mezmo-setup-run1",) * 3)
        self.assertEqual(svc["body"]["roles"], ["readonly"])
        self.assertIn("run run1", agent["body"]["description"])
        (command, written, mode, folder), = self.wired
        self.assertEqual((written, mode, folder), (KEY + "\n", 0o600, 0o700))
        self.assertIn("--governance-off", command)
        self.assertNotIn(KEY, " ".join(command))
        # A loopback app is its own API, and the wiring names it: left out, configure would take a
        # governance_url an older install saved. It is not production, so its MCP stays off.
        self.assertEqual(command[command.index("--api-url") + 1], self.origin)
        self.assertNotIn("--mcp-url", command)
        self.assertIn("--no-mcp", command)

    def test_a_twin_on_a_later_page_stops_before_anything_is_made(self) -> None:
        self.app.users["operator+run1@example.test"] = (PASSWORD, OLD_ACCT)
        objs = self.app.objects[OLD_ACCT]
        objs["agent"] += [{"agent_id": self.app.oid(), "name": "ci-bot", "body": {}},
                          {"agent_id": self.app.oid(), "name": "mezmo-setup-run1", "body": {}}]
        self.app.page_size = 1
        code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertIn("already holds mezmo-setup-run1", stop["failed"])
        self.assertNotIn("POST /v3/auth/service-account", [f"{m} {p}" for m, p, _, _ in self.app.calls])

    def test_an_address_with_an_account_signs_in_and_adds_only_this_runs_agent(self) -> None:
        self.app.users["operator@example.test"] = (PASSWORD, OLD_ACCT)
        code, result, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 0, err)
        self.assertEqual(result["account"], OLD_ACCT)
        self.assertNotIn("/account/org/create", [path for _, path, _, _ in self.app.calls])
        self.assertEqual(len(self.app.objects[OLD_ACCT]["agent"]), 1)
        self.assertIsNotNone(signup.so.tag_run(self.app.objects[OLD_ACCT]["agent"][0]["name"]))

    def test_a_403_in_an_existing_account_is_a_denial_not_a_delay(self) -> None:
        # Only a trial the run just activated has an owner whose rights lag: elsewhere 403 is a refusal.
        self.app.users["operator@example.test"] = (PASSWORD, OLD_ACCT)
        self.app.svc_reply = (403, {"error": "forbidden"}, False)
        code, stop, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        posts = [p for m, p, _, _ in self.app.calls if (m, p) == ("POST", "/v3/auth/service-account")]
        self.assertEqual(len(posts), 1, err)
        self.assertNotIn("lag activate", err)
        self.assertIn("service account: HTTP 403", stop["failed"])
        self.assertIn("an owner or admin sign-in", stop["needs"])
        # A new trial still waits out the lag.
        self.app.calls.clear()
        code, _, err = self.signup("--email", "new@example.test")
        self.assertEqual(code, 1)
        posts = [p for m, p, _, _ in self.app.calls if (m, p) == ("POST", "/v3/auth/service-account")]
        self.assertGreater(len(posts), 1, err)
        self.assertIn("lag activate", err)

    def test_an_outage_that_names_an_existing_account_is_a_stop_not_a_sign_in(self) -> None:
        # Only a refusal says the address has an account: a 5xx is an outage, whatever its text says.
        self.app.users["operator@example.test"] = (PASSWORD, OLD_ACCT)
        # A rate limit or a timeout is no refusal of the address either.
        for status in (500, 502, 503, 429, 408):
            with self.subTest(status=status):
                self.app.calls.clear()
                self.app.signup_reply = (status, {"error": "could not check if you already have an account"})
                code, stop, _ = self.signup("--email", "operator@example.test")
                self.assertEqual(code, 1)
                self.assertIn(f"sign up operator@example.test: HTTP {status}", stop["failed"])
                self.assertNotIn("/auth/localsignin/account", [path for _, path, _, _ in self.app.calls])
        # A refusal still takes the existing-account path.
        self.app.signup_reply = (409, {"error": "You already have an account"})
        code, result, err = self.signup("--email", "operator@example.test")
        self.assertEqual((code, result.get("account")), (0, OLD_ACCT), err)

    def test_a_refusal_that_only_mentions_an_existing_account_is_a_stop(self) -> None:
        # Only Mezmo's own "You already have an account" says the address has one, not any text holding it.
        self.app.users["operator@example.test"] = (PASSWORD, OLD_ACCT)
        for text in ("could not check if you already have an account", "Do you already have an account? Try later"):
            with self.subTest(text=text):
                self.app.calls.clear()
                self.app.signup_reply = (400, {"error": text})
                code, stop, _ = self.signup("--email", "operator@example.test")
                self.assertEqual(code, 1)
                self.assertIn("sign up operator@example.test: HTTP 400", stop["failed"])
                self.assertNotIn("/auth/localsignin/account", [path for _, path, _, _ in self.app.calls])
        self.app.signup_reply = (400, {"message": "You already have an account."})
        code, result, err = self.signup("--email", "operator@example.test")
        self.assertEqual((code, result.get("account")), (0, OLD_ACCT), err)

    def test_a_legacy_settings_hook_install_names_its_removal_not_a_looping_install(self) -> None:
        # With Mezmo hooks in settings.json and no plugin, install claude-code reports it installed and does
        # nothing, so "install claude-code && <wiring>" would exit 4 again on every run.
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        settings = folder / "settings.json"
        settings.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
            {"type": "command", "command": "python3 /opt/example/mezmo_governance_hook.py"}]}]}}))
        self.wire_code = 4
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(folder)}):
            code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        self.assertNotIn("install claude-code", stop["nextStep"])
        self.assertIn(str(settings), stop["needs"])
        self.assertIn("--key-file", stop["nextStep"])

    def test_a_failed_wiring_keeps_the_key_file_and_names_the_command_that_finishes(self) -> None:
        self.wire_code = 4
        code, stop, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        self.assertEqual(stop["who"], "you")
        self.assertIn("the account and key exist", stop["failed"])
        self.assertIn(signup.LAUNCHER + " install claude-code && ", stop["nextStep"])
        self.assertIn("--key-file", stop["nextStep"])
        command, written, mode, _ = self.wired[0]
        self.assertEqual((written, mode), (KEY + "\n", 0o600))
        self.assertIn("if this stops, finish the wiring with:", err)
        # The file the next step names still holds the key, and that step deletes it once it is saved.
        path = Path(command[command.index("--key-file") + 1])
        self.assertEqual(path.read_text(), KEY + "\n")
        self.assertNotIn("--delete-key-file", command)
        # configure deletes with --delete-key-file even when it fails: the line removes the file only
        # after a save, so a second failure leaves the key for a third try.
        self.assertNotIn("--delete-key-file", stop["nextStep"])
        self.assertIn(f"--key-file {path} --governance-off --api-url {self.origin} --no-mcp && rm {path} && rmdir {path.parent}", stop["nextStep"])
        self.assertIn(f"if the file is gone, {again('--email', EMAIL)} adds a new key", stop["needs"])

    def test_json_mode_shows_the_trust_notice_before_anything_is_sent(self) -> None:
        # The notice goes to stderr, so stdout stays one object; an agent that runs --json still shows it.
        code, result, err = self.signup("--email", EMAIL)
        self.assertEqual((code, result.get("account")), (0, NEW_ACCT), err)
        self.assertIn(signup.so.NOTICE, err)
        self.assertLess(err.index(signup.so.NOTICE), err.index("ok    user"))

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

    def test_a_key_in_effect_stops_the_wiring_and_names_what_to_remove(self) -> None:
        # configure --governance-off saves nothing while a key in the environment or a settings env
        # block keeps the check on; signup says so, not that the save failed for some other cause.
        # The exit code is configure's own: read it from the script, not a copy here.
        found = re.search(r"^EXIT_KEY_IN_EFFECT = (\d+)$", signup.CONFIG_SCRIPT.read_text(), re.M)
        self.assertIsNotNone(found)
        self.wire_code = int(found.group(1))  # type: ignore[union-attr]
        self.assertEqual(signup.KEY_IN_EFFECT, self.wire_code)
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        self.assertIn("a Mezmo Governance key in the environment or a settings env block keeps the check on",
                      stop["failed"])
        self.assertIn("the key variables the lines above name removed, or MEZMO_GOVERNANCE_REQUIRED unset",
                      stop["needs"])
        self.assertIn("then the wiring run again", stop["needs"])
        command = self.wired[0][0]
        path = Path(command[command.index("--key-file") + 1])
        self.assertEqual(path.read_text(), KEY + "\n")
        self.assertIn(f"--key-file {path} --governance-off", stop["nextStep"])

    def test_a_key_in_the_project_settings_stops_the_real_wiring(self) -> None:
        # Run from a plain terminal: the shell and the user settings hold no key, but the project's
        # settings.local.json does, and the Claude session started here puts it in the hook's environment.
        # The real configure runs, with a stand-in claude CLI, in this folder.
        folder, local = self.real_wiring({"MEZMO_GOVERNANCE_TOKEN": "sts_" + "expiredkeydummy000000"}, {})
        code, stop, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1, err)
        self.assertIn("keeps the check on", stop["failed"])
        self.assertIn(f"MEZMO_GOVERNANCE_TOKEN in local project settings ({local.resolve()})", err)
        command = self.wired[0][0]
        self.assertEqual(Path(command[command.index("--key-file") + 1]).read_text(), KEY + "\n")

    def test_required_governance_in_the_shell_stops_the_real_wiring(self) -> None:
        # With MEZMO_GOVERNANCE_REQUIRED on and no key, the hook denies every governed call while the
        # switch is off: the wiring saves nothing and signup stops, naming the variable and its source.
        self.check_required_stop({}, {"MEZMO_GOVERNANCE_REQUIRED": "1"}, "the environment")

    def test_required_governance_in_the_project_settings_stops_the_real_wiring(self) -> None:
        self.check_required_stop({"MEZMO_GOVERNANCE_REQUIRED": "true"}, {}, "local project settings")

    def test_required_governance_in_managed_settings_stops_the_real_wiring(self) -> None:
        # The wiring reads the test's managed settings, never this machine's (sd:12821).
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        managed = folder / "managed-settings.json"
        managed.write_text(json.dumps({"env": {"MEZMO_GOVERNANCE_REQUIRED": "true"}}))
        self.managed_files.append(managed)
        self.check_required_stop({}, {}, f"managed settings ({managed})")

    def check_required_stop(self, project_env: dict, shell_env: dict, source: str) -> None:
        self.real_wiring(project_env, shell_env)
        code, stop, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1, err)
        self.assertIn("MEZMO_GOVERNANCE_REQUIRED", stop["failed"])
        self.assertIn(f"MEZMO_GOVERNANCE_REQUIRED in {source}", err)
        self.assertIn("unset", stop["needs"])
        self.assertIn("Governance turned on", stop["needs"])
        command = self.wired[0][0]
        self.assertEqual(Path(command[command.index("--key-file") + 1]).read_text(), KEY + "\n")

    def test_a_production_signup_keeps_a_user_scope_mcp_server_at_another_url(self) -> None:
        # sd:12857: the operator's dev mezmo server is no earlier setup of production's URL. The real
        # configure runs in-process on signup's own command, with a stand-in claude CLI and network.
        sys.path.insert(0, str(signup.CONFIG_SCRIPT.parent))
        self.addCleanup(sys.path.remove, str(signup.CONFIG_SCRIPT.parent))
        import governance_config as gc  # noqa: E402 -- the plugin's script, as signup runs it

        dev = "https://mcp.dev.example.test/mcp"
        servers = {"mezmo": {"scope": "user", "url": dev}}

        def claude(args: list, stdin: object = None) -> tuple:
            if args == ["--version"]:
                return 0, "2.1.301 (Claude Code)"
            if args[:2] == ["mcp", "get"]:
                found = servers.get(args[2])
                return (0, f"mezmo:\n  Scope: {found['scope']} config\n  Status: ok\n  URL: {found['url']}\n"
                        ) if found else (1, "No MCP server found")
            if args[:2] == ["mcp", "remove"]:
                servers.pop(args[2], None)
                return 0, "Removed"
            if "--values-stdin" in args:
                return 0, json.dumps({"saved": sorted(json.loads(str(stdin)))})
            return 0, json.dumps({"configured": [], "inputs": {}})

        def send(method: str, url: str, headers: dict, body: object = None, timeout: float = 15.0) -> tuple:
            return (200, "{}") if url.endswith("/mcp") else (202, '{"accepted":0}')

        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        printed = io.StringIO()

        def runner(command: list) -> int:
            SignupCase.runner(self, command)
            with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
                return gc.main(["--settings-file", str(folder / "settings.json"), *command[2:]], environ={},
                               send=send, claude=claude, managed_files=[], project_dir=folder)

        self.runner = runner
        real = signup.Session
        with mock.patch.object(signup, "Session", lambda app: real(self.origin)):
            code, _, err = self.signup("--email", "operator@example.test", env={})
        self.assertEqual(code, 0, err + printed.getvalue())
        command = self.wired[0][0]
        self.assertEqual(command[command.index("--api-url") + 1], signup.PROD_API)
        self.assertEqual(servers, {"mezmo": {"scope": "user", "url": dev}})
        self.assertIn(f"Kept the user-scope mezmo MCP server at {dev}", printed.getvalue())
        self.assertIn("claude mcp remove mezmo -s user", printed.getvalue())

    def real_wiring(self, project_env: dict, shell_env: dict) -> tuple:
        """The real configure, with a stand-in claude CLI, run in a new project folder with this env."""
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        (folder / ".claude").mkdir()
        local = folder / ".claude" / "settings.local.json"
        local.write_text(json.dumps({"env": project_env}))
        (folder / "config").mkdir()
        fake = folder / "claude"
        fake.write_text(f"#!{sys.executable}\nimport sys\n"
                        "if sys.argv[1:] == ['--version']:\n    print('2.1.301 (Claude Code)')\n"
                        "elif sys.argv[1:3] == ['plugin', 'configure'] and '--json' in sys.argv:\n"
                        "    print('{\"configured\": [], \"inputs\": {}}')\n"
                        "else:\n    sys.exit(1)\n")
        fake.chmod(0o755)
        here = os.getcwd()
        os.chdir(folder)
        self.addCleanup(os.chdir, here)
        shell = {name: value for name, value in os.environ.items()
                 if name not in ("MEZMO_GOVERNANCE_ACCESS_KEY", "MEZMO_GOVERNANCE_TOKEN", "MEZMO_GOVERNANCE_REQUIRED")}
        shell.update(CLAUDE_CONFIG_DIR=str(folder / "config"), CLAUDE_CODE_EXECPATH=str(fake), **shell_env)
        env = mock.patch.dict(os.environ, shell, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.runner = lambda command: (SignupCase.runner(self, command), signup.run_wire(self.isolated(command)))[1]
        return folder, local

    def isolated(self, command: list) -> list:
        """The wiring command run with the test's managed settings files in place of this machine's."""
        script = Path(command[1])
        return [command[0], "-c", WIRE_SHIM, str(script.parent), script.stem,
                json.dumps([str(f) for f in self.managed_files]), *command[2:]]

    def test_an_interrupted_wiring_keeps_the_key_file_and_names_it(self) -> None:
        self.wire_code = "interrupt"
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        command = self.wired[0][0]
        path = Path(command[command.index("--key-file") + 1])
        self.assertEqual(path.read_text(), KEY + "\n")
        self.assertNotIn("--delete-key-file", stop["nextStep"])
        self.assertIn(f"--key-file {path} --governance-off --api-url {self.origin} --no-mcp && rm {path}", stop["nextStep"])

    def test_a_wiring_that_cannot_start_keeps_the_key_file_and_names_it(self) -> None:
        self.wire_code = "no python"
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        command = self.wired[0][0]
        path = Path(command[command.index("--key-file") + 1])
        self.assertEqual(path.read_text(), KEY + "\n")
        self.assertIn(f"--key-file {path} --governance-off", stop["nextStep"])

    def test_a_key_file_that_cannot_be_written_stops_with_a_next_step(self) -> None:
        for error in (OSError("disk full"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                self.app.calls.clear()
                with mock.patch.object(signup, "write_key_file", side_effect=error):
                    code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
                self.assertEqual(code, 1)
                # The run deletes its service account, whose key has nowhere to go, and names the retry.
                self.assertIn("was deleted", stop["failed"])
                self.assertEqual(self.app.objects[NEW_ACCT]["svc"], [])
                self.assertEqual(again("--email", EMAIL, "--test-run", "run1"), stop["nextStep"])
                self.assertEqual(self.wired, [])
                # No agent is asked for once the key has nowhere to go.
                self.assertNotIn("/v3/governance/agent", [path for _, path, _, _ in self.app.calls])
                self.app.users.pop("operator+run1@example.test")

    def test_a_saved_key_leaves_no_key_file_behind(self) -> None:
        code, _, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 0, err)
        command = self.wired[0][0]
        path = Path(command[command.index("--key-file") + 1])
        self.assertFalse(path.parent.exists())

    def test_two_passwords_that_differ_send_nothing(self) -> None:
        self.prompt.answers["Again"] = "other"
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        self.assertIn("nothing was sent", stop["failed"])
        self.assertEqual(self.app.calls, [])

    def test_a_wrong_code_three_times_stops_with_what_to_do(self) -> None:
        self.prompt.answers["6-digit"] = "000000"
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        self.assertIn("no valid code in 3 tries", stop["failed"])
        self.assertEqual(again("--email", EMAIL), stop["nextStep"])


class SavedKeyTests(SignupCase):
    """A test run never replaces a key Claude Code already holds, and teardown never leaves the plugin
    on the key it deletes."""

    def key_file(self, result: dict) -> Path:
        path = Path(result["keyFile"])
        self.addCleanup(lambda: path.exists() and (path.unlink(), path.parent.rmdir()))
        return path

    def test_a_test_run_keeps_a_saved_key_and_leaves_its_own_in_a_private_file(self) -> None:
        for state in (True, None):  # a key is saved, or status cannot tell
            with self.subTest(state=state):
                self.saved = state
                self.app.users.clear()
                self.app.objects[NEW_ACCT] = {"svc": [], "agent": []}
                code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
                self.assertEqual(code, 0, err)
                self.assertEqual(self.wired, [])
                path = self.key_file(result)
                self.assertEqual(path.read_text(), KEY + "\n")
                self.assertIn("--key-file", result["nextStep"])
                self.assertIn("did not replace", result["userMessage"])

    def test_a_kept_key_file_outlives_teardown_and_the_message_names_its_removal(self) -> None:
        # Teardown holds no record of where the run's key file is: it deletes the key, not the file. The
        # message says so and names the step that removes the file once the teardown has run.
        self.saved = True
        code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual(code, 0, err)
        path = self.key_file(result)
        self.saved = False
        code, _, err = self.signup("--email", "operator@example.test", "--test-run", "run1", "--teardown",
                                   NEW_ACCT, "--keep-account", "--key-restored")
        self.assertEqual(code, 0, err)
        self.assertTrue(path.exists())
        self.assertNotIn("teardown deletes it", result["userMessage"])
        self.assertIn(f"rm -r {shlex.quote(str(path.parent))}", result["userMessage"])

    def test_replace_key_saves_over_a_held_key(self) -> None:
        self.saved = True
        code, _, err = self.signup("--email", "operator@example.test", "--test-run", "run1", "--replace-key")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.wired), 1)
        code, _, err = self.signup("--email", "other@example.test", "--replace-key")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.wired), 2)

    def test_a_real_signup_stops_before_it_makes_anything_while_a_key_is_held(self) -> None:
        # No script can read a saved plugin key back, a sensitive option included: a real sign-up over
        # one would lose it and turn Governance off. It stops before any password is sent; the next
        # step is the same run with --replace-key, the person's yes.
        for held, email in ((True, "held@example.test"), (None, "unknown@example.test")):
            with self.subTest(held=held):
                self.saved = held
                code, stop, _ = self.signup("--email", email)
                self.assertEqual((code, stop["ok"], self.wired), (1, False, []))
                self.assertNotIn(email, self.app.users)
                self.assertEqual(stop["nextStep"], again("--email", email, "--replace-key"))
                self.assertIn("cannot give", stop["failed"])

    def test_a_text_mode_test_run_prints_the_step_that_saves_its_kept_key(self) -> None:
        # Its message says the next step saves the kept key: text mode prints that step too.
        self.saved = True
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = signup.main(["--email", EMAIL, "--test-run", "run1"], environ=dict(self.env),
                               prompt=self.prompt, runner=self.runner, app_probe=lambda _: False)
        self.assertEqual((code, self.wired), (0, []), err.getvalue())
        kept = re.search(r"This run's key waits in (\S+); the next step saves it", out.getvalue())
        self.assertIsNotNone(kept, out.getvalue())
        self.key_file({"keyFile": kept.group(1)})
        steps = [line[len("next  "):] for line in out.getvalue().splitlines() if line.startswith("next  ")]
        self.assertEqual(len(steps), 1, out.getvalue())
        words = shlex.split(steps[0])
        self.assertEqual(words[words.index("--key-file") + 1], kept.group(1))
        self.assertIsNone(command_problem(steps[0], anywhere=True), steps[0])

    def test_teardown_stops_before_deleting_a_key_the_plugin_may_still_hold(self) -> None:
        code, _, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual((code, len(self.wired)), (0, 1), err)
        self.saved = True
        for more in (("--keep-account",),):
            with self.subTest(more=more):
                code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1",
                                            "--teardown", NEW_ACCT, *more)
                self.assertEqual(code, 1)
                self.assertIn("a key is saved", stop["failed"])
                self.assertIsNone(stop["nextStep"])
                self.assertNotIn("DELETE", [m for m, _, _, _ in self.app.calls])
        # Once the plugin holds no key, or the person says it is no longer the run's, it goes on.
        code, _, err = self.signup("--email", "operator@example.test", "--test-run", "run1", "--teardown",
                                   NEW_ACCT, "--keep-account", "--key-restored")
        self.assertEqual(code, 0, err)

    def test_teardown_does_not_trust_the_note_once_the_kept_key_may_be_saved(self) -> None:
        # The run keeps its key in a file, and its result's next step saves that key in the plugin. The
        # agent's note cannot know that step ran, and no script can read a saved plugin key back: so while
        # a key is saved, or that cannot be checked, teardown deletes nothing, whatever the note says.
        self.saved = True
        code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual((code, self.wired), (0, []), err)
        self.key_file(result)
        self.assertIn("--key-file", result["nextStep"])  # the person runs it: the plugin now holds this key
        for state in (True, None):
            for more in (("--keep-account",),):
                with self.subTest(state=state, more=more):
                    self.saved = state
                    code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1",
                                                "--teardown", NEW_ACCT, *more)
                    self.assertEqual(code, 1)
                    self.assertNotIn("DELETE", [m for m, _, _, _ in self.app.calls])
                    self.assertIn("--key-restored", stop["needs"])
                    # Its next step never removes the plugin's key: it may be the person's own.
                    self.assertIsNone(stop["nextStep"])
        self.saved = False
        code, _, err = self.signup("--email", "operator@example.test", "--test-run", "run1", "--teardown", NEW_ACCT,
                                   "--keep-account")
        self.assertEqual(code, 0, err)


class StrandedKeyTests(SignupCase):
    """A service account made, then a stop before the agent and its note exist: no note proves the
    service account the run's, so no teardown can remove it. The run holds its id in memory, deletes
    it at once and names the plain retry; a delete it cannot settle is named for the web app."""

    def setUp(self) -> None:
        super().setUp()
        self.key_files = []
        real = signup.write_key_file

        def write(key: str) -> Path:
            self.key_files.append(real(key))
            path = self.key_files[-1]
            self.addCleanup(lambda: path.exists() and (path.unlink(), path.parent.rmdir()))
            return path

        patch = mock.patch.object(signup, "write_key_file", write)
        patch.start()
        self.addCleanup(patch.stop)

    def assert_plain_retry(self, stop: dict, *given: str) -> None:
        """The stop's next step is the run as given: never a teardown, which cannot prove the run's part."""
        self.assertEqual(again("--email", EMAIL, *given), stop["nextStep"])
        self.assertNotIn("--teardown", stop["needs"] + stop["nextStep"])

    def test_a_failed_agent_create_deletes_the_service_account_and_the_retry_finishes(self) -> None:
        self.app.agent_reply = (503, {"error": "try later"}, False)
        code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertIn("governance agent: HTTP 503", stop["failed"])
        self.assertIn("service account mezmo-setup-run1", stop["failed"])
        self.assertIn("deleted", stop["failed"])
        self.assertEqual(self.app.objects[NEW_ACCT]["svc"], [])
        self.assert_plain_retry(stop, "--test-run", "run1")
        # The key of a deleted service account is dead: its private file goes too.
        (path,) = self.key_files
        self.assertFalse(path.exists())
        self.assertEqual(self.wired, [])
        # The retry finishes with no removal by hand.
        self.app.agent_reply = None
        code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual((code, result.get("account")), (0, NEW_ACCT), err)
        self.assertEqual(len(self.app.objects[NEW_ACCT]["svc"]), 1)

    def test_a_trial_stop_before_its_agent_says_a_teardown_cannot_close_the_account(self) -> None:
        # The agent's note is the one record that the run made the trial: with no agent, the retry adds one
        # to an account it signs in to, and its note says so. The stop says the account then goes by hand,
        # never that the run left nothing.
        for agent, svc in (((503, {"error": "try later"}, False), None), (None, (400, {"error": "refused"}, False))):
            with self.subTest(agent=agent, svc=svc):
                self.setUp()
                self.app.agent_reply, self.app.svc_reply = agent, svc
                code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
                self.assertEqual(code, 1)
                self.assertNotIn("left nothing", stop["failed"])
                self.assertIn(f"a teardown cannot close account {NEW_ACCT}", stop["needs"])
                self.assertIn("in the Mezmo web app", stop["needs"])
                self.assert_plain_retry(stop, "--test-run", "run1")

    def test_a_delete_that_fails_names_the_service_account_for_the_web_app(self) -> None:
        self.app.agent_reply = (503, {"error": "try later"}, False)
        self.app.svc_delete_sticks = True
        code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual(code, 1)
        (svc,) = self.app.objects[NEW_ACCT]["svc"]
        self.assertIn("DELETE", [m for m, _, _, _ in self.app.calls])
        self.assertIn(svc["service_account_id"], stop["needs"])
        self.assertIn("in the Mezmo web app", stop["needs"])
        self.assert_plain_retry(stop, "--test-run", "run1")
        # The service account survives, so its key's only copy stays, and the stop says where and whose it is.
        (path,) = self.key_files
        self.assertTrue(path.exists())
        self.assertIn(f"({svc['service_account_id']}) exists in account {NEW_ACCT} and could not be deleted;"
                      f" the only copy of its key stays in {path}", stop["failed"])
        # A retry before the removal stops on the twin, names it for the web app again, and makes nothing.
        self.app.agent_reply = None
        self.app.svc_delete_sticks = False
        def made() -> list:
            return [p for m, p, _, _ in self.app.calls if m == "POST" and p.startswith("/v3/")]

        before = made()
        code, rerun, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertIn(svc["service_account_id"], rerun["needs"])
        self.assert_plain_retry(rerun, "--test-run", "run1")
        self.assertEqual(before, made())
        self.app.objects[NEW_ACCT]["svc"] = []  # removed in the web app
        code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual((code, result.get("account")), (0, NEW_ACCT), err)

    def test_every_stop_before_the_agent_note_deletes_and_names_the_plain_retry(self) -> None:
        # The class: each stop between the service account's 201 and the agent's 201.
        def no_room(key: str) -> Path:
            raise OSError("no space left")

        def interrupt(key: str) -> Path:
            raise KeyboardInterrupt

        cases = (("no key", {}, None),
                 ("no room", {}, no_room), ("interrupted", {}, interrupt),
                 ("dropped", {"drops": (("POST", "/v3/governance/agent"),)}, None))
        for label, app, writer in cases:
            with self.subTest(label=label):
                self.app.users.pop("operator+run1@example.test", None)
                self.app.objects[NEW_ACCT] = {"svc": [], "agent": []}
                self.app.svc_reply, self.app.drops = None, ()
                for k, v in app.items():
                    setattr(self.app, k, v)
                if label == "no key":
                    self.app.svc_reply = (201, {"data": {"service_account_id": f"{self.app.next_id + 1:024x}"}},
                                          True)
                with contextlib.ExitStack() as stack:
                    if writer is not None:
                        stack.enter_context(mock.patch.object(signup, "write_key_file", writer))
                    code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
                self.assertEqual(code, 1)
                self.assertEqual(self.app.objects[NEW_ACCT]["svc"], [], stop)
                self.assert_plain_retry(stop, "--test-run", "run1")
                self.app.svc_reply, self.app.drops = None, ()
                code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
                self.assertEqual((code, result.get("account")), (0, NEW_ACCT), err)

    def test_a_service_account_answer_without_its_id_names_it_for_the_web_app(self) -> None:
        self.app.svc_reply = (201, {"data": {}}, True)
        code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertIn("returned no id", stop["needs"])
        self.assertIn("service account mezmo-setup-run1", stop["needs"])
        self.assertIn("in the Mezmo web app", stop["needs"])
        self.assert_plain_retry(stop, "--test-run", "run1")
        self.assertNotIn("DELETE", [m for m, _, _, _ in self.app.calls])

    def test_the_cleanup_step_passes_the_saved_key_guard_while_the_key_waits_in_its_file(self) -> None:
        # A test run over a key Claude Code holds: the run's own key never left its private file, so the
        # plugin cannot hold it, and the teardown the cleanup step names must not stop on that guard.
        self.saved = True
        self.app.agent_reply = (201, {"data": {}}, True)
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
        self.assertEqual(code, 1)
        teardown, *rest = stop["nextStep"].split(" && ")
        (path,) = self.key_files
        self.assertEqual(rest[:2], [f"rm {shlex.quote(str(path))}", f"rmdir {shlex.quote(str(path.parent))}"])
        self.app.agent_reply = None
        code, _, err = self.signup(*shlex.split(teardown)[len(shlex.split(signup.AGAIN)):])
        self.assertEqual(code, 0, err)
        self.assertEqual(self.app.objects[NEW_ACCT], {"svc": [], "agent": []})

    def test_a_run_without_a_test_name_keeps_the_key_of_an_account_it_cannot_remove(self) -> None:
        # No teardown runs for an ordinary signup, so no printed step can prove its service account gone:
        # the step is the plain retry, the account goes in the web app, and the key's only copy stays.
        self.app.agent_reply = (201, {"data": {}}, True)
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        (path,) = self.key_files
        self.assertEqual(again("--email", EMAIL), stop["nextStep"])
        self.assertNotIn("rm ", stop["nextStep"])
        self.assertTrue(path.exists())
        self.assertIn("in the web app", stop["needs"])
        self.assertIn(f"then its key folder {path.parent} deleted", stop["needs"])
        self.assertEqual(len(self.app.objects[NEW_ACCT]["svc"]), 1)

    def test_every_printed_step_that_removes_the_key_file_removes_its_account_first(self) -> None:
        # The class: a printed step deletes the key file only after a teardown in the same line.
        self.app.agent_reply = (201, {"data": {}}, True)
        for given in ((), ("--test-run", "run1")):
            with self.subTest(given=given):
                self.app.users.pop("operator@example.test", None)
                self.app.users.pop("operator+run1@example.test", None)
                self.app.objects[NEW_ACCT] = {"svc": [], "agent": []}
                code, stop, _ = self.signup("--email", "operator@example.test", *given)
                self.assertEqual(code, 1)
                steps = stop["nextStep"].split(" && ")
                removes = [i for i, step in enumerate(steps) if step.startswith(("rm ", "rmdir "))]
                teardowns = [i for i, step in enumerate(steps) if "--teardown" in step]
                if removes:
                    self.assertTrue(teardowns and teardowns[0] < removes[0], stop["nextStep"])

    def test_an_agent_made_without_its_id_is_removed_by_its_note(self) -> None:
        # The agent's 201 says its note exists: that note proves both parts the run's, so teardown works.
        self.app.agent_reply = (201, {"data": {}}, True)
        code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual(code, 1)
        cleanup = again("--email", EMAIL, "--test-run", "run1", "--teardown", NEW_ACCT, "--keep-account")
        self.assertIn(cleanup, stop["nextStep"])
        (path,) = self.key_files
        self.assertEqual((path.read_text(), stat.S_IMODE(path.stat().st_mode)), (KEY + "\n", 0o600))
        self.app.agent_reply = None
        code, _, err = self.signup("--email", "operator@example.test", "--test-run", "run1",
                                   "--teardown", NEW_ACCT, "--keep-account")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.app.objects[NEW_ACCT], {"svc": [], "agent": []})
        code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual((code, result.get("account")), (0, NEW_ACCT), err)

    def test_a_lost_service_account_answer_says_one_may_exist_and_names_its_tag(self) -> None:
        # A ruled limit (sd:12552): no recovery, but the stop says plainly what may be left and where.
        cases = (("dropped", {"drops": (("POST", "/v3/auth/service-account"),)}),
                 ("5xx after commit", {"svc_reply": (502, {"error": "bad gateway"}, True)}))
        for label, app in cases:
            with self.subTest(label=label):
                self.app.users.pop("operator+run1@example.test", None)
                self.app.objects[NEW_ACCT] = {"svc": [], "agent": []}
                self.app.svc_reply, self.app.drops = None, ()
                for k, v in app.items():
                    setattr(self.app, k, v)
                code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
                self.assertEqual(code, 1)
                self.assertIn(f"service account mezmo-setup-run1 may exist in account {NEW_ACCT}", stop["failed"])
                self.assertIn(f"service account mezmo-setup-run1 removed from account {NEW_ACCT} in the Mezmo web "
                              "app if it is listed", stop["needs"])
                self.assert_plain_retry(stop, "--test-run", "run1")
        # A refusal that makes nothing says nothing of the kind.
        self.app.users.pop("operator+run1@example.test", None)
        self.app.svc_reply, self.app.drops = (400, {"error": "bad role"}, False), ()
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertNotIn("may exist", stop["failed"])

    def test_a_refused_service_account_names_the_retry(self) -> None:
        self.app.svc_reply = (500, {"error": "try later"}, False)
        code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertEqual(again("--email", EMAIL, "--test-run", "run1"), stop["nextStep"])
        self.app.svc_reply = None
        code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual((code, result.get("account")), (0, NEW_ACCT), err)

    def test_a_run_without_a_test_name_names_the_web_app_when_the_delete_fails(self) -> None:
        self.app.agent_reply = (503, {"error": "try later"}, False)
        self.app.svc_delete_sticks = True
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        (svc,) = self.app.objects[NEW_ACCT]["svc"]
        self.assertIn("service account mezmo-setup-", stop["needs"])
        self.assertIn(svc["service_account_id"], stop["needs"])
        self.assertIn("in the Mezmo web app", stop["needs"])
        self.assert_plain_retry(stop)


class ResumeTests(SignupCase):
    """A run that stopped partway leaves a user, maybe an account: the next run finishes, never skips."""

    def setUp(self) -> None:
        super().setUp()
        self.prompt.answers["Sign-in found no Mezmo account"] = "y"

    def creates(self) -> int:
        return [path for _, path, _, _ in self.app.calls].count("/account/org/create")

    def test_a_rerun_after_a_failed_code_verifies_and_makes_the_trial(self) -> None:
        self.prompt.answers["6-digit"] = "000000"
        self.assertEqual(self.signup("--email", "operator@example.test")[0], 1)
        self.prompt.answers["6-digit"] = CODE
        code, result, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 0, err)
        self.assertEqual(result["account"], NEW_ACCT)
        self.assertEqual(self.creates(), 1)
        self.assertEqual(len(self.app.objects[NEW_ACCT]["agent"]), 1)

    def test_a_rerun_after_a_failed_org_create_skips_a_done_verification(self) -> None:
        self.app.org_status = 500
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        self.assertEqual(again("--email", EMAIL), stop["nextStep"])
        self.app.org_status = 200
        self.prompt.answers["6-digit"] = ""
        code, result, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 0, err)
        self.assertEqual(result["account"], NEW_ACCT)
        self.assertEqual(self.creates(), 2)

    def test_no_account_is_made_without_a_yes(self) -> None:
        self.app.users["operator@example.test"] = (PASSWORD, None)
        self.prompt.answers["Sign-in found no Mezmo account"] = "n"
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        self.assertIn("--account", stop["needs"])
        self.assertEqual(self.creates(), 0)

    def test_a_failed_activate_names_the_account_and_a_rerun_with_it_adds_the_agent(self) -> None:
        self.app.activate_status = 500
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        self.assertIn(f"--account {NEW_ACCT}", stop["nextStep"])
        # No trial record exists yet: the stop says teardown cannot close the account, and how to close it.
        self.assertIn(f"--teardown cannot close account {NEW_ACCT}: no trial record was written", stop["needs"])
        self.assertIn("close it by hand in the Mezmo web app", stop["needs"])
        self.app.activate_status = 200
        code, result, err = self.signup("--email", "operator@example.test", "--account", NEW_ACCT)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.creates(), 1)
        (agent,), (svc,) = self.app.objects[NEW_ACCT]["agent"], self.app.objects[NEW_ACCT]["svc"]
        # The retry adds to an existing account, as before: its note records no trial.
        self.assertEqual(agent["body"]["description"], signup.agent_note(signup.so.tag_run(agent["body"]["name"]),
                                                                         False, None, svc["service_account_id"]))


class TeardownTests(SignupCase):
    def setUp(self) -> None:
        super().setUp()
        self.app.users["operator+run1@example.test"] = (PASSWORD, OLD_ACCT)

    def add(self, name: str, trial: bool = True) -> None:
        """A pair as signup makes it; TRIAL as the run that also made the account records it."""
        run = signup.so.tag_run(name) or "none"
        sid = self.app.oid()
        note = signup.agent_note(run, trial, "ingest0", sid)
        objs = self.app.objects[OLD_ACCT]
        objs["svc"].append({"service_account_id": sid, "name": name})
        objs["agent"].append({"agent_id": self.app.oid(), "name": name,
                              "body": {"description": note, "service_account_id": sid}})

    def remove(self, acct: str = OLD_ACCT, *more: str) -> tuple:
        """The run's teardown: --keep-account, as no teardown closes an account."""
        more = more if "--keep-account" in more else ("--keep-account", *more)
        return self.signup("--email", "operator@example.test", "--test-run", "run1", "--teardown", acct, *more)

    def test_a_full_teardown_closes_no_trial_whose_own_key_may_have_sent_logs(self) -> None:
        # The trial's own ingestion key may have sent logs, and no Mezmo API proves it sent none: the key
        # list has no last-used field, and usage is a daily total. So no teardown closes the account; it
        # changes nothing and names --keep-account and the close by hand.
        del self.app.users["operator+run1@example.test"]
        code, made, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual((code, made["account"]), (0, NEW_ACCT), err)
        self.app.calls.clear()
        code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1", "--teardown", NEW_ACCT)
        self.assertEqual(code, 1)
        self.assertEqual(self.app.calls, [])  # refused before the password is sent
        self.assertIn("logs", stop["failed"])
        self.assertIn("changed nothing", stop["failed"])
        self.assertIn("--keep-account", stop["needs"])
        self.assertIn(f"close account {NEW_ACCT} by hand in the Mezmo web app", stop["needs"])
        self.assertEqual(stop["nextStep"], again("--email", EMAIL, "--test-run", "run1", "--teardown", NEW_ACCT,
                                                 "--keep-account"))
        code, _, err = self.remove(NEW_ACCT, "--keep-account")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.app.objects[NEW_ACCT], {"svc": [], "agent": []})
        self.assertNotIn(("DELETE", f"/manage/profile/account/{NEW_ACCT}"), self.deleted())

    def test_a_teardown_takes_only_the_exact_record_not_text_that_holds_it(self) -> None:
        self.add("mezmo-setup-run1", trial=False)
        agent = self.app.objects[OLD_ACCT]["agent"][0]
        for note in ("This agent was not made in run run1, with its trial account.",
                     signup.agent_note("run1", True) + " (not really)",
                     "x " + signup.agent_note("run1", True)):
            agent["body"]["description"] = note
            code, stop, _ = self.remove()
            self.assertEqual(code, 1, note)
            self.assertIn("no record of this run names it", stop["failed"])
        self.assertEqual(self.deleted(), [])

    def test_signup_records_the_trial_key_in_the_agent_note(self) -> None:
        del self.app.users["operator+run1@example.test"]
        code, made, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual((code, made["account"]), (0, NEW_ACCT), err)
        (agent,), (svc,) = self.app.objects[NEW_ACCT]["agent"], self.app.objects[NEW_ACCT]["svc"]
        self.assertEqual(agent["body"]["description"],
                         signup.agent_note("run1", True, "ingest0", svc["service_account_id"]))

    def test_a_teardown_reads_every_page_and_finds_the_runs_part_on_a_later_one(self) -> None:
        # Page 1 holds an agent another person made; page 2 holds the run's own.
        bot = {"agent_id": self.app.oid(), "name": "ci-bot", "body": {}}
        self.app.objects[OLD_ACCT]["agent"].append(bot)
        self.add("mezmo-setup-run1")
        self.app.page_size = 1
        code, _, err = self.remove()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.app.objects[OLD_ACCT], {"svc": [], "agent": [bot]})

    def test_a_next_link_it_cannot_follow_stops_before_any_delete(self) -> None:
        self.add("mezmo-setup-run1")
        for link in ("/v3/governance/agent", "/v3/governance/agent?after=0"):
            for more in (("--keep-account",),):
                with self.subTest(link=link, more=more):
                    self.app.next_link = link
                    code, stop, _ = self.remove(OLD_ACCT, *more)
                    self.assertEqual(code, 1)
                    self.assertIn("incomplete", stop["failed"])
                    self.assertEqual(self.deleted(), [])

    def test_a_malformed_page_or_next_link_on_any_list_stops_before_any_delete(self) -> None:
        # Only an absent or null next ends a list; any other shape may hide a later page.
        shapes = (None, [], "x", {"page": None}, {"page": []}, {"page": "x"}, {"page": {"next": ""}},
                  {"page": {"next": 5}}, {"page": {"next": []}}, {"page": {"next": {}}}, {"page": {"next": False}})
        for path in ("/v3/auth/service-account", "/v3/governance/agent"):
            for meta in shapes:
                with self.subTest(path=path, meta=meta):
                    self.fresh()
                    self.app.bad_meta = {path: meta}
                    code, stop, _ = self.remove()
                    self.assertEqual(code, 1)
                    self.assertIn("page", stop["failed"])
                    self.assertEqual(self.deleted(), [])
        # The shapes that end a list still do.
        for meta in ({}, {"page": {}}, {"page": {"next": None}}):
            with self.subTest(ends=meta):
                self.fresh()
                self.app.bad_meta = {p: meta for p in ("/v3/auth/service-account", "/v3/governance/agent")}
                code, _, err = self.remove()
                self.assertEqual(code, 0, err)

    def fresh(self) -> None:
        """The run's pair alone in its trial, and no calls yet."""
        self.app.objects[OLD_ACCT] = {"svc": [], "agent": []}
        self.app.calls.clear()
        self.add("mezmo-setup-run1")

    def test_a_service_account_that_stays_names_the_web_app_step(self) -> None:
        self.add("mezmo-setup-run1")
        sid = self.app.objects[OLD_ACCT]["svc"][0]["service_account_id"]
        self.app.svc_delete_sticks = True
        code, stop, _ = self.remove()
        self.assertEqual(code, 1)
        # The run's agent, its record of the service account, is gone: no teardown can prove it again.
        self.assertIsNone(stop["nextStep"])
        self.assertIn(f"service account {sid} (mezmo-setup-run1) removed in the web app", stop["needs"])
        self.app.svc_delete_sticks = False
        self.app.calls.clear()
        code, stop, _ = self.remove(OLD_ACCT, "--keep-account")
        self.assertEqual(code, 1)
        self.assertIn(sid, stop["failed"])
        self.assertEqual(self.deleted(), [])

    def test_a_network_drop_once_a_delete_began_names_a_step_that_still_works(self) -> None:
        keep = again("--email", EMAIL, "--test-run", "run1", "--teardown", OLD_ACCT, "--keep-account")
        for drop in ("/v3/governance/agent/", "/v3/auth/service-account/", "interrupt"):
            for more in (("--keep-account",),):
                with self.subTest(drop=drop, more=more):
                    self.fresh()
                    real = signup.Session.call

                    def interrupted(session, method, path, *a, **k):  # type: ignore[no-untyped-def]
                        if method == "DELETE" and path.startswith("/v3/auth/service-account/"):
                            raise KeyboardInterrupt
                        return real(session, method, path, *a, **k)

                    with mock.patch.object(signup.Session, "call", interrupted if drop == "interrupt" else real):
                        self.app.drops = (("DELETE", drop),)
                        code, stop, _ = self.remove(OLD_ACCT, *more)
                    self.assertEqual(code, 1)
                    self.assertEqual(stop["nextStep"], keep)
                    self.assertIn("partway", stop["failed"])
                    self.assertIn("may have landed", stop["failed"])
                    sid = self.app.objects[OLD_ACCT]["svc"][0]["service_account_id"]
                    self.assertIn(f"service account {sid} (mezmo-setup-run1)", stop["needs"])
                    self.assertIn("in the web app", stop["needs"])
                    # The step it names finishes what the agent still records, and names the rest.
                    self.app.drops = ()
                    self.app.calls.clear()
                    code, stop, err = self.remove(OLD_ACCT, "--keep-account")
                    if drop == "/v3/governance/agent/":
                        self.assertEqual(code, 0, err)
                    else:
                        # The agent went before the service account: no record proves it the run's.
                        (svc,) = self.app.objects[OLD_ACCT]["svc"]
                        self.assertEqual(code, 1)
                        self.assertIn(svc["service_account_id"], stop["failed"])
                        self.assertIn("web app", stop["needs"])
                        self.assertEqual(self.deleted(), [])
                        self.app.objects[OLD_ACCT]["svc"] = []  # removed in the web app
                    self.assertEqual(self.app.objects[OLD_ACCT], {"svc": [], "agent": []})

    def test_a_5xx_on_the_first_agent_delete_says_it_may_have_landed_and_names_the_service_account(self) -> None:
        # Mezmo deleted the agent, then its gateway answered 502: the run's record of its service account
        # is gone with the agent, so no rerun can prove it the run's, and its key stays live.
        keep = again("--email", EMAIL, "--test-run", "run1", "--teardown", OLD_ACCT, "--keep-account")
        for more in (("--keep-account",),):
            with self.subTest(more=more):
                self.fresh()
                sid = self.app.objects[OLD_ACCT]["svc"][0]["service_account_id"]
                real = signup.Session.call

                def gateway(session, method, path, *a, **k):  # type: ignore[no-untyped-def]
                    answered = real(session, method, path, *a, **k)
                    if method == "DELETE" and path.startswith("/v3/governance/agent/"):
                        return 502, {}, b'{"error": "bad gateway"}'
                    return answered

                with mock.patch.object(signup.Session, "call", gateway):
                    code, stop, _ = self.remove(OLD_ACCT, *more)
                self.assertEqual(code, 1)
                self.assertNotIn("nothing else changed", stop["failed"])
                self.assertIn("may have landed", stop["failed"])
                self.assertIn(f"service account {sid} (mezmo-setup-run1)", stop["needs"])
                self.assertIn("live key", stop["needs"])
                self.assertIn("in the web app", stop["needs"])
                self.assertEqual(stop["nextStep"], keep)
                # The rerun it names cannot prove the service account the run's: the web app step is left.
                code, stop, _ = self.remove(OLD_ACCT, "--keep-account")
                self.assertEqual(code, 1)
                self.assertIn(sid, stop["failed"])
                self.assertEqual(len(self.app.objects[OLD_ACCT]["svc"]), 1)

    def test_a_4xx_on_the_first_agent_delete_changed_nothing_and_says_so(self) -> None:
        # A refusal is Mezmo's answer that it did not delete: the same teardown still works.
        self.fresh()
        real = signup.Session.call

        def refuse(session, method, path, *a, **k):  # type: ignore[no-untyped-def]
            if method == "DELETE" and path.startswith("/v3/governance/agent/"):
                return 409, {}, b'{"error": "busy"}'
            return real(session, method, path, *a, **k)

        with mock.patch.object(signup.Session, "call", refuse):
            code, stop, _ = self.remove(OLD_ACCT, "--keep-account")
        self.assertEqual(code, 1)
        self.assertIn("HTTP 409", stop["failed"])
        self.assertIn("nothing else changed", stop["failed"])
        self.assertEqual(len(self.app.objects[OLD_ACCT]["agent"]), 1)

    def test_a_refused_second_agent_delete_stops_partway_and_its_step_finishes(self) -> None:
        # Two agents hold the run's note. The first delete went through, so the refusal of the second
        # is not "nothing changed": it stops partway, and its step removes what the second still records.
        keep = again("--email", EMAIL, "--test-run", "run1", "--teardown", OLD_ACCT, "--keep-account")
        self.fresh()
        objs = self.app.objects[OLD_ACCT]
        objs["agent"].append({**objs["agent"][0], "agent_id": self.app.oid()})
        second = objs["agent"][1]["agent_id"]
        real = signup.Session.call

        def refuse(session, method, path, *a, **k):  # type: ignore[no-untyped-def]
            if method == "DELETE" and path == "/v3/governance/agent/" + second:
                return 409, {}, b'{"error": "busy"}'
            return real(session, method, path, *a, **k)

        with mock.patch.object(signup.Session, "call", refuse):
            code, stop, _ = self.remove(OLD_ACCT, "--keep-account")
        self.assertEqual(code, 1)
        self.assertIn(f"deactivate governance agent {second}: HTTP 409", stop["failed"])
        self.assertIn("partway", stop["failed"])
        self.assertNotIn("nothing else changed", stop["failed"])
        self.assertEqual(stop["nextStep"], keep)
        self.assertEqual([o["agent_id"] for o in objs["agent"]], [second])
        self.assertEqual(len(objs["svc"]), 1)  # no service account delete began
        code, _, err = self.remove(OLD_ACCT, "--keep-account")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.app.objects[OLD_ACCT], {"svc": [], "agent": []})

    def test_a_drop_on_the_list_after_the_deletes_stops_partway_and_its_step_finishes(self) -> None:
        # The re-list settles the deletes: with no answer, teardown cannot say what is left.
        keep = again("--email", EMAIL, "--test-run", "run1", "--teardown", OLD_ACCT, "--keep-account")
        for more in (("--keep-account",),):
            with self.subTest(more=more):
                self.fresh()
                real = signup.Session.call

                def drop(session, method, path, *a, **k):  # type: ignore[no-untyped-def]
                    if method == "GET" and path.startswith("/v3/auth/service-account") and self.deleted():
                        raise signup.Stop(f"GET {path}: no answer", "the network", "you", signup.AGAIN)
                    return real(session, method, path, *a, **k)

                with mock.patch.object(signup.Session, "call", drop):
                    code, stop, _ = self.remove(OLD_ACCT, *more)
                self.assertEqual(code, 1)
                self.assertIn("partway", stop["failed"])
                self.assertEqual(stop["nextStep"], keep)
                code, _, err = self.remove(OLD_ACCT, "--keep-account")
                self.assertEqual(code, 0, err)
                self.assertEqual(self.app.objects[OLD_ACCT], {"svc": [], "agent": []})

    def test_keep_account_removes_only_the_runs_exact_tag(self) -> None:
        for name in ("mezmo-setup-run1", "mezmo-setup-run10", "my-mezmo-setup-run1", "ci-bot"):
            self.add(name)
        code, result, err = self.signup("--email", "operator@example.test", "--test-run", "run1",
                                        "--teardown", OLD_ACCT, "--keep-account")
        self.assertEqual(code, 0, err)
        left = sorted(o["name"] for o in self.app.objects[OLD_ACCT]["svc"])
        self.assertEqual(left, ["ci-bot", "mezmo-setup-run10", "my-mezmo-setup-run1"])
        self.assertEqual(sorted(o["name"] for o in self.app.objects[OLD_ACCT]["agent"]), left)

    def deleted(self) -> list:
        return [(method, path) for method, path, _, _ in self.app.calls if method == "DELETE"]

    def test_teardown_is_for_test_runs_only(self) -> None:
        code, stop, _ = self.signup("--email", "operator@example.test", "--teardown", OLD_ACCT)
        self.assertEqual(code, 1)
        self.assertIn("--teardown is for test runs", stop["failed"])


class TeardownOwnershipTests(SignupCase):
    """Teardown deletes only what the run's own agent note proves the run made: a name that carries the
    run's tag is no proof, and a note an earlier build wrote names no service account."""

    # The note a build before the service account id wrote: the trial and its key, no service account.
    OLD_NOTE = ("Made by mezmo-governance signup, run run1, with its trial account, trial ingestion key "
                "ingest0; the owner assigns its policy")

    def remove(self, acct: str, *more: str) -> tuple:
        """The run's teardown: --keep-account, as no teardown closes an account."""
        more = more if "--keep-account" in more else ("--keep-account", *more)
        return self.signup("--email", "operator@example.test", "--test-run", "run1", "--teardown", acct, *more)

    def deleted(self) -> list:
        return [(method, path) for method, path, _, _ in self.app.calls if method == "DELETE"]

    def made(self) -> tuple:
        """The run's own trial, made by signup, with no calls left over."""
        code, made, err = self.signup("--email", "operator@example.test", "--test-run", "run1")
        self.assertEqual((code, made.get("account")), (0, NEW_ACCT), err)
        (svc,), (agent,) = self.app.objects[NEW_ACCT]["svc"], self.app.objects[NEW_ACCT]["agent"]
        self.app.calls.clear()
        return svc, agent

    def test_signup_records_its_service_account_id_in_the_agent_note(self) -> None:
        svc, agent = self.made()
        self.assertIn(f"service account {svc['service_account_id']}", agent["body"]["description"])

    def test_an_object_with_the_tag_but_no_note_of_the_run_is_never_deleted(self) -> None:
        self.app.users["operator+run1@example.test"] = (PASSWORD, OLD_ACCT)
        objs = self.app.objects[OLD_ACCT]
        objs["svc"].append({"service_account_id": self.app.oid(), "name": "mezmo-setup-run1"})
        objs["agent"].append({"agent_id": self.app.oid(), "name": "mezmo-setup-run1",
                              "body": {"description": "the ops team's bot"}})
        for more in (("--keep-account",),):
            with self.subTest(more=more):
                code, stop, _ = self.remove(OLD_ACCT, *more)
                self.assertEqual(code, 1)
                self.assertEqual(self.deleted(), [])
                self.assertIn("mezmo-setup-run1", stop["failed"])
        self.assertEqual((len(objs["svc"]), len(objs["agent"])), (1, 1))

    def test_a_same_named_service_account_the_note_does_not_name_stays(self) -> None:
        svc, agent = self.made()
        other = {"service_account_id": self.app.oid(), "name": "mezmo-setup-run1"}
        self.app.objects[NEW_ACCT]["svc"].append(other)
        # Teardown removes the run's own pair, leaves the other, and names it.
        code, stop, _ = self.remove(NEW_ACCT, "--keep-account")
        self.assertEqual(code, 1)
        self.assertIn(other["service_account_id"], stop["failed"])
        self.assertEqual(sorted(self.deleted()), [("DELETE", f"/v3/auth/service-account/{svc['service_account_id']}"),
                                                  ("DELETE", f"/v3/governance/agent/{agent['agent_id']}")])
        self.assertEqual(self.app.objects[NEW_ACCT], {"svc": [other], "agent": []})

    def test_an_old_note_without_the_service_account_id_deletes_no_service_account(self) -> None:
        svc, agent = self.made()
        agent["body"]["description"] = self.OLD_NOTE
        # Teardown removes the agent the note proves, and names the service account for the web app.
        code, stop, _ = self.remove(NEW_ACCT, "--keep-account")
        self.assertEqual(code, 1)
        self.assertIn("web app", stop["needs"])
        self.assertEqual(self.deleted(), [("DELETE", f"/v3/governance/agent/{agent['agent_id']}")])
        self.assertEqual(self.app.objects[NEW_ACCT]["svc"], [svc])

    def test_a_note_naming_another_service_account_than_its_agent_holds_touches_neither(self) -> None:
        # The note is the agent's description, which anyone who may edit the agent can write: it names a
        # service account the run's only while the agent itself holds that one.
        for more in (("--keep-account",),):
            with self.subTest(more=more):
                self.app.users.pop("operator+run1@example.test", None)
                self.app.objects[NEW_ACCT] = {"svc": [], "agent": []}
                svc, agent = self.made()
                other = {"service_account_id": self.app.oid(), "name": "ops-bot"}
                self.app.objects[NEW_ACCT]["svc"].append(other)
                agent["body"]["description"] = signup.agent_note("run1", True, "ingest0", other["service_account_id"])
                code, stop, _ = self.remove(NEW_ACCT, *more)
                self.assertEqual(code, 1)
                self.assertEqual(self.deleted(), [])
                self.assertEqual(self.app.objects[NEW_ACCT]["svc"], [svc, other])
                self.assertEqual(len(self.app.objects[NEW_ACCT]["agent"]), 1)
                self.assertIn(other["service_account_id"], stop["failed"])
                self.assertIn(svc["service_account_id"], stop["failed"])
                self.assertIn("changed nothing", stop["failed"])
                self.assertIn("web app", stop["needs"])

    def test_an_agent_the_list_names_no_service_account_for_touches_neither(self) -> None:
        # Unknown is no match: an agent list that answers no service_account_id proves nothing.
        for more in (("--keep-account",),):
            with self.subTest(more=more):
                self.app.users.pop("operator+run1@example.test", None)
                self.app.objects[NEW_ACCT] = {"svc": [], "agent": []}
                svc, agent = self.made()
                del agent["body"]["service_account_id"]
                code, stop, _ = self.remove(NEW_ACCT, *more)
                self.assertEqual(code, 1)
                self.assertEqual(self.deleted(), [])
                self.assertIn(svc["service_account_id"], stop["failed"])
                self.assertIn("changed nothing", stop["failed"])

    def test_the_runs_own_objects_are_deleted(self) -> None:
        for more in (("--keep-account",),):
            with self.subTest(more=more):
                self.app.users.pop("operator+run1@example.test", None)
                self.app.objects[NEW_ACCT] = {"svc": [], "agent": []}
                svc, agent = self.made()
                code, _, err = self.remove(NEW_ACCT, *more)
                self.assertEqual(code, 0, err)
                self.assertEqual(self.app.objects[NEW_ACCT], {"svc": [], "agent": []})
                self.assertEqual(self.deleted()[:2], [
                    ("DELETE", f"/v3/governance/agent/{agent['agent_id']}"),
                    ("DELETE", f"/v3/auth/service-account/{svc['service_account_id']}")])


class EnvironmentTests(SignupCase):
    def app_for(self, env: dict, probe: bool = False) -> str:
        return signup.resolve_env(env, lambda _: probe).app

    def test_nothing_configured_means_production(self) -> None:
        self.assertEqual(self.app_for({}), "https://app.mezmo.com")
        self.assertEqual(self.app_for({"MEZMO_GOVERNANCE_URL": "https://api.mezmo.com/governance/workflow/authorize"}),
                         "https://app.mezmo.com")

    def test_a_set_app_url_names_its_api_and_another_api_host_stops(self) -> None:
        env = {"MEZMO_APP_URL": "https://app.example.test/", "MEZMO_LEDGER_URL": "https://api.example.test/v1/audit/events"}
        self.assertEqual(signup.resolve_env(env, lambda _: False),
                         ("https://app.example.test", "https://api.example.test", None))
        env["MEZMO_LEDGER_URL"] = "https://api2.other.test/v1/audit/events"
        with self.assertRaises(signup.Stop) as caught:
            self.app_for(env)
        self.assertIn("two Mezmo environments", caught.exception.stop.failed)
        self.assertEqual(signup.resolve_env({"MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"}, lambda _: False),
                         ("https://app.mezmo.com", "https://api.mezmo.com", "https://mcp.mezmo.com/mcp"))

    def test_an_internal_api_guesses_the_app_host_only_if_it_serves_the_sign_in_page(self) -> None:
        env = {"MEZMO_GOVERNANCE_URL": "https://api.example.test/governance/workflow/authorize"}
        self.assertEqual(self.app_for(env, probe=True), "https://app.example.test")
        with self.assertRaises(signup.Stop) as caught:
            self.app_for(env, probe=False)
        self.assertIn("MEZMO_APP_URL", caught.exception.stop.need)
        with self.assertRaises(signup.Stop) as caught:
            self.app_for({"MEZMO_LEDGER_URL": "https://ledger.example.test/v1/audit/events"}, probe=True)
        self.assertIn("does not start with api.", caught.exception.stop.failed)

    def test_bad_settings_stop_before_any_question_or_call(self) -> None:
        for env in ({"MEZMO_APP_URL": "http://app.example.test"},
                    {"MEZMO_APP_URL": "https://app.example.test/signin"},
                    {"MEZMO_APP_URL": "https://user@app.example.test"},
                    {"MEZMO_APP_URL": "https://app.example.test:99999"},
                    {"MEZMO_GOVERNANCE_URL": "https://api.one.test/x", "MEZMO_LEDGER_URL": "https://api.two.test/y"},
                    {"MEZMO_GOVERNANCE_URL": "http://api.example.test/x"},
                    {"MEZMO_APP_URL": self.origin, "MEZMO_MCP_URL": "http://mcp.example.test/mcp"}):
            with self.subTest(env=env):
                code, stop, _ = self.signup("--email", "operator@example.test", env=env)
                self.assertEqual(code, 1)
                self.assertFalse(stop["ok"])
                self.assertEqual(self.prompt.asked, [])
        self.assertEqual(self.app.calls, [])

    def test_an_internal_environment_wires_its_api_and_mcp_urls(self) -> None:
        env = {"MEZMO_APP_URL": "https://app.example.test",
               "MEZMO_GOVERNANCE_URL": "https://api.example.test/governance/workflow/authorize",
               "MEZMO_MCP_URL": "https://mcp.example.test/mcp"}
        real = signup.Session
        with mock.patch.object(signup, "Session", lambda app: real(self.origin)):
            code, _, err = self.signup("--email", "operator@example.test", env=env)
        self.assertEqual(code, 0, err)
        command = self.wired[0][0]
        self.assertEqual(command[command.index("--api-url") + 1], "https://api.example.test")
        self.assertEqual(command[command.index("--mcp-url") + 1], "https://mcp.example.test/mcp")

    def test_a_staging_app_url_alone_never_sends_its_key_to_production(self) -> None:
        # SKILL.md's example: only MEZMO_APP_URL names the environment. Its key must go to its own API.
        staging = "https://app.staging.example.test"
        real = signup.Session
        with mock.patch.object(signup, "Session", lambda app: real(self.origin)):
            code, result, err = self.signup("--email", "operator@example.test", env={"MEZMO_APP_URL": staging})
        self.assertEqual(code, 0, err)
        command = self.wired[0][0]
        self.assertEqual(command[command.index("--api-url") + 1], "https://api.staging.example.test")
        self.assertIn("--no-mcp", command)
        self.assertNotIn("mezmo.com", " ".join(command) + json.dumps(result))

    def test_a_loopback_app_is_its_own_api(self) -> None:
        code, result, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 0, err)
        command = self.wired[0][0]
        self.assertEqual(command[command.index("--api-url") + 1], self.origin)
        self.assertNotIn("mezmo.com", " ".join(command))

    def test_urls_from_two_environments_or_none_derivable_stop_before_any_call(self) -> None:
        for env in ({"MEZMO_APP_URL": "https://app.staging.example.test",
                     "MEZMO_GOVERNANCE_URL": "https://api.mezmo.com/governance/workflow/authorize"},
                    {"MEZMO_APP_URL": "https://app.staging.example.test",
                     "MEZMO_LEDGER_URL": "https://api.other.example.test/v1/audit/events"},
                    {"MEZMO_APP_URL": "https://app.staging.example.test", "MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"},
                    {"MEZMO_MCP_URL": "https://mcp.staging.example.test/mcp"},
                    {"MEZMO_APP_URL": self.origin, "MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"},
                    {"MEZMO_APP_URL": "https://portal.staging.example.test"}):
            with self.subTest(env=env):
                code, stop, _ = self.signup("--email", "operator@example.test", env=env)
                self.assertEqual(code, 1)
                self.assertEqual(self.prompt.asked, [])
        self.assertEqual(self.app.calls, [])

    def test_a_url_the_agent_reads_from_settings_must_be_of_the_same_environment(self) -> None:
        # Unset in the terminal, set in a settings file: after the reload the hooks and MCP read it,
        # so the key made here would go to that other environment.
        staging = "https://api.staging.example.test"
        real = signup.Session
        cases = [("MEZMO_LEDGER_URL", staging + "/v1/audit/events"),
                 ("MEZMO_GOVERNANCE_URL", staging + "/governance/workflow/authorize"),
                 ("MEZMO_MCP_URL", "https://mcp.staging.example.test/mcp"),
                 ("CLAUDE_PLUGIN_OPTION_API_URL", staging),
                 ("CLAUDE_PLUGIN_OPTION_MCP_URL", "https://mcp.staging.example.test/mcp")]
        for scope in ("managed-settings.json", "settings.json", "settings.local.json"):
            for name, value in cases:
                with self.subTest(scope=scope, name=name):
                    self.settings_files.clear()
                    self.app.calls.clear()
                    self.app.users.clear()
                    self.app.objects[NEW_ACCT] = {"svc": [], "agent": []}
                    self.prompt.asked.clear()
                    path = self.settings({name: value, "OTHER": "x"}, scope)
                    with mock.patch.object(signup, "Session", lambda app: real(self.origin)):
                        code, stop, _ = self.signup("--email", "operator@example.test", env={})
                    self.assertEqual(code, 1)
                    self.assertIn(name, stop["failed"])
                    self.assertIn(str(path), stop["failed"])
                    self.assertEqual((self.prompt.asked, self.app.calls, self.wired), ([], [], []))

    def test_settings_of_the_same_environment_or_none_go_through(self) -> None:
        self.settings({"MEZMO_LEDGER_URL": self.origin + "/v1/audit/events", "MEZMO_MCP_URL": "",
                       "MEZMO_GOVERNANCE_URL": self.origin + "/governance/workflow/authorize"})
        self.settings({"OTHER": "x"})
        self.settings([])  # an env that is not an object: Claude Code reads no URL from it
        code, _, err = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 0, err)

    def test_an_mcp_url_of_off_turns_mcp_off_and_never_stops(self) -> None:
        # sd:12823: "off", any case, is how the plugin's MCP server is turned off, not a URL of another
        # environment: in a settings file or the shell it lets signup go on, and the wiring keeps MCP off.
        for where in ("settings", "shell"):
            for value in ("off", " OFF "):
                with self.subTest(where=where, value=value):
                    self.settings_files.clear()
                    self.wired.clear()
                    if where == "settings":
                        self.settings({"MEZMO_MCP_URL": value, "CLAUDE_PLUGIN_OPTION_MCP_URL": value})
                    env = {**self.env, "MEZMO_MCP_URL": value} if where == "shell" else self.env
                    code, _, err = self.signup("--email", f"{where}{len(value)}@example.test", env=env)
                    self.assertEqual(code, 0, err)
                    command = self.wired[0][0]
                    self.assertIn("--no-mcp", command)
                    self.assertNotIn("--mcp-url", command)
        # On production, where configure would otherwise save production's MCP URL.
        self.settings_files.clear()
        self.wired.clear()
        real = signup.Session
        with mock.patch.object(signup, "Session", lambda app: real(self.origin)):
            code, _, err = self.signup("--email", "prod@example.test", env={"MEZMO_MCP_URL": "off"})
        self.assertEqual(code, 0, err)
        command = self.wired[0][0]
        self.assertEqual(command[command.index("--api-url") + 1], "https://api.mezmo.com")
        self.assertIn("--no-mcp", command)

    def test_a_settings_file_it_cannot_read_stops(self) -> None:
        path = self.settings("{not json", "settings.json")
        code, stop, _ = self.signup("--email", "operator@example.test")
        self.assertEqual(code, 1)
        self.assertIn(str(path), stop["failed"])
        self.assertEqual(self.app.calls, [])

    def test_the_settings_files_are_those_claude_code_reads(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        managed, config, project = root / "managed", root / "config", root / "project"
        for f in (managed / "managed-settings.json", managed / "managed-settings.d" / "10-mezmo.json",
                  config / "settings.json", project / ".claude" / "settings.json",
                  project / ".claude" / "settings.local.json"):
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("{}")
        self.assertIsNotNone(self.real_files)
        with mock.patch.object(signup, "managed_settings_dir", lambda: managed), \
                mock.patch.object(signup.Path, "cwd", lambda: project):
            found = self.real_files({"CLAUDE_CONFIG_DIR": str(config)})
        self.assertEqual(found, [managed / "managed-settings.json", managed / "managed-settings.d" / "10-mezmo.json",
                                 config / "settings.json", project / ".claude" / "settings.json",
                                 project / ".claude" / "settings.local.json"])

    def test_production_wires_its_api_and_a_set_mcp_url(self) -> None:
        # An older install may still hold a non-production governance_url; configure takes it unless
        # --api-url names the API. A set MEZMO_MCP_URL of production goes through too.
        env = {"MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"}
        real = signup.Session
        with mock.patch.object(signup, "Session", lambda app: real(self.origin)):
            code, result, err = self.signup("--email", "operator@example.test", env=env)
        self.assertEqual(code, 0, err)
        self.assertEqual(result["api"], "https://api.mezmo.com")
        command = self.wired[0][0]
        self.assertEqual(command[command.index("--api-url") + 1], "https://api.mezmo.com")
        self.assertEqual(command[command.index("--mcp-url") + 1], "https://mcp.mezmo.com/mcp")
        self.assertNotIn("--no-mcp", command)


class OddReplyTests(SignupCase):
    """A reply the stand-in shapes badly is still a stop: one JSON object, never a traceback."""

    def test_a_malformed_url_in_a_redirect_or_a_next_link_is_a_stop(self) -> None:
        bad = "http://[::1/v3?after=1"
        for where in (("GET", "/account/signin"), ("POST", "/auth/localsignin/account")):
            with self.subTest(where=where):
                self.app.locations = {where: bad}
                code, stop, _ = self.signup("--email", "operator@example.test")
                self.assertEqual((code, stop["ok"]), (1, False))
        self.app.locations = {}
        self.app.users["operator+run1@example.test"] = (PASSWORD, OLD_ACCT)
        self.app.next_link = bad
        for more in (("--keep-account",),):
            with self.subTest(teardown=more):
                code, stop, _ = self.signup("--email", "operator@example.test", "--test-run", "run1",
                                            "--teardown", OLD_ACCT, *more)
                self.assertEqual((code, stop["ok"]), (1, False))
                self.assertIn("list service accounts", stop["failed"])
                self.assertNotIn("DELETE", [m for m, _, _, _ in self.app.calls])

    def test_a_reply_body_cut_short_is_a_stop(self) -> None:
        for status in (200, 500):
            with self.subTest(status=status):
                self.app.short = {("POST", "/ext/account-signup/log-analysis"): status}
                code, stop, _ = self.signup("--email", "operator@example.test")
                self.assertEqual((code, stop["ok"]), (1, False))
                self.assertIn("POST /ext/account-signup/log-analysis", stop["failed"])
                self.assertEqual(stop["nextStep"], again("--email", EMAIL))

    def test_a_refused_code_the_reply_echoes_is_never_shown(self) -> None:
        # signup() fails on any trace of CODE in stdout or stderr.
        for status, pad in ((400, 0), (500, 0), (400, 190), (500, 190)):
            with self.subTest(status=status, pad=pad):
                self.app.users.clear()
                self.app.verify_status, self.app.verify_pad = status, pad
                code, stop, err = self.signup("--email", "operator@example.test")
                self.assertEqual((code, stop["ok"]), (1, False))
                # Not even a prefix shows where the line is cut.
                self.assertNotIn(CODE[:5], json.dumps(stop) + err)  # 73510 is no port

    def test_an_exception_from_building_a_request_is_named_by_its_type_only(self) -> None:
        # urllib refuses a control character in a URL or a header with a ValueError that quotes it.
        session = signup.Session(self.origin)
        for path, cookie in (("/account/verify-email/secret-piece\nx", None), ("/v3/x", "secret-piece\nmore")):
            with self.subTest(path=path, cookie=cookie):
                session.cookies = {"sid": cookie} if cookie else {}
                with self.assertRaises(signup.Stop) as caught:
                    session.call("GET", path, shown="/account/verify-email/<code>")
                # http.client raises InvalidURL, an HTTPException, for the URL; a ValueError for the header.
                self.assertRegex(caught.exception.stop.failed, r"\((ValueError|InvalidURL)\)$")
                self.assertNotIn("secret-piece", caught.exception.stop.failed)

    def test_a_malformed_308_location_urllib_leaves_unread_is_a_stop(self) -> None:
        # Python 3.9 and 3.10 urllib follows no 308 itself, so its Location reaches signup unread.
        saved = urllib.request.HTTPRedirectHandler.__dict__.get("http_error_308")
        if saved is not None:  # Python 3.11+ follows a 308; take that away to act as 3.9 does
            del urllib.request.HTTPRedirectHandler.http_error_308
            self.addCleanup(setattr, urllib.request.HTTPRedirectHandler, "http_error_308", saved)
        for where in (("GET", "/account/signin"), ("POST", "/auth/localsignin/account")):
            with self.subTest(where=where):
                self.app.locations = {where: (308, "http://[::1/x")}
                code, stop, _ = self.signup("--email", "operator@example.test")
                self.assertEqual((code, stop["ok"]), (1, False))
                self.assertIn("sign in", stop["failed"])


URL_CANARY = "url-canary-5d2e8b"


class SecretTests(SignupCase):
    """No secret reaches the screen or the JSON: not one in a URL, not one a reply echoes, not one cut short."""

    def test_a_url_with_credentials_or_a_query_is_never_echoed(self) -> None:
        bad = f"https://user:{URL_CANARY}@app.example.test"
        for env in ({"MEZMO_APP_URL": bad}, {"MEZMO_GOVERNANCE_URL": bad + "/governance/workflow/authorize"},
                    {"MEZMO_LEDGER_URL": bad + "/v1/audit/events"},
                    {"MEZMO_APP_URL": self.origin, "MEZMO_MCP_URL": bad + "/mcp"},
                    {"MEZMO_APP_URL": f"https://app.example.test/x?token={URL_CANARY}"},
                    {"MEZMO_APP_URL": f"http://app.example.test/?token={URL_CANARY}"}):
            with self.subTest(env=env):
                code, stop, err = self.signup("--email", "operator@example.test", env=env)
                self.assertEqual(code, 1)
                self.assertNotIn(URL_CANARY, json.dumps(stop) + err)
                self.assertNotIn(URL_CANARY[:6], json.dumps(stop) + err)

    def test_a_same_environment_mcp_url_with_a_secret_stops_before_any_write(self) -> None:
        # The MCP URL is copied whole into the wiring command, which signup prints before wiring, names
        # after a failure, and returns for a test run that keeps the key: a credential in it would leak.
        base = {"MEZMO_APP_URL": "https://app.example.test"}
        real = signup.Session
        for mcp in (f"https://mcp.example.test/mcp?token={URL_CANARY}",
                    f"https://mcp.example.test/mcp?x=1&token={URL_CANARY}",
                    f"https://mcp.example.test/mcp#{URL_CANARY}",
                    f"https://user:{URL_CANARY}@mcp.example.test/mcp"):
            for args in ((), ("--test-run", "run1")):
                with self.subTest(mcp=mcp, args=args):
                    self.wired = []
                    with mock.patch.object(signup, "Session", lambda app: real(self.origin)):
                        code, stop, err = self.signup("--email", "operator@example.test", *args,
                                                      env={**base, "MEZMO_MCP_URL": mcp})
                    self.assertEqual(code, 1, err)
                    self.assertIn("MEZMO_MCP_URL", stop["failed"])
                    self.assertEqual(self.wired, [])
                    self.assertEqual(self.prompt.asked, [])
                    for line in (json.dumps(stop) + "\n" + err).splitlines():
                        self.assertNotIn(URL_CANARY[:6], line)
        self.assertEqual(self.app.calls, [])

    def test_an_api_url_query_never_reaches_a_printed_command(self) -> None:
        # The API and ledger URLs reach the wiring command only as their origin.
        real = signup.Session
        for name, path in (("MEZMO_GOVERNANCE_URL", "/governance/workflow/authorize"),
                           ("MEZMO_LEDGER_URL", "/v1/audit/events")):
            with self.subTest(name=name):
                self.wired = []
                env = {"MEZMO_APP_URL": "https://app.example.test",
                       name: f"https://api.example.test{path}?token={URL_CANARY}"}
                with mock.patch.object(signup, "Session", lambda app: real(self.origin)):
                    code, result, err = self.signup("--email", "operator@example.test", env=env)
                shown = json.dumps(result) + err + " ".join(part for wired in self.wired for part in wired[0])
                self.assertNotIn(URL_CANARY[:6], shown)

    def test_a_reply_that_echoes_the_password_at_the_cut_shows_none_of_it(self) -> None:
        for pad in (190, 195, 199, 300 - len("sign up operator@example.test: HTTP 500: ") - 3):
            with self.subTest(pad=pad):
                self.app.signup_reply = (500, {"error": "x" * pad + PASSWORD})
                code, stop, err = self.signup("--email", "operator@example.test")
                self.assertEqual(code, 1)
                self.assertNotIn(PASSWORD[:5], json.dumps(stop) + err)

    def test_a_reply_that_quotes_the_request_body_shows_no_encoded_password(self) -> None:
        # A 500 that quotes the JSON or form it was sent shows the password escaped: a quote, a backslash,
        # a space and a non-ASCII letter each change its form, and no form may reach the screen or JSON.
        password = 'pw"c\\an ary-\u00e9 7f'
        self.prompt.answers.update({"Password for": password, "Again": password})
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

    def test_the_wiring_child_output_is_masked_before_it_reaches_the_terminal(self) -> None:
        out = signup.Output()
        out.keep(KEY)
        err = io.StringIO()
        script = f"import sys; print('mcp said Bearer {KEY}'); print('{KEY[:-3]}' + '{KEY[-3:]}', file=sys.stderr)"
        with contextlib.redirect_stderr(err):
            code = signup.run_wire([sys.executable, "-c", script])
        self.assertEqual(code, 0)
        self.assertIn("mcp said Bearer ***", err.getvalue())
        self.assertNotIn(KEY, err.getvalue())


EMAIL = "operator@example.test"


def again(*words: str) -> str:
    """signup again with WORDS, the options as the person gave them."""
    return " ".join([signup.AGAIN, *words])


class RetryTests(SignupCase):
    """Every retry signup prints keeps the options given: a test run's retry is never a real sign-up."""

    def test_every_retry_with_no_change_is_the_command_as_given(self) -> None:
        given = [
            ("--email", EMAIL, "--test-run", "run1", "--replace-key"),
            ("--email", EMAIL, "--account", OLD_ACCT),
            ("--email", EMAIL, "--account", OLD_ACCT, "--test-run", "run1"),
            ("--email", EMAIL, "--test-run", "run1", "--teardown", OLD_ACCT, "--keep-account", "--key-restored"),
        ]
        # The bare retry, and Ctrl-C: each stop with no change of its own names the command as given.
        for cause in (signup.Stop("x", "y", "you", signup.AGAIN), KeyboardInterrupt()):
            for words in given:
                with self.subTest(cause=type(cause).__name__, words=words), \
                        mock.patch.object(signup, "resolve_env", side_effect=cause):
                    code, stop, _ = self.signup(*words)
                    self.assertNotEqual(code, 0)
                    self.assertEqual(stop["nextStep"], again(*words))

    def test_a_test_run_retry_keeps_the_run(self) -> None:
        self.prompt.answers["6-digit"] = "000000"
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1")
        self.assertEqual(code, 1)
        self.assertIn("no valid code in 3 tries", stop["failed"])
        self.assertEqual(stop["nextStep"], again("--email", EMAIL, "--test-run", "run1"))

    def test_a_retry_that_names_the_account_keeps_the_other_options(self) -> None:
        self.app.activate_status = 500
        code, stop, _ = self.signup("--email", EMAIL, "--test-run", "run1", "--replace-key")
        self.assertEqual(code, 1)
        self.assertEqual(stop["nextStep"],
                         again("--email", EMAIL, "--account", NEW_ACCT, "--test-run", "run1", "--replace-key"))

    def test_a_lost_key_file_keeps_the_test_run_and_says_to_rename_it(self) -> None:
        out = signup.Output()
        out.args = signup.parser().parse_args(["--email", EMAIL, "--test-run", "run1", "--replace-key"])
        out.tested = True
        made = signup.Made(NEW_ACCT, "s" * 24, "a" * 24, Path(tempfile.mkdtemp()) / "key")
        self.addCleanup(shutil.rmtree, made.key_file.parent)
        with self.assertRaises(signup.Stop) as caught:
            signup.wire(made, "http://127.0.0.1:9", None, lambda _: 1, out)
        self.assertIn(f"if the file is gone, {again('--email', EMAIL, '--test-run', 'run1', '--replace-key')} adds a "
                      "new key, with a new name in place of --test-run run1", caught.exception.stop.need)

    def test_no_retry_is_composed_from_the_bare_command(self) -> None:
        # A site that adds words to AGAIN drops the rest of the options: the retry is built from the args.
        source = Path(signup.__file__).read_text()
        self.assertEqual(re.findall(r"\{AGAIN\}(?! --help\b).{0,40}", source), [])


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
        s.opener = mock.Mock(open=mock.Mock(return_value=self.reply(200, b"{}", [("Set-Cookie", f"sid={cookie}; Path=/")])))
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


class RunRecordTests(unittest.TestCase):
    def test_only_this_runs_whole_note_is_its_record(self) -> None:
        # Teardown deletes only what run_record selects: text around the note, or another run's note, is none.
        note = signup.agent_note("run1", False, None, "svc000001")
        self.assertEqual(signup.run_record("run1", note), signup.Record(False, None, "svc000001"))
        for near in (note + " ", " " + note, note + " (edited)", "x" + note,
                     signup.agent_note("run10", False, None, "svc000001"),
                     signup.agent_note("run", False, None, "svc000001"),
                     signup.agent_note("RUN1", False, None, "svc000001")):
            with self.subTest(near=near):
                self.assertIsNone(signup.run_record("run1", near))


class SavedKeyStateTests(unittest.TestCase):
    def test_a_status_without_its_switch_field_is_unknown(self) -> None:
        # status --json always sends switched_off: a report without it, or with another shape, shows nothing,
        # and teardown deletes the run's service account only on a plain False.
        for report, want in (({"configured": False}, None), ({"configured": False, "switched_off": None}, None),
                             ({"configured": False, "switched_off": 0}, None),
                             ({"configured": False, "switched_off": False}, False),
                             ({"configured": False, "switched_off": True}, True)):
            with self.subTest(report=report):
                done = subprocess.CompletedProcess([], 0, json.dumps(report), "")
                with mock.patch.object(signup.subprocess, "run", return_value=done):
                    self.assertIs(signup.saved_key_state(), want)


class CommandTests(unittest.TestCase):
    def test_the_launcher_runs_signup_and_a_stop_is_one_json_object(self) -> None:
        with tempfile.TemporaryDirectory() as home:
            result = subprocess.run(
                [str(TOOLS.parent / "mezmo-governance"), "signup", "--json", "--email", "operator@example.test"],
                env={"PATH": os.environ["PATH"], "HOME": home, "MEZMO_APP_URL": "http://app.example.test"},
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        stop = json.loads(result.stdout)
        self.assertEqual((stop["ok"], stop["command"]), (False, "signup"))
        self.assertIn("MEZMO_APP_URL", stop["userMessage"])

    def test_a_bad_option_with_json_is_one_json_object(self) -> None:
        # A flag out of place stops before anything is asked, as --keep-account without --teardown does.
        for args in (["--json", "--test-run", "r1", "--key-restored"],
                     ["--json", "--test-run", "r1", "--teardown", "0123456789", "--replace-key"]):
            with self.subTest(args=args):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = signup.main(args, environ={}, prompt=Prompt({}))
                stop = json.loads(out.getvalue())
                self.assertEqual((code, stop["nextStep"]), (1, signup.LAUNCHER + " signup --help"))
                self.assertIn(args[-1] + " goes with", stop["failed"])
        for args in (["--json", "--frobnicate"], ["--json", "--email"], ["--email", "a@example.test", "--json", "extra"]):
            with self.subTest(args=args):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    try:
                        code = signup.main(args, environ={}, prompt=Prompt({}))
                    except SystemExit as exit_:
                        code = exit_.code
                self.assertEqual(code, 2, err.getvalue())
                stop = json.loads(out.getvalue())
                self.assertEqual((stop["ok"], stop["command"], stop["nextStep"]),
                                 (False, "signup", signup.LAUNCHER + " signup --help"))
        # Without --json the stop goes to stderr as lines, and stdout stays empty.
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = signup.main(["--frobnicate"], environ={}, prompt=Prompt({}))
            except SystemExit as exit_:
                code = exit_.code
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertIn("--frobnicate", err.getvalue())

    def test_signup_shows_what_leaves_the_machine_before_it_asks_anything(self) -> None:
        err = io.StringIO()
        prompt = Prompt({})
        # No settings file of this machine's: the user's own Claude settings may name another
        # environment, and signup would stop on them before the notice.
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(signup, "agent_settings_files", lambda environ: []):
            signup.main([], environ={"MEZMO_APP_URL": "https://app.example.test"}, prompt=prompt)
        self.assertIn("what leaves this machine and why", err.getvalue())
        self.assertEqual(prompt.asked, ["Your email address for Mezmo: "])


if __name__ == "__main__":
    unittest.main()
