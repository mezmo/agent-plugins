"""What only a person may do: turn governance or the ledger off, and move a directory or the user default away from
an environment or account governance checks. Claude runs mezmo_setup.py with no terminal, so these run it that way."""

import itertools
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import mezmo_env  # noqa: E402, I001 (adds scripts/ to the path)
import mezmo_common as mc  # noqa: E402
import mezmo_settings as ms  # noqa: E402
import mezmo_setup as setup  # noqa: E402
from test_mezmo_setup import DEV, FakeApi, ReviewFixTests, SetupTestCase, Stdin, token  # noqa: E402

PROD, DEV_HOST = "api.mezmo.com", "api.use.dev.mezmo.it"
INT = "https://mcp.use.int.logdna.net/mcp"
ACCOUNT = "a1"  # the account FakeApi gives a token


class ProtectionTestCase(SetupTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.user = self.home / ".claude" / "settings.json"
        self.local = self.cwd / ".claude" / "settings.local.json"
        ms.write_config({"ledger": True, "governance": {PROD: True}, "key_store": ms.KEY_FILE})
        mezmo_env.save_key(str(self.home), ms.PAT, token("prod"), PROD)
        stdin = patch.object(sys, "stdin", Stdin(False))
        stdin.start()
        self.addCleanup(stdin.stop)

    def settings(self, path: pathlib.Path, url=None, account=None) -> None:  # type: ignore[no-untyped-def]
        path.parent.mkdir(parents=True, exist_ok=True)
        env = {name: value for name, value in ((ms.MCP_URL_ENV, url), (ms.ACCOUNT_ENV, account)) if value is not None}
        path.write_text(json.dumps({"env": env}))

    def state(self) -> dict:
        """Every file setup may write, by path."""
        roots = (self.home / ".mezmo", self.home / ".claude", self.cwd)
        return {str(path): path.read_bytes() for root in roots for path in sorted(root.rglob("*")) if path.is_file()}

    def api(self) -> FakeApi:
        return FakeApi(post_authorize=(200, {"approved": True}))

    def save(self, *argv: str, send=None):  # type: ignore[no-untyped-def]
        with patch.object(setup.mc, "read_clipboard", return_value=token("pasted")):
            return self.run_setup("save-key", "--kind", "pat", "--from-clipboard", *argv, send=send or self.api())


class OffTests(ProtectionTestCase):
    def test_set_takes_on_only_and_changes_nothing_for_off(self) -> None:
        before = self.state()
        for argv in (("--governance", "off"), ("--ledger", "off"), ("--governance", "on", "--ledger", "off"),
                     ("--governance=off",), ("--ledger", "on", "--governance", "off"), ("--gov", "off"),
                     ("--led", "off")):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as stopped:
                self.run_setup("set", *argv)
            self.assertEqual(stopped.exception.code, 2)
            self.assertEqual(self.state(), before)

    def test_off_turns_governance_off_for_this_environment_by_default_and_the_ledger_when_named(self) -> None:
        ms.write_config({**ms.read_config(), "governance": {PROD: True, DEV_HOST: True}})
        code, out, err = self.run_setup("off")
        self.assertEqual(code, 0, err)
        self.assertIn(f"governance off for {PROD}", out)
        self.assertEqual(ms.read_config()["governance"], {PROD: False, DEV_HOST: True})
        self.assertTrue(ms.read_config()["ledger"])
        self.assertEqual(self.run_setup("off", "governance", "--mcp-url", DEV)[0], 0)
        self.assertEqual(ms.read_config()["governance"], {PROD: False, DEV_HOST: False})
        code, out, err = self.run_setup("off", "ledger")
        self.assertEqual(code, 0, err)
        self.assertIn("ledger off", out)
        self.assertFalse(ms.read_config()["ledger"])

    def test_claude_cannot_empty_the_list_of_tools_whose_output_the_ledger_keeps(self) -> None:
        # The setup skill pre-approves set, and Claude runs it with no terminal: an empty list would stop the ledger
        # keeping any tool's output with no person asked.
        before = self.state()
        code, out, err = self.run_setup("set", "--keep-output-for", "")
        self.assertEqual(code, setup.NEEDS_TERMINAL, out + err)
        self.assertIn("Nothing was changed", out)
        self.assertEqual(self.state(), before)
        self.assertEqual(ms.keep_output_for(), ms.DEFAULT_KEEP_OUTPUT_FOR)

    def test_set_keeps_output_for_more_tools_never_fewer_without_a_person(self) -> None:
        # set is pre-approved: a list that keeps less tool output than now is a person's to choose (Darin, #122).
        ms.write_config({**ms.read_config(), "keep_output_for": ["mezmo", "Bash"]})
        before = self.state()
        # A tool's name matches as it is typed ("bash" never keeps Bash's output); only Mezmo's takes any case.
        # A pattern in place of a saved name is refused too: the ledger matches a server's name exactly, so
        # "mezm?" passes no Mezmo call's output; a person may still widen to a pattern.
        for text in ("", "mezmo", "Bash", "default", "Read", "mezmo,bash", "mezmo,B?", "mezm?,Bash",
                     "[m]ezmo,Bash", "*mezmo,Bash", "MEZMO,B*,Read", "*"):
            with self.subTest(text=text):
                code, out, err = self.run_setup("set", "--keep-output-for", text)
                self.assertEqual(code, setup.NEEDS_TERMINAL, out + err)
                self.assertIn("Nothing was changed", out)
                self.assertEqual(self.state(), before)
        # The rest of the command is held back too, and said so.
        code, out, err = self.run_setup("set", "--ledger", "on", "--keep-output-for", "")
        self.assertEqual(code, setup.NEEDS_TERMINAL, out + err)
        self.assertIn("run it again without --keep-output-for", out)
        self.assertEqual(self.state(), before)
        for text in ("mezmo,Bash", "mezmo, Bash, Read", "MEZMO,Bash,Read,Grep*"):
            with self.subTest(text=text):
                self.assertEqual(self.run_setup("set", "--keep-output-for", text)[0], 0)
        # At a terminal, the person is asked, and only yes goes on.
        ms.write_config({**ms.read_config(), "keep_output_for": ["mezmo", "Bash"]})
        for typed, saved in (("n\n", ["mezmo", "Bash"]), ("y\n", ["mezmo"])):
            with self.subTest(typed=typed):
                self.run_as_person("set", "--keep-output-for", "mezmo", typed=typed)
                self.assertEqual(ms.read_config()["keep_output_for"], saved)
        # A pattern saved again as it is keeps what it kept.
        ms.write_config({**ms.read_config(), "keep_output_for": ["mcp__x__[ab]"]})
        self.assertEqual(self.run_setup("set", "--keep-output-for", "mcp__x__[ab]")[0], 0)

    def test_off_refuses_an_mcp_url_it_cannot_read_and_changes_nothing(self) -> None:
        # A mistyped URL named no environment: read as none, it turned governance off for every one.
        ms.write_config({**ms.read_config(), "governance": {PROD: True, DEV_HOST: True}})
        before = self.state()
        for url in ("mcp.use.dev.mezmo.it/mcp", "not a url"):
            with self.subTest(url=url):
                code, out, err = self.run_setup("off", "--mcp-url", url)
                self.assertEqual(code, 1, out)
                self.assertIn("Nothing was changed", err)
                self.assertEqual(self.state(), before)

    def test_off_ledger_takes_no_environment_since_the_ledger_has_one_switch(self) -> None:
        before = self.state()
        for argv in (("--mcp-url", DEV), ("--account", "dev")):
            code, _, err = self.run_setup("off", "ledger", *argv)
            self.assertEqual(code, 1)
            self.assertIn("the ledger has one switch", err)
        self.assertEqual(self.state(), before)


class MoveTests(ProtectionTestCase):
    """This directory, and the user default, are on production, where governance is on; dev has it off."""

    def refused(self, *argv: str, run=None):  # type: ignore[no-untyped-def]
        before, send = self.state(), self.api()
        code, out, err = (run or self.run_setup)(*argv, send=send)
        self.assertEqual(code, setup.NEEDS_TERMINAL, out + err)
        self.assertEqual(self.state(), before)
        self.assertNotIn(("POST", "/v3/governance/agent"), send.paths())
        self.assertIn("Nothing was changed", out)
        return out

    def test_url_refuses_to_leave_governance_for_this_directory_and_for_the_user_default(self) -> None:
        for argv in (("--mcp-url", DEV, "--here"), ("--mcp-url", DEV), ("--account", "other", "--here"),
                     ("--account", "other")):
            with self.subTest(argv=argv):
                out = self.refused("url", *argv)
                self.assertIn(f"Mezmo Governance is on for {PROD}", out)

    def test_url_default_refuses_when_it_leads_away_from_governance(self) -> None:
        ms.write_config({**ms.read_config(), "governance": {DEV_HOST: True, PROD: False}})
        self.settings(self.user, DEV)
        self.refused("url", "--default")
        self.user.unlink()
        self.settings(self.local, DEV, "")
        self.refused("url", "--default", "--here")

    def test_a_user_wide_move_is_refused_from_a_directory_that_keeps_its_own_environment(self) -> None:
        # This directory stays on dev either way; every other project would leave production's checks.
        self.settings(self.local, DEV, "")
        out = self.refused("url", "--mcp-url", "https://mcp.use.int.logdna.net/mcp")
        self.assertIn("the default for every project", out)

    def test_a_managed_file_that_decides_leaves_nothing_to_refuse(self) -> None:
        self.settings(self.managed / "managed-settings.json", "https://mcp.mezmo.com/mcp", "")
        self.assertEqual(self.run_setup("url", "--mcp-url", DEV)[0], 0)

    def test_save_key_here_refuses_before_the_key_the_agent_or_the_settings_are_written(self) -> None:
        for argv in (("--mcp-url", DEV, "--here"), ("--here",), ("--here", "--account", "a1")):
            with self.subTest(argv=argv):
                self.refused(*argv, run=self.save)

    def test_a_service_key_saved_here_refuses_too(self) -> None:
        ms.write_config({**ms.read_config(), "governance": {PROD: True}})
        before = self.state()
        with patch.object(setup.mc, "read_clipboard", return_value=token("svc", "sts")):
            code, out, err = self.run_setup("save-key", "--kind", "governance", "--from-clipboard", "--mcp-url", DEV,
                                            "--here", send=FakeApi(**{"/governance/workflow/authorize": (404, {})}))
        self.assertEqual(code, setup.NEEDS_TERMINAL, out + err)
        self.assertEqual(self.state(), before)

    def test_moves_that_weaken_nothing_go_through_with_no_terminal(self) -> None:
        # To an environment governance also checks; from one it doesn't; and a save that moves nothing.
        ms.write_config({**ms.read_config(), "governance": {PROD: True, DEV_HOST: True}})
        self.assertEqual(self.run_setup("url", "--mcp-url", DEV, "--here")[0], 0)
        ms.write_config({**ms.read_config(), "governance": {PROD: False, DEV_HOST: False}})
        self.assertEqual(self.run_setup("url", "--mcp-url", "https://mcp.mezmo.com/mcp", "--here")[0], 0)
        ms.write_config({**ms.read_config(), "governance": {PROD: True}})
        self.assertEqual(self.save("--mcp-url", DEV)[0], 0)

    def commands(self, out: str) -> list:
        """The argv of each mezmo_setup.py command the refusal gives Claude to run, in order."""
        script = pathlib.Path(setup.__file__)
        lines = [line.strip() for line in out.splitlines() if line.strip().startswith("python3 ")]
        return [shlex.split(line)[2:] for line in lines if shlex.split(line)[1] == str(script)]

    def test_the_printed_steps_bring_governance_along_with_no_terminal(self) -> None:
        for start in (("url", "--mcp-url", DEV, "--here"), ("save", "--mcp-url", DEV, "--here"),
                      ("url", "--mcp-url", DEV), ("url", "--account", "a1", "--here")):
            with self.subTest(start=start):
                self.setUp()
                run = self.save if start[0] == "save" else self.run_setup
                out = self.refused(*(start[1:] if start[0] == "save" else start), run=run)
                steps = self.commands(out)
                self.assertEqual([step[0] for step in steps], ["save-key", "set", "url"], out)
                if start == ("url", "--mcp-url", DEV, "--here"):
                    # This directory's own token: never one saved for the whole environment, which every other
                    # project on it with no account of its own would then use.
                    self.assertIn(setup.ACCOUNT_PLACEHOLDER, out)
                    steps = [[ACCOUNT if part == setup.ACCOUNT_PLACEHOLDER else part for part in step]
                             for step in steps]
                governed = setup.used_scope(self.cwd, False).scope
                for step in steps:
                    # Governance stays on for the directory after every step, so an interruption leaves it checked.
                    self.assertTrue(ms.governance_on_for(setup.used_scope(self.cwd, False).scope))
                    with patch.object(setup.mc, "read_clipboard", return_value=token("pasted")):
                        code, step_out, err = self.run_setup(*step, send=self.api())
                    self.assertEqual(code, 0, step_out + err)
                after = setup.used_scope(self.cwd, False).scope
                self.assertNotEqual(after, governed)
                self.assertTrue(ms.governance_on_for(after))
                self.assertTrue(ms.saved_key(ms.PAT, after).value)
                if start == ("url", "--mcp-url", DEV, "--here"):
                    self.assertEqual(after, ms.key_scope(DEV_HOST, ACCOUNT))
                    self.assertFalse(ms.saved_key(ms.PAT, DEV_HOST).value)

    def test_a_key_already_saved_there_is_not_asked_for_again(self) -> None:
        mezmo_env.save_key(str(self.home), ms.PAT, token("dev"), DEV_HOST)
        steps = self.commands(self.refused("url", "--mcp-url", DEV, "--here"))
        self.assertEqual([step[0] for step in steps], ["set", "url"])

    def test_the_persons_own_terminal_is_asked_first_and_only_yes_goes_on(self) -> None:
        line = next(text for text in self.refused("url", "--mcp-url", DEV, "--here").splitlines() if " && " in text)
        argv = shlex.split(line.split(" && ", 1)[1])[2:]
        for typed, moved in (("", False), ("\n", False), ("n\n", False), ("yep\n", False), ("y\n", True)):
            with self.subTest(typed=typed):
                before, stdin = self.state(), Stdin(True)
                stdin.write(typed)
                stdin.seek(0)
                with patch.object(sys, "stdin", stdin):
                    code, out, err = self.run_setup(*argv)
                self.assertIn("[y/N]", out)
                self.assertEqual(code, 0 if moved else 1, err)
                self.assertEqual(self.state() != before, moved)

    def test_a_query_or_fragment_is_never_printed(self) -> None:
        for argv, run in ((("url", "--mcp-url", DEV + "?secret=query-part#fragment-part", "--here"), self.run_setup),
                          (("--mcp-url", DEV + "?secret=query-part#fragment-part", "--here"), self.save)):
            with self.subTest(argv=argv[0]):
                out = self.refused(*argv, run=run)
                self.assertNotIn("query-part", out)
                self.assertNotIn("fragment-part", out)
                self.assertIn("the same MCP URL", out)

    def session(self, url=None, account=None):  # type: ignore[no-untyped-def]
        """This session's environment: the shell's values, or the ones Claude Code put there from a settings file."""
        given = {name: value for name, value in ((ms.MCP_URL_ENV, url), (ms.ACCOUNT_ENV, account)) if value is not None}
        kept = {name: value for name, value in os.environ.items() if name not in (ms.MCP_URL_ENV, ms.ACCOUNT_ENV)}
        return patch.dict(os.environ, {**kept, **given}, clear=True)

    def test_this_projects_environment_is_never_read_as_the_user_default(self) -> None:
        # Claude Code puts the project's MEZMO_ACCOUNT in the environment; the user default names no account.
        self.settings(self.local, DEV, "a1")
        with self.session(DEV, "a1"):
            out = self.refused("url", "--mcp-url", INT)
        self.assertIn(f"Mezmo Governance is on for {PROD} and off", out)
        self.assertIn("the default for every project", out)

    def test_a_value_no_settings_file_names_may_be_left_over_so_it_hides_no_move(self) -> None:
        # From a settings file changed since, or another directory's: a new session may not get it.
        for session, argv in itertools.product(
                ({"account": "a1"}, {"url": DEV}, {"url": DEV, "account": "a1"}),
                (("--mcp-url", INT), ("--mcp-url", INT, "--here"))):
            with self.subTest(session=session, argv=argv), self.session(**session):
                self.assertIn(f"Mezmo Governance is on for {PROD} and off", self.refused("url", *argv))

    def test_a_value_the_project_and_the_shell_both_name_still_counts_for_the_user_default(self) -> None:
        # Claude Code's environment then holds one value for both, so the shell's own is unknown.
        for governed, words in ((f"{PROD}#a1", f"{PROD}, account a1"), (DEV_HOST, DEV_HOST),
                                (f"{DEV_HOST}#a1", f"{DEV_HOST}, account a1")):
            with self.subTest(governed=governed), self.session(DEV, "a1"):
                self.settings(self.local, DEV, "a1")
                ms.write_config({**ms.read_config(), "governance": {governed: True}})
                out = self.refused("url", "--mcp-url", INT)
                self.assertIn(f"Mezmo Governance is on for {words} and off", out)
                self.assertIn("the default for every project", out)

    def losing(self, before: list, after: list) -> bool:
        return any(ms.governance_on_for(old) and not ms.governance_on_for(new) for old, new in zip(before, after))

    def test_a_user_wide_move_is_refused_exactly_when_some_new_session_would_lose_governance(self) -> None:
        # A new session here, or in a project with no settings, from a shell that exports what this session holds, or
        # only part of it. Each project value meets a session with the same one, another one and none.
        elsewhere = self.home / "elsewhere"
        elsewhere.mkdir()

        def scopes(session_url, session_account) -> list:  # type: ignore[no-untyped-def]
            found = []
            for shell in itertools.product({session_url, None}, {session_account, None}):
                with self.session(*shell):
                    found += [setup.used_scope(folder, False).scope for folder in (self.cwd, elsewhere)]
            return found

        counts = {0: 0, setup.NEEDS_TERMINAL: 0}
        for url, account, session_url, session_account, governed in itertools.product(
                (None, DEV), (None, "", "a1"), (None, DEV), (None, "a1"),
                (PROD, f"{PROD}#a1", DEV_HOST, f"{DEV_HOST}#a1")):
            with self.subTest(url=url, account=account, session=(session_url, session_account), governed=governed):
                self.user.unlink(missing_ok=True)
                self.settings(self.local, url, account)
                ms.write_config({**ms.read_config(), "governance": {governed: True}})
                before = scopes(session_url, session_account)
                with self.session(session_url, session_account):
                    code, out, err = self.run_setup("url", "--mcp-url", INT)
                if code:
                    self.settings(self.user, INT)  # what it refused to write
                after = scopes(session_url, session_account)
                self.assertEqual(code, setup.NEEDS_TERMINAL if self.losing(before, after) else 0, out + err)
                counts[code] += 1
        self.assertGreater(min(counts.values()), 0, counts)

    def test_the_steps_end_in_the_move_whatever_this_session_holds(self) -> None:
        for project, session, governed in (
                ((None, None), (None, "a1"), (PROD, f"{PROD}#a1")),
                ((DEV, "a1"), (DEV, "a1"), (f"{PROD}#a1",)),
                ((DEV, "a1"), (DEV, "a1"), (PROD, f"{PROD}#a1", DEV_HOST, f"{DEV_HOST}#a1"))):
            with self.subTest(project=project, governed=governed), self.session(*session), \
                    patch.object(setup.mc, "read_clipboard", return_value=token("pasted")):
                self.user.unlink(missing_ok=True)
                self.settings(self.local, *project)
                ms.write_config({"ledger": True, "governance": dict.fromkeys(governed, True), "key_store": ms.KEY_FILE})
                refusals = 0
                while (result := self.run_setup("url", "--mcp-url", INT, send=self.api()))[0] == setup.NEEDS_TERMINAL:
                    refusals += 1
                    self.assertLessEqual(refusals, 2, result[1])
                    self.assertFalse(self.user.exists())
                    for step in self.commands(result[1])[:-1]:
                        code, out, err = self.run_setup(*step, send=self.api())
                        self.assertEqual(code, 0, out + err)
                self.assertEqual(result[0], 0, result[1] + result[2])
                self.assertGreater(refusals, 0)
                self.assertEqual(json.loads(self.user.read_text())["env"][ms.MCP_URL_ENV], INT)

    def test_the_url_command_printed_again_always_names_its_url(self) -> None:
        # This directory names that URL already: left out, `url` alone stops, and with --account it keeps another URL.
        secret = DEV + "?secret=query-part#fragment-part"
        self.settings(self.local, secret, "")
        for extra in ((), ("--account", "a1")):
            with self.subTest(extra=extra):
                out = self.refused("url", "--mcp-url", secret, *extra)
                self.assertNotIn("query-part", out)
                again = [self.commands(out)[-1],
                         shlex.split(next(line for line in out.splitlines() if " && " in line).split(" && ", 1)[1])[2:]]
                for argv in again:
                    self.assertEqual(argv, ["url", "--mcp-url", "<the same MCP URL>", *extra])

    def test_save_key_here_steps_work_with_a_url_the_settings_files_name(self) -> None:
        # The steps leave a URL with a query out: each then reads it from the same settings file.
        secret = DEV + "?secret=query-part#fragment-part"
        self.settings(self.user, secret)
        ms.write_config({**ms.read_config(), "governance": {DEV_HOST: True}})
        out = self.refused("--here", run=self.save)
        self.assertNotIn("query-part", out)
        for step in self.commands(out):
            with patch.object(setup.mc, "read_clipboard", return_value=token("pasted")):
                code, step_out, err = self.run_setup(*step, send=self.api())
            self.assertEqual(code, 0, step_out + err)
            self.assertNotIn("query-part", step_out + err)
        # This directory is pinned to that URL: a later change to the user default must not move it off its token.
        self.assertEqual(json.loads(self.local.read_text())["env"][ms.MCP_URL_ENV], secret)
        after = setup.used_scope(self.cwd, False)
        self.assertEqual(after.url, secret)
        self.assertIn("#", after.scope)
        self.assertTrue(ms.governance_on_for(after.scope))

    def test_url_writes_the_url_and_the_account_at_once(self) -> None:
        # Stopped between two writes, the directory would be on dev with production's account.
        ms.write_config({**ms.read_config(), "governance": {PROD: False}})
        self.settings(self.local, "https://mcp.mezmo.com/mcp", "acme")
        with patch.object(setup, "_write_settings", wraps=setup._write_settings) as writes:
            self.assertEqual(self.run_setup("url", "--mcp-url", DEV, "--here")[0], 0)
        self.assertEqual(writes.call_count, 1)
        self.assertEqual(json.loads(self.local.read_text())["env"], {ms.MCP_URL_ENV: DEV, ms.ACCOUNT_ENV: ""})


class KeyFileDeletionTests(ProtectionTestCase):
    """delete-key-file and --delete-key-file are pre-approved: they delete only a file create-key-file made."""

    def test_the_settings_and_saved_keys_cannot_be_deleted_as_a_key_file(self) -> None:
        self.settings(self.user, DEV)
        self.user.chmod(0o600)
        targets = (ms.config_path(), self.user, next((self.home / ".mezmo" / "keys").iterdir()))
        before = self.state()
        for path in targets:
            with self.subTest(path=path.name):
                self.assertEqual(mc.key_file_main(["delete-key-file", str(path)]), 1)
                self.run_setup("save-key", "--kind", "pat", "--key-file", str(path), "--delete-key-file",
                               "--mcp-url", DEV, send=FakeApi(**{"/v1/audit/events": (401, {})}))
                self.assertEqual(self.state(), before)

    def test_a_file_create_key_file_made_still_goes(self) -> None:
        path = pathlib.Path(ReviewFixTests.key_file(self, token("pasted")))
        self.assertEqual(mc.key_file_main(["delete-key-file", str(path)]), 0)
        self.assertFalse(path.parent.exists())


class SavedEnvironmentTests(ProtectionTestCase):
    INT_HOST = "api.use.int.logdna.net"

    def listed(self) -> list:
        out = self.run_setup("status")[1]
        lines = out[out.index("Also set up on this machine:"):].splitlines()[1:]
        return [line.strip() for line in lines if re.match(r"\s+https://", line)]

    def test_status_lists_the_environments_and_accounts_saved_here(self) -> None:
        ms.write_config({**ms.read_config(), "governance": {PROD: True, DEV_HOST: False, "*": False,
                                                            f"{self.INT_HOST}#acme": True, "127.0.0.1:8080": True},
                         "accounts": {f"{self.INT_HOST}#acme": {"account": "acme", "company": "Acme Co"}}})
        self.assertEqual(self.listed(), [
            f"{DEV} (governance off)",
            f"{INT}, account acme (governance on; its token is from Acme Co)",
        ])

    def test_an_account_is_listed_only_where_it_selects_the_saved_token(self) -> None:
        # A token saved for the environment alone has an owner too, but --account <owner> names another place.
        ms.write_config({**ms.read_config(),
                         "governance": {PROD: True, DEV_HOST: True, f"{DEV_HOST}#b2": False, self.INT_HOST: False},
                         "accounts": {DEV_HOST: {"account": "a1", "company": "Acme Co"},
                                      f"{DEV_HOST}#b2": {"account": "b2", "company": ""},
                                      self.INT_HOST: {"account": "c3", "company": ""}}})
        saved = {DEV_HOST: token("host"), f"{DEV_HOST}#b2": token("b2"), self.INT_HOST: token("int")}
        for scope, key in saved.items():
            mezmo_env.save_key(str(self.home), ms.PAT, key, scope)
        listed = self.listed()
        self.assertIn(f"{DEV} (governance on; its token is from Acme Co)", listed)
        found = {}
        self.settings(self.local, None, "zz")  # this directory's own account is none of theirs
        for line in listed:
            url, account = re.match(r"(https://[^ ,]+)(?:, account ([^ ]+))? \(", line).groups()
            out = self.run_setup("status", "--mcp-url", url, "--account", account or "")[1]
            scope = setup.current_scope(url, account or "", self.cwd)
            found[scope] = ms.saved_key(ms.PAT, scope).value
            self.assertEqual("governance on" in line, ms.governance_on_for(scope), line)
            self.assertIn(mc.mask(found[scope] or ""), out)
        self.assertEqual(found, saved)

    def test_status_says_nothing_of_others_when_none_is_saved(self) -> None:
        self.assertNotIn("Also set up on this machine", self.run_setup("status")[1])



class PreApprovedTests(ProtectionTestCase):
    """The commands Claude may run with no prompt: every allowed-tools Bash pattern of a skill it can start. None may
    match a command that weakens protection, unless the script itself refuses that command and changes nothing."""

    SKILLS = pathlib.Path(__file__).resolve().parent.parent / "skills"
    PREFIX = 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/'

    def patterns(self, *names: str) -> list:
        found = []
        for path in sorted(self.SKILLS.glob("*/SKILL.md")):
            front = path.read_text(encoding="utf-8").split("---\n", 2)[1]
            if path.parent.name in names or (not names and "disable-model-invocation: true" not in front):
                found += re.findall(r"^  - Bash\((.*)\)$", front, re.MULTILINE)
        return found

    def allows(self, script: str, argv, patterns) -> list:  # type: ignore[no-untyped-def]
        """The patterns that match, `*` standing for any text, and a last " *" for nothing as well."""
        command = f'{self.PREFIX}{script}" ' + " ".join(argv)
        return [pattern for pattern in patterns if re.fullmatch(
            re.sub(r"\\ \.\*$", "(?: .*)?", re.escape(pattern).replace(r"\*", ".*")), command, re.DOTALL)]

    # Nothing setup is pre-approved to run may reach these at all: a person types them, or Claude Code asks.
    NEVER = [("mezmo_setup.py", argv) for argv in (
        ["off"], ["off", "governance"], ["off", "ledger"], ["off", "--mcp-url", DEV], ["off", "governance", "--account", "a"],
        ["remove"], ["remove", "--here"], ["remove", "--mcp-url", DEV], ["first-pipeline", "--apply"],
        ["first-pipeline", "--source", "http", "--apply"], ["first-pipeline", "--apply", "--source", "http"])] + [
        ("claude_code_otel.py", argv) for argv in (
            ["remove"], ["configure", "--from-clipboard", "--force"], ["configure", "--force", "--from-clipboard"],
            ["configure", "--no-logs"], ["managed", "--output", "./mezmo-managed-settings.json"])]

    def test_no_pattern_matches_a_command_only_a_person_may_start(self) -> None:
        patterns = self.patterns()
        self.assertGreater(len(patterns), 10)
        for script, argv in self.NEVER:
            with self.subTest(script=script, argv=argv):
                self.assertEqual(self.allows(script, argv, patterns), [])

    def test_the_matcher_sees_the_commands_setup_does_run(self) -> None:
        # Without this, a matcher that matches nothing would pass the test above.
        patterns = self.patterns("setup")
        for script, argv in (("mezmo_setup.py", ["preflight"]), ("mezmo_setup.py", ["status"]),
                             ("mezmo_setup.py", ["url", "--mcp-url", DEV, "--here"]),
                             ("mezmo_setup.py", ["save-key", "--kind", "pat", "--from-clipboard", "--here"]),
                             ("mezmo_setup.py", ["set", "--governance", "on", "--account", "a1"]),
                             ("mezmo_common.py", ["create-key-file"]), ("claude_code_otel.py", ["status"])):
            with self.subTest(argv=argv):
                self.assertEqual(len(self.allows(script, argv, patterns)), 1)
        self.assertEqual(len(self.allows("mezmo_setup.py", ["off", "ledger"], self.patterns("off"))), 1)

    def test_what_a_pattern_cannot_tell_apart_the_script_refuses(self) -> None:
        # "set *" covers "set --governance off", in any order of options, and argparse takes the last of two values.
        # So the script refuses each, and the same for a move, or a key file that is really the settings.
        patterns = self.patterns("setup")
        config, key = str(self.home / ".mezmo" / "config.json"), str(self.home / ".mezmo" / "keys" / f"{PROD}.pat")
        self.settings(self.user, "https://mcp.mezmo.com/mcp")
        sets = []
        for options in ((["--governance", "off"],), (["--governance=off"],), (["--ledger", "off"],), (["--ledger=off"],),
                        (["--governance", "on"], ["--ledger", "off"]), (["--ledger", "on"], ["--governance", "off"]),
                        (["--governance", "on"], ["--governance", "off"]),
                        (["--governance", "off"], ["--mcp-url", "https://mcp.mezmo.com/mcp"], ["--account", "''"]),
                        (["--ledger", "off"], ["--keep-output-for", "mezmo"], ["--governance", "on"])):
            sets += [["set", *itertools.chain(*order)] for order in itertools.permutations(options)
                     if [["--governance", "off"], ["--governance", "on"]] != list(order)]
        moves = [[verb, *itertools.chain(*order)]
                 for verb, options in (("url", (["--mcp-url", DEV], ["--here"])), ("url", (["--mcp-url", DEV],)),
                                       ("url", (["--account", "other"], ["--here"])),
                                       ("save-key", (["--kind", "pat"], ["--from-clipboard"], ["--here"], ["--mcp-url", DEV])),
                                       ("save-key", (["--kind", "pat"], ["--from-clipboard"], ["--here"])))
                 for order in itertools.permutations(options)]
        files = [["save-key", "--kind", "pat", "--key-file", config, "--delete-key-file"]]
        before = self.state()
        for argv in sets + moves + files:
            with self.subTest(argv=argv):
                self.assertEqual(len(self.allows("mezmo_setup.py", argv, patterns)), 1)
                with patch.object(setup.mc, "read_clipboard", return_value=token("pasted")):
                    try:
                        code = self.run_setup(*[arg.strip("'") for arg in argv], send=self.api())[0]
                    except SystemExit as stopped:
                        code = stopped.code
                self.assertNotEqual(code, 0)
                self.assertEqual(self.state(), before)
        for path in (config, key, str(self.user)):
            with self.subTest(delete=path):
                self.assertEqual(len(self.allows("mezmo_common.py", ["delete-key-file", path], patterns)), 1)
                ran = subprocess.run([sys.executable, mc.__file__, "delete-key-file", path], capture_output=True,
                                     env=mezmo_env.clean_environment(str(self.home)), check=False)
                self.assertEqual(ran.returncode, 1)
                self.assertEqual(self.state(), before)


if __name__ == "__main__":
    unittest.main()
