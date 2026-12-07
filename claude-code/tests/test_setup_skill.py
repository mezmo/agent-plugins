import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "setup" / "SKILL.md"
INVESTIGATE = ROOT / "skills" / "investigate" / "SKILL.md"


class SetupSkillTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = " ".join(SKILL.read_text(encoding="utf-8").split())

    def test_install_is_enough_and_setup_is_optional(self) -> None:
        self.assertIn("Installing the plugin with a token in its options dialog turns on governance, the ledger and "
                      "MCP in that session; this setup isn't needed for them.", self.text)
        self.assertIn("`mcp__plugin_mezmo_mezmo__<tool>`", self.text)
        self.assertNotIn("mcp__mezmo__", self.text)

    def test_the_agent_may_start_setup_but_the_person_says_yes_before_a_save(self) -> None:
        front = SKILL.read_text(encoding="utf-8").split("---")[1]
        self.assertNotIn("disable-model-invocation", front)
        self.assertIn("When you start this setup yourself, without the person typing /mezmo:setup, say so and "
                      "ask the person before you save a key or write any settings.", self.text)

    def test_keeping_governance_needs_nothing_more(self) -> None:
        kept = self.text[self.text.index("#### Already configured"):self.text.index("#### Reuse a saved key")]
        self.assertIn("governance, the ledger and Mezmo MCP already work with it", kept)
        self.assertIn("`mcp_url` option", kept)

    def test_mcp_without_governance_saves_the_key_for_the_plugins_server(self) -> None:
        section = self.text[self.text.index("## 5. Mezmo MCP"):self.text.index("## 6. ")]
        self.assertIn("Run this section only when the user chose MCP without governance.", section)
        self.assertIn("governance_config.py\" configure --mcp-only", section)
        self.assertNotIn("mcp_config.py\" add", section)
        self.assertIn("`--use-saved-key`", section)
        self.assertIn("Run /reload-plugins", section)


class GuidedSetupTests(unittest.TestCase):
    """The setup agent ships in the plugin: it runs with no mws, and uses mws fully only when chosen."""

    def setUp(self) -> None:
        raw = SKILL.read_text(encoding="utf-8")
        self.head = raw[:raw.index("\n---", 4)]
        text = " ".join(raw.split())
        self.guided = text[text.index("## Guided setup"):text.index("## 1. Check prerequisites")]

    def test_it_is_an_argument_and_has_every_phase_but_the_start_prompts_install(self) -> None:
        self.assertIn("guided", self.head.split("argument-hint:")[1].splitlines()[0])
        for phase in ("### G0. Detect", "### G1. Plan and consent", "### G2. Account", "### G3. Wire",
                      "### G4. Prove first value", "### G5. Policy", "### G6. Extras", "### G7. Finish"):
            self.assertIn(phase, self.guided)

    def test_it_says_what_leaves_the_machine_before_anything_changes(self) -> None:
        consent = self.guided[self.guided.index("### G1."):self.guided.index("### G2.")]
        self.assertIn("What leaves your machine", consent)
        self.assertIn("full arguments", consent)
        self.assertIn("one yes", consent)

    def test_sign_up_is_one_plain_terminal_line_from_a_clone(self) -> None:
        account = self.guided[self.guided.index("### G2."):self.guided.index("### G3.")]
        self.assertIn("git clone https://github.com/mezmo/agent-plugins", account)
        self.assertIn("mezmo-governance signup", account)
        self.assertIn("plain terminal", account)
        self.assertIn("skip G2 and G3 only when", account)

    def test_without_mws_nothing_mentions_it_and_the_doctor_says_not_chosen(self) -> None:
        self.assertIn("mws is never a requirement", self.guided)
        self.assertIn("`skip mws: not chosen`", self.guided)
        extras = self.guided[self.guided.index("### G6."):self.guided.index("### G7.")]
        for chosen in ("seed.sh up", "/mezmo:investigate", "doctor --mws", "mock vendor MCP servers"):
            self.assertIn(chosen, extras)
        self.assertIn("never raise it again", extras)

    def test_a_key_kept_only_in_the_plugin_passes_the_doctor_checks_it_names(self) -> None:
        # Sign-up saves the key only in the plugin's options: the doctor's shell lines skip, it cannot
        # probe the key, and before a policy its one FAIL is the switched-off check.
        account = self.guided[self.guided.index("### G2."):self.guided.index("### G3.")]
        finish = self.guided[self.guided.index("### G7."):]
        for section in (account, finish):
            self.assertIn("only in the plugin's options", section)
            self.assertIn("`MEZMO_GOVERNANCE_*` lines say `skip`", section)
            self.assertIn("governance switch is off", section)
        self.assertIn("`Ledger` line", account)
        self.assertIn("`ENOAGENT`", account)

    def test_another_agents_shell_settings_fail_is_no_stop_for_claude_code(self) -> None:
        # With the key only in the plugin's options, the doctor fails shell settings for any other agent whose
        # hooks read them, such as Codex: that line is the other agent's, so it stops neither G2 nor G7.
        account = self.guided[self.guided.index("### G2."):self.guided.index("### G3.")]
        finish = self.guided[self.guided.index("### G7."):]
        for section in (account, finish):
            self.assertIn("a `FAIL` on the `shell settings` line names other agents' hooks, not Claude Code's", section)
            self.assertIn("each named agent needs its own setup", section)

    def test_a_registered_shell_key_whose_agent_needs_only_a_policy_gets_no_second_sign_up(self) -> None:
        # doctor --probe answers such a key's test call FAIL Mezmo agent with EPOLICYUNASSIGNED: the
        # key works and its agent exists, so G2 must not send it to sign-up, which would make another.
        account = self.guided[self.guided.index("### G2."):self.guided.index("### G3.")]
        self.assertIn("its one `FAIL` is the `Mezmo agent` line saying `EPOLICYUNASSIGNED`", account)
        self.assertIn("needs only a policy, never a second sign-up", account)
        self.assertIn("go to G5 first", account)
        self.assertNotIn("must print no `FAIL`. An agent with no policy yet passes", account)

    def test_with_mcp_off_the_proof_skips_mcp_and_names_what_stands_in(self) -> None:
        # Sign-up with MEZMO_APP_URL alone wires --no-mcp: the MCP tools do not exist then.
        prove = self.guided[self.guided.index("### G4."):self.guided.index("### G5.")]
        policy = self.guided[self.guided.index("### G5."):self.guided.index("### G6.")]
        self.assertIn("When MCP is off", prove)
        self.assertIn("skip the MCP call", prove)
        self.assertIn("the last send alone is the proof", prove)
        self.assertNotIn("a `ledger.last_send` with `status` 202 after the noted time", policy)

    NOTED = "2026-12-05T10:00:00"

    def status_report(self, states: dict, sid: object) -> dict:
        """What status --json reports for these sessions' state files, called from session `sid`."""
        import contextlib
        import io
        import json
        import os
        import sys
        import tempfile
        from unittest.mock import patch
        sys.path.insert(0, str(ROOT / "scripts"))
        import governance_config as gc
        from test_governance_config import FakeClaude, FakeHttp
        with tempfile.TemporaryDirectory() as tmp:
            sessions = Path(tmp) / "sessions"
            for age, (name, (last_send, last)) in enumerate(states.items()):
                fields = {"ledger_last_send": last_send, **({"last": last} if last is not None else {})}
                # Written by the hooks' own path, so the lookup must match the name they write.
                with patch.dict(os.environ, {"MEZMO_GOVERNANCE_STATE_DIR": str(sessions)}):
                    gc.gh.update_session_state({"session_id": name}, lambda s: s.update(fields))
                    path = gc.gh.session_state_path(name)
                stamp = 2_000_000_000 + age * 60  # Later entries are newer files.
                os.utime(path, (stamp, stamp))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                gc.main(["--settings-file", str(Path(tmp) / "settings.json"), "status", "--json",
                         "--state-dir", str(sessions)],
                        environ={} if sid is None else {"CLAUDE_CODE_SESSION_ID": sid}, send=FakeHttp(),
                        claude=FakeClaude(key_set=True, enabled=True), managed_files=[])
        return json.loads(out.getvalue())

    def g4_passes(self, report: dict) -> bool:
        """G4's rule, by the fields it names: this session's own ledger send, 202, after the noted time."""
        sent = report["ledger"].get("this_session_last_send") or {}
        return (report["this_session"] is not None and sent.get("status") == 202
                and str(sent.get("ts", "")) > self.NOTED)

    def g5_passes(self, report: dict) -> bool:
        """G5's rule, by the fields it names: this session's own Governance answer, allowed, after the noted time."""
        result = report.get("this_session_last_result") or {}
        return (report["configured"] is True and report["this_session"] is not None
                and result.get("outcome") == "allowed" and str(result.get("ts", "")) > self.NOTED)

    def test_g5_proves_governance_itself_and_a_ledger_send_alone_fails(self) -> None:
        # Sign-up saves governance_enabled=false, and a live session that still holds it skips
        # Governance while the ledger still answers 202: only a Governance answer proves G5.
        policy = self.guided[self.guided.index("### G5."):self.guided.index("### G6.")]
        self.assertIn("governance_config.py\" status --json", policy)
        self.assertIn("Before the reload, `configured` must be true", policy)
        self.assertIn("After the reload, `configured` must be true again, and"
                      " `this_session_last_result.outcome` must be `allowed` with its `ts` after the noted time",
                      policy)
        self.assertIn("A `ledger.this_session_last_send` alone never passes G5", policy)
        sent = {"ts": "2026-12-05T10:05:00+00:00", "status": 202, "events": 1}
        allowed = {"ts": "2026-12-05T10:05:00+00:00", "tool": "claude_code/Bash", "outcome": "allowed"}
        for last in (None, {**allowed, "ts": "2026-12-05T09:00:00+00:00"}, {**allowed, "outcome": "denied"}):
            self.assertFalse(self.g5_passes(self.status_report({"s-1": (sent, last)}, "s-1")))
        self.assertTrue(self.g5_passes(self.status_report({"s-1": (sent, allowed)}, "s-1")))

    def test_g4_and_g5_pass_only_on_this_sessions_own_state(self) -> None:
        # The person runs several Claude Code sessions at once. Another, newer session holds a 202
        # and an allowed result while this session's hooks wrote nothing: G4 and G5 must stop.
        prove = self.guided[self.guided.index("### G4."):self.guided.index("### G5.")]
        policy = self.guided[self.guided.index("### G5."):self.guided.index("### G6.")]
        for section in (prove, policy):
            self.assertIn("never `ledger.last_send` or `last_result`", section)
            self.assertIn("A null `this_session` is a stop", section)
        self.assertIn("A null `ledger.this_session_last_send` is a stop", prove)
        self.assertIn("A null `this_session_last_result` is a stop", policy)
        sent = {"ts": "2026-12-05T10:05:00+00:00", "status": 202, "events": 1}
        allowed = {"ts": "2026-12-05T10:05:00+00:00", "tool": "claude_code/Bash", "outcome": "allowed"}
        other = {"other:1": (sent, allowed)}
        for sid in ("this:1", None):
            report = self.status_report(other, sid)
            self.assertEqual(report["ledger"]["last_send"]["status"], 202)
            self.assertFalse(self.g4_passes(report))
            self.assertFalse(self.g5_passes(report))
        # This session's own send and answer pass, even with the other session's file newer.
        own = {"this:1": (sent, allowed), **other}
        report = self.status_report(own, "this:1")
        self.assertTrue(self.g4_passes(report))
        self.assertTrue(self.g5_passes(report))

    def test_g4_and_g5_claim_live_hooks_not_the_marker_call(self) -> None:
        # Status's own Bash call is hooked too and refreshes the records G4 and G5 read, so a pass
        # proves the hooks are live in this session, not that the marker call itself passed.
        prove = self.guided[self.guided.index("### G4."):self.guided.index("### G5.")]
        policy = self.guided[self.guided.index("### G5."):self.guided.index("### G6.")]
        self.assertNotIn("the ledger hook sent this session's marker call", prove)
        self.assertNotIn("the Governance hook asked Mezmo for this session's call", policy)
        self.assertIn("the ledger hook is live in this session and the Mezmo ledger takes its sends", prove)
        self.assertIn("the Governance hook is live in this session and Mezmo allowed its call", policy)
        for section in (prove, policy):
            self.assertIn("The status command's own call is hooked too and refreshes this record", section)
            self.assertIn("not that the marker call itself", section)

    def g3_passes(self, report: dict, api: str) -> bool:
        """G3's rule, by the fields it names: the key from the plugin options, on sign-up's API URL."""
        return report.get("source") == "plugin options" and report.get("url") == api + "/governance/workflow/authorize"

    def test_g3_passes_on_what_sign_up_saved_with_governance_off(self) -> None:
        # Sign-up saves the key with --governance-off: status must still name the saved options as the
        # key's source and sign-up's API URL, or every fresh guided setup stops at G3.
        import contextlib
        import io
        import json
        import shutil
        import sys
        import tempfile
        sys.path.insert(0, str(ROOT / "scripts"))
        sys.path.insert(0, str(ROOT.parent / "tools"))
        import governance_config as gc
        import signup
        from test_governance_config import FakeClaude, FakeHttp
        wire = self.guided[self.guided.index("### G3."):self.guided.index("### G4.")]
        self.assertIn("`source` must be `plugin options`", wire)
        self.assertIn("`url` must be the API URL sign-up used followed by `/governance/workflow/authorize`", wire)
        self.assertIn("`configured` stays false and `switched_off` true", wire)
        api, other = "https://api.example.test", "sts_" + "envkeydummy0000000000"
        for environ, passes in (({}, True), ({"MEZMO_GOVERNANCE_ACCESS_KEY": other}, False)):
            with self.subTest(environ=sorted(environ)), tempfile.TemporaryDirectory() as tmp:
                # Written the way sign-up writes it, in its own private folder.
                key_file = signup.write_key_file("sts_" + "signupdummy000000000000")
                self.addCleanup(shutil.rmtree, key_file.parent, True)
                claude, settings = FakeClaude(), str(Path(tmp) / "settings.json")
                http = FakeHttp(status=403, body='{"code":"EPOLICYUNASSIGNED"}')

                def run(*args: str, env: dict) -> tuple:
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                        code = gc.main(["--settings-file", settings, *args], environ=env, send=http, claude=claude,
                                       managed_files=[], project_dir=Path(tmp))
                    return code, out.getvalue()

                self.assertEqual(run(*signup.wire_command(key_file, api, None)[2:], env={})[0], 0)
                report = json.loads(run("status", "--json", env=environ)[1])
                self.assertEqual(self.g3_passes(report, api), passes)
                if passes:
                    self.assertIs(report["configured"], False)
                    self.assertIs(report["switched_off"], True)
                    text = run("status", env=environ)[1]
                    self.assertIn("switched off in the plugin options", text)
                    self.assertIn(f"URL:        {api}/governance/workflow/authorize", text)
                    self.assertIn("from plugin options", text)

    def test_on_a_clean_install_the_proof_needs_no_governance_state_file(self) -> None:
        # Sign-up leaves the Governance check off, and the Governance hook then writes no state file,
        # but the ledger hook still writes this session's own. Its last send is the proof, by its
        # status and time.
        prove = self.guided[self.guided.index("### G4."):self.guided.index("### G5.")]
        self.assertNotIn("governance/sessions", prove)
        self.assertIn("governance_config.py\" status --json", prove)
        self.assertIn("`ledger.this_session_last_send`", prove)
        self.assertIn("`status` is 202 and its `ts` is after the noted time", prove)
        self.assertIn("the ledger hook still writes this session's state file", prove)

    def test_no_internal_environment_host_is_named(self) -> None:
        self.assertIsNone(re.search(r"\.dev\.|\buse\.", " ".join(SKILL.read_text(encoding="utf-8").split())))


class TestSkillTests(unittest.TestCase):
    def test_it_finds_the_plugins_tools_and_says_to_reload_not_restart(self) -> None:
        text = " ".join((ROOT / "skills" / "test" / "SKILL.md").read_text(encoding="utf-8").split())
        step = text[text.index("3. If the server is set up"):text.index("## Verify arrival")]
        self.assertIn("`mcp__plugin_mezmo_mezmo__get_ledger_investigation`", step)
        self.assertIn("Run /reload-plugins", step)
        self.assertNotIn("Restart Claude Code", step)


class InvestigateSkillTests(unittest.TestCase):
    def test_the_plugins_ledger_tool_is_pre_approved_and_its_absence_explained(self) -> None:
        text = INVESTIGATE.read_text(encoding="utf-8")
        self.assertIn("  - mcp__plugin_mezmo_mezmo__get_ledger_investigation\n", text)
        self.assertIn("If no `get_ledger_investigation` tool is available", text)

    def test_both_investigate_skills_take_closing_times_from_the_record(self) -> None:
        # A closing once said its checks ran at 19:45 when the entries said 19:42.
        for path in (INVESTIGATE, ROOT.parent / "codex" / "skills" / "mezmo-investigate" / "SKILL.md"):
            with self.subTest(path=path.parent.name):
                text = " ".join(path.read_text(encoding="utf-8").split())
                self.assertIn("Take any time you write from the investigation's entries", text)
                self.assertIn("never from memory, or leave times out", text)


if __name__ == "__main__":
    unittest.main()
