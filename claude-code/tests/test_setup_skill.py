import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "setup" / "SKILL.md"
INVESTIGATE = ROOT / "skills" / "investigate" / "SKILL.md"


class SetupSkillTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = " ".join(SKILL.read_text(encoding="utf-8").split())

    def test_setup_is_the_only_setup_and_never_asks_which_environment(self) -> None:
        self.assertIn("This is the only setup the plugin has: `/plugin configure` has nothing to set.", self.text)
        self.assertIn("Never ask which environment: use `--mcp-url` only when the user gives one.", self.text)
        self.assertIn("`mcp__plugin_mezmo_mezmo__<tool>`", self.text)
        self.assertNotIn("mcp__mezmo__", self.text)

    def test_each_token_says_where_to_make_it(self) -> None:
        pat = self.text[self.text.index("## 4. "):self.text.index("## 5. ")]
        self.assertIn("**User Preferences > Access Tokens**", pat)
        self.assertIn("save-key --kind pat --key-file", pat)
        governance = self.text[self.text.index("## 5. "):self.text.index("## 6. ")]
        # Governance runs on the personal access token: no second token to ask for.
        self.assertNotIn("Organization > API Keys", governance)
        self.assertNotIn("save-key --kind governance", governance)
        self.assertIn("set --governance on", governance)
        for fix in ("default policy", "deactivated", "agent:write", "service_account:read", "instance id"):
            self.assertIn(fix, governance)
        # Governance alone, on a new install, still saves the token it runs on before turning on.
        before_on = governance[:governance.index("set --governance on")]
        self.assertIn("even when the user chose only", before_on)
        self.assertIn("save-key --kind pat", before_on)

    def test_the_user_picks_the_file_or_the_chat_and_is_warned_about_the_chat(self) -> None:
        step = self.text[self.text.index("### Pass new tokens through a private file"):self.text.index("## 4. ")]
        own = step.index("**Recommended: fill the file yourself.**")
        chat = step.index("**Or paste it in the chat.**")
        self.assertLess(own, chat)
        self.assertIn('`! pbpaste > "<KEY_FILE>"`', step)
        warning = step[chat:]
        for words in ("stays in this conversation's transcript", "model provider", "local session log"):
            self.assertIn(words, warning)
        self.assertIn("If the user pastes a token without being asked, give the same warning once", step)

    def offers(self) -> dict:
        step = self.text[self.text.index("### Offer a first try"):]
        parts = "1. " + step.split(" 1. ", 1)[1]
        numbered = {}
        for number in range(1, 6):
            start = parts.index(f"{number}. ")
            end = parts.index(f" {number + 1}. ") if number < 5 else parts.index(" So the ledger alone")
            numbered[number] = parts[start:end]
        return numbered

    def test_the_closing_offers_first_tries_that_name_the_tool_each_calls(self) -> None:
        step = self.text[self.text.index("### Offer a first try"):]
        self.assertIn("the person picks one or none", step)
        offers = self.offers()
        expected = {
            1: ("Ledger on", ("list_ledger_entries", "`target`")),
            2: ("Governance on", ("list_governance_decision", "get_governance_decision", "approver_role_id")),
            3: ("Ledger on", ("list_ledger_entries", "/mezmo:test")),
            4: ("Ledger on", ("get_ledger_investigation",)),
            5: ("Governance on", ("list_governance_decision", "`pending`")),
        }
        for number, (switch, tools) in expected.items():
            with self.subTest(offer=number):
                self.assertIn(f"{number}. {switch}:", offers[number])
                for tool in tools:
                    self.assertIn(tool, offers[number])
        # The team view and the Governance view come first: the ruling on sd:13360.
        self.assertIn("my team's agents", offers[1])
        self.assertIn("last Governance decision and which role can approve it", offers[2])

    def offered(self, ledger: bool, governance: bool) -> list:
        """The offers the closing yields for a mode: its first three whose switch is on, whatever tools are loaded."""
        on = {"Ledger": ledger, "Governance": governance}
        offers = self.offers()
        return [n for n in sorted(offers) if on[offers[n].split(" on:", 1)[0].split(". ", 1)[1]]][:3]

    def test_each_mode_gets_the_tries_its_switches_allow(self) -> None:
        step = self.text[self.text.index("### Offer a first try"):]
        self.assertIn("Choose the tries by what setup turned on, not by which tools are loaded", step)
        self.assertEqual(self.offered(ledger=True, governance=False), [1, 3, 4])
        self.assertEqual(self.offered(ledger=False, governance=True), [2, 5])
        self.assertEqual(self.offered(ledger=True, governance=True), [1, 2, 3])
        self.assertEqual(self.offered(ledger=False, governance=False), [])
        self.assertIn("So the ledger alone gets 1, 3 and 4; governance alone gets 2 and 5; both get 1, 2 and 3.", step)

    def test_a_first_time_setup_offers_governance_before_the_mcp_is_connected(self) -> None:
        # The MCP connects only after a reload, so a tool-presence gate drops these for every new user.
        step = self.text[self.text.index("### Offer a first try"):]
        self.assertNotIn("among your tools", step)
        self.assertIn("After you reload, try:", step)
        self.assertIn("Mezmo's MCP does not serve it yet", step)

    def test_no_token_goes_in_a_command_line(self) -> None:
        self.assertNotIn("--key ", self.text.replace("--key-file", ""))
        self.assertNotIn("--use-saved-key", self.text)


class TestSkillTests(unittest.TestCase):
    def test_it_finds_the_plugins_tools_and_says_to_reload_not_restart(self) -> None:
        text = " ".join((ROOT / "skills" / "test" / "SKILL.md").read_text(encoding="utf-8").split())
        step = text[text.index("4. Check whether this session has the MCP tools"):text.index("## Telemetry")]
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

    def test_both_investigate_skills_hand_cause_finding_to_the_mcp_skill(self) -> None:
        # The MCP serves investigate-error-spike; both names say "investigate".
        for path in (INVESTIGATE, ROOT.parent / "codex" / "skills" / "mezmo-investigate" / "SKILL.md"):
            with self.subTest(path=path.parent.name):
                raw = path.read_text(encoding="utf-8")
                description = raw.split("\ndescription: ", 1)[1].split("\n", 1)[0]
                # Join first: an error-spike incident must still route here.
                self.assertIn("join here first, then find the cause", description)
                # An unquoted ": " makes the YAML frontmatter invalid.
                self.assertNotIn(": ", description)
                self.assertIn("`investigate-error-spike`", " ".join(raw.split()))




class GovernanceOffTests(unittest.TestCase):
    """While governance blocks every call, /mezmo:setup's Bash steps are blocked too. /mezmo:governance-off runs its
    one command as the command expands, which no hook sees. Only the user can run it: Claude can't invoke it."""

    COMMAND = 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --governance off'

    def setUp(self) -> None:
        text = (ROOT / "skills" / "governance-off" / "SKILL.md").read_text(encoding="utf-8")
        _, self.front, self.body = text.split("---\n", 2)

    def test_only_the_user_can_run_it_and_it_runs_one_command(self) -> None:
        self.assertIn("disable-model-invocation: true\n", self.front)
        # Exactly the one command, and nothing else, is allowed.
        allowed = [line.strip()[2:] for line in self.front.splitlines() if line.strip().startswith("- ")]
        self.assertEqual(allowed, [f"Bash({self.COMMAND})"])
        self.assertEqual(self.body.count("!`"), 1)
        self.assertIn(f"!`{self.COMMAND}`", self.body)

    def test_every_blocked_message_names_it(self) -> None:
        import os
        import sys
        from unittest import mock

        sys.path.insert(0, str(ROOT / "tests"))
        import mezmo_env

        import governance_hook
        import mezmo_settings
        import setup_notice

        messages = [governance_hook.ERROR_HINTS[401], governance_hook.ERROR_HINTS[403], setup_notice.NO_GOVERNANCE_KEY]
        home = mezmo_env.make_home(governance=True, pat=None, governance_key=None)
        with mock.patch.dict(os.environ, mezmo_env.clean_environment(home), clear=True):
            mezmo_settings._cached_key.cache_clear()
            with self.assertRaises(governance_hook.HookContractError) as raised:
                governance_hook.load_config()
            messages.append(str(raised.exception))
        for message in messages:
            with self.subTest(message=message[:40]):
                self.assertIn("/mezmo:governance-off", message)
                self.assertIn("/mezmo:setup governance", message)

    def test_an_unreadable_config_points_at_the_file_not_the_command_that_refuses_it(self) -> None:
        import os
        import sys
        from unittest import mock

        sys.path.insert(0, str(ROOT / "tests"))
        import mezmo_env

        import governance_hook
        import mezmo_settings

        home = mezmo_env.make_home(governance=True, governance_key=None)
        (Path(home) / ".mezmo" / "config.json").write_text("{bad")
        with mock.patch.dict(os.environ, mezmo_env.clean_environment(home), clear=True), \
                mock.patch("sys.stderr"):
            mezmo_settings._cached_key.cache_clear()
            with self.assertRaises(governance_hook.HookContractError) as raised:
                governance_hook.load_config()
        self.assertIn("can't be read", str(raised.exception))
        self.assertNotIn("/mezmo:governance-off", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
