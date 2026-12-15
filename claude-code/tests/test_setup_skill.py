import re
import sys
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
        self.assertIn("save-key --kind pat --from-clipboard", pat)
        self.assertNotIn("save-key --kind pat --key-file", pat)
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

    def test_no_token_is_ever_taken_from_the_chat(self) -> None:
        # A token in the chat goes to the model provider, the transcript and the local session log.
        self.assertNotIn("paste it in the chat", self.text)
        self.assertNotIn("Write file tool", self.text)
        self.assertNotIn("then use it", self.text.lower())
        self.assertIn("Never ask for a token in the chat, and never offer that", self.text)
        # One pasted anyway is never used: it has already left the machine.
        pasted = self.text[self.text.index("If the user pastes a token in the chat anyway"):]
        self.assertIn("don't use it", pasted[:400])
        self.assertIn("delete that token in Mezmo", pasted[:400])

    def test_the_personal_access_token_is_typed_at_a_hidden_prompt_in_the_users_terminal(self) -> None:
        step = self.text[self.text.index("**The personal access token without a clipboard"):
                         self.text.index("## 4. ")]
        # Claude Code's Bash has no terminal: the script prints the command for the user to run in theirs.
        self.assertIn("prints a command and exits 3", step)
        self.assertIn("in a terminal window of their own", step)
        self.assertIn("hidden prompt", step)
        # Then status, not the user's word alone, says the token is saved.
        self.assertIn("Run status (step 3) again", step)
        # A changed token is saved and checked.
        self.assertIn("Note the `Personal access token for` line before", step)
        self.assertIn("A token other than the one noted", step)
        # The same token saved again, after an admin granted it a permission, is done too: save-key's own success
        # line names the token status shows, and check proves it works. A failed or cancelled save prints no such
        # line, and the old token left saved can't pass as done.
        self.assertNotIn("the same token as before means nothing was saved", step)
        same = step[step.index("The same token, or none"):]
        self.assertIn("`ok saved the personal access token`", same)
        self.assertIn("the token and environment status shows", same)
        self.assertIn('mezmo_setup.py" check [--mcp-url <url>]', same)
        self.assertIn("exits 0 with no `FAIL` line", same)
        self.assertIn("Otherwise nothing was saved", same)
        # A receipt with a failing check is a saved token Mezmo now refuses: no new save fixes that.
        self.assertIn("the receipt is there but check fails, the token is saved", same)
        self.assertIn("don't run the save again", same)
        # Only a rejection is Mezmo refusing it: no answer, or a server error, verified nothing.
        self.assertIn("HTTP 401 or 403", same)
        self.assertIn("couldn't verify it", same)
        # Only without a clipboard; the clipboard stays the way to give it.
        handover = self.text[self.text.index("### Pass new tokens through the clipboard"):]
        self.assertLess(handover.index("--from-clipboard"), handover.index("hidden prompt"))
        self.assertIn("without `--from-clipboard`", step)

    def test_tokens_come_from_the_clipboard_and_no_command_is_offered_to_copy(self) -> None:
        # Copying a command out of the chat would replace the token on the clipboard.
        self.assertIn("Don't show them a command to run or copy", self.text)
        self.assertNotIn("pbpaste >", self.text)
        # The fallback makes a fresh private file, never one at a fixed path that could hold something already.
        self.assertIn("create-key-file", self.text)
        self.assertNotIn("install -m 600", self.text)

    def test_an_inherited_account_gets_its_own_token_not_the_shared_one(self) -> None:
        step = self.text[self.text.index("## 4. "):self.text.index("## 5. ")]
        self.assertIn("except on the different-account path or with `--here`", step)
        self.assertIn("one whose account comes from somewhere other than this project's", step)

    def test_another_account_never_switches_the_ledger_for_every_project(self) -> None:
        self.assertIn("on the different-account path leave it as it is", self.text)

    def test_it_offers_another_account_for_this_project(self) -> None:
        self.assertIn("**A different Mezmo account for this project**", self.text)
        self.assertIn("as if the arguments had `--here`", self.text)
        # Another account in the same environment needs no MCP URL.
        self.assertIn("keep the MCP URL already in effect", self.text)
        # ...but its commands still name it, so they follow this project's settings, not the session's.
        self.assertIn("give `save-key` and `set` no `--mcp-url`", self.text)

    def test_no_value_setup_prints_is_passed_back_as_an_mcp_url(self) -> None:
        # Status shows the MCP URL without a query or fragment: passed back, save-key --here would save that instead.
        import re

        for sentence in re.split(r"(?<=[.:])\s+", self.text):
            if re.search(r"as `--mcp-url`|`--mcp-url` (from|as)", sentence) and re.search(r"status|printed|output",
                                                                                       sentence):
                with self.subTest(sentence=sentence[:80]):
                    self.assertIn("never", sentence)
        self.assertIn("never copy a url from status", self.text.lower())
        # set then follows this project's account by its id, which setup prints whole.
        self.assertIn("give `set` the `--account` that its `ok MEZMO_ACCOUNT=` line named", self.text)

    def test_it_says_what_each_part_needs(self) -> None:
        self.assertIn("Mezmo MCP and governance all use one **personal access token**", self.text)
        self.assertIn("leave `--from-clipboard` out of the `configure` command", self.text)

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

    def test_the_team_view_groups_one_services_entries_by_person_and_agent(self) -> None:
        # sd:13372. list_ledger_entries takes target or session_id, from_time, to_time, limit and utc_offset, and no
        # person, user or agent filter (mcp-service crates/mcp-service/src/tools/ledger.rs:46-61): the agent groups
        # the entries itself, by each entry's person and agent (ledger.rs:198-210).
        team = self.offers()[1]
        for part in ("`target`", "`from_time`", "`utc_offset`", "`limit`", "takes no person or agent filter",
                     "group its `entries` by `person.name` and `agent` yourself", "`access` is `write`",
                     "\"Who changed", "`truncated`"):
            with self.subTest(part=part):
                self.assertIn(part, team)
        named = set(re.findall(r"`([a-z_]+)` ", team.split("(", 1)[1]))
        self.assertLessEqual(named & {"user", "user_id", "person", "email", "agent_id"}, set())

    def test_the_managed_settings_file_is_where_the_preview_says(self) -> None:
        # The preview names <cwd>/MANAGED_OUTPUT; the skill's My organization step writes that file.
        sys.path.insert(0, str(ROOT / "scripts"))
        import claude_code_otel
        self.assertIn(f"managed --from-clipboard <flags> --output ./{claude_code_otel.MANAGED_OUTPUT}", self.text)

    def test_who_changed_counts_only_the_writes_that_ran(self) -> None:
        # The ledger keeps access=write on a denied or not-run call (scripts/ledger.py:1312-1329, 1356), and each
        # entry carries an outcome: ran, failed, not_run, no_result, running or unconfirmed (mcp-service
        # crates/mcp-service/src/tools/ledger.rs:63-76). A denied rollout must not read as a person's change.
        team = self.offers()[1]
        for part in ("Give each entry its `outcome`", "`access` is `write` and whose `outcome` is `ran`",
                     "`not_run` (denied, or held and never run) or `failed`", "`decision.status`, never as a change",
                     "`no_result`, `running` or `unconfirmed` as not confirmed"):
            with self.subTest(part=part):
                self.assertIn(part, team)
        self.assertNotIn("keep the entries whose `access` is `write`.", team)
        readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
        self.assertIn("A change is a write call that ran: a denied, failed or not-run write shows as that, not as a"
                      " change.", readme)

    def test_it_previews_what_setup_changes_and_asks_before_the_first_write(self) -> None:
        # sd:13381: the preview comes before the first command that writes.
        preview = self.text.index('mezmo_setup.py" preview [--mcp-url <url>] [--here]')
        for writer in ('mezmo_setup.py" url ', 'mezmo_setup.py" save-key ', 'mezmo_setup.py" set '):
            with self.subTest(writer=writer):
                self.assertLess(preview, self.text.index(writer))
        step = self.text[preview:self.text.index("## 2. The environment")]
        self.assertIn("It reads only and writes nothing.", step)
        self.assertIn("If they say no, stop: nothing was written.", step)

    def test_the_preview_takes_the_output_list_before_set_saves_it(self) -> None:
        # The output kept is what the preview shows: the same list goes to the preview, then to set.
        preview = self.text.index('mezmo_setup.py" preview --keep-output-for "mezmo,Bash"')
        self.assertLess(preview, self.text.index('mezmo_setup.py" set --keep-output-for "mezmo,Bash"'))
        self.assertIn("[--keep-output-for <list>] [--governance on]", self.text)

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

    def test_the_optional_scan_proposes_sources_and_changes_nothing(self) -> None:
        step = self.text[self.text.index("## 8. Optional: what this machine could send"):]
        self.assertIn('python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" scan', step)
        self.assertIn("It reads only and changes nothing.", step)
        self.assertIn("Create nothing from them.", step)
        self.assertIn("is unknown, not a no", step)
        self.assertIn("it runs only when `MEZMO_EXPERIMENTAL` names `scan`", " ".join(step.split()))
        self.assertIn("Don't set it yourself.", step)

    def test_the_optional_first_pipeline_previews_before_it_applies(self) -> None:
        step = " ".join(self.text[self.text.index("## 9. Optional: a first pipeline"):].split())
        self.assertIn('python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" first-pipeline --source <type>', step)
        self.assertIn("Only once they agree, run the same command with `--apply`.", step)
        self.assertIn("it runs only when `MEZMO_EXPERIMENTAL` names `first-pipeline`", step)
        self.assertIn("Don't set it yourself.", step)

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
