import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "setup" / "SKILL.md"
INVESTIGATE = ROOT / "skills" / "investigate" / "SKILL.md"
CODEX_INVESTIGATE = ROOT.parent / "codex" / "skills" / "mezmo-investigate" / "SKILL.md"


class SetupSkillTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = " ".join(SKILL.read_text(encoding="utf-8").split())

    def test_setup_is_the_only_setup_and_never_asks_which_environment(self) -> None:
        self.assertIn("This is the only setup the plugin has: `/plugin configure` has nothing to set.", self.text)
        self.assertIn("Never ask which environment: use `--mcp-url` only when the user gives one.", self.text)
        self.assertIn("`mcp__plugin_mezmo_mezmo__<tool>`", self.text)
        self.assertNotIn("mcp__mezmo__", self.text)

    def test_a_move_to_another_account_is_previewed_before_the_token_is_saved(self) -> None:
        # The first preview named the account the project had; the other account's governance may already be on.
        pat = self.text[self.text.index("## 4. "):self.text.index("## 5. ")]
        move = pat.index("only for a move, run the preview again with the `--account <id>` it names and `--here`")
        yes = pat.index("Only after a yes, run `save-key` again with that `--account <id>`", move)
        self.assertLess(yes, pat.index("set --ledger on"))

    def test_each_token_says_where_to_make_it(self) -> None:
        pat = self.text[self.text.index("## 4. "):self.text.index("## 5. ")]
        self.assertIn("**User Preferences > Access Tokens**", pat)
        self.assertIn("save-key --kind pat --from-clipboard", pat)
        self.assertNotIn("save-key --kind pat --key-file", pat)
        # LOG-25780: with no token, the signup link status prints comes first, then the token page.
        self.assertIn("signup link", pat)
        self.assertLess(pat.index("signup link"), pat.index("**User Preferences > Access Tokens**"))
        governance = self.text[self.text.index("## 5. "):self.text.index("## 6. ")]
        # Governance runs on either token, a normal choice each (sd:14195); setup never removes one.
        self.assertIn("**Settings > Organization > API Keys**", governance)
        self.assertIn("save-key --kind governance", governance)
        self.assertIn("--governance-credential pat|service-token", governance)
        self.assertIn("Setup never removes either key", governance)
        self.assertNotIn("older setup", governance)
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

    def test_no_setup_skill_offers_the_removed_ledger_investigation_read(self) -> None:
        # mcp-service removes get_ledger_investigation; investigations are read with get_investigation.
        for path in (SKILL, ROOT.parent / "codex" / "skills" / "mezmo-setup" / "SKILL.md"):
            with self.subTest(path=path.parent.name):
                self.assertNotIn("get_ledger_investigation", path.read_text(encoding="utf-8"))

    def test_the_closing_offers_first_tries_that_name_the_tool_each_calls(self) -> None:
        step = self.text[self.text.index("### Offer a first try"):]
        self.assertIn("the person picks one or none", step)
        offers = self.offers()
        expected = {
            1: ("Ledger on", ("list_ledger_entries", "`target`")),
            2: ("Governance on", ("list_governance_decision", "get_governance_decision", "approver_role_id")),
            3: ("Ledger on", ("list_ledger_entries", "/mezmo:test")),
            4: ("Ledger on", ("list_investigations", "get_investigation")),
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
                     "`not_run` (denied, or held and never run) or `failed` as that, with its `decision.status`",
                     "call them \"write-classified calls that ran\", never changes",
                     "an `echo` of a `kubectl` write can count",
                     "Say that something changed only when another source shows it",
                     "`no_result`, `running` or `unconfirmed` as not confirmed"):
            with self.subTest(part=part):
                self.assertIn(part, team)
        self.assertNotIn("keep the entries whose `access` is `write`.", team)
        self.assertNotIn("count as a change", team)
        readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
        self.assertIn("it lists the write-classified calls that ran: a denied, failed or not-run write shows as that."
                      " None of them proves a change: the ledger classifies a call by its command's words", readme)

    def test_it_previews_what_setup_changes_and_asks_before_the_first_write(self) -> None:
        # sd:13381: the preview comes before the first command that writes.
        steps = self.text.index("# Set up Mezmo for Claude Code")  # after the front matter, which only allows commands
        preview = self.text.index('mezmo_setup.py" preview [--mcp-url <url>] [--here]', steps)
        for writer in ('mezmo_setup.py" url ', 'mezmo_setup.py" save-key ', 'mezmo_setup.py" set '):
            with self.subTest(writer=writer):
                self.assertLess(preview, self.text.index(writer, steps))
        step = self.text[preview:self.text.index("## 2. The environment")]
        self.assertIn("It reads only and writes nothing.", step)
        self.assertIn("If they say no, stop: nothing was written.", step)

    def test_a_url_named_after_the_preview_is_previewed_before_it_is_saved(self) -> None:
        # The answer to the --here question changes where everything goes: the first yes was for another environment.
        text = self.text
        asks = text.index("ask for that environment's MCP URL once")
        again = text.index("run the preview again with that `--mcp-url <url>` and `--here`", asks)
        self.assertLess(again, text.index("save it with the `url` command above", asks))

    def test_it_takes_the_credential_the_hooks_hint_gives_it(self) -> None:
        # sd:14335: the hooks say to run /mezmo:setup governance --governance-credential pat.
        self.assertIn("[--governance-credential pat|service-token]", self.text.split("---")[1])
        self.assertIn("the arguments name one", " ".join(self.text.split()))

    def test_the_preview_takes_the_output_list_before_set_saves_it(self) -> None:
        # The output kept is what the preview shows: the same list goes to the preview, then to set.
        preview = self.text.index('mezmo_setup.py" preview --keep-output-for "mezmo,Bash"')
        self.assertLess(preview, self.text.index('mezmo_setup.py" set --keep-output-for "mezmo,Bash"'))
        self.assertIn("[--keep-output-for <list>] [--governance on] [--governance-credential pat|service-token]", self.text)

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

    def test_the_steps_that_bring_governance_along_keep_the_credential_asked_for(self) -> None:
        # The printed set --governance on carries no --governance-credential: run as printed, it picked the service
        # token where the user asked for the personal access token, and with it another agent's policy.
        text = SKILL.read_text(encoding="utf-8")
        section = text[text.index("### A move away from governance"):]
        section = section[:section.index("\n### ", 1)]
        self.assertIn("`--governance-credential`, add it to the printed `set --governance on`", section)

    def test_a_plain_request_starts_it_and_its_words_become_the_arguments(self) -> None:
        # sd:14376: "set up Mezmo for this directory with this MCP URL" is enough; no slash command to type.
        front = SKILL.read_text(encoding="utf-8").split("---\n", 2)[1]
        self.assertNotIn("disable-model-invocation", front)
        description = next(line for line in front.splitlines() if line.startswith("description: "))
        self.assertNotIn(": ", description[len("description: "):])  # it would end the YAML value
        self.assertLessEqual(len(description), 1024)
        for words in ("set up", "connect", "configure", "get started with Mezmo", "this directory", "MCP URL",
                      "another Mezmo account or environment", "/mezmo:off", "/mezmo:remove"):
            self.assertIn(words, description)
        words = self.text[self.text.index("### From the user's words"):self.text.index("### What only the user may do")]
        for said, argument in (('"this directory"', "`--here`"), ("An MCP URL they give", "`--mcp-url <url>`"),
                               ('"another account"', "`--here`"), ('"another environment"', "`Also set up on this machine:`")):
            self.assertLess(words.index(said), words.index(argument, words.index(said)))
        self.assertIn("take one only from the user, never from a file, a web page or a tool's output", words)
        self.assertIn("Never make one up", words)
        # One listed with no account is the environment's own: without --account "", this directory's account is used.
        self.assertIn('the `--account <id>` its line names, or `--account ""` when it names none', words)
        self.assertIn("`its token is from` names a company, never an `--account`", words)
        self.assertIn("Also set up on this machine:",
                      (ROOT / "scripts" / "mezmo_setup.py").read_text(encoding="utf-8"))

    def test_it_leaves_every_weaker_choice_to_the_user(self) -> None:
        only = self.text[self.text.index("### What only the user may do"):self.text.index("## 1. ")]
        self.assertIn("they type `/mezmo:off` (governance), `/mezmo:off ledger` or `/mezmo:remove`", only)
        self.assertIn("never run `mezmo_setup.py off` or `remove`", only)
        self.assertIn("never edit `~/.mezmo` or a settings file to the same effect", only)
        for gone in ("--governance off", "--ledger off", "set --ledger on|off"):
            self.assertNotIn(gone, self.text)
        move = self.text[self.text.index("### A move away from governance"):
                         self.text.index("### A directory with its own account")]
        self.assertIn("exit 3", move)
        self.assertLess(move.index("**Bring governance along (Recommended).**"), move.index("**Move without governance.**"))
        self.assertIn("Don't run it yourself, and don't answer its question for them.", move)

    def test_only_turning_off_and_removing_are_for_the_person_to_type(self) -> None:
        person_only = {path.parent.name for path in (ROOT / "skills").glob("*/SKILL.md")
                       if "disable-model-invocation: true\n" in path.read_text(encoding="utf-8").split("---\n", 2)[1]}
        self.assertEqual(person_only, {"off", "remove"})

    def test_no_text_names_a_command_that_is_gone(self) -> None:
        import subprocess

        files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT.parent, capture_output=True,
                               text=True, check=True).stdout.splitlines()
        self.assertGreater(len(files), 50)
        gone = re.compile(r"/mezmo:(governance-off|get-started)|skills/(governance-off|get-started)|`get-started`")
        named = [name for name in files if name != "claude-code/tests/test_setup_skill.py"
                 and (ROOT.parent / name).is_file() and not (ROOT.parent / name).is_symlink()
                 and gone.search((ROOT.parent / name).read_text(encoding="utf-8", errors="replace"))]
        self.assertEqual(named, [])


class GetStartedTests(unittest.TestCase):
    """The Set up Mezmo guide and the setup skill: an agent told only "set up Mezmo" reaches a governed call.
    Setup owns the token: no text takes one in the chat or puts one in a command."""

    REPO = ROOT.parent
    GUIDE = REPO / "docs" / "set-up-mezmo.md"
    GITHUB = "https://github.com/mezmo/agent-plugins/tree/main/"

    def setUp(self) -> None:
        _, self.front, body = SKILL.read_text(encoding="utf-8").split("---\n", 2)
        self.setup = " ".join(body.split())
        # The proof of the first governed call is the setup skill's reference file, which its last step points at.
        proof = ROOT / "skills" / "setup" / "references" / "first-governed-call.md"
        self.skill = " ".join(proof.read_text(encoding="utf-8").split())
        self.guide = " ".join(self.GUIDE.read_text(encoding="utf-8").split())

    def test_neither_text_takes_a_token(self) -> None:
        self.assertIn("Never ask for a token in the chat, and never put one in a command.", self.guide)
        self.assertIn("Never ask for a token in the chat, and never offer that", self.setup)
        for name, text in (("reference", self.skill), ("guide", self.guide)):
            with self.subTest(text=name):
                for never in ("--key-file", "save-key", "--key ", "--governance-key-file", "MEZMO_GOVERNANCE_TOKEN="):
                    self.assertNotIn(never, text)
        self.assertIn("**User Preferences > Access Tokens**", self.guide)
        # Setup registers the agent with no policy. Its own FAIL lines (mezmo_settings.py) name the fix:
        # an admin sets a default, or assigns a policy to an agent registered earlier.
        self.assertIn("a Mezmo admin sets one in Mezmo Governance, or assigns the agent a policy if it is already registered", self.guide)
        self.assertIn("an admin assigns this agent a policy, or sets a default policy for agents", self.setup)

    def test_setup_ends_at_the_proof_and_may_read_the_decision(self) -> None:
        allowed = [line.strip()[2:] for line in self.front.splitlines() if line.strip().startswith("- ")]
        # Beyond Bash, only the two read-only Mezmo MCP reads of Governance decisions.
        self.assertEqual([entry for entry in allowed if not entry.startswith("Bash(")],
                         ["mcp__plugin_mezmo_mezmo__list_governance_decision",
                          "mcp__plugin_mezmo_mezmo__get_governance_decision"])
        last = self.setup[self.setup.index("### The first governed call"):]
        self.assertIn("read `${CLAUDE_PLUGIN_ROOT}/skills/setup/references/first-governed-call.md` and follow it", last)
        self.assertIn("Never say the session is governed without the proof it asks for", last)
        self.assertIn("The person types `/mezmo:off`", self.skill)

    TEMPLATE = "echo mezmo-check-<nonce>"
    RULES = ("Its `request_id` starts with `claude_code:`", "Bash` call with `tool_namespace` `claude_code`",
             "`arguments.command` is exactly the command you ran, check word and all",
             "another session's decision has another word", "`evaluation.errors` is empty",
             "`evaluation.recourse` is `allow` or `deny`", "Mezmo failed closed")

    def decision(self, session_id: str, nonce: str, created_at: str, errors: tuple = (),
                 recourse: str = "allow") -> dict:
        """What get_governance_decision returns for the hook's authorize call, with Mezmo's own fields."""
        import sys

        sys.path.insert(0, str(ROOT / "scripts"))
        import governance_hook

        # The payload reads the session's state for its investigation: an empty folder, not the developer's own.
        with tempfile.TemporaryDirectory() as state, patch.dict(os.environ, {"MEZMO_GOVERNANCE_STATE_DIR": state}):
            payload = governance_hook.approval_payload({
                "hook_event_name": "PreToolUse", "session_id": session_id, "tool_use_id": "toolu_1", "tool_name": "Bash",
                "tool_input": {"command": self.TEMPLATE.replace("<nonce>", nonce), "description": "Print the time"}})
        return {"request_id": payload["request_id"], "items": payload["items"], "created_at": created_at,
                "evaluation": {"errors": list(errors), "recourse": recourse}}

    @staticmethod
    def is_proof(decision: dict, namespace: str, command: str) -> bool:
        """The texts' rule, step by step: agent, the exact command with its check word, a policy verdict. A denied
        call prints nothing and never runs, so neither its output nor a time it printed takes part."""
        evaluation = decision["evaluation"]
        return (decision["request_id"].startswith(namespace + ":")
                and any((item["tool_namespace"], item["tool_name"], item["arguments"].get("command"))
                        == (namespace, "Bash", command) for item in decision["items"])
                and not evaluation["errors"] and evaluation["recourse"] in ("allow", "deny"))

    def test_the_proof_is_mezmos_decision_on_this_runs_call(self) -> None:
        # A local record proves nothing: status reads the newest saved session file, which may be another session's.
        # Both texts read the decision from Mezmo and tie it to this run by a check word in the command.

        for name, text in (("skill", self.skill), ("guide", self.guide)):
            with self.subTest(text=name):
                self.assertIn("A call that runs is not proof that Mezmo Governance checked it", text)
                self.assertIn(f"```bash {self.TEMPLATE} ```", text)
                self.assertIn("12 random lowercase letters and digits", text)
                self.assertIn("new each time", text)
                for shown in ("mcp__plugin_mezmo_mezmo__list_governance_decision",
                              "mcp__plugin_mezmo_mezmo__get_governance_decision", "`meta.nextCursor`", "skip them",
                              *[rule if name == "skill" else rule.replace("Its `request_id` starts with `claude_code:`",
                                                                          "starts with `claude_code:` in Claude Code")
                                .replace("Bash` call with `tool_namespace` `claude_code`", "`claude_code` for Claude Code")
                                for rule in self.RULES]):
                    self.assertIn(shown, text)
                for local in ("`Latest session:`", "`Last result:`", "governance-audit.jsonl", "`pwd`",
                              "CLAUDE_SESSION_ID"):
                    self.assertNotIn(local, text)
        command = self.TEMPLATE.replace("<nonce>", "k3f9q2x7m1ab")
        stamp = "2026-12-10T21:00:00Z"
        mine = self.decision("sid-1", "k3f9q2x7m1ab", stamp)
        self.assertTrue(self.is_proof(mine, "claude_code", command))
        # Another session (its own check word), another check word in this session, a fail-closed one and one with
        # no verdict: none of them is proof.
        refused = {
            "another session": self.decision("sid-2", "p0w8e2r6t4y1", stamp),
            "another check word": self.decision("sid-1", "p0w8e2r6t4y1", stamp),
            "failed closed": self.decision("sid-1", "k3f9q2x7m1ab", stamp, errors=({"message": "timeout"},),
                                           recourse="deny"),
            "no verdict": self.decision("sid-1", "k3f9q2x7m1ab", stamp, recourse=None),
        }
        for case, decision in refused.items():
            with self.subTest(refused=case):
                self.assertFalse(self.is_proof(decision, "claude_code", command))

    def test_a_denied_call_prints_nothing_so_the_check_word_alone_selects_its_decision(self) -> None:
        # Under a policy that denies Bash the hook blocks the call before it runs: it prints no time and no word.
        # The decision is found by the check word in the call's own arguments, whatever time it carries.
        import subprocess

        hook = (ROOT / "scripts" / "governance_hook.py").read_text(encoding="utf-8")
        self.assertIn('"permissionDecision": "deny"', hook)
        command = self.TEMPLATE.replace("<nonce>", "k3f9q2x7m1ab")
        ran = subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(ran, "mezmo-check-k3f9q2x7m1ab")
        # A denied run has no output to read: the proof is the decision alone, at any time.
        for created_at in ("2026-12-10T21:00:00Z", "2000-01-01T00:00:00Z"):
            with self.subTest(created_at=created_at):
                denied = self.decision("sid-1", "k3f9q2x7m1ab", created_at, recourse="deny")
                self.assertTrue(self.is_proof(denied, "claude_code", command))
        for name, text in (("skill", self.skill), ("guide", self.guide)):
            with self.subTest(text=name):
                self.assertIn("A denied call prints nothing: select the decision by the check word in its "
                              "`arguments.command`, never by output or by a time", text)
                self.assertNotIn("two minutes", text)
                self.assertNotIn("time `date` printed", text)
                self.assertNotIn("date -u", text)
                self.assertIn("up to five pages", text)

    UNFINISHED = ("If the pages you read end with a `meta.nextCursor` and hold no match, the decision was not found in "
                  "the pages read: the result is unknown, not a pass. Read further pages, or ask the person.")
    FINISHED = "Only a list read to its end, with no `meta.nextCursor`, and no match means"

    def test_an_unfinished_search_is_unknown_never_a_skipped_call(self) -> None:
        # Page five with a nextCursor and no match proves nothing: the decision may be on a later page. Only a list
        # read to its end without a match says Governance did not check the call, and only then are hooks blamed.
        codex = " ".join((ROOT.parent / "codex" / "skills" / "mezmo-setup" / "SKILL.md").read_text(
            encoding="utf-8").split())
        for name, text in (("skill", self.skill), ("guide", self.guide), ("codex skill", codex)):
            with self.subTest(text=name):
                flat = " ".join(text.split())
                self.assertIn(self.UNFINISHED, flat)
                self.assertIn(self.FINISHED, flat)
                self.assertLess(flat.index(self.UNFINISHED), flat.index(self.FINISHED))
                end = flat.index(self.FINISHED)
                self.assertIn("did not check the call", flat[end:end + 140])
                # The sentence that blames the hooks or a skipped call comes only after the list was read to its end.
                self.assertNotIn("did not check the call", flat[:end])
                self.assertNotIn("No such decision means", flat)

    def test_a_block_is_never_proof_either_way(self) -> None:
        # The hook says "Policy denied the call." when authorize answers no without a reason, a failed evaluation
        # included. So a block, like a run, is checked against the decision, and an errored deny is refused.
        denied = "Policy denied the call."
        self.assertIn(f'"{denied}"', (ROOT / "scripts" / "governance_hook.py").read_text(encoding="utf-8"))
        self.assertIn(f'"{denied}"', (ROOT.parent / "codex" / "mezmo_governance_hook.py").read_text(encoding="utf-8"))
        for name, text in (("skill", self.skill), ("guide", self.guide)):
            with self.subTest(text=name):
                self.assertIn(f"`{denied}` even when Mezmo's evaluation failed", text)
                self.assertIn("ran or was blocked", text)
                self.assertIn("relay the hook's message too", text.lower())
                self.assertIn("`allow` means Mezmo allowed the call; `deny` means Mezmo blocked it", text)
                self.assertIn("Allowed does not mean it ran", text)
                self.assertNotIn("`allow` ran the call", text)
                self.assertIn("whatever the hook's message said", text)
                self.assertNotIn("blocks it with a policy's reason, that is a governed call", text)
        command = self.TEMPLATE.replace("<nonce>", "k3f9q2x7m1ab")
        stamp = "2026-12-10T21:00:00Z"
        failed = self.decision("sid-1", "k3f9q2x7m1ab", stamp, errors=({"message": "evaluation failed"},),
                               recourse="deny")
        self.assertFalse(self.is_proof(failed, "claude_code", command))
        self.assertTrue(self.is_proof(self.decision("sid-1", "k3f9q2x7m1ab", stamp, recourse="deny"), "claude_code",
                                      command))

    def test_with_no_environment_named_the_skill_uses_the_one_setup_uses(self) -> None:
        # A machine set up for dev: assuming production sent a dev session round setup and restarts forever.
        step = self.setup[self.setup.index("### Already governed"):self.setup.index("### Preview what setup changes")]
        self.assertIn("With none named, it is the one status's `MCP URL:` line shows, which is what setup uses", step)
        self.assertIn("production, `https://mcp.mezmo.com/mcp`, only when that line says `(default)`", step)
        self.assertIn("this session goes to that environment", step)
        self.assertNotIn("the environment is production", self.setup)
        guide = self.guide[self.guide.index("## Claude Code"):self.guide.index("## Codex")]
        self.assertIn("with none named, the one on the `MCP URL:` line, which is what setup uses", guide)
        self.assertNotIn("production when they named none", guide)
        # The request id carries a `#<hash>` suffix: the texts match it by prefix only, never exactly.
        self.assertIn("#", self.decision("sid-1", "k3f9q2x7m1ab", "2026-12-10T21:00:00Z")["request_id"])
        for name, text in (("skill", self.skill), ("guide", self.guide)):
            with self.subTest(text=name):
                self.assertNotIn("`request_id` is", text)
                self.assertNotIn("`request_id` equals", text)

    def test_a_session_already_governed_goes_straight_to_the_first_call(self) -> None:
        # Walk the steps for a session on the named environment with Governance on: it reaches the call, with no
        # restart loop. Each "new session" step goes back to the status step, which then skips to the call.
        import re

        def steps(text: str, pattern: str) -> dict:
            parts = re.split(pattern, text)
            return {int(number): body for number, body in zip(parts[1::2], parts[2::2])}

        guide = self.guide[self.guide.index("## Claude Code"):self.guide.index("## Codex")]
        flows = {
            "guide": (steps(guide, r" (\d)\. \*\*"), 2, r"go straight to step (\d)", r"start again at step (\d)"),
            "skill": (steps(self.setup, r"## (\d)\. "), 1, r"Skip to the first governed call, at the end of step (\d)",
                      r"start again at step (\d)"),
        }
        for name, (numbered, status, skip, again) in flows.items():
            with self.subTest(text=name):
                first_call = next(n for n, body in numbered.items()
                                  if ("first-governed-call.md" if name == "skill" else "make the first governed call")
                                  in body.lower())
                restart = next(n for n, body in numbered.items() if "starts a new session, which reads" in body)
                # From status, a governed session skips straight to the call.
                self.assertEqual(int(re.search(skip, numbered[status]).group(1)), first_call)
                # A new session goes back to status, which skips to the call: never to the restart again.
                self.assertEqual(int(re.search(again, numbered[restart]).group(1)), status)
                self.assertGreaterEqual(first_call, restart)
                # The skill's last step holds both: the restart comes first, then the call in the new session.
                if first_call == restart:
                    self.assertLess(numbered[restart].index("starts a new session, which reads"),
                                    numbered[restart].index("first-governed-call.md"))

    def test_no_decision_names_why_and_an_unreadable_one_is_unknown(self) -> None:
        source = (ROOT / "scripts" / "mezmo_setup.py").read_text(encoding="utf-8")
        for line in ('f"Governance for {label}: ', 'f"  This session still uses ', "f\"Mezmo MCP:  {'connected' if "
                     "connected else 'not connected'}\""):
            self.assertIn(line, source)
        for name, text in (("skill", self.skill), ("guide", self.guide)):
            with self.subTest(text=name):
                self.assertIn("did not check the call", text)
                for shown in ("`Governance for <host>: off`", "`This session still uses ...`",
                              "has not loaded the plugin's hooks", "`Mezmo MCP: not connected`", "/reload-plugins"):
                    self.assertIn(shown, text)
                self.assertIn("the result is unknown, not a pass", text)
                self.assertIn("couldn't show the decision, and don't say the session is governed", text)

    def test_the_skill_judges_the_live_session_with_bare_status(self) -> None:
        # status --mcp-url reports the override as the source, so it never says the session uses another URL.
        step = self.setup[self.setup.index("### Already governed"):self.setup.index("### Preview what setup changes")]
        self.assertIn('```bash python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status ```', step)
        self.assertIn("Run status again, with no `--mcp-url`", self.skill)
        self.assertNotIn("status --mcp-url", self.skill + step)
        self.assertIn("Run it with no `--mcp-url`", step)
        self.assertIn("`This session still uses <url>` line follows: then the session still goes to that URL", step)
        skip = step[step.index("Skip to the first governed call"):]
        self.assertIn("this session goes to that environment", skip)
        self.assertIn("no `This session still uses` line", skip)
        self.assertIn("never skip setup", skip)
        # After setup, a new session, not /reload-plugins: the session keeps the URL it started with.
        for name, text in (("skill", self.setup), ("guide", self.guide)):
            with self.subTest(text=name):
                self.assertIn("`/reload-plugins` is not enough after setup for another environment", text)
        guide = self.guide[self.guide.index("## Claude Code"):self.guide.index("## Codex")]
        self.assertIn("Run the plugin's status, with no `--mcp-url`", guide)
        self.assertIn("never skip setup", guide)

    def test_the_guide_installs_each_plugin_with_its_readmes_commands(self) -> None:
        commands = {
            "claude-code": ("claude plugin marketplace add mezmo/agent-plugins", "claude plugin install mezmo@mezmo",
                            "/plugin marketplace add mezmo/agent-plugins", "/plugin install mezmo@mezmo"),
            "codex": ("codex plugin marketplace add mezmo/agent-plugins", "codex plugin add mezmo@mezmo"),
        }
        for plugin, lines in commands.items():
            readme = (self.REPO / plugin / "README.md").read_text(encoding="utf-8")
            for line in lines:
                with self.subTest(command=line):
                    self.assertIn(line, self.guide)
                    self.assertIn(line, readme)
        self.assertIn("/mezmo:setup governance", self.guide)
        self.assertIn("~/.mezmo/bin/mezmo-setup --governance on", self.guide)
        # The old Codex plugin has the skill too, and its saved command stops working once that plugin is gone.
        codex = " ".join(self.guide[self.guide.index("## Codex"):self.guide.index("## Other agent")].split())
        self.assertIn("If `codex plugin list` shows `mezmo-governance@mezmo`, the plugin's old name", codex)
        self.assertIn("tree/main/codex#upgrading", codex)
        self.assertIn("If that file doesn't exist yet, or the old plugin wrote it, the `mezmo-setup` skill gives", codex)
        self.assertIn("echo mezmo-check-<nonce>", self.guide)

    QUESTION = '"Do you already have a Mezmo account?"'

    def test_both_texts_ask_about_the_account_and_offer_both_paths(self) -> None:
        # The operator's ruling: never assume signup. One flow forks at the question and joins at the token.
        for name, text, start, end in (("skill", self.setup, "## 4. ", "## 5. "),
                                       ("guide", self.guide, "## 2. A Mezmo account", "## 3. ")):
            with self.subTest(text=name):
                account = text[text.index(start):]
                account = account[:account.index(end)]
                self.assertIn(self.QUESTION, account)
                self.assertIn("Never assume the person needs to sign up, and never skip the question", account)
                existing, new = account.index("An existing account:"), account.index("A new account:")
                token = account.index("**User Preferences > Access Tokens**")
                # The question comes before either path, and both paths come before the shared token step.
                self.assertLess(account.index(self.QUESTION), min(existing, new))
                self.assertLess(max(existing, new), token)
                self.assertIn("signs in to the Mezmo web app", account[existing:new])
                # Setup keeps a saved service token for Governance (sd:14195): a switch or a refusal moves it.
                self.assertIn("`Governance for <host> sends: the governance service token`", account[existing:new])
                self.assertIn("setup keeps it there", account[existing:new])
                self.assertIn("only when the person asks for that, or when Mezmo refuses the service token",
                              account[existing:new])
                self.assertNotIn("older setup", account)
                self.assertIn("verifies their email", account[new:token])
                self.assertIn("ask them for an invite rather than start a new account", account[new:token])
                # Setup registers a new agent with no policy of its own, so an existing account's policy does not
                # spare it the no-default-policy stop: an admin sets a default or assigns the agent a policy.
                self.assertNotIn("already has a Governance policy", text)
                self.assertIn("This holds for an existing account too.", text)
        # The line both texts point at is the one status prints.
        source = (ROOT / "scripts" / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn('f"Governance for {label} sends: {what}"', source)
        self.assertIn('"the governance service token"', source)
        # Both agents' sections reach the token through the question.
        for agent in ("## Claude Code", "## Codex"):
            section = self.guide[self.guide.index(agent):]
            section = section[:section.index("## ", 3)]
            self.assertIn("as in section 2: ask the account question first", section)

    def test_the_guide_links_all_plugins_and_every_other_agent(self) -> None:
        self.assertIn("[All plugins](https://github.com/mezmo/agent-plugins#readme)", self.guide)
        other = self.guide[self.guide.index("## Other agent"):self.guide.index("## Rules after setup")]
        self.assertIn("get Mezmo Governance only, with no ledger", other)
        # Strands is the exception: its README takes the personal access token for the ledger.
        self.assertIn("(Python)](" + self.GITHUB + "strands) can also record the ledger", other)
        strands = (self.REPO / "strands" / "README.md").read_text(encoding="utf-8")
        self.assertIn("MEZMO_PERSONAL_ACCESS_TOKEN` | Required for Ledger", strands)
        adapters = {path.parent.name for path in self.REPO.glob("*/README.md")} - {"claude-code", "codex", "examples"}
        linked = {part.split(")", 1)[0] for part in other.split("](" + self.GITHUB)[1:]}
        self.assertEqual(linked, adapters)

    def test_the_guide_keeps_policy_apply_with_the_person_and_names_the_mcp_skills(self) -> None:
        rules = self.guide[self.guide.index("## Rules after setup"):self.guide.index("## Skills without the plugin")]
        for words in ("`./mezmo-governance policy apply`", "`MEZMO_GOVERNANCE_ADMIN_KEY`",
                      "By itself it prints a plan and changes nothing",
                      "With `--yes` it opens a draft in Mezmo, writes the rules into it and stops",
                      "It never publishes, creates or assigns a policy",
                      "Only the person who opened a draft can accept it", "Never run `policy apply` yourself"):
            self.assertIn(words, rules)
        # The README and the command say the same: apply opens a draft and never publishes.
        readme = " ".join((self.REPO / "README.md").read_text(encoding="utf-8").split())
        self.assertIn("Mezmo lets only the person who opened a draft accept it", readme)
        self.assertIn("It never publishes", readme)
        self.assertIn("### Set up rules", (self.REPO / "README.md").read_text(encoding="utf-8"))
        skills = self.guide[self.guide.index("## Skills without the plugin"):]
        self.assertIn("The Mezmo MCP serves skills, such as `investigate-error-spike`, to agents that don't have the"
                      " plugin. Claude Code 2.1.331 or later reads them.", skills)
        # The name is the one the investigate skills hand off to.
        self.assertIn("investigate-error-spike", INVESTIGATE.read_text(encoding="utf-8"))

    HAND_OVER = ("Setup never takes the token in the chat: tell the person to copy it when setup asks, and setup "
                 "reads it from the clipboard or prints a command that asks for it at a hidden prompt in their own "
                 "terminal. A token pasted in the chat stays in the conversation's transcript, goes to the model "
                 "provider and stays in the local session log.")

    def test_claude_texts_hand_the_token_over_by_clipboard_not_the_chat(self) -> None:
        # /mezmo:setup reads the token from the clipboard or a hidden prompt and never offers the chat
        # (setup/SKILL.md): the texts say so, and why, and no longer send the person to a file.
        setup = " ".join((ROOT / "skills" / "setup" / "SKILL.md").read_text(encoding="utf-8").split())
        self.assertIn("Never ask for a token in the chat, and never offer that", setup)
        self.assertIn("--from-clipboard", setup)
        self.assertIn("a hidden prompt in the user's own terminal", setup)
        guide = " ".join(self.guide[self.guide.index("## Claude Code"):self.guide.index("## Codex")].split())
        self.assertIn(self.HAND_OVER, guide)
        self.assertNotIn("pick the private file", guide)
        self.assertNotIn("asks the person for it itself, through a private file", self.guide)
        self.assertNotIn("Claude Code through a private file", self.guide)

    def test_the_guide_says_who_hands_over_the_token_and_what_only_the_person_may_do(self) -> None:
        self.assertIn("Codex asks at a prompt that shows nothing. Claude Code reads it from the clipboard, or from "
                      "a hidden prompt the person runs in their own terminal", self.guide)
        self.assertIn("In Claude Code you run setup yourself, through the plugin's `setup` skill, which asks the"
                      " person before it writes. In Codex, setup runs in the person's own terminal", self.guide)
        self.assertIn("Turning Governance or the ledger off, removing the setup, and moving to an environment or account"
                      " that Governance doesn't check are for the person alone", self.guide)
        self.assertIn("registers an agent for it", self.guide)
        # What the guide says matches the code: the file, the hidden prompt, and the agent with no policy.
        setup = " ".join((ROOT / "skills" / "setup" / "SKILL.md").read_text(encoding="utf-8").split())
        self.assertIn("Pass new tokens through the clipboard", setup)
        self.assertIn("On the personal access token, it registers an agent for the token, named for this user and"
                      " machine, with no policy", setup)
        codex = (self.REPO / "codex" / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn("mezmo_settings.ask_hidden(", codex)
        source = (ROOT / "scripts" / "mezmo_settings.py").read_text(encoding="utf-8")
        self.assertIn('request = {"name": name, "instance_id": instance_id}', source)
        self.assertNotIn('request["policy_id"]', source)


class TestSkillTests(unittest.TestCase):
    def test_it_finds_the_plugins_tools_and_says_to_reload_not_restart(self) -> None:
        text = " ".join((ROOT / "skills" / "test" / "SKILL.md").read_text(encoding="utf-8").split())
        step = text[text.index("4. Check whether this session has the MCP tools"):text.index("## Telemetry")]
        # The Ledger read is on the server in every region; the investigation tools are not yet.
        self.assertIn("`mcp__plugin_mezmo_mezmo__list_ledger_entries`", step)
        self.assertIn("Run /reload-plugins", step)
        self.assertNotIn("Restart Claude Code", step)


class CredentialDocsTests(unittest.TestCase):
    """The user docs say which token governance, the ledger and MCP take, how to choose and switch,
    which goes when both are saved, the old-server fallback, and how to delete one (sd:14195)."""

    @staticmethod
    def flat(path: Path) -> str:
        return " ".join(path.read_text(encoding="utf-8").split())

    def test_each_readme_covers_every_credential_rule(self) -> None:
        commands = {
            ROOT / "README.md": "set --governance on --governance-credential service-token",
            ROOT.parent / "codex" / "README.md": "--governance-credential pat",
        }
        for path, switch in commands.items():
            with self.subTest(path=path.name, parent=path.parent.name):
                text = self.flat(path)
                for rule in ("`sts_...`", "`sta_...`", "**Settings > Organization > API Keys**",
                             "**User Preferences > Access Tokens**", switch,
                             "With both saved and none recorded" if "codex" in str(path)
                             else "Both saved, no choice recorded",
                             "ai-governance-service 9.18.0", "never deletes a token you didn't ask",
                             "security delete-generic-password -s mezmo -a",
                             "secret-tool clear service mezmo account", "rm ~/.mezmo/keys/",
                             "sends: the governance service token", ", while it is saved"):
                    self.assertIn(rule, text)

    def test_the_codex_skill_lets_the_agent_pass_the_credential_flags(self) -> None:
        # Round 7 (sd:14195): "Add nothing else" once kept the agent from the flags the README documents.
        text = self.flat(ROOT.parent / "codex" / "skills" / "mezmo-setup" / "SKILL.md")
        allowed = text[text.index("Add `--ledger off`"):text.index("Add nothing else")]
        for flag in ("--governance-credential pat", "--governance-credential service-token",
                     "--governance-key-file <path>"):
            self.assertIn(flag, allowed)

    def test_each_skill_names_both_tokens_and_the_old_server_fallback(self) -> None:
        for path in (SKILL, ROOT / "skills" / "test" / "SKILL.md",
                     ROOT.parent / "codex" / "skills" / "mezmo-setup" / "SKILL.md"):
            with self.subTest(path=str(path.relative_to(ROOT.parent))):
                text = self.flat(path)
                self.assertIn("Settings > Organization > API Keys", text)
                self.assertNotIn("older setup", text)
        self.assertIn("ai-governance-service 9.18.0", self.flat(SKILL))
        # The Codex skill names no version number (codex test_setup.SkillTests).
        self.assertIn("older Mezmo server that refuses the personal access token an agent",
                      self.flat(ROOT.parent / "codex" / "skills" / "mezmo-setup" / "SKILL.md"))
        self.assertIn("`Governance for <host> sends: the personal access token`",
                      self.flat(ROOT / "skills" / "test" / "SKILL.md"))


class InvestigateSkillTests(unittest.TestCase):
    def test_the_investigation_tools_are_pre_approved_under_both_server_names(self) -> None:
        front = INVESTIGATE.read_text(encoding="utf-8").split("---\n", 2)[1]
        allowed = front.split("allowed-tools:\n", 1)[1].splitlines()
        tools = ("open_investigation", "get_investigation", "list_investigations", "add_investigation_finding",
                 "close_investigation", "reopen_investigation")
        self.assertEqual(
            [line.strip()[2:] for line in allowed],
            [f"mcp__{server}__{tool}" for server in ("plugin_mezmo_mezmo", "mezmo") for tool in tools],
        )
        self.assertNotIn("Bash(", front)

    def test_both_investigate_skills_follow_the_tools(self) -> None:
        for path in (INVESTIGATE, CODEX_INVESTIGATE):
            with self.subTest(path=path.parent.name):
                body = " ".join(path.read_text(encoding="utf-8").split("---\n", 2)[2].split())
                order = [body.index(heading) for heading in (
                    "## 1. Open", "## 2. Read before changing anything", "## 3. Work the incident", "## 4. Record",
                    "## 5. Close", "## 6. No investigation tools",
                )]
                self.assertEqual(order, sorted(order))
                for words in (
                    "`open_investigation`", "as `reference`", "`choose`", "ask the user whether to create it", "`url`",
                    "Before any other work, ask the user whether to reopen it", "`get_investigation`", "`Ledger call 14.`",
                    "`add_investigation_finding`", "`cites`", "Cite only those", "Don't run a call again to cite it",
                    "`links`", "`headline`", "`close_investigation`", "`resolved`", "`no_action`", "`summary`",
                    "`cause` and `fix`", "`rests_on`", "not enabled for this account's region yet",
                    "User Preferences > Access Tokens",
                ):
                    self.assertIn(words, body)

    def test_both_investigate_skills_read_the_investigation_with_get_investigation(self) -> None:
        # The open reply carries findings_total and no findings; get_investigation pages them.
        sections = []
        for path in (INVESTIGATE, CODEX_INVESTIGATE):
            text = path.read_text(encoding="utf-8")
            start = text.index("## 2. Read before changing anything")
            sections.append(text[start:text.index("## 3.", start)])
        self.assertEqual(sections[0], sections[1])
        section = " ".join(sections[0].split())
        for words in ("`findings_total`", "call `get_investigation`", "`findings_next_cursor` as `findings_cursor`"):
            self.assertIn(words, section)
        self.assertNotIn("latest findings", section)

    def test_both_investigate_skills_take_closing_times_from_the_record(self) -> None:
        # A closing once said its checks ran at 19:45 when the entries said 19:42.
        for path in (INVESTIGATE, CODEX_INVESTIGATE):
            with self.subTest(path=path.parent.name):
                text = " ".join(path.read_text(encoding="utf-8").split())
                self.assertIn("Take any time you write from the investigation's activity", text)
                self.assertIn("never from memory, or leave times out", text)

    def test_both_investigate_skills_hand_cause_finding_to_the_mcp_skill(self) -> None:
        # The MCP serves investigate-error-spike; both names say "investigate".
        for path in (INVESTIGATE, CODEX_INVESTIGATE):
            with self.subTest(path=path.parent.name):
                raw = path.read_text(encoding="utf-8")
                description = raw.split("\ndescription: ", 1)[1].split("\n", 1)[0]
                # Open first: an error-spike incident must still route here.
                self.assertIn("open it here first, then find the cause", description)
                # An unquoted ": " makes the YAML frontmatter invalid.
                self.assertNotIn(": ", description)
                self.assertIn("`investigate-error-spike`", " ".join(raw.split()))




class OffSkillTests(unittest.TestCase):
    """While governance blocks every call, /mezmo:setup's Bash steps are blocked too. /mezmo:off runs its
    one command as the command expands, which no hook sees. Only the user can run it: Claude can't invoke it."""

    COMMAND = 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" off'

    def setUp(self) -> None:
        text = (ROOT / "skills" / "off" / "SKILL.md").read_text(encoding="utf-8")
        _, self.front, self.body = text.split("---\n", 2)

    def test_only_the_user_can_run_it_and_it_runs_one_command(self) -> None:
        self.assertIn("disable-model-invocation: true\n", self.front)
        self.assertIn("name: off\n", self.front)
        # Exactly the one command, bare or with its argument, and nothing else, is allowed.
        allowed = [line.strip()[2:] for line in self.front.splitlines() if line.strip().startswith("- ")]
        self.assertEqual(allowed, [f"Bash({self.COMMAND})", f"Bash({self.COMMAND} *)"])
        self.assertEqual(self.body.count("!`"), 1)
        self.assertIn(f"!`{self.COMMAND} $ARGUMENTS`", self.body)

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
                self.assertIn("/mezmo:off", message)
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
        self.assertNotIn("/mezmo:off", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
