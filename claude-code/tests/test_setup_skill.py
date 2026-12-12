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

    def test_no_token_goes_in_a_command_line(self) -> None:
        self.assertNotIn("--key ", self.text.replace("--key-file", ""))
        self.assertNotIn("--use-saved-key", self.text)


class GetStartedTests(unittest.TestCase):
    """The Set up Mezmo guide and the get-started skill: an agent told only "set up Mezmo" reaches a governed call.
    Setup owns the token: neither text takes one in the chat or puts one in a command."""

    REPO = ROOT.parent
    GUIDE = REPO / "docs" / "set-up-mezmo.md"
    GITHUB = "https://github.com/mezmo/agent-plugins/tree/main/"

    def setUp(self) -> None:
        raw = (ROOT / "skills" / "get-started" / "SKILL.md").read_text(encoding="utf-8")
        _, self.front, body = raw.split("---\n", 2)
        self.skill = " ".join(body.split())
        self.guide = " ".join(self.GUIDE.read_text(encoding="utf-8").split())

    def test_neither_text_takes_a_token(self) -> None:
        for name, text in (("skill", self.skill), ("guide", self.guide)):
            with self.subTest(text=name):
                self.assertIn("Never ask for a token in the chat, and never put one in a command.", text)
                for never in ("--key-file", "save-key", "--key ", "--governance-key-file", "MEZMO_GOVERNANCE_TOKEN="):
                    self.assertNotIn(never, text)
                self.assertIn("**User Preferences > Access Tokens**", text)
                # Setup registers the agent with no policy. Its own FAIL lines (mezmo_settings.py) name the fix:
                # an admin sets a default, or assigns a policy to an agent registered earlier.
                self.assertIn("a Mezmo admin sets one in Mezmo Governance, or assigns the agent a policy if it is already registered", text)

    def test_the_skill_hands_the_person_setup_and_runs_only_status(self) -> None:
        # Claude may pick it for "set up Mezmo"; /mezmo:setup stays the person's to type.
        self.assertNotIn("disable-model-invocation", self.front)
        allowed = [line.strip()[2:] for line in self.front.splitlines() if line.strip().startswith("- ")]
        # Status, and the two read-only Mezmo MCP reads of Governance decisions: nothing that changes state.
        self.assertEqual(allowed, ['Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status*)',
                                   "mcp__plugin_mezmo_mezmo__list_governance_decision",
                                   "mcp__plugin_mezmo_mezmo__get_governance_decision"])
        self.assertIn("/mezmo:setup governance", self.skill)
        self.assertIn("You can't run `/mezmo:setup`: only the person can type it.", self.skill)
        self.assertIn("/mezmo:governance-off", self.skill)
        setup = " ".join((ROOT / "skills" / "setup" / "SKILL.md").read_text(encoding="utf-8").split())
        self.assertIn("disable-model-invocation: true", setup)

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
        import subprocess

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
        step = self.skill[self.skill.index("## 1. "):self.skill.index("## 2. ")]
        self.assertIn("With none named, it is the one status's `MCP URL:` line shows, which is what setup uses", step)
        self.assertIn("production, `https://mcp.mezmo.com/mcp`, only when that line says `(default)`", step)
        self.assertIn("this session goes to that environment", step)
        self.assertNotIn("With none named, the environment is production", self.skill)
        self.assertIn("only for an environment they named that differs from status's `MCP URL:` line", self.skill)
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
            "skill": (steps(self.skill, r"## (\d)\. "), 1, r"Skip to step (\d)", r"start again at step (\d)"),
        }
        for name, (numbered, status, skip, again) in flows.items():
            with self.subTest(text=name):
                first_call = next(n for n, body in numbered.items() if "first governed call" in body.lower())
                restart = next(n for n, body in numbered.items() if "starts a new session, which reads" in body)
                # From status, a governed session skips straight to the call.
                self.assertEqual(int(re.search(skip, numbered[status]).group(1)), first_call)
                # A new session goes back to status, which skips to the call: never to the restart again.
                self.assertEqual(int(re.search(again, numbered[restart]).group(1)), status)
                self.assertNotEqual(first_call, restart)
                self.assertGreater(first_call, restart)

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
        step = self.skill[self.skill.index("## 1. "):self.skill.index("## 2. ")]
        self.assertIn('```bash python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status ```', step)
        self.assertNotIn("status [--mcp-url", self.skill)
        self.assertNotIn("status --mcp-url", self.skill)
        self.assertIn("Run it with no `--mcp-url`", step)
        self.assertIn("`This session still uses <url>` line follows: then the session still goes to that URL", step)
        skip = step[step.index("Skip to step 5 only when"):]
        self.assertIn("this session goes to that environment", skip)
        self.assertIn("no `This session still uses` line", skip)
        self.assertIn("never skip setup", skip)
        self.assertIn("setup with its `--mcp-url`, then a new session", skip)
        # After setup, a new session, not /reload-plugins: the session keeps the URL it started with.
        for name, text in (("skill", self.skill), ("guide", self.guide)):
            with self.subTest(text=name):
                self.assertIn("`/reload-plugins` is not enough after setup for another environment", text)
        guide = self.guide[self.guide.index("## Claude Code"):self.guide.index("## Codex")]
        self.assertIn("Run the plugin's status, with no `--mcp-url`", guide)
        self.assertIn("never skip setup", guide)

    def test_the_guide_installs_each_plugin_with_its_readmes_commands(self) -> None:
        commands = {
            "claude-code": ("claude plugin marketplace add mezmo/agent-plugins", "claude plugin install mezmo@mezmo",
                            "/plugin marketplace add mezmo/agent-plugins", "/plugin install mezmo@mezmo"),
            "codex": ("codex plugin marketplace add mezmo/agent-plugins", "codex plugin add mezmo-governance@mezmo"),
        }
        for plugin, lines in commands.items():
            readme = (self.REPO / plugin / "README.md").read_text(encoding="utf-8")
            for line in lines:
                with self.subTest(command=line):
                    self.assertIn(line, self.guide)
                    self.assertIn(line, readme)
        self.assertIn("/mezmo:setup governance", self.guide)
        self.assertIn("~/.mezmo/bin/mezmo-setup --governance on", self.guide)
        self.assertIn("Don't run setup yourself.", self.guide)
        self.assertIn("echo mezmo-check-<nonce>", self.guide)

    QUESTION = '"Do you already have a Mezmo account?"'

    def test_both_texts_ask_about_the_account_and_offer_both_paths(self) -> None:
        # The operator's ruling: never assume signup. One flow forks at the question and joins at the token.
        for name, text in (("skill", self.skill), ("guide", self.guide)):
            with self.subTest(text=name):
                account = text[text.index("## 2. A Mezmo account"):]
                account = account[:account.index("## 3. ")]
                self.assertIn(self.QUESTION, account)
                self.assertIn("Never assume the person needs to sign up, and never skip the question", account)
                existing, new = account.index("An existing account:"), account.index("A new account:")
                token = account.index("**User Preferences > Access Tokens**")
                # The question comes before either path, and both paths come before the shared token step.
                self.assertLess(account.index(self.QUESTION), min(existing, new))
                self.assertLess(max(existing, new), token)
                self.assertIn("signs in to the Mezmo web app", account[existing:new])
                self.assertIn("governance service token for", account[existing:new].lower())
                self.assertIn("setup moves Governance to the personal access token", account[existing:new])
                self.assertIn("verifies their email", account[new:token])
                self.assertIn("ask them for an invite rather than start a new account", account[new:token])
                # Setup registers a new agent with no policy of its own, so an existing account's policy does not
                # spare it the no-default-policy stop: an admin sets a default or assigns the agent a policy.
                self.assertNotIn("already has a Governance policy", text)
                self.assertIn("a Mezmo admin sets one in Mezmo Governance, or assigns the agent a policy if it is already registered", text)
                self.assertIn("This holds for an existing account too.", text)
        # The older-setup line the skill points at is the one status prints.
        source = (ROOT / "scripts" / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn('f"Governance service token for {label}, from an older setup: {shown}"', source)
        self.assertIn("`Governance service token for <host>, from an older setup`", self.skill)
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

    PICK_FILE = ("When setup asks how to hand over the token, tell the person to pick the private file, and never to "
                 "paste the token in the chat: a pasted token stays in the conversation's transcript, goes to the "
                 "model provider and stays in the local session log.")

    def test_claude_texts_tell_the_person_to_pick_the_private_file_not_the_chat(self) -> None:
        # /mezmo:setup still offers the chat (setup/SKILL.md): the texts must not promise private entry, but tell the
        # person which choice to make, and why.
        setup = " ".join((ROOT / "skills" / "setup" / "SKILL.md").read_text(encoding="utf-8").split())
        self.assertIn("**Or paste it in the chat.**", setup)
        self.assertIn("**Recommended: fill the file yourself.**", setup)
        guide = " ".join(self.guide[self.guide.index("## Claude Code"):self.guide.index("## Codex")].split())
        for name, text in (("skill", self.skill), ("guide", guide)):
            with self.subTest(text=name):
                self.assertIn(self.PICK_FILE, text)
        for name, text in (("skill", self.skill), ("guide", self.guide)):
            with self.subTest(promise=name):
                self.assertNotIn("asks the person for it itself, through a private file", text)
                self.assertNotIn("Claude Code through a private file", text)

    def test_the_guide_says_who_hands_over_the_token_and_that_claude_never_runs_setup(self) -> None:
        self.assertIn("Codex asks at a prompt that shows nothing. Claude Code offers a private file or the chat, so "
                      "tell the person to pick the file", self.guide)
        self.assertIn("In Claude Code `/mezmo:setup` is for the person only: you never run it.", self.guide)
        self.assertIn("registers an agent for it", self.guide)
        # What the guide says matches the code: the file, the hidden prompt, and the agent with no policy.
        setup = " ".join((ROOT / "skills" / "setup" / "SKILL.md").read_text(encoding="utf-8").split())
        self.assertIn("Pass new tokens through a private file", setup)
        self.assertIn("It registers an agent for the token, named for this user and machine, with no policy", setup)
        codex = (self.REPO / "codex" / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn("getpass.getpass(", codex)
        source = (ROOT / "scripts" / "mezmo_settings.py").read_text(encoding="utf-8")
        self.assertIn('request = {"name": name, "instance_id": instance_id}', source)
        self.assertNotIn('request["policy_id"]', source)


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
