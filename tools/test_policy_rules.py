"""./mezmo-governance policy apply --rules FILE against the mock's agents, policies, revisions and channels.

One test or subtest per row of the failure table in the pull request: each write the command makes, what a
failure there leaves, and what the next run does.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import mock_governance  # noqa: E402
import policy_rules  # noqa: E402
from test_mezmo_governance_cli import ADMIN, LAUNCHER, CliTestCase  # noqa: E402

# A value a person typed into a rule, which no output line may show.
TYPED = "typed-value-7c41e09a"
BASH = {"op": "eq", "value": "Bash"}
SPACE = {"op": "eq", "value": "claude_code"}


def rule(recourse: str, tool: dict = BASH, **more: object) -> dict:
    return {"recourse": recourse, "tool": tool, "namespace": SPACE, **more}


class RulesCase(CliTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.governance = mock_governance.governance_state()
        server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler([], [], self.governance))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}/v3/governance"
        self.env["MEZMO_GOVERNANCE_ADMIN_KEY"] = ADMIN
        (self.mock_policy,) = self.governance["policies"]
        (self.seeded,) = self.mock_policy["rules"]
        (self.agent,) = self.governance["agents"]
        self.mock_policy["hitl_approval_channels"] = [{"type": "slack", "hook_id": "hook-example-1"}]

    def file(self, rules: list, default: str = "approval_required", name: str = "starter.json", **more: object) -> str:
        # The seeded probe rule is in every file unless a test leaves it out, so it is no conflict.
        content = {"agent": self.agent["name"], "default_action": {"recourse": default}, "rules": rules, **more}
        (self.tmp / name).write_text(json.dumps(content))
        return name

    def with_probe(self, *rules: dict) -> list:
        return [self.seeded["definition"], *rules]

    def apply(self, *args: str) -> subprocess.CompletedProcess:
        result = self.cli("policy", "apply", "--url", self.base, *args, stdin="")
        self.assertNotIn(ADMIN, result.stdout + result.stderr)
        self.assertNotIn(TYPED, result.stdout + result.stderr)
        return result

    def revision(self) -> str:
        """The revision the plan prints: the agent's policy's, or none."""
        found = [item for item in self.governance["policies"] if item["policy_id"] == self.agent["policy_id"]]
        return found[0]["revision_id"] if found else f"none:{self.agent['agent_id']}"

    def token(self, path: str, *args: str) -> str:
        """What a preview with the same flags prints for --expect-revision, read with the mock's set failures
        held back and its calls left out. A plan that prints none, refused or with nothing to change, gets
        the revision with a digest no plan has: --yes refuses it, as no person reviewed that plan."""
        held = {name: self.governance[name] for name in ("fail", "lose", "cut", "land", "on", "raw")}
        calls = len(self.governance["calls"])
        self.governance.update(fail={}, lose=set(), cut=set(), land={}, on={}, raw={})
        try:
            shown = self.apply("--rules", path, *args).stdout
        finally:
            self.governance.update(held)
            del self.governance["calls"][calls:]
        found = re.search(r"--expect-revision (\S+)", shown)
        return found.group(1) if found else f"{self.revision()}@unreviewed"

    def apply_yes(self, path: str, *args: str) -> subprocess.CompletedProcess:
        return self.apply("--rules", path, "--yes", "--expect-revision", self.token(path, *args), *args)

    def writes(self) -> list:
        return [(method, path) for method, path, _, _ in self.governance["calls"] if method != "GET"]

    def bodies(self, method: str) -> list:
        return [body for call, _, _, body in self.governance["calls"] if call == method]

    def held(self) -> dict:
        """The open draft apply wrote and left for a person to accept."""
        return self.governance["drafts"][self.mock_policy["draft"]]

    def accept(self) -> None:
        """Accept the open draft, as a person does in Mezmo: policy apply stops before this step."""
        root = f"{self.base}/policy/{self.mock_policy['policy_id']}"
        request = Request(root, data=json.dumps({"draft_id": self.mock_policy["draft"]}).encode(), method="PATCH",
                          headers={"Authorization": f"Token {ADMIN}", "Content-Type": "application/json"})
        with build_opener(ProxyHandler({})).open(request, timeout=10) as response:
            response.read()

    def fresh_agent(self) -> None:
        """A fresh trial's agent: no policy assigned."""
        self.agent["policy_id"] = None


class DraftStopTests(RulesCase):
    """LOG-25744: apply --rules writes a draft and stops; it never publishes, creates or assigns a policy."""

    def test_apply_yes_leaves_the_written_draft_unpublished(self) -> None:
        before = (self.mock_policy["revision_id"], json.dumps(self.mock_policy["rules"]))
        result = self.apply_yes(self.file(self.with_probe(rule("deny"))))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("PATCH", [method for method, _ in self.writes()])
        self.assertEqual((self.mock_policy["revision_id"], json.dumps(self.mock_policy["rules"])), before)
        draft = self.mock_policy["draft"]
        self.assertTrue(draft)
        self.assertIn("deny", [item["recourse"] for item in self.governance["drafts"][draft]["rules"]])
        self.assertIn(f"draft {draft} holds the plan, unpublished: accept it in Mezmo", result.stdout)

    def test_only_the_key_that_opened_the_draft_can_accept_it(self) -> None:
        """Darin on #84: Mezmo refuses anyone but the draft's opener (EHELD), so the stop names whose key accepts."""
        result = self.apply_yes(self.file(self.with_probe(rule("deny"))))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("signed in as the person whose key ran this", result.stdout)
        root = f"{self.base}/policy/{self.mock_policy['policy_id']}"
        request = Request(root, data=json.dumps({"draft_id": self.mock_policy["draft"]}).encode(), method="PATCH",
                          headers={"Authorization": "Token someone-else", "Content-Type": "application/json"})
        with self.assertRaises(HTTPError) as refused:
            build_opener(ProxyHandler({})).open(request, timeout=10)
        self.assertEqual(refused.exception.code, 409)
        self.assertEqual(json.loads(refused.exception.read())["code"], "EHELD")
        self.assertTrue(self.mock_policy["draft"])
        self.accept()
        self.assertFalse(self.mock_policy["draft"])

    def test_an_agent_with_no_policy_is_refused_and_nothing_is_created_or_assigned(self) -> None:
        self.fresh_agent()
        path = self.file(self.with_probe(rule("deny")))
        for args in ((), ("--yes", "--expect-revision", f"{self.revision()}@unreviewed")):
            with self.subTest(args=args):
                self.governance["calls"].clear()
                result = self.apply("--rules", path, *args)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("has no policy", result.stdout)
                self.assertIn("assigns one in Mezmo", result.stdout)
                self.assertEqual(self.writes(), [])
        self.assertIsNone(self.agent["policy_id"])


class PlanTests(RulesCase):
    def test_a_bad_file_is_refused_by_field_with_zero_writes(self) -> None:
        cases = {
            "bad.json": "{not json " + TYPED,
            "list.json": json.dumps([TYPED]),
            "extra.json": json.dumps({"agent": "x", "default_action": {"recourse": "deny"}, "rules": [], "note": TYPED}),
            "noagent.json": json.dumps({"default_action": {"recourse": "deny"}, "rules": []}),
            "unknown.json": json.dumps({"agent": TYPED, "default_action": {"recourse": "deny"}, "rules": []}),
            "recourse.json": json.dumps({"agent": self.agent["name"], "default_action": {"recourse": TYPED}, "rules": []}),
            "op.json": json.dumps({"agent": self.agent["name"], "default_action": {"recourse": "deny"},
                                   "rules": [rule("allow", {"op": "like", "value": TYPED})]}),
            "rulefield.json": json.dumps({"agent": self.agent["name"], "default_action": {"recourse": "deny"},
                                          "rules": [{**rule("allow"), "rule_id": TYPED}]}),
        }
        for name, text in cases.items():
            with self.subTest(file=name):
                (self.tmp / name).write_text(text)
                result = self.apply("--rules", name)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("FAIL  policy apply:", result.stdout)
                self.assertEqual(self.writes(), [])
        self.assertIn("names no active Mezmo agent", self.apply("--rules", "unknown.json").stdout)
        self.assertIn("rules[0].tool.op", self.apply("--rules", "op.json").stdout)

    def test_a_malformed_channel_is_refused_not_a_crash(self) -> None:
        for at, channel in enumerate(([], {}, "slack", {"type": ["slack"]}, {"type": {"a": 1}}, {"type": None},
                                      {"type": "slack", "hook_id": ["x"]})):
            with self.subTest(channel=channel):
                path = self.file(self.with_probe(), name=f"channel{at}.json", hitl_approval_channels=[channel])
                result = self.apply("--rules", path)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("hitl_approval_channels[0] must be a slack channel", result.stdout)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(self.writes(), [])

    def test_a_number_json_cannot_carry_is_refused(self) -> None:
        # Python reads NaN, Infinity and 1e400 as floats, and json.dumps writes them back as no JSON at all.
        for at, value in enumerate(("NaN", "Infinity", "-Infinity", "1e400", "[1, NaN]")):
            with self.subTest(value=value):
                path = self.file(self.with_probe(rule("deny", args=[{"field": "count", "op": "gt", "value": 0}])),
                                 name=f"number{at}.json")
                (self.tmp / path).write_text((self.tmp / path).read_text().replace('"value": 0', f'"value": {value}'))
                result = self.apply("--rules", path)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("FAIL  policy apply:", result.stdout)
                self.assertNotIn("--expect-revision", result.stdout)
                self.assertEqual(self.writes(), [])

    def test_a_malformed_server_channel_is_shown_not_a_crash(self) -> None:
        self.mock_policy["hitl_approval_channels"] = [{"type": ["slack"], "hook_id": "hook-example-1"}]
        self.governance["channels"].append({"type": {"a": 1}, "hook_id": "hook-odd"})
        result = self.apply("--rules", self.file(self.with_probe()))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("no longer exists", result.stdout)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(self.writes(), [])

    def test_a_missing_file_or_a_fifo_is_refused_without_blocking(self) -> None:
        os.mkfifo(self.tmp / "pipe.json")
        for name in ("missing.json", "pipe.json"):
            with self.subTest(file=name):
                result = self.apply("--rules", name)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("not a readable file", result.stdout)

    def test_without_yes_the_plan_is_printed_and_nothing_is_written(self) -> None:
        path = self.file(self.with_probe(rule("allow", args=[{"field": "command", "op": "eq", "value": TYPED}],
                                              error_message=TYPED)))
        result = self.apply("--rules", path)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(f"target   {self.agent['name']} ({self.agent['agent_id']})", result.stdout)
        self.assertIn(f"revision {self.mock_policy['revision_id']}", result.stdout)
        self.assertIn(f"  same     allow doctor tool eq probe (rule_id {self.seeded['rule_id']})", result.stdout)
        # Every predicate is shown, a typed value only by its length.
        self.assertIn(f"  add      allow claude_code tool eq Bash args command eq ({len(TYPED)} chars)"
                      f" message ({len(TYPED)} chars)", result.stdout)
        self.assertIn("  default  approval_required (was approval_required)", result.stdout)
        self.assertIn(f"--expect-revision {self.mock_policy['revision_id']}", result.stdout)
        self.assertEqual(self.writes(), [])

    def test_the_printed_command_names_the_environment_the_plan_read(self) -> None:
        result = self.apply("--rules", self.file(self.with_probe(rule("deny"))))
        self.assertIn(f"--url {self.base} --rules {(self.tmp / 'starter.json').resolve()} --yes", result.stdout)

    def test_the_printed_command_runs_from_any_folder(self) -> None:
        # A person pastes it in another folder: a ./ launcher or a relative rules path would name nothing there.
        result = self.apply("--rules", self.file(self.with_probe(rule("deny"))))
        command = result.stdout.split("To apply this plan, run: ", 1)[1].strip()
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        ran = subprocess.run(command, shell=True, cwd=elsewhere, env=self.env, capture_output=True, text=True,
                             timeout=120, check=False)
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("ok    policy apply:", ran.stdout)
        self.assertEqual([method for method, _ in self.writes()], ["POST", "PUT"])

    def test_the_printed_command_never_names_another_file(self) -> None:
        # The last mask would print rules-****.json: a command for another file. Print none instead.
        for name in (f"rules-{'0123456789abcdef' * 2}.json", f"rules-{'0123456789abcdef' * 4}.json", "rules\x1b[2K.json"):
            with self.subTest(name=name):
                result = self.apply("--rules", self.file(self.with_probe(rule("deny")), name=name))
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertNotIn("--expect-revision", result.stdout)
                self.assertIn("the apply command is not shown", result.stdout)
                self.assertEqual(self.writes(), [])

    def test_the_printed_command_is_never_broken_by_the_mask(self) -> None:
        # A masked revision or flag value would print a command whose token or plan no longer matches.
        for case, hexed in (("revision", "0123456789abcdef" * 2), ("drop", "0123456789abcdef" * 2),
                            ("revision", "0123456789abcdef" * 4), ("drop", "0123456789abcdef" * 4)):
            with self.subTest(case=case, length=len(hexed)):
                self.setUp()
                args: tuple = ()
                if case == "revision":
                    self.mock_policy["revision_id"] = hexed
                else:
                    args = ("--drop", hexed)
                result = self.apply("--rules", self.file(self.with_probe(rule("deny"))), *args)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertNotIn("--expect-revision", result.stdout)
                self.assertIn("the apply command is not shown", result.stdout)
                self.assertEqual(self.writes(), [])

    def test_a_file_edited_after_the_plan_is_refused(self) -> None:
        # Another rule, or the same content in other bytes: the token binds the file the review read.
        for edit in ("rule", "bytes"):
            with self.subTest(edit=edit):
                path = self.file(self.with_probe(rule("deny")))
                token = self.token(path)
                if edit == "rule":
                    self.file(self.with_probe(rule("allow")))
                else:
                    (self.tmp / path).write_text(json.dumps(json.loads((self.tmp / path).read_text()), indent=2))
                result = self.apply("--rules", path, "--yes", "--expect-revision", token)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("the plan differs from the one reviewed; preview again", result.stdout)
                self.assertEqual(self.writes(), [])

    def test_yes_reports_no_success_for_a_plan_it_did_not_review(self) -> None:
        path = self.file(self.with_probe(rule("deny")))
        reviewed = self.token(path)
        # The file is edited after the review, and someone applies the edited file: the policy holds it now.
        self.file(self.with_probe(rule("allow", {"op": "eq", "value": "Write"})))
        self.assertEqual(self.apply_yes(path).returncode, 0)
        self.accept()
        self.governance["calls"].clear()
        result = self.apply("--rules", path, "--yes", "--expect-revision", reviewed)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertNotIn("ok    policy apply", result.stdout)
        self.assertIn("review the plan again", result.stdout)
        self.assertEqual(self.writes(), [])

    def test_the_token_binds_every_flag_that_changes_the_plan(self) -> None:
        # A token a preview printed applies only the plan that preview showed: another approval channel,
        # a dropped rule or another target agent is a plan nobody reviewed, refused before any write.
        path = first = self.file(self.with_probe(rule("deny")))
        seeded = self.seeded["rule_id"]
        cases = [
            ("--channel after --no-channel", ("--no-channel",), ("--channel", "hook-example-1")),
            ("--no-channel after the policy's", (), ("--no-channel",)),
            ("--drop added", (), ("--drop", seeded)),
            ("--drop left out", ("--drop", seeded), ()),
        ]
        # A file that leaves out the seeded rule and agrees with it keeps it, unless --drop names it.
        keeps = self.file([rule("deny")], default="allow", name="keeps.json")
        for name, previewed, applied in cases:
            with self.subTest(case=name):
                path = keeps if "--drop" in name else first
                token = self.token(path, *previewed)
                self.assertTrue(token.startswith(self.mock_policy["revision_id"] + "@"), token)
                # The same flags apply: the token is good for the plan it came from.
                self.assertNotEqual(self.token(path, *applied), token)
                result = self.apply("--rules", path, "--yes", "--expect-revision", token, *applied)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("FAIL  policy apply: the plan differs from the one reviewed; preview again", result.stdout)
                self.assertEqual(self.writes(), [])
        # The file names its agent by name: another agent under that name since the preview is another target,
        # though it shares the policy, so the revision and the file are the same.
        path = first
        token = self.token(path)
        other = {**self.agent, "agent_id": "a" * 24, "name": "retired"}
        self.governance["agents"].append(other)
        other["name"], self.agent["name"] = self.agent["name"], "renamed"
        result = self.apply("--rules", path, "--yes", "--expect-revision", token)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("the plan differs from the one reviewed; preview again", result.stdout)
        self.assertEqual(self.writes(), [])
        # The token the preview printed, with the same flags, still applies.
        self.assertEqual(self.apply_yes(path).returncode, 0)

    def test_every_file_string_is_checked_for_a_key(self) -> None:
        key = "sts_" + "a1b2c3d4e5f6a7b8"
        cases = {
            "rules[1].tool.value": rule("deny", {"op": "eq", "value": key}),
            "rules[1].tool.value[1]": rule("deny", {"op": "in", "value": ["Bash", key]}),
            "rules[1].namespace.value": {**rule("deny"), "namespace": {"op": "eq", "value": key}},
            "rules[1].args[0].field": rule("deny", args=[{"field": key, "op": "eq", "value": "x"}]),
            "rules[1].code": rule("deny", code=key),
            "rules[1].name": rule("deny", name=key),
        }
        for where, bad in cases.items():
            with self.subTest(where=where):
                result = self.apply("--rules", self.file(self.with_probe(bad)))
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"{where} looks like a Mezmo key", result.stdout)
                self.assertNotIn(key, result.stdout)
        top = {
            "default_action.error_message": {"default_action": {"recourse": "deny", "error_message": key}},
            "default_action.code": {"default_action": {"recourse": "deny", "code": key}},
            "description": {"description": key},
            "hitl_approval_channels[0].hook_id": {"hitl_approval_channels": [{"type": "slack", "hook_id": key}]},
        }
        for where, more in top.items():
            with self.subTest(where=where):
                content = {"agent": self.agent["name"], "default_action": {"recourse": "deny"}, "rules": [], **more}
                (self.tmp / "top.json").write_text(json.dumps(content))
                result = self.apply("--rules", "top.json")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"{where} looks like a Mezmo key", result.stdout)
                self.assertNotIn(key, result.stdout)
        self.assertEqual(self.writes(), [])

    def test_no_channel_writes_no_channel(self) -> None:
        # The policy has hook-example-1 selected: --no-channel must clear it, not keep sending notices there.
        result = self.apply_yes(self.file(self.with_probe(rule("deny"))), "--no-channel")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("no approval notice is sent", result.stdout)
        self.assertNotIn("  channel  ", result.stdout)
        (body,) = self.bodies("PUT")
        self.assertEqual(body["hitl_approval_channels"], [])
        self.accept()
        self.assertEqual(self.mock_policy["hitl_approval_channels"], [])

    def test_no_channel_with_a_channel_is_refused(self) -> None:
        path = self.file(self.with_probe(), hitl_approval_channels=[{"type": "slack", "hook_id": "hook-example-1"}])
        for args in (("--no-channel",), ("--no-channel", "--channel", "hook-example-1")):
            with self.subTest(args=args):
                result = self.apply("--rules", path, *args)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("--no-channel cannot go with a selected channel", result.stdout)

    def test_a_drop_that_already_landed_is_a_note_on_the_rerun(self) -> None:
        result = self.apply("--rules", self.file(self.with_probe()), "--drop", "rule-gone")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("  note     --drop rule-gone names no rule of this policy", result.stdout)

    def test_a_name_with_a_newline_cannot_forge_a_line(self) -> None:
        self.mock_policy["rules"] = [self.seeded, mock_governance.compiled(rule("deny", {"op": "eq", "value": "x\nok    forged"}))]
        result = self.apply("--rules", self.file(self.with_probe(), default="deny"))
        self.assertNotIn("\nok    forged", result.stdout)
        self.assertIn("x\\nok", result.stdout)

    def test_a_malformed_server_rule_is_shown_not_a_crash(self) -> None:
        odd = {"rule_id": "rule-odd", "recourse": "deny",
               "definition": {"recourse": "deny", "tool": "Bash", "namespace": {"op": "in", "value": [["x"]]}, "args": ["x"]}}
        self.mock_policy["rules"] = [self.seeded, odd]
        result = self.apply("--rules", self.file(self.with_probe(), default="deny"))
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("rule_id rule-odd", result.stdout)

    def test_a_policy_shared_with_other_agents_names_them(self) -> None:
        self.governance["agents"].append({"agent_id": mock_governance.object_id(), "name": "Second agent on example.test",
                                          "policy_id": self.mock_policy["policy_id"], "status": "active",
                                          "service_account_id": "sa-2"})
        result = self.apply("--rules", self.file(self.with_probe()))
        self.assertIn("  shared   this policy also governs: Second agent on example.test", result.stdout)

    def test_an_agent_assigned_the_policy_after_the_preview_is_refused(self) -> None:
        # The preview names every agent the policy governs: a token it printed must not apply a change
        # that now reaches an agent the review never saw.
        path = self.file(self.with_probe(rule("deny")))
        token = self.token(path)
        self.governance["agents"].append({"agent_id": mock_governance.object_id(), "name": "Late agent on example.test",
                                          "policy_id": self.mock_policy["policy_id"], "status": "active",
                                          "service_account_id": "sa-3"})
        result = self.apply("--rules", path, "--yes", "--expect-revision", token)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("FAIL  policy apply: the plan differs from the one reviewed; preview again", result.stdout)
        self.assertEqual(self.writes(), [])
        # A fresh preview names the new agent, and its token applies.
        self.assertIn("Late agent on example.test", self.apply("--rules", path).stdout)
        self.assertEqual(self.apply_yes(path).returncode, 0)

    def test_a_kept_rule_whose_outcome_differs_is_refused_unless_dropped(self) -> None:
        cases = (
            # An old deny beats a proposed allow.
            ("deny", [rule("allow")], "approval_required"),
            # A whole-Bash allow defeats an approval default.
            ("allow", [], "approval_required"),
            # A tool allow against a deny default.
            ("allow", [], "deny"),
            # A deny the file's allow default would not give.
            ("deny", [], "allow"),
        )
        for old, rules, default in cases:
            with self.subTest(old=old, default=default):
                kept = mock_governance.compiled(rule(old))
                self.mock_policy["rules"] = [self.seeded, kept]
                self.governance["calls"].clear()
                path = self.file(self.with_probe(*rules), default=default)
                result = self.apply_yes(path)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"conflict rule_id {kept['rule_id']}", result.stdout)
                self.assertIn(f"--drop {kept['rule_id']}", result.stdout)
                self.assertEqual(self.writes(), [])
                result = self.apply_yes(path, "--drop", kept["rule_id"])
                self.assertEqual(result.returncode, 0, result.stdout)
                self.accept()
                self.assertNotIn(kept["rule_id"], [item["rule_id"] for item in self.mock_policy["rules"]])

    def test_a_kept_rule_a_stricter_file_rule_outranks_is_no_conflict(self) -> None:
        # Mezmo takes the most restrictive matched rule: an old Bash allow under the file's Bash deny, or an
        # approval under its deny, gives no call another outcome, so keeping it is no conflict (sd:12820).
        # An allow under an approval that covers only some calls still frees the rest from the default.
        rm = [{"field": "program", "op": "eq", "value": "rm"}]
        cases = (("allow", [rule("deny")], "approval_required", False),
                 ("approval_required", [rule("deny")], "allow", False),
                 ("allow", [rule("approval_required")], "deny", False),
                 ("allow", [rule("deny", args=rm)], "approval_required", True),
                 ("allow", [rule("deny", args=rm)], "allow", False),
                 ("deny", [rule("approval_required")], "deny", True))
        for old, rules, default, conflict in cases:
            with self.subTest(old=old, rules=rules, default=default):
                kept = mock_governance.compiled(rule(old))
                self.mock_policy["rules"] = [self.seeded, kept]
                result = self.apply("--rules", self.file(self.with_probe(*rules), default=default))
                self.assertEqual(result.returncode, 1 if conflict else 0, result.stdout)
                self.assertEqual(f"conflict rule_id {kept['rule_id']}" in result.stdout, conflict, result.stdout)
                if not conflict:
                    self.assertIn(f"  keep     {old} claude_code tool eq Bash (rule_id {kept['rule_id']})",
                                  result.stdout)

    def test_a_kept_rule_the_file_agrees_with_is_no_conflict(self) -> None:
        kept = mock_governance.compiled(rule("deny", {"op": "eq", "value": "Write"}))
        self.mock_policy["rules"] = [self.seeded, kept]
        result = self.apply("--rules", self.file(self.with_probe(), default="deny"))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(f"  keep     deny claude_code tool eq Write (rule_id {kept['rule_id']})", result.stdout)
        self.assertNotIn("conflict", result.stdout)

    def test_a_kept_rule_on_disjoint_arguments_is_no_conflict(self) -> None:
        # A kept deny of rm and the file's allow of ls never match one call: the file's deny default agrees.
        def program(op: str, value: object) -> list:
            return [{"field": "program", "op": op, "value": value}]
        cases = (
            (program("eq", "ls"), False),
            (program("in", ["ls", "cat"]), False),
            # Arguments that can match one call: in shares rm, another field says nothing of program.
            (program("in", ["ls", "rm"]), True),
            ([{"field": "path", "op": "eq", "value": "/tmp"}], True),
            (program("neq", "ls"), True),
        )
        for args, conflict in cases:
            with self.subTest(args=args):
                kept = mock_governance.compiled(rule("deny", args=program("eq", "rm")))
                self.mock_policy["rules"] = [self.seeded, kept]
                result = self.apply("--rules", self.file(self.with_probe(rule("allow", args=args)), default="deny"))
                self.assertEqual(result.returncode, 1 if conflict else 0, result.stdout)
                self.assertEqual(f"conflict rule_id {kept['rule_id']}" in result.stdout, conflict, result.stdout)

    def test_every_rule_keeps_its_id_through_twins_and_a_default_change(self) -> None:
        # Two stored rules with one definition: a map by definition kept one id and wrote the other rule anew.
        args = [{"field": "program", "op": "eq", "value": "rm"}]
        first, second = (mock_governance.compiled(rule("deny", args=args)) for _ in range(2))
        # One copy in the file with another default: the twin it does not pair is matched, call for call, by
        # the file's copy, so it is kept, not a conflict a --drop would remove.
        for copies, default in ((2, "deny"), (1, "allow"), (1, "deny"), (0, "deny")):
            with self.subTest(copies=copies, default=default):
                self.setUp()
                self.mock_policy["rules"] = [self.seeded, first, second]
                path = self.file(self.with_probe(*[rule("deny", args=args)] * copies), default=default)
                result = self.apply_yes(path)
                self.assertEqual(result.returncode, 0, result.stdout)
                (body,) = self.bodies("PUT")
                ids = sorted(str(item.get("rule_id")) for item in body["rules"])
                self.assertEqual(ids, sorted([self.seeded["rule_id"], first["rule_id"], second["rule_id"]]))

    def test_the_files_default_is_written_with_no_drop_needed(self) -> None:
        self.mock_policy["default_action"] = {"recourse": "allow"}
        self.mock_policy["rules"] = []
        result = self.apply_yes(self.file([]))
        self.assertEqual(result.returncode, 0, result.stdout)
        (body,) = self.bodies("PUT")
        self.assertEqual(body["default_action"], {"recourse": "approval_required"})
        self.assertEqual(body["rules"], [])
        self.accept()
        self.assertEqual(self.mock_policy["default_action"]["recourse"], "approval_required")

    def test_a_refusal_the_person_fixes_names_them_and_one_in_mezmo_names_an_admin(self) -> None:
        # Under --json the stop says who fixes it: a refusal of the file or the flags is fixed here; an open
        # draft is finished or deleted in Mezmo.
        kept = mock_governance.compiled(rule("deny"))
        self.mock_policy["rules"] = [self.seeded, kept]
        path = self.file(self.with_probe(rule("deny")), default="deny")
        local = (
            ("--rules", path, "--yes", "--expect-revision", self.token(path, "--drop", kept["rule_id"]), "--drop", kept["rule_id"]),
            ("--rules", path, "--yes", "--expect-revision", f"{self.revision()}@0000"),
            ("--rules", path, "--yes", "--expect-revision", "rev-gone@0000"),
        )
        for args in local:
            with self.subTest(args=args[-1]):
                result = self.apply(*args, "--json")
                self.assertEqual(result.returncode, 1, result.stdout)
                stop = json.loads(result.stdout)
                self.assertEqual(stop["who"], "you", stop)
                self.assertTrue(any(word in stop["needs"] for word in ("--drop", "preview")), stop)
        self.mock_policy["draft"] = "draft-open"
        result = self.apply("--rules", path, "--json")
        stop = json.loads(result.stdout)
        self.assertIn("already open", stop["failed"])
        self.assertEqual(stop["who"], "a Mezmo account owner or admin", stop)

    def test_a_rule_both_in_the_file_and_dropped_is_refused(self) -> None:
        kept = mock_governance.compiled(rule("deny"))
        self.mock_policy["rules"] = [self.seeded, kept]
        result = self.apply_yes(self.file(self.with_probe(rule("deny")), default="deny"), "--drop", kept["rule_id"])
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"rule_id {kept['rule_id']} is both in the file and in --drop", result.stdout)
        self.assertEqual(self.writes(), [])
        self.assertIn(kept, self.mock_policy["rules"])

    def test_one_twin_drops_while_the_other_keeps_its_id(self) -> None:
        # Two stored rules with one definition and one copy in the file: --drop names the twin to remove,
        # in either order, and the other carries the file's copy under its own rule_id.
        first, second = (mock_governance.compiled(rule("deny")) for _ in range(2))
        for dropped, carried in ((second, first), (first, second)):
            with self.subTest(dropped=dropped["rule_id"]):
                self.setUp()
                self.mock_policy["rules"] = [self.seeded, first, second]
                path = self.file(self.with_probe(rule("deny")), default="deny")
                result = self.apply_yes(path, "--drop", dropped["rule_id"])
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"  drop     deny claude_code tool eq Bash (rule_id {dropped['rule_id']})", result.stdout)
                (body,) = self.bodies("PUT")
                ids = sorted(str(item.get("rule_id")) for item in body["rules"])
                self.assertEqual(ids, sorted([self.seeded["rule_id"], carried["rule_id"]]))

    def test_a_default_field_the_file_omits_keeps_the_stored_one(self) -> None:
        stored = {"recourse": "deny", "code": "OWNER_ONLY", "error_message": "Ask the owner"}
        self.mock_policy["default_action"] = dict(stored)
        result = self.apply_yes(self.file(self.with_probe(), default="deny", description="Edited"))
        self.assertEqual(result.returncode, 0, result.stdout)
        (body,) = self.bodies("PUT")
        self.assertEqual(body["default_action"], stored)
        self.assertEqual(self.mock_policy["default_action"], stored)

    def test_a_default_field_the_file_gives_or_clears_is_written(self) -> None:
        stored = {"recourse": "deny", "code": "OWNER_ONLY", "error_message": "Ask the owner"}
        cases = (
            ({"code": "NEW_CODE"}, {"recourse": "deny", "code": "NEW_CODE", "error_message": "Ask the owner"}),
            ({"error_message": None}, {"recourse": "deny", "code": "OWNER_ONLY"}),
            ({"code": ""}, {"recourse": "deny", "error_message": "Ask the owner"}),
            ({"code": None, "error_message": ""}, {"recourse": "deny"}),
        )
        for given, written in cases:
            with self.subTest(given=given):
                self.mock_policy["default_action"] = dict(stored)
                self.governance["calls"].clear()
                path = self.file(self.with_probe(), default_action={"recourse": "deny", **given})
                result = self.apply_yes(path)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("nothing to change", result.stdout)
                # The plan names the field that moves, never its text.
                self.assertIn("  default  deny (was deny); " + ("code" if "code" in given else "message"), result.stdout)
                self.assertNotIn("Ask the owner", result.stdout)
                (body,) = self.bodies("PUT")
                self.assertEqual(body["default_action"], written)
                self.accept()
                self.assertEqual(self.mock_policy["default_action"], written)
                # The same file again finds the policy holds it.
                self.assertIn("nothing to change", self.apply("--rules", path).stdout)

    def test_a_legacy_rule_is_refused_by_id_unless_dropped(self) -> None:
        legacy = {"rule_id": mock_governance.object_id(), "recourse": "deny", "text": "forbid (...);"}
        self.mock_policy["rules"] = [self.seeded, legacy]
        path = self.file(self.with_probe())
        result = self.apply_yes(path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"rule_id {legacy['rule_id']} has no definition", result.stdout)
        self.assertEqual(self.writes(), [])
        self.assertEqual(self.apply_yes(path, "--drop", legacy["rule_id"]).returncode, 0)

    def test_a_key_shaped_value_is_refused_by_field(self) -> None:
        for value in ("sts_" + "a1b2c3d4e5f6a7b8", "0123456789abcdef" * 2, "Bearer " + "x" * 24, ["ok", "f" * 32]):
            with self.subTest(value=value):
                path = self.file(self.with_probe(rule("deny", args=[{"field": "token", "op": "eq", "value": value}])))
                result = self.apply("--rules", path)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertRegex(result.stdout, r"rules\[1\]\.args\[0\]\.value(\[1\])? looks like a Mezmo key")
                self.assertNotIn(str(value[-1] if isinstance(value, list) else value), result.stdout)

    def test_a_git_sha_or_a_digest_is_a_usable_value(self) -> None:
        # A Mezmo key is 32 hex characters; a git SHA has 40, a sha256 digest 64: neither is a key.
        sha, digest = "0123456789abcdef0123" * 2, "0123456789abcdef" * 4
        for value in (sha, digest, f"commit {sha}", [sha, digest]):
            with self.subTest(value=value):
                # The tool condition is printed by its text, an arg value by its size only.
                tool = {"op": "in" if isinstance(value, list) else "eq", "value": value}
                path = self.file(self.with_probe(rule("deny", tool, namespace=tool,
                                                      args=[{"field": "ref", "op": "eq", "value": value}])))
                result = self.apply("--rules", path)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("looks like a Mezmo key", result.stdout)
                # Allowed in a rule, but a long hex run may be a secret: no line shows it.
                self.assertNotIn(sha, result.stdout)
                self.assertNotIn(digest, result.stdout)

    def test_the_same_file_twice_keeps_rule_ids_and_writes_nothing(self) -> None:
        self.mock_policy["rules"] = [self.seeded] + [mock_governance.compiled(rule("deny", {"op": "eq", "value": f"t{n}"}))
                                                     for n in range(248)]
        path = self.file([item["definition"] for item in self.mock_policy["rules"]] + [rule("allow")], default="deny")
        self.assertEqual(self.apply_yes(path).returncode, 0)
        self.accept()
        ids = sorted(item["rule_id"] for item in self.mock_policy["rules"])
        self.assertEqual(len(ids), 250)
        self.governance["calls"].clear()
        result = self.apply("--rules", path)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("nothing to change", result.stdout)
        self.assertEqual(self.writes(), [])
        self.assertEqual(sorted(item["rule_id"] for item in self.mock_policy["rules"]), ids)

    def test_a_description_only_change_is_written(self) -> None:
        rules = self.with_probe()
        channels = [{"type": "slack", "hook_id": "hook-example-1"}]
        result = self.apply("--rules", self.file(rules, name="plain.json", hitl_approval_channels=channels))
        self.assertIn("nothing to change", result.stdout)
        for wanted, stored in (("A new description", "A new description"), ("", None)):
            with self.subTest(description=wanted):
                self.governance["calls"].clear()
                path = self.file(rules, name="described.json", description=wanted, hitl_approval_channels=channels)
                result = self.apply_yes(path)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("nothing to change", result.stdout)
                self.assertIn("  describe ", result.stdout)
                self.accept()
                self.assertEqual(self.mock_policy["description"], stored)
                self.governance["calls"].clear()
                self.assertIn("nothing to change", self.apply("--rules", path).stdout)
                self.assertEqual(self.writes(), [])

    def test_more_than_250_rules_is_refused_before_any_write(self) -> None:
        self.mock_policy["rules"] = [self.seeded] + [mock_governance.compiled(rule("deny", {"op": "eq", "value": f"t{n}"}))
                                                     for n in range(248)]
        kept = [item["definition"] for item in self.mock_policy["rules"]]
        result = self.apply_yes(self.file(kept + [rule("deny", {"op": "eq", "value": "x1"}), rule("deny", {"op": "eq", "value": "x2"})],
                                          default="deny"))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("251 rules, over Mezmo's 250", result.stdout)
        self.assertEqual(self.writes(), [])

    def test_approval_needs_a_selected_channel_that_exists(self) -> None:
        path = self.file(self.with_probe())
        self.mock_policy["hitl_approval_channels"] = []
        result = self.apply_yes(path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("no approval channel is selected", result.stdout)
        self.assertIn("--channel hook-example-1", result.stdout)
        self.assertEqual(self.writes(), [])
        self.mock_policy["hitl_approval_channels"] = [{"type": "slack", "hook_id": "hook-removed"}]
        result = self.apply_yes(path)
        self.assertIn("slack channel hook-removed no longer exists", result.stdout)
        self.assertEqual(self.writes(), [])
        # --no-channel clears the selection, the removed hook with it.
        result = self.apply_yes(path, "--no-channel")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("no approval notice is sent", result.stdout)
        self.accept()
        self.assertEqual(self.mock_policy["hitl_approval_channels"], [])

    def test_an_unknown_channel_option_is_refused(self) -> None:
        result = self.apply("--rules", self.file(self.with_probe()), "--channel", "hook-missing")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("--channel hook-missing is not an available approval channel", result.stdout)

    def test_a_server_error_text_is_not_echoed(self) -> None:
        path = self.file(self.with_probe(rule("deny")))
        for method in ("GET", "PUT"):
            with self.subTest(method=method):
                self.governance["fail"] = {method: 400}
                result = self.apply_yes(path)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("HTTP 400 EMOCK", result.stdout)
                self.assertNotIn("set to fail", result.stdout)

    def test_yes_needs_the_revision_the_plan_printed(self) -> None:
        path = self.file(self.with_probe(rule("deny")))
        result = self.apply("--rules", path, "--yes")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("--yes needs --expect-revision", result.stderr)
        result = self.apply("--rules", path, "--yes", "--expect-revision", "rev-other")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"the policy is at revision {self.mock_policy['revision_id']}, not rev-other", result.stdout)
        self.assertEqual(self.writes(), [])

    def test_rules_options_need_rules(self) -> None:
        for args in (("--drop", "x"), ("--channel", "x"), ("--no-channel",), ("--expect-revision", "x")):
            with self.subTest(args=args):
                result = self.cli("policy", "apply", "--url", self.base, *args, stdin="")
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("only with --rules", result.stderr)
        result = self.cli("policy", "apply", "claude-code", "--rules", "x.json", "--url", self.base, stdin="")
        self.assertEqual(result.returncode, 2)


class DraftTests(RulesCase):
    def setUp(self) -> None:
        super().setUp()
        self.path = self.file(self.with_probe(rule("deny")))
        self.root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"

    def test_a_policy_and_draft_without_a_name_write_nothing(self) -> None:
        # The write sends a name: one neither the policy read nor the draft shows is unknown, never none.
        self.mock_policy["name"] = None
        result = self.apply_yes(self.path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("shows no name", result.stdout)
        self.assertNotIn("PUT", [method for method, _ in self.writes()])
        self.assertNotIn("PATCH", [method for method, _ in self.writes()])

    def test_a_policy_published_since_the_plan_deletes_the_draft(self) -> None:
        def publish(state: dict) -> None:
            state["policies"][0]["revision_id"] = "rev-published-meanwhile"
        # The draft opens on the new revision: someone published after the plan's last read and before the draft.
        self.governance["on"][("GET", "/v3/governance/hitl/channel")] = publish
        result = self.apply_yes(self.path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("someone published", result.stdout)
        # The read-back finds the new revision: the policy is not the plan's, so no line calls it unchanged.
        self.assertNotIn("unchanged", result.stdout)
        self.assertIn("rev-published-meanwhile", result.stdout)
        methods = [method for method, _ in self.writes()]
        self.assertEqual(methods, ["POST", "DELETE"])
        self.assertIsNone(self.mock_policy["draft"])

    def test_a_delete_reported_by_the_read_back_not_the_reply(self) -> None:
        # A delete that lands behind a 502 is done; one refused by a 502 leaves the draft open.
        for table, done in (("land", "deleted the draft"), ("fail", "is still open; delete it in Mezmo")):
            with self.subTest(table=table):
                self.setUp()
                self.governance["fail"]["PUT"] = 400
                self.governance[table]["DELETE"] = 502
                result = self.apply_yes(self.path)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(done, result.stdout)
                self.assertIn("The published policy is unchanged", result.stdout)

    def test_a_draft_open_a_gateway_answers_502_is_unknown(self) -> None:
        for table in ("land", "fail"):
            with self.subTest(table=table):
                self.setUp()
                self.governance[table]["POST"] = 502
                result = self.apply_yes(self.path)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("open a draft: HTTP 502", result.stdout)
                self.assertIn("its result is unknown", result.stdout)
                self.assertNotIn("unchanged", result.stdout)

    def test_an_open_draft_stops_the_next_run(self) -> None:
        self.governance["fail"]["PUT"] = 0
        self.governance["fail"]["DELETE"] = 0
        self.assertEqual(self.apply_yes(self.path).returncode, 1)
        self.governance["fail"].clear()
        self.governance["calls"].clear()
        result = self.apply_yes(self.path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"draft {self.mock_policy['draft']} is already open", result.stdout)
        self.assertEqual(self.writes(), [])

    def test_a_rejected_write_deletes_the_draft_and_never_accepts(self) -> None:
        self.governance["fail"]["PUT"] = 400
        result = self.apply_yes(self.path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual([method for method, _ in self.writes()], ["POST", "PUT", "DELETE"])
        self.assertEqual(self.mock_policy["rules"], [self.seeded])

    def test_a_write_reply_of_another_shape_deletes_the_draft(self) -> None:
        # A gateway's 200 names the open draft but holds rules or channels that are no list: a mismatch, never
        # a crash that leaves the draft open.
        for odd in ({"rules": 1}, {"rules": [], "hitl_approval_channels": 1}):
            with self.subTest(odd=odd):
                self.setUp()

                def reply(state: dict, odd: dict = odd) -> None:
                    draft = state["policies"][0]["draft"]
                    state["raw"][("PUT", f"{self.root}/draft/{draft}")] = (200, {"data": {"draft_id": draft, **odd}})
                self.governance["on"][("POST", f"{self.root}/draft")] = reply
                result = self.apply_yes(self.path)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertIn("left unpublished", result.stdout)
                self.assertIn("deleted the draft. The published policy is unchanged", result.stdout)
                self.assertIsNone(self.mock_policy["draft"])

    def test_a_write_answered_200_without_landing_is_never_published(self) -> None:
        # A gateway answers the draft PUT 200 with a body that is no draft and never forwards it: the draft
        # still holds the old rules, so publishing it would report success for rules nobody reviewed.
        self.governance["fail"]["PUT"] = 200
        result = self.apply_yes(self.path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("does not hold the reviewed rules, so it is left unpublished", result.stdout)
        self.assertIn("deleted the draft. The published policy is unchanged", result.stdout)
        self.assertEqual([method for method, _ in self.writes()], ["POST", "PUT", "DELETE"])
        self.assertEqual(self.mock_policy["rules"], [self.seeded])

    def test_a_write_whose_draft_cannot_be_read_back_is_never_published(self) -> None:
        def unreadable(state: dict) -> None:
            draft = state["policies"][0]["draft"]
            state["raw"][("GET", f"{self.root}/draft/{draft}")] = (500, {"code": "EMOCK"})
        self.governance["fail"]["PUT"] = 200
        self.governance["on"][("POST", f"{self.root}/draft")] = unreadable
        result = self.apply_yes(self.path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("read the draft back: HTTP 500", result.stdout)
        self.assertIn("left unpublished", result.stdout)
        self.assertNotIn("PATCH", [method for method, _ in self.writes()])
        self.assertEqual(self.mock_policy["rules"], [self.seeded])

    def test_a_write_that_landed_behind_an_odd_200_is_confirmed_by_the_read_back(self) -> None:
        # The write lands, then the reply's body shows no draft: the read-back finds the reviewed content.
        self.governance["land"]["PUT"] = 200
        result = self.apply_yes(self.path)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(len(self.held()["rules"]), 2)
        self.assertIn(("GET", f"{self.root}/draft/{self.mock_policy['draft']}"),
                      [(method, path) for method, path, _, _ in self.governance["calls"]])

    def test_a_draft_write_whose_answer_is_cut_off_deletes_the_draft(self) -> None:
        for fail in ({}, {"PUT": 400}):
            with self.subTest(fail=fail):
                self.setUp()
                self.governance["fail"].update(fail)
                self.governance["cut"].add("PUT")
                result = self.apply_yes(self.path)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertIn("deleted the draft", result.stdout)
                self.assertEqual([method for method, _ in self.writes()], ["POST", "PUT", "DELETE"])
                self.assertIsNone(self.mock_policy["draft"])

    def test_yes_writes_kept_rules_with_ids_and_the_files_rules(self) -> None:
        kept = mock_governance.compiled(rule("deny", {"op": "eq", "value": "Write"}))
        self.mock_policy["rules"] = [self.seeded, kept]
        path = self.file(self.with_probe(rule("deny")), default="deny")
        result = self.apply_yes(path)
        self.assertEqual(result.returncode, 0, result.stdout)
        (body,) = self.bodies("PUT")
        self.assertEqual([item.get("rule_id") for item in body["rules"]], [kept["rule_id"], self.seeded["rule_id"], None])
        self.assertEqual(body["hitl_approval_channels"], [{"type": "slack", "hook_id": "hook-example-1"}])
        self.assertEqual(body["description"], "A stand-in for trying policy show and apply")
        self.assertEqual(self.bodies("PATCH"), [])
        self.assertEqual(self.held()["rules"][-1]["definition"], rule("deny"))



class ShowLineTests(RulesCase):
    """Every stop of a --url run names the policy show for that --url: without it the admin key goes to
    MEZMO_GOVERNANCE_URL or production."""

    def setUp(self) -> None:
        super().setUp()
        self.show = f"{LAUNCHER} policy show --url {self.base}"
        self.root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"
        self.path = self.file(self.with_probe(rule("deny")))

    def test_a_draft_open_with_no_clear_answer_names_the_show_for_the_url(self) -> None:
        self.governance["fail"]["POST"] = 502
        result = self.apply_yes(self.path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"{self.show}, and delete an open draft", result.stdout)

    def test_a_run_from_the_environment_names_the_show_for_its_url(self) -> None:
        # No --url: the run read MEZMO_GOVERNANCE_URL, which may name another environment by the time a person
        # runs the stop's policy show, so the stop pins the base this run wrote to.
        hook_url = self.base[: -len(mock_governance.API)] + mock_governance.PATH
        token = self.token(self.path)
        self.governance["fail"]["POST"] = 502
        result = self.cli("policy", "apply", "--rules", self.path, "--yes", "--expect-revision", token, stdin="",
                          MEZMO_GOVERNANCE_URL=hook_url)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"{self.show}, and delete an open draft", result.stdout)
        # Under --json the stop object's nextStep, made from the FAIL line, pins the same base.
        result = self.cli("policy", "apply", "--rules", self.path, "--yes", "--expect-revision", token, "--json",
                          stdin="", MEZMO_GOVERNANCE_URL=hook_url)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(json.loads(result.stdout)["nextStep"], self.show)

    def test_an_unreadable_standing_names_the_show_for_the_url(self) -> None:
        self.governance["fail"]["PUT"] = 400
        self.governance["raw"][("GET", self.root)] = (500, {"code": "EMOCK"})
        result = self.apply_yes(self.path)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"may be open. Run {self.show}", result.stdout)

class UnexpectedStopTests(unittest.TestCase):
    """An exception no check names, between the draft open and its checked write, still reaches the cleanup."""

    def run_draft(self, fail_on: str, error: type = ValueError, caught_as: type = policy_rules.Refused) -> tuple:
        calls: list = []
        draft = {"draft_id": "d1", "base_revision_id": "r1", "name": "p", "rules": [], "default_action": {"recourse": "deny"},
                 "hitl_approval_channels": [], "description": "d"}

        def call(what: str, method: str, path: str, body: object = None) -> tuple:
            calls.append((method, path))
            if method == fail_on:
                raise error("a reply no check expected")
            if method == "POST":
                return 201, {"data": draft}
            if method == "GET":
                return 200, {"data": {"policy_id": "p1", "revision_id": "r1", "rules": [], "draft": None}}
            if method == "PUT":
                return 200, {"data": draft}  # the reply shows the written draft: no read-back
            return 200, {}
        # The plan read the default and channels the draft opens with.
        held = {"default_action": {"recourse": "deny"}, "hitl_approval_channels": [], "rules": [], "description": "d"}
        plan_ = policy_rules.Plan({"agent_id": "a1"}, {"policy_id": "p1", "name": "p", **held}, "r1", "x", [],
                                  {"recourse": "deny"}, [], "d", True, [], [])
        with self.assertRaises(caught_as) as caught:
            policy_rules.through_draft(policy_rules.Http(call, lambda path, what: []), plan_, "SHOW")
        return str(caught.exception), calls

    def test_ctrl_c_during_the_write_deletes_the_draft_and_goes_on(self) -> None:
        # Left open, the draft blocks every later apply; the interrupt still ends the run (sd:12994).
        _, calls = self.run_draft("PUT", KeyboardInterrupt, KeyboardInterrupt)
        self.assertEqual(calls[-1], ("DELETE", "/policy/p1/draft/d1"))

    def test_an_unexpected_write_error_deletes_the_draft(self) -> None:
        message, calls = self.run_draft("PUT")
        self.assertIn("write the draft: stopped on a reply of a shape no check expected (ValueError)", message)
        self.assertIn(("DELETE", "/policy/p1/draft/d1"), calls)
        self.assertNotIn("a reply no check expected", message)

class PartialPolicyReadTests(unittest.TestCase):
    """A draft write clears a description it leaves out: a plan read that showed none must not clear one."""

    def test_a_draft_holding_a_description_the_plan_read_omitted_is_never_written(self) -> None:
        calls: list = []
        draft = {"draft_id": "d1", "base_revision_id": "r1", "name": "p", "rules": [], "default_action": {"recourse": "deny"},
                 "hitl_approval_channels": [], "description": "kept by Mezmo"}

        def call(what: str, method: str, path: str, body: object = None) -> tuple:
            calls.append((method, path))
            if method == "POST":
                return 201, {"data": draft}
            if method == "GET":
                return 200, {"data": {"policy_id": "p1", "revision_id": "r1", "rules": [], "draft": None,
                                      "description": "kept by Mezmo"}}
            return 200, {"data": draft}
        # The plan read the policy without its description, and the file sets none.
        plan_ = policy_rules.Plan({"agent_id": "a1"}, {"policy_id": "p1", "name": "p"}, "r1", "x", [], {"recourse": "deny"},
                                  [], None, True, [], [])
        with self.assertRaises(policy_rules.Refused) as caught:
            policy_rules.through_draft(policy_rules.Http(call, lambda path, what: []), plan_, "SHOW")
        self.assertIn("description other than the plan read", str(caught.exception))
        self.assertIn("nothing was written", str(caught.exception))
        self.assertNotIn("PUT", [method for method, _ in calls])
        self.assertIn(("DELETE", "/policy/p1/draft/d1"), calls)


class PartialReplyTests(unittest.TestCase):
    """A reply field that is missing, null or of another shape is never read as empty and taken as proof of
    a write: a write's reply proves only what it shows, and anything else goes to a read-back or a stop.
    One test per row of the failure table in the pull request."""

    WANT = {"name": "p", "default_action": {"recourse": "deny"}, "rules": [], "hitl_approval_channels": [],
            "description": "d"}

    def http(self, replies: dict) -> tuple:
        calls: list = []

        def call(what: str, method: str, path: str, body: object = None) -> tuple:
            calls.append((method, path))
            if (method, path) not in replies:
                raise policy_rules.Refused(f"{what}: no answer")
            return replies[(method, path)]
        return policy_rules.Http(call, lambda path, what: []), calls

    def test_a_channel_id_of_another_json_type_differs(self) -> None:
        # The plan sends each id as text; a draft or policy that holds 1 for "1" holds another channel.
        want = {"hitl_approval_channels": [{"type": "slack", "hook_id": "1"}]}
        for held in (1, 1.0, True, ["1"], None):
            with self.subTest(held=held):
                record = {"hitl_approval_channels": [{"type": "slack", "hook_id": held}]}
                self.assertEqual(policy_rules.differences(record, want), ["hitl_approval_channels"])
        teams = {"hitl_approval_channels": [{"type": "teams", "team_id": "t1", "channel_id": "2"}]}
        record = {"hitl_approval_channels": [{"type": "teams", "team_id": "t1", "channel_id": 2}]}
        self.assertEqual(policy_rules.differences(record, teams), ["hitl_approval_channels"])
        self.assertEqual(policy_rules.differences(want, want), [])

    def test_a_reply_without_a_list_field_differs_from_an_empty_one(self) -> None:
        # A reviewed ruleset or channel list of [] is matched only by a list the record holds.
        for field in ("rules", "hitl_approval_channels"):
            for record in ({}, {field: None}):
                with self.subTest(field=field, record=record):
                    self.assertEqual(policy_rules.differences(record, {field: []}), [field])
        with self.subTest(field="default_action"):
            self.assertEqual(policy_rules.differences({"default_action": None}, {"default_action": {}}),
                             ["default_action"])

    def test_a_draft_reply_without_rules_is_read_back(self) -> None:
        partial = {k: v for k, v in self.WANT.items() if k != "rules"}
        stale = {"draft_id": "d1", **self.WANT, "rules": [
            {"rule_id": "old", "definition": {"recourse": "allow", "tool": {"op": "eq", "value": "Bash"}}}]}
        for shown in (partial, {**partial, "rules": None}):
            with self.subTest(shown=shown):
                http, calls = self.http({("GET", "/policy/p1/draft/d1"): (200, {"data": stale})})
                with self.assertRaises(policy_rules.Refused) as caught:
                    policy_rules.confirm_draft(http, "/policy/p1", "d1", self.WANT, {"data": {"draft_id": "d1", **shown}})
                self.assertEqual(calls, [("GET", "/policy/p1/draft/d1")])
                self.assertIn("does not hold the reviewed rules", str(caught.exception))

    def test_a_draft_reply_without_a_description_to_clear_is_read_back(self) -> None:
        # A plan that clears the description wants none, which a partial reply also shows by leaving it out.
        want = {**self.WANT, "description": None}
        shown = {k: v for k, v in self.WANT.items() if k != "description"}
        http, calls = self.http({("GET", "/policy/p1/draft/d1"): (200, {"data": {"draft_id": "d1", **self.WANT}})})
        with self.assertRaises(policy_rules.Refused):
            policy_rules.confirm_draft(http, "/policy/p1", "d1", want, {"data": {"draft_id": "d1", **shown}})
        self.assertEqual(calls, [("GET", "/policy/p1/draft/d1")])

    def test_a_whole_draft_reply_needs_no_read_back(self) -> None:
        http, calls = self.http({})
        policy_rules.confirm_draft(http, "/policy/p1", "d1", self.WANT, {"data": {"draft_id": "d1", **self.WANT}})
        self.assertEqual(calls, [])

    def test_a_read_back_of_another_policy_proves_nothing(self) -> None:
        # Each read-back names the resource it read: another id, or none, is no proof of the one asked for.
        other = {"policy_id": "p2", "revision_id": "d1", "draft": None, **self.WANT}
        http, _ = self.http({("GET", "/policy/p1"): (200, {"data": {**other, "revision_id": "r1"}})})
        text = policy_rules.standing(http, "r1", "/policy/p1", "d1", "SHOW")
        self.assertNotIn("deleted the draft", text)
        self.assertIn("may be open. Run SHOW", text)

    def test_a_read_back_without_its_draft_or_revision_claims_no_delete(self) -> None:
        for parent, policy in (("r1", {"policy_id": "p1", "revision_id": "r1", "rules": []}),
                               ("none", {"policy_id": "p1", "draft": None, "rules": []})):
            with self.subTest(policy=policy):
                http, _ = self.http({("GET", "/policy/p1"): (200, {"data": policy})})
                text = policy_rules.standing(http, parent, "/policy/p1", "d1", "SHOW")
                self.assertNotIn("deleted the draft", text)
                self.assertNotIn("unchanged", text)
                self.assertIn("may be open. Run SHOW", text)
        http, _ = self.http({("GET", "/policy/p1"): (200, {"data": {"policy_id": "p1", "revision_id": "r1",
                                                                     "draft": None, "rules": []}})})
        self.assertEqual(policy_rules.standing(http, "r1", "/policy/p1", "d1", "SHOW"),
                         "deleted the draft. The published policy is unchanged")

    def test_an_opened_draft_without_its_base_revision_is_deleted_unwritten(self) -> None:
        http, calls = self.http({
            ("POST", "/policy/p1/draft"): (201, {"data": {"draft_id": "d1", "name": "p", "rules": []}}),
            ("DELETE", "/policy/p1/draft/d1"): (204, {}),
            ("GET", "/policy/p1"): (200, {"data": {"policy_id": "p1", "revision_id": None, "draft": None, "rules": []}}),
        })
        plan_ = policy_rules.Plan({"agent_id": "a1"}, {"policy_id": "p1", "name": "p"}, "none", "x", [],
                                  {"recourse": "deny"}, [], None, True, [], [])
        with self.assertRaises(policy_rules.Refused) as caught:
            policy_rules.through_draft(http, plan_, "SHOW")
        self.assertIn("base_revision_id", str(caught.exception))
        self.assertNotIn("PUT", [method for method, _ in calls])
        self.assertIn(("DELETE", "/policy/p1/draft/d1"), calls)

class ServerReplyTests(RulesCase):
    """A server reply of another shape stops the run by its field, before any write, never a crash."""

    def refused(self, result: subprocess.CompletedProcess, field: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("FAIL  policy apply:", result.stdout)
        self.assertIn(field, result.stdout)

    def test_a_policy_or_agent_of_another_shape_is_refused_by_field(self) -> None:
        seeded = dict(self.seeded)
        cases = (
            ("policies", {"rules": 1}, "data[0].rules"),
            ("policies", {"rules": None}, "data[0].rules"),
            ("policies", {"rules": ["x"]}, "data[0].rules[0]"),
            ("policies", {"rules": [{**seeded, "rule_id": ["x"]}]}, "data[0].rules[0].rule_id"),
            ("policies", {"rules": [{**seeded, "definition": {**seeded["definition"], "recourse": ["deny"]}}]},
             "data[0].rules[0].definition.recourse"),
            ("policies", {"hitl_approval_channels": [None]}, "data[0].hitl_approval_channels[0]"),
            ("policies", {"hitl_approval_channels": 1}, "data[0].hitl_approval_channels"),
            ("policies", {"default_action": ["deny"]}, "data[0].default_action"),
            ("policies", {"policy_id": {"id": 1}}, "data[0].policy_id"),
            ("policies", {"draft": ["d"]}, "data[0].draft"),
            ("agents", {"policy_id": ["p"]}, "data[0].policy_id"),
            ("agents", {"agent_id": None}, "data[0].agent_id"),
        )
        for kind, change, field in cases:
            with self.subTest(kind=kind, change=change):
                self.setUp()
                self.governance[kind][0].update(change)
                self.refused(self.apply_yes(self.file(self.with_probe(rule("deny")))), field)
                self.assertEqual(self.writes(), [])

    def test_a_list_reply_it_cannot_read_fully_never_writes(self) -> None:
        # A list read in part could miss the agent's policy or its open draft: the run stops before any write.
        path = self.file(self.with_probe(rule("deny")))
        bad = ({"data": None}, {"meta": {"page": {"next": None}}}, {"data": {"a": 1}}, {"data": [1]},
               {"data": [], "meta": {"page": {"next": ""}}}, {"data": [], "meta": {"page": {"next": 7}}},
               {"data": [], "meta": 1}, {"data": [], "meta": {"page": []}})
        for body in bad:
            for route in ("/v3/governance/policy", "/v3/governance/agent", "/v3/governance/hitl/channel"):
                with self.subTest(body=body, route=route):
                    self.governance["raw"] = {("GET", route): (200, body)}
                    result = self.apply_yes(path, "--no-channel")
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertEqual(self.writes(), [])
                    self.governance["calls"].clear()
        self.governance["raw"] = {}
        self.assertEqual(self.apply_yes(path, "--no-channel").returncode, 0)
        self.assertEqual([method for method, _ in self.writes()], ["POST", "PUT"])

    def test_a_draft_of_another_shape_is_refused_by_field(self) -> None:
        path = self.file(self.with_probe(rule("deny")))
        root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"
        self.governance["raw"] = {("POST", f"{root}/draft"): (201, {"data": {"draft_id": "d1", "base_revision_id": ["r"]}})}
        self.refused(self.apply_yes(path), "data.base_revision_id")
        self.assertNotIn("PUT", [method for method, _ in self.writes()])
        self.governance["raw"] = {("POST", f"{root}/draft"): (201, {"data": {"draft_id": {"id": 1}}})}
        self.refused(self.apply_yes(path), "data.draft_id")


class SecretEchoTests(RulesCase):
    """No output line echoes key-shaped text from the rules file or a server reply, at any site."""

    KEY = "sts_" + "exampledummykey"
    HEX = "0123456789abcdef" * 2

    def run_file(self, content: object) -> subprocess.CompletedProcess:
        (self.tmp / "leak.json").write_text(json.dumps(content))
        return self.apply("--rules", "leak.json")

    def test_a_key_shaped_field_name_or_value_is_refused_before_any_shape_check(self) -> None:
        base = {"agent": self.agent["name"], "default_action": {"recourse": "deny"}}
        # A hex run of 40 or 64 is refused like one of 32 everywhere but a condition's value.
        for secret in (self.KEY, self.HEX, self.HEX + "01234567", self.HEX * 2):
            cases = {
                "top-level name": {**base, "rules": [], secret: 1},
                "rule name": {**base, "rules": [{"recourse": "deny", secret: 1}]},
                "rule nested name": {**base, "rules": [{"recourse": "deny", secret: {"x": "y"}}]},
                "nested name over a key value": {**base, "rules": [{secret: {"x": self.KEY + "v"}}]},
                "condition name": {**base, "rules": [{"recourse": "deny", "tool": {"op": "eq", secret: "Bash"}}]},
                "arg name": {**base, "rules": [{"recourse": "deny", "args": [{"field": "a", "value": 1, secret: 1}]}]},
                "default name": {**base, "rules": [], "default_action": {"recourse": "deny", secret: 1}},
                "channel name": {**base, "rules": [], "hitl_approval_channels": [{"type": "slack", secret: "h"}]},
                "value beside a bad shape": {"agent": 5, "default_action": [], "rules": "x", "description": secret},
                "value in a rule of a bad shape": {**base, "rules": [{"recourse": "nope", "code": secret}]},
                "file is a list": [secret],
            }
            for label, content in cases.items():
                with self.subTest(secret=secret[:4], length=len(secret), case=label):
                    result = self.run_file(content)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("looks like a Mezmo key or token", result.stdout)
                    self.assertEqual(self.governance["calls"], [])
                    for shown in (secret, self.KEY + "v", secret[:12], secret[-12:]):
                        self.assertNotIn(shown, result.stdout + result.stderr)

    def test_a_long_hex_run_is_published_only_as_a_condition_value(self) -> None:
        # A rule matches on a git SHA or a digest by a condition's value. Every other text of a well-shaped
        # file, a message, a code, a name, a description, a channel id, is refused before any request, with
        # or without --yes: Mezmo would keep a secret pasted there.
        ok = rule("deny")
        for secret in (self.HEX + "01234567", self.HEX * 2, f"sha256:{self.HEX * 2}"):
            cases = {
                "rules[1].error_message": {"rules": [ok, {**ok, "error_message": secret}]},
                "rules[1].code": {"rules": [ok, {**ok, "code": secret}]},
                "rules[1].name": {"rules": [ok, {**ok, "name": secret}]},
                "rules[1].args[0].field": {"rules": [ok, {**ok, "args": [{"field": secret, "op": "eq", "value": "x"}]}]},
                "rules[1].tool.op": {"rules": [ok, {**ok, "tool": {"op": secret, "value": "x"}}]},
                "rules[1].tool.value.<unknown field>": {"rules": [ok, {**ok, "tool": {"op": "eq", "value": {"note": secret}}}]},
                "rules[1].args[0].value[0][0]": {"rules": [ok, {**ok, "args": [{"field": "a", "value": [[secret]]}]}]},
                "default_action.error_message": {"rules": [ok], "default_action": {"recourse": "deny", "error_message": secret}},
                "default_action.code": {"rules": [ok], "default_action": {"recourse": "deny", "code": secret}},
                "description": {"rules": [ok], "description": secret},
                "hitl_approval_channels[0].hook_id": {"rules": [ok], "hitl_approval_channels": [{"type": "slack", "hook_id": secret}]},
                "hitl_approval_channels[0].team_id": {"rules": [ok], "hitl_approval_channels": [
                    {"type": "teams", "team_id": secret, "channel_id": "c"}]},
                "value": {"rules": [ok], "value": secret},
            }
            for where, content in cases.items():
                for yes in ((), ("--yes", "--expect-revision", f"{self.revision()}@unreviewed")):
                    with self.subTest(length=len(secret), where=where, yes=bool(yes)):
                        (self.tmp / "leak.json").write_text(json.dumps(
                            {"agent": self.agent["name"], "default_action": {"recourse": "deny"}, **content}))
                        result = self.apply("--rules", "leak.json", *yes)
                        self.assertEqual(result.returncode, 1, result.stdout)
                        self.assertIn(f"{where} looks like a Mezmo key or token", result.stdout)
                        self.assertNotIn(self.HEX, result.stdout + result.stderr)
                        self.assertEqual(self.governance["calls"], [])

    def test_an_unknown_field_is_named_by_its_path_only(self) -> None:
        base = {"agent": self.agent["name"], "default_action": {"recourse": "deny"}}
        result = self.run_file({**base, "rules": [{"recourse": "deny", "hunter2pass": 1}]})
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("rules[0] has an unknown field", result.stdout)
        self.assertNotIn("hunter2pass", result.stdout)

    def test_key_shaped_server_text_is_masked_in_every_line(self) -> None:
        words = ("agent", "policy", "rule", "conflict", "tool", "hook", "offer", "revision")
        keys = [f"sts_{word}dummykey{n}" for n, word in enumerate(words)]
        self.agent["name"] = keys[0]
        self.mock_policy["name"] = keys[1]
        self.seeded["rule_id"] = keys[2]
        # A kept deny the file's allow does not outrank: a conflict, whose line names the rule.
        other = mock_governance.compiled(rule("deny", {"op": "eq", "value": keys[4]}))
        other["rule_id"] = keys[3]
        self.mock_policy["rules"].append(other)
        self.mock_policy["hitl_approval_channels"] = [{"type": "slack", "hook_id": keys[5]}]
        self.governance["channels"] = [{"type": "slack", "hook_id": keys[6]}]
        self.mock_policy["revision_id"] = keys[7]
        content = {"agent": self.agent["agent_id"], "default_action": {"recourse": "approval_required"},
                   "rules": [self.seeded["definition"], rule("allow", {"op": "neq", "value": "Read"})]}
        result = self.run_file(content)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("conflict", result.stdout)
        # With no channel selected, the refusal lists the channels on offer by id.
        self.mock_policy["hitl_approval_channels"] = []
        offered = self.run_file(content)
        self.assertIn("no approval channel is selected: --channel ****", offered.stdout)
        for key in keys:
            with self.subTest(key=key):
                self.assertNotIn(key, result.stdout + result.stderr + offered.stdout + offered.stderr)

    def test_a_channel_page_link_or_cursor_never_reaches_the_output(self) -> None:
        # A next link can carry a signed query, userinfo or fragment, and a cursor is opaque: a stop names
        # the path it read and says the link or cursor was unusable, in the text and the --json output.
        sig, cursor = "example-sensitive-signature", "example-opaque-cursor"
        route = mock_governance.API + "/hitl/channel"
        cases = (
            (f"https://api.example.test{route}?sig={sig}&expires=1", "has no usable after cursor"),
            (f"https://user:{sig}@api.example.test{route}?page=2", "has no usable after cursor"),
            (f"{route}?page=2#{sig}", "has no usable after cursor"),
            (f"{route}?limit=50&after={cursor}&sig={sig}", "repeats an earlier cursor"),
        )
        path = self.file(self.with_probe(rule("deny")))
        for link, words in cases:
            for json_flag in ((), ("--json",)):
                with self.subTest(link=link, json=bool(json_flag)):
                    self.governance["raw"] = {("GET", route): (200, {"data": [], "meta": {"page": {"next": link}}})}
                    result = self.apply("--rules", path, *json_flag)
                    said = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 1, said)
                    self.assertIn("read approval channels", said)
                    self.assertIn("/hitl/channel", said)
                    self.assertIn(words, said)
                    for secret in (sig, cursor, "expires=", "page=2"):
                        self.assertNotIn(secret, said)
                    self.assertEqual(self.writes(), [])

    def test_a_key_shaped_error_code_is_masked(self) -> None:
        import policy_rules

        text = policy_rules.checked_text(500, {"code": "sts_" + "codedummykey"}, "read the policy")
        self.assertNotIn("codedummykey", text)
        self.assertTrue(text.startswith("read the policy: HTTP 500"), text)


    def test_a_teams_channel_id_can_be_picked_and_a_bare_key_is_still_masked(self) -> None:
        import policy_rules

        hexrun = "0123456789abcdef0123456789abcdef"
        teams = f"19:{hexrun}@thread.tacv2"
        self.assertEqual(policy_rules.masked(f"--channel {teams}"), f"--channel {teams}")
        for keyish in (hexrun, f"19:{hexrun}", f"{hexrun}@thread.tacv2", f"{teams} {hexrun}"):
            self.assertNotIn(hexrun, policy_rules.masked(keyish).replace(teams, ""), keyish)
        # A rule may hold a 40 or 64 hex value, but a printed line still hides any run of 32 or more.
        for long in (hexrun + "01234567", hexrun * 2, hexrun.upper() * 2):
            self.assertEqual(policy_rules.masked(f"value {long}."), "value ****.", long)
        self.governance["channels"].append({"type": "teams", "team_id": "00000000-0000-0000-0000-000000000001",
                                            "channel_id": teams, "channel": "approvals"})
        path = self.file(self.with_probe())
        shown = self.apply("--rules", path, "--channel", teams)
        self.assertIn("To apply this plan, run:", shown.stdout)
        token = re.search(r"--expect-revision (\S+)", shown.stdout).group(1)
        result = self.apply("--rules", path, "--yes", "--expect-revision", token, "--channel", teams)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.accept()
        self.assertIn(teams, json.dumps(self.mock_policy["hitl_approval_channels"]))

class ListOmitsFieldsTests(RulesCase):
    """A policy list reply can leave out approval channels and the default action: a field it omits is
    unknown, never empty, so the write keeps what the policy holds or the run stops before any write."""

    def setUp(self) -> None:
        super().setUp()
        self.governance["channels"].append({"type": "slack", "hook_id": "hook-new", "private": False, "channel": "new"})
        self.mock_policy["default_action"]["code"] = "existing"
        self.path = self.file(self.with_probe())
        self.root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"
        partial = {k: v for k, v in self.mock_policy.items() if k not in ("hitl_approval_channels", "default_action")}
        self.governance["raw"][("GET", "/v3/governance/policy")] = (200, {"meta": {"page": {"next": None}}, "data": [partial]})

    def preview_token(self) -> str:
        shown = self.apply("--rules", self.path, "--channel", "hook-new")
        found = re.search(r"--expect-revision (\S+)", shown.stdout)
        return found.group(1) if found else f"{self.revision()}@unreviewed"

    def test_a_list_without_channels_or_default_keeps_the_stored_ones(self) -> None:
        token = self.preview_token()
        result = self.apply("--rules", self.path, "--yes", "--expect-revision", token, "--channel", "hook-new")
        # The plan reads the policy on its own, which shows both, and the write keeps them.
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(("GET", self.root), [(method, path) for method, path, _, _ in self.governance["calls"]])
        puts = self.bodies("PUT")
        self.assertEqual(len(puts), 1, result.stdout)
        hooks = sorted(channel.get("hook_id") for channel in puts[0]["hitl_approval_channels"])
        self.assertEqual(hooks, ["hook-example-1", "hook-new"])
        self.assertEqual(puts[0]["default_action"].get("code"), "existing")

    def test_a_full_read_without_them_stops_before_any_write(self) -> None:
        for field in ("hitl_approval_channels", "default_action"):
            with self.subTest(field=field):
                partial = {k: v for k, v in self.mock_policy.items() if k != field}
                self.governance["raw"][("GET", self.root)] = (200, {"data": partial})
                result = self.apply("--rules", self.path, "--channel", "hook-new")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(field, result.stdout)
                self.assertNotIn("--expect-revision", result.stdout)
                self.assertEqual(self.writes(), [])


class DraftRulesTests(RulesCase):
    """The write's rules are built from the plan's read: a draft that opens at the same revision with other
    rules would lose what it holds unseen, so the run stops before the write and names the draft."""

    def test_a_draft_holding_a_rule_the_read_left_out_is_not_written(self) -> None:
        editor = mock_governance.compiled({"recourse": "deny", "tool": {"op": "eq", "value": "editor"}})
        self.mock_policy["rules"].append(editor)
        listed = {**self.mock_policy, "rules": [self.seeded]}
        self.governance["raw"][("GET", "/v3/governance/policy")] = (200, {"meta": {"page": {"next": None}}, "data": [listed]})
        path = self.file(self.with_probe({"recourse": "allow", "tool": {"op": "eq", "value": "reader"}}))
        shown = self.apply("--rules", path)
        token = re.search(r"--expect-revision (\S+)", shown.stdout)
        self.assertIsNotNone(token, shown.stdout)
        result = self.apply("--rules", path, "--yes", "--expect-revision", token.group(1))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(self.bodies("PUT"), [])
        self.assertNotIn(("PATCH", f"/v3/governance/policy/{self.mock_policy['policy_id']}"), self.writes())
        self.assertIn(f"/policy/{self.mock_policy['policy_id']}/draft/", result.stdout)
        self.assertIn("nothing was written", result.stdout)
        self.assertIn(editor["rule_id"], [rule["rule_id"] for rule in self.mock_policy["rules"]])


class DraftBaseTests(unittest.TestCase):
    """The write is built from what the plan read: a draft that opens with other approval channels or another
    default action than the plan read, or with one the plan never saw, is deleted unwritten."""

    def run_draft(self, policy: dict) -> tuple:
        calls: list = []
        draft = {"draft_id": "d1", "base_revision_id": "r1", "name": "p", "rules": [], "description": "d",
                 "default_action": {"recourse": "deny", "code": "existing"},
                 "hitl_approval_channels": [{"type": "slack", "hook_id": "current"}]}
        written: dict = {}

        def call(what: str, method: str, path: str, body: object = None) -> tuple:
            calls.append((method, path))
            if method == "POST":
                return 201, {"data": draft}
            if method == "GET":
                return 200, {"data": {"policy_id": "p1", "revision_id": "r1", "rules": [], "draft": None}}
            if method == "PUT":
                written.update(body)
                return 200, {"data": {"draft_id": "d1", **body}}
            return 200, {"data": {"revision_id": "d1", "policy_id": "p1", **written}}
        plan_ = policy_rules.Plan({"agent_id": "a1"}, {"policy_id": "p1", "name": "p", **policy}, "r1", "x", [],
                                  {"recourse": "deny", "code": "existing"},
                                  [{"type": "slack", "hook_id": "current"}, {"type": "slack", "hook_id": "new"}],
                                  "d", True, [], [])
        try:
            policy_rules.through_draft(policy_rules.Http(call, lambda path, what: []), plan_, "SHOW")
        except policy_rules.Refused as error:
            return str(error), calls
        return "", calls

    def test_a_draft_holding_what_the_plan_never_read_is_not_written(self) -> None:
        held = {"default_action": {"recourse": "deny", "code": "existing"},
                "hitl_approval_channels": [{"type": "slack", "hook_id": "current"}]}
        for field in held:
            for policy in ({k: v for k, v in held.items() if k != field},
                           {**held, field: {"default_action": {"recourse": "deny"}, "hitl_approval_channels": []}[field]}):
                with self.subTest(policy=policy):
                    message, calls = self.run_draft(policy)
                    self.assertIn(field, message)
                    self.assertNotIn("PUT", [method for method, _ in calls])
                    self.assertIn(("DELETE", "/policy/p1/draft/d1"), calls)
        message, calls = self.run_draft({**held, "rules": [], "description": "d"})
        self.assertEqual(message, "")
        self.assertIn("PUT", [method for method, _ in calls])

    def test_a_draft_with_other_rules_or_description_than_the_read_is_not_written(self) -> None:
        held = {"default_action": {"recourse": "deny", "code": "existing"},
                "hitl_approval_channels": [{"type": "slack", "hook_id": "current"}], "rules": [], "description": "d"}
        stored = {"rule_id": "r9", "recourse": "deny", "definition": {"recourse": "deny", "tool": {"op": "eq", "value": "x"}}}
        for field, value in (("rules", [stored]), ("rules", None), ("description", "other"), ("description", None)):
            with self.subTest(field=field, value=value):
                policy = {k: v for k, v in held.items() if k != field or value is not None}
                if value is not None:
                    policy[field] = value
                message, calls = self.run_draft(policy)
                self.assertIn(field, message)
                self.assertIn("/policy/p1/draft/d1", message)
                self.assertIn("nothing was written", message)
                self.assertNotIn("PUT", [method for method, _ in calls])
                self.assertIn(("DELETE", "/policy/p1/draft/d1"), calls)


def arg(value: object, op: str = "eq") -> list:
    return [{"field": "count", "op": op, "value": value}]


class ArgumentValueTests(unittest.TestCase):
    """Argument values compare as Mezmo's Cedar compares them: numbers by value, so 1 and 1.0 are one, while
    true is not 1; a list is a set and an object a record, at any depth."""

    def test_equal_numbers_overlap_so_a_kept_deny_is_a_conflict(self) -> None:
        for op, mine, theirs in (("eq", 1, 1.0), ("in", [1], [1.0])):
            with self.subTest(op=op):
                kept = rule("deny", args=arg(mine, op))
                found = [rule("allow", args=arg(theirs, op))]
                self.assertFalse(policy_rules.apart(kept["args"], found[0]["args"]))
                self.assertTrue(policy_rules.changes_a_decision(kept, found, "deny"))

    def test_a_kept_rule_a_stricter_covering_file_rule_outranks_changes_nothing(self) -> None:
        # Mezmo takes the strictest rule a call matches: a file rule that matches every call the kept one does,
        # at least as strict, decides each of them with or without it, whatever looser rules overlap.
        cases = (
            (rule("approval_required"), [rule("allow"), rule("deny")], False),
            (rule("deny", name="old"), [rule("deny", name="renamed"), rule("allow")], False),
            (rule("deny"), [rule("approval_required"), rule("allow")], True),
            (rule("deny", args=arg(1)), [rule("deny", args=arg(2)), rule("allow")], True),
            (rule("deny"), [rule("deny", args=arg(1)), rule("allow")], True),
        )
        for kept, found, changes in cases:
            with self.subTest(kept=kept, found=found):
                self.assertEqual(policy_rules.changes_a_decision(kept, found, "allow"), changes)

    def test_a_stored_rule_with_an_equal_number_is_the_same_rule(self) -> None:
        stored = {"rules": [{"rule_id": "x", "definition": rule("deny", args=arg(1))}]}
        self.assertEqual(policy_rules.differences(stored, {"rules": [rule("deny", args=arg(1.0))]}), [])
        self.assertEqual(policy_rules.differences(stored, {"rules": [rule("deny", args=arg(True))]}), ["rules"])

    def test_extremes(self) -> None:
        # Property-style: over every pair of extreme values, equal ones are never apart, apart is symmetric,
        # nothing crashes, and true stays distinct from 1 and false from 0.
        big = 10 ** 400
        values = [0, -0.0, 0.0, 1, 1.0, -1, True, False, None, "1", "x", 1e308, -1e308, int(1e308), 5e-324,
                  2 ** 53, 2 ** 53 + 1, float(2 ** 53), big, -big, float("inf"), float("-inf"), float("nan"),
                  [], [1, 2], [2.0, 1], [[1], [2]], [[1.0], [2.0]], [True], {"a": 1}, {"a": 1.0}, {"a": [1, {"b": 2}]},
                  {"a": [1.0, {"b": 2.0}]}, [[[[[0]]]]], [[[[[-0.0]]]]]]
        for op in ("eq", "in"):
            for a in values:
                for b in values:
                    mine, theirs = arg(a if op == "eq" else [a], op), arg(b if op == "eq" else [b], op)
                    apart = policy_rules.apart(mine, theirs)
                    self.assertEqual(apart, policy_rules.apart(theirs, mine), (op, a, b))
                    scalar = not isinstance(a, (list, dict)) and not isinstance(b, (list, dict))
                    if a is b or (scalar and a == b and isinstance(a, bool) == isinstance(b, bool)):
                        self.assertFalse(apart, (op, a, b))
        pairs = ((1, 1.0), (0, -0.0), (int(1e308), 1e308), (2 ** 53 + 1, float(2 ** 53)), (big, big),
                 ([1, 2], [2.0, 1]), ({"a": [1, {"b": 2}]}, {"a": [1.0, {"b": 2.0}]}), ([[[[[0]]]]], [[[[[-0.0]]]]]),
                 (float("nan"), float("nan")))
        for a, b in pairs:
            with self.subTest(a=a, b=b):
                self.assertFalse(policy_rules.apart(arg(a), arg(b)))
                self.assertFalse(policy_rules.apart(arg([a], "in"), arg([b], "in")))
        for a, b in ((True, 1), (False, 0), ([True], [1]), ({"a": True}, {"a": 1}), (1, 2), (0, 5e-324), (1e308, -1e308)):
            with self.subTest(a=a, b=b):
                self.assertTrue(policy_rules.apart(arg(a), arg(b)))
        # An eq list is one set value, and an in list's member may be a list: the same set either way.
        self.assertFalse(policy_rules.apart(arg([1, 2]), arg([[2.0, 1]], "in")))


if __name__ == "__main__":
    unittest.main()
