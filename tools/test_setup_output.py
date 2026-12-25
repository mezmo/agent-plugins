"""setup_output: stops an agent can act on and the trust notice."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shlex
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup_output as so  # noqa: E402

README = Path(__file__).resolve().parent.parent / "README.md"


# Each key the hooks send the Ledger, by the setup_output.LEDGER_SENDS description that covers it.
LEDGER_FIELDS = {
    "arguments": "arguments", "output": "output", "message": "message",
    "actor": "ids", "call_id": "ids", "decision_id": "ids", "entry_key": "ids", "request_id": "ids",
    "session_id": "ids", "incident_key": "ids", "references": "ids",
    "access": "tool", "entity_id": "tool", "entity_type": "tool", "event": "tool", "target": "tool",
    "tool_name": "tool", "tool_namespace": "tool", "duration_ms": "tool", "exit_status": "tool",
    "agent": "agent", "application": "agent", "internal": "agent", "intent_source": "agent", "extra": "agent",
}

# What the notice must say of each kind, written out here: read from LEDGER_SENDS, a wrong sentence there would pass.
SAID = {
    "arguments": "the full arguments of every tool call, not only Bash and MCP",
    "output": "its output only for the tools setup lists (the Mezmo MCP by default)",
    "message": "the tool name and the first 80 characters of its command",
    "ids": "the session and call ids",
    "tool": "the tool, what it reads or writes, and whether and how it ended",
    "agent": "the agent and plugin names",
}


class SecretsCase(unittest.TestCase):
    def setUp(self) -> None:
        # A secret one test keeps would be masked in every later test's text.
        patcher = mock.patch.object(so, "SECRETS", set())
        patcher.start()
        self.addCleanup(patcher.stop)


class StopTests(unittest.TestCase):
    def test_text_names_what_failed_what_is_needed_who_and_next(self) -> None:
        out = io.StringIO()
        so.emit_stop(so.Stop("sign up: HTTP 500", "Mezmo to answer again", so.WHO_MEZMO, "run it again later"), "signup", False, out)
        self.assertEqual(out.getvalue().splitlines(), [
            "FAIL  signup: sign up: HTTP 500", "need  Mezmo to answer again", "who   Mezmo support", "next  run it again later"])

    def test_json_is_one_object_with_next_step_and_user_message(self) -> None:
        out = io.StringIO()
        so.emit_stop(so.Stop("no code", "The 6-digit code from the mail", so.WHO_YOU), "signup", True, out)
        stop = json.loads(out.getvalue())
        self.assertEqual(stop["nextStep"], None)
        self.assertEqual(stop["userMessage"], "no code. To go on, the 6-digit code from the mail (you).")
        self.assertEqual(len(out.getvalue().splitlines()), 1)

    def test_server_text_with_newlines_and_markup_stays_on_one_line(self) -> None:
        out = io.StringIO()
        so.emit_stop(so.Stop("bad\nline\x1b[31m<b>é</b>" + "x" * 900, "y", so.WHO_YOU), "signup", False, out)
        first = out.getvalue().splitlines()[0]
        self.assertNotIn("\x1b", first)
        self.assertIn("<b>é</b>", first)
        self.assertLessEqual(len(first), len("FAIL  signup: ") + 300)


class NextStepTests(SecretsCase):
    """A next step is a command to paste: printed whole, never cut or changed, or not printed at all."""

    def outputs(self, step: str) -> tuple:
        stop = so.Stop("failed", "need", so.WHO_YOU, step)
        out = io.StringIO()
        so.emit_stop(stop, "c", False, out)
        nexts = [line[len("next  "):] for line in out.getvalue().split("\n") if line.startswith("next  ")]
        return so.stop_json(stop, "c")["nextStep"], nexts

    def test_a_long_command_is_never_cut(self) -> None:
        step = "./mezmo-governance signup && rm /tmp/" + "d" * 2100 + "/key"
        self.assertEqual(self.outputs(step), (step, [step]))

    def test_a_command_holding_a_kept_secret_is_not_printed_rather_than_changed(self) -> None:
        so.keep_secret("pathsecret-77")
        self.assertEqual(self.outputs("rm /tmp/pathsecret-77/key"), (None, []))

    def test_a_command_with_a_character_a_line_cannot_hold_stays_whole_in_json_only(self) -> None:
        for step in ("rm '/tmp/a\nb/key'", "rm '/tmp/a\tb/key'", "rm '/tmp/a\x1bb/key'"):
            with self.subTest(step=step):
                self.assertEqual(self.outputs(step), (step, []))


class NoticeTests(unittest.TestCase):
    def test_the_notice_is_short_and_points_at_the_readme_section(self) -> None:
        self.assertLessEqual(len(so.NOTICE.splitlines()), 14)
        self.assertIn('"What leaves your machine"', so.NOTICE)
        self.assertIn("## What leaves your machine", README.read_text(encoding="utf-8"))

    def test_the_notice_says_output_goes_only_for_listed_tools(self) -> None:
        # The ledger keeps a tool's output only when keep_output_for lists it, the Mezmo MCP by default.
        text = " ".join(so.NOTICE.split())
        self.assertIn("output only for the tools setup lists", text)
        self.assertNotIn("arguments and output cut", text)


    def test_setup_agent_names_what_that_agent_sends_the_ledger(self) -> None:
        # setup <agent> turns the Ledger on, and the agent's hook sends every call's arguments and the listed
        # tools' output: the notice says so for that agent, from the keys its events carry (round 11).
        import agent_setup
        import test_agent_ledger

        cases = json.loads(test_agent_ledger.FIXTURE.read_text(encoding="utf-8"))
        for agent in agent_setup.AGENTS:
            label = agent_setup.LABELS[agent]
            text = " ".join(so.agent_notice(label, f"./mezmo-governance setup {agent} --ledger off").split())
            with self.subTest(agent=agent):
                self.assertNotIn("Ledger (Claude Code, Codex)", text)
                self.assertIn(f"Ledger ({label})", text)
                # Whole on its own line: pasted in two parts, it ran setup with the Ledger on.
                self.assertIn(f"./mezmo-governance setup {agent} --ledger off",
                              [line.strip() for line in so.agent_notice(label, f"./mezmo-governance setup {agent} --ledger off").splitlines()])
                sent: set = set()
                for case in cases:
                    event = test_agent_ledger.python_event({**case["input"], "agent": agent})
                    sent |= set(event) | set(event["extra"])
                self.assertTrue({"arguments", "output", "message", "session_id"} <= sent, sent)
                self.assertEqual(sent - set(LEDGER_FIELDS), set())
                for key in sent:
                    self.assertIn(SAID[LEDGER_FIELDS[key]], text, key)

    def test_a_failure_an_admin_must_fix_names_the_admin(self) -> None:
        # setup <agent> and Codex's setup both print admin_request's lines on stderr (codex/mezmo_settings.py).
        import agent_setup  # noqa: F401 - puts codex/ on sys.path
        import mezmo_settings

        check = mezmo_settings.AgentCheck(False, "no default policy", mezmo_settings.ASK_DEFAULT_POLICY)
        asked = mezmo_settings.admin_request(check, "mezmo.example.test", ("cursor", "id"))

        def handler(lines: list) -> int:
            print("\n".join(["FAIL  no default policy", *lines]), file=sys.stderr)
            return 1

        for lines, who in ((asked, so.WHO_ADMIN), ([], so.WHO_YOU)):
            with self.subTest(who=who):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    so.run_json("setup cursor", lambda: handler(lines), so.Stop("x", "the cause fixed", so.WHO_YOU, "again"))
                stop = json.loads(out.getvalue())
                self.assertEqual((stop["who"], stop["failed"], stop["nextStep"]), (who, "no default policy", "again"))
                self.assertEqual("a default policy for agents" in stop["needs"], bool(lines), stop)

    def test_setup_agent_prints_its_own_notice(self) -> None:
        out = io.StringIO()
        so.emit_notice(out, "Cursor", "./mezmo-governance setup cursor --ledger off")
        self.assertIn("Ledger (Cursor)", out.getvalue())
        self.assertNotIn("Claude Code, Codex)", out.getvalue())

RUN_JSON = """
import subprocess, sys
sys.path.insert(0, sys.argv[1])
import setup_output as so
def handler():
    print("plan  one step")
    subprocess.call([sys.executable, "-c", "print('a child writes to fd 1')"])
    if sys.argv[2] == "stop":
        so.emit_stop(so.Stop("no key", "a key", so.WHO_ADMIN, "export it"), "x", False)
        return 1
    if sys.argv[2] == "fail":
        print("FAIL  codex: one"); print("FAIL  pi: two")
        return 1
    if sys.argv[2] == "raise":
        raise RuntimeError("boom")
    return 0
sys.exit(so.run_json("x", handler, so.Stop("x failed", "each FAIL fixed", so.WHO_YOU, "again")))
"""

# Test stand-ins for a key: KEPT is one the run keeps, UNKEPT one it never saw.
KEPT = "so-kept-7c1e5a90d2"
UNKEPT = "so-unkept-4b8f2e61a3"

RAISE = f"""
import sys
sys.path.insert(0, sys.argv[1])
import setup_output as so
def handler():
    raise ValueError("Invalid header value b'Token {UNKEPT}\\\\n'")
if sys.argv[2] == "json":
    sys.exit(so.run_json("x", handler, so.Stop("x failed", "each FAIL fixed")))
sys.exit(so.run_text(handler))
"""


def command_problem(text: str, anywhere: bool = False):
    """Why TEXT is not a command line a person can paste, or None: it must parse in bash, and each line
    or &&-joined part must be one command, with no prose words or ; inside. With ANYWHERE it must also
    run from any folder: the launcher and python by absolute path, the launcher one that exists."""
    parsed = subprocess.run(["bash", "-n"], input=text, capture_output=True, text=True, check=False)
    if parsed.returncode != 0:
        return parsed.stderr.strip()
    for line in text.splitlines():
        for part in line.split(" && "):
            words = shlex.split(part)
            if not words:
                return "an empty command"
            first = Path(words[0]).name
            if first not in ("mezmo-governance", "rm", "rmdir", "read", "export") and not first.startswith("python"):
                return f"{words[0]!r} is not a command"
            if anywhere and (first == "mezmo-governance" or first.startswith("python")):
                if not os.path.isabs(words[0]):
                    return f"{words[0]!r} is not found from another folder"
                if first == "mezmo-governance" and not os.access(words[0], os.X_OK):
                    return f"{words[0]!r} is no launcher"
            prose = [w for w in words if w.endswith((",", ":", ";"))]
            if prose:
                return f"prose or ; inside: {prose[0]!r}"
    return None


class CommandLineTests(unittest.TestCase):
    def test_the_checker_takes_commands_and_refuses_prose(self) -> None:
        for good in ("./mezmo-governance signup", "./mezmo-governance install claude-code && /usr/bin/python3 x.py",
                     "read -rs K && export K && ./mezmo-governance policy show"):
            self.assertIsNone(command_problem(good), good)
        for bad in ("./mezmo-governance install claude-code; then ./mezmo-governance signup",
                    "fix X, then run signup again", "./mezmo-governance signup --email <address>",
                    "the same command again", "./mezmo-governance policy show, once it is fixed"):
            self.assertIsNotNone(command_problem(bad), bad)

    def test_anywhere_takes_only_a_launcher_and_python_by_absolute_path(self) -> None:
        launcher = shlex.quote(str(README.parent / "mezmo-governance"))
        self.assertIsNone(command_problem(f"{launcher} signup && {shlex.quote(sys.executable)} x.py", anywhere=True))
        for bad in ("./mezmo-governance signup", "mezmo-governance signup", "/nowhere/mezmo-governance signup",
                    f"{launcher} signup && python3 x.py"):
            self.assertIsNotNone(command_problem(bad, anywhere=True), bad)


class SecretTests(SecretsCase):
    def test_a_kept_secret_is_masked_before_any_cut(self) -> None:
        secret = "so-canary-91be4c7d"
        so.keep_secret(secret)
        for pad in (0, 290, 295, 299):
            with self.subTest(pad=pad):
                self.assertNotIn(secret[:4], so.one_line("x" * pad + secret))
        stop = so.stop_json(so.Stop("x" * 295 + secret, "need " + secret, so.WHO_YOU, "next " + secret), "c")
        self.assertNotIn(secret[:4], json.dumps(stop))
        out = io.StringIO()
        so.emit_stop(so.Stop("failed " + secret, "need", so.WHO_YOU), "c", False, out)
        self.assertNotIn(secret, out.getvalue())

    def test_every_encoded_form_of_a_kept_secret_is_masked(self) -> None:
        # A reply may quote a key or password as JSON, a form or a URL sent it, or as a printer escapes it.
        import urllib.parse
        for secret in ('key"wi\\th-q 1', "Token so\\b\"ack-\u00e9 2"):
            so.keep_secret(secret)
            bare = secret[len("Token "):] if secret.startswith("Token ") else secret
            for form in (json.dumps(bare)[1:-1], json.dumps(bare, ensure_ascii=False)[1:-1],
                         urllib.parse.quote_plus(bare), urllib.parse.quote(bare), urllib.parse.quote(bare, safe=""),
                         bare.encode("unicode_escape").decode("ascii"), json.dumps(json.dumps(bare)[1:-1])[1:-1]):
                with self.subTest(secret=secret, form=form):
                    self.assertEqual(so.one_line(f"said {form}."), "said ***.")
                    self.assertIsNone(so.whole_command(f"run {form}"))

    def test_short_or_empty_values_are_not_kept(self) -> None:
        for value in (None, "", "abc"):
            so.keep_secret(value)
        self.assertEqual(so.one_line("abc and more"), "abc and more")

    def test_no_doc_puts_a_secret_on_a_launchctl_command_line(self) -> None:
        # launchctl setenv takes the value as an argument, which any local user's ps shows (sd:13167).
        root = README.parent
        setenv = re.compile(r"launchctl\s+setenv\s+[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD)\b")
        found = []
        for path in sorted(root.rglob("*.md")):
            if {".git", "node_modules"} & set(path.relative_to(root).parts):
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if setenv.search(line):
                    found.append(f"{path.relative_to(root)}:{number}")
        self.assertEqual(found, [])


class RunJsonTests(SecretsCase):
    def run_json(self, mode: str) -> tuple:
        result = subprocess.run([sys.executable, "-c", RUN_JSON, str(Path(so.__file__).parent), mode],
                                capture_output=True, text=True, timeout=60, check=False)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 1, result.stdout)
        self.assertIn("plan  one step", result.stderr)
        self.assertIn("a child writes to fd 1", result.stderr)
        return result.returncode, json.loads(lines[0])

    def test_stdout_is_one_object_whatever_the_handler_prints(self) -> None:
        self.assertEqual(self.run_json("ok"), (0, {"ok": True, "command": "x"}))
        code, stop = self.run_json("stop")
        self.assertEqual((code, stop["failed"], stop["who"], stop["nextStep"]), (1, "no key", so.WHO_ADMIN, "export it"))
        code, stop = self.run_json("fail")
        self.assertEqual((code, stop["failed"], stop["nextStep"]), (1, "codex: one; pi: two", "again"))
        code, stop = self.run_json("raise")
        self.assertEqual(code, 1)
        self.assertIn("unexpected error: RuntimeError at <string>:", stop["failed"])

    def test_an_unexpected_error_shows_its_type_never_its_text(self) -> None:
        # An exception's text can quote a key no run kept, such as urllib's refusal of a header: the
        # stop and stderr name the error's type and where it was raised, and drop the text and traceback.
        for mode in ("json", "text"):
            with self.subTest(mode=mode):
                result = subprocess.run([sys.executable, "-c", RAISE, str(Path(so.__file__).parent), mode],
                                        capture_output=True, text=True, timeout=60, check=False)
                self.assertEqual(result.returncode, 1, result.stderr)
                said = result.stdout + result.stderr
                self.assertNotIn(UNKEPT, said)
                self.assertNotIn("Traceback", said)
                self.assertIn("unexpected error: ValueError at <string>:", said)

    def test_a_prompt_shows_masked_through_two_captures(self) -> None:
        # setup codex under --json writes its child's prompt to stderr, which run_json captures too.
        so.keep_secret(KEPT)
        shown = io.StringIO()
        inner = so.Capture(so.Capture(shown))
        inner.write(f"key {KEPT}? ")
        inner.flush_partial()
        self.assertEqual(shown.getvalue(), "key ***? ")

    def test_a_key_split_across_two_reads_never_shows(self) -> None:
        # setup codex shows an unfinished line after each short read: a key can be cut at any character, and one
        # kept key can be the start of another, or hold a piece that starts like itself.
        for keys in ((KEPT,), ("abcab", "abcabXYZW"), ("aaaa", "aaaabaaaa")):
            for key in keys:
                text = f"key {key}? next {key}{key}: "
                for cut in range(1, len(text)):
                    with self.subTest(keys=keys, key=key, cut=cut), mock.patch.object(so, "SECRETS", set(keys)):
                        shown = io.StringIO()
                        out = so.Capture(so.Capture(shown))
                        for piece in (text[:cut], text[cut:]):
                            out.write(piece)
                            out.flush_partial()
                        for kept in keys:
                            self.assertNotIn(kept, shown.getvalue())
                        # No piece of a key either: only the text around the keys is left.
                        self.assertEqual(re.sub(r"\*+", "*", shown.getvalue()), "key *? next *: ")

    def test_a_prompt_that_ends_like_a_key_starts_shows_when_the_line_goes_on(self) -> None:
        with mock.patch.object(so, "SECRETS", {"sta_0123"}):
            shown = io.StringIO()
            out = so.Capture(shown)
            out.write("give the sta")
            out.flush_partial()
            self.assertEqual(shown.getvalue(), "give the ")
            out.write("tus")
            out.close_line()
            self.assertEqual(shown.getvalue(), "give the status\n")

    def test_run_text_masks_stderr_too(self) -> None:
        # A handler's warnings and a stop it prints to stderr can quote a reply that echoes the key.
        self.assert_stderr_masked("so.run_text(handler)")

    def test_run_json_masks_the_handlers_own_stderr(self) -> None:
        self.assert_stderr_masked("so.run_json('x', handler, so.Stop('x failed', 'fixed'))")

    def assert_stderr_masked(self, run: str) -> None:
        script = (
            "import sys; sys.path.insert(0, sys.argv[1]); import setup_output as so\n"
            f"so.keep_secret({KEPT!r})\n"
            f"def handler():\n    print('warn  Mezmo said {KEPT}', file=sys.stderr)\n    return 0\n"
            f"sys.exit({run})\n"
        )
        result = subprocess.run([sys.executable, "-c", script, str(Path(so.__file__).parent)],
                                capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(KEPT, result.stderr)
        self.assertIn("warn  Mezmo said ***", result.stderr)

    def test_extra_fields_keep_their_names_and_mask_only_values(self) -> None:
        # A key typed as "checks" masks the doctor's lines, never the field that holds them.
        script = (
            "import sys; sys.path.insert(0, sys.argv[1]); import setup_output as so\n"
            "so.keep_secret('checks')\n"
            "extra = {'checks': [{'id': 'mezmo.key', 'detail': 'saw checks', 'n': 1, 'ok': True}]}\n"
            "sys.exit(so.run_json('x', lambda: 0, so.Stop('x failed', 'fixed'), extra))\n"
        )
        result = subprocess.run([sys.executable, "-c", script, str(Path(so.__file__).parent)],
                                capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "ok": True, "command": "x",
            "checks": [{"id": "mezmo.key", "detail": "saw ***", "n": 1, "ok": True}],
        })


PROMPT = r"""
import os, sys
sys.path.insert(0, sys.argv[1])
import setup_output as so
class Stdin:
    # A read marks the stream it waits on, so the test sees what was shown before it.
    def readline(self, *_):
        os.write(int(sys.argv[3]), b"<read>\n")
        return "y\n"
sys.stdin = Stdin()
def handler():
    print("plan  one step")
    answer = input("Replace it? [y/N]: ")
    print(f"ok    answered {answer}")
    return 0
if sys.argv[2] == "json":
    sys.exit(so.run_json("x", handler, so.Stop("x failed", "fixed")))
sys.exit(so.run_text(handler))
"""


SPLIT = r"""
import os, sys
sys.path.insert(0, sys.argv[1])
import setup_output as so
secret = sys.argv[2]
so.keep_secret(secret)
def handler(at):
    def run():
        for stream in (sys.stdout, sys.stderr):
            stream.write("x " + secret[:at])
            stream.flush()
            stream.write(secret[at:] + " y\n")
            stream.flush()
        print("FAIL  stderr " + secret + " reason", file=sys.stderr)
        return 1
    return run
for at in range(len(secret) + 1):
    so.run_text(handler(at))
    so.run_json("x", handler(at), so.Stop("x failed", "fixed"))
"""


class PromptTests(SecretsCase):
    """A question shows before setup waits for its answer, with or without --json (sd:13342)."""

    def run_prompt(self, mode: str, fd: int) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-c", PROMPT, str(Path(so.__file__).parent), mode, str(fd)],
                              capture_output=True, text=True, timeout=60, check=False)

    def test_a_prompt_shows_before_the_answer_is_read(self) -> None:
        result = self.run_prompt("text", 1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("plan  one step\nReplace it? [y/N]: <read>\n", result.stdout)
        self.assertIn("ok    answered y\n", result.stdout)

    def test_with_json_a_prompt_shows_on_stderr_and_stdout_stays_one_object(self) -> None:
        result = self.run_prompt("json", 2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Replace it? [y/N]: <read>\n", result.stderr)
        self.assertEqual(json.loads(result.stdout), {"ok": True, "command": "x"})

    def test_a_secret_split_at_any_offset_by_a_flush_is_never_shown(self) -> None:
        # A flush between two writes that split a kept secret: no part of it reaches stdout or stderr, with or
        # without --json (sd:13342 round 5).
        secret = "sts_fake-split-secret-0005"
        result = subprocess.run([sys.executable, "-c", SPLIT, str(Path(so.__file__).parent), secret],
                                capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        shown = result.stdout + result.stderr
        for size in range(so.MIN_SECRET, len(secret) + 1):
            for start in range(0, len(secret) - size + 1):
                self.assertNotIn(secret[start:start + size], shown)
        self.assertEqual(shown.count("x *** y"), 4 * (len(secret) + 1), shown)
        # Under --json the FAIL written to stderr is the reason in the object, masked.
        objects = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
        self.assertEqual({o["failed"] for o in objects}, {"stderr *** reason"})

    def test_a_flushed_line_is_still_masked_and_read_for_its_fail(self) -> None:
        out = io.StringIO()
        capture = so.Capture(out)
        so.keep_secret("sts_fake-prompt-secret-0001")
        capture.write("FAIL  token sts_fake-prompt-secret-0001 ")
        capture.flush()
        capture.write("refused\n")
        self.assertNotIn("sts_fake-prompt-secret-0001", out.getvalue())
        self.assertEqual(out.getvalue(), "FAIL  token *** refused\n")
        self.assertEqual(capture.fails, ["token sts_fake-prompt-secret-0001 refused"])

    def test_a_last_line_flushed_with_no_newline_is_read_for_its_fail(self) -> None:
        out = io.StringIO()
        capture = so.Capture(out)
        capture.write("FAIL  no answer")
        capture.flush()
        capture.close_line()
        self.assertEqual((out.getvalue(), capture.fails), ("FAIL  no answer\n", ["no answer"]))


if __name__ == "__main__":
    unittest.main()


class ReadmeSecretArgvTests(unittest.TestCase):
    """A README command never puts a key on a command line, where ps and shell history show it."""

    SECRET = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD)")
    ASSIGN = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
    EXPANSION = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
    # Older lines that sd:13167 fixes: launchctl setenv has no stdin form.
    KNOWN = {'launchctl setenv MEZMO_GOVERNANCE_TOKEN "$MEZMO_GOVERNANCE_TOKEN"'}

    def blocks(self, text: str) -> list:
        return re.findall(r"^```(?:bash|sh|shell)\n(.*?)^```", text, flags=re.S | re.M)

    def leaks(self, block: str) -> list:
        """Each command line that expands a key, or a variable a key went into, outside a here-string."""
        secret_vars: set = set()
        found = []
        for line in block.replace("\\\n", " ").splitlines():
            code = line.split("#", 1)[0] if line.lstrip().startswith("#") else line
            assigned = self.ASSIGN.match(code)
            if assigned:
                names = set(self.EXPANSION.findall(assigned.group(2)))
                if any(self.SECRET.search(n) or n in secret_vars for n in names):
                    secret_vars.add(assigned.group(1))
                continue
            argv = code.split("<<<", 1)[0]
            names = self.EXPANSION.findall(argv)
            if any(self.SECRET.search(n) or n in secret_vars for n in names):
                found.append(line.strip())
        return found

    def test_the_scanner_finds_a_key_on_a_command_line(self) -> None:
        self.assertEqual(self.leaks('AUTH="Authorization: Token $MEZMO_X_KEY"\ncurl -H "$AUTH" x'),
                         ['curl -H "$AUTH" x'])
        self.assertEqual(self.leaks("curl -H @- x <<<\"Authorization: Token $MEZMO_X_KEY\""), [])
        self.assertEqual(self.leaks('export MEZMO_GOVERNANCE_TOKEN="<token>"'), [])

    def test_no_readme_command_puts_a_key_on_its_command_line(self) -> None:
        root = README.parent
        for path in sorted([README, *root.glob("*/README.md"), *root.glob("docs/*.md")]):
            for block in self.blocks(path.read_text(encoding="utf-8")):
                with self.subTest(path=str(path.relative_to(root))):
                    self.assertEqual([line for line in self.leaks(block) if line not in self.KNOWN], [])
