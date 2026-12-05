"""setup_output: stops an agent can act on, the trust notice, and run tags."""

from __future__ import annotations

import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup_output as so  # noqa: E402

README = Path(__file__).resolve().parent.parent / "README.md"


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


class NoticeTests(unittest.TestCase):
    def test_the_notice_is_short_and_points_at_the_readme_section(self) -> None:
        self.assertLessEqual(len(so.NOTICE.splitlines()), 14)
        self.assertIn('"What leaves your machine"', so.NOTICE)
        self.assertIn("## What leaves your machine", README.read_text(encoding="utf-8"))


class TagTests(unittest.TestCase):
    def test_a_tag_names_its_run_and_only_an_exact_name_matches(self) -> None:
        self.assertEqual(so.run_tag("run1"), "mezmo-setup-run1")
        self.assertEqual(so.tag_run("mezmo-setup-run1"), "run1")
        for name in ("my-mezmo-setup-run1", "mezmo-setup-", "mezmo-setup-Run1", "mezmo-setup-run1 ", "mezmo-setup-a/b",
                     "mezmo-setup-" + "a" * 33, None, 7, "agent-setup-run1"):
            with self.subTest(name=name):
                self.assertIsNone(so.tag_run(name))
        for run in ("", "-x", "A", "a" * 33, "a\\nb"):
            with self.subTest(run=run), self.assertRaises(ValueError):
                so.run_tag(run)


if __name__ == "__main__":
    unittest.main()
