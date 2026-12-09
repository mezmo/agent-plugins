"""Tests for scripts/ledger_investigation.py, the CLI that joins and closes investigations.

`join` and `close` run in this process with a cleared environment.
"""

import json
import os
import pathlib
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from typing import Tuple
from unittest.mock import patch

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import ledger_investigation  # noqa: E402

INCIDENT_KEY = "pagerduty:Q34FCCWSTU9OI2"


class PrintTests(unittest.TestCase):
    """`join` and `close`: one line of JSON, and no I/O beyond it. No setting is needed."""

    def setUp(self) -> None:
        environment = patch.dict(os.environ, {}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def run_main(self, *argv: str) -> Tuple[int, str, str]:
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = ledger_investigation.main(list(argv))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_there_is_no_id_subcommand(self) -> None:
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as raised:
            ledger_investigation.main(["id", "--incident-key", INCIDENT_KEY])
        self.assertEqual(raised.exception.code, 2)

    def test_join_and_close_print_their_one_line(self) -> None:
        closing = ("--status", "mitigated", "--summary", "  Restarted it.\n\nThe cause is still open,  owned by on-call. ")
        for command, action, extra, printed in (
            ("close", "closed", closing,
             {"status": "mitigated", "summary": "Restarted it. The cause is still open, owned by on-call."}),
            ("join", "joined", (), {}),
        ):
            with self.subTest(command=command):
                code, stdout, stderr = self.run_main(command, "--incident-key", INCIDENT_KEY, *extra)
                self.assertEqual((code, stderr), (0, ""))
                self.assertEqual(stdout.count("\n"), 1)
                self.assertEqual(json.loads(stdout), {"action": action, "incident_key": INCIDENT_KEY, **printed})

    def test_close_needs_a_status_and_a_summary(self) -> None:
        for arguments in (
            (),
            ("--status", "resolved"),
            ("--summary", "Fixed it."),
            ("--status", "fixed", "--summary", "Fixed it."),
        ):
            with self.subTest(arguments=arguments), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as raised:
                ledger_investigation.main(["close", "--incident-key", INCIDENT_KEY, *arguments])
            self.assertEqual(raised.exception.code, 2)
        for summary, words in ((" \n ", "close needs a --summary"), ("x" * 2001, "the summary is 2001 characters")):
            with self.subTest(summary=summary[:10]):
                code, stdout, stderr = self.run_main(
                    "close", "--incident-key", INCIDENT_KEY, "--status", "resolved", "--summary", summary
                )
                self.assertEqual((code, stdout), (2, ""))
                self.assertIn(words, stderr)
        code, stdout, _ = self.run_main("close", "--incident-key", INCIDENT_KEY, "--status", "no_action", "--summary", "x" * 2000)
        self.assertEqual((code, json.loads(stdout)["status"]), (0, "no_action"))

    def test_join_prints_the_service_it_is_given(self) -> None:
        code, stdout, stderr = self.run_main("join", "--incident-key", INCIDENT_KEY, "--service", " checkout ")
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(stdout, '{"action":"joined","incident_key":"%s","service":"checkout"}\n' % INCIDENT_KEY)

    def test_a_service_that_is_not_a_dns_label_is_refused(self) -> None:
        for service in ("Checkout Production", "checkout/prod", "Checkout", "123", "", "checkout-", "a" * 64):
            with self.subTest(service=service):
                code, stdout, stderr = self.run_main("join", "--incident-key", INCIDENT_KEY, "--service", service)
                self.assertEqual((code, stdout), (2, ""))
                self.assertIn("service must be a DNS label", stderr)
        for command in ("close",):
            with self.subTest(command=command), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as raised:
                ledger_investigation.main(
                    [command, "--incident-key", INCIDENT_KEY, "--status", "resolved", "--summary", "Done.", "--service", "checkout"]
                )
            self.assertEqual(raised.exception.code, 2)

    def test_a_key_that_is_not_source_colon_id_is_refused(self) -> None:
        for key in ("PagerDuty:Q34FCCWSTU9OI2", "github:123", "jira", "jira:", "jira:AB 12", "slack:C1\tT2"):
            with self.subTest(key=key):
                code, stdout, stderr = self.run_main("join", "--incident-key", key)
                self.assertEqual((code, stdout), (2, ""))
                self.assertIn("incident key must be <source>:<id>", stderr)
        with self.subTest(key="surrounding whitespace"):
            code, stdout, _ = self.run_main("join", "--incident-key", f"  {INCIDENT_KEY}\n")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(stdout), {"action": "joined", "incident_key": INCIDENT_KEY})


if __name__ == "__main__":
    unittest.main()
