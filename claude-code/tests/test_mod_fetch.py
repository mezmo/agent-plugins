"""The mod's one network request names its host at the call, for the plugin directory."""

import re
import unittest
from pathlib import Path

HOOKS = Path(__file__).resolve().parent.parent / "hooks"


def check_url() -> str:
    """CHECK_URL as status.ts builds it."""
    text = (HOOKS / "status.ts").read_text(encoding="utf-8")
    endpoint = re.search(r"export const MEZMO_OTEL_ENDPOINT = '([^']+)'", text)
    path = re.search(r"export const CHECK_URL = `\$\{MEZMO_OTEL_ENDPOINT\}([^`]+)`", text)
    assert endpoint and path, "status.ts no longer builds CHECK_URL as this test reads it"
    return endpoint.group(1) + path.group(1)


class ModFetchTests(unittest.TestCase):
    def test_each_fetch_writes_out_the_check_url(self) -> None:
        calls = []
        for source in sorted(HOOKS.glob("*.ts")):
            calls += re.findall(r"\$\.http\.fetch\(\s*([^,)]+)", source.read_text(encoding="utf-8"))
        self.assertEqual(calls, [f"'{check_url()}'"])


if __name__ == "__main__":
    unittest.main()
