"""The inventory sync from ClaudeAgentOptions.mcp_servers, against local mocks."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parents[1] / "tools"))
from inventory_testing import TOOLS, MockMcp, app  # noqa: E402

from mezmo_governance_claude_agent_sdk import mezmo_governance_hooks, mezmo_inventory, sync_inventory  # noqa: E402

try:
    import claude_agent_sdk
except ImportError:
    claude_agent_sdk = None


class InventoryTests(unittest.TestCase):
    def test_a_dict_and_a_file_of_servers_are_sent(self) -> None:
        with app(mezmo_inventory, "claude_agent_sdk") as mezmo, MockMcp(TOOLS) as server, tempfile.TemporaryDirectory() as folder:
            servers = {
                "my docs": {"type": "http", "url": server.url, "headers": {"Authorization": "Bearer s3cret"}},
                "local": {"command": "npx", "args": ["-y", "@a/b", "s3cret"], "env": {"KEY": "s3cret"}},
                "old": {"type": "sse", "url": "https://old.example.test/sse?key=s3cret"},
            }
            path = Path(folder) / "mcp.json"
            path.write_text(json.dumps({"mcpServers": servers}))
            results = [asyncio.run(sync_inventory(given, app_name="Billing"))["result"] for given in (servers, path, str(path), path.read_text())]
            self.assertEqual(results, ["sent", "unchanged", "unchanged", "unchanged"])
            sent = mezmo.servers()
            self.assertEqual({name: (fields.get("transport"), fields["evidence"], fields["names"]) for name, fields in sent.items()}, {
                "my_docs": ("streamable_http", "handshake", {"pods.list": "pods_list", "get": "get"}),
                "local": ("stdio", "config", {}), "old": ("sse", "config", {})})
            self.assertNotIn("s3cret", str(mezmo.sent() + mezmo.sent("POST")))

    def test_a_call_says_which_server_and_definition_it_uses(self) -> None:
        sent = []

        async def http(method, url, payload, timeout):
            sent.append(payload)
            return 200, {"approved": True}

        with app(mezmo_inventory, "claude_agent_sdk") as mezmo, MockMcp(TOOLS) as server:
            servers = {"k8s": {"type": "http", "url": server.url}}
            hooks = mezmo_governance_hooks(mcp_servers=servers, app_name="Billing", http=http)
            self.assertTrue(mezmo.wait())
            event = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "mcp__k8s__pods_list", "tool_input": {}, "tool_use_id": "c"}
            matcher = hooks["PreToolUse"][0]
            [hook] = matcher["hooks"] if isinstance(matcher, dict) else matcher.hooks
            asyncio.run(hook(event, "c", {"signal": None}))
            item = sent[0]["items"][0]
            self.assertEqual({key: item.get(key) for key in ("server", "tool_digest")}, mezmo.said_of("k8s", "pods_list", server.url))

    def test_what_it_cannot_read_never_raises(self) -> None:
        with app(mezmo_inventory, "claude_agent_sdk"):
            for given in (None, 3, "/no/such/file.json", "{"):
                self.assertEqual(asyncio.run(sync_inventory(given, app_name="Billing"))["result"], "failed")
            self.assertEqual(asyncio.run(sync_inventory({}))["result"], "failed")

    @unittest.skipUnless(claude_agent_sdk is not None, "claude-agent-sdk is not installed")
    def test_the_hooks_start_it_and_a_server_inside_the_app_is_listed(self) -> None:
        @claude_agent_sdk.tool("notes.add", "Add a note", {"text": str})
        async def add(arguments):
            return {"content": []}

        async def run(mezmo, **options) -> bool:
            servers = {"notes": claude_agent_sdk.create_sdk_mcp_server("notes", tools=[add])}
            hooks = mezmo_governance_hooks(mcp_servers=servers, **options)
            self.assertEqual(set(hooks), {"PreToolUse", "PostToolUse", "PostToolUseFailure"})
            return await asyncio.to_thread(mezmo.wait, 10 if options else 0.5)

        for options, expected in (({"app_name": "Billing"}, True), ({}, False)):
            with self.subTest(options=options), app(mezmo_inventory, "claude_agent_sdk") as mezmo:
                self.assertEqual(asyncio.run(run(mezmo, **options)), expected)
                if expected:
                    self.assertEqual(mezmo.servers()["notes"]["names"], {"notes.add": "notes_add"})
                    self.assertNotIn("transport", mezmo.servers()["notes"])
                    self.assertEqual(mezmo.servers()["notes"]["server_info"], {"name": "notes", "version": "1.0.0"})


if __name__ == "__main__":
    unittest.main()
