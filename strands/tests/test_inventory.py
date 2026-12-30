"""The inventory sync with real Strands MCP clients, against local mocks."""

import asyncio
import importlib.util
import sys
import unittest
from pathlib import Path

if importlib.util.find_spec("strands") is None:
    raise unittest.SkipTest("Install strands/requirements.txt to run the Strands plugin tests")

from mcp import ClientSession
from strands import Agent
from strands.tools.mcp import MCPClient
from test_plugin import OneCall

from mezmo_strands import MezmoStrands, mezmo_inventory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from inventory_testing import TOOLS, MockMcp, app  # noqa: E402


def connect(url, **options):
    try:
        from mcp.client.streamable_http import streamable_http_client as transport
    except ImportError:
        from mcp.client.streamable_http import streamablehttp_client as transport
    return MCPClient(lambda: transport(url), **options)


class InventoryTest(unittest.TestCase):
    def plugin(self, mezmo, **options):
        return MezmoStrands(mcp_url=mezmo.base + "/mcp", governance_token="app-key", **options)

    def test_an_agent_starts_it_when_the_apps_name_is_known(self):
        with MockMcp(TOOLS) as server:
            for options, expected in (({"app_name": "Billing"}, True), ({}, False)):
                with self.subTest(options=options), app(mezmo_inventory, "strands") as mezmo, connect(server.url) as source:
                    Agent(model=OneCall(), tools=source.list_tools_sync(), plugins=[self.plugin(mezmo, **options)], callback_handler=None)
                    self.assertEqual(mezmo.wait(10 if expected else 0.5), expected)
                    if expected:
                        # The server names itself: nothing else does here.
                        self.assertEqual(mezmo.servers()["mock-server"]["names"], {"pods.list": "pods_list", "get": "get"})
                        self.assertIn({"readOnlyHint": True, "vendor": 1}, [item.get("annotations") for item in mezmo.definitions()])

    def test_each_client_is_one_server_with_every_tool_under_its_own_name(self):
        with app(mezmo_inventory, "strands") as mezmo, MockMcp(TOOLS) as one, MockMcp(TOOLS[1:]) as two:
            with connect(one.url, prefix="k", tool_filters={"allowed": ["get"]}) as first, connect(two.url) as second:
                plugin = self.plugin(mezmo, app_name="Billing", tool_namespaces={"k_get": "k8s"})
                tools = [*first.list_tools_sync(), *second.list_tools_sync()]
                agent = Agent(model=OneCall(), tools=tools, callback_handler=None)
                self.assertEqual(asyncio.run(plugin.sync_inventory(agent))["result"], "sent")
                self.assertEqual(asyncio.run(plugin.sync_inventory(agent))["result"], "unchanged")
            servers = mezmo.servers()
            if hasattr(ClientSession, "server_info"):  # An mcp 1 session does not keep it.
                self.assertEqual([fields["server_info"]["name"] for fields in servers.values()], ["mock-server"] * 2)
            self.assertEqual({name: fields["names"] for name, fields in servers.items()},
                             {"k8s": {"pods.list": "pods_list", "get": "get"}, "mock-server": {"get": "get"}})

    def test_a_call_says_which_server_and_definition_it_uses(self):
        with app(mezmo_inventory, "strands") as mezmo, MockMcp(TOOLS) as server, connect(server.url) as source:
            plugin = self.plugin(mezmo, app_name="Billing", tool_namespaces={"pods.list": "k8s"})
            tools = source.list_tools_sync()
            asyncio.run(plugin.sync_inventory(Agent(model=OneCall(), tools=tools, callback_handler=None)))
            # Its config names no address: Strands only has a function that connects.
            expected = mezmo.said_of("k8s", "pods_list", server.url)
            del expected["server"]["endpoint"]
            self.assertEqual(plugin._known_server(tools[0]), expected)
            self.assertEqual(plugin._known_server(object()), {})

    def test_a_failure_never_reaches_the_app(self):
        with app(mezmo_inventory, "strands") as mezmo:
            agent = Agent(model=OneCall(), callback_handler=None)
            self.assertEqual(asyncio.run(self.plugin(mezmo).sync_inventory(agent))["result"], "failed")
            ledger = MezmoStrands(mcp_url=mezmo.base + "/mcp", ledger_token="key", app_name="Billing")
            self.assertEqual(asyncio.run(ledger.sync_inventory(agent))["result"], "failed")
            self.assertEqual(asyncio.run(self.plugin(mezmo, app_name="Billing").sync_inventory(None))["result"], "failed")


if __name__ == "__main__":
    unittest.main()
