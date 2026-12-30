"""The inventory sync with real SDK servers, against local mocks."""

from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "tools"))
from inventory_testing import TOOLS, MockMcp, app  # noqa: E402

try:
    from agents import Agent
    from agents.mcp import MCPServerStdio, MCPServerStreamableHttp
except ImportError:
    Agent = None

if Agent is not None:
    from mezmo_governance_openai_agents import MezmoGovernance, mezmo_inventory


@unittest.skipUnless(Agent is not None, "openai-agents is not installed")
class InventoryTests(unittest.TestCase):
    def test_a_connected_server_is_asked_through_its_session(self) -> None:
        async def run(url: str):
            async with MCPServerStreamableHttp(params={"url": url, "headers": {"X-Key": "s3cret"}}, name="k8s") as server:
                local = MCPServerStdio(params={"command": "npx", "args": ["-y", "@a/b", "--token=s3cret"]}, name="local")
                inner = Agent(name="inner", mcp_servers=[server, local])
                agent = Agent(name="outer", handoffs=[inner])
                return await MezmoGovernance(app_name="Billing").sync_inventory(agent)

        with app(mezmo_inventory, "openai_agents") as mezmo, MockMcp(TOOLS) as server:
            outcome = asyncio.run(run(server.url))
            self.assertEqual((outcome["result"], outcome["servers"], outcome["tools"]), ("sent", 2, 2))
            servers = mezmo.servers()
            self.assertEqual(servers["k8s"]["names"], {"pods.list": "pods_list", "get": "get"})
            self.assertEqual((servers["k8s"]["evidence"], servers["k8s"]["transport"], servers["k8s"]["auth"]),
                             ("handshake", "streamable_http", "static"))
            self.assertEqual((servers["local"]["transport"], servers["local"]["evidence"], servers["local"]["names"]),
                             ("stdio", "config", {}))
            self.assertIn({"readOnlyHint": True, "vendor": 1}, [item.get("annotations") for item in mezmo.definitions()])
            self.assertNotIn("s3cret", str(mezmo.sent() + mezmo.sent("POST")))

    def test_govern_starts_it_when_the_apps_name_is_known(self) -> None:
        async def run(mezmo, url: str, **options) -> bool:
            async with MCPServerStreamableHttp(params={"url": url}, name="k8s") as server:
                MezmoGovernance(**options).govern(Agent(name="a", mcp_servers=[server]))
                return await asyncio.to_thread(mezmo.wait, 10 if options else 0.5)

        with MockMcp(TOOLS) as server:
            for options, expected in (({"app_name": "Billing"}, True), ({}, False)):
                with self.subTest(options=options), app(mezmo_inventory, "openai_agents") as mezmo:
                    self.assertEqual(asyncio.run(run(mezmo, server.url, **options)), expected)

    def test_a_call_says_which_server_and_definition_it_uses(self) -> None:
        async def run(mezmo, url: str, governance):
            async with MCPServerStreamableHttp(params={"url": url}, name="k8s") as server:
                agent = governance.govern(Agent(name="a", mcp_servers=[server]))
                self.assertTrue(await asyncio.to_thread(mezmo.wait))
                [guardrail] = server.tool_input_guardrails
                context = SimpleNamespace(tool_name="pods.list", tool_call_id="c", tool_arguments="{}", tool_namespace=None, run_config=None)
                await guardrail.guardrail_function(SimpleNamespace(context=context, agent=agent))

        sent = []

        async def http(method, url, payload, timeout):
            sent.append(payload)
            return 200, {"approved": True}

        with app(mezmo_inventory, "openai_agents") as mezmo, MockMcp(TOOLS) as server:
            asyncio.run(run(mezmo, server.url, MezmoGovernance(app_name="Billing", http=http)))
            item = sent[0]["items"][0]
            self.assertEqual({key: item.get(key) for key in ("server", "tool_digest")}, mezmo.said_of("k8s", "pods_list", server.url))

    def test_without_a_loop_an_http_server_is_asked_directly(self) -> None:
        with app(mezmo_inventory, "openai_agents", MEZMO_GOVERNANCE_APP_NAME="billing") as mezmo, MockMcp(TOOLS) as server:
            MezmoGovernance().govern(Agent(name="a", mcp_servers=[MCPServerStreamableHttp(params={"url": server.url}, name="k8s")]))
            self.assertTrue(mezmo.wait())
            self.assertEqual(mezmo.servers()["k8s"]["names"], {"pods.list": "pods_list", "get": "get"})

    def test_a_failure_never_reaches_the_app(self) -> None:
        class Broken:
            name = "broken"
            tool_input_guardrails = None

            @property
            def params(self):
                raise RuntimeError("private")

        agent = Agent(name="a")
        agent.mcp_servers = [Broken()]
        with app(mezmo_inventory, "openai_agents"):
            governance = MezmoGovernance(app_name="Billing")
            governance.govern(agent)
            self.assertEqual(asyncio.run(governance.sync_inventory(agent)), {"result": "failed", "reason": "RuntimeError"})
            self.assertEqual(asyncio.run(MezmoGovernance().sync_inventory(Agent(name="a")))["result"], "failed")


if __name__ == "__main__":
    unittest.main()
