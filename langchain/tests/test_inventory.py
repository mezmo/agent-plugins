"""The inventory sync with a real MultiServerMCPClient, against local mocks."""

from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parent / "tools"))
from inventory_testing import TOOLS, MockMcp, app  # noqa: E402

try:
    from mezmo_governance import mezmo_inventory
    from mezmo_governance.middleware import MezmoGovernanceMiddleware
except ImportError:
    MezmoGovernanceMiddleware = None
try:
    from langchain_mcp_adapters.client import MultiServerMCPClient
except ImportError:
    MultiServerMCPClient = None


@unittest.skipUnless(MezmoGovernanceMiddleware is not None, "langchain is not installed")
class InventoryTests(unittest.TestCase):
    def test_the_middleware_starts_it_when_it_has_the_apps_name_and_servers(self) -> None:
        with MockMcp(TOOLS, need={"X-Key": "s3cret"}) as server:
            connections = {
                "k8s": {"transport": "http", "url": server.url, "headers": {"X-Key": "s3cret"}},
                "local": {"transport": "stdio", "command": "uvx", "args": ["pkg==1.0", "--key=s3cret"]},
                "live": {"transport": "websocket", "url": "ws://127.0.0.1:9/mcp"},
            }
            for options, expected in (({"app_name": "Billing", "mcp_servers": connections}, True), ({"mcp_servers": connections}, False)):
                with self.subTest(options=list(options)), app(mezmo_inventory, "langchain") as mezmo:
                    MezmoGovernanceMiddleware(**options)
                    self.assertEqual(mezmo.wait(10 if expected else 0.5), expected)
                    if expected:
                        servers = mezmo.servers()
                        self.assertEqual(set(servers), {"k8s", "local", "live"})
                        self.assertEqual(servers["k8s"]["names"], {"pods.list": "pods_list", "get": "get"})
                        self.assertEqual(servers["local"]["launch"], {"executable": "uvx", "type": "pypi", "package": "pkg==1.0"})
                        self.assertNotIn("transport", servers["live"])
                        self.assertNotIn("s3cret", str(mezmo.sent() + mezmo.sent("POST")))

    def test_the_outcome_comes_back_and_a_bad_argument_never_raises(self) -> None:
        with app(mezmo_inventory, "langchain", MEZMO_GOVERNANCE_APP_NAME="Billing"), MockMcp(TOOLS) as server:
            middleware = MezmoGovernanceMiddleware()
            servers = {"k8s": {"transport": "streamable_http", "url": server.url}}
            self.assertEqual(asyncio.run(middleware.sync_inventory(servers))["result"], "sent")
            self.assertEqual(asyncio.run(middleware.sync_inventory(servers))["result"], "unchanged")
            self.assertEqual(asyncio.run(middleware.sync_inventory(servers, force=True))["result"], "sent")
            self.assertEqual(asyncio.run(middleware.sync_inventory())["result"], "failed")
            MezmoGovernanceMiddleware(mcp_servers=3)

    def test_a_call_says_which_server_and_definition_it_uses(self) -> None:
        with app(mezmo_inventory, "langchain") as mezmo, MockMcp(TOOLS) as server:
            middleware = MezmoGovernanceMiddleware(app_name="Billing")
            asyncio.run(middleware.sync_inventory({"k8s": {"transport": "http", "url": server.url}}))
            for name in ("pods.list", "k8s_pods.list"):
                request = SimpleNamespace(tool_call={"name": name, "args": {}, "id": "c"}, state={}, runtime=None, tool=None)
                [item] = middleware._payload(request)["items"]
                self.assertEqual({key: item.get(key) for key in ("server", "tool_digest")}, mezmo.said_of("k8s", "pods_list", server.url))

    @unittest.skipUnless(MultiServerMCPClient is not None, "langchain-mcp-adapters is not installed")
    def test_a_client_and_an_open_session_are_both_taken(self) -> None:
        async def run(url: str):
            client = MultiServerMCPClient({"k8s": {"transport": "http", "url": url}})
            middleware = MezmoGovernanceMiddleware(app_name="Billing")
            first = await middleware.sync_inventory(client)
            async with client.session("k8s") as session:
                return first, await middleware.sync_inventory({"opened": session})

        with app(mezmo_inventory, "langchain") as mezmo, MockMcp(TOOLS) as server:
            first, second = asyncio.run(run(server.url))
            self.assertEqual((first["result"], second["result"]), ("sent", "sent"))
            servers = mezmo.servers()
            self.assertEqual(servers["k8s"]["digest"], servers["opened"]["digest"])
            self.assertEqual(servers["opened"]["evidence"], "handshake")


if __name__ == "__main__":
    unittest.main()
