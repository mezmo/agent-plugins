"""What every SDK adapter's inventory tests share: a temporary home, a mock Mezmo, and one registered app."""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mock_governance  # noqa: E402
from mock_mcp import MockMcp, tool  # noqa: E402

__all__ = ["App", "MockMcp", "TOOLS", "app", "tool"]

APP = "Billing"
# An annotation no SDK knows, and a name Mezmo changes: both must reach it as the server sent them.
TOOLS = [tool("pods.list", annotations={"readOnlyHint": True, "vendor": 1}), tool("get")]


class App:
    def __init__(self, state: Dict[str, Any], base: str) -> None:
        self.state = state
        self.url = base + "/v3/governance/workflow/authorize"
        self.base = base

    def sent(self, method: str = "POST") -> List[Dict[str, Any]]:
        return [body for verb, path, _, body in list(self.state["calls"]) if verb == method and path.endswith("/inventory")]

    def wait(self, seconds: float = 10) -> bool:
        """Whether a sync sends a server within the time."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.sent("POST"):
                return True
            time.sleep(0.02)
        return False

    def servers(self) -> Dict[str, Any]:
        """Each server's fields, by label, with its tools as {the server's own name: the name Mezmo knows}."""
        found: Dict[str, Any] = {}
        for item in (item for body in self.sent() for item in body["components"]):
            if item["type"] == "mcp_server":
                found.setdefault(item["id"], {}).update(item["mcp_server_fields"], names={})
        for item in (item for body in self.sent() for item in body["components"]):
            if item["type"] == "tool":
                found[item["provider"]]["names"][item["id"][len(item["provider"]) + 1:]] = item["name"]
        return found

    def said_of(self, label: str, name: str, url: str) -> Dict[str, Any]:
        """What a call to a tool of a MockMcp says besides the call: its server and its definition's digest, both as
        the inventory sent them."""
        [digest] = {item["tool_fields"]["digest"]["value"] for body in self.sent() for item in body["components"]
                    if item["type"] == "tool" and (item["provider"], item["name"]) == (label, name)}
        return {"server": {"id": label, "endpoint": url, "version": "1.2.3", "evidence": "handshake",
                           "digest": self.servers()[label]["digest"]},
                "tool_digest": {"algorithm": "sha-256", "value": digest}}

    def definitions(self) -> List[Dict[str, Any]]:
        return [item["tool_fields"]["definition"] for body in self.sent("POST") for item in body["components"]
                if "definition" in item.get("tool_fields", {})]


@contextlib.contextmanager
def app(module: Any, runtime: str, **variables: str) -> Iterator[App]:
    """A mock Mezmo where the app named Billing is registered, and an environment that leads to it."""
    with tempfile.TemporaryDirectory() as folder:
        environment = {"PATH": os.environ["PATH"], "HOME": folder, "USERPROFILE": folder, "USER": "tester"}
        with mock.patch.dict(os.environ, environment, clear=True):
            state = mock_governance.governance_state()
            state["agents"] = [{"agent_id": "64f1c2e5a1b2c3d4e5f6a7b9", "name": APP, "status": "active",
                                "instance_id": module.instance_id(runtime, APP)}]
            handler = mock_governance.make_handler([], [], state)
            handler.log_message = lambda *args: None  # type: ignore[method-assign, assignment]
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
            found = App(state, f"http://127.0.0.1:{server.server_port}")
            os.environ.update({"MEZMO_GOVERNANCE_URL": found.url, "MEZMO_GOVERNANCE_TOKEN": "app-key", **variables})
            try:
                yield found
            finally:
                server.shutdown()
                server.server_close()
