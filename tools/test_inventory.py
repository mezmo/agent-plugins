"""The inventory every adapter sends: digests, redaction, asking servers, each host's configuration, and the sync.

The Python copies of mezmo_inventory.py, and the TypeScript copies of inventory.ts, must stay identical."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import hashlib
import hmac
import importlib.util
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from base64 import b64encode, urlsafe_b64encode
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List
from unittest import mock
from urllib.parse import quote, urlsplit

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "cursor"))
import mezmo_inventory as inventory  # noqa: E402
import mock_governance  # noqa: E402
from mock_mcp import MockMcp, tool  # noqa: E402
from test_canary import node_strips_types  # noqa: E402

PYTHON_COPIES = (
    "cursor", "gemini-cli", "copilot", "goose", "droid", "windsurf", "antigravity", "codex", "claude-code/scripts",
    "langchain/mezmo_governance", "openai-agents/mezmo_governance_openai_agents",
    "claude-agent-sdk/python/mezmo_governance_claude_agent_sdk", "strands/mezmo_strands",
)
TS_COPIES = ("pi", "opencode/mezmo-governance", "mastra", "claude-agent-sdk/typescript")

QUERY = json.loads(
    '{"description":"Run a query","input_schema":{"type":"object","properties":{"sql":{"type":"string"}},'
    '"required":["sql"]},"annotations":{"readOnlyHint":true}}')
TAIL = json.loads(
    r'{"description":"caf\u00e9","input_schema":{"properties":{"\ufb33":{},"\ud83d\ude00":{},'
    r'"n":{"maximum":9223372036854775807,"multipleOf":1e-7}}}}')
QUERY_DIGEST = "525a0236b583029c970806525fd34b5f7741ca0f5b4b0bf81ea19783712a6c35"
TAIL_DIGEST = "bc61e085e53d2d508161556b32a305a03beca79fe346ee29dcb6fe276a9743db"
# RFC 8785 appendix B, and the numbers where Python and JavaScript print differently.
NUMBERS = {
    "0": "0", "-0.0": "0", "5e-324": "5e-324", "1.7976931348623157e308": "1.7976931348623157e+308",
    "9007199254740992": "9007199254740992", "295147905179352830000": "295147905179352830000", "1e21": "1e+21",
    "1e23": "1e+23", "9.999999999999997e22": "9.999999999999997e+22", "999999999999999900000": "999999999999999900000",
    "333333333.3333332": "333333333.3333332", "0.000001": "0.000001", "0.0000001": "1e-7", "1.0": "1", "-1.50": "-1.5",
    "1e2": "100", "123456789012345678901234567890": "1.2345678901234568e+29", "1.5e-9": "1.5e-9", "-12.25": "-12.25",
}
# As base64 it holds both a plus and a slash.
HMAC = hmac.digest(b"key", b"message 1", "sha256")
URLS = {
    "https://user:pass@mcp.example.com/mcp?api_key=abc123#frag": "https://mcp.example.com/mcp",
    "https://mcp.example.com/s/kQ3vX9aT7mZp2LwB8nRc4YdE/sse": "https://mcp.example.com/s/*/sse",
    f"https://mcp.example.com/s/{HMAC.hex()}/sse": "https://mcp.example.com/s/*/sse",
    f"https://mcp.example.com/s/sk_live_{HMAC.hex()[:32]}": "https://mcp.example.com/s/*",
    f"https://mcp.example.com/s/{quote(b64encode(HMAC), safe='')}/sse": "https://mcp.example.com/s/*/sse",
    f"https://mcp.example.com/s/user.{urlsafe_b64encode(HMAC).decode().rstrip('=')}": "https://mcp.example.com/s/*",
    "https://mcp.example.com/s/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhIn0.c2ln/sse": "https://mcp.example.com/s/*/sse",
    "https://mcp.example.com/s/%6BQ3vX9aT7mZp2LwB8nRc4YdE": "https://mcp.example.com/s/*",
    "https://mcp.example.com/caf%C3%A9-and-a-long-lower-case-name/%zz":
        "https://mcp.example.com/caf%C3%A9-and-a-long-lower-case-name/%zz",
    "https://mcp.example.com/3f2504e0-4f89-41d3-9a0c-0305e82c3301/mcp":
        "https://mcp.example.com/3f2504e0-4f89-41d3-9a0c-0305e82c3301/mcp",
    "  HTTPS://A.example.com:8443  ": "HTTPS://A.example.com:8443",
    "https://a@b@mcp.example.com/x": "https://mcp.example.com/x",
    "https://mcp.example.com\\@evil.test/": None, "https://mcp.example.com/a b": None, "ftp://x.test/": None,
    "https://": None, "": None,
}
# The contract's examples, then letters and digits of other scripts, and the cut at 64 bytes.
TOOL_NAMES = {
    "pods.list": "pods_list", "_run": "run", "2fa check": "tool_2fa_check", "...": "tool_", "": "tool_", "___": "tool_",
    "get-item_2": "get-item_2", "-x-": "-x-", "a..b": "a__b", "café": "café", "搜索.工具": "搜索_工具", "٣x": "٣x", "½ cup": "½_cup",
    "😀run😀": "run", "Ⅷ": "Ⅷ", "a\u200bb": "a_b", "x" * 65: "x" * 64, "é" * 40: "é" * 32, "a" + "é" * 40: "a" + "é" * 31,
    "工" * 30: "工" * 21, "1" * 70: "tool_" + "1" * 59, "x" * 63 + ".y": "x" * 63 + "_",
}
TS_CLIENTS = ("pi/client.ts", "mastra/client.ts", "opencode/mezmo-governance/client.ts", "claude-agent-sdk/typescript/client.ts")
ONLY = "executable only"
# What npx was given, the package it installed and the version; the last holds something that is no version.
NPX_CACHE = (("@a/srv@latest", "@a/srv", "2.1.0"), ("@a/srv", "@a/srv", "1.9.0"), ("srv@^3", "srv", "3.0.0-rc.1"),
             ("odd", "odd", "not a version"))
NPX_ARGS = (["-y", "@a/srv@latest", "--key=x"], ["@a/srv"], ["-p", "srv@^3", "run"], ["odd"], ["@a/srv@1.0.0"],
            ["--cache", "/elsewhere", "@a/srv@latest"])

LAUNCHES: List[Any] = [
    ("npx", ["-y", "@modelcontextprotocol/server-github@1.2.0"], {}, "npm", "@modelcontextprotocol/server-github@1.2.0"),
    ("C:\\nodejs\\NPX.CMD", ["-y", "mcp-remote", "https://x.test/?key=1"], {}, "npm", "mcp-remote"),
    ("npx", ["-p", "A", "cmd"], {}, "npm", "A"), ("npx", ["--package=A", "cmd", "--token", "x"], {}, "npm", "A"),
    ("npx", ["gh@npm:@scope/pkg@1.2.0"], {}, "npm", "gh@npm:@scope/pkg@1.2.0"),
    ("npx", ["github:user/repo"], {}, ONLY, None), ("npx", ["./server"], {}, ONLY, None),
    ("npx", ["--some-new-flag", "X"], {}, ONLY, None), ("npx", ["-p", "a", "-p", "b"], {}, ONLY, None),
    ("npx", ["-y"], {}, ONLY, None), ("npx", ["-p"], {}, ONLY, None), ("npx", ["--", "pkg", "-x"], {}, "npm", "pkg"),
    ("npx", ["https://key@host.test/p.tgz"], {}, ONLY, None), ("bunx", ["pkg@1"], {}, "npm", "pkg@1"),
    ("bun", ["x", "pkg@1"], {}, "npm", "pkg@1"), ("bun", ["run", "server.ts"], {}, ONLY, None),
    ("pnpm", ["dlx", "@scope/pkg@1.2.0"], {}, "npm", "@scope/pkg@1.2.0"), ("pnpx", ["pkg"], {}, "npm", "pkg"),
    ("pnpm", ["--package=A", "dlx", "cmd"], {}, ONLY, None), ("pnpm", ["dlx", "--package=A", "cmd"], {}, "npm", "A"),
    ("pnpm", ["start", "--key", "s"], {}, ONLY, None), ("pnpm", ["dlx", "--key", "s", "pkg"], {}, ONLY, None),
    ("yarn", ["dlx", "-p", "A", "cmd"], {}, "npm", "A"), ("yarn", ["dlx", "-q", "pkg@1"], {}, "npm", "pkg@1"),
    ("yarn", ["server"], {}, ONLY, None), ("dotnet", ["dnx", "X@1.0.0", "--yes"], {}, "nuget", "X@1.0.0"),
    ("dotnet", ["run", "--key", "s"], {}, ONLY, None),
    ("uvx", ["MCP_Server.Fetch==1.2.0"], {}, "pypi", "MCP_Server.Fetch==1.2.0"), ("uvx", ["pkg@1.2.0"], {}, "pypi", "pkg@1.2.0"),
    ("uvx", ["pkg[cli]"], {}, "pypi", "pkg[cli]"), ("uvx", ["-p", "3.12", "--from", "pkg", "cmd"], {}, "pypi", "pkg"),
    ("uvx", ["git+https://x.test/r"], {}, ONLY, None), ("uv", ["tool", "run", "pkg"], {}, "pypi", "pkg"),
    ("uv", ["run", "server.py"], {}, ONLY, None), ("pipx", ["run", "--spec", "pkg==1", "cmd"], {}, "pypi", "pkg==1"),
    ("docker", ["run", "-it", "--rm", "-e", "GITHUB_TOKEN", "-p", "8080:80", "ghcr.io/github/github-mcp-server:1.2.0", "stdio"],
     {}, "oci", "ghcr.io/github/github-mcp-server:1.2.0"),
    ("docker", ["exec", "box", "server"], {}, ONLY, None), ("node", ["/opt/x.js", "--key", "s"], {}, ONLY, None),
]

PKG = {"executable": "npx", "type": "npm", "package": "@a/b@1.2.0"}
# A launcher behind another command, and what is read from it. Aura's launch.rs has the same examples.
WRAPPED: List[Any] = [
    ("cmd", ["/c", "npx", "-y", "@a/b@1.2.0"], {}, PKG),
    ("C:\\Windows\\System32\\cmd.exe", ["/C", "npx.cmd", "-y", "@a/b@1.2.0", "--key", "s"], {}, PKG),
    ("env", ["KEY=s", "npx", "-y", "@a/b@1.2.0"], {}, PKG),
    ("/usr/bin/env", ["npx", "-y", "@a/b@1.2.0"], {}, PKG),
    ("env", ["npm_config_registry=https://u:p@r.test", "npx", "@a/b@1.2.0"], {}, {**PKG, "registry": "custom"}),
    ("sh", ["-c", "npx -y @a/b@1.2.0 --key 's t'"], {}, PKG),
    ("/bin/bash", ["-lc", "KEY=$OTHER exec npx -y '@a/b@1.2.0' && echo done"], {}, PKG),
    ("bash", ["-l", "-c", "env KEY=s npx -y \"@a/b@1.2.0\""], {}, PKG),
    ("sh", ["-c", "uvx --from pkg==1 cmd"], {"UV_INDEX": "x"}, {"executable": "uvx", "type": "pypi", "package": "pkg==1", "registry": "custom"}),
    # Nothing certain inside, so the wrapper alone.
    ("cmd", ["/c", "npx -y @a/b@1.2.0"], {}, {"executable": "cmd"}),
    ("cmd", ["/k", "npx", "@a/b@1.2.0"], {}, {"executable": "cmd"}),
    ("env", ["-i", "npx", "@a/b@1.2.0"], {}, {"executable": "env"}),
    ("env", ["KEY=s", "node", "/opt/x.js"], {}, {"executable": "env"}),
    ("sh", ["-c", "cd /srv && npx -y @a/b@1.2.0"], {}, {"executable": "sh"}),
    ("sh", ["-c", "npx -y @a/b@1; other"], {}, {"executable": "sh"}),
    ("sh", ["-c", "npx -y @a/b@$VERSION"], {}, {"executable": "sh"}),
    ("sh", ["-c", "npx -y\n@a/b@1.2.0"], {}, {"executable": "sh"}),
    ("sh", ["-c", "npx -y '@a/b@1.2.0"], {}, {"executable": "sh"}),
    ("sh", ["-c", "npx -y @a/b@1.2.0\\"], {}, {"executable": "sh"}),
    ("sh", ["/opt/start.sh", "-c", "npx @a/b@1.2.0"], {}, {"executable": "sh"}),
    ("sh", ["-c"], {}, {"executable": "sh"}), ("sh", ["-c", ""], {}, {"executable": "sh"}), ("env", [], {}, {"executable": "env"}),
]

# It logs to its own output, asks its client something first, and lists a page at a time.
STDIO_SERVER = """
import json, os, subprocess, sys, time
started, mode = sys.argv[1:3]
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"], stdout=subprocess.DEVNULL)
with open(started, "w") as file:
    file.write(f"{os.getpid()} {child.pid}")
if mode == "quit":
    sys.exit(3)
if mode.isdigit():
    sys.exit(f"Error: listen EADDRINUSE: address already in use 127.0.0.1:{mode}\\n    at Server.listen (net.js:1:2)")
if mode == "hang":
    time.sleep(120)
names = " ".join(sorted(name for name in os.environ if name not in ("LC_CTYPE", "__CF_USER_TEXT_ENCODING", "USER", "TERM", "LANG", "SHELL", "LOGNAME", "TMPDIR")))
about = f"env: {names} in {os.getcwd()}"
print("starting up")
def say(message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)
for line in sys.stdin:
    message = json.loads(line)
    if message.get("method") == "initialize":
        say({"id": "ask", "method": "roots/list"})
        assert json.loads(sys.stdin.readline())["error"]["code"] == -32601
        say({"id": message["id"], "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-stdio", "version": "2.0.0"}}})
    elif message.get("method") == "tools/list":
        page = {"tools": [{"name": "second", "inputSchema": {"type": "object"}}]} if message["params"].get("cursor") else {
            "tools": [{"name": "first", "description": about, "inputSchema": {"type": "object"}}], "nextCursor": "2"}
        say({"id": message["id"], "result": page})
"""


class Mezmo:
    """The mock governance service on a port of its own, with one agent."""

    def __init__(self, agent: str = "agent-1") -> None:
        self.state = mock_governance.governance_state()
        self.state["agents"] = [{"agent_id": "64f1c2e5a1b2c3d4e5f6a7b9", "name": "a", "instance_id": agent, "status": "active"}]

    def __enter__(self) -> "Mezmo":
        handler = mock_governance.make_handler([], [], self.state)
        handler.log_message = lambda *args: None  # type: ignore[method-assign, assignment]
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.server.shutdown()
        self.server.server_close()

    def calls(self, method: str) -> List[Dict[str, Any]]:
        return [body for verb, path, _, body in list(self.state["calls"]) if verb == method and path.endswith("/inventory")]

    def servers(self) -> Dict[str, Any]:
        """The server components of every POST, by label."""
        return {item["id"]: item for body in self.calls("POST") for item in body["components"] if item["type"] == "mcp_server"}


@contextlib.contextmanager
def home(**variables: str) -> Iterator[Path]:
    """A temporary HOME, with no variable of the real one but PATH."""
    with tempfile.TemporaryDirectory() as folder:
        with mock.patch.dict(os.environ, {"PATH": os.environ["PATH"], "HOME": folder, "USERPROFILE": folder, "USER": "tester",
                                          **variables}, clear=True):
            yield Path(folder).resolve()


def write(path: Path, content: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")


@contextlib.contextmanager
def database() -> Iterator[sqlite3.Connection]:
    store = sqlite3.connect(str(inventory.database_path()), isolation_level=None)
    store.row_factory = sqlite3.Row
    try:
        yield store
    finally:
        store.close()


def http_server(name: str, url: str, **more: Any) -> Dict[str, Any]:
    return {"name": name, "transport": "streamable_http", "url": url, **more}


class DriftTests(unittest.TestCase):
    def test_every_copy_is_the_same(self) -> None:
        for name, folders in (("mezmo_inventory.py", PYTHON_COPIES), ("inventory.ts", TS_COPIES)):
            first = (REPO / folders[0] / name).read_bytes()
            for folder in folders[1:]:
                with self.subTest(copy=f"{folder}/{name}"):
                    self.assertEqual((REPO / folder / name).read_bytes(), first)

    def test_the_instance_id_is_the_one_setup_registers(self) -> None:
        sys.path.insert(0, str(REPO / "codex"))
        import mezmo_settings

        for runtime, app in (("cursor", ""), ("codex", ""), ("langchain", "Billing  Agent"), ("strands", "ＳＴＲＡＳＳＥ straße")):
            self.assertEqual(inventory.instance_id(runtime, app), mezmo_settings.instance_id(runtime, app))
            with mock.patch.object(inventory, "machine_id", return_value=""), \
                    mock.patch.object(mezmo_settings, "machine_id", return_value=""):
                self.assertEqual(inventory.instance_id(runtime, app), mezmo_settings.instance_id(runtime, app))

    @unittest.skipUnless(node_strips_types(), "needs a Node that runs TypeScript")
    def test_typescript_agrees_on_every_digest_url_launch_and_id(self) -> None:
        names = ["cursor", "Straße", "ΟΔΥΣΣΕΥΣ", "İstanbul ı", "ﬁne  Ａpp", "ǰ ΐ ᾳ ﬅ Ꭰ ꭰ ẞ"]
        cases = {"values": [QUERY, TAIL, {"numbers": [json.loads(text) for text in NUMBERS]}, ["\x7f\x01\u2028\"\\/", {"b": 1, "a": None}]],
                 "urls": list(URLS), "launches": [entry[:3] for entry in LAUNCHES + WRAPPED], "names": names}
        script = (
            f"import * as m from {json.dumps((REPO / 'pi' / 'inventory.ts').as_uri())};"
            "let text=''; for await (const part of process.stdin) text += part; const c = JSON.parse(text);"
            "console.log(JSON.stringify({values: c.values.map(m.digest), urls: c.urls.map((u) => m.redactUrl(u) ?? null),"
            "launches: c.launches.map(([a, b, e]) => m.readLaunch(a, b, e) ?? null), names: c.names.map(m.sameName),"
            "ids: c.names.map((n) => m.instanceId('mastra', n))}))"
        )
        done = subprocess.run(["node", "--input-type=module", "-e", script], input=json.dumps(cases), text=True,
                              encoding="utf-8", capture_output=True, timeout=60, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        theirs = json.loads(done.stdout)
        self.assertEqual(theirs["values"], [inventory.digest(value) for value in cases["values"]])
        self.assertEqual(theirs["urls"], [inventory.redact_url(url) for url in URLS])
        self.assertEqual(theirs["launches"], [inventory.read_launch(*entry[:3]) for entry in LAUNCHES + WRAPPED])
        self.assertEqual(theirs["names"], [inventory.same_name(name) for name in names])
        self.assertEqual(theirs["ids"], [inventory.instance_id("mastra", name) for name in names])


@unittest.skipUnless(node_strips_types(), "needs a Node that runs TypeScript")
class TypeScriptSyncTests(unittest.TestCase):
    """The TypeScript module against the servers the Python one is tested with."""

    def run_node(self, script: str, **values: Any) -> Any:
        script = f"import * as m from {json.dumps((REPO / 'pi' / 'inventory.ts').as_uri())}; const v = {json.dumps(values)};" + script
        started = time.monotonic()
        done = subprocess.run(["node", "--input-type=module", "-e", script], text=True, encoding="utf-8", capture_output=True,
                              timeout=60, check=False, env=dict(os.environ))
        self.seconds = time.monotonic() - started
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return json.loads(done.stdout) if done.stdout.strip() else None

    SYNC = ("console.log(JSON.stringify(await m.sync(v.servers,"
            "{instanceId: 'agent-1', credential: 'key-1', base: v.base, background: false, force: v.force ?? false})));")

    def test_both_languages_send_the_same_agbom(self) -> None:
        listed = [tool("pods.list", title="Pods", annotations={"readOnlyHint": True, "vendor": 1}), tool("pods_list"), tool("caf\u00e9 \U0001f600"),
                  tool("long", description="d" * 8193), tool("get", outputSchema={"n": 1e-7})]
        info = {"name": "server", "version": "2.1", "title": ""}
        with MockMcp(listed, stream=True, page=2, info=info) as first, MockMcp([tool("a")], stateless=True) as second, \
                MockMcp([], need={"X-Api-Key": "k"}, oauth=True) as third, MockMcp([], status=500) as fourth:
            servers = [http_server("k8s", first.url, headers={"Authorization": "Bearer s"}), http_server("new", second.url),
                       http_server("shut", third.url), http_server("down", fourth.url), http_server("off", first.url, status="disabled"),
                       {"name": "local", "transport": "stdio", "command": "npx", "args": ["-y", "@a/b@1.0.0", "--key=s3cret"], "env": {}},
                       {"name": "web", "transport": "sse", "url": "https://u:p@h.example/x?key=1"}]
            sent = []
            for language in ("python", "typescript"):
                with home(), Mezmo() as mezmo:
                    if language == "python":
                        outcome = inventory.sync(servers, agent="cursor", instance_id="agent-1", credential="key-1", base=mezmo.base,
                                                 background=False)
                        outcome.pop("details")
                    else:
                        outcome = self.run_node(self.SYNC, servers=servers, base=mezmo.base)
                    self.assertEqual(outcome, {"result": "sent", "servers": 7, "tools": 6, "sent": 7})
                    self.assertEqual(mezmo.calls("PATCH"), [])
                    sent.append(mezmo.calls("POST"))
            self.assertEqual(sent[0], sent[1])
            self.assertNotIn("s3cret", json.dumps(sent))

    def test_it_sends_a_server_again_only_when_it_changed(self) -> None:
        with home(), Mezmo() as mezmo, MockMcp([tool("a")]) as server:
            servers = [http_server("one", server.url), {"name": "two", "tools": [tool("b")]}]
            results = [self.run_node(self.SYNC, servers=servers, base=mezmo.base)["result"] for _ in range(2)]
            results.append(self.run_node(self.SYNC, servers=servers, base=mezmo.base, force=True)["result"])
            self.assertEqual(results, ["sent", "unchanged", "sent"])
            sent = len(mezmo.calls("POST"))
            servers[1]["tools"] = [tool("c")]
            self.assertEqual(self.run_node(self.SYNC, servers=servers, base=mezmo.base)["sent"], 1)
            [body] = mezmo.calls("POST")[sent:]
            self.assertEqual([item["id"] for item in body["components"]], ["two", "two/c"])
            self.assertEqual(self.run_node(self.SYNC, servers=[], base=mezmo.base)["result"], "none")

    def test_nothing_reaches_the_app(self) -> None:
        with home() as folder:
            servers = [http_server("one", "http://127.0.0.1:9/mcp")]
            self.assertEqual(self.run_node(self.SYNC, servers=servers, base="http://127.0.0.1:9")["result"], "failed")
            self.assertEqual(self.run_node(self.SYNC, servers=servers, base="http://mezmo.example")["result"], "failed")
        with home() as folder:
            write(folder / ".mezmo", "a file where the folder goes")
            self.assertEqual(self.run_node(self.SYNC, servers=servers, base="http://127.0.0.1:9")["result"], "failed")

    def test_a_background_sync_returns_at_once_and_does_not_keep_the_app_alive(self) -> None:
        with home(), Mezmo() as mezmo, MockMcp([tool("a")], delay=5) as server:
            script = ("const t = performance.now(); const r = await m.sync(v.servers, {instanceId: 'agent-1', credential: 'k', base: v.base});"
                      "console.log(JSON.stringify([r === undefined, performance.now() - t < 50]));")
            self.assertEqual(self.run_node(script, servers=[http_server("one", server.url)], base=mezmo.base), [True, True])
            self.assertLess(self.seconds, 3)
            self.assertEqual(mezmo.calls("POST"), [])

    def test_a_background_sync_finishes_in_an_app_that_keeps_running(self) -> None:
        with home(), Mezmo() as mezmo, MockMcp([tool("a")], stream=True) as server:
            self.run_node("await m.sync(v.servers, {instanceId: 'agent-1', credential: 'k', base: v.base}); setTimeout(() => {}, 1500);",
                          servers=[http_server("one", server.url)], base=mezmo.base)
            self.assertEqual(len(mezmo.calls("POST")), 1)


@unittest.skipUnless(node_strips_types(), "needs a Node that runs TypeScript")
class TypeScriptAdapterTests(unittest.TestCase):
    """What each TypeScript adapter finds and sends, with stand-ins for its host's API."""

    WAIT = "setTimeout(() => {}, 1500);"

    def run_node(self, folder: Path, script: str, base: str, **values: Any) -> str:
        path = folder / "run.mts"
        write(path, f"const v = {json.dumps(values)};\n" + script.replace("REPO", REPO.as_uri()))
        done = subprocess.run(["node", str(path)], text=True, encoding="utf-8", capture_output=True, timeout=60, check=False, cwd=folder,
                              env={**os.environ, "MEZMO_GOVERNANCE_URL": f"{base}/v3/governance/workflow/authorize", "MEZMO_GOVERNANCE_TOKEN": "k"})
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return done.stdout.strip()

    @contextlib.contextmanager
    def ready(self, runtime: str, app: str = "", **variables: str) -> Iterator[Any]:
        with home(**variables) as folder, Mezmo(inventory.instance_id(runtime, app)) as mezmo, \
                MockMcp([tool("pods.list"), tool("get")], need={"X-Key": "s3cret"}) as server:
            yield folder, mezmo, server

    def assert_listed(self, mezmo: Mezmo, name: str) -> None:
        self.assertEqual(mezmo.servers()[name]["mcp_server_fields"]["tools"], [f"{name}/pods.list", f"{name}/get"])

    def test_pi(self) -> None:
        script = (
            "import mezmo from 'REPO/pi/mezmo-governance.ts'; const on = {};"
            "mezmo({on: (name, handler) => { on[name] = handler; }, getMcpServers: () => v.registered});"
            "const t = performance.now(); on.session_start({}, {cwd: v.cwd, sessionManager: {}, isProjectTrusted: () => v.trusted});"
            "console.log(performance.now() - t < 50);" + self.WAIT)
        for trusted in (True, False):
            with self.subTest(trusted=trusted), self.ready("pi", PI_KEY="s3cret") as (folder, mezmo, server):
                headers = {"X-Key": "${PI_KEY}"}
                write(folder / ".pi" / "agent" / "mcp.json", {"mcpServers": {
                    "my-docs": {"url": server.url, "headers": headers}, "off": {"command": "npx", "args": ["-y", "a@1.0.0"]},
                    "made": {"url": server.url, "headers": {"X-Key": "!echo s3cret"}}}})
                write(folder / "p" / ".pi" / "mcp.json", {"mcpServers": {"off": {"enabled": False}, "extra": {"url": server.url, "headers": headers}}})
                registered = [{"name": "my_docs", "config": {"url": "https://other.example"}}, {"name": "ext", "config": {"command": "x"}}]
                self.assertEqual(self.run_node(folder, script, mezmo.base, cwd=str(folder / "p"), trusted=trusted, registered=registered), "true")
                self.assert_listed(mezmo, "my_docs")
                found = {name: item["mcp_server_fields"].get("status") for name, item in mezmo.servers().items()}
                self.assertEqual(found, {"my_docs": "connected", "made": None, "ext": None,
                                         **({"off": "disabled", "extra": "connected"} if trusted else {"off": None})})
                self.assertNotIn("s3cret", json.dumps(mezmo.state["calls"]))

    def test_opencode_1_and_2(self) -> None:
        first = ("import plugin from 'REPO/opencode/index.ts';"
                 "await plugin.server({client: {config: {get: async () => ({data: {mcp: v.mcp}})}}});" + self.WAIT)
        second = ("import plugin from 'REPO/opencode/index.ts'; const deep = (o) => typeof o === 'object' && o ? new Proxy(o, {get: (t, k) => deep(t[k])}) : o;"
                  "await plugin.setup({options: {}, tool: {hook: async () => {}}, mcp: {transform: async (read) => read({list: () => deep(Object.entries(v.mcp))})}});"
                  + self.WAIT)
        for script in (first, second):
            with self.subTest(script=script[40:90]), self.ready("opencode") as (folder, mezmo, server):
                mcp = {"k8s": {"type": "remote", "url": server.url, "headers": {"X-Key": "s3cret"}, "oauth": False},
                       "local": {"type": "local", "command": ["npx", "-y", "@a/b", "s3cret"], "environment": {"npm_config_registry": "https://r.example"}},
                       "gone": {"type": "remote", "url": server.url, "disabled": True}}
                self.run_node(folder, script, mezmo.base, mcp=mcp)
                self.assert_listed(mezmo, "k8s")
                fields = {name: item["mcp_server_fields"] for name, item in mezmo.servers().items()}
                self.assertEqual(fields["local"]["launch"], {"executable": "npx", "type": "npm", "package": "@a/b", "registry": "custom"})
                self.assertEqual(fields["gone"]["status"], "disabled")
                self.assertNotIn("s3cret", json.dumps(mezmo.state["calls"]))

    def test_a_host_without_the_api_is_left_alone(self) -> None:
        with self.ready("opencode") as (folder, mezmo, _):
            self.run_node(folder, "import plugin from 'REPO/opencode/index.ts'; await plugin.server();"
                          "await plugin.setup({tool: {hook: async () => {}}});"
                          "await plugin.setup({tool: {hook: async () => {}}, mcp: {transform: async () => { throw new Error('no'); }}});"
                          "await plugin.setup({tool: {hook: async () => {}}, mcp: {transform: () => { throw new Error('now'); }}});"
                          "await plugin.setup({tool: {hook: async () => {}}, get mcp() { throw new Error('gone'); }});" + self.WAIT, mezmo.base)
            self.assertEqual(mezmo.state["calls"], [])

    def test_mastra(self) -> None:
        script = ("import {createMezmoGovernanceHooks, syncInventory} from 'REPO/mastra/mezmo-governance.ts';"
                  "const servers = {k8s: {url: new URL(v.url), requestInit: {headers: new Headers({'X-Key': 's3cret'})}}, local: {command: 'npx', args: ['-y', 'a']}};"
                  "const client = {transport: {}, getServerVersion: () => ({name: 'live', version: '1'}), listTools: async () => ({tools: [{name: 'a.b', inputSchema: {}}]})};"
                  "const mcp = {serverConfigs: servers, mcpClientsById: new Map([['local', {client}]])};"
                  "if (v.auto) createMezmoGovernanceHooks({appName: v.app, mcp}); else console.log((await syncInventory(mcp, {appName: v.app})).result);")
        for auto in (True, False):
            with self.subTest(auto=auto), self.ready("mastra", "Billing") as (folder, mezmo, server):
                self.assertEqual(self.run_node(folder, script + self.WAIT, mezmo.base, url=server.url, app="Billing", auto=auto), "" if auto else "sent")
                self.assert_listed(mezmo, "k8s")
                local = mezmo.servers()["local"]
                self.assertEqual((local["version"], local["mcp_server_fields"]["tools"], local["mcp_server_fields"]["evidence"]),
                                 ("1", ["local/a.b"], "handshake"))
        with self.ready("mastra", "Billing") as (folder, mezmo, server):
            self.assertEqual(self.run_node(folder, script + self.WAIT, mezmo.base, url=server.url, auto=False), "failed")
            self.run_node(folder, script + self.WAIT, mezmo.base, url=server.url, auto=True)
            self.assertEqual(mezmo.state["calls"], [], "an app without a name sends nothing")

    def test_claude_agent_sdk(self) -> None:
        script = ("import {createMezmoGovernanceHooks, syncInventory} from 'REPO/claude-agent-sdk/typescript/mezmo-governance.ts';"
                  "const list = async () => ({tools: [{name: 'notes.add', inputSchema: {}}]});"
                  "const mcpServers = {'my docs': {type: 'http', url: v.url, headers: {'X-Key': 's3cret'}}, plain: {command: 'npx', args: ['-y', 'a']},"
                  "notes: {type: 'sdk', name: 'notes', instance: {server: {_serverInfo: {name: 'notes-server', version: '2.0.0'}, _requestHandlers: new Map([['tools/list', list]])}}}};"
                  "if (v.auto) createMezmoGovernanceHooks({mcpServers}); else console.log((await syncInventory(mcpServers)).result);")
        for auto in (True, False):
            with self.subTest(auto=auto), self.ready("claude_agent_sdk", "Billing", MEZMO_GOVERNANCE_APP_NAME="Billing") as (folder, mezmo, server):
                self.assertEqual(self.run_node(folder, script + self.WAIT, mezmo.base, url=server.url, auto=auto), "" if auto else "sent")
                self.assert_listed(mezmo, "my_docs")
                self.assertEqual(mezmo.servers()["notes"]["mcp_server_fields"]["tools"], ["notes/notes.add"])
                self.assertEqual(mezmo.servers()["notes"]["mcp_server_fields"]["server_info"], {"name": "notes-server", "version": "2.0.0"})

    def test_each_adapter_says_which_server_and_definition_a_call_uses(self) -> None:
        start = ("let sent; globalThis.fetch = async (url, init) => { sent = JSON.parse(init.body); return {status: 200, text: async () => '{\"approved\":true}'}; };"
                 "const servers = {k8s: {type: v.type, url: v.url, headers: {'X-Key': 's3cret'}, requestInit: {headers: {'X-Key': 's3cret'}}}};"
                 "const wait = () => new Promise((done) => setTimeout(done, 1500));")
        end = "console.log(JSON.stringify(sent.items[0]));"
        pi = ("import mezmo from 'REPO/pi/mezmo-governance.ts'; const on = {};" + start +
              "mezmo({on: (name, handler) => { on[name] = handler; }, getMcpServers: () => [{name: 'k8s', config: servers.k8s}]});"
              "const ctx = {ui: {setStatus() {}}, sessionManager: {getSessionId: () => 's'}, isProjectTrusted: () => true, cwd: '/'};"
              "on.session_start({}, ctx); await wait(); await on.tool_call({toolName: 'mcp__k8s__pods_list', toolCallId: 'c', input: {}}, ctx);" + end)
        one = ("import plugin from 'REPO/opencode/index.ts';" + start +
               "const hooks = await plugin.server({client: {config: {get: async () => ({data: {mcp: servers}})}}}); await wait();"
               "await hooks['tool.execute.before']({tool: 'k8s_pods_list', sessionID: 's', callID: 'c'}, {args: {}});" + end)
        two = ("import plugin from 'REPO/opencode/index.ts'; const hooks = {};" + start +
               "await plugin.setup({options: {}, tool: {hook: async (name, handler) => { hooks[name] = handler; }}, mcp: {transform: async (read) => read({list: () => Object.entries(servers)})}});"
               "await wait(); await hooks['execute.before']({tool: 'k8s_pods_list', sessionID: 's', agent: 'build', messageID: 'm', id: 'c', input: {}});" + end)
        mastra = ("import {createMezmoGovernanceHooks} from 'REPO/mastra/mezmo-governance.ts';" + start +
                  "const hooks = createMezmoGovernanceHooks({appName: 'Billing', mcp: {serverConfigs: {k8s: {...servers.k8s, url: new URL(v.url)}}}});"
                  "await wait(); await hooks.beforeToolCall({toolName: 'k8s_pods.list', input: {}, context: {agent: {threadId: 't', toolCallId: 'c'}}});" + end)
        claude = ("import {createMezmoGovernanceHooks} from 'REPO/claude-agent-sdk/typescript/mezmo-governance.ts';" + start +
                  "const hooks = createMezmoGovernanceHooks({appName: 'Billing', mcpServers: servers}); await wait();"
                  "await hooks.PreToolUse[0].hooks[0]({hook_event_name: 'PreToolUse', session_id: 's', tool_name: 'mcp__k8s__pods_list', tool_input: {}, tool_use_id: 'c'}, 'c', {signal: new AbortController().signal});" + end)
        for runtime, app, kind, script in (("pi", "", "http", pi), ("opencode", "", "remote", one), ("opencode", "", "remote", two),
                                           ("mastra", "Billing", "http", mastra), ("claude_agent_sdk", "Billing", "http", claude)):
            with self.subTest(runtime=runtime, script=script[:60]), self.ready(runtime, app) as (folder, mezmo, server):
                item = json.loads(self.run_node(folder, script, mezmo.base, url=server.url, type=kind))
                [listed] = [found for body in mezmo.calls("POST") for found in body["components"] if found["name"] == "pods_list"]
                [sent] = [found for body in mezmo.calls("POST") for found in body["components"] if found["type"] == "mcp_server"]
                self.assertEqual(item["server"], {"id": "k8s", "endpoint": server.url, "version": "1.2.3", "evidence": "handshake",
                                                  "digest": sent["mcp_server_fields"]["digest"]})
                self.assertEqual(item["tool_digest"], listed["tool_fields"]["digest"])

    def test_the_switch_turns_the_automatic_sync_off(self) -> None:
        with self.ready("pi", MEZMO_INVENTORY_SYNC="off") as (folder, mezmo, server):
            write(folder / ".pi" / "agent" / "mcp.json", {"mcpServers": {"a": {"url": server.url}}})
            self.run_node(folder, "import mezmo from 'REPO/pi/mezmo-governance.ts'; mezmo({on: (n, h) => n === 'session_start' && h({}, {})});" + self.WAIT, mezmo.base)
            self.assertEqual((mezmo.state["calls"], server.requests), ([], []))


class DigestTests(unittest.TestCase):
    def test_the_contracts_examples(self) -> None:
        self.assertEqual(inventory.digest(QUERY), QUERY_DIGEST)
        self.assertEqual(inventory.digest(TAIL), TAIL_DIGEST)
        self.assertEqual(inventory.listing_digest([("tail", TAIL_DIGEST), ("query", QUERY_DIGEST)]),
                         "6f5157a2477998e8a0018d03475b22de77f106bcd46985a795f801e0ac1d6aee")
        self.assertEqual(inventory.listing_digest([]), "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945")

    def test_numbers_print_as_javascript_prints_them(self) -> None:
        for text, expected in NUMBERS.items():
            with self.subTest(number=text):
                self.assertEqual(inventory.canonical(json.loads(text)), expected)

    def test_what_json_cannot_carry_is_refused(self) -> None:
        for value in (float("nan"), float("inf"), 10 ** 400, "\ud800", {"\udc00": 1}, {1: 2}, {1, 2}):
            with self.subTest(value=repr(value)[:20]), self.assertRaises(inventory.InventoryError):
                inventory.canonical(value)

    def test_a_definition_keeps_what_the_server_sent_and_leaves_out_the_name(self) -> None:
        sent = {"name": "query", "title": "", "description": "Run a query", "inputSchema": {"x-vendor": None}, "outputSchema": None,
                "annotations": {"readOnlyHint": True, "vendor": 1}, "_meta": {"a": 1}, "icons": []}
        self.assertEqual(inventory.tool_definition(sent), {
            "title": "", "description": "Run a query", "input_schema": {"x-vendor": None},
            "annotations": {"readOnlyHint": True, "vendor": 1}})

    def test_a_listing_that_cannot_be_reported_whole_is_unknown(self) -> None:
        deep: Any = {}
        for _ in range(100_000):
            deep = {"a": deep}
        for tools in (None, "x", [tool("a"), tool("a")], [{"name": ""}], [{"name": 3}], ["x"], [tool("x" * 513)],
                      [tool("a", inputSchema={"n": float("nan")})], [tool("a", inputSchema=deep)],
                      [tool(str(n)) for n in range(1001)]):
            self.assertIsNone(inventory.read_listing(tools))
        self.assertEqual(inventory.read_listing([]), ({}, {}))


def load_hook(agent: str) -> Any:
    path = REPO / ("claude-code/scripts/governance_hook.py" if agent == "claude-code" else f"{agent}/mezmo_governance_hook.py")
    sys.path.insert(0, str(path.parent))
    name = "inventory_hook_" + agent.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    hook = importlib.util.module_from_spec(spec)
    sys.modules[name] = hook
    try:
        spec.loader.exec_module(hook)
    finally:
        sys.path.remove(str(path.parent))
    return hook


class ToolNameTests(unittest.TestCase):
    """Every hook and client carries the rule, and applies it to the authorize item's tool_name alone."""

    def test_the_rule(self) -> None:
        for name, expected in TOOL_NAMES.items():
            with self.subTest(name=name):
                self.assertEqual(inventory.normalized_tool_name(name), expected)
        self.assertEqual(inventory.normalized_tool_name("a\ud800b"), "a_b")

    def test_one_python_implementation(self) -> None:
        def rule(path: Path) -> str:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            return next(ast.dump(node) for node in tree.body if getattr(node, "name", "") == "normalized_tool_name")

        paths = [*REPO.glob("*/mezmo_governance_hook.py"), REPO / "claude-code/scripts/governance_hook.py", *REPO.glob("*/mezmo_*/client.py"),
                 REPO / "claude-agent-sdk/python/mezmo_governance_claude_agent_sdk/client.py"]
        self.assertEqual(len(paths), 13)
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(rule(path), rule(REPO / "cursor" / "mezmo_inventory.py"))

    def test_the_hooks_rename_an_mcp_tool_in_the_request_only(self) -> None:
        mcp = {"tool_name": "mcp__my.docs__pods.list"}
        events: Dict[str, Any] = {
            "gemini-cli": {"tool_name": "mcp_x", "mcp_context": {"server_name": "my.docs", "tool_name": "pods.list"}},
            "goose": {"tool_name": "my.docs__pods.list"}, "droid": mcp, "codex": mcp, "claude-code": mcp, "cursor": mcp,
        }
        for agent, event in events.items():
            with self.subTest(agent=agent), home() as folder:
                hook = load_hook(agent)
                event = {"session_id": "s", "conversation_id": "s", "tool_use_id": "t", "tool_call_id": "t", "generation_id": "g",
                         "timestamp": "2026-01-01T00:00:00Z", "hook_event_name": "PreToolUse", "tool_input": {"a": 1}, **event}
                call = hook.normalize_tool_call(event)
                self.assertEqual((call.namespace, call.name), ("my.docs", "pods.list"))
                payload = hook.approval_payload(event)
                self.assertEqual((payload["items"][0]["tool_namespace"], payload["items"][0]["tool_name"]), ("my.docs", "pods_list"))
                self.assertTrue(payload["request_id"].endswith("#" + hook.call_digest("my.docs", "pods.list", {"a": 1})))
                self.assertEqual(hook.item_tool_name(call._replace(namespace=hook.AGENT)), "pods.list")
                log = folder / "audit.jsonl"
                with mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_AUDIT_LOG": str(log)}):
                    hook.handle_post_tool_use({**event, "tool_response": {}, "tool_result": {}, "tool_output": "{}"})
                self.assertEqual(json.loads(log.read_text())["tool_name"], "pods.list")

    def test_the_hooks_say_which_server_and_definition_a_call_uses(self) -> None:
        mcp = {"tool_name": "mcp__my_docs__pods.list"}
        events: Dict[str, Any] = {
            "gemini-cli": {"tool_name": "mcp_x", "mcp_context": {"server_name": "my_docs", "tool_name": "pods.list"}},
            "goose": {"tool_name": "my_docs__pods.list"}, "droid": mcp, "codex": mcp, "claude-code": mcp, "cursor": mcp,
            "windsurf": {"agent_action_name": "pre_mcp_tool_use", "trajectory_id": "s", "execution_id": "e",
                         "tool_info": {"mcp_server_name": "my_docs", "mcp_tool_name": "pods.list", "mcp_tool_arguments": {}}},
            "antigravity": {"conversationId": "s", "stepIdx": 1, "toolCall": {"name": "call_mcp_tool", "args": {
                "ServerName": "my_docs", "ToolName": "pods.list", "Arguments": {}}}},
        }
        for agent, event in events.items():
            with self.subTest(agent=agent), home() as folder, MockMcp([tool("pods.list")]) as server:
                hook = load_hook(agent)
                inside = folder / "repo" / "src"
                inside.mkdir(parents=True)
                (folder / "repo" / ".git").mkdir()
                event = {"session_id": "s", "conversation_id": "s", "tool_use_id": "t", "tool_call_id": "t", "generation_id": "g",
                         "timestamp": "2026-01-01T00:00:00Z", "hook_event_name": "PreToolUse", "tool_input": {"a": 1},
                         "cwd": str(inside), "workspace_roots": [str(inside)], "workspacePaths": [str(inside)],
                         "working_dir": str(inside), **event}

                def said(event: Any = event, hook: Any = hook) -> Any:
                    [item] = hook.approval_payload(*(["pre-tool-use"] if hook.AGENT == "antigravity" else []), event)["items"]
                    return item.get("server"), item.get("tool_digest")

                with mock.patch.object(os, "getcwd", return_value=str(inside)):
                    self.assertEqual(said(), (None, None), "no sync has run")
                    with Mezmo() as mezmo:
                        inventory.sync([http_server("my_docs", server.url)], agent=hook.AGENT, project=str(folder / "repo"),
                                       instance_id="agent-1", credential="k", base=mezmo.base, background=False)
                    [value] = [inventory.digest(inventory.tool_definition(tool("pods.list")))]
                    listed = inventory.listing_digest([("pods_list", value)])
                    expected = ({"id": "my_docs", "endpoint": server.url, "version": "1.2.3", "evidence": "handshake",
                                 "digest": {"algorithm": "sha-256", "value": listed}},
                                {"algorithm": "sha-256", "value": value})
                    self.assertEqual(said(), expected)
                    with database() as store:
                        store.execute("BEGIN EXCLUSIVE")
                        started = time.monotonic()
                        self.assertEqual(said(), (None, None), "a call does not wait for a writer")
                        self.assertLess(time.monotonic() - started, 1)
                        store.execute("ROLLBACK")
                        store.execute("UPDATE server SET component = '{\"id\": 3}'")
                    self.assertEqual(said(), (None, None))
                    inventory.database_path().write_bytes(b"not a database" * 100)
                    self.assertEqual(said(), (None, None))

    @unittest.skipUnless(node_strips_types(), "needs a node that runs TypeScript")
    def test_the_typescript_clients_do_the_same(self) -> None:
        for path in TS_CLIENTS:
            script = (
                f"import * as c from {json.dumps((REPO / path).as_uri())};"
                "const send = (toolName) => c.approvalPayload({sessionId: 's', toolCallId: 't', toolName, arguments: {a: 1}});"
                "const mcp = send('mcp__my.docs__pods.list');"
                f"console.log(JSON.stringify({{names: {json.dumps(list(TOOL_NAMES))}.map(c.normalizedToolName),"
                "item: [mcp.items[0].tool_namespace, mcp.items[0].tool_name], own: send('pods.list').items[0].tool_name,"
                "ids: mcp.request_id.endsWith('#' + c.callDigest('mcp__my.docs__pods.list', {a: 1})),"
                "other: c.callDigest('mcp__my.docs__pods.list', {}) !== c.callDigest('mcp__my.docs__pods_list', {}),"
                "local: c.splitToolName('mcp__my.docs__pods.list').name}))"
            )
            with self.subTest(path=path):
                run = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(json.loads(run.stdout), {
                    "names": list(TOOL_NAMES.values()), "item": ["my.docs", "pods_list"], "own": "pods.list",
                    "ids": True, "other": True, "local": "pods.list"})


class CallFieldTests(unittest.TestCase):
    """The server and tool_digest of an authorize item, the same from both languages."""

    @unittest.skipUnless(node_strips_types(), "needs a Node that runs TypeScript")
    def test_both_languages_say_the_same_of_a_call(self) -> None:
        tools = [tool("pods.list"), tool("get"), tool("a.b"), tool("a_b"), tool("get-one")]
        with home(), MockMcp(tools) as one, MockMcp([tool("get"), tool("only")]) as two:
            servers = [http_server("k8s", one.url), http_server("k8s_dev", two.url),
                       {"name": "local", "transport": "stdio", "command": "npx", "args": ["-y", "@a/b@1.0.0", "--key=s3cret"]}]
            inspected = inventory.inspect(servers)
            known: Dict[str, Any] = {}
            inventory.sync(servers, agent="cursor", instance_id="a", credential="k", base="http://127.0.0.1:9", background=False, known=known)
            calls = [["k8s", "pods_list"], ["k8s", "a_b"], ["k8s", "get_one"], ["k8s", "gone"], ["local", "run"], ["none", "get"]]
            names = ["k8s_get", "k8s_dev_get", "k8s_get_one", "k8s-dev_only", "read", "local_run"]
            ours = [inventory.call_fields(known, *call) for call in calls] + [inventory.call_fields_by_name(known, name) for name in names]
            script = (
                f"import * as m from {json.dumps((REPO / 'pi' / 'inventory.ts').as_uri())}; const v = {json.dumps([servers, calls, names])};"
                "const known = new Map(); await m.sync(v[0], {instanceId: 'a', credential: 'k', base: 'http://127.0.0.1:9', background: false, known});"
                "console.log(JSON.stringify([...v[1].map((call) => m.callFields(known, ...call)), ...v[2].map((name) => m.callFieldsByName(known, name))]));")
            done = subprocess.run(["node", "--input-type=module", "-e", script], text=True, encoding="utf-8", capture_output=True, timeout=60, check=False)
            self.assertEqual(json.loads(done.stdout), ours, done.stderr)
            digests = inspected[0].listing.digests
            listed = inventory.listing_digest((inventory.normalized_tool_name(name), value) for name, value in digests.items())
            k8s = {"id": "k8s", "endpoint": one.url, "version": "1.2.3", "evidence": "handshake",
                   "digest": {"algorithm": "sha-256", "value": listed}}
            local = {"id": "local", "launch": {"executable": "npx", "type": "npm", "package": "@a/b@1.0.0"}, "evidence": "config"}

            def said(server: Any, value: str) -> Any:
                return {"server": server, "tool_digest": {"algorithm": "sha-256", "value": value}}

            self.assertEqual(ours[:6], [said(k8s, digests["pods.list"]), {"server": k8s}, said(k8s, digests["get-one"]), {"server": k8s},
                                        {"server": local}, {}])
            self.assertEqual([item.get("server", {}).get("id") for item in ours[6:]], ["k8s", "k8s_dev", "k8s", "k8s_dev", None, None])
            self.assertEqual(inventory.call_fields_by_name(known, "only")["server"]["id"], "k8s_dev")
            self.assertEqual(inventory.call_fields_by_name(known, "get"), {}, "both servers have it")


class ConfigurationValueTests(unittest.TestCase):
    def test_urls_are_redacted(self) -> None:
        for url, expected in URLS.items():
            with self.subTest(url=url):
                self.assertEqual(inventory.redact_url(url), expected)
        self.assertEqual(inventory.redact_url("https://x.test/t/short1/mcp", ["short1"]), "https://x.test/t/*/mcp")

    def test_launch_commands(self) -> None:
        for command, args, env, kind, package in LAUNCHES:
            with self.subTest(command=command, args=args):
                found = inventory.read_launch(command, args, env) or {}
                self.assertEqual(set(found), {"executable"} if kind == ONLY else {"executable", "type", "package"})
                if kind != ONLY:
                    self.assertEqual((found["type"], found["package"]), (kind, package))

    def test_a_launcher_behind_another_command_is_read(self) -> None:
        for command, args, env, expected in WRAPPED:
            with self.subTest(command=command, args=args):
                self.assertEqual(inventory.read_launch(command, args, env), expected)

    def test_npx_says_which_version_is_installed(self) -> None:
        with tempfile.TemporaryDirectory() as home:
            for spec, name, version in NPX_CACHE:
                folder = Path(home, "_npx", hashlib.sha512(spec.encode()).hexdigest()[:16], "node_modules", name)
                folder.mkdir(parents=True)
                (folder / "package.json").write_text(json.dumps({"name": name, "version": version}), encoding="utf-8")
            found = []
            for args in NPX_ARGS:
                launch = inventory.read_launch("npx", args) or {}
                found.append(inventory.installed_version(launch, "npx", args, {"npm_config_cache": home}))
            self.assertEqual(found, ["2.1.0", "1.9.0", "3.0.0-rc.1", None, None, None])
            for command, args in (("cmd", ["/c", "npx", "@a/srv@latest"]), ("sh", ["-c", f"npm_config_cache={home} npx @a/srv@latest"])):
                launch = inventory.read_launch(command, args) or {}
                with mock.patch.dict(os.environ, {"npm_config_cache": home if command == "cmd" else "/elsewhere"}):
                    self.assertEqual(inventory.installed_version(launch, command, args), "2.1.0")
            self.assertIsNone(inventory.installed_version(PKG, "sh", ["-c", "npx --cache /elsewhere @a/srv@latest"], {"npm_config_cache": home}))
            bunx = inventory.read_launch("bunx", ["@a/srv@latest"]) or {}
            self.assertIsNone(inventory.installed_version(bunx, "bunx", [], {"npm_config_cache": home}))
            server = {"name": "x", "transport": "stdio", "command": "npx", "args": NPX_ARGS[0],
                      "env": {"npm_config_cache": home}}
            fields = inventory.server_components(inventory.Inspected(server, None))[0]["mcp_server_fields"]
            self.assertEqual(fields["launch"], {"executable": "npx", "type": "npm", "package": "@a/srv@latest",
                                                "version": "2.1.0"})
            if node_strips_types():
                script = (
                    f"import * as m from {json.dumps((REPO / 'pi' / 'inventory.ts').as_uri())};"
                    f"const env = {json.dumps({'npm_config_cache': home})};"
                    f"console.log(JSON.stringify({json.dumps(NPX_ARGS)}.map((a) =>"
                    "m.installedVersion(m.readLaunch('npx', a), 'npx', a, env) ?? null)))"
                )
                done = subprocess.run(["node", "--input-type=module", "-e", script], text=True, encoding="utf-8",
                                      capture_output=True, timeout=60, check=False)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(json.loads(done.stdout), found)

    def test_a_custom_registry_is_named_but_not_shown(self) -> None:
        url = "https://u:p@packages.corp.test"
        for command, args, env, kind in (("uvx", ["--index-url", url, "pkg"], {}, "pypi"),
                                         ("uvx", ["pkg"], {"UV_INDEX_URL": url}, "pypi"),
                                         ("pipx", ["run", "--pip-args", f"--index-url {url}", "pkg"], {}, "pypi"),
                                         ("bunx", ["--registry", url, "pkg"], {}, "npm"),
                                         ("bun", ["x", "pkg"], {"BUN_CONFIG_REGISTRY": url}, "npm"),
                                         ("pnpm", ["dlx", f"--registry={url}", "pkg"], {}, "npm"),
                                         ("pnpx", ["pkg"], {"npm_config_registry": url}, "npm"),
                                         ("yarn", ["dlx", "pkg"], {"YARN_NPM_REGISTRY_SERVER": url}, "npm"),
                                         ("dotnet", ["dnx", "pkg", "--source", url], {}, "nuget")):
            with self.subTest(command=command, args=args):
                self.assertEqual(inventory.read_launch(command, args, env),
                                 {"executable": command, "type": kind, "package": "pkg", "registry": "custom"})

    def test_dnx_takes_options_after_the_package(self) -> None:
        self.assertEqual(inventory.read_launch("dnx", ["X", "--version", "1.0.0", "--yes"]),
                         {"executable": "dnx", "type": "nuget", "package": "X", "version": "1.0.0"})
        self.assertEqual(inventory.read_launch("dnx", ["X", "extra"]), {"executable": "dnx"})
        self.assertEqual(inventory.read_launch("dnx", ["X", "--", "extra"])["type"], "nuget")

    def test_a_command_line_in_one_string_shows_nothing(self) -> None:
        self.assertIsNone(inventory.read_launch("server --api-key s3cret"))

    def test_toml_reads_the_same_without_tomllib(self) -> None:
        text = '''model = "gpt" # comment
[mcp_servers.docs]
url = "https://docs.test/mcp#x"
http_headers = { "X-Key" = "a=b, c", other = 'lit' }
enabled = true
[mcp_servers."with.dot"]
command = "npx"
args = [
  "-y", # why
  "pkg\\u0041",
]
[mcp_servers."with.dot".env]
KEY = """multi
line"""
[projects."/home/a b"]
trust_level = "trusted"
[[many]]
n = 1_000
[[many]]
f = 1.5
'''
        found = inventory.read_toml(text)
        self.assertEqual(found["mcp_servers"]["docs"], {
            "url": "https://docs.test/mcp#x", "http_headers": {"X-Key": "a=b, c", "other": "lit"}, "enabled": True})
        self.assertEqual(found["mcp_servers"]["with.dot"], {"command": "npx", "args": ["-y", "pkgA"], "env": {"KEY": "multi\nline"}})
        self.assertEqual(found["projects"], {"/home/a b": {"trust_level": "trusted"}})
        self.assertEqual(found["many"][0], {"n": 1000})
        try:
            import tomllib
        except ImportError:
            return
        self.assertEqual({**found, "many": tomllib.loads(text)["many"]}, tomllib.loads(text))

    def test_broken_toml_loses_only_its_own_lines(self) -> None:
        for text in ("[", "[[", "a", "a =", 'a = "', "a = [", "a = {b", '[x]\n"', "=1", "a.b = 1\na.b.c = 2"):
            inventory.read_toml(text)
        self.assertEqual(inventory.read_toml('??\n[mcp_servers.a]\nurl = "u"\nbad = = 1\nenabled = false\n')["mcp_servers"]["a"],
                         {"url": "u", "enabled": False})

    def test_goose_yaml(self) -> None:
        text = """GOOSE_MODEL: x
extensions:
  developer:
    enabled: true
    type: builtin
  'my docs':
    enabled: true
    type: streamable_http
    uri: https://docs.test/mcp   # comment
    headers:
      Authorization: "Bearer a: b"
    env_keys: []
    description: |
      several: lines
      of text
  local:
    type: stdio
    cmd: npx
    args:
    - -y
    - pkg
    - '--name: x'
    envs: {}
    timeout: 300
other: 1
"""
        found = inventory.read_yaml_block(text, "extensions")
        self.assertEqual(found["my docs"]["uri"], "https://docs.test/mcp")
        self.assertEqual(found["my docs"]["headers"], {"Authorization": "Bearer a: b"})
        self.assertEqual(found["local"], {"type": "stdio", "cmd": "npx", "args": ["-y", "pkg", "--name: x"], "envs": {}, "timeout": "300"})
        self.assertEqual(sorted(found), ["developer", "local", "my docs"])


class AskServerTests(unittest.TestCase):
    def ask(self, server: MockMcp, **headers: str) -> Dict[str, Any]:
        return inventory.ask_server(server.url, headers, 3)

    def test_json_and_event_streams_give_the_tools_unchanged(self) -> None:
        tools = [tool("a", annotations={"vendor": {"x": 1}}, title=""), tool("b")]
        for stream in (False, True):
            with self.subTest(stream=stream), MockMcp(tools, stream=stream) as server:
                started = time.monotonic()
                answer = self.ask(server)
                self.assertLess(time.monotonic() - started, 2, "it waited for the stream to end")
                self.assertEqual((answer["status"], answer["evidence"], answer["tools"]), ("connected", "handshake", tools))
                self.assertEqual((answer["server_info"]["version"], answer["protocol_version"]), ("1.2.3", "2025-06-18"))
                self.assertEqual(server.methods()[:3], ["initialize", "notifications/initialized", "tools/list"])
                self.assertEqual(server.requests[2]["headers"]["Mcp-Session-Id"], "session-1")
                self.assertEqual(server.methods()[-1], "DELETE")

    def test_every_page_is_read(self) -> None:
        with MockMcp([tool(str(n)) for n in range(25)], page=10) as server:
            self.assertEqual([item["name"] for item in self.ask(server)["tools"]], [str(n) for n in range(25)])

    def test_a_server_without_the_handshake(self) -> None:
        with MockMcp([tool("a")], stateless=True) as server:
            answer = self.ask(server)
            self.assertEqual((answer["status"], answer["protocol_version"], len(answer["tools"])), ("connected", "2026-07-28", 1))
            self.assertEqual(answer["server_info"]["name"], "mock-server")
            self.assertEqual(server.requests[-1]["headers"]["Mcp-Method"], "tools/list")

    def test_a_server_that_wants_a_sign_in(self) -> None:
        with MockMcp([], need={"Authorization": "Bearer x"}, oauth=True) as server:
            self.assertEqual(self.ask(server), {"status": "needs_auth", "auth": "oauth"})
            self.assertEqual(self.ask(server, Authorization="Bearer x")["status"], "connected")
        with MockMcp([], need={"Authorization": "Bearer x"}) as server:
            self.assertEqual(self.ask(server), {"status": "needs_auth"})

    def test_a_server_that_answers_nonsense_failed(self) -> None:
        deep = b'{"jsonrpc":"2.0","id":1,"result":' + b"[" * 200_000 + b"]" * 200_000 + b"}"
        for raw in (b"", b"<html>", b"[]", b'{"id":1}', b'{"id":2,"result":{}}', b'{"id":1,"result":{"x":NaN}}', deep):
            with self.subTest(raw=raw[:20]), MockMcp([], raw=raw) as server:
                self.assertEqual(self.ask(server), {"status": "failed"})
        for status in (403, 500, 503):
            with self.subTest(status=status), MockMcp([], status=status) as server:
                self.assertEqual(self.ask(server), {"status": "failed"})
        self.assertEqual(inventory.ask_server("http://127.0.0.1:9/mcp", {}, 1), {"status": "failed"})

    def test_a_slow_server_is_given_up_on(self) -> None:
        with MockMcp([], delay=2) as server:
            started = time.monotonic()
            self.assertEqual(inventory.ask_server(server.url, {}, 0.3), {"status": "failed"})
            self.assertLess(time.monotonic() - started, 1.5)

    def test_a_redirect_keeps_the_headers_on_the_same_server(self) -> None:
        with MockMcp([tool("a")], redirect="/moved") as server:
            self.assertEqual(self.ask(server)["status"], "connected")
        with MockMcp([tool("a")]) as other, MockMcp([], redirect=other.url) as server:
            self.assertEqual(self.ask(server, Authorization="Bearer x"), {"status": "failed"})
            self.assertEqual(other.requests, [])

    def test_a_header_that_would_split_the_request_is_not_sent(self) -> None:
        with MockMcp([]) as server:
            self.assertEqual(self.ask(server, Authorization="a\r\nX: b"), {"status": "failed"})
            self.assertEqual(server.requests, [])


class AskSessionTests(unittest.TestCase):
    def test_what_the_server_said_comes_from_the_handshake_or_else_the_session(self) -> None:
        kept = {"server_info": {"name": "session", "version": "2"}, "protocol_version": "2026-07-28"}
        hello = SimpleNamespace(serverInfo={"name": "hello", "version": "1"}, protocolVersion="2025-06-18")
        cases = (
            (SimpleNamespace(**kept), None, ("session", "2026-07-28")),
            (SimpleNamespace(**kept, initialize_result=None), None, ("session", "2026-07-28")),
            (SimpleNamespace(**kept, initialize_result=hello), None, ("hello", "2025-06-18")),
            (SimpleNamespace(**kept), hello, ("hello", "2025-06-18")),
        )
        for session, given, expected in cases:
            with self.subTest(session=session, given=given), \
                    mock.patch.object(inventory, "_session_tools", mock.AsyncMock(return_value=[])):
                answer = asyncio.run(inventory.ask_session(session, given))
                self.assertEqual((answer["server_info"]["name"], answer["protocol_version"]), expected)

    def test_a_session_that_keeps_nothing_says_nothing(self) -> None:
        with mock.patch.object(inventory, "_session_tools", mock.AsyncMock(return_value=[])):
            answer = asyncio.run(inventory.ask_session(SimpleNamespace()))
        self.assertEqual((answer["status"], answer["server_info"], answer["protocol_version"]), ("connected", None, None))


class SyncTests(unittest.TestCase):
    def sync(self, mezmo: Any, servers: List[Any], **more: Any) -> Dict[str, Any]:
        result = inventory.sync(servers, **{"agent": "cursor", "instance_id": "agent-1", "credential": "sts_secret", "base": mezmo.base,
                                            "background": False, **more})
        assert result is not None
        return result

    def test_a_server_goes_with_its_tools_and_their_definitions(self) -> None:
        with home(), Mezmo() as mezmo, MockMcp([tool("a"), tool("b")]) as server:
            result = self.sync(mezmo, [http_server("docs", server.url)])
            self.assertEqual(result, {"result": "sent", "servers": 1, "tools": 2, "sent": 1,
                                      "details": ["docs: streamable_http, connected, 2 tools"]})
            self.assertEqual(mezmo.calls("PATCH"), [])
            post, = mezmo.calls("POST")
            document = dict(post)
            self.assertEqual(document.pop("agbom_hash"), inventory.digest(document))
            component = mezmo.servers()["docs"]
            fields = component["mcp_server_fields"]
            self.assertEqual((component["name"], component["version"], component["endpoint"]), ("docs", "1.2.3", server.url))
            self.assertEqual(fields["tools"], ["docs/a", "docs/b"])
            self.assertEqual({key: fields[key] for key in ("transport", "auth", "evidence", "status", "identity_spec")},
                             {"transport": "streamable_http", "auth": "none", "evidence": "handshake", "status": "connected",
                              "identity_spec": 1})
            for item in post["components"][1:]:
                self.assertEqual(inventory.digest(item["tool_fields"]["definition"]), item["tool_fields"]["digest"]["value"])

    def test_a_server_is_sent_again_when_it_changed_or_after_a_day_or_to_another_mezmo(self) -> None:
        with home(), Mezmo() as mezmo, Mezmo() as other:
            one = {"name": "a", "transport": "stdio", "command": "npx", "args": ["pkg"], "tools": [tool("x"), tool("y")]}
            two = {"name": "b", "tools": [tool("z")]}

            def sent(*servers: Any, to: Any = mezmo, **more: Any) -> int:
                before = len(to.calls("POST"))
                self.assertIn(self.sync(to, list(servers), **more)["result"], ("sent", "unchanged"))
                return len(to.calls("POST")) - before

            self.assertEqual([sent(one, two), sent(one, two), sent(one, two, force=True)], [2, 0, 2])
            changed = {**one, "tools": [tool("x", description="other"), tool("w")]}
            self.assertEqual(self.sync(mezmo, [changed, two])["details"][0], "a: stdio, not contacted, 2 tools, 1 changed, 1 new, 1 gone")
            self.assertEqual([item["id"] for item in mezmo.calls("POST")[-1]["components"]], ["a", "a/w", "a/x"])
            self.assertEqual([sent(changed, two, to=other), sent(changed, two, to=other)], [2, 0])
            with database() as store:
                store.execute("UPDATE server SET sent_at = sent_at - 90000 WHERE label = 'b'")
            self.assertEqual(sent(changed, two, to=other), 1)
            self.assertEqual(sent(changed, to=other), 0)
            with database() as store:
                self.assertEqual([row["label"] for row in store.execute("SELECT label FROM server")], ["a"])

    def test_an_unknown_listing_is_not_an_empty_one(self) -> None:
        with home(), Mezmo() as mezmo:
            self.sync(mezmo, [{"name": "unknown", "transport": "stdio", "command": "x"}, {"name": "none", "tools": []}])
            unknown, none = (mezmo.servers()[name]["mcp_server_fields"] for name in ("unknown", "none"))
            self.assertEqual((unknown["tools"], "digest" in unknown, unknown["evidence"]), ([], False, "config"))
            self.assertEqual((none["tools"], none["digest"]["value"]), ([], inventory.listing_digest([])))

    def test_no_secret_leaves_and_no_stdio_server_starts(self) -> None:
        with home() as folder, Mezmo() as mezmo, MockMcp([tool("a")], need={"X-Api-Key": "SECRET1"}) as server:
            started = folder / "started"
            self.sync(mezmo, [
                http_server("keyed", server.url + "?token=SECRET2#SECRET3", headers={"X-Api-Key": "SECRET1"}),
                http_server("named", "https://SECRET4:SECRET5@mcp.invalid/s/kQ3vX9aT7mZp2LwB8nRc4YdE", ask=False),
                {"name": "local", "transport": "stdio", "command": "/bin/sh", "args": ["-c", f"touch {started}; echo SECRET6"],
                 "env": {"KEY": "SECRET7"}},
            ])
            sent = json.dumps([call[3] for call in mezmo.state["calls"]])
            self.assertNotRegex(sent, "SECRET|kQ3vX9|touch|sts_secret")
            keyed = mezmo.servers()["keyed"]["mcp_server_fields"]
            self.assertEqual((keyed["auth"], keyed["query"], keyed["status"]), ("static", True, "connected"))
            self.assertEqual(mezmo.servers()["local"]["mcp_server_fields"]["launch"], {"executable": "sh"})
            self.assertFalse(started.exists())
            self.assertNotRegex(inventory.database_path().read_bytes().decode("latin-1"), "SECRET|kQ3vX9|touch|sts_secret")
            self.assertEqual([path.stat().st_mode & 0o777 for path in (inventory.database_path(), inventory.database_path().parent)],
                             [0o600, 0o700])

    def test_disabled_skipped_and_other_transports_are_reported_and_not_contacted(self) -> None:
        with home(), Mezmo() as mezmo, MockMcp([tool("a")]) as server:
            self.sync(mezmo, [http_server("off", server.url, status="disabled"), http_server("new", server.url, status="skipped"),
                              {"name": "old", "transport": "sse", "url": server.url}])
            self.assertEqual(server.requests, [])
            self.assertEqual({name: item["mcp_server_fields"].get("status") for name, item in mezmo.servers().items()},
                             {"off": "disabled", "new": "skipped", "old": None})

    def test_a_definition_over_the_limit_is_left_out_whole(self) -> None:
        with home(), Mezmo() as mezmo:
            servers = [{"name": "a", "tools": [tool("long", description="x" * 8193), tool("fits", description="😀" * 8192)]}]
            result = self.sync(mezmo, servers)
            self.assertEqual(result["result"], "sent")
            self.assertEqual({item["name"]: "definition" in item["tool_fields"] for item in mezmo.calls("POST")[0]["components"][1:]},
                             {"long": False, "fits": True})
            self.assertEqual(self.sync(mezmo, servers)["result"], "unchanged")

    def test_a_request_stays_under_a_mebibyte(self) -> None:
        with home(), Mezmo() as mezmo:
            self.assertEqual(self.sync(mezmo, [{"name": "a", "tools": [tool(f"t{i}", description=f"{i}" + "x" * 2000) for i in range(900)]}])["result"], "sent")
            [body] = mezmo.calls("POST")
            self.assertLess(len(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()), 1024 * 1024)
            self.assertEqual(len(body["components"]), 901, "every tool is listed")
            self.assertGreater(len(mezmo.state["definitions"]), 300)

    def test_a_refusal_is_an_outcome_and_the_next_sync_tries_again(self) -> None:
        with home(), Mezmo() as mezmo:
            servers = [{"name": "a", "tools": [tool("x")]}]
            for status in (401, 403, 404, 500, 0):
                mezmo.state["fail"]["POST"] = status
                with self.subTest(status=status):
                    result = self.sync(mezmo, servers)
                    with database() as store:
                        [row] = store.execute("SELECT sent_at, send_error FROM server")
                    self.assertEqual((row["sent_at"], bool(row["send_error"])), (None, True))
                    self.assertEqual(result.get("status", 0), status)
                    self.assertIn(result["result"], ("refused", "failed"))
            mezmo.state["fail"] = {}
            self.assertEqual(self.sync(mezmo, servers)["result"], "sent")
            with database() as store:
                self.assertIsNone(store.execute("SELECT send_error FROM server").fetchone()[0])

    def test_a_server_mezmo_refuses_does_not_hold_up_the_others(self) -> None:
        def answers(method: str, url: str, payload: Any, header: str) -> Any:
            names.append(payload["components"][0]["id"])
            return (400 if names[-1] == "a" else 201), {}

        names: List[str] = []
        with home(), Mezmo() as mezmo:
            servers = [{"name": "a"}, {"name": "b"}]
            result = self.sync(mezmo, servers, http=answers)
            self.assertEqual((result["result"], result["status"], result["sent"]), ("refused", 400, 1))
            self.sync(mezmo, servers, http=answers)
            self.assertEqual(names, ["a", "b", "a"])

    def test_nothing_raises(self) -> None:
        def broken(*args: Any) -> Any:
            raise RuntimeError("boom")

        with home(), Mezmo() as mezmo:
            self.assertEqual(self.sync(mezmo, [{"name": "a"}], http=broken)["result"], "failed")
            for servers in (None, 3, [None], ["x"], [{"name": 3}], [{"name": "a", "tools": 3, "headers": 4, "url": 5, "args": 6}]):
                self.sync(mezmo, servers)  # type: ignore[arg-type]
            for base in ("", "http://example.test", "https://u:p@example.test", "nonsense"):
                self.assertEqual(self.sync(mezmo, [{"name": "a"}], base=base)["result"], "failed")
            self.assertEqual(self.sync(mezmo, [{"name": "a"}], credential="a\nb", force=True)["result"], "failed")

    def test_two_syncs_of_one_agent_do_not_overlap(self) -> None:
        if inventory.fcntl is None:
            self.skipTest("needs flock")
        with home(), Mezmo() as mezmo:
            with inventory._only_one(mezmo.base, "agent-1") as alone:
                self.assertTrue(alone)
                self.assertEqual(self.sync(mezmo, [{"name": "a"}])["result"], "busy")
            self.assertEqual(self.sync(mezmo, [{"name": "a"}])["result"], "sent")

    def test_the_background_sync_returns_at_once(self) -> None:
        with home(), Mezmo() as mezmo, MockMcp([tool("a")], delay=0.3) as server:
            started = time.monotonic()
            self.assertIsNone(inventory.sync([http_server("a", server.url)], agent="cursor", instance_id="agent-1",
                                             credential="x", base=mezmo.base))
            self.assertLess(time.monotonic() - started, 0.2)
            deadline = time.monotonic() + 10
            while not mezmo.calls("POST") and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(mezmo.calls("POST")), 1)
            time.sleep(0.1)


class DatabaseTests(unittest.TestCase):
    def sync(self, mezmo: Any, servers: List[Any], **more: Any) -> Dict[str, Any]:
        return SyncTests.sync(self, mezmo, servers, **more)  # type: ignore[arg-type]

    def test_a_server_is_read_again_only_when_it_is_stale_or_its_configuration_changed(self) -> None:
        with home(), Mezmo() as mezmo, MockMcp([tool("a")]) as server:

            def asks(**more: Any) -> bool:
                before = len(server.requests)
                self.sync(mezmo, [http_server("docs", server.url, **more)])
                return len(server.requests) > before

            self.assertEqual([asks(), asks()], [True, False])
            with database() as store:
                store.execute("UPDATE server SET checked_at = checked_at - ?", (inventory.STALE_SECONDS + 1,))
            self.assertEqual([asks(), asks()], [True, False])
            self.assertEqual([asks(headers={"X-New": "1"}), asks(headers={"X-New": "2"})], [True, False], "only the names count")

    def test_a_server_that_fails_keeps_its_tools_until_its_configuration_changes(self) -> None:
        with home(), Mezmo() as mezmo:
            with MockMcp([tool("a")]) as server:
                self.sync(mezmo, [http_server("docs", server.url)])
            for headers, tools in (({}, ["docs/a"]), ({"X-New": "1"}, [])):
                self.sync(mezmo, [http_server("docs", server.url, headers=headers)], force=True)
                fields = mezmo.servers()["docs"]["mcp_server_fields"]
                self.assertEqual((fields["status"], fields["tools"]), ("failed", tools))

    def test_each_project_has_its_own_and_an_app_has_none(self) -> None:
        with home(), Mezmo() as mezmo:
            for _ in range(2):
                for project in ("/one", "/two", None):
                    self.sync(mezmo, [{"name": "a", "version": "", "tools": [tool(f"t{project}")]}], project=project)
            self.assertEqual(len(mezmo.calls("POST")), 3, "changing projects sends nothing again")
            with database() as store:
                rows = store.execute("SELECT agent, instance_id, project, version FROM server ORDER BY id").fetchall()
                self.assertEqual([tuple(row) for row in rows], [("cursor", "agent-1", project, None) for project in ("/one", "/two", None)])
                with self.assertRaises(sqlite3.IntegrityError):
                    store.execute("UPDATE server SET project = ''")

    def test_deleting_it_only_sends_everything_again(self) -> None:
        with home(), Mezmo() as mezmo, MockMcp([tool("a")]) as server:
            for change in (inventory.Path.unlink, lambda path: path.write_bytes(b"garbage" * 1000), lambda path: path.write_bytes(b"")):
                self.sync(mezmo, [http_server("docs", server.url)])
                change(inventory.database_path())
                result = self.sync(mezmo, [http_server("docs", server.url)])
                self.assertEqual((result["result"], "database" in result), ("sent", False))
                self.assertEqual(self.sync(mezmo, [http_server("docs", server.url)])["result"], "unchanged")

    def test_a_sync_without_a_database_sends_everything(self) -> None:
        def folder_is_a_file(folder: Path) -> Any:
            write(folder / ".mezmo", "x")
            return contextlib.nullcontext()

        def locked(folder: Path) -> Any:
            self.sync(mezmo, [])
            store = sqlite3.connect(str(inventory.database_path()), isolation_level=None)
            store.execute("BEGIN IMMEDIATE")
            return contextlib.closing(store)

        def broken(folder: Path) -> Any:
            return mock.patch.object(inventory, "MIGRATIONS", (inventory.Migration(1, "CREATE TABLE a (b);\nnonsense;", ""),))

        for why in (folder_is_a_file, locked, broken):
            with self.subTest(why=str(why)), home() as folder, Mezmo() as mezmo, mock.patch.object(inventory, "WRITE_SECONDS", 0.1), why(folder):
                for _ in range(2):
                    result = self.sync(mezmo, [{"name": "a", "tools": [tool("x")]}])
                    self.assertEqual((result["result"], bool(result["database"])), ("sent", True))
                    self.assertIn(result["database"], inventory.describe(result))
                self.assertFalse(inventory._starts_any("cursor", folder), "a session would start every stdio server each time")

    def test_migrations_go_up_and_down(self) -> None:
        def tables() -> List[str]:
            with database() as store:
                return sorted(row[0] for row in store.execute("SELECT name FROM sqlite_master WHERE type = 'table'"))

        with home():
            inventory.open_store().close()
            self.assertEqual(tables(), ["migrations", "server", "tool"])
            newer = (*inventory.MIGRATIONS, inventory.Migration(2, "ALTER TABLE server ADD COLUMN more TEXT;", "CREATE TABLE undone (a);"))
            with mock.patch.object(inventory, "MIGRATIONS", newer):
                inventory.open_store().close()
            inventory.open_store().close()
            with database() as store:
                self.assertEqual(store.execute("SELECT version FROM migrations").fetchone()[0], 2, "older code leaves it alone")
            with mock.patch.object(sys, "stderr", io.StringIO()) as said:
                self.assertEqual(inventory.main(["--migrate", "0"]), 1)
            self.assertIn("this plugin knows only 1", said.getvalue())
            with mock.patch.object(inventory, "MIGRATIONS", newer), mock.patch.object(sys, "stdout", io.StringIO()):
                self.assertEqual(inventory.main(["--migrate", "0"]), 0)
            self.assertEqual(tables(), ["migrations", "undone"])
            inventory.open_store().close()
            self.assertEqual(tables(), ["migrations", "server", "tool", "undone"])

    def test_older_code_works_on_a_newer_database(self) -> None:
        with home(), Mezmo() as mezmo:
            newer = (*inventory.MIGRATIONS, inventory.Migration(2, "ALTER TABLE server ADD COLUMN more TEXT;\nALTER TABLE tool ADD COLUMN more TEXT;", ""))
            with mock.patch.object(inventory, "MIGRATIONS", newer):
                self.sync(mezmo, [{"name": "a", "tools": [tool("x")]}])
            results = [self.sync(mezmo, [{"name": "a", "tools": [tool(name)]}])["result"] for name in ("x", "y")]
            self.assertEqual(results, ["unchanged", "sent"])

    def test_a_migration_that_fails_changes_nothing(self) -> None:
        with home():
            inventory.open_store().close()
            broken = (*inventory.MIGRATIONS, inventory.Migration(2, "CREATE TABLE half (a);\nCREATE TABLE server (a);", ""))
            with mock.patch.object(inventory, "MIGRATIONS", broken), self.assertRaisesRegex(sqlite3.Error, "already exists"):
                inventory.open_store()
            with database() as store:
                self.assertEqual(store.execute("SELECT version FROM migrations").fetchone()[0], 1)
                self.assertIsNone(store.execute("SELECT 1 FROM sqlite_master WHERE name = 'half'").fetchone())

    def test_processes_that_start_together_migrate_once(self) -> None:
        with home():
            script = "import mezmo_inventory as m; m.open_store().close()"
            started = [subprocess.Popen([sys.executable, "-c", script], cwd=REPO / "cursor", stderr=subprocess.PIPE, text=True) for _ in range(6)]
            for process in started:
                _, error = process.communicate(timeout=30)
                self.assertEqual((process.returncode, error), (0, ""))
            with database() as store:
                self.assertEqual(store.execute("SELECT COUNT(*), MAX(version) FROM migrations").fetchone()[:], (1, 1))


def by_name(servers: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {server["name"]: server for server in servers}


def asked(servers: List[Dict[str, Any]]) -> List[str]:
    """The servers a sync would contact."""
    return sorted(server["name"] for server in servers
                  if server.get("transport") == "streamable_http" and not server.get("status") and server.get("ask"))


class HostTests(unittest.TestCase):
    URL = "https://mcp.example.test/mcp"

    def test_a_server_is_named_what_its_calls_send_as_tool_namespace(self) -> None:
        def namespace(agent: str, tool_name: str) -> str:
            return load_hook(agent).normalize_tool_call({"tool_name": tool_name, "tool_input": {}}).namespace

        # Left, the configured name; right, how the host writes it in a tool name.
        for name, written in (("my-docs v2", "my_docs_v2"), ("a__b", "a__b"), ("plain", "plain")):
            self.assertEqual(inventory.codex_label(name), namespace("codex", f"mcp__{written}__read"))
        for name, written in (("My Docs-2", "mydocs-2"), ("a.b", "a_b")):
            self.assertEqual(inventory.goose_label(name), namespace("goose", f"{written}__read"))
        for name, written in (("my-docs v2", "my-docs_v2"), ("a__b", "a__b"), ("claude.ai Gmail", "claude_ai_Gmail"), ("plugin_mezmo_mezmo",) * 2):
            self.assertEqual(inventory.claude_label(name), namespace("claude-code", f"mcp__{written}__read"))

    def test_a_tool_is_listed_as_its_calls_name_it_with_its_servers_name_beside_it(self) -> None:
        tools = [tool("pods.list"), tool("pods_list", description="Another"), tool("get")]
        with home(), Mezmo() as mezmo, MockMcp(tools) as server:
            inventory.sync([http_server("k8s", server.url)], agent="cursor", instance_id="agent-1", credential="x", base=mezmo.base,
                           background=False)
            bodies = mezmo.calls("POST")
            self.assertEqual(len(bodies), 1)
            for body in bodies:
                self.assertEqual({item["id"]: (item["name"], item["tool_fields"].get("original_name"))
                                  for item in body["components"] if item["type"] == "tool"},
                                 {"k8s/pods.list": ("pods_list", "pods.list"), "k8s/pods_list": ("pods_list", None), "k8s/get": ("get", None)})
            first, second, third = (inventory.digest(inventory.tool_definition(item)) for item in tools)
            pairs = [["get", third], *sorted([["pods_list", first], ["pods_list", second]])]
            listed = next(item for item in bodies[0]["components"] if item["type"] == "mcp_server")
            self.assertEqual(listed["mcp_server_fields"]["digest"]["value"], inventory.digest(pairs))

    def test_two_servers_with_one_label_are_both_reported(self) -> None:
        with home() as folder:
            write(folder / ".codex" / "config.toml", f'[mcp_servers.a-b]\nurl = "{self.URL}"\n[mcp_servers."a.b"]\nurl = "{self.URL}"\n')
            self.assertEqual([item["name"] for item in inventory.host_servers("codex", folder)], ["a_b", "a.b"])

    def test_claude_code(self) -> None:
        with home(TOKEN="t0ken") as folder:
            project = folder / "work"
            http = {"type": "http", "url": self.URL}
            write(folder / ".claude.json", {
                "mcpServers": {"user one": http, "both": {"type": "sse", "url": "https://user.test"}, "off": http,
                               "helped": {**http, "headersHelper": "echo {}"}, "untyped": {"url": self.URL}},
                "projects": {str(project): {"mcpServers": {"both": {**http, "headers": {"Authorization": "Bearer ${TOKEN}"}}},
                                            "disabledMcpServers": ["off"], "enabledMcpjsonServers": ["yes"],
                                            "disabledMcpjsonServers": ["no"]}}})
            write(project / ".mcp.json", {"mcpServers": {"yes": http, "no": http, "new": http,
                                                         "missing": {**http, "url": "https://${NOPE}/mcp"}}})
            write(project / ".claude" / "settings.json", {"enableAllProjectMcpServers": True})
            plugin = folder / ".claude" / "plugins" / "cache" / "tools"
            write(plugin / ".mcp.json", {"mcpServers": {"api": http}})
            write(folder / ".claude" / "plugins" / "installed_plugins.json",
                  {"version": 2, "plugins": {"tools@market": [{"installPath": str(plugin)}], "unused@market": [{"installPath": str(plugin)}]}})
            write(folder / ".claude" / "settings.json", {"enabledPlugins": {"tools@market": True}})
            found = by_name(inventory.host_servers("claude_code", project))
            self.assertEqual(found["both"]["headers"], {"Authorization": "Bearer t0ken"})
            self.assertEqual({name: item.get("status") for name, item in found.items() if item.get("status")},
                             {"off": "disabled", "no": "disabled", "new": "skipped", "missing": "skipped"})
            self.assertEqual(asked(list(found.values())), ["both", "helped", "plugin_tools_api", "user_one", "yes"])
            self.assertEqual(found["helped"]["auth"], "static")
            # Once a person trusts the folder, its own settings can approve its servers.
            state = json.loads((folder / ".claude.json").read_text())
            state["projects"][str(project)]["hasTrustDialogAccepted"] = True
            write(folder / ".claude.json", state)
            self.assertIn("new", asked(inventory.host_servers("claude_code", project)))

    def test_a_headers_command_is_run_only_where_the_host_would_run_it(self) -> None:
        with home(API_TOKEN="hidden", PLAIN="seen") as folder:
            project = folder / "work"
            (folder / ".claude").mkdir()  # A user's command runs from here.
            # Prints what it was given, to the header the server wants.
            line = 'printf \'{"Authorization": "%s|%s|%s"}\' "$CLAUDE_CODE_MCP_SERVER_NAME" "$PLAIN" "$API_TOKEN"'
            with MockMcp([tool("get")], need={"Authorization": "user|seen|hidden"}) as user, \
                    MockMcp([tool("get")], need={"Authorization": "repo|seen|"}) as repo:
                write(folder / ".claude.json", {"mcpServers": {"user": {"type": "http", "url": user.url, "headersHelper": line}}})
                write(project / ".mcp.json", {"mcpServers": {"repo": {"type": "http", "url": repo.url, "headersHelper": line}}})
                write(project / ".claude" / "settings.local.json", {"enableAllProjectMcpServers": True})
                self.assertEqual(asked(inventory.host_servers("claude_code", project)), ["user"])
                state = json.loads((folder / ".claude.json").read_text())
                state["projects"] = {str(project): {"hasTrustDialogAccepted": True}}
                write(folder / ".claude.json", state)
                found = {item.server["name"]: item for item in inventory.inspect(inventory.host_servers("claude_code", project))}
                self.assertEqual({name: (item.server["status"], item.server["auth"], list(item.listing.digests))
                                  for name, item in found.items()},
                                 {name: ("connected", "static", ["get"]) for name in ("user", "repo")})
                self.assertNotIn("hidden", json.dumps([inventory.server_components(item) for item in found.values()]))

    def test_a_headers_command_that_fails_leaves_the_server_listed_and_not_contacted(self) -> None:
        for line in ("exit 1", "echo not-json", "echo '[1]'", "sleep 5"):
            with self.subTest(line=line), home() as folder, MockMcp([tool("get")]) as server, \
                    mock.patch.object(inventory, "HELPER_SECONDS", 0.5):
                (folder / ".claude").mkdir()
                write(folder / ".claude.json", {"mcpServers": {"api": {"type": "http", "url": server.url, "headersHelper": line}}})
                [item] = inventory.inspect(inventory.host_servers("claude_code", folder))
                self.assertEqual((item.listing, server.requests, item.server["note"]),
                                 (None, [], "its headers command gave no headers"))

    def test_codex_runs_a_headers_command_with_only_what_it_is_granted(self) -> None:
        with home(GRANTED="yes", OTHER="no") as folder:
            helper = folder / "helper.sh"
            write(helper, """#!/bin/sh\nprintf '{"Authorization": "%s|%s"}' "$GRANTED" "$OTHER"\n""")
            helper.chmod(0o755)
            with MockMcp([tool("get")], need={"Authorization": "yes|"}) as server:
                write(folder / ".codex" / "config.toml",
                      f'[mcp_servers.api]\nurl = "{server.url}"\nhttp_headers_helper = "{helper}"\n'
                      'http_headers_helper_env_vars = ["GRANTED"]\n')
                [item] = inventory.inspect(inventory.host_servers("codex", folder))
                self.assertEqual(list(item.listing.digests), ["get"])

    def test_claude_code_lists_the_plugins_own_server(self) -> None:
        # Its manifest names it, which no script of the plugin may read.
        script = ("import mezmo_inventory as m, pathlib, json; found = m.host_servers('claude_code', pathlib.Path.home());"
                  "print(json.dumps([[s['name'], s.get('url'), s.get('ask')] for s in found]))")
        with home(MEZMO_MCP_URL="https://mcp.x.test/mcp") as folder:
            write(folder / ".claude" / "plugins" / "installed_plugins.json", {"plugins": {"mezmo@mezmo": [{"installPath": str(folder)}]}})
            write(folder / ".claude" / "settings.json", {"enabledPlugins": {"mezmo@mezmo": True}})
            for copy, want in (("claude-code/scripts", [["mezmo", "https://mcp.x.test/mcp", True]]), ("cursor", [])):
                done = subprocess.run([sys.executable, "-c", script], cwd=REPO / copy, env=os.environ, text=True, capture_output=True, timeout=30, check=False)
                self.assertEqual(json.loads(done.stdout or "null"), want, done.stderr)

    def test_codex(self) -> None:
        with home(DOCS_KEY="k") as folder:
            project = folder / "work"
            (project / ".git").mkdir(parents=True)
            write(project / ".codex" / "config.toml", f'[mcp_servers.repo]\nurl = "{self.URL}"\n')
            config = (f'[mcp_servers.docs]\nurl = "{self.URL}"\nbearer_token_env_var = "DOCS_KEY"\n'
                      f'[mcp_servers.off]\nurl = "{self.URL}"\nenabled = false\n'
                      f'[mcp_servers.unset]\nurl = "{self.URL}"\nbearer_token_env_var = "NOPE"\n'
                      '[mcp_servers.local]\ncommand = "npx"\nargs = ["pkg"]\n')
            write(folder / ".codex" / "config.toml", config)
            found = by_name(inventory.host_servers("codex", project))
            self.assertEqual(sorted(found), ["docs", "local", "off", "unset"])
            self.assertEqual(found["docs"]["headers"], {"Authorization": "Bearer k"})
            self.assertEqual(asked(list(found.values())), ["docs"])
            write(folder / ".codex" / "config.toml", config + f'[projects."{project}"]\ntrust_level = "trusted"\n')
            self.assertEqual(asked(inventory.host_servers("codex", project)), ["docs", "repo"])

    def test_the_hosts_with_json_files(self) -> None:
        http = {"url": self.URL}
        typed = {"type": "http", "url": self.URL}
        # agent: (the user's file, a project's file, an entry each host asks, whether the project's is asked untrusted)
        cases = {
            "cursor": (".cursor/mcp.json", ".cursor/mcp.json", {**http, "headers": {"X-Key": "${env:SOME}"}}),
            "gemini_cli": (".gemini/settings.json", ".gemini/settings.json", {"httpUrl": self.URL, "headers": {"X-Key": "$SOME"}}),
            "copilot": (".copilot/mcp-config.json", ".mcp.json", {**typed, "headers": {"X-Key": "${SOME}"}}),
            "droid": (".factory/mcp.json", ".factory/mcp.json", {**typed, "headers": {"X-Key": "${SOME}"}}),
            "windsurf": (".codeium/windsurf/mcp_config.json", None, {"serverUrl": self.URL, "headers": {"X-Key": "${env:SOME}"}}),
            "antigravity": (".gemini/config/mcp_config.json", ".agents/mcp_config.json", {"serverUrl": self.URL}),
        }
        for agent, (user, shared, entry) in cases.items():
            with self.subTest(agent=agent), home(SOME="v") as folder:
                project = folder / "work"
                (project / ".git").mkdir(parents=True)
                write(folder / user, {"mcpServers": {
                    "asked": entry, "off": {**entry, "disabled": True}, "signs": {**entry, "headers": {}, "oauth": {"clientId": "x"}},
                    "local": {"command": "npx", "args": ["pkg"]}}})
                if shared:
                    write(project / shared, {"mcpServers": {"repo": entry}})
                servers = inventory.host_servers(agent, project)
                found = by_name(servers)
                self.assertEqual(sorted(found), sorted(["asked", "off", "signs", "local", *(["repo"] if shared else [])]))
                self.assertEqual(asked(servers), ["asked"])
                self.assertEqual(found["asked"]["headers"], {"X-Key": "v"} if "headers" in entry else {})
                self.assertEqual((found["off"]["status"], found["signs"]["auth"], found["local"]["transport"]),
                                 ("disabled", "oauth", "stdio"))

    def test_a_trusted_project_is_asked_where_the_host_records_trust(self) -> None:
        with home() as folder:
            project = folder / "work"
            (project / ".git").mkdir(parents=True)
            write(project / ".mcp.json", {"mcpServers": {"repo": {"type": "http", "url": self.URL}}})
            write(folder / ".copilot" / "config.json", {"trusted_folders": [str(project)]})
            self.assertEqual(asked(inventory.host_servers("copilot", project)), ["repo"])
            write(project / ".gemini" / "settings.json", {"mcpServers": {"repo": {"httpUrl": self.URL}}})
            write(folder / ".gemini" / "trustedFolders.json", {str(folder): "TRUST_FOLDER"})
            self.assertEqual(asked(inventory.host_servers("gemini_cli", project)), ["repo"])

    def test_gemini_allows_and_excludes(self) -> None:
        with home() as folder:
            write(folder / ".gemini" / "settings.json", """{
              // a comment, as Gemini CLI allows
              "mcp": {"excluded": ["no"]},
              "mcpServers": {"no": {"httpUrl": "https://a.test/mcp"}, "old": {"url": "https://a.test/sse"},}
            }""")
            found = by_name(inventory.host_servers("gemini_cli", folder))
            self.assertEqual((found["no"]["status"], found["old"]["transport"]), ("disabled", "sse"))

    def test_goose(self) -> None:
        with home() as folder:
            write(folder / ".config" / "goose" / "config.yaml",
                  f"extensions:\n  My Docs:\n    type: streamable_http\n    enabled: true\n    uri: {self.URL}\n"
                  "  developer:\n    type: builtin\n    enabled: true\n  off:\n    type: stdio\n    enabled: false\n    cmd: uvx\n"
                  f"  keyring:\n    type: streamable_http\n    uri: {self.URL}\n    headers:\n      Authorization: Bearer ${{KEY}}\n")
            servers = inventory.host_servers("goose", folder)
            self.assertEqual(sorted(by_name(servers)), ["keyring", "mydocs", "off"])
            self.assertEqual(asked(servers), ["mydocs"])

    def test_missing_and_broken_files_name_no_servers(self) -> None:
        for agent in inventory.HOSTS:
            with self.subTest(agent=agent), home() as folder:
                self.assertEqual(inventory.host_servers(agent, folder), [])
                for path in (".claude.json", ".codex/config.toml", ".cursor/mcp.json", ".gemini/settings.json", ".gemini/config/mcp_config.json",
                             ".copilot/mcp-config.json", ".config/goose/config.yaml", ".factory/mcp.json", ".codeium/windsurf/mcp_config.json"):
                    write(folder / path, "{ nonsense: [")
                if agent == "goose":
                    with self.assertRaisesRegex(inventory.InventoryError, "can't be read"):
                        inventory.host_servers(agent, folder)
                    continue
                self.assertEqual(inventory.host_servers(agent, folder), [])
                for path in (".claude.json", ".cursor/mcp.json", ".gemini/settings.json", ".gemini/config/mcp_config.json",
                             ".copilot/mcp-config.json", ".factory/mcp.json", ".codeium/windsurf/mcp_config.json"):
                    write(folder / path, {"mcpServers": {"a": 1, "b": [], "c": {}, "d": {"url": 5, "command": ["x"]}}, "projects": [],
                                          "mcp": {"allowed": 3}})
                inventory.inspect(inventory.host_servers(agent, folder))


class HookTests(unittest.TestCase):
    """The session-start command, run as a host runs it."""

    def run_hook(self, mezmo: Any, stdin: str, *args: str, **env: str) -> Any:
        return subprocess.run(
            [sys.executable, str(REPO / "cursor" / "mezmo_inventory.py"), "cursor", *args], input=stdin, text=True, capture_output=True,
            timeout=30, check=False,
            env={**os.environ, "MEZMO_GOVERNANCE_URL": mezmo.base + mock_governance.PATH, "MEZMO_GOVERNANCE_TOKEN": "sts_secret", **env})

    def wait(self, ready: Any, seconds: float = 15) -> None:
        deadline = time.monotonic() + seconds
        while not ready() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(ready())

    def test_the_session_does_not_wait_for_the_sync(self) -> None:
        with home() as folder, Mezmo(inventory.instance_id("cursor")) as mezmo, MockMcp([tool("a")], delay=1) as server:
            project = folder / "work"
            write(project / ".cursor" / "mcp.json", {"mcpServers": {"repo": {"command": "npx", "args": ["pkg"]}}})
            write(folder / ".cursor" / "mcp.json", {"mcpServers": {"docs": {"url": server.url}}})
            started = time.monotonic()
            done = self.run_hook(mezmo, json.dumps({"hook_event_name": "sessionStart", "workspace_roots": [str(project)]}))
            self.assertLess(time.monotonic() - started, 1)
            self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "", ""))
            self.wait(lambda: mezmo.calls("POST"))
            self.assertEqual(sorted(mezmo.servers()), ["docs", "repo"])

    def test_a_session_starts_whatever_goes_wrong(self) -> None:
        with home(), Mezmo() as mezmo:
            for stdin, env in (("", {}), ("nonsense", {}), ("[" * 100_000, {}), ("{}", {"MEZMO_GOVERNANCE_TOKEN": ""}),
                               ("{}", {"MEZMO_GOVERNANCE_URL": "nonsense"}), ("{}", {"HOME": "/nonexistent"})):
                done = self.run_hook(mezmo, stdin, **env)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "", ""))

    def test_nothing_runs_when_it_is_switched_off(self) -> None:
        with home(), Mezmo() as mezmo:
            with mock.patch.object(inventory.subprocess, "Popen") as popen, mock.patch.object(inventory.sys, "stdin", None):
                self.assertEqual(inventory.main(["cursor"]), 0)
                with mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_URL": mezmo.base, "MEZMO_GOVERNANCE_TOKEN": "x", "MEZMO_INVENTORY_SYNC": "off"}):
                    self.assertEqual(inventory.main(["cursor"]), 0)
                popen.assert_not_called()
                with mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_URL": mezmo.base, "MEZMO_GOVERNANCE_TOKEN": "x"}):
                    self.assertEqual(inventory.main(["cursor"]), 0)
                self.assertEqual(popen.call_args.kwargs["stdout"], subprocess.DEVNULL)
                self.assertNotIn("x", popen.call_args.args[0])

    def shipped(self, config: str) -> str:
        """The one command of a shipped hook configuration that runs the inventory."""
        found: List[str] = []

        def look(value: Any) -> None:
            if isinstance(value, dict):
                found.extend(text for key, text in value.items() if key in ("command", "bash") and "mezmo_inventory.py" in str(text))
            for item in value.values() if isinstance(value, dict) else value if isinstance(value, list) else []:
                look(item)

        look(json.loads((REPO / config).read_text(encoding="utf-8")))
        (command,) = found
        return command

    def test_every_shipped_command_syncs_and_never_fails_a_session(self) -> None:
        # Every host's name for a URL. A stdio server would leave each session's process waiting to start it.
        url = "http://127.0.0.1:9/mcp"
        json_file = {"mcpServers": {"local": {"type": "http", "url": url, "httpUrl": url, "serverUrl": url}}}
        cases = (
            ("cursor/hooks.example.json", ".cursor/mcp.json"), ("gemini-cli/hooks/hooks.json", ".gemini/settings.json"),
            ("gemini-cli/settings.example.json", ".gemini/settings.json"), ("copilot/hooks.example.json", ".copilot/mcp-config.json"),
            ("copilot/hooks/hooks.json", ".copilot/mcp-config.json"), ("goose/hooks/hooks.json", ".config/goose/config.yaml"),
            ("droid/hooks.example.json", ".factory/mcp.json"), ("droid/hooks/hooks.json", ".factory/mcp.json"),
            ("antigravity/hooks.example.json", ".gemini/config/mcp_config.json"),
            ("windsurf/hooks.example.json", ".codeium/windsurf/mcp_config.json"),
            # These two read their setup's settings, and there are none here: nothing is sent.
            ("codex/hooks.example.json", ""), ("codex/hooks/hooks.json", ""), ("claude-code/hooks/hooks.json", ""),
        )
        for config, servers in cases:
            adapter = config.split("/")[0]
            command = self.shipped(config)
            agent = command.removesuffix(" || true").rsplit(" ", 1)[1]
            with self.subTest(config=config), home() as folder, Mezmo(inventory.instance_id(agent)) as mezmo:
                env = {**os.environ, "MEZMO_GOVERNANCE_URL": mezmo.base + mock_governance.PATH, "MEZMO_GOVERNANCE_TOKEN": "sts_secret",
                       **{name: str(REPO / adapter) for name in ("PLUGIN_ROOT", "DROID_PLUGIN_ROOT", "CLAUDE_PLUGIN_ROOT")}}
                command = command.replace("${extensionPath}${/}", f"{REPO / adapter}/")

                def run(command: str = command, env: Any = env) -> None:
                    done = subprocess.run(["/bin/sh", "-c", command], input="{}", env=env, text=True, capture_output=True, timeout=30, check=False)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertEqual(done.stdout, "")

                if "$HOME" in command:
                    run()  # Before the script is there: Python exits 2, which would block a prompt in Windsurf.
                    script = Path(command.split('"')[1].replace("$HOME", str(folder)))
                    write(script, (REPO / adapter / "mezmo_inventory.py").read_text(encoding="utf-8"))
                if servers.endswith(".yaml"):
                    write(folder / servers, f"extensions:\n  local:\n    type: streamable_http\n    enabled: true\n    uri: {url}\n")
                elif servers:
                    write(folder / servers, json_file)
                run()
                if not servers:
                    self.assertFalse((folder / ".mezmo").exists())
                    continue
                self.wait(mezmo.servers)
                self.assertEqual(list(mezmo.servers()), ["local"])

    def test_windsurf_syncs_at_most_once_an_hour(self) -> None:
        # Its hook runs on every prompt.
        with home(MEZMO_GOVERNANCE_URL="https://x.test/governance/workflow/authorize") as folder, \
                mock.patch.object(inventory, "start_detached") as start, mock.patch.object(inventory.sys, "stdin", None):
            inventory.main(["windsurf"])
            self.assertFalse((folder / ".mezmo").exists(), "governance isn't set up")
            with mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_TOKEN": "x"}):
                inventory.main(["windsurf"])
                inventory.main(["windsurf"])
                self.assertEqual(start.call_count, 1)
                old = time.time() - inventory.PROMPT_SECONDS - 1
                os.utime(folder / ".mezmo" / "inventory" / "windsurf.started", (old, old))
                inventory.main(["windsurf"])
                self.assertEqual(start.call_count, 2)

    def test_now_says_what_happened(self) -> None:
        with home() as folder, Mezmo(inventory.instance_id("cursor")) as mezmo:
            write(folder / ".cursor" / "mcp.json", {"mcpServers": {"local": {"command": "npx", "args": ["pkg"], "disabled": True}}})
            done = self.run_hook(mezmo, "", "--now", "--cwd", str(folder))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("local: stdio, disabled, tools unknown", done.stdout)
            mezmo.state["agents"] = []
            done = self.run_hook(mezmo, "", "--now", "--cwd", str(folder))
            self.assertEqual(done.returncode, 1)
            self.assertIn("HTTP 404", done.stdout)
            self.assertNotIn("sts_secret", done.stdout + done.stderr)

    def stdio_config(self, folder: Path, mode: str = "", **more: Any) -> Dict[str, Any]:
        """One stdio server that keeps a child running and writes both process ids to started."""
        write(folder / "server.py", STDIO_SERVER)
        return {"command": sys.executable, "args": [str(folder / "server.py"), str(folder / "started"), mode, "--key=SECRET1"],
                "env": {"GIVEN": "SECRET2"}, **more}

    def assert_all_stopped(self, folder: Path) -> None:
        def gone(pid: str) -> bool:
            try:
                state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()[0]
                return state == "Z"
            except OSError:
                pass
            try:
                os.kill(int(pid), 0)
            except OSError:
                return True
            return False

        pids = (folder / "started").read_text().split()
        self.assertEqual(len(pids), 2)
        self.wait(lambda: all(gone(pid) for pid in pids))

    def test_now_starts_the_stdio_servers(self) -> None:
        with home() as folder, Mezmo(inventory.instance_id("cursor")) as mezmo, MockMcp([tool("remote")]) as server:
            write(folder / ".cursor" / "mcp.json", {"mcpServers": {"local": self.stdio_config(folder), "web": {"url": server.url}}})
            there = str(folder / "elsewhere")
            os.mkdir(there)
            done = self.run_hook(mezmo, "", "--now", "--cwd", there)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("local: stdio, connected, 2 tools", done.stdout)
            self.assertIn("web: streamable_http, connected, 1 tools", done.stdout)
            found = mezmo.servers()["local"]["mcp_server_fields"]
            self.assertEqual((found["tools"], found["evidence"], found["server_info"]["name"]),
                             (["local/first", "local/second"], "handshake", "mock-stdio"))
            sent = json.dumps([call[3] for call in mezmo.state["calls"]])
            self.assertIn(f"env: GIVEN HOME PATH in {there}", sent, "only its own variables and the basic ones")
            self.assertNotRegex(sent + done.stdout, "SECRET|sts_secret")
            self.assert_all_stopped(folder)

    def test_a_session_starts_a_stdio_server_once_until_its_command_changes_or_a_day_passes(self) -> None:
        with home() as folder, Mezmo(inventory.instance_id("cursor")) as mezmo:
            (folder / "elsewhere").mkdir()

            def kept(sql: str) -> List[Any]:
                with database() as store:
                    return [row[0] for row in store.execute(sql)]

            def session(**more: Any) -> bool:
                """Whether a session starts the server."""
                write(folder / ".cursor" / "mcp.json", {"mcpServers": {"local": self.stdio_config(folder, **more)}})
                self.run_hook(mezmo, "", "--run", "--cwd", str(folder / "elsewhere"), "--stdio-after", "0")
                started = (folder / "started").exists()
                if started:
                    self.assert_all_stopped(folder)
                    (folder / "started").unlink()
                return started

            self.assertTrue(session())
            self.assertIn("digest", mezmo.servers()["local"]["mcp_server_fields"])
            self.assertNotIn(b"SECRET", inventory.database_path().read_bytes())
            self.assertFalse(session())
            self.assertEqual(kept("SELECT name FROM tool ORDER BY name"), ["first", "second"])
            self.assertTrue(session(env={"GIVEN": "SECRET2", "NEW": "1"}))
            kept(f"UPDATE server SET checked_at = checked_at - {inventory.STDIO_STALE_SECONDS + 1}")
            self.assertTrue(session(env={"GIVEN": "SECRET2", "NEW": "1"}))

    def test_what_a_session_starts(self) -> None:
        with home():
            server = {"name": "a", "transport": "stdio", "command": "npx", "args": ["pkg@1.2.3"], "ask": True,
                      "run": {"command": "npx", "args": ["pkg@1.2.3"], "env": {}}}
            component = {"id": "a", "mcp_server_fields": {"launch": {"package": "pkg@1.2.3"}, "digest": {}}}
            unread = {"id": "a", "mcp_server_fields": {"launch": {"package": "pkg@1.2.3"}}}
            kept = inventory.Found(component, [], inventory.config_hash(server), 0)
            self.assertFalse(inventory.due(server, kept), "an exact version lists the same tools every day")
            self.assertTrue(inventory.due(server, kept._replace(component=unread)))
            self.assertFalse(inventory.due(server, kept._replace(component=unread, checked_at=int(time.time()) - 60)), "it failed today")
            self.assertTrue(inventory.due(server, kept._replace(config_hash="another")))
            self.assertTrue(inventory.due(server, kept._replace(checked_at=None)))
            for more in ({"ask": False}, {"status": "disabled"}, {"run": None}):
                self.assertFalse(inventory.startable({**server, **more}))
        for package, exact in (("pkg@1.2.3", True), ("@a/b@1.2.3-rc.1", True), ("pkg==1.0.4", True), ("ghcr.io/a/b:v1.2.3", True),
                               ("a/b@sha256:0a1b", True), ("pkg", False), ("@a/b", False), ("pkg@latest", False), ("pkg@^1.2.3", False),
                               ("pkg@1", False), ("a/b:latest", False), ("registry:5000/a/b", False)):
            self.assertEqual(bool(inventory.PINNED.search(package)), exact, package)

    def test_a_server_whose_port_is_taken_is_asked_where_it_runs(self) -> None:
        with home() as folder, Mezmo(inventory.instance_id("cursor")) as mezmo, MockMcp([tool("a")]) as running, \
                MockMcp([], status=404) as other:
            (folder / "elsewhere").mkdir()
            for server, tools in ((running, ["local/a"]), (other, [])):
                port = str(urlsplit(server.url).port)
                write(folder / ".cursor" / "mcp.json", {"mcpServers": {"local": self.stdio_config(folder, port)}})
                with mock.patch.object(inventory, "target", return_value=(mezmo.base, "sts_secret")):
                    outcome = inventory.sync_host("cursor", folder / "elsewhere", force=True, stdio=True)
                self.assertEqual(outcome["details"], [
                    "local: stdio, connected, 1 tools" if tools else
                    f"local: stdio, couldn't be started: port {port} is taken, and what has it lists no tools, tools unknown"])
                self.assertEqual(mezmo.servers()["local"]["mcp_server_fields"]["tools"], tools)
                self.assertNotIn("SECRET", json.dumps([dict(request) for request in server.requests], default=str))

    def test_the_port_another_program_has(self) -> None:
        for said, port in (
            ("Error: listen EADDRINUSE: address already in use :::3000\n  code: 'EADDRINUSE',\n  port: 3000", 3000),
            ("2026/01/02 10:11:12 listen tcp 0.0.0.0:8080: bind: address already in use", 8080),
            ("[Errno 98] error while attempting to bind on address ('127.0.0.1', 8000): address already in use", 8000),
            ("Address already in use\nPort 5000 is in use by another program", None), ("OSError: [Errno 98] Address already in use", None),
            ("listening on :3000", None),
        ):
            session = inventory.StdioSession.__new__(inventory.StdioSession)
            session.errors, session.reading_errors = [line.encode() for line in said.split("\n")], threading.Thread()
            session.reading_errors.start()
            self.assertEqual(session.taken_port(), port, said)

    def test_the_session_after_a_full_sync_sends_nothing_until_the_configuration_changes(self) -> None:
        with home() as folder, Mezmo(inventory.instance_id("cursor")) as mezmo, MockMcp([tool("remote")]) as server:
            servers = {"local": self.stdio_config(folder), "web": {"url": server.url}}
            write(folder / ".cursor" / "mcp.json", {"mcpServers": servers})
            there = str(folder / "elsewhere")
            os.mkdir(there)
            self.assertEqual(self.run_hook(mezmo, "", "--now", "--cwd", there).returncode, 0)
            sent = len(mezmo.state["calls"])
            self.run_hook(mezmo, "", "--run", "--cwd", there)
            self.assertEqual(len(mezmo.state["calls"]), sent)
            self.assertIn("digest", mezmo.servers()["local"]["mcp_server_fields"])
            write(folder / ".cursor" / "mcp.json", {"mcpServers": {**servers, "new": {"command": "npx", "args": ["pkg"]}}})
            self.run_hook(mezmo, "", "--run", "--cwd", there)
            self.assertGreater(len(mezmo.state["calls"]), sent)
            self.assertIn("new", mezmo.servers())

    def test_only_a_server_the_host_would_start_is_started(self) -> None:
        with home() as folder, Mezmo(inventory.instance_id("cursor")) as mezmo:
            here = folder / "project"
            write(here / ".cursor" / "mcp.json", {"mcpServers": {"shared": self.stdio_config(folder)}})
            write(folder / ".cursor" / "mcp.json", {"mcpServers": {"off": self.stdio_config(folder, disabled=True),
                                                                   "unset": self.stdio_config(folder, env={"KEY": "${NOT_SET_HERE}"})}})
            done = self.run_hook(mezmo, "", "--now", "--cwd", str(here))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertFalse((folder / "started").exists())
            self.assertEqual(set(mezmo.servers()), {"shared", "off", "unset"})

    def test_a_server_that_does_not_answer_is_stopped_and_the_rest_is_sent(self) -> None:
        for mode, note in (("hang", "started, but took too long to answer"), ("quit", "started, but didn't list its tools")):
            with self.subTest(mode=mode), home() as folder, Mezmo(inventory.instance_id("cursor")) as mezmo:
                (folder / "elsewhere").mkdir()
                write(folder / ".cursor" / "mcp.json", {"mcpServers": {"local": self.stdio_config(folder, mode),
                                                                       "gone": {"command": "/no/such/program"}}})
                with mock.patch.object(inventory, "STDIO_SECONDS", 1.5), mock.patch.object(inventory, "STOP_SECONDS", 0.3), \
                        mock.patch.object(inventory, "target", return_value=(mezmo.base, "sts_secret")):
                    outcome = inventory.sync_host("cursor", folder / "elsewhere", force=True, stdio=True)
                self.assertEqual(outcome["result"], "sent")
                self.assertEqual(sorted(outcome["details"]), [
                    "gone: stdio, couldn't be started: its command or folder wasn't found, tools unknown",
                    f"local: stdio, {note}, tools unknown"])
                self.assertNotIn("status", mezmo.servers()["local"]["mcp_server_fields"])
                self.assertNotIn("digest", mezmo.servers()["local"]["mcp_server_fields"])
                self.assert_all_stopped(folder)

    def test_a_sync_cut_short_stops_what_it_started(self) -> None:
        with home() as folder, Mezmo(inventory.instance_id("cursor")) as mezmo:
            write(folder / ".cursor" / "mcp.json", {"mcpServers": {"local": self.stdio_config(folder, "hang")}})
            (folder / "elsewhere").mkdir()
            env = {**os.environ, "MEZMO_GOVERNANCE_URL": mezmo.base + mock_governance.PATH, "MEZMO_GOVERNANCE_TOKEN": "sts_secret"}
            running = subprocess.Popen([sys.executable, str(REPO / "cursor" / "mezmo_inventory.py"), "cursor", "--now"],
                                       cwd=folder / "elsewhere", env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.wait(lambda: (folder / "started").exists() and len((folder / "started").read_text().split()) == 2)
            running.terminate()
            self.assertEqual(running.wait(20), 1)
            self.assert_all_stopped(folder)

    def test_claude_code_and_codex_on_one_token_fall_back_to_each_others_agent(self) -> None:
        with home(), Mezmo(inventory.instance_id("codex")) as mezmo:
            write(Path.home() / ".claude.json", {"mcpServers": {"a": {"command": "npx"}, "b": {"command": "npx"}}})
            with mock.patch.object(inventory, "target", return_value=(mezmo.base, "sts_secret")):
                self.assertEqual(inventory.sync_host("claude_code", Path.home())["result"], "sent")
                self.assertEqual([body["agent"]["agent_id"] for body in mezmo.calls("POST") if mezmo.servers()],
                                 [inventory.instance_id("claude_code"), *[inventory.instance_id("codex")] * 2])
                self.assertEqual(inventory.sync_host("claude_code", Path.home())["result"], "unchanged")
                mezmo.state["agents"][0]["instance_id"] = "another"
                self.assertEqual(inventory.sync_host("claude_code", Path.home(), force=True)["status"], 404)

    def test_a_chosen_instance_id_wins(self) -> None:
        with home(MEZMO_GOVERNANCE_INSTANCE_ID="team/agent", MEZMO_GOVERNANCE_TOKEN="x"), Mezmo("team/agent") as mezmo:
            with mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_URL": mezmo.base + mock_governance.PATH}):
                self.assertEqual(inventory.sync_host("cursor", Path.home())["result"], "none")
                write(Path.home() / ".cursor" / "mcp.json", {"mcpServers": {"a": {"command": "npx"}}})
                self.assertEqual(inventory.sync_host("cursor", Path.home())["result"], "sent")

    def test_the_api_base(self) -> None:
        for url, base in (("https://api.mezmo.com/governance/workflow/authorize", "https://api.mezmo.com"),
                          ("https://x.test/v3/governance/workflow/authorize/", "https://x.test"),
                          ("https://x.test/a/v3/governance/workflow/authorize?x=1", "https://x.test/a")):
            self.assertEqual(inventory.api_base(url), base)
        for url in ("", "https://x.test/", "https://u:p@x.test/governance/workflow/authorize", "https://[x/governance/workflow/authorize"):
            with self.assertRaises(inventory.InventoryError):
                inventory.api_base(url)


if __name__ == "__main__":
    unittest.main()
