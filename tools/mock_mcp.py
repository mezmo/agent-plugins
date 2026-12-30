"""A stand-in Streamable HTTP MCP server for the inventory tests. It listens on 127.0.0.1 and lists the tools it is given."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional


def tool(name: str, **more: Any) -> Dict[str, Any]:
    return {"name": name, "description": f"Does {name}", "inputSchema": {"type": "object", "properties": {}}, **more}


class MockMcp:
    """with MockMcp([tool("a")]) as server: server.url, server.requests

    stream answers with an event stream that stays open; page is how many tools each page holds; need is a header the
    server asks for; stateless refuses the handshake, as a server of the 2026-07-28 revision can; delay is the
    latency of every reply, in seconds."""

    def __init__(self, tools: List[Dict[str, Any]], *, delay: float = 0, stream: bool = False, page: int = 0,
                 need: Optional[Dict[str, str]] = None, stateless: bool = False, oauth: bool = False,
                 session: bool = True, redirect: str = "", status: int = 0, raw: Optional[bytes] = None,
                 info: Any = None) -> None:
        self.tools = tools
        self.delay = delay
        self.stream = stream
        self.page = page
        self.need = need or {}
        self.stateless = stateless
        self.oauth = oauth
        self.session = session
        self.redirect = redirect
        self.status = status
        self.raw = raw
        self.info = info or {"name": "mock-server", "title": "Mock", "version": "1.2.3"}
        self.requests: List[Dict[str, Any]] = []
        self.done = threading.Event()

    def __enter__(self) -> "MockMcp":
        mock = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            # Each reply goes out in one packet: Nagle's algorithm would add 40 ms to it.
            wbufsize = -1
            disable_nagle_algorithm = True

            def log_message(self, *args: Any) -> None:
                pass

            def answer(self, status: int, body: bytes = b"", **headers: str) -> None:
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name.replace("_", "-"), value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_DELETE(self) -> None:
                mock.requests.append({"http": "DELETE", "headers": dict(self.headers), "path": self.path})
                self.answer(200)

            def do_POST(self) -> None:
                message = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                mock.requests.append({"http": "POST", "headers": dict(self.headers), "path": self.path, **message})
                if mock.delay:
                    time.sleep(mock.delay)
                if mock.redirect and self.path != "/moved":
                    return self.answer(307, Location=mock.redirect)
                if mock.status:
                    return self.answer(mock.status)
                if any(self.headers.get(name) != value for name, value in mock.need.items()):
                    how = 'Bearer resource_metadata="https://auth.example.test/x"' if mock.oauth else "Bearer"
                    return self.answer(401, WWW_Authenticate=how)
                if "id" not in message:
                    return self.answer(202)
                if mock.raw is not None:
                    return self.answer(200, mock.raw, Content_Type="application/json")
                reply = mock.reply(message)
                if reply is None:
                    return self.answer(400)
                text = json.dumps({"jsonrpc": "2.0", "id": message["id"], **reply})
                extra = {"Mcp_Session_Id": "session-1"} if mock.session and message["method"] == "initialize" else {}
                if not mock.stream:
                    return self.answer(200, text.encode(), Content_Type="application/json", **extra)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                for name, value in extra.items():
                    self.send_header(name.replace("_", "-"), value)
                self.send_header("Connection", "close")
                self.end_headers()
                log = {"jsonrpc": "2.0", "method": "notifications/message", "params": {}}
                self.wfile.write(f": hello\n\nevent: message\ndata: {json.dumps(log)}\n\ndata: {text}\n\n".encode())
                self.wfile.flush()
                mock.done.wait(5)
                self.close_connection = True

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}/mcp"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.done.set()
        self.server.shutdown()
        self.server.server_close()

    def reply(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if message["method"] == "initialize":
            if self.stateless:
                return None
            return {"result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": self.info}}
        start = int((message.get("params") or {}).get("cursor") or 0)
        end = start + self.page if self.page else len(self.tools)
        result: Dict[str, Any] = {"tools": self.tools[start:end]}
        if end < len(self.tools):
            result["nextCursor"] = str(end)
        if self.stateless:
            result["_meta"] = {"io.modelcontextprotocol/serverInfo": self.info}
        return {"result": result}

    def methods(self) -> List[str]:
        return [request.get("method", request["http"]) for request in self.requests]
