"""Tests for scripts/mezmo_pipeline.py and setup's first-pipeline command (MEZMO_EXPERIMENTAL=first-pipeline).

--apply runs against a stub Pipeline API on 127.0.0.1 that records each request; HOME is a temp folder with
the file key store, so no test touches a real Mezmo, Keychain or ~/.mezmo.
"""

import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import mezmo_env  # noqa: E402  (puts scripts/ on sys.path)
import mezmo_pipeline as mp  # noqa: E402
import mezmo_settings as ms  # noqa: E402
import mezmo_setup as setup  # noqa: E402

PAT = "sta_pipeline_test_token"
INGEST_KEY = "ingest-canary-0d1e2a3d4b5e"
PIPELINE, SOURCE, TRANSFORM, SINK, ROUTE = (f"{n}0000000-0000-4000-8000-000000000000" for n in "abcde")
# A gateway route's consumer_id is a uuid of its own (pipeline-service lib/db/create-gateway-route.js:20); the
# ingest path names it, and the gateway checks the key against it (lib/pipeline/access-key.js:11).
CONSUMER = "f0000000-0000-1000-8000-000000000000"


class StubPipelineApi:
    """A Pipeline API on 127.0.0.1. fail names a path suffix to answer 500; every request is recorded."""

    def __init__(self, case: unittest.TestCase, fail: str = "", health_lists: bool = True) -> None:
        self.requests: List[Tuple[str, str, Dict[str, str], Optional[dict]]] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

            def answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                stub.requests.append((self.command, self.path, dict(self.headers), json.loads(raw) if raw else None))
                status, body = stub.reply(self.command, self.path, dict(self.headers))
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_DELETE = answer

        self.fail, self.health_lists = fail, health_lists
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        case.addCleanup(self.server.server_close)
        case.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def reply(self, method: str, path: str, headers: Dict[str, str]) -> Tuple[int, dict]:
        if self.fail and path.split("?")[0].endswith(self.fail) and method != "DELETE":
            # A failed step's reply echoes the key it was sent, as a careless server might.
            return 500, {"error": f"boom {PAT} {INGEST_KEY}"}
        routes = {
            ("POST", "/v3/pipeline"): {"data": {"id": PIPELINE}},
            ("POST", f"/v3/pipeline/{PIPELINE}/source"): {"data": {"id": SOURCE, "gateway_route_id": ROUTE}},
            ("POST", f"/v3/pipeline/{PIPELINE}/transform"): {"data": {"id": TRANSFORM}},
            ("POST", f"/v3/pipeline/{PIPELINE}/sink"): {"data": {"id": SINK}},
            ("GET", f"/v3/pipeline/gateway-route/{ROUTE}"): {"data": {"id": ROUTE, "consumer_id": CONSUMER}},
            ("POST", f"/v3/pipeline/gateway-route/{ROUTE}/access-key"): {"data": {"id": "k1", "key": INGEST_KEY}},
            ("POST", f"/v3/pipeline/{PIPELINE}/publish"): {"data": {"id": PIPELINE}},
            ("DELETE", f"/v3/pipeline/{PIPELINE}"): {},
        }
        if method == "GET" and path.startswith("/v3/pipeline/metric/health"):
            nodes = {"pipeline_id": PIPELINE, "sources": [{"node_id": SOURCE}], "transforms": [{"node_id": TRANSFORM}],
                     "sinks": [{"node_id": SINK}]}
            return 200, {"data": [nodes] if self.health_lists else []}
        if method == "POST" and path.startswith("/v1/"):
            # As the gateway: the key, bare in Authorization, for the consumer the path names; else 401.
            ok = path == f"/v1/{CONSUMER}" and headers.get("Authorization") == INGEST_KEY
            return (200, {}) if ok else (401, {})
        found = routes.get((method, path))
        return (200, found) if found is not None else (404, {})

    def paths(self) -> List[Tuple[str, str]]:
        return [(method, path.split("?")[0]) for method, path, _, _ in self.requests]


class FirstPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cwd = pathlib.Path(tempfile.mkdtemp(prefix="mezmo-project-"))
        self.addCleanup(__import__("shutil").rmtree, self.cwd, True)
        patcher = patch.object(mp, "WAIT_SECONDS", 0.0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_setup(self, api: Optional[StubPipelineApi], *args: str, flags: str = "first-pipeline") -> Tuple[int, str]:
        base = api.base if api else "http://127.0.0.1:9"
        host = base.split("//")[1]
        self.home = mezmo_env.make_home(pat=PAT, governance_key=None, host=host)
        self.addCleanup(__import__("shutil").rmtree, self.home, True)
        self.host = host
        env = mezmo_env.clean_environment(self.home, mcp_url=base + "/mcp", MEZMO_EXPERIMENTAL=flags)
        out = io.StringIO()
        with patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = setup.main(["first-pipeline", *args], cwd=self.cwd)
        return code, out.getvalue()

    def saved_keys(self) -> List[str]:
        return sorted(path.name for path in (pathlib.Path(self.home) / ".mezmo" / "keys").iterdir())

    def test_it_is_off_unless_mezmo_experimental_names_first_pipeline(self) -> None:
        api = StubPipelineApi(self)
        for flags in ("", "scan"):
            with self.subTest(flags=flags):
                code, out = self.run_setup(api, "--source", "http", "--apply", flags=flags)
                self.assertNotEqual(code, 0)
                self.assertIn("MEZMO_EXPERIMENTAL=first-pipeline", out)
        self.assertEqual(api.requests, [])

    def test_the_preview_prints_the_manifest_and_calls_and_sends_nothing(self) -> None:
        api = StubPipelineApi(self)
        code, out = self.run_setup(api, "--source", "http")
        self.assertEqual(code, 0, out)
        self.assertEqual(api.requests, [])
        self.assertIn("Preview: nothing was sent or saved", out)
        self.assertIn('"type": "compact-fields"', out)
        self.assertIn(f"POST {api.base}/v3/pipeline/gateway-route/<gateway_route_id>/access-key", out)
        self.assertIn(f"GET {api.base}/v3/pipeline/gateway-route/<gateway_route_id>", out)
        self.assertIn(f"POST {api.base}/v1/<consumer_id>", out)
        self.assertEqual(self.saved_keys(), [f"{self.host.replace(':', '_')}.pat"])

    def test_apply_posts_the_manifest_saves_the_key_and_confirms_health(self) -> None:
        api = StubPipelineApi(self)
        code, out = self.run_setup(api, "--source", "http", "--apply")
        self.assertEqual(code, 0, out)
        self.assertEqual(api.paths(), [
            ("POST", "/v3/pipeline"), ("POST", f"/v3/pipeline/{PIPELINE}/source"),
            ("POST", f"/v3/pipeline/{PIPELINE}/transform"), ("POST", f"/v3/pipeline/{PIPELINE}/sink"),
            ("GET", f"/v3/pipeline/gateway-route/{ROUTE}"),
            ("POST", f"/v3/pipeline/gateway-route/{ROUTE}/access-key"), ("POST", f"/v3/pipeline/{PIPELINE}/publish"),
            ("POST", f"/v1/{CONSUMER}"), ("GET", "/v3/pipeline/metric/health"),
        ])
        bodies = [body for _, _, _, body in api.requests]
        self.assertEqual(bodies[1], {"type": "http", "title": "http source", "user_config": {"decoding": "json"}})
        self.assertEqual((bodies[2] or {}).get("inputs"), [SOURCE])
        self.assertEqual(bodies[3], {"type": "mezmo", "title": "Mezmo Log Analysis", "user_config": {},
                                     "inputs": [TRANSFORM]})
        self.assertEqual(bodies[5], {"type": "generated", "title": "Mezmo setup"})
        headers = [h for _, _, h, _ in api.requests]
        self.assertEqual(headers[0]["Authorization"], f"Token {PAT}")
        self.assertEqual(headers[7]["Authorization"], INGEST_KEY)  # only the test event carries the ingest key
        self.assertTrue(all(INGEST_KEY not in json.dumps(h) for i, h in enumerate(headers) if i != 7))
        kind = mp.KEY_KIND.format(ROUTE)
        self.assertIn(f"{self.host.replace(':', '_')}.{kind}", self.saved_keys())
        ms._cached_key.cache_clear()
        with patch.dict(os.environ, {"HOME": self.home}):
            self.assertEqual(ms.read_key("file", kind, self.host), INGEST_KEY)
        self.assertNotIn(INGEST_KEY, out)
        self.assertNotIn(PAT, out)
        self.assertIn("pipeline health lists", out)

    def test_a_failed_step_deletes_the_pipeline_and_saves_no_key(self) -> None:
        for step in ("/source", "/transform", "/sink", f"/gateway-route/{ROUTE}", "/access-key", "/publish"):
            with self.subTest(step=step):
                api = StubPipelineApi(self, fail=step)
                code, out = self.run_setup(api, "--source", "http", "--apply")
                self.assertEqual(code, 1, out)
                self.assertEqual(api.paths()[-1], ("DELETE", f"/v3/pipeline/{PIPELINE}"))
                self.assertEqual(self.saved_keys(), [f"{self.host.replace(':', '_')}.pat"])
                self.assertIn("HTTP 500", out)
                self.assertNotIn(INGEST_KEY, out)
                self.assertNotIn(PAT, out)

    def test_a_failed_create_sends_nothing_more_and_saves_no_key(self) -> None:
        api = StubPipelineApi(self, fail="/v3/pipeline")
        code, out = self.run_setup(api, "--source", "http", "--apply")
        self.assertEqual(code, 1)
        self.assertEqual(api.paths(), [("POST", "/v3/pipeline")])
        self.assertEqual(self.saved_keys(), [f"{self.host.replace(':', '_')}.pat"])
        self.assertIn("If Mezmo created a pipeline named", out)

    def test_an_interrupt_mid_build_deletes_the_pipeline_and_saves_no_key(self) -> None:
        api = StubPipelineApi(self)
        real = mp._post

        def interrupted(call, url, payload, step):  # type: ignore[no-untyped-def]
            if url.endswith("/sink"):
                raise KeyboardInterrupt
            return real(call, url, payload, step)
        with patch.object(mp, "_post", interrupted):
            code, out = self.run_setup(api, "--source", "http", "--apply")
        self.assertEqual(code, 1)
        self.assertIn("stopped", out)
        self.assertEqual(api.paths()[-1], ("DELETE", f"/v3/pipeline/{PIPELINE}"))
        self.assertEqual(self.saved_keys(), [f"{self.host.replace(':', '_')}.pat"])

    def test_a_key_the_store_refuses_deletes_the_pipeline(self) -> None:
        api = StubPipelineApi(self)
        with patch.object(ms, "write_key", side_effect=ms.SettingsError("the Keychain did not take the key")):
            code, out = self.run_setup(api, "--source", "http", "--apply")
        self.assertEqual(code, 1)
        self.assertEqual(api.paths()[-1], ("DELETE", f"/v3/pipeline/{PIPELINE}"))
        self.assertNotIn(INGEST_KEY, out)

    def test_the_test_event_goes_to_the_routes_consumer_id_with_the_bare_key(self) -> None:
        # The live 401 on dev: the event went to /v1/<gateway_route_id>. The path names the consumer_id.
        api = StubPipelineApi(self)
        code, out = self.run_setup(api, "--source", "http", "--apply")
        self.assertEqual(code, 0, out)
        sent = [(path, headers, body) for method, path, headers, body in api.requests if path.startswith("/v1/")]
        self.assertEqual(len(sent), 1)
        path, headers, body = sent[0]
        self.assertEqual(path, f"/v1/{CONSUMER}")
        self.assertEqual(headers["Authorization"], INGEST_KEY)
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(body, {"message": "Mezmo setup test event", "app": "mezmo-setup"})
        self.assertIn(f"Ingestion URL: {api.base}/v1/{CONSUMER}", out)

    def test_a_rejected_test_event_is_retried_then_not_confirmed(self) -> None:
        api = StubPipelineApi(self, fail=f"/v1/{CONSUMER}")
        code, out = self.run_setup(api, "--source", "http", "--apply")
        self.assertEqual(code, 1)
        self.assertIn("the source answered the test event with HTTP 500", out)
        self.assertIn("it is not confirmed", out)
        self.assertEqual(sum(1 for m, p in api.paths() if p.startswith("/v1/")), mp.ATTEMPTS)
        self.assertIn(f"{self.host.replace(':', '_')}.{mp.KEY_KIND.format(ROUTE)}", self.saved_keys())

    def test_health_that_never_lists_the_pipeline_is_not_confirmed(self) -> None:
        api = StubPipelineApi(self, health_lists=False)
        code, out = self.run_setup(api, "--source", "http", "--apply")
        self.assertEqual(code, 1)
        self.assertIn("it is not confirmed", out)
        self.assertEqual(sum(1 for m, p in api.paths() if p == "/v3/pipeline/metric/health"), mp.ATTEMPTS)
        self.assertNotIn(("DELETE", f"/v3/pipeline/{PIPELINE}"), api.paths())

    def test_a_source_it_cant_build_is_refused_before_any_request(self) -> None:
        api = StubPipelineApi(self)
        for source in ("s3", "open-telemetry-logs"):
            with self.subTest(source=source):
                code, out = self.run_setup(api, "--source", source, "--apply")
                self.assertEqual(code, 1)
                self.assertIn("name one of http, fluent, mezmo-agent", out)
        self.assertEqual(api.requests, [])

    def test_without_source_it_takes_the_scans_first_buildable_proposal(self) -> None:
        proposals = [{"from": "aws", "source_type": "s3"}, {"from": "docker", "source_type": "fluent"}]
        with patch("mezmo_scan.scan", return_value={"proposals": proposals}) as scanned:
            code, out = self.run_setup(None, flags="first-pipeline,scan")
        self.assertEqual(code, 0, out)
        scanned.assert_called_once()
        self.assertIn('"type": "fluent"', out)
        self.assertNotIn("/v1/<consumer_id>", out)  # a fluent source gets no test event

    def test_without_source_the_scan_flag_is_needed_too(self) -> None:
        with patch("mezmo_scan.scan") as scanned:
            code, out = self.run_setup(None)
        self.assertNotEqual(code, 0)
        self.assertIn("MEZMO_EXPERIMENTAL=scan", out)
        scanned.assert_not_called()

    def test_an_id_that_could_move_the_path_is_refused(self) -> None:
        for bad in ("../x", "a/b", "", "a" * 65, None):
            with self.subTest(bad=bad):
                with self.assertRaises(mp.PipelineError):
                    mp._id({"data": {"id": bad}}, "id", "step")

    def test_the_ingest_host_follows_the_api_host(self) -> None:
        self.assertEqual(mp.ingest_base("https://api.mezmo.com"), "https://pipeline.mezmo.com")
        self.assertEqual(mp.ingest_base("https://api.use.dev.mezmo.it"), "https://pipeline.use.dev.mezmo.it")
        self.assertEqual(mp.ingest_base("http://127.0.0.1:8080"), "http://127.0.0.1:8080")


if __name__ == "__main__":
    unittest.main()
