#!/usr/bin/env python3
"""Build a first Mezmo pipeline: one source, one transform and a Log Analysis destination.

Setup's `first-pipeline` command runs it, only while MEZMO_EXPERIMENTAL names first-pipeline. By default it
previews: it prints the manifest and every call --apply would make, and reads, sends and writes nothing.
--apply makes the calls Mezmo MCP's create_pipeline_from_manifest makes, with the saved personal access token:
create the pipeline, add its nodes, make the source's access key, publish. It saves that key in the key store
setup uses, sends one test event to an http source, and reads the pipeline's health.

The test event goes where pipeline-service says a source takes data: https://<pipeline ingestion host>/v1/
<consumer_id> (lib/pipeline/sources/webhook.js:27), with the bare key in Authorization (the HTTP source docs).
consumer_id is the gateway route's own uuid, not its id (lib/db/create-gateway-route.js:20), and the gateway
checks the key against it (lib/pipeline/access-key.js:11), so it is read from the route first.

A failure before the key is saved deletes the pipeline again, so no key is left saved for a pipeline that
isn't there. A reply's body is never printed: Mezmo may echo a key in it. The access key is never printed.
"""

from __future__ import annotations

import json
import re
import time
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

# (method, URL, JSON body or None) -> (HTTP status, the reply as a dict, else {}), with the personal access token.
JsonSend = Callable[[str, str, Optional[dict]], Tuple[int, dict]]
# (method, URL, headers, body, timeout) -> (HTTP status, reply text). Raises OSError when Mezmo can't be reached.
Transport = Callable[..., Tuple[int, str]]

PIPELINE_PATH = "/v3/pipeline"
HEALTH_PATH = "/v3/pipeline/metric/health"
# Push sources that need no settings but an access key, with the user_config each takes. The scan proposes others
# (s3, kinesis-firehose, azure-event-hub, open-telemetry): they need settings this step can't guess.
SOURCES: Dict[str, dict] = {"http": {"decoding": "json"}, "fluent": {"decoding": "json"}, "mezmo-agent": {}}
# The source types a plain JSON POST is a fair test event for; the others take their collector's own format.
TEST_EVENT_SOURCES = ("http",)
TRANSFORM = {"alias": "transform", "type": "compact-fields", "title": "Drop empty messages",
             "user_config": {"fields": [".message"]}, "inputs": ["source"]}
DESTINATION = {"alias": "log_analysis", "type": "mezmo", "title": "Mezmo Log Analysis", "user_config": {},
               "inputs": ["transform"]}
# An id Mezmo returns, before it goes in a URL path or a key's name: a UUID, or at least nothing that moves the path.
ID = re.compile(r"[0-9A-Za-z][0-9A-Za-z-]{0,63}")
KEY_KIND = "pipeline-ingest-{}"
ATTEMPTS = 6
WAIT_SECONDS = 5.0


class PipelineError(Exception):
    """A step failed. Its text names the step and the HTTP status, never a reply's body or a key."""


def manifest(source_type: str) -> dict:
    """The manifest for a first pipeline from source_type, in create_pipeline_from_manifest's shape."""
    if source_type not in SOURCES:
        raise ValueError(f"first-pipeline can't build a {source_type!r} source yet; name one of"
                         f" {', '.join(SOURCES)} with --source")
    source = {"alias": "source", "type": source_type, "title": f"{source_type} source",
              "user_config": dict(SOURCES[source_type]), "access_key": {"title": "Mezmo setup"}}
    return {"title": f"Mezmo setup: first {source_type} pipeline", "sources": [source],
            "transforms": [dict(TRANSFORM)], "destinations": [dict(DESTINATION)], "publish": True}


def pick(proposals: List[dict]) -> str:
    """The first source type the scan proposed that first-pipeline can build. Raises ValueError for none."""
    for proposal in proposals:
        if proposal.get("source_type") in SOURCES:
            return str(proposal["source_type"])
    found = ", ".join(sorted({str(p.get("source_type")) for p in proposals})) or "none"
    raise ValueError(f"the scan proposed no source first-pipeline can build (it proposed: {found}); name one of"
                     f" {', '.join(SOURCES)} with --source")


def ingest_base(api_base: str) -> str:
    """Where a pipeline's sources take data: https://api.<rest> becomes https://pipeline.<rest>, the host
    Mezmo's HTTP source docs give for ingestion, and pipeline-service's pipeline-ingestion-hostname next to
    its API hostname (config.js:46-52). A server on this machine serves both."""
    parts = urlsplit(api_base)
    host = parts.netloc
    if host.startswith("api."):
        host = "pipeline." + host[len("api."):]
    return urlunsplit((parts.scheme, host, "", "", ""))


def plan(built: dict, api_base: str, ingest: str, store: str) -> List[str]:
    """Every call --apply makes, in order, with the ids Mezmo hands back as <placeholders>."""
    pipeline = f"{api_base}{PIPELINE_PATH}/<pipeline_id>"
    source_type = built["sources"][0]["type"]
    calls = [
        f"POST {api_base}{PIPELINE_PATH}  create the pipeline {built['title']!r}",
        f"POST {pipeline}/source  add the {source_type} source",
        f"POST {pipeline}/transform  add {TRANSFORM['type']}, fed by the source",
        f"POST {pipeline}/sink  add {DESTINATION['title']}, fed by the transform",
        f"GET {api_base}{PIPELINE_PATH}/gateway-route/<gateway_route_id>  read the route's consumer_id",
        f"POST {api_base}{PIPELINE_PATH}/gateway-route/<gateway_route_id>/access-key  make the source's access"
        f" key; saved in the {store} store, never shown",
        f"POST {pipeline}/publish  publish it",
    ]
    if source_type in TEST_EVENT_SOURCES:
        calls.append(f"POST {ingest}/v1/<consumer_id>  send one test event with the access key")
    calls.append(f"GET {api_base}{HEALTH_PATH}?pipeline_id=<pipeline_id>  confirm its nodes in pipeline health")
    calls.append(f"On a failure before the key is saved: DELETE {pipeline}")
    return calls


def preview(built: dict, api_base: str, ingest: str, store: str) -> str:
    lines = ["Preview: nothing was sent or saved. Add --apply to create it.", "", "Manifest:",
             json.dumps(built, indent=2), "", "Calls --apply makes:"]
    lines += [f"  {n}. {call}" for n, call in enumerate(plan(built, api_base, ingest, store), 1)]
    return "\n".join(lines)


def _id(reply: dict, field: str, step: str) -> str:
    value = (reply.get("data") or {}).get(field) if isinstance(reply.get("data"), dict) else None
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise PipelineError(f"{step}: Mezmo's reply held no usable data.{field}")
    return value


def _post(call: JsonSend, url: str, payload: Optional[dict], step: str) -> dict:
    status, reply = call("POST", url, payload)
    if not 200 <= status < 300:
        raise PipelineError(f"{step}: Mezmo answered HTTP {status}")
    return reply


def _node(node: dict, inputs: List[str]) -> dict:
    payload = {"type": node["type"], "title": node["title"], "user_config": node["user_config"]}
    if inputs:
        payload["inputs"] = inputs
    return payload


# What --apply made so far: pipeline_id, source_id, transform_id, sink_id, gateway_route_id, consumer_id.
Created = Dict[str, str]


def create(built: dict, call: JsonSend, api_base: str, made: Created) -> str:
    """Create the pipeline and its nodes, make the access key and publish; fill made as it goes. Returns the key."""
    base = api_base + PIPELINE_PATH
    reply = _post(call, base, {"title": built["title"], "deploy_type": "saas", "deployment_groups": []},
                  "create the pipeline")
    made["pipeline_id"] = _id(reply, "id", "create the pipeline")
    pipeline = f"{base}/{made['pipeline_id']}"
    source = built["sources"][0]
    reply = _post(call, f"{pipeline}/source", _node(source, []), "add the source")
    made["source_id"] = _id(reply, "id", "add the source")
    made["gateway_route_id"] = _id(reply, "gateway_route_id", "add the source")
    reply = _post(call, f"{pipeline}/transform", _node(built["transforms"][0], [made["source_id"]]),
                  "add the transform")
    made["transform_id"] = _id(reply, "id", "add the transform")
    reply = _post(call, f"{pipeline}/sink", _node(built["destinations"][0], [made["transform_id"]]),
                  "add the Log Analysis destination")
    made["sink_id"] = _id(reply, "id", "add the Log Analysis destination")
    step = "read the source's gateway route"
    status, reply = call("GET", f"{base}/gateway-route/{made['gateway_route_id']}", None)
    if status != 200:
        raise PipelineError(f"{step}: Mezmo answered HTTP {status}")
    made["consumer_id"] = _id(reply if isinstance(reply.get("data"), dict) else {"data": reply}, "consumer_id", step)
    reply = _post(call, f"{base}/gateway-route/{made['gateway_route_id']}/access-key",
                  {"type": "generated", **source["access_key"]}, "make the access key")
    key = (reply.get("data") or {}).get("key") if isinstance(reply.get("data"), dict) else None
    if not isinstance(key, str) or not key.strip() or not (key.isascii() and key.isprintable()):
        raise PipelineError("make the access key: Mezmo's reply held no key")
    _post(call, f"{pipeline}/publish", None, "publish the pipeline")
    return key.strip()


def _retry(attempt: Callable[[], Optional[str]], sleep: Callable[[float], None]) -> Optional[str]:
    """Run attempt until it returns None (done), ATTEMPTS times at most. Returns the last failure, else None."""
    failure: Optional[str] = None
    for n in range(ATTEMPTS):
        if n:
            sleep(WAIT_SECONDS)
        failure = attempt()
        if failure is None:
            return None
    return failure


def test_event(send: Transport, ingest: str, consumer: str, key: str) -> Optional[str]:
    """Send one JSON event to the source. None when Mezmo took it, else why not (never the key or the reply)."""
    body = json.dumps({"message": "Mezmo setup test event", "app": "mezmo-setup"}).encode()
    headers = {"Authorization": key, "Content-Type": "application/json"}
    try:
        status, _ = send("POST", f"{ingest}/v1/{consumer}", headers, body, 15.0)
    except OSError as error:
        return f"the test event couldn't be sent: {type(error).__name__}"
    return None if 200 <= status < 300 else f"the source answered the test event with HTTP {status}"


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


def health(call: JsonSend, api_base: str, made: Created) -> Optional[str]:
    """None when pipeline health lists the pipeline with its three nodes, else what is missing."""
    url = f"{api_base}{HEALTH_PATH}?pipeline_id={made['pipeline_id']}&include_logs=true"
    try:
        status, reply = call("GET", url, None)
    except OSError as error:
        return f"pipeline health couldn't be read: {type(error).__name__}"
    if status != 200:
        return f"pipeline health answered HTTP {status}"
    entries = _list(reply.get("data"))
    entry = next((e for e in entries if isinstance(e, dict) and e.get("pipeline_id") == made["pipeline_id"]), None)
    if entry is None:
        return "pipeline health doesn't list the pipeline yet"
    for kind, field in (("sources", "source_id"), ("transforms", "transform_id"), ("sinks", "sink_id")):
        if not any(isinstance(n, dict) and n.get("node_id") == made[field] for n in _list(entry.get(kind))):
            return f"pipeline health doesn't list its {kind[:-1]} yet"
    return None


def apply(built: dict, call: JsonSend, send: Transport, api_base: str, ingest: str,
          save_key: Callable[[str, str], None], out: Callable[[str], None],
          sleep: Callable[[float], None] = time.sleep) -> int:
    """Create the pipeline, save its key, send a test event and check health. 0 once health confirms it."""
    made: Created = {}
    try:
        key = create(built, call, api_base, made)
        out(f"ok    created pipeline {made['pipeline_id']} ({built['title']}) and published it")
        kind = KEY_KIND.format(made["gateway_route_id"])
        save_key(kind, key)
        out(f"ok    saved the source's access key in the key store as {kind}; it is never shown")
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001  any failure undoes what was made
        out(f"FAIL  {_reason(error)}")
        _undo(call, api_base, made, built["title"], out)
        return 1
    consumer = made["consumer_id"]
    if built["sources"][0]["type"] in TEST_EVENT_SOURCES:
        # Retried: a just-published pipeline's route may take a moment to accept its new key.
        failure = _retry(lambda: test_event(send, ingest, consumer, key), sleep)
        if failure:
            out(f"FAIL  {failure}. The pipeline and its key stay; it is not confirmed.")
            return 1
        out("ok    the source took one test event")
    else:
        out(f"info  no test event: a {built['sources'][0]['type']} source takes its collector's format;"
            " point that collector at it")
    failure = _retry(lambda: health(call, api_base, made), sleep)
    if failure:
        out(f"FAIL  {failure}. The pipeline and its key stay; it is not confirmed.")
        return 1
    out(f"ok    pipeline health lists {made['pipeline_id']} with its source, transform and destination")
    out(f"Ingestion URL: {ingest}/v1/{consumer}")
    return 0


def _reason(error: BaseException) -> str:
    if isinstance(error, KeyboardInterrupt):
        return "stopped"
    if isinstance(error, (PipelineError, ValueError)):
        return str(error)
    # A transport's or the store's error: its type only, so a URL or reply quoted in it is never shown.
    return f"{type(error).__name__} while building the pipeline"


def _undo(call: JsonSend, api_base: str, made: Created, title: str, out: Callable[[str], None]) -> None:
    """Delete the pipeline a failed --apply made, so nothing half-built stays. No key was saved."""
    pipeline_id = made.get("pipeline_id")
    if not pipeline_id:
        out(f"Nothing was saved. If Mezmo created a pipeline named {title!r} before the failure, delete it in"
            " Mezmo.")
        return
    try:
        status, _ = call("DELETE", f"{api_base}{PIPELINE_PATH}/{pipeline_id}", None)
    except OSError as error:
        status, reason = 0, type(error).__name__
    else:
        reason = f"HTTP {status}"
    if 200 <= status < 300:
        out(f"ok    deleted the half-built pipeline {pipeline_id}; no key was saved")
    else:
        out(f"FAIL  couldn't delete the half-built pipeline {pipeline_id} ({reason}): delete it in Mezmo. No key"
            " was saved.")
