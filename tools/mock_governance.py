#!/usr/bin/env python3
"""A local stand-in for Mezmo Governance, for trying the plugins.

It answers the authorize endpoint from docs/protocol.md and prints each
decision. It is not a policy engine and has no authentication. It also
answers the policy calls `./mezmo-governance policy` makes, from the agents,
policies, revisions and approval channels it keeps in memory. Like Mezmo, it
answers an authorize call with 403 ENOAGENT when that state has no agent, and
403 EPOLICYUNASSIGNED when its agent has no policy. For plugin setup it answers
the token list (`GET /v3/auth/token`) and agent registration
(`POST /v3/governance/agent`), which puts a personal access token's agent on
its first policy, the stand-in for the account's default. It keeps the
inventory a plugin sends for an agent (`PATCH` and `POST
/v3/governance/agent/<id>/inventory`): `POST` adds servers and tools, and
`PATCH` says which of them it does not have.

    python3 tools/mock_governance.py --deny Bash --deny 'mcp__*'
    export MEZMO_GOVERNANCE_URL=http://127.0.0.1:8787/governance/workflow/authorize
    export MEZMO_GOVERNANCE_TOKEN=local-test

Patterns match the tool name as the plugin sends it (`Bash`, `pods_delete`)
or `<tool_namespace>:<tool_name>` (`kubernetes:pods_delete`), with fnmatch
wildcards. Everything not denied or held is approved.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from fnmatch import fnmatchcase
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

PATH = "/governance/workflow/authorize"
LEDGER_PATH = "/v1/audit/events"
TOKENS_PATH = "/v3/auth/token"
# The user the mock's personal access tokens belong to, for setup's agent registration.
USER_ID = "64f1c2e5a1b2c3d4e5f6a7b8"
API = "/v3/governance"
RULE_FIELDS = {"rule_id", "name", "tool", "namespace", "args", "recourse", "code", "error_message"}
BODY_FIELDS = {"name", "description", "default_action", "approver_role_id", "hitl_approval_channels", "rules"}
RECOURSES = {"allow", "deny", "approval_required"}
# What a draft copies from its policy, and what accepting it copies back.
DRAFT_FIELDS = ("name", "description", "default_action", "approver_role_id", "hitl_approval_channels", "rules")
# What an agent PUT takes. Like Mezmo's (ai-governance-service lib/agent/update.js:64-70): name is required,
# service_account_id optional, and refused for a user-bound agent.
AGENT_FIELDS = {"name", "description", "version", "policy_id", "runtime_name", "endpoint_url", "healthcheck_url",
                "documentation_url", "service_account_id"}


def inventory_problem(method: str, agent_id: str, body: object, manifest: dict) -> str:
    """Why Mezmo would refuse an inventory request, or "" when it would take it."""
    if not isinstance(body, dict) or set(body) - {"agbom_version", "agent", "components", "agbom_hash"}:
        return "an AgBOM holds agbom_version, agent, components and agbom_hash"
    if body.get("agbom_version") != "0.1.0" or body.get("agent") != {"agent_id": agent_id}:
        return "agbom_version must be 0.1.0, and agent.agent_id the id in the URL"
    components = body.get("components")
    if not isinstance(components, list) or not all(isinstance(item, dict) and item.get("id") and item.get("name")
                                                   for item in components):
        return "components must list components with an id and a name"
    tools = {item["id"]: item for item in components if item.get("type") == "tool"}
    listed = {name for item in components if item.get("type") == "mcp_server" for name in item["mcp_server_fields"]["tools"]}
    held = {tool["tool_fields"]["digest"]["value"] for server in manifest.values() for tool in server["listed"]}
    if not listed <= set(tools):
        return "a server lists a tool that is not in the document"
    for item in components:
        if item.get("type") not in ("mcp_server", "tool"):
            return f"{item.get('type')!r} is not a component this call takes"
        fields = item.get("tool_fields") or {}
        if "definition" in fields and method == "PATCH":
            return "a definition goes in POST, and only there"
        if len((fields.get("definition") or {}).get("description") or "") > 8192:
            return f"{item['id']}: the description is too long"
        if item["type"] == "tool" and item["id"] not in listed and (
                method == "PATCH" or "definition" not in fields or fields["digest"]["value"] not in held):
            return f"{item['id']} is on no server"
    return ""


def decide(item: dict, deny: list[str], hold: list[str]) -> str:
    name = str(item.get("tool_name", ""))
    qualified = f"{item.get('tool_namespace', 'default')}:{name}"

    def matches(patterns: list[str]) -> bool:
        return any(fnmatchcase(name, p) or fnmatchcase(qualified, p) for p in patterns)

    if matches(deny):
        return "denied"
    if matches(hold):
        return "pending"
    return "approved"


def object_id() -> str:
    return uuid.uuid4().hex[:24]


def compiled(rule: dict) -> dict:
    """A rule as the policy API returns it, from the flat rule a draft write sends."""
    definition = {key: value for key, value in rule.items() if key != "rule_id"}
    return {"rule_id": rule.get("rule_id") or object_id(), "recourse": rule["recourse"], "definition": definition, "warnings": []}


def revision_of(policy: dict, parent: str | None) -> dict:
    """The revision a policy's current content is, as Mezmo keeps it: rules hold only rule_id and definition."""
    rules = [{"rule_id": rule["rule_id"], "definition": rule.get("definition")} for rule in policy["rules"]]
    # Like Mezmo: a revision holds the name and description, never the approval channels.
    return {"revision_id": policy["revision_id"], "policy_id": policy["policy_id"], "name": policy["name"],
            "description": policy.get("description"), "default_action": policy["default_action"], "rules": rules,
            "parent_revision_id": parent}


def governance_state() -> dict:
    """One agent on one policy with one rule. Tests change it in place.

    `fail` maps a method to the status it gets, 0 for no answer; `lose` lists methods that take effect and then
    drop the connection; `on` maps (method, path) to a function of the state run after that call succeeds;
    `raw` maps (method, path) to the (status, body) sent in place of the route's, the state unchanged.
    """
    policy_id = object_id()
    probe = compiled({"recourse": "allow", "namespace": {"op": "eq", "value": "doctor"}, "tool": {"op": "eq", "value": "probe"}})
    return {
        "agents": [
            {"agent_id": object_id(), "name": "Claude Code on example.test", "runtime_name": "claude_code", "policy_id": policy_id,
             "service_account_id": object_id(), "status": "active", "description": "A stand-in agent"}
        ],
        "policies": [
            {
                "policy_id": policy_id,
                "revision_id": object_id(),
                "name": "Mock policy",
                "description": "A stand-in for trying policy show and apply",
                "default_action": {
                    "recourse": "approval_required",
                    "code": "ERR_NO_MATCHING_RULE",
                    "error_message": "No rule in this policy covers this request.",
                },
                "approver_role_id": None,
                "hitl_approval_channels": [],
                "draft": None,
                "rules": [probe],
            }
        ],
        "drafts": {},
        "revisions": {},
        "channels": [{"type": "slack", "hook_id": "hook-example-1", "private": False, "channel": "approvals"}],
        "fail": {},
        "lose": set(),
        "cut": set(),
        # A write that lands, then a gateway answers with this status instead of the service's.
        "land": {},
        "on": {},
        "raw": {},
        "calls": [],
    }


def draft_problem(body: object, draft: dict) -> str | None:
    """What the policy API would refuse in a draft write, or None. A create passes a draft with no rules."""
    if not isinstance(body, dict) or set(body) - BODY_FIELDS:
        return "the body has a field a draft does not take"
    if not body.get("name") or not isinstance(body.get("default_action"), dict):
        return "name and default_action are required"
    if not isinstance(body.get("rules", []), list):
        return "rules is not a list"
    known = {rule["rule_id"] for rule in draft["rules"]}
    for rule in body.get("rules", []):
        if not isinstance(rule, dict) or set(rule) - RULE_FIELDS:
            return "a rule has a field a rule does not take"
        if rule.get("recourse") not in RECOURSES:
            return "a rule's recourse is not allow, deny or approval_required"
        if "rule_id" in rule and (not isinstance(rule["rule_id"], str) or rule["rule_id"] not in known):
            return f"rule_id {rule['rule_id']} is not in this draft"
        for field in ("tool", "namespace"):
            condition = rule.get(field, {"value": "x"})
            if not isinstance(condition, dict):
                return f"a rule's {field} is not an object"
            op, value = condition.get("op", "eq"), condition.get("value")
            names = isinstance(value, list) and value and all(isinstance(item, str) for item in value)
            if not ((op in ("eq", "neq") and isinstance(value, str)) or (op in ("in", "nin") and names)):
                return f"a rule's {field} is not eq/neq with a name or in/nin with a list of names"
    return None


def make_handler(deny: list[str], hold: list[str], governance: dict | None = None) -> type[BaseHTTPRequestHandler]:
    decisions: dict[str, str] = {}
    state = governance_state() if governance is None else governance

    class Handler(BaseHTTPRequestHandler):
        def reply(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if getattr(self, "cut", False):
                # The status and headers arrive, then the connection closes inside the body.
                self.wfile.write(data[: len(data) // 2])
                self.close_connection = True
                return
            self.wfile.write(data)

        def authorized(self) -> bool:
            if self.headers.get("Authorization", "").strip():
                return True
            self.reply(401, {"error": "missing Authorization header"})
            return False

        def policy_api(self, method: str) -> None:
            url = urlparse(self.path)
            parts = url.path[len(API):].strip("/").split("/")
            length = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(length)) if length else None
            except ValueError:
                return self.reply(400, {"code": "EINVAL", "message": "the body is not JSON"})
            state["calls"].append((method, url.path, self.headers.get("Authorization", ""), body))
            self.cut = method in state["cut"]
            state["cut"].discard(method)
            if not self.authorized():
                return
            if state["fail"].get(method) == 0:
                # 0 drops the connection: the caller gets no answer.
                self.close_connection = True
                return None
            if method in state["fail"]:
                return self.reply(state["fail"][method], {"code": "EMOCK", "message": f"mock: {method} set to fail"})
            raw = state.get("raw", {}).get((method, url.path))
            status, answer = raw if raw else self.route(method, url, parts, body)
            after = state["on"].pop((method, url.path), None)
            if after and status < 300:
                after(state)
            if method in state["lose"]:
                state["lose"].discard(method)
                self.close_connection = True
                return None
            if method in state["land"]:
                return self.reply(state["land"].pop(method), {"code": "EGATEWAY", "message": "mock: bad gateway"})
            if status == 204:
                self.send_response(204)
                self.end_headers()
                return None
            return self.reply(status, answer)

        def route(self, method: str, url: object, parts: list, body: object) -> tuple:
            """(status, body) of one policy API call, the state changed as Mezmo would."""
            if (method, parts) == ("GET", ["agent"]):
                return (200, {"meta": {"page": {"next": None}}, "data": state["agents"]})
            if (method, parts) == ("GET", ["workflow"]):
                query = parse_qs(url.query)
                tools = set(query.get("tool_name", []))
                found = [item for item in reversed(state.get("workflows", [])) if not tools or tools & {tool["tool_name"] for tool in item["items"]}]
                return 200, {"meta": {"page": {"next": None}}, "data": found[: int(query.get("limit", ["10"])[0])]}
            if (method, parts) == ("GET", ["policy"]):
                query = parse_qs(url.query)
                limit = int(query.get("limit", ["10"])[0])
                after = query.get("after", [""])[0]
                ids = [policy["policy_id"] for policy in state["policies"]]
                start = ids.index(after) + 1 if after in ids else 0
                page = state["policies"][start : start + limit]
                more = start + limit < len(ids)
                link = f"{API}/policy?limit={limit}&after={page[-1]['policy_id']}" if more else None
                return (200, {"meta": {"page": {"next": link}}, "data": page})
            if (method, parts) == ("GET", ["hitl", "channel"]):
                return 200, {"meta": {"page": {"next": None}}, "data": state["channels"]}
            if parts[0] == "agent" and len(parts) == 2:
                return self.agent(method, parts[1], body)
            if parts[0] == "agent" and len(parts) == 3 and parts[2] == "inventory":
                return self.inventory(method, unquote(parts[1]), body)
            if (method, parts) == ("POST", ["agent"]):
                return self.register(body)
            if (method, parts) == ("POST", ["policy"]):
                return self.create(body)
            policy = next((item for item in state["policies"] if parts[0] == "policy" and parts[1:2] == [item["policy_id"]]), None)
            if policy is None:
                return (404, {"code": "ENOENT", "message": "policy or draft not found"})
            draft = state["drafts"].get(parts[3]) if len(parts) == 4 and parts[2] == "draft" else None
            if method == "GET" and len(parts) == 2:
                return 200, {"data": policy}
            if method == "GET" and draft is not None:
                return 200, {"data": draft}
            if method == "GET" and len(parts) == 4 and parts[2] == "revision":
                found = state["revisions"].get(parts[3])
                if found is None or found["policy_id"] != policy["policy_id"]:
                    return 404, {"code": "ENOENT", "message": "revision not found"}
                return 200, {"data": found}
            if (method, parts[2:]) == ("POST", ["draft"]):
                held = [item for item in state["drafts"].values() if item["policy_id"] == policy["policy_id"]]
                if held:
                    # Like Mezmo: the caller resumes the open draft, 200 rather than 201.
                    return (200, {"data": held[0]})
                draft = {"draft_id": object_id(), "policy_id": policy["policy_id"], "base_revision_id": policy.get("revision_id"),
                         **json.loads(json.dumps({key: policy[key] for key in DRAFT_FIELDS}))}
                state["drafts"][draft["draft_id"]] = draft
                # Like Mezmo: the subject that opened a draft holds it, and only it can accept it.
                state.setdefault("openers", {})[draft["draft_id"]] = self.headers.get("Authorization", "")
                policy["draft"] = draft["draft_id"]
                return (201, {"data": draft})
            if method == "PUT" and draft is not None:
                problem = draft_problem(body, draft)
                if problem:
                    return (400, {"code": "EINVAL", "message": problem})
                # Like Mezmo: a write without a description clears it, and one without the approver or channels keeps them.
                draft.update(
                    name=body["name"], description=body.get("description"), default_action=body["default_action"],
                    rules=[compiled(rule) for rule in body.get("rules", [])],
                    **{key: body[key] for key in ("approver_role_id", "hitl_approval_channels") if key in body},
                )
                return (200, {"data": draft})
            if method == "PATCH" and len(parts) == 2:
                draft_id = (body or {}).get("draft_id")
                if not draft_id or draft_id != policy["draft"]:
                    return (409, {"code": "ECONFLICT", "message": "draft_id is not this policy's draft"})
                opener = state.get("openers", {}).get(draft_id)
                if opener is not None and opener != self.headers.get("Authorization", ""):
                    # Like Mezmo (lib/policy/draft/apply.js): anyone but the draft's opener is refused.
                    return 409, {"code": "EHELD", "message": "this draft is held by another subject"}
                if state["drafts"][draft_id].get("base_revision_id") != policy.get("revision_id"):
                    return 409, {"code": "ESTALE", "message": "the policy changed since this draft was opened"}
                draft = state["drafts"].pop(draft_id)
                parent = policy.get("revision_id")
                # Like Mezmo: the accepted revision's id is the draft's.
                policy.update({key: draft[key] for key in DRAFT_FIELDS}, draft=None, revision_id=draft_id)
                state["revisions"][draft_id] = revision_of(policy, parent)
                return (200, {"data": policy})
            if method == "DELETE" and draft is not None:
                del state["drafts"][parts[3]]
                policy["draft"] = None
                return 204, {}
            return (404, {"code": "ENOENT", "message": "policy or draft not found"})

        def agent(self, method: str, agent_id: str, body: object) -> tuple:
            found = next((item for item in state["agents"] if item["agent_id"] == agent_id and item.get("status", "active") == "active"), None)
            if found is None:
                return 404, {"code": "ENOENT", "message": "agent not found"}
            if method == "GET":
                return 200, {"data": found}
            if method != "PUT":
                return 404, {"code": "ENOENT", "message": "no such route"}
            if not isinstance(body, dict) or set(body) - AGENT_FIELDS or not body.get("name"):
                return 400, {"code": "EINVAL", "message": "name is required; no other fields"}
            if body.get("service_account_id") and found.get("user_id"):
                return 400, {"code": "EINVAL", "message": "a user-bound agent cannot link a service account"}
            if body.get("policy_id") and not any(item["policy_id"] == body["policy_id"] for item in state["policies"]):
                return 400, {"code": "EINVAL", "message": "no such policy"}
            # Like Mezmo's (ai-governance-service lib/agent/update.js): a field the body leaves out is kept,
            # and one it sends as null is cleared.
            found.update(body)
            return 200, {"data": found}

        def inventory(self, method: str, agent_id: str, body: object) -> tuple:
            """An agent's MCP servers and tools, as an AgBOM. Like Mezmo: POST adds servers, by their label, and the
            definitions of their tools. PATCH only says what is missing: a server the account doesn't have with all of
            its tools, else the tools without a definition."""
            agent = next((item for item in state["agents"] if agent_id in (item["agent_id"], item.get("instance_id"))
                          and item.get("status", "active") == "active"), None)
            if agent is None or method not in ("PATCH", "POST"):
                return 404, {"code": "ENOENT", "message": "agent not found"}
            own = state.get("tokens", {}).get(self.headers.get("Authorization", ""))
            if own is not None and own is not agent:
                return 403, {"code": "EFORBIDDEN", "message": "this key may not update that agent"}
            manifest = state.setdefault("inventory", {}).setdefault(agent["agent_id"], {})
            definitions = state.setdefault("definitions", {})
            problem = inventory_problem(method, agent_id, body, manifest)
            if problem:
                return 400, {"code": "EINVAL", "message": problem}
            components = body["components"]
            sent = {item["id"]: {**item, "listed": [tool for tool in components if tool.get("provider") == item["id"]]}
                    for item in components if item["type"] == "mcp_server"}
            if method == "POST":
                manifest.update(sent)
                definitions.update({item["tool_fields"]["digest"]["value"]: item["tool_fields"]["definition"]
                                    for item in components if "definition" in item.get("tool_fields", {})})
            missing = []
            for label, server in (manifest if method == "POST" else sent).items():
                if label not in manifest:
                    missing.append({"type": "mcp_server", "name": label, "provider": label,
                                    "digest": server["mcp_server_fields"].get("digest", {}).get("value")})
                missing += [{"type": "tool", "name": tool["name"], "provider": label, "digest": tool["tool_fields"]["digest"]["value"]}
                            for tool in server["listed"]
                            if label not in manifest or tool["tool_fields"]["digest"]["value"] not in definitions]
            return (200 if method == "PATCH" else 201), {"data": {"missing": missing}, "meta": {}}

        def register(self, body: object) -> tuple:
            """Setup's registration of a personal access token's agent. Like Mezmo: no policy_id means the account's
            default policy, here the mock's first; a token that runs an agent, or a second agent with the same
            instance_id, is a 409."""
            if not isinstance(body, dict) or not body.get("name") or not body.get("instance_id"):
                return 400, {"code": "EINVAL", "message": "name and instance_id are required"}
            token = self.headers.get("Authorization", "")
            if token in state.setdefault("tokens", {}):
                return 409, {"code": "ECONFLICT", "message": "This access token is already bound to an agent"}
            if any(item.get("instance_id") == body["instance_id"] and item.get("status", "active") == "active"
                   for item in state["agents"]):
                return 409, {"code": "ECONFLICT", "message": "Resource with matching criteria already exists"}
            policy_id = body.get("policy_id") or (state["policies"][0]["policy_id"] if state["policies"] else None)
            agent = {"agent_id": object_id(), "name": body["name"], "instance_id": body["instance_id"],
                     "runtime_name": body.get("runtime_name"),
                     "user_id": body.get("user_id"), "policy_id": policy_id, "status": "active"}
            state["agents"].append(agent)
            state["tokens"][token] = agent
            return 201, {"data": agent}

        def create(self, body: object) -> tuple:
            rules = body.get("rules", []) if isinstance(body, dict) else []
            if isinstance(rules, list) and any("rule_id" in rule for rule in rules if isinstance(rule, dict)):
                return 400, {"code": "EINVAL", "message": "a new policy's rules take no rule_id"}
            problem = draft_problem(body, {"rules": []})
            if problem:
                return 400, {"code": "EINVAL", "message": problem}
            if any(item["name"] == body["name"] for item in state["policies"]):
                return 409, {"code": "ECONFLICT", "message": "Resource with matching criteria already exists"}
            policy = {
                "policy_id": object_id(), "revision_id": object_id(), "name": body["name"],
                "description": body.get("description"), "default_action": body["default_action"],
                "approver_role_id": body.get("approver_role_id"), "hitl_approval_channels": body.get("hitl_approval_channels", []),
                "draft": None, "rules": [compiled(rule) for rule in body.get("rules", [])],
            }
            state["policies"].append(policy)
            state["revisions"][policy["revision_id"]] = revision_of(policy, None)
            return 201, {"data": policy}

        def do_PUT(self) -> None:
            self.policy_api("PUT")

        def do_PATCH(self) -> None:
            self.policy_api("PATCH")

        def do_DELETE(self) -> None:
            self.policy_api("DELETE")

        def do_POST(self) -> None:
            if urlparse(self.path).path.startswith(API + "/"):
                return self.policy_api("POST")
            if urlparse(self.path).path == LEDGER_PATH:
                # The Mezmo ledger, so setup's personal access token check works: takes events, keeps none.
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                if not (self.headers.get("Authorization") or "").strip():
                    return self.reply(401, {"error": "no token"})
                try:
                    events = json.loads(body or b"[]")
                except ValueError:
                    events = None
                if not isinstance(events, list):
                    return self.reply(400, {"error": "not a JSON array"})
                return self.reply(202, {"accepted": len(events)})
            if urlparse(self.path).path != PATH:
                return self.reply(404, {})
            if not self.authorized():
                return
            # Like Mezmo: the key needs an agent, and the agent a policy. A key that registered none gets the mock's first.
            agent = state.get("tokens", {}).get(self.headers.get("Authorization", "")) or next(iter(state["agents"]), None)
            if agent is None:
                return self.reply(403, {"status": 403, "code": "ENOAGENT", "message": "no agent is registered for these credentials"})
            if not agent.get("policy_id"):
                return self.reply(403, {"status": 403, "code": "EPOLICYUNASSIGNED", "message": "this agent has no policy assigned"})
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length))
                item = payload["items"][0]
                decision_id = str(payload["decision_id"])
            except (ValueError, KeyError, IndexError, TypeError):
                return self.reply(400, {"error": "not an authorize request"})
            if decision_id in decisions:
                return self.reply(409, {"error": "decision already open"})
            status = decide(item, deny, hold)
            decisions[decision_id] = status
            state.setdefault("workflows", []).append({
                "decision_id": decision_id, "status": status, "agent_id": agent["agent_id"],
                "agent": {key: agent.get(key) for key in ("agent_id", "name", "instance_id")},
                "items": [{key: item.get(key) for key in ("tool_namespace", "tool_name")}]})
            label = f"{item.get('tool_namespace')}:{item.get('tool_name')}"
            # Tool arguments can hold secrets, so print only the decision.
            # One write per line: parallel tool calls arrive on parallel threads.
            sys.stdout.write(f"{status:8} {label}\n")
            sys.stdout.flush()
            if status == "pending":
                # Like Mezmo: 207 means sent for approval; the plugin then polls.
                return self.reply(207, {"approved": False, "reason": "sent for approval"})
            reason = f"mock policy: {label} is denied" if status == "denied" else None
            self.reply(200, {"approved": status == "approved", "reason": reason})

        def do_GET(self) -> None:
            url = urlparse(self.path)
            if url.path.startswith(API + "/"):
                return self.policy_api("GET")
            if url.path == TOKENS_PATH:
                # The caller's own tokens, so setup can name the user its agent answers for.
                if not self.authorized():
                    return
                return self.reply(200, {"data": [{"user_id": USER_ID}]})
            if url.path != PATH:
                return self.reply(404, {})
            if not self.authorized():
                return
            decision_id = parse_qs(url.query).get("decision_id", [""])[0]
            if decision_id not in decisions:
                return self.reply(404, {"error": "unknown decision_id"})
            status = decisions[decision_id]
            # The mock never decides a held call, so it stays 207 until the plugin gives up.
            self.reply(207 if status == "pending" else 200, {"approved": status == "approved", "reason": None})

        def log_message(self, *args: object) -> None:
            pass

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--deny", action="append", default=[], metavar="PATTERN")
    parser.add_argument(
        "--hold",
        action="append",
        default=[],
        metavar="PATTERN",
        help="leave matching calls pending, to see the plugin wait and time out",
    )
    args = parser.parse_args(argv)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.deny, args.hold))
    url = f"http://127.0.0.1:{server.server_port}{PATH}"
    print(f"Mock Mezmo Governance on {url}", flush=True)
    print(f"  export MEZMO_GOVERNANCE_URL={url}", flush=True)
    print("  export MEZMO_GOVERNANCE_TOKEN=local-test", flush=True)
    print(f"  deny: {args.deny or '-'}  hold: {args.hold or '-'}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
