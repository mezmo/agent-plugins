"""`policy apply --rules FILE`: write a rules file a person wrote or edited into a draft, with their key.

The file names one Mezmo agent, a default action and rules in the policy API's rule shape:

    {"agent": "<name or agent_id>",
     "default_action": {"recourse": "approval_required"},
     "rules": [{"recourse": "allow", "tool": {"op": "eq", "value": "Bash"},
                "args": [{"field": "program", "op": "eq", "value": "ls"}]}],
     "hitl_approval_channels": [{"type": "slack", "hook_id": "<id>"}]}

The plan reads, checks and prints; it never writes. `apply` writes only with --yes and the revision the plan
printed. It writes a draft, opened on the revision the plan read, on the agent's assigned policy and
stops there: a person accepts the draft in Mezmo. It never publishes, creates or assigns a policy, as an
agent holding the key may not (LOG-25744); an agent with no policy is refused. Each write's failure
leaves a state the next run of the same command finds and stops on, and names.

With publish, which only MEZMO_EXPERIMENTAL=admin-policy-apply sets for a demo of the end state
(MEZMOPM-24), it also publishes, as it did before LOG-25744: an agent with no policy gets a new one,
created final, then assigned, and the draft is accepted. Each write's failure then leaves a state the
next run of the same command finds and finishes, or stops on and names.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import shlex
import stat
from collections import Counter
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional
from urllib.parse import quote, unquote

RULES_MAX = 250  # the service's limit per policy
FILE_MAX = 1_000_000
RECOURSES = ("allow", "approval_required", "deny")
# The evaluator applies every matching rule, the most restrictive first.
RESTRICTIVE = {"allow": 0, "approval_required": 1, "deny": 2}
NAME_OPS = ("eq", "neq", "in", "nin")
ARG_OPS = ("eq", "neq", "in", "nin", "gt", "gte", "lt", "lte")
FILE_FIELDS = {"agent", "default_action", "rules", "hitl_approval_channels", "description"}
RULE_FIELDS = {"name", "tool", "namespace", "args", "recourse", "code", "error_message"}
DEFAULT_FIELDS = {"recourse", "code", "error_message"}
CHANNEL_FIELDS = {"slack": ("hook_id",), "teams": ("team_id", "channel_id")}
# Mezmo service keys and tokens: rules are stored and audited in Mezmo, so a key in one would be kept there.
# A Teams channel id, 19:<32 hex>@thread.tacv2, is no key: an approval channel is picked by it.
HEX_RUN = r"(?<![0-9A-Za-z])(?!(?<=19:)[0-9a-fA-F]{32}@thread\.tacv2(?![0-9A-Za-z]))[0-9a-fA-F]{32%s}(?![0-9A-Za-z])"
OTHER_KEYS = r"sts_[A-Za-z0-9]{8,}|(?i:(?:token|bearer)\s+\S{16,})"
# What the rules file may not hold and no printed line shows: any run of 32 or more hex among them, as a
# longer one may be another service's secret.
KEY_SHAPE = re.compile(f"{OTHER_KEYS}|{HEX_RUN % ','}")
# A condition's value alone may hold a longer run: a rule matches on a git SHA (40) or a sha256 digest (64)
# by it, and a Mezmo key is a run of exactly 32. Messages, codes, names, descriptions and channel ids, which
# match nothing, stay under KEY_SHAPE; so does every printed line, such a value's own among them.
VALUE_KEY_SHAPE = re.compile(f"{OTHER_KEYS}|{HEX_RUN % ''}")
# The paths, as key_shaped builds them, of a condition's value and of an item of its list.
CONDITION_VALUE = re.compile(r"rules\[\d+\]\.(?:tool|namespace|args\[\d+\])\.value(?:\[\d+\])?")
STEM_MAX = 96
# A refusal fixed in Mezmo says where: an open draft, an agent with no policy, earlier runs' policies, no channel
# connected. Every other
# refusal is fixed in the file or the flags.
IN_MEZMO = " in Mezmo"
# The status line each step MEZMO_EXPERIMENTAL=admin-policy-apply unlocks prints.
MARK = "[experimental: admin-policy-apply]"
LOCAL_REFUSAL = ("the rules file edited, or --drop, --channel or --no-channel changed, as the FAIL lines say;"
                 " then the plan previewed again, without --yes")
LOCAL_UNSHOWN = "the rules file renamed or the flag value changed, as the FAIL line says; then the plan previewed again"
LOCAL_STALE = "the plan previewed again, without --yes, and reviewed: the policy or the plan changed since the preview"
# Every printed command names the launcher and the rules file by absolute path: a person may paste it anywhere.
LAUNCHER = shlex.quote(str(Path(__file__).resolve().parent.parent / "mezmo-governance"))
# The field names a path may show; any other name in the file is shown as <unknown field>, never as typed.
KNOWN_NAMES = FILE_FIELDS | RULE_FIELDS | DEFAULT_FIELDS | {"op", "value", "field", "type", "hook_id", "team_id", "channel_id"}


class Refused(Exception):
    """The plan or a write stopped; the text says what state it left and what to run."""


class Http(NamedTuple):
    """The admin key's calls: call(what, method, path, body) -> (status, body), raising Refused on no answer."""

    call: Callable[..., tuple]
    listed: Callable[[str, str], list]


# --- the server's replies ---------------------------------------------------------
# Each reply is checked before use: a field of another shape stops the run by its path, never its value.


def shaped(where: str, value: Any, kind: type, required: bool = False) -> Any:
    """value when it is a kind; None when it is absent and may be. Any other shape is Refused, naming where."""
    if value is None and not required:
        return None
    if not isinstance(value, kind) or (required and kind is str and not value):
        raise Refused(f"Mezmo's reply has {'no' if value is None else 'an unusable'} {where}; the run stops rather than guess")
    return value


def server_rule(where: str, rule: Any) -> dict:
    """A policy's rule: rule_id is text, and a definition, when it is an object, has a text recourse."""
    rule = shaped(where, rule, dict, True)
    shaped(f"{where}.rule_id", rule.get("rule_id"), str, True)
    definition = rule.get("definition")
    if isinstance(definition, dict):
        shaped(f"{where}.definition.recourse", definition.get("recourse"), str)
    return rule


def server_content(where: str, record: Any) -> dict:
    """What a policy, a draft and a revision share: rules a list, then default action and channels."""
    record = shaped(where, record, dict, True)
    for at, rule in enumerate(shaped(f"{where}.rules", record.get("rules"), list, True)):
        server_rule(f"{where}.rules[{at}]", rule)
    default = shaped(f"{where}.default_action", record.get("default_action"), dict)
    shaped(f"{where}.default_action.recourse", (default or {}).get("recourse"), str)
    for at, channel in enumerate(shaped(f"{where}.hitl_approval_channels", record.get("hitl_approval_channels"), list) or []):
        shaped(f"{where}.hitl_approval_channels[{at}]", channel, dict, True)
    for field in ("name", "description"):
        shaped(f"{where}.{field}", record.get(field), str)
    return record


def server_policy(where: str, policy: Any) -> dict:
    """A policy from the list: an id, a revision, its content and any open draft by id."""
    policy = server_content(where, policy)
    shaped(f"{where}.policy_id", policy.get("policy_id"), str, True)
    shaped(f"{where}.revision_id", policy.get("revision_id"), str)
    draft = policy.get("draft")
    if isinstance(draft, dict):
        shaped(f"{where}.draft.draft_id", draft.get("draft_id"), str)
    elif draft is not None:
        shaped(f"{where}.draft", draft, str)
    return policy


def server_agent(where: str, agent: Any) -> dict:
    """An agent: an id, and a name, status and policy_id each text when present."""
    agent = shaped(where, agent, dict, True)
    shaped(f"{where}.agent_id", agent.get("agent_id"), str, True)
    for field in ("name", "status", "policy_id", "runtime_name"):
        shaped(f"{where}.{field}", agent.get(field), str)
    return agent


def assignable_agent(where: str, agent: Any) -> dict:
    """An agent whose policy the plan or assign acts on: policy_id text, or null for none, as Mezmo sends it.
    A reply that leaves policy_id out says nothing of the assignment, so the run stops before any write rather
    than plan or PUT a policy over it."""
    agent = server_agent(where, agent)
    if "policy_id" not in agent:
        path = f"/agent/{quote(str(agent.get('agent_id')), safe='')}"
        raise Refused(f"Mezmo's reply for agent {safe(agent.get('name'))} ({safe(agent.get('agent_id'))}) shows no policy_id,"
                      f" so whether it has a policy is unknown; the run stops rather than guess. Check the agent at {path}")
    return agent


def server_channel(where: str, channel: Any) -> dict:
    return shaped(where, channel, dict, True)


def server_list(check: Callable[[str, Any], dict], items: list) -> list:
    """Every item of a list reply checked; the list itself is checked where it is read."""
    return [check(f"data[{at}]", item) for at, item in enumerate(items)]


# --- the file -------------------------------------------------------------------


def as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def check_condition(where: str, condition: Any) -> None:
    if not isinstance(condition, dict) or set(condition) - {"op", "value"}:
        raise Refused(f"{where} must be an object with op and value")
    op, value = condition.get("op", "eq"), condition.get("value")
    if op not in NAME_OPS:
        raise Refused(f"{where}.op must be one of {', '.join(NAME_OPS)}")
    names = isinstance(value, list) and value and all(isinstance(item, str) and item for item in value)
    if not ((op in ("eq", "neq") and isinstance(value, str) and value) or (op in ("in", "nin") and names)):
        raise Refused(f"{where}.value must be a name for eq and neq, a list of names for in and nin")


def check_scalar(value: Any) -> bool:
    """A value JSON can carry: NaN, Infinity and 1e400, which Python reads as floats, write back as no JSON."""
    return value is None or isinstance(value, (str, int, bool)) or (isinstance(value, float) and math.isfinite(value))


def check_rule(where: str, rule: Any) -> None:
    if not isinstance(rule, dict):
        raise Refused(f"{where} must be an object")
    if set(rule) - RULE_FIELDS:
        # By path only: a field name is text from the file, and can be a secret pasted in the wrong place.
        raise Refused(f"{where} has an unknown field; a rule takes {', '.join(sorted(RULE_FIELDS))}")
    if rule.get("recourse") not in RECOURSES:
        raise Refused(f"{where}.recourse must be one of {', '.join(RECOURSES)}")
    for field in ("tool", "namespace"):
        if field in rule:
            check_condition(f"{where}.{field}", rule[field])
    for field in ("name", "code", "error_message"):
        if field in rule and rule[field] is not None and not isinstance(rule[field], str):
            raise Refused(f"{where}.{field} must be text")
    args = rule.get("args", [])
    if not isinstance(args, list):
        raise Refused(f"{where}.args must be a list")
    for at, arg in enumerate(args):
        spot = f"{where}.args[{at}]"
        if not isinstance(arg, dict) or set(arg) - {"field", "op", "value"} or "value" not in arg:
            raise Refused(f"{spot} must be an object with field, op and value")
        if not isinstance(arg.get("field"), str) or not re.fullmatch(r"[!-~]{1,128}", arg["field"]):
            raise Refused(f"{spot}.field must be printable ASCII with no space")
        if arg.get("op", "eq") not in ARG_OPS:
            raise Refused(f"{spot}.op must be one of {', '.join(ARG_OPS)}")
        value = arg["value"]
        if not (check_scalar(value) or (isinstance(value, list) and all(check_scalar(item) for item in value))):
            raise Refused(f"{spot}.value must be text, a finite number, true, false, null or a list of them")


def key_shaped(where: str, value: Any) -> None:
    """Refuse any string in the file shaped like a Mezmo key, by its path, never its text.

    Every field but agent is printed by the plan or published in the policy, which Mezmo keeps and audits.
    A condition's value, which a rule matches on, may hold a hex run longer than a key's (VALUE_KEY_SHAPE).
    A name is checked before what it holds, and a path shows only the field names a rules file takes.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and KEY_SHAPE.search(key):
                raise Refused(f"{where or 'the file'} has a field name that looks like a Mezmo key or token")
            name = key if key in KNOWN_NAMES else "<unknown field>"
            key_shaped(f"{where}.{name}" if where else name, item)
    elif isinstance(value, list):
        for at, item in enumerate(value):
            key_shaped(f"{where}[{at}]", item)
    elif isinstance(value, str) and (VALUE_KEY_SHAPE if CONDITION_VALUE.fullmatch(where) else KEY_SHAPE).search(value):
        raise Refused(f"{where} looks like a Mezmo key or token; never put a secret in a policy: Mezmo keeps and audits it")


def read_file(path: str) -> dict:
    """The checked rules file. Every refusal names the field, never the value a person typed."""
    target = Path(path)
    try:
        # A FIFO or a device would block or never end: read regular files only.
        if not stat.S_ISREG(target.stat().st_mode):
            raise OSError("not a regular file")
        with target.open("rb") as handle:
            raw = handle.read(FILE_MAX + 1)
    except OSError:
        raise Refused(f"--rules {target.name!r} is not a readable file") from None
    if len(raw) > FILE_MAX:
        raise Refused(f"--rules file is over {FILE_MAX} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("the rules file is not JSON in UTF-8") from None
    # Secrets first, in names and values, before any shape check can name a field: agent's text alone is
    # left out, as an agent_id may be hex, and it is matched, never printed or published.
    key_shaped("", {key: value for key, value in data.items() if key != "agent" or not isinstance(value, str)}
               if isinstance(data, dict) else data)
    if not isinstance(data, dict):
        raise Refused("the rules file must be one JSON object")
    if set(data) - FILE_FIELDS:
        raise Refused(f"the rules file has a field it does not take; it takes {', '.join(sorted(FILE_FIELDS))}")
    if not isinstance(data.get("agent"), str) or not data["agent"].strip():
        raise Refused("the rules file's agent field must name one Mezmo agent, by name or agent_id")
    default = data.get("default_action")
    if not isinstance(default, dict) or set(default) - DEFAULT_FIELDS or default.get("recourse") not in RECOURSES:
        raise Refused(f"default_action must be an object whose recourse is one of {', '.join(RECOURSES)}")
    if any(not isinstance(default.get(field), (str, type(None))) for field in ("code", "error_message")):
        raise Refused("default_action.code and default_action.error_message must be text")
    rules = data.get("rules", [])
    if not isinstance(rules, list):
        raise Refused("rules must be a list")
    for at, rule in enumerate(rules):
        check_rule(f"rules[{at}]", rule)
    if "description" in data and not isinstance(data["description"], str):
        raise Refused("description must be text")
    if "hitl_approval_channels" in data:
        channels = data["hitl_approval_channels"]
        if not isinstance(channels, list):
            raise Refused("hitl_approval_channels must be a list")
        for at, channel in enumerate(channels):
            kind = as_dict(channel).get("type")
            # A type of another shape, such as a list, is no key: look it up only when it is text.
            fields = CHANNEL_FIELDS.get(kind) if isinstance(kind, str) else None
            if fields is None or set(channel) - {"type", *fields} or not all(isinstance(channel.get(f), str) and channel[f] for f in fields):
                raise Refused(f"hitl_approval_channels[{at}] must be a slack channel with hook_id or a teams channel with team_id and channel_id")
    # The file's digest goes into the plan's (plan_digest): the file may change, by its agent too, after the review.
    return {**data, "agent": data["agent"].strip(), "rules": rules, "digest": hashlib.sha256(raw).hexdigest()[:16]}


# --- rule comparison ------------------------------------------------------------


def by_value(value: Any) -> Any:
    """value with each number as Mezmo's service reads it, a JavaScript number: a whole one as an int, so 1, 1.0
    and -0.0, 0 compare as one at any depth. true and false stay booleans, never 1 and 0."""
    if isinstance(value, list):
        return [by_value(item) for item in value]
    if isinstance(value, dict):
        return {key: by_value(item) for key, item in value.items()}
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return value
    try:
        number = float(value)
    except OverflowError:
        return value
    return int(number) if number.is_integer() else number


def normal(definition: dict) -> dict:
    """A rule definition with the service's defaults filled and empty fields left out, for comparing."""
    out: dict = {}
    for key, value in definition.items():
        if value is None or key not in RULE_FIELDS or (key == "args" and not value):
            continue
        # A server's rule is not checked like the file's: a field of another shape compares as it is.
        if key in ("tool", "namespace") and isinstance(value, dict):
            value = {"op": value.get("op", "eq"), "value": value.get("value")}
        if key == "args" and isinstance(value, list):
            value = [{"field": arg.get("field"), "op": arg.get("op", "eq"), "value": by_value(arg.get("value"))}
                     if isinstance(arg, dict) else arg for arg in value]
        out[key] = value
    return out


def canonical(definition: dict) -> str:
    return json.dumps(normal(definition), sort_keys=True)


def same_default(current: Any, wanted: Any) -> bool:
    """Whether two default actions agree on every field a file sets; null, empty and absent are one value."""
    current, wanted = as_dict(current), as_dict(wanted)
    return all((current.get(field) or None) == (wanted.get(field) or None) for field in DEFAULT_FIELDS)


def merged_default(stored: Any, given: dict) -> dict:
    """The default action a write sends: the stored one with the file's fields laid over it.

    A field the file leaves out keeps its stored value; one it gives as null or "" is cleared, so left out.
    The plan, its comparison and the write all use this one object.
    """
    laid = {**as_dict(stored), **given}
    return {key: value for key, value in laid.items() if value is not None and value != ""}


class Names(NamedTuple):
    """The names a condition matches: these (positive) or all but these (negative)."""

    names: frozenset
    negative: bool


def names_of(condition: Any) -> Optional[Names]:
    """None matches every name; an op it does not know matches every name too, so it never hides a conflict."""
    if not isinstance(condition, dict) or not condition:
        return None
    op, value = condition.get("op", "eq"), condition.get("value")
    try:
        values = frozenset(value if isinstance(value, list) else [value])
    except TypeError:
        return None
    if op in ("eq", "in"):
        return Names(values, False)
    if op in ("neq", "nin"):
        return Names(values, True)
    return None


def overlap(a: Optional[Names], b: Optional[Names]) -> bool:
    if a is None or b is None or (a.negative and b.negative):
        return True
    if not a.negative and not b.negative:
        return bool(a.names & b.names)
    positive, negative = (a, b) if not a.negative else (b, a)
    return bool(positive.names - negative.names)


def within(inner: Optional[Names], outer: Optional[Names]) -> bool:
    """Whether every name inner matches, outer matches too."""
    if outer is None:
        return True
    if inner is None:
        return False
    if not inner.negative:
        return inner.names <= outer.names if not outer.negative else not (inner.names & outer.names)
    return outer.negative and outer.names <= inner.names


def loose(value: Any) -> Any:
    """A value's key in a loose form, wider than the service's equality, never narrower: text without case,
    a number by value (1, 1.0, -0.0 and 0 as Mezmo reads JSON; "1" and 1 one key too), a list as a set and an
    object as a record at any depth. true and false stay apart from 1 and 0, as Mezmo's Cedar keeps them."""
    if isinstance(value, list):
        return ("set", frozenset(map(loose, value)))
    if isinstance(value, dict):
        return ("record", frozenset((str(key).lower(), loose(item)) for key, item in value.items()))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            number = float(value)
        except OverflowError:
            # A JavaScript number has no larger value: past the largest float it reads as infinity.
            number = math.inf if value > 0 else -math.inf
        return str(int(number)) if number.is_integer() else str(number)
    return str(value).lower()


def chosen_values(args: Any) -> dict:
    """Each field an eq or in check of args names, with the values it allows, by loose key, so two rules are
    apart only when no comparison could match both. A list value allows itself, as a set, and each of its
    items: eq of a list is a set's equality and in takes any item, and both keys only widen the match."""
    found: dict = {}
    for arg in args if isinstance(args, list) else []:
        arg = as_dict(arg)
        if arg.get("op", "eq") in ("eq", "in"):
            value = arg.get("value")
            values = {loose(value)} | ({loose(item) for item in value} if isinstance(value, list) else set())
            field = str(arg.get("field"))
            # The service joins a rule's checks with and: two checks of one field allow only what both do.
            found[field] = found[field] & values if field in found else values
    return found


def apart(a: Any, b: Any) -> bool:
    """Whether two rules' argument checks can match no call together: one field each allows a value of,
    by eq or in, with no value in common. Any other check is taken to overlap, so a conflict is never hidden."""
    mine, theirs = chosen_values(a), chosen_values(b)
    return any(not (mine[field] & theirs[field]) for field in mine.keys() & theirs.keys())


def outcomes(kept: dict, file_rules: list, default: str) -> set:
    """The outcomes the file alone gives the calls a kept rule matches, from tool, namespace and the
    argument checks that set two rules apart.

    Ignoring an argument check can only list more outcomes, never fewer.
    """
    found, covering = rule_outcomes(kept, file_rules)
    return found if covering else found | {default}


def changes_a_decision(kept: dict, file_rules: list, default: str) -> bool:
    """Whether keeping the rule can give some call another outcome than the file alone. Mezmo takes the most
    restrictive recourse of the rules a call matches, and the default only when it matches none: a call a
    file rule matches changes only when the kept rule is stricter than that rule, and a call left to the
    default changes when the kept rule differs from the default. A file rule that matches every call the
    kept rule does, and is at least as strict, decides each of those calls either way."""
    found, covering = rule_outcomes(kept, file_rules)
    rank = RECOURSES.index(kept.get("recourse")) if kept.get("recourse") in RECOURSES else len(RECOURSES)
    if any(rank <= RECOURSES.index(recourse) for recourse in covering):
        return False
    stricter = any(rank > RECOURSES.index(recourse) for recourse in found)
    return stricter or (not covering and kept.get("recourse") != default)


def rule_outcomes(kept: dict, file_rules: list) -> tuple:
    """The recourses of the file's rules that may match a call the kept rule matches, and those of the rules
    that surely match every such call; when there is one, no call is left to the default."""
    tool, space = names_of(kept.get("tool")), names_of(kept.get("namespace"))
    found = set()
    covering = set()
    for rule in file_rules:
        rule_tool, rule_space = names_of(rule.get("tool")), names_of(rule.get("namespace"))
        if overlap(tool, rule_tool) and overlap(space, rule_space) and not apart(kept.get("args"), rule.get("args")):
            found.add(rule["recourse"])
            # A rule with the kept one's own argument checks, or none, matches every call the kept one does.
            # By canonical text, not ==: Python's == takes true for 1, which Mezmo does not.
            same_args = canonical({"args": rule.get("args")}) == canonical({"args": kept.get("args")})
            if (not rule.get("args") or same_args) and within(tool, rule_tool) and within(space, rule_space):
                covering.add(rule["recourse"])
    return found, covering


# --- what the plan shows ---------------------------------------------------------


def masked(text: str) -> str:
    """text with each run shaped like a Mezmo key or token hidden: a server's names and ids are no proof of none."""
    return KEY_SHAPE.sub("****", text)


def safe(value: Any) -> str:
    """Text for a terminal: key-shaped runs masked, then control and other non-printable characters escaped,
    so a name can neither show a secret nor forge a line."""
    text = masked(str(value))
    return text if text.isprintable() else text.encode("unicode_escape").decode("ascii")


def condition_text(condition: Any) -> str:
    condition = as_dict(condition)
    value = condition.get("value")
    return f"{safe(condition.get('op', 'eq'))} {safe(', '.join(map(str, value)) if isinstance(value, list) else value)}"


def typed(value: Any) -> str:
    """A typed value by its size only: rules can hold what should not reach a terminal or a log."""
    return f"({len(value)} items)" if isinstance(value, list) else f"({len(str(value))} chars)"


def rule_text(definition: dict) -> str:
    space = as_dict(definition.get("namespace"))
    shown_space = "*" if not space else safe(space.get("value")) if space.get("op", "eq") == "eq" else f"namespace {condition_text(space)}"
    text = f"{safe(definition.get('recourse'))} {shown_space} tool {condition_text(definition['tool']) if definition.get('tool') else '*'}"
    args = ", ".join(f"{safe(arg.get('field'))} {safe(arg.get('op', 'eq'))} {typed(arg.get('value'))}"
                     for arg in map(as_dict, definition.get("args") if isinstance(definition.get("args"), list) else []))
    if args:
        text += f" args {args}"
    if definition.get("error_message"):
        text += f" message {typed(definition['error_message'])}"
    return text


def channel_fields(kind: Any) -> tuple:
    """The id fields of a channel type; none for an unknown type or one of another shape, such as a list."""
    return CHANNEL_FIELDS.get(kind, ()) if isinstance(kind, str) else ()


def channel_key(channel: dict) -> tuple:
    """A channel by its type and ids, each as its JSON text: an id of 1 is not the channel "1" names."""
    return tuple(json.dumps(channel.get(field), sort_keys=True, default=str)
                 for field in ("type", *channel_fields(channel.get("type"))))


def channel_text(channel: dict) -> str:
    kind = channel.get("type")
    ids = " ".join(str(channel.get(field)) for field in channel_fields(kind))
    return safe(f"{kind} channel {ids}")


class Plan(NamedTuple):
    agent: dict
    policy: Optional[dict]  # None: the agent has no policy yet
    revision: str  # the policy's revision_id; "none:<agent_id>" for an agent with no policy
    digest: str  # the whole plan's, with the base revision and the file's: see plan_digest
    rules: list  # what the write sends: kept rules with rule_id, then the file's, same ones with theirs
    default: dict
    channels: list
    description: Optional[str]
    changes: bool
    lines: list
    refusals: list
    # Only a plan that publishes (MEZMO_EXPERIMENTAL=admin-policy-apply) sets these.
    reuse: Optional[dict] = None  # an earlier run's unassigned policy with this content
    name: str = ""  # the new policy's name, when one is created


def find_agent(records: list, wanted: str) -> dict:
    active = [record for record in map(as_dict, records) if record.get("status", "active") == "active"]
    by_id = [record for record in active if record.get("agent_id") == wanted]
    by_name = [record for record in active if record.get("name") == wanted]
    if by_id:
        return by_id[0]
    if len(by_name) > 1:
        raise Refused(f"{len(by_name)} Mezmo agents have the file's agent name; put its agent_id in the file")
    if not by_name:
        raise Refused("the file's agent field names no active Mezmo agent; put its name or agent_id there")
    return by_name[0]


def bare(rules: list) -> list:
    """Rules as a write sends them for a new policy, and as a comparison reads them: without rule_id."""
    return [{key: value for key, value in rule.items() if key != "rule_id"} for rule in rules]


def differences(record: Any, want: dict) -> list:
    """The fields of want a server's policy, draft or revision holds otherwise, by name; empty when it holds all.

    want holds what the plan sets: rules (without rule_id), default_action, hitl_approval_channels, description
    and name. A field want leaves out is not compared, and a default_action field the plan leaves out is the
    server's. Every check of a server's content against a plan goes through here, so none forgets a field.
    Rules, channels and the default action the record leaves out, sends as null or sends in another shape
    hold otherwise: Mezmo sends each one, so a reply without one shows nothing, never an empty list.
    """
    record = as_dict(record)
    found = []

    def items(field: str) -> Optional[list]:
        # Any shape but a list, such as a gateway's 1 or a cut reply's nothing, holds otherwise, never a crash.
        value = record.get(field)
        return value if isinstance(value, list) else None

    if "rules" in want:
        rules = items("rules")
        current = None if rules is None else sorted(canonical(as_dict(as_dict(rule).get("definition"))) for rule in rules)
        if current != sorted(canonical(rule) for rule in want["rules"]):
            found.append("rules")
    if "default_action" in want and (not isinstance(record.get("default_action"), dict)
                                     or not same_default(record.get("default_action"), want["default_action"])):
        found.append("default_action")
    if "hitl_approval_channels" in want:
        channels = items("hitl_approval_channels")
        current = None if channels is None else sorted(channel_key(as_dict(channel)) for channel in channels)
        if current != sorted(channel_key(as_dict(channel)) for channel in want["hitl_approval_channels"]):
            found.append("hitl_approval_channels")
    for field in ("description", "name"):
        if field in want and (record.get(field) or None) != (want[field] or None):
            found.append(field)
    return found


def unproven(reply: Any, want: dict) -> list:
    """The fields of want a write's reply does not prove it holds: those it differs on, and those it leaves out
    or sends as null. A reply proves only what it shows; a description the plan clears is shown by none, so
    that write is always read back."""
    reply = as_dict(reply)
    found = differences(reply, want)
    return found + [field for field in want if reply.get(field) is None and field not in found]


def stem_of(path: str) -> str:
    stem = re.sub(r"[^\x20-\x7e]", "_", Path(path).stem).strip() or "rules"
    return stem[:STEM_MAX]


def pick_channels(data: dict, policy: Optional[dict], available: list, picked: list, approval: bool, no_channel: bool,
                  lines: list, refusals: list) -> list:
    if no_channel:
        # No channel means none: the policy's own selection is cleared, never kept to receive held calls' arguments.
        if picked or data.get("hitl_approval_channels"):
            refusals.append("--no-channel cannot go with a selected channel: leave out --channel and the file's hitl_approval_channels")
        lines.append("  notice   no approval notice is sent: decide held calls in Mezmo, before the plugin's deadline")
        return []
    selected = list(data["hitl_approval_channels"]) if "hitl_approval_channels" in data else list(as_dict(policy).get("hitl_approval_channels") or [])
    by_id: dict = {}
    for option in map(as_dict, available):
        for field in ("hook_id", "channel_id"):
            if option.get(field):
                by_id.setdefault(str(option[field]), option)
    for wanted in picked:
        option = by_id.get(wanted)
        if option is None:
            refusals.append(f"--channel {safe(wanted)} is not an available approval channel")
            continue
        channel = {"type": option.get("type"), **{field: option.get(field) for field in channel_fields(option.get("type"))}}
        if channel_key(channel) not in map(channel_key, selected):
            selected.append(channel)
    known = {channel_key(as_dict(option)) for option in available}
    for channel in selected:
        if channel_key(channel) not in known:
            refusals.append(f"{channel_text(channel)} no longer exists; leave it out of the file or pick one with --channel")
        else:
            lines.append(f"  channel  {channel_text(channel)}")
    if selected:
        lines.append("  notice   approval notices show each held call's arguments in these channels")
    if approval and not selected:
        options = ", ".join(f"--channel {safe(key)}" for key in by_id) or "none available; connect Slack or Teams in Mezmo"
        refusals.append(f"a rule or the default holds calls for approval, and no approval channel is selected: {options}, or --no-channel")
    return selected


# The policy fields a write keeps unless the file replaces them, with the shape a read must show each in.
HELD = {"default_action": dict, "hitl_approval_channels": list}


def unread(record: dict) -> list:
    """The HELD fields a read of a policy or draft does not show: a list reply can leave them out, and a field
    left out is unknown, never empty."""
    return [field for field, kind in HELD.items() if not isinstance(record.get(field), kind)]


def held_value(field: str, value: Any) -> Any:
    """A HELD field's value for comparing: the default action without empty fields, channels by key in order."""
    if field == "default_action":
        return merged_default(value, {})
    return sorted(channel_key(as_dict(channel)) for channel in value)


def rule_keys(rules: Any) -> Optional[list]:
    """A read's rules by rule_id and definition, sorted, to compare two reads of one policy; None when the read
    shows no list: unknown, never empty."""
    if not isinstance(rules, list):
        return None
    return sorted((str(as_dict(rule).get("rule_id")), canonical(as_dict(rule)["definition"])
                   if isinstance(as_dict(rule).get("definition"), dict) else json.dumps(as_dict(rule).get("definition"), default=str))
                  for rule in rules)


def whole_policy(http: Http, listed: dict) -> dict:
    """The policy read on its own, for a list reply that left out a HELD field. Refused when that read leaves
    one out too: a write from it would replace what the policy holds, unseen."""
    root = f"/policy/{quote(str(listed.get('policy_id')), safe='')}"
    policy = server_policy("data", checked(http.call("read the policy", "GET", root), (200,), "read the policy").get("data"))
    if policy.get("policy_id") != listed.get("policy_id"):
        raise Refused(f"read the policy: Mezmo sent policy {safe(policy.get('policy_id'))}, not {safe(listed.get('policy_id'))}")
    missing = unread(policy)
    if missing:
        raise Refused(f"Mezmo's reply shows no {' or '.join(missing)} for policy {safe(listed.get('policy_id'))}, so a"
                      " write would replace what the policy holds unseen; the run stops rather than guess")
    return policy


def plan(path: str, http: Http, picked: list, drops: list, no_channel: bool, publish: bool = False) -> Plan:
    data = read_file(path)
    agents = server_list(assignable_agent, http.listed("/agent", "read agents"))
    policies = server_list(server_policy, http.listed("/policy", "read policies"))
    agent = find_agent(agents, data["agent"])
    policy = next((item for item in map(as_dict, policies) if agent.get("policy_id") and item.get("policy_id") == agent.get("policy_id")), None)
    if agent.get("policy_id") and policy is None:
        raise Refused(f"agent {safe(agent.get('name'))} has policy {safe(agent.get('policy_id'))}, which this key cannot read")
    if policy is not None and unread(policy):
        policy = whole_policy(http, policy)
    lines: list = []
    refusals: list = []
    default = merged_default((policy or {}).get("default_action"), data["default_action"])
    # A fresh agent's token names the agent, so it matches no other agent or environment.
    revision = str(policy.get("revision_id") or "none") if policy else f"none:{agent.get('agent_id')}"
    target = f"target   {safe(agent.get('name'))} ({safe(agent.get('agent_id'))})"
    name = ""
    reuse = None
    shared: list = []
    if policy:
        lines.append(f"{target} policy {safe(policy.get('name'))} ({safe(policy.get('policy_id'))}) revision {safe(revision)}")
        others = [item for item in map(as_dict, agents)
                  if item.get("policy_id") == policy.get("policy_id") and item.get("agent_id") != agent.get("agent_id")
                  and item.get("status", "active") == "active"]
        if others:
            lines.append(f"  shared   this policy also governs: {', '.join(safe(item.get('name')) for item in others)}")
        shared = sorted(str(item.get("agent_id")) for item in others)
        held = draft_id_of(policy)
        if held:
            refusals.append(f"draft {safe(held)} is already open on this policy; finish or delete it in Mezmo, then run this again")
    elif publish and identity_problem(agent):
        # The assign could not succeed: refused before the create, so no policy is left unassigned.
        lines.append(f"{target} no policy yet")
        refusals.append(identity_problem(agent))
    elif publish:
        name = f"{stem_of(path)} apply {secrets.token_hex(4)}"
        lines.append(f"{target} no policy yet: apply creates policy \"{name}\" and assigns it {MARK}")
    else:
        lines.append(f"{target} no policy yet")
        refusals.append(f"agent {safe(agent.get('name'))} has no policy, and policy apply never creates or assigns"
                        " one: an admin assigns one in Mezmo, then run this again to draft on it")
    # Rules the policy has and the file does not: keep, or list as a conflict.
    wanted = {}
    for rule in data["rules"]:
        wanted.setdefault(canonical(rule), []).append(rule)
    final: list = []
    kept: list = []
    # Stored rules --drop leaves for each definition: a dropped twin is a plain drop while the others still
    # carry every copy the file holds.
    copies = Counter(map(canonical, data["rules"]))
    carriers = Counter(canonical(rule["definition"]) for rule in map(as_dict, (policy or {}).get("rules") or [])
                       if isinstance(rule.get("definition"), dict) and rule.get("rule_id") not in drops)
    for existing in map(as_dict, (policy or {}).get("rules") or []):
        rule_id = existing.get("rule_id")
        if "definition" not in existing or not isinstance(existing.get("definition"), dict):
            if rule_id not in drops:
                refusals.append(f"rule_id {safe(rule_id)} has no definition, so it can be neither shown nor kept: --drop {safe(rule_id)}")
            continue
        definition = existing["definition"]
        if rule_id in drops and carriers[canonical(definition)] < copies[canonical(definition)]:
            # Kept as the file's and dropped at once: either reading writes what the person did not ask for.
            refusals.append(f"rule_id {safe(rule_id)} is both in the file and in --drop: take it out of one")
            continue
        if rule_id in drops:
            lines.append(f"  drop     {rule_text(definition)} (rule_id {safe(rule_id)})")
            continue
        twins = wanted.get(canonical(definition))
        if twins:
            twins.pop()
            lines.append(f"  same     {rule_text(definition)} (rule_id {safe(rule_id)})")
            final.append((rule_id, definition))
            continue
        if changes_a_decision(definition, data["rules"], default["recourse"]):
            found = outcomes(definition, data["rules"], default["recourse"])
            refusals.append(f"conflict rule_id {safe(rule_id)}: {rule_text(definition)} gives {safe(definition.get('recourse'))}"
                            f" where this file gives {' or '.join(map(safe, sorted(found, key=str)))}: add it to the file,"
                            f" or --drop {safe(rule_id)}")
            lines.append(f"  conflict {rule_text(definition)} (rule_id {safe(rule_id)})")
        else:
            lines.append(f"  keep     {rule_text(definition)} (rule_id {safe(rule_id)})")
        kept.append((rule_id, definition))
    unknown_drops = sorted(set(drops) - {as_dict(rule).get("rule_id") for rule in (policy or {}).get("rules") or []})
    for rule_id in unknown_drops:
        # A rerun after the drop landed finds no such rule: a note, not a refusal.
        lines.append(f"  note     --drop {safe(rule_id)} names no rule of this policy")
    for twins in wanted.values():
        for rule in twins:
            lines.append(f"  add      {rule_text(rule)}")
    # Kept first, then the file's rules in its order; one the policy already has keeps its rule_id.
    # Twins, stored rules with one definition, each keep their own: a map by definition alone kept one id.
    ids: dict = {}
    for rule_id, definition in final:
        ids.setdefault(canonical(definition), []).append(rule_id)
    rules = [{**definition, "rule_id": rule_id} for rule_id, definition in kept]
    for rule in data["rules"]:
        twins = ids.get(canonical(rule))
        rule_id = twins.pop(0) if twins else None
        rules.append({**rule, "rule_id": rule_id} if rule_id else dict(rule))
    stored = as_dict((policy or {}).get("default_action"))
    # Code and message by field name only: a message can hold what should not reach a terminal or a log.
    moved = [label for field, label in (("code", "code"), ("error_message", "message"))
             if (stored.get(field) or None) != (default.get(field) or None)]
    lines.append(f"  default  {safe(default['recourse'])}" + (f" (was {safe(stored.get('recourse'))})" if policy else "")
                 + (f"; {' and '.join(moved)} " + ("changed" if policy else "set") if moved else ""))
    if len(rules) > RULES_MAX:
        refusals.append(f"{len(rules)} rules, over Mezmo's {RULES_MAX} for a policy: drop some or merge them")
    lines.append(f"  budget   {len(rules)} of {RULES_MAX} rules")
    approval = default["recourse"] == "approval_required" or any(rule.get("recourse") == "approval_required" for rule in rules)
    available = server_list(server_channel, http.listed("/hitl/channel", "read approval channels"))
    channels = pick_channels(data, policy, available, picked, approval, no_channel, lines, refusals)
    want = {"rules": bare(rules), "default_action": default, "hitl_approval_channels": channels}
    if policy is None and publish:
        ours = re.compile(re.escape(stem_of(path)) + r" apply [0-9a-f]{8}")
        # Every field the create sets, and approver_role_id it leaves unset: a lookalike someone edited is not ours.
        matches = [item for item in map(as_dict, policies) if ours.fullmatch(str(item.get("name", "")))
                   and not any(record.get("policy_id") == item.get("policy_id") for record in map(as_dict, agents))
                   and item.get("approver_role_id") is None
                   and not differences(item, {**want, "description": data.get("description")})]
        if len(matches) > 1:
            refusals.append(f"{len(matches)} policies from earlier runs match this file: "
                            f"{', '.join(safe(item.get('policy_id')) for item in matches)}; delete all but one in Mezmo")
        elif matches:
            reuse = matches[0]
            lines[0] = (f"{target} no policy yet: apply assigns policy \"{safe(reuse.get('name'))}\""
                        f" ({safe(reuse.get('policy_id'))}), an earlier run's {MARK}")
            held = draft_id_of(reuse)
            if held:
                # Its next revision is a draft no one reviewed: assigned, the agent would take it on accept.
                refusals.append(f"draft {safe(held)} is already open on policy {safe(reuse.get('policy_id'))}, an earlier"
                                " run's; finish or delete it in Mezmo, then run this again")
        if any(item.get("name") == name for item in map(as_dict, policies)):
            refusals.append(f"a policy is already named \"{name}\"; run again for another name")
    description = data.get("description", (policy or {}).get("description"))
    # A file without a description keeps the policy's; an empty one clears it.
    described = policy is not None and (description or None) != (policy.get("description") or None)
    if described:
        lines.append("  describe " + ("replaced from the file" if description else "cleared"))
    # The write would hold the same rules, default, channels and description: nothing to change.
    changes = policy is None or bool(differences(policy, {**want, "description": description}))
    if publish and policy is not None:
        lines.append(f"  publish  apply accepts the draft it writes {MARK}")
    digest = plan_digest(revision, data["digest"], agent, shared, rules, default, channels, description, drops,
                         str(reuse.get("policy_id")) if reuse else None, publish)
    return Plan(agent, policy, revision, digest, rules, default, channels, description, changes, lines, refusals, reuse,
                name)


def plan_digest(revision: str, file_digest: str, agent: dict, shared: list, rules: list, default: dict,
                channels: list, description: Optional[str], drops: list, reuse: Optional[str] = None,
                publish: bool = False) -> str:
    """The digest --expect-revision carries: of the whole plan a review saw and a write would send.

    The base revision, the file's bytes, the target agent, the other agents the policy governs, the rules with
    their rule_ids, the default action, the approval channels, the description, the drops, and for an agent
    with no policy the earlier run's policy it assigns, or none when it creates one: a flag or a server
    change that moves any of them makes another plan, which the token does not cover. A new policy's name
    is left out: each run draws a new one. A plan that publishes says so in its digest, so a token from a
    draft-only preview never publishes.
    """
    content = {"revision": revision, "file": file_digest, "agent": agent.get("agent_id"), "shared": shared, "rules": rules,
               "default_action": default, "hitl_approval_channels": channels, "description": description,
               "drops": sorted(set(drops))}
    if publish:
        content.update(reuse=reuse, publish=True)
    text = json.dumps(content, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


# --- the writes -------------------------------------------------------------------


def draft_id_of(policy: dict) -> str:
    draft = policy.get("draft")
    return str((as_dict(draft).get("draft_id") if isinstance(draft, dict) else draft) or "")


def checked(call: tuple, want: tuple, what: str) -> dict:
    """The body of a wanted answer. Any other is refused by status and code only: a server's text can quote a value."""
    status, body = call
    if status not in want:
        raise Refused(checked_text(status, body, what))
    return as_dict(body)


def settled(status: int, want: tuple) -> bool:
    """A write's reply that says what happened: the wanted status or a 4xx refusal. Any other, such as a gateway's
    502, may come after the write landed, so it goes through the same read-back as no answer at all."""
    return status in want or 400 <= status < 500


def sent(http: Http, what: str, method: str, path: str, body: Any = None) -> tuple:
    """(status, body, error) of one write: no answer or a cut-off one gives status 0 and the error."""
    try:
        status, reply = http.call(what, method, path, body)
    except Refused as error:
        return 0, {}, error
    return status, reply, None


def unknown_text(status: int, body: Any, error: Optional[Refused], what: str) -> str:
    return str(error) if error else checked_text(status, body, what)


def checked_text(status: int, body: Any, what: str) -> str:
    """A failed call by status and code only; a code that is not a plain name is left out."""
    code = as_dict(body).get("code")
    return f"{what}: HTTP {status}{' ' + safe(code) if isinstance(code, str) and code.isidentifier() else ''}"


def bound_to(agent: dict, field: str) -> bool:
    return isinstance(agent.get(field), str) and bool(agent.get(field))


def identity_problem(agent: dict) -> str:
    """Why an agent PUT cannot be built for AGENT, or "". Mezmo binds an agent to exactly one user or service
    account (ai-governance-service schema/agent.js): its PUT takes service_account_id as optional and refuses
    one for a user-bound agent (lib/agent/update.js:64-70). A record that shows neither, or both, leaves the
    PUT unknown, so apply stops before it creates a policy it could not assign."""
    user, account = bound_to(agent, "user_id"), bound_to(agent, "service_account_id")
    if user != account:
        return ""
    shows = "both a user_id and a service_account_id" if user else "neither a user_id nor a service_account_id"
    return (f"agent {safe(agent.get('name'))} ({safe(agent.get('agent_id'))}) shows {shows}, so apply cannot assign"
            f" it a policy. Check the agent{IN_MEZMO}")


def own_agent(plan_: Plan, body: dict) -> dict:
    """The agent a read sent back, checked, and the plan's own: a PUT built from another would replace it."""
    agent = assignable_agent("data", body.get("data"))
    if agent.get("agent_id") != plan_.agent.get("agent_id"):
        raise Refused("Mezmo's reply has an unusable data.agent_id, not the plan's agent; the run stops rather than guess")
    return agent


def assign(http: Http, plan_: Plan, policy_id: str, show: str = "policy show") -> None:
    """Assign the new policy to the agent: read it again, PUT name and service account with the policy, read back.

    Mezmo's PUT takes no condition, so the read just before it is the only guard: a policy an admin assigns
    between that read and the PUT is replaced unseen, and the read-back catches only one assigned after the PUT
    (SECURITY.md). Closing that gap needs Mezmo to refuse the PUT when the agent's policy_id has changed."""
    path = f"/agent/{quote(str(plan_.agent.get('agent_id')), safe='')}"
    # The policy exists before the assign starts, created by this run or an earlier one: a stop before the
    # PUT changed no agent, and names that policy rather than say nothing was written.
    left = f"the agent was not changed, and policy {safe(policy_id)} stays unassigned. Run {show}"
    try:
        agent = own_agent(plan_, checked(http.call("read the agent", "GET", path), (200,), "read the agent"))
    except Refused as error:
        raise Refused(f"{error}; {left}") from error
    if agent.get("policy_id") == policy_id:
        return
    if agent.get("policy_id"):
        raise Refused(f"agent {safe(agent.get('name'))} was assigned a policy since the plan ({safe(agent.get('policy_id'))});"
                      f" policy {safe(policy_id)} stays unassigned. Run the plan again")
    fields = ("name", "description", "version", "runtime_name", "endpoint_url", "healthcheck_url", "documentation_url")
    # Mezmo's PUT keeps a field its body leaves out, so one the read omits stays as it is. The body carries
    # every field the read gave, the name the PUT requires among them, and the read-back proves each kept.
    if not isinstance(agent.get("name"), str) or not agent.get("name"):
        raise Refused(f"Mezmo's agent read has no data.name, which the assign must send; {left}")
    problem = identity_problem(agent)
    if problem:
        raise Refused(f"{problem}; {left}")
    body = {key: agent[key] for key in fields if agent.get(key) is not None}
    if bound_to(agent, "service_account_id"):
        # A service-account agent keeps its account; a user-bound one sends none, which Mezmo would refuse.
        body["service_account_id"] = agent["service_account_id"]
    body["policy_id"] = policy_id
    rerun = (f"policy {safe(policy_id)} exists unassigned: preview again, with a key that may update agents if this"
             " one may not, and the plan it prints assigns that policy")
    status, reply, lost = sent(http, "assign the policy", "PUT", path, body)
    failed = unknown_text(status, reply, lost, "assign the policy")
    if status != 200 and settled(status, (200,)):
        raise Refused(f"{failed}; {rerun}")
    # A 200, a 5xx or no answer: only the read-back says where the agent stands.
    try:
        agent = own_agent(plan_, checked(http.call("read the agent back", "GET", path), (200,), "read the agent back"))
    except Refused as error:
        if status == 200:
            raise
        raise Refused(f"{failed}; its result is unknown and the agent could not be read back ({error})."
                      f" Run {show}") from error
    if status != 200 and agent.get("policy_id") is None:
        raise Refused(f"{failed}; the agent reads back no policy, so {rerun}")
    if agent.get("policy_id") != policy_id:
        raise Refused(f"agent {safe(agent.get('name'))} reads back policy {safe(agent.get('policy_id'))}, not {safe(policy_id)};"
                      f" run {show}")
    changed = [key for key in body if key != "policy_id" and agent.get(key) != body[key]]
    if changed:
        raise Refused(f"agent {safe(agent.get('name'))} has policy {safe(policy_id)} but reads back a changed"
                      f" {', '.join(changed)}; run {show}")


def create_and_assign(http: Http, plan_: Plan, show: str = "policy show") -> str:
    if plan_.reuse:
        policy_id = str(plan_.reuse.get("policy_id"))
    else:
        body = {"name": plan_.name, "default_action": plan_.default, "hitl_approval_channels": plan_.channels,
                "rules": bare(plan_.rules)}
        if plan_.description:
            body["description"] = plan_.description
        try:
            created = checked(http.call("create the policy", "POST", "/policy", body), (201,), "create the policy")
        except Refused as error:
            raise Refused(f"{error}; preview again: the plan finds a policy it created by its content") from error
        data = as_dict(created.get("data"))
        if data.get("policy_id") is None:
            raise Refused("Mezmo created the policy but sent no policy_id; preview again: the plan finds it by its content")
        policy_id = shaped("data.policy_id", data.get("policy_id"), str, True)
        if unproven(data, reviewed(body)):
            confirm_created(http, policy_id, reviewed(body), show)
    assign(http, plan_, policy_id, show)
    return policy_id


def reviewed(content: dict) -> dict:
    """What a policy, draft or revision must hold after a write of CONTENT: its rules, default, name, description
    and, when the write sends them, approval channels."""
    want = {"rules": bare(content["rules"]), "default_action": content["default_action"],
            "description": content.get("description"), "name": content.get("name")}
    if "hitl_approval_channels" in content:
        want["hitl_approval_channels"] = content["hitl_approval_channels"]
    return want


def policy_of(root: str) -> str:
    """The policy id a /policy/<id> path names."""
    return unquote(root.rsplit("/", 1)[-1])


def same_resource(what: str, record: dict, field: str, wanted: str, path: str) -> None:
    """Refused unless RECORD names WANTED in FIELD: a read-back of another resource, or one that does not say
    which it is, proves nothing of the one asked for."""
    if record.get(field) != wanted:
        shown = f"no {field}" if record.get(field) is None else f"{field} {safe(record.get(field))}"
        raise Refused(f"{what}: Mezmo's reply for {path} shows {shown}, not {safe(wanted)}")


def confirm_created(http: Http, policy_id: str, want: dict, show: str = "policy show") -> None:
    """After a create's 201 whose reply does not show WANT: Refused unless a read-back of the policy holds it.
    A 201 with a policy id proves only that a policy exists; assigned with channels the plan never reviewed, it
    would send held calls' arguments there. Refused leaves it unassigned."""
    path = f"/policy/{quote(policy_id, safe='')}"
    left = f"policy {safe(policy_id)} stays unassigned. Run {show}, delete that policy in Mezmo, then preview again"
    try:
        policy = server_policy("data", checked(http.call("read the new policy back", "GET", path), (200,),
                                               "read the new policy back").get("data"))
        same_resource("read the new policy back", policy, "policy_id", policy_id, path)
    except Refused as error:
        raise Refused(f"Mezmo created the policy, but its reply does not show the reviewed content and {error};"
                      f" {left}") from error
    found = differences(policy, want)
    if found:
        raise Refused(f"Mezmo created the policy, but its {', '.join(found)} differ from this plan; {left}")


def settle_accept(http: Http, parent: str, root: str, draft_id: str, content: dict, show: str = "policy show") -> str:
    """After an accept with no answer, or one that is no 200 and no 4xx: certify it only when Mezmo holds the whole
    content the draft write sent, on the parent revision the writer read.

    The accepted revision's id is the draft's, so read that revision: rules, default, description, name and
    parent. A revision keeps no approval channels, so read the policy too, while it is still at that revision;
    a content with no channels, as policy apply without --rules writes, compares none.
    """
    try:
        status, body = http.call("look up the revision", "GET", f"{root}/revision/{quote(draft_id, safe='')}")
    except Refused as error:
        status, body, lost = 0, {}, error
    else:
        lost = None
    if status == 404:
        raise Refused(f"accept the draft: its result is unknown; draft {safe(draft_id)} is left open. Run {show}, then"
                      " accept or delete it in Mezmo")
    if status != 200:
        # No answer or another error is no proof either way: the accept may have landed.
        raise Refused(f"accept the draft: its result is unknown, and {unknown_text(status, body, lost, 'look up the revision')};"
                      f" draft {safe(draft_id)} may be open or published. Run {show}")
    revision = server_content("data", checked((status, body), (200,), "look up the revision").get("data"))
    looked = f"{root}/revision/{quote(draft_id, safe='')}"
    try:
        same_resource("look up the revision", revision, "revision_id", draft_id, looked)
        same_resource("look up the revision", revision, "policy_id", policy_of(root), looked)
    except Refused as error:
        raise Refused(f"accept the draft: its result is unknown, and {error}; draft {safe(draft_id)} may be open or"
                      f" published. Run {show}") from error
    shaped("data.parent_revision_id", revision.get("parent_revision_id"), str)
    if "parent_revision_id" not in revision:
        # Absent is no parent shown: read as none it would match a policy never published.
        raise Refused(f"accept the draft: revision {safe(draft_id)} shows no parent revision, so its result is"
                      f" unknown; draft {safe(draft_id)} may be open or published. Run {show}")
    if str(revision.get("parent_revision_id") or "none") != parent:
        raise Refused(f"revision {safe(draft_id)} is published on another parent than the plan's {safe(parent)};"
                      f" someone else published it. Run {show}")
    channels = reviewed(content)
    want = {key: value for key, value in channels.items() if key != "hitl_approval_channels"}
    unread = f"revision {safe(draft_id)} is published, but its approval channels could not be checked"
    try:
        status, body = http.call("read the policy", "GET", root)
    except Refused as error:
        raise Refused(f"{unread} ({error}). Run {show}") from error
    if status != 200:
        raise Refused(f"{unread} ({checked_text(status, body, 'read the policy')}). Run {show}")
    policy = server_policy("data", checked((status, body), (200,), "read the policy").get("data"))
    try:
        same_resource("read the policy", policy, "policy_id", policy_of(root), root)
    except Refused as error:
        raise Refused(f"{unread} ({error}). Run {show}") from error
    if policy.get("revision_id") != draft_id:
        raise Refused(f"{unread}: the policy is at revision {safe(policy.get('revision_id'))} by now. Run {show}")
    found = differences(revision, want) or differences(policy, channels)
    if found:
        raise Refused(f"revision {safe(draft_id)} is published but its {', '.join(found)} differ from this plan, so"
                      f" the policy does not hold what was reviewed. Run {show}, then preview and apply again")
    return f"accepted (checked revision {safe(draft_id)})"


def confirm_draft(http: Http, root: str, draft_id: str, content: dict, body: Any) -> None:
    """After a draft write's 200: Refused unless the draft holds CONTENT, its rules, default, name, description
    and, when it sends them, approval channels. A 200 alone proves nothing: a gateway can answer it without
    forwarding the write, and the draft then still holds the content it opened with. The reply's draft shows it,
    or a read-back of the draft does; a read-back that fails is no proof either."""
    want = reviewed(content)
    shown = as_dict(as_dict(body).get("data"))
    if shown.get("draft_id") == draft_id and not unproven(shown, want):
        return
    path = f"{root}/draft/{quote(draft_id, safe='')}"
    try:
        draft = server_content("data", checked(http.call("read the draft back", "GET", path), (200,),
                                               "read the draft back").get("data"))
    except Refused as error:
        raise Refused(f"write the draft: its reply shows no draft and {error}, so the draft is left unpublished") from error
    found = ["draft_id"] if draft.get("draft_id") != draft_id else differences(draft, want)
    if found:
        raise Refused(f"write the draft: draft {safe(draft_id)} does not hold the reviewed {', '.join(found)},"
                      " so it is left unpublished")


def published(body: Any, draft_id: str, content: dict, policy_id: str) -> bool:
    """Whether an accept's 200 shows the policy at the draft's revision, holding CONTENT: Mezmo gives the accepted
    revision the draft's id, but the id alone does not show the channels or rules it kept. Any other body, such as
    a gateway's or one with other content, proves nothing, and settle_accept reads the revision and the policy."""
    data = as_dict(as_dict(body).get("data"))
    return (data.get("revision_id") == draft_id and data.get("policy_id") == policy_id
            and not unproven(data, reviewed(content)))


def standing(http: Http, parent: str, root: str, draft_id: str, show: str = "policy show") -> str:
    """After a failed draft write and its delete, what a read-back of the policy proves: whether the draft is
    gone, and whether the published policy is still at the revision the writer read. No read, no claim."""
    try:
        policy = server_policy("data", checked(http.call("read the policy back", "GET", root), (200,),
                                               "read the policy back").get("data"))
        same_resource("read the policy back", policy, "policy_id", policy_of(root), root)
    except Refused as error:
        return f"the policy could not be read back ({error}), so draft {safe(draft_id)} may be open. Run {show}"
    if "draft" not in policy or "revision_id" not in policy:
        # Mezmo sends both, null when none: a read-back without one shows neither the delete nor the revision.
        return f"the policy read back shows no draft or revision field, so draft {safe(draft_id)} may be open. Run {show}"
    done = (f"draft {safe(draft_id)} is still open; delete it in Mezmo" if draft_id_of(policy) == draft_id
            else "deleted the draft")
    revision = str(policy.get("revision_id") or "none")
    if revision == parent:
        return f"{done}. The published policy is unchanged"
    return f"{done}. The policy is at revision {safe(revision)} now, not {safe(parent)}; run {show}"


def through_draft(http: Http, plan_: Plan, show: str = "policy show", publish: bool = False) -> str:
    policy = plan_.policy or {}
    root = f"/policy/{quote(str(policy.get('policy_id')), safe='')}"
    held = draft_id_of(policy)
    if held:
        raise Refused(f"draft {safe(held)} is already open on this policy; finish or delete it in Mezmo, then run this again")
    status, body, lost = sent(http, "open a draft", "POST", f"{root}/draft", {})
    if not settled(status, (200, 201)):
        # A draft may be open now: the next run stops on it, and policy show names it.
        raise Refused(f"{unknown_text(status, body, lost, 'open a draft')}; its result is unknown, so a draft may be"
                      f" open. Run {show}, and delete an open draft in Mezmo before you run this again")
    if status == 200:
        raise Refused(f"Mezmo handed back draft {safe(as_dict(as_dict(body).get('data')).get('draft_id'))}, which was already open;"
                      " finish or delete it in Mezmo, then run this again")
    draft = as_dict(checked((status, body), (201,), "open a draft").get("data"))
    if draft.get("draft_id") is None or draft.get("draft_id") == "":
        raise Refused("Mezmo opened a draft but sent no draft_id; finish or delete it in Mezmo")
    try:
        draft_id = shaped("data.draft_id", draft.get("draft_id"), str, True)
    except Refused as error:
        raise Refused(f"{error}; finish or delete the open draft in Mezmo") from error
    path = f"{root}/draft/{quote(draft_id, safe='')}"

    def undo(error: Refused) -> Refused:
        # Any reply to the delete, even none, is checked by a read-back: it alone says the draft and the policy now.
        sent(http, "delete the draft", "DELETE", path)
        return Refused(f"{error}; {standing(http, plan_.revision, root, draft_id, show)}")

    # Until the draft holds the plan, any stop, an unexpected one too, deletes it: left open, it blocks every
    # later apply.
    try:
        for field in ("base_revision_id", "name"):
            shaped(f"data.{field}", draft.get(field), str)
        if "base_revision_id" not in draft:
            # Absent is no base shown: read as none it would match a policy never published.
            raise Refused("Mezmo opened a draft but its reply shows no base_revision_id, so the draft may not be on"
                          f" the plan's revision {safe(plan_.revision)}")
        if str(draft.get("base_revision_id") or "none") != plan_.revision:
            raise Refused(f"someone published revision {safe(draft.get('base_revision_id'))} since the plan read {safe(plan_.revision)}")
        # The write replaces each field below with what the plan built from its read: a draft that opens on the
        # same revision holding another value, or a read or draft that shows none, would lose it unseen. Mezmo
        # clears a description the write leaves out, so a description the read omitted counts too.
        drifted = [field for field in HELD if field in unread(policy) or field in unread(draft)
                   or held_value(field, policy[field]) != held_value(field, draft[field])]
        if rule_keys(draft.get("rules")) is None or rule_keys(draft.get("rules")) != rule_keys(policy.get("rules")):
            drifted.append("rules")
        if (draft.get("description") or None) != (policy.get("description") or None):
            drifted.append("description")
        if drifted:
            raise Refused(f"draft {path} opened with {' and '.join(drifted)} other than the plan read, so the write"
                          " would replace them unseen; nothing was written. Preview again")
        if not (draft.get("name") or policy.get("name")):
            # The write sends a name: one neither read shows is unknown, and a null would clear it.
            raise Refused("the draft and the policy read each shows no name, so the write would replace it unseen."
                          " Preview again")
        content = {"name": draft.get("name") or policy.get("name"), "default_action": plan_.default, "rules": plan_.rules,
                   "hitl_approval_channels": plan_.channels}
        if plan_.description:
            content["description"] = plan_.description
        written = checked(http.call("write the draft", "PUT", path, content), (200,), "write the draft")
        confirm_draft(http, root, draft_id, content, written)
    except Exception as error:
        raise undo(error if isinstance(error, Refused) else unexpected("write the draft", error)) from error
    except BaseException:
        # Ctrl-C before the draft holds the plan: delete it too, then let the interrupt end the run.
        drop_draft(http, path)
        raise
    if not publish:
        # The run stops here: publishing the draft is a person's step in Mezmo, never the agent's (LOG-25744).
        return (f"draft {safe(draft_id)} holds the plan, unpublished: accept it in Mezmo to publish it, signed in as"
                " the person whose key ran this: only they can accept it")
    status, body, _ = sent(http, "accept the draft", "PATCH", root, {"draft_id": draft_id})
    if not settled(status, (200,)) or (status == 200 and not published(body, draft_id, content, policy_of(root))):
        try:
            return f"{settle_accept(http, plan_.revision, root, draft_id, content, show)} {MARK}"
        except Refused:
            raise
        except Exception as error:
            # The accept may have landed: no delete, the draft stays for a person, as after no answer.
            raise Refused(f"{unexpected('accept the draft', error)}; its result is unknown, and draft {safe(draft_id)}"
                          f" may be open or published. Run {show}") from error
    try:
        checked((status, body), (200,), "accept the draft")
    except Refused as error:
        raise undo(error) from error
    return f"accepted {MARK}"


def drop_draft(http: Http, path: str) -> None:
    """Delete the draft at PATH as a run stops on Ctrl-C. A failed delete leaves it open, and the next run stops on it,
    naming it; the interrupt, not this, is what the caller raises."""
    try:
        sent(http, "delete the draft", "DELETE", path)
    except Exception:  # noqa: BLE001, S110 - the interrupt goes on whatever the delete did
        pass


def unexpected(what: str, error: Exception) -> Refused:
    """A stop for an exception no check named, by its type only: its text can quote a server's reply."""
    return Refused(f"{what}: stopped on a reply of a shape no check expected ({type(error).__name__})")


def apply(base: str, path: str, http: Http, yes: bool, expect: Optional[str], picked: list, drops: list, no_channel: bool,
          out: Callable[[str], None], show: str = "policy show", local: Callable[[str], None] = lambda need: None,
          publish: bool = False) -> int:
    """Print the plan; with --yes and the plan's revision, write it. 0 when done or nothing to do, else 1.
    SHOW is the policy show command each stop names: the one for the --url the run used. LOCAL gets the need
    of a stop the person fixes here, not in Mezmo: the file, a flag or a new preview. PUBLISH, which only
    MEZMO_EXPERIMENTAL=admin-policy-apply sets, also creates, assigns and accepts."""
    found = plan(path, http, picked, drops, no_channel, publish)
    for line in found.lines:
        out(line)
    for refusal in found.refusals:
        out(f"FAIL  policy apply: {refusal}")
    if found.refusals:
        out("Nothing changed.")
        if not any(IN_MEZMO in refusal for refusal in found.refusals):
            local(LOCAL_REFUSAL)
        return 1
    if not yes:
        if not found.changes:
            out("ok    policy apply: the policy already holds this file, nothing to change")
            return 0
        flags = "".join(f" --drop {shlex.quote(rule_id)}" for rule_id in drops)
        flags += "".join(f" --channel {shlex.quote(wanted)}" for wanted in picked)
        flags += " --no-channel" if no_channel else ""
        # --url pins the environment the plan read: the shell's MEZMO_GOVERNANCE_URL may name another by then.
        command = (f"{LAUNCHER} policy apply --url {shlex.quote(base)} --rules {shlex.quote(str(Path(path).resolve()))} --yes"
                   f" --expect-revision {shlex.quote(found.revision + '@' + found.digest)}{flags}")
        if safe(command) != command:
            # The last mask would print a command for another file or another plan, or a control character would
            # reach the terminal: print none.
            out("FAIL  policy apply: the apply command is not shown: its URL, rules file path, revision or a flag"
                " value holds text shaped like a Mezmo key, or a control character, which no line shows;"
                " rename the file or change that value, then preview again")
            out("Nothing changed.")
            local(LOCAL_UNSHOWN)
            return 1
        out(f"Nothing changed. To apply this plan, run: {command}")
        return 0
    revision, _, digest = (expect or "").rpartition("@") if "@" in (expect or "") else (expect or "", "", "")
    if revision != found.revision:
        out(f"FAIL  policy apply: the policy is at revision {safe(found.revision)}, not {safe(revision)}; review the plan again")
        local(LOCAL_STALE)
        return 1
    if digest != found.digest:
        out("FAIL  policy apply: the plan differs from the one reviewed; preview again")
        local(LOCAL_STALE)
        return 1
    # Only after the token: --yes reports success only for the plan a person reviewed.
    if not found.changes:
        out("ok    policy apply: the policy already holds this file, nothing to change")
        return 0
    if found.policy is None:
        # Only a plan that publishes reaches here: without it, an agent with no policy is refused.
        policy_id = create_and_assign(http, found, show)
        out(f"ok    policy apply: policy {safe(policy_id)} assigned to {safe(found.agent.get('name'))} {MARK}")
        return 0
    result = through_draft(http, found, show, publish)
    out(f"ok    policy apply: {safe(found.policy.get('name'))} {result}")
    return 0
