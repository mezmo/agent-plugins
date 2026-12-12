#!/usr/bin/env python3
"""List what this machine could send to Mezmo, and propose Mezmo pipeline sources for it. Changes nothing.

Setup's scan runs it: `mezmo_setup.py scan` in the Claude Code plugin, `mezmo_setup.py --scan` in Codex's.
Each probe is fixed, read-only and bounded by a timeout. The only commands are ALLOWED_COMMANDS; every
other probe reads a file or checks that a folder exists. The scan reports names, paths and source types
only: never a file's contents, a value, a credential or the environment. It never reads a credentials
file, and it never prints a command's error output.

A probe whose tool is missing reports "absent", one that runs out of time "timeout", and one that fails
"error" with its exit code: none of them is an answer, and none stops the scan.

This file is the same, byte for byte, in both plugins.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

PROBE_SECONDS = 5.0
# The read-only commands the scan may run, each exactly as written: nothing else is ever run.
ALLOWED_COMMANDS = frozenset({
    ("kubectl", "config", "current-context"),
    ("kubectl", "config", "get-contexts", "-o", "name"),
    ("kubectl", "get", "namespaces", "-o", "name", "--request-timeout=5s"),
    ("docker", "ps", "--format", "{{.Names}}"),
})
OUTPUT_LIMIT = 256 * 1024
FILE_LIMIT = 1024 * 1024
LIST_LIMIT = 100
# A context, namespace, container or profile name. Anything else a command prints is dropped, not shown.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,252}")
# A component type in a collector's config, such as otlp, filelog or tail.
TYPE = re.compile(r"[a-z][a-z0-9_]{0,63}")

# Collector configs at their packages' usual paths, relative to the file system root.
COLLECTORS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("otel-collector", "OpenTelemetry Collector", (
        "etc/otelcol/config.yaml", "etc/otelcol-contrib/config.yaml",
        "opt/homebrew/etc/otelcol/config.yaml", "usr/local/etc/otelcol/config.yaml",
    )),
    ("vector", "Vector", (
        "etc/vector/vector.yaml", "etc/vector/vector.yml", "etc/vector/vector.toml", "etc/vector/vector.json",
        "opt/homebrew/etc/vector/vector.yaml", "usr/local/etc/vector/vector.yaml",
    )),
    ("fluent-bit", "Fluent Bit", (
        "etc/fluent-bit/fluent-bit.conf", "etc/fluent-bit/fluent-bit.yaml", "etc/td-agent-bit/td-agent-bit.conf",
        "opt/homebrew/etc/fluent-bit/fluent-bit.conf", "usr/local/etc/fluent-bit/fluent-bit.conf",
    )),
)
SYSTEM_LOG_DIRS = ("var/log", "var/log/journal", "Library/Logs")
HOME_LOG_DIRS = ("Library/Logs",)

# What each finding could feed, as a Mezmo pipeline source type: the `type` of a node of kind "source" in
# the Mezmo MCP's get_node_catalog. A proposal only; the scan creates nothing.
SOURCE_KINDS: Tuple[Tuple[str, str, str], ...] = (
    ("kubernetes", "mezmo-agent", "run the Mezmo Agent in the cluster to send its pod logs"),
    ("docker", "fluent", "Docker's fluentd log driver sends container logs to a Fluent source"),
    ("aws", "kinesis-firehose", "stream CloudWatch logs to Mezmo through Kinesis Firehose"),
    ("aws", "s3", "read the logs AWS writes to S3, announced on an SQS queue"),
    ("gcloud", "http", "push Cloud Logging through a Pub/Sub push subscription to an HTTP source"),
    ("azure", "azure-event-hub", "stream Azure Monitor logs through an Event Hub"),
    ("otel-collector", "open-telemetry", "add an OTLP/HTTP exporter to the collector"),
    ("vector", "http", "add an HTTP sink to Vector"),
    ("fluent-bit", "fluent", "point a Fluent Bit output at a Fluent source"),
    ("log-dirs", "mezmo-agent", "the Mezmo Agent tails local log files"),
)

Runner = Callable[[Sequence[str]], Tuple[str, List[str], Optional[str]]]


# --- commands ------------------------------------------------------------------------------------

def make_runner(path: Optional[str], timeout: float = PROBE_SECONDS) -> Runner:
    """Runs one allowed command: (status, output lines, detail). Status is found, absent, timeout or error."""

    def run(argv: Sequence[str]) -> Tuple[str, List[str], Optional[str]]:
        if tuple(argv) not in ALLOWED_COMMANDS:
            raise ValueError(f"not an allowed scan command: {argv[0]}")
        program = shutil.which(argv[0], path=path)
        if program is None:
            return "absent", [], f"{argv[0]} is not on PATH"
        env = dict(os.environ)
        if path is not None:
            env["PATH"] = path
        try:
            # Its own process group, so a timeout ends whatever it started too; no stdin, so it can never ask.
            child = subprocess.Popen([program, *argv[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env=env, start_new_session=os.name == "posix")
        except OSError:
            return "error", [], f"{argv[0]} could not start"
        try:
            out, _ = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _end(child)
            return "timeout", [], f"{argv[0]} gave no answer in {timeout:g} s"
        if child.returncode != 0:
            return "error", [], f"{argv[0]} exited {child.returncode}"
        text = out[:OUTPUT_LIMIT].decode("utf-8", "replace")
        return "found", [line.strip() for line in text.splitlines() if line.strip()], None

    return run


def _end(child: "subprocess.Popen[bytes]") -> None:
    try:
        if os.name == "posix":
            os.killpg(child.pid, signal.SIGKILL)
        else:
            child.kill()
    except OSError:
        pass
    try:
        child.communicate(timeout=1)
    except (subprocess.TimeoutExpired, OSError):
        pass


def names(lines: Sequence[str], prefix: str = "") -> List[str]:
    found = []
    for line in lines:
        if prefix and line.startswith(prefix):
            line = line[len(prefix):]
        if NAME.fullmatch(line) and line not in found:
            found.append(line)
    return found


# --- probes --------------------------------------------------------------------------------------

def probe_kubernetes(run: Runner) -> Dict[str, Any]:
    status, lines, detail = run(("kubectl", "config", "get-contexts", "-o", "name"))
    if status != "found":
        return {"status": status, "detail": detail}
    contexts = names(lines)
    # Exits 1 when no context is current: that is an answer, not a failure.
    current_status, current, _ = run(("kubectl", "config", "current-context"))
    context = (names(current) or [None])[0] if current_status == "found" else None
    result: Dict[str, Any] = {"status": "found" if contexts else "none", "current_context": context,
                              "contexts": contexts[:LIST_LIMIT], "context_count": len(contexts)}
    if context is None:
        result.update(namespaces_status="skipped", namespaces=[], detail=None if contexts else "no contexts")
        return result
    ns_status, ns_lines, ns_detail = run(("kubectl", "get", "namespaces", "-o", "name", "--request-timeout=5s"))
    namespaces = names(ns_lines, "namespace/")
    result.update(namespaces_status=ns_status, namespaces=namespaces[:LIST_LIMIT], namespace_count=len(namespaces),
                  detail=ns_detail)
    return result


def probe_docker(run: Runner) -> Dict[str, Any]:
    status, lines, detail = run(("docker", "ps", "--format", "{{.Names}}"))
    if status != "found":
        if status == "error":
            detail = f"{detail}: is the Docker daemon running?"
        return {"status": status, "detail": detail}
    containers = names(lines)
    return {"status": "found", "running": len(containers), "containers": containers[:LIST_LIMIT], "detail": None}


def read_text(path: Path) -> Optional[str]:
    """A config file's text, or None when it is missing; raises OSError when it can't be read."""
    if not path.is_file():
        return None
    with open(path, "rb") as handle:
        return handle.read(FILE_LIMIT).decode("utf-8", "replace")


def _tool_state(found: bool, present: bool) -> str:
    return "found" if found else "none" if present else "absent"


def probe_aws(home: Path, path: Optional[str], environ: Dict[str, str]) -> Dict[str, Any]:
    # Only the config file's section headers; never ~/.aws/credentials.
    config = Path(environ.get("AWS_CONFIG_FILE") or home / ".aws" / "config")
    try:
        text = read_text(config)
    except OSError:
        return {"status": "error", "profiles": [], "detail": f"{config} could not be read"}
    profiles = []
    for line in (text or "").splitlines():
        match = re.fullmatch(r"\s*\[\s*([^\]]+?)\s*\]\s*", line)
        if not match:
            continue
        header = match.group(1)
        # [default] and [profile <name>]; [sso-session ...] and [services ...] are not profiles.
        name = "default" if header == "default" else header[8:].strip() if header.startswith("profile ") else None
        if name and NAME.fullmatch(name) and name not in profiles:
            profiles.append(name)
    present = shutil.which("aws", path=path) is not None or text is not None
    return {"status": _tool_state(bool(profiles), present), "profiles": profiles[:LIST_LIMIT], "detail": None}


def probe_gcloud(home: Path, path: Optional[str], environ: Dict[str, str]) -> Dict[str, Any]:
    # gcloud names each configuration by its file, config_<name>: only the names are read.
    folder = Path(environ.get("CLOUDSDK_CONFIG") or home / ".config" / "gcloud") / "configurations"
    try:
        entries = sorted(entry.name for entry in folder.iterdir()) if folder.is_dir() else []
    except OSError:
        return {"status": "error", "profiles": [], "detail": f"{folder} could not be read"}
    profiles = [name[len("config_"):] for name in entries if name.startswith("config_")]
    profiles = [name for name in profiles if NAME.fullmatch(name)]
    present = shutil.which("gcloud", path=path) is not None or folder.is_dir()
    return {"status": _tool_state(bool(profiles), present), "profiles": profiles[:LIST_LIMIT], "detail": None}


def probe_azure(home: Path, path: Optional[str], environ: Dict[str, str]) -> Dict[str, Any]:
    # Azure keeps its subscriptions in one JSON file beside the account's details: only whether it exists.
    folder = Path(environ.get("AZURE_CONFIG_DIR") or home / ".azure")
    signed_in = (folder / "azureProfile.json").is_file()
    present = shutil.which("az", path=path) is not None or folder.is_dir()
    return {"status": _tool_state(signed_in, present), "profiles": [],
            "detail": "signed in; subscription names are not read" if signed_in else None}


def _blocks(text: str, top: str) -> List[Tuple[int, str]]:
    """The (indent, line) pairs inside a top-level YAML key, comments and blank lines left out."""
    inside, lines = False, []
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            inside = line.strip() == f"{top}:"
            continue
        if inside:
            lines.append((indent, line.strip()))
    return lines


def _kept(found: List[str]) -> List[str]:
    return sorted({name for name in found if TYPE.fullmatch(name)})


def otel_receivers(text: str) -> List[str]:
    """The receiver types an OpenTelemetry Collector config declares: otlp/app is an otlp receiver."""
    lines = _blocks(text, "receivers")
    child = min((indent for indent, _ in lines), default=0)
    found = []
    for indent, line in lines:
        match = re.match(r"([A-Za-z0-9_]+)(?:/[^:]*)?\s*:", line)
        if indent == child and match:
            found.append(match.group(1))
    return _kept(found)


def vector_sources(text: str, suffix: str) -> List[str]:
    """The source types a Vector config declares, in YAML, TOML or JSON; never a source's settings."""
    found: List[str] = []
    if suffix == ".json":
        try:
            sources = json.loads(text).get("sources")
        except (ValueError, AttributeError):
            return []
        if isinstance(sources, dict):
            found = [value["type"] for value in sources.values()
                     if isinstance(value, dict) and isinstance(value.get("type"), str)]
        return _kept(found)
    if suffix == ".toml":
        inside = False
        for line in text.splitlines():
            header = re.fullmatch(r"\s*\[([^\]]*)\]\s*(?:#.*)?", line)
            if header:
                inside = re.fullmatch(r"sources\.[^.]+", header.group(1).strip()) is not None
                continue
            match = re.fullmatch(r"\s*type\s*=\s*[\"']([^\"']*)[\"']\s*(?:#.*)?", line)
            if inside and match:
                found.append(match.group(1))
        return _kept(found)
    lines = _blocks(text, "sources")
    child = min((indent for indent, _ in lines), default=0)
    setting: Optional[int] = None
    for indent, line in lines:
        if indent == child:
            setting = None
            continue
        setting = indent if setting is None else setting
        match = re.fullmatch(r"type\s*:\s*[\"']?([^\"'\s]*)[\"']?", line)
        if indent == setting and match:
            found.append(match.group(1))
    return _kept(found)


def fluent_bit_inputs(text: str, suffix: str) -> List[str]:
    """The input plugins a Fluent Bit config declares: classic [INPUT] sections, or YAML pipeline inputs."""
    found: List[str] = []
    if suffix in (".yaml", ".yml"):
        inputs: Optional[int] = None
        item: Optional[int] = None
        for indent, line in _blocks(text, "pipeline"):
            if line == "inputs:":
                inputs, item = indent, None
                continue
            if inputs is None:
                continue
            if indent <= inputs:
                inputs = None
                continue
            if line.startswith("-"):
                item = indent if item is None else item
            first = re.fullmatch(r"-\s*name\s*:\s*[\"']?([^\"'\s]*)[\"']?", line)
            later = re.fullmatch(r"name\s*:\s*[\"']?([^\"'\s]*)[\"']?", line)
            if first and indent == item:
                found.append(first.group(1).lower())
            elif later and item is not None and indent == item + 2:
                found.append(later.group(1).lower())
        return _kept(found)
    section = ""
    for line in text.splitlines():
        header = re.fullmatch(r"\s*\[([A-Za-z_]+)\]\s*", line)
        if header:
            section = header.group(1).upper()
            continue
        match = re.fullmatch(r"\s*name\s+(\S+)\s*", line, re.IGNORECASE)
        if section == "INPUT" and match:
            found.append(match.group(1).lower())
    return _kept(found)


def probe_collectors(root: Path) -> List[Dict[str, Any]]:
    found = []
    for tool, label, paths in COLLECTORS:
        for relative in paths:
            path = root / relative
            shown = "/" + relative
            try:
                text = read_text(path)
            except OSError:
                found.append({"tool": tool, "label": label, "path": shown, "status": "error", "types": [],
                              "detail": "could not be read"})
                continue
            if text is None:
                continue
            suffix = path.suffix
            types = (otel_receivers(text) if tool == "otel-collector" else vector_sources(text, suffix)
                     if tool == "vector" else fluent_bit_inputs(text, suffix))
            found.append({"tool": tool, "label": label, "path": shown, "status": "found", "types": types,
                          "detail": None})
    return found


def probe_log_dirs(root: Path, home: Path) -> List[str]:
    found = ["/" + relative for relative in SYSTEM_LOG_DIRS if (root / relative).is_dir()]
    found += [str(home / relative) for relative in HOME_LOG_DIRS if (home / relative).is_dir()]
    return found


# --- the scan ------------------------------------------------------------------------------------

def scan(home: Optional[Path] = None, root: Path = Path("/"), path: Optional[str] = None,
         environ: Optional[Dict[str, str]] = None, run: Optional[Runner] = None) -> Dict[str, Any]:
    environ = dict(os.environ if environ is None else environ)
    home = home or Path.home()
    path = environ.get("PATH", os.defpath) if path is None else path
    run = run or make_runner(path)
    found = {
        "kubernetes": probe_kubernetes(run),
        "docker": probe_docker(run),
        "aws": probe_aws(home, path, environ),
        "gcloud": probe_gcloud(home, path, environ),
        "azure": probe_azure(home, path, environ),
        "collectors": probe_collectors(root),
        "log_dirs": probe_log_dirs(root, home),
    }
    return {"scan": found, "proposals": proposals(found), "changed": "nothing"}


def _present(found: Dict[str, Any]) -> Dict[str, str]:
    """Each finding a proposal can come from, with where it was found."""
    present: Dict[str, str] = {}
    kube = found["kubernetes"]
    if kube.get("current_context"):
        present["kubernetes"] = f"kubectl context {kube['current_context']}"
    if found["docker"].get("running"):
        present["docker"] = f"{found['docker']['running']} running Docker containers"
    for cloud, label in (("aws", "AWS"), ("gcloud", "gcloud"), ("azure", "Azure CLI")):
        if found[cloud]["status"] == "found":
            profiles = found[cloud]["profiles"]
            listed = _listed(profiles, len(profiles))
            present[cloud] = f"{label} profiles {listed}" if profiles else f"{label} signed in"
    for collector in found["collectors"]:
        if collector["status"] == "found" and collector["tool"] not in present:
            present[collector["tool"]] = f"{collector['label']} config {collector['path']}"
    if found["log_dirs"]:
        present["log-dirs"] = f"log folders {', '.join(found['log_dirs'])}"
    return present


def proposals(found: Dict[str, Any]) -> List[Dict[str, str]]:
    present = _present(found)
    return [{"source_type": kind, "from": finding, "evidence": present[finding], "how": how}
            for finding, kind, how in SOURCE_KINDS if finding in present]


def _line(label: str, probe: Dict[str, Any], body: str) -> str:
    if probe["status"] in ("absent", "timeout", "error"):
        return f"{label:<12}{probe['status']}: {probe.get('detail') or ''}".rstrip(": ")
    return f"{label:<12}{body}"


def _listed(items: Sequence[str], total: int) -> str:
    shown = ", ".join(items[:5])
    return shown + (f" and {total - 5} more" if total > 5 else "")


def summary(result: Dict[str, Any]) -> str:
    found = result["scan"]
    kube, docker = found["kubernetes"], found["docker"]
    if kube["status"] in ("found", "none"):
        body = f"{kube['context_count']} contexts"
        if kube.get("current_context"):
            body = f"context {kube['current_context']} ({body})"
            if kube["namespaces_status"] == "found":
                body += f"; namespaces {_listed(kube['namespaces'], kube['namespace_count'])}"
            else:
                body += f"; namespaces {kube['namespaces_status']}: {kube.get('detail') or ''}".rstrip(": ")
    else:
        body = ""
    lines = [
        "What this machine could send to Mezmo (read only; nothing was changed):",
        _line("Kubernetes", kube, body),
        _line("Docker", docker, f"{docker.get('running', 0)} running containers"
              + (f": {_listed(docker['containers'], docker['running'])}" if docker.get("running") else "")),
    ]
    for cloud, label in (("aws", "AWS"), ("gcloud", "gcloud"), ("azure", "Azure")):
        probe = found[cloud]
        text = (f"profiles {_listed(probe['profiles'], len(probe['profiles']))}" if probe["profiles"]
                else probe.get("detail") or ("installed, no profiles" if probe["status"] == "none" else "found"))
        lines.append(_line(label, probe, text))
    collectors = found["collectors"]
    if not collectors:
        lines.append(f"{'Collectors':<12}none at the usual paths")
    for collector in collectors:
        types = ", ".join(collector["types"]) or "no source types found"
        state = types if collector["status"] == "found" else collector["detail"]
        lines.append(f"{'Collectors':<12}{collector['label']} at {collector['path']}: {state}")
    lines.append(f"{'Log folders':<12}{', '.join(found['log_dirs']) or 'none found'}")
    if result["proposals"]:
        lines += ["", "Proposed Mezmo pipeline sources (none is created):"]
        lines += [f"  {item['source_type']:<17}{item['how']} ({item['evidence']})" for item in result["proposals"]]
    else:
        lines += ["", "No Mezmo pipeline source to propose from this machine."]
    return "\n".join(lines)


def report(as_json: bool, **kwargs: Any) -> int:
    result = scan(**kwargs)
    print(json.dumps(result, indent=2, sort_keys=True) if as_json else summary(result))
    return 0
