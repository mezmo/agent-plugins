#!/usr/bin/env python3
"""The Mezmo MCP entry `setup <agent>` writes for Cursor, Windsurf, Copilot, Droid, Goose and OpenCode.

Each entry's Authorization header names the environment variable MEZMO_MCP_TOKEN (for another environment, one
named for its MCP host: token_env), in the form its agent expands,
so no file holds the token; setup then says how to set the variable from the key store. Setup's entry is the one
whose header is exactly that reference: any other entry named mezmo is the person's own, and setup neither replaces
nor removes it. Antigravity CLI and Pi get none: Antigravity can read an MCP header from neither a file nor the
environment (sd:13272), and Pi has no MCP client. OpenCode's background service sees no shell variables, so its
header names the 0600 key file setup saved ({file:}), and with the token in another store it gets no entry.

Ported from build/sd-13270 (ruling #122007), where each row cites the agent's documentation.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "codex"))
import mezmo_settings  # noqa: E402
import mezmo_setup  # noqa: E402
from mezmo_settings import SettingsError, write_private  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import doctor  # noqa: E402

MCP_TOKEN_ENV = "MEZMO_MCP_TOKEN"
# The agents that get no MCP entry, and why, for setup's message and the READMEs.
NO_MCP = {
    "antigravity": "Antigravity CLI can read an MCP header from neither a file nor the environment",
    "pi": "Pi has no MCP client",
}


class McpAgent(NamedTuple):
    name: str  # as setup names it
    label: str
    config: Callable[[], Path]  # the config file setup edits
    servers: Tuple[str, ...]  # the keys down to the map of server names to entries
    url_key: str
    entry: dict  # the entry for an MCP URL, with "{url}" where the URL goes
    yaml: bool = False  # a YAML config: yaml_set edits its text in place

    @property
    def auth(self) -> str:
        return self.entry["headers"]["Authorization"]


def _devin() -> Path:
    # Windsurf (Devin Local) reads ~/.config/devin under the home folder, whatever XDG_CONFIG_HOME says; it
    # offers to copy an older ~/.codeium/windsurf/mcp_config.json there.
    return doctor.home() / ".config" / "devin"


def _goose() -> Path:
    # A configured root moves Goose's config, as the installer and the doctor read it (doctor.goose_root).
    root = doctor.goose_root()
    if root is not None:
        return root / "config"
    if os.name == "nt":
        return Path(os.environ.get("APPDATA", str(doctor.home()))) / "Block" / "goose" / "config"
    return doctor.env_dir("XDG_CONFIG_HOME", doctor.home() / ".config") / "goose"


MCP_AGENTS: Tuple[McpAgent, ...] = (
    # https://cursor.com/docs/context/mcp: headers resolve ${env:NAME}.
    McpAgent("cursor", "Cursor", lambda: doctor.cursor_dir() / "mcp.json", ("mcpServers",), "url",
             {"url": "{url}", "headers": {"Authorization": f"Token ${{env:{MCP_TOKEN_ENV}}}"}}),
    # https://docs.devin.ai/desktop/devin-local/customizations: user scope ~/.config/devin/mcp_config.json;
    # https://docs.devin.ai/cli/extensibility/mcp/configuration: ${env:VAR}. serverUrl is the editor's key.
    McpAgent("windsurf", "Windsurf", lambda: _devin() / "mcp_config.json", ("mcpServers",), "serverUrl",
             {"serverUrl": "{url}", "headers": {"Authorization": f"Token ${{env:{MCP_TOKEN_ENV}}}"}}),
    # https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/overview: ~/.copilot/mcp-config.json,
    # or under COPILOT_HOME; the CLI and VS Code read it, and expand ${NAME} from the environment.
    McpAgent("copilot", "GitHub Copilot", lambda: doctor.copilot_dir() / "mcp-config.json", ("mcpServers",), "url",
             {"type": "http", "url": "{url}", "headers": {"Authorization": f"Token ${{{MCP_TOKEN_ENV}}}"},
              "tools": ["*"]}),
    # https://docs.factory.ai/cli/configuration/mcp: user scope ~/.factory/mcp.json; Droid expands ${NAME} in an
    # http server's headers from the environment.
    McpAgent("droid", "Droid", lambda: doctor.droid_dir() / "mcp.json", ("mcpServers",), "url",
             {"type": "http", "url": "{url}", "headers": {"Authorization": f"Token ${{{MCP_TOKEN_ENV}}}"}}),
    # https://opencode.ai/docs/config/#variables: {env:NAME} and {file:path} in opencode.json; 2.x reads
    # mcp.servers.<name>. Setup writes {file:} (opencode_auth); this {env:} form is what it prints to add by hand.
    McpAgent("opencode", "OpenCode", lambda: doctor.opencode_dir() / "opencode.json", ("mcp", "servers"), "url",
             {"type": "remote", "url": "{url}", "headers": {"Authorization": f"Token {{env:{MCP_TOKEN_ENV}}}"}}),
    # https://goose-docs.ai/docs/guides/config-files: ~/.config/goose/config.yaml (Windows
    # %APPDATA%\Block\goose\config\config.yaml); https://goose-docs.ai/docs/getting-started/using-extensions:
    # extensions.<name> with type streamable_http and uri.
    McpAgent("goose", "Goose", lambda: _goose() / "config.yaml", ("extensions",), "uri",
             {"name": "mezmo", "description": "Mezmo MCP", "type": "streamable_http", "uri": "{url}",
              "headers": {"Authorization": f"Token ${{{MCP_TOKEN_ENV}}}"}, "env_keys": [MCP_TOKEN_ENV],
              "enabled": True, "timeout": 300}, yaml=True),
)


def mcp_agent(name: str) -> Optional[McpAgent]:
    return next((agent for agent in MCP_AGENTS if agent.name == name), None)


def token_env(url: str) -> str:
    """The variable an MCP entry for url reads its token from: MEZMO_MCP_TOKEN for production, else one named for
    the MCP host and a hash of it, such as MEZMO_MCP_TOKEN_MCP_DEV_EXAMPLE_TEST_<8 hex>. Every agent reads its
    variable from the same shell startup file: one name for two environments would send one environment's token
    to the other."""
    netloc = urlsplit(url.strip()).netloc.rpartition("@")[2].lower()
    if netloc == urlsplit(mezmo_settings.PRODUCTION_MCP_URL).netloc:
        return MCP_TOKEN_ENV
    # The readable part folds "." and "-" alike (mcp.use.dev and mcp.use-dev): the hash of the exact host keeps
    # two environments' names apart.
    digest = hashlib.sha256(netloc.encode("utf-8")).hexdigest()[:8].upper()
    return f"{MCP_TOKEN_ENV}_{re.sub(r'[^A-Z0-9]', '_', netloc.upper())}_{digest}"


def filled(value: Any, url: str, variable: str = MCP_TOKEN_ENV) -> Any:
    """The entry template with url for "{url}" and variable for MEZMO_MCP_TOKEN."""
    if isinstance(value, dict):
        return {key: filled(item, url, variable) for key, item in value.items()}
    if isinstance(value, list):
        return [filled(item, url, variable) for item in value]
    if value == "{url}":
        return url
    return value.replace(MCP_TOKEN_ENV, variable) if isinstance(value, str) else value


def env_auth(agent: McpAgent, url: str) -> str:
    """The Authorization of the agent's entry for url: its variable reference, named for url's environment."""
    return agent.auth.replace(MCP_TOKEN_ENV, token_env(url))


# A variable name of setup's form: MEZMO_MCP_TOKEN, or one named for a host. Only finds the name in setup's own
# entry (_yaml_renamed); which names make an entry setup's is setup_names.
TOKEN_NAME = re.compile(MCP_TOKEN_ENV + r"(?:_[A-Z0-9_]+)?")


def setup_names(url: object) -> Tuple[str, ...]:
    """The variable names setup writes or wrote for an entry whose URL is url: MEZMO_MCP_TOKEN, which every
    version wrote for production and the first for every host, and url's own name with and without its hash (the
    form before round 9). Any other name, such as MEZMO_MCP_TOKEN_BACKUP, is the person's (round 15)."""
    names = [MCP_TOKEN_ENV]
    if isinstance(url, str) and url.strip():
        try:
            current = token_env(url)
        except ValueError as error:
            # Such as an unclosed IPv6 bracket: whose entry it is can't be told, so it is never rewritten. The URL
            # and the parser's words, which may quote it, stay out of the message: its user part may hold a secret.
            raise SettingsError("the mezmo MCP entry's URL can't be read; fix or remove that entry, then"
                                " run setup again; nothing was changed") from error
        names += [current, re.sub(r"_[0-9A-F]{8}$", "", current)]
    return tuple(dict.fromkeys(names))


def setup_key_files(url: object) -> Tuple[Path, ...]:
    """The key file an OpenCode entry for url names when setup wrote it: the personal access token's file for its
    API host."""
    if not isinstance(url, str) or not url.strip():
        return ()
    try:
        return (mezmo_settings.key_path(mezmo_settings.PAT, mezmo_settings.api_host(url)),)
    except (SettingsError, ValueError):
        return ()


def file_auth(host: str) -> str:
    """OpenCode's Authorization for the key file of host: {file:} reads the file where OpenCode starts, its
    background service too, so the token is never in the config."""
    return f"Token {{file:{mezmo_settings.key_path(mezmo_settings.PAT, host)}}}"


def _setup_auth(agent: McpAgent, value: object, urls: Tuple[object, ...]) -> bool:
    """Whether value is an Authorization setup writes for an entry whose URL is one of urls (a YAML uri folded
    onto several lines gives each): the reference to a name it generates (setup_names), or for OpenCode exactly
    the key file it names (setup_key_files). A name or file of the person's, such as MEZMO_MCP_TOKEN_BACKUP,
    makes the entry theirs: setup never rewrites it."""
    if not isinstance(value, str):
        return False
    for url in urls or (None,):
        if any(value == agent.auth.replace(MCP_TOKEN_ENV, name) for name in setup_names(url)):
            return True
        # The file as OpenCode reads it, so ~/ or {env:HOME} naming setup's own key file is setup's too.
        if agent.name == "opencode" and value.startswith("Token ") and \
                doctor.opencode_file(value[len("Token "):], agent.config()) in \
                {Path(os.path.abspath(path)) for path in setup_key_files(url)}:
            return True
    return False


def opencode_auth(host: str, store: str) -> Tuple[Optional[str], Optional[str]]:
    """(the Authorization for OpenCode's entry, None) when the token sits in a key file only its owner reads, else
    (None, why there is no entry). OpenCode 2.x's background service sees no shell variables, so {env:} never
    resolves there, and setup writes no token into a config file (ruling sd:122007): only a key file it already
    keeps, mode 0600, can be named."""
    if store != mezmo_settings.KEY_FILE:
        return None, (f"OpenCode's background service sees no shell variables, and the token is in"
                      f" {mezmo_setup.store_name(store)}, which OpenCode can't read; setup writes no token into a"
                      " config file")
    path = mezmo_settings.key_path(mezmo_settings.PAT, host)
    try:
        if not mezmo_settings.read_key_file(path):
            return None, f"no token is saved in {path}"
    except (OSError, ValueError) as error:
        return None, f"the key file can't be named in OpenCode's config: {error}"
    return file_auth(host), None


def _owned(agent: McpAgent, entry: object) -> bool:
    headers = entry.get("headers") if isinstance(entry, dict) else None
    return isinstance(headers, dict) and _setup_auth(agent, headers.get("Authorization"),
                                                     (entry.get(agent.url_key),))  # type: ignore[union-attr]


def _place(url: object) -> Optional[Tuple[str, int]]:
    """(host, port) url's headers go to, the scheme's port when it names none; None when it can't be read."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url.strip())
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if not host:
        return None
    return host.rstrip("."), port or {"https": 443, "http": 80}.get(parts.scheme.lower(), 0)


# Fields beside the headers that hold a credential for the entry's host, in the agents' MCP formats: Cursor's auth
# (a static OAuth client's id and secret), OpenCode's oauth (the same), env (Cursor, Copilot and Droid entries
# take one) and Goose's envs, whose values the agent can expand into a header. Matched by name in any case, in
# every agent's entry: a field one agent ignores costs only a review. A value turned off (false, null, empty)
# holds none, so OpenCode's oauth: false stays (sd:14734 ruling 3).
CREDENTIAL_FIELDS = ("auth", "oauth", "env", "envs")


def _json_held(entry: dict) -> List[str]:
    """What setup's JSON entry holds of the person's that goes to its host: each header but setup's Authorization,
    and each credential field with a value, by name."""
    headers = entry.get("headers") if isinstance(entry.get("headers"), dict) else {}
    held = [f"header {json.dumps(name)}" for name in headers if name != "Authorization"]
    return held + [f"field {json.dumps(name)}" for name, value in entry.items()
                   if isinstance(name, str) and name.lower() in CREDENTIAL_FIELDS
                   and value not in (None, False, "", {}, [])]


def refuse_move(agent: McpAgent, old_url: object, url: str, extra: Optional[List[str]]) -> None:
    """Raise SettingsError when setup's mezmo entry would move to another host or port while it holds headers or
    credential fields of the person's (EXTRA, named; None when they can't be read): what is kept for the new host
    goes there, such as a production key (review blocker B1, sd:14734). The person reviews them; the same host
    keeps them. Names only, never a value."""
    if extra == [] or (_place(old_url) is not None and _place(old_url) == _place(url)):
        return
    was, goes = _place(old_url), _place(url)
    names = ", ".join(extra) if extra else "headers setup can't read"
    raise SettingsError(
        f"{config_path(agent)}: the mezmo MCP entry would move from {was[0] if was else 'a URL setup cannot read'}"
        f" to {goes[0] if goes else 'another host'}, and it holds {names} beside setup's Authorization, which"
        " would go to the new host too. Review them: remove them, or move the entry yourself, then run setup"
        " again; nothing was changed")


def refreshed(agent: McpAgent, old: object, url: str, auth: Optional[str] = None) -> dict:
    """The mezmo entry for url, with auth (else the agent's variable reference) as its Authorization. A rerun
    changes only what setup owns, the URL and the Authorization: the person's other fields, such as a timeout or
    enabled: false, stay. Raises SettingsError for a move to another host with headers of the person's
    (refuse_move)."""
    auth = auth or env_auth(agent, url)
    entry = filled(agent.entry, url, token_env(url))
    entry = {**entry, "headers": {**entry["headers"], "Authorization": auth}}
    if not isinstance(old, dict):
        return entry
    headers = old.get("headers") if isinstance(old.get("headers"), dict) else {}
    refuse_move(agent, old.get(agent.url_key), url, _json_held(old))
    return {**entry, **old, agent.url_key: url, "headers": {**headers, "Authorization": auth}}


def config_path(agent: McpAgent) -> Path:
    """The file setup writes: a link's target."""
    return Path(os.path.realpath(agent.config()))


def read_json_config(path: Path, servers: Tuple[str, ...]) -> dict:
    """The JSON object in path ({} when there is none), with the map at the SERVERS keys checked. Raises
    SettingsError for one that is not plain JSON, such as one with comments: setup never rewrites what it
    can't read."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeError) as error:
        raise SettingsError(f"{path} can't be read ({error}); nothing was changed") from error
    try:
        data = json.loads(text, object_pairs_hook=mezmo_settings.no_duplicate_keys) if text.strip() else {}
    except ValueError as error:
        raise SettingsError(f"{path} can't be read as JSON ({error}); nothing was changed") from error
    inner = data
    for key in servers:
        inner = inner.get(key, {}) if isinstance(inner, dict) else None
    if not isinstance(data, dict) or not isinstance(inner, dict):
        raise SettingsError(f"{path} is not the JSON object its agent documents; nothing was changed")
    return data


def _servers(data: dict, keys: Tuple[str, ...]) -> dict:
    for key in keys:
        data = data.get(key, {})
    return data


def _with_servers(data: dict, keys: Tuple[str, ...], servers: dict) -> dict:
    if len(keys) == 1:
        return {**data, keys[0]: servers}
    return {**data, keys[0]: _with_servers(data.get(keys[0], {}), keys[1:], servers)}


def write_agent_config(path: Path, text: str) -> None:
    """Replace path's text, keeping its mode (0600 for a new file)."""
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    path.parent.mkdir(parents=True, exist_ok=True)
    write_private(path, text)
    os.chmod(path, mode)


def _json_text(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def new_text(name: str, url: str, auth: Optional[str] = None) -> Tuple[Path, Optional[str]]:
    """(the file, its text with setup's mezmo entry for url), or text None when the file already holds it.
    Raises SettingsError, with nothing changed, for a file it can't read or a mezmo entry setup did not write."""
    agent = mcp_agent(name)
    if agent is None:
        raise SettingsError(f"{name} gets no Mezmo MCP entry: {NO_MCP.get(name, 'unknown agent')}")
    path = config_path(agent)
    if agent.yaml:
        old = _read_yaml(path)
        text = yaml_set(path, agent, filled(agent.entry, url, token_env(url)))
        return path, None if text == old else text
    data = read_json_config(path, agent.servers)
    servers = _servers(data, agent.servers)
    if "mezmo" in servers and not _owned(agent, servers["mezmo"]):
        raise SettingsError(f"{path} already has an MCP server named mezmo that setup did not write; nothing was"
                            " changed")
    entry = refreshed(agent, servers.get("mezmo"), url, auth)
    if servers.get("mezmo") == entry:
        return path, None
    return path, _json_text(_with_servers(data, agent.servers, {**servers, "mezmo": entry}))


def json_config(name: str) -> Tuple[Path, dict]:
    """(the file, its JSON object) for an agent whose config is JSON. Raises SettingsError for one it can't
    read."""
    agent = mcp_agent(name)
    if agent is None or agent.yaml:
        raise SettingsError(f"{name} has no JSON config setup reads")
    path = config_path(agent)
    return path, read_json_config(path, agent.servers)


def entry_url(name: str) -> Optional[object]:
    """The URL of the mezmo MCP entry in a JSON agent's config, or None when it has none. Raises SettingsError for
    a file it can't read."""
    agent = mcp_agent(name)
    _, data = json_config(name)
    entry = _servers(data, agent.servers).get("mezmo") if agent is not None else None
    return entry.get(agent.url_key) if isinstance(entry, dict) and agent is not None else None


def left_entry(name: str) -> Optional[Path]:
    """The file that holds the mezmo entry setup wrote for the agent, which uninstall leaves; None without one."""
    agent = mcp_agent(name)
    if agent is None:
        return None
    path = config_path(agent)
    try:
        if agent.yaml:
            owned = _yaml_owned(agent, _yaml_servers(path, _read_yaml(path), agent.servers[0]))
        else:
            owned = _owned(agent, _servers(read_json_config(path, agent.servers), agent.servers).get("mezmo"))
    except SettingsError:
        return None  # Setup writes no file it can't read.
    return path if owned else None


def set_agent_mcp(name: str, url: str, auth: Optional[str] = None) -> Optional[Path]:
    """Write the agent's mezmo MCP entry for url, with auth as its Authorization (else the agent's variable
    reference). Returns the file when it changed. Raises SettingsError or OSError."""
    path, text = new_text(name, url, auth)
    if text is None:
        return None
    write_agent_config(path, text)
    return path


def token_lines(host: str, store: str, variable: str = MCP_TOKEN_ENV) -> List[str]:
    """How to set MEZMO_MCP_TOKEN from the store that holds the token, never the token itself."""
    if store == mezmo_settings.KEYCHAIN:
        read = (f"security find-generic-password -s {mezmo_settings.KEYCHAIN_SERVICE}"
                f" -a '{mezmo_settings.keychain_account(mezmo_settings.PAT, host)}' -w")
    elif store == mezmo_settings.SECRET_TOOL:
        read = "secret-tool lookup " + " ".join(
            f"'{part}'" for part in mezmo_settings.secret_tool_attributes(mezmo_settings.PAT, host))
    else:
        read = f"cat '{mezmo_settings.key_path(mezmo_settings.PAT, host)}'"
    lines = [
        f"Set {variable} in the shell startup file (such as ~/.zshrc) that starts the agent; it reads the token"
        " from where setup saved it, so the token is never typed or written in a file:",
        f"  export {variable}=\"$({read})\"",
    ]
    if sys.platform == "darwin":
        # Not launchctl setenv: it puts the token on a command line and in every app started after it.
        lines.append("An editor started from the Dock or a menu doesn't see shell variables: start it from a"
                     " terminal with its own command (such as cursor, code or devin-desktop).")
    lines.append("Then quit the agent completely and start it again: it reads the variable only when it starts.")
    return lines
# A YAML config is edited as text, so the user's comments, order and keys stay. Only a plain block
# mapping is edited: top-level keys, the servers key holding a block mapping of names, each name's
# entry a block below it. Anything else (tabs, flow style at those levels, several documents) is refused.

YAML_KEY = re.compile(r"""^( *)([^\s#'"\[\]{},&*!|>%@`?:-][^:#]*?|"[^"\\]*"|'[^']*')\s*:(?:\s+(.*?))?\s*$""")


def _yaml_content(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith("#")


def _yaml_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _yaml_item(line: str) -> bool:
    """A sequence item: it never starts a key, so it belongs to the key above it."""
    return line.lstrip(" ").startswith(("- ", "-\n")) or line.strip() == "-"


# A quoted value and the comment after it, if any.
YAML_QUOTED = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^']|'')*')(?:\s+#.*)?""")


def _yaml_scalar(value: str) -> str:
    value = value.strip()
    if value.startswith('"'):
        try:
            found, end = json.JSONDecoder().raw_decode(value)
        except ValueError:
            return value
        return str(found) if re.fullmatch(r"(\s+#.*)?", value[end:]) else value
    if value.startswith("'"):
        quoted = YAML_QUOTED.fullmatch(value)
        return quoted.group(1)[1:-1].replace("''", "'") if quoted else value
    return re.sub(r"\s+#.*$", "", value)


def _yaml_lines(value: object, indent: int) -> List[str]:
    pad = " " * indent
    lines: List[str] = []
    for key, item in value.items():  # type: ignore[attr-defined]
        if isinstance(item, dict):
            lines += [f"{pad}{key}:\n", *_yaml_lines(item, indent + 2)]
        elif isinstance(item, list):
            lines += [f"{pad}{key}:\n", *(f"{pad}  - {json.dumps(part)}\n" for part in item)]
        else:
            lines.append(f"{pad}{key}: {json.dumps(item)}\n")
    return lines


class _YamlServers(NamedTuple):
    lines: List[str]
    header: Optional[int]  # the servers key's line, or None
    flow_empty: bool  # written as `key: {}`
    end: int  # one past the block's last content line
    child: Optional[int]  # the children's indent
    mezmo: Optional[Tuple[int, int]]  # [start, end) of the mezmo child, or None
    mezmo_block: bool  # the mezmo child holds a block below its key


def _yaml_servers(path: Path, text: str, key: str) -> _YamlServers:
    """Find the servers key and its mezmo child. Raises SettingsError for YAML this cannot edit safely."""
    refuse = SettingsError(f"{path} is not YAML setup can edit safely (it edits only plain block mappings);"
                           " nothing was changed")
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    header, flow_empty = None, False
    for i, line in enumerate(lines):
        if not _yaml_content(line):
            continue
        if "\t" in line[:len(line) - len(line.lstrip(" \t"))] or line.startswith(("%", "...")) or \
                (line.startswith("---") and any(_yaml_content(earlier) for earlier in lines[:i])):
            raise refuse
        if _yaml_indent(line) or line.startswith("---"):
            continue
        match = YAML_KEY.match(line.rstrip("\n"))
        if match is None:
            if _yaml_item(line):
                continue
            raise refuse
        if _yaml_scalar(match.group(2)) != key:
            continue
        value = (match.group(3) or "").split(" #")[0].strip()
        if header is not None or value not in ("", "{}") and not value.startswith("#"):
            raise refuse
        header, flow_empty = i, value == "{}"
    if header is None or flow_empty:
        return _YamlServers(lines, header, flow_empty, len(lines), None, None, False)
    end, child, mezmo = header + 1, None, None
    for i in range(header + 1, len(lines)):
        line = lines[i]
        if not _yaml_content(line):
            continue
        indent = _yaml_indent(line)
        if indent == 0 and not _yaml_item(line):
            break
        end = i + 1
        if child is None:
            child = indent
        if indent < child:
            raise refuse
        if indent == child and not _yaml_item(line):
            match = YAML_KEY.match(line.rstrip("\n"))
            if match is None:
                raise refuse
            if mezmo is not None and mezmo[1] == -1:
                mezmo = (mezmo[0], i)
            if _yaml_scalar(match.group(2)) == "mezmo":
                if mezmo is not None:
                    raise refuse
                mezmo = (i, -1)
    if mezmo is not None and mezmo[1] == -1:
        mezmo = (mezmo[0], end)
    block = False
    if mezmo is not None:
        # The child's own lines end at its last content line: comments after it stay with what follows.
        start, stop = mezmo
        while stop > start + 1 and not _yaml_content(lines[stop - 1]):
            stop -= 1
        mezmo = (start, stop)
        value = (YAML_KEY.match(lines[start].rstrip("\n")).group(3) or "").strip()  # type: ignore[union-attr]
        block = value == "" or value.startswith("#")
    return _YamlServers(lines, header, False, end, child, mezmo, block)


class _YamlField(NamedTuple):
    key: int  # the key's line among the entry's lines
    value: str  # what follows the colon on that line, stripped
    below: List[int]  # the lines under it up to the next field: deeper ones, and sequence items at its indent


def _yaml_entry(block: List[str]) -> Optional[Dict[str, _YamlField]]:
    """The top-level fields of a mezmo entry, from its lines below its key, by name. Each field's lines are its
    own, so a key inside a description or under headers is never read as the entry's. None when the lines are no
    plain block mapping setup reads with confidence: a line at the fields' indent that is no key, a deeper line
    before the first key, or a name given twice."""
    content = [i for i, line in enumerate(block) if _yaml_content(line)]
    if not content:
        return {}
    indent = min(_yaml_indent(block[i]) for i in content)
    fields: Dict[str, _YamlField] = {}
    current: Optional[str] = None
    for i, line in enumerate(block):
        if not line.strip():
            continue
        if _yaml_indent(line) > indent or (_yaml_item(line) and _yaml_indent(line) == indent):
            if current is None:
                return None
            fields[current].below.append(i)
            continue
        if not _yaml_content(line):
            continue  # a comment at the fields' indent
        match = YAML_KEY.match(line.rstrip("\n"))
        if match is None:
            return None
        name = _yaml_scalar(match.group(2))
        if name in fields:
            return None
        fields[name] = _YamlField(i, (match.group(3) or "").strip(), [])
        current = name
    return fields


def _yaml_bare(value: str) -> str:
    """A field's value on its key's line without a trailing comment; a comment alone is no value."""
    value = value.strip()
    if value.startswith("#"):
        return ""
    quoted = YAML_QUOTED.fullmatch(value)
    if quoted:
        return quoted.group(1)
    return value if value.startswith(("'", '"')) else re.sub(r"\s+#.*$", "", value)


def _yaml_uri(block: List[str], field: _YamlField) -> Optional[Tuple[str, ...]]:
    """The entry's own URL field: its one-line value, or each line of a value folded onto the lines below it
    (`uri: >-`, or on the next line), unquoted. None for one that is not a scalar, such as a mapping."""
    value = _yaml_bare(field.value)
    folded = value.startswith(("|", ">"))
    lines = [block[i].strip() for i in field.below if folded or _yaml_content(block[i])]
    if value and not folded:
        return (_yaml_scalar(value),) if not lines else None
    if not folded and any(YAML_KEY.match(block[i].rstrip("\n")) or _yaml_item(block[i])
                          for i in field.below if _yaml_content(block[i])):
        return None
    texts = tuple(line if line.startswith("#") else _yaml_scalar(line) for line in lines)
    return texts or None


def _yaml_headers(block: List[str], field: _YamlField) -> Optional[Dict[str, Tuple[int, str]]]:
    """The entry's headers mapping: name -> (its line, its value). None when it is no plain block mapping of
    one-line values: flow style, a sequence, a nested block, a name given twice."""
    rows = [i for i in field.below if _yaml_content(block[i])]
    value = _yaml_bare(field.value)
    if value == "{}" and not rows:
        return {}
    if value:
        return None
    headers: Dict[str, Tuple[int, str]] = {}
    for i in rows:
        match = YAML_KEY.match(block[i].rstrip("\n"))
        if _yaml_indent(block[i]) != _yaml_indent(block[rows[0]]) or match is None or _yaml_item(block[i]):
            return None
        name, raw = _yaml_scalar(match.group(2)), _yaml_bare(match.group(3) or "")
        if name in headers or not raw or raw.startswith(("|", ">", "{", "[", "&", "*", "!")):
            return None
        headers[name] = (i, _yaml_scalar(raw))
    return headers


class _GooseEntry(NamedTuple):
    fields: Dict[str, _YamlField]
    uri: Tuple[str, ...]
    headers: Dict[str, Tuple[int, str]]


def _goose_entry(block: List[str], url_key: str) -> Optional[_GooseEntry]:
    """The entry read structurally (_yaml_entry): its own URL and headers. None when any of the three can't be
    read with confidence."""
    fields = _yaml_entry(block)
    if fields is None or url_key not in fields:
        return None
    uri = _yaml_uri(block, fields[url_key])
    headers = _yaml_headers(block, fields["headers"]) if "headers" in fields else {}
    if uri is None or headers is None:
        return None
    return _GooseEntry(fields, uri, headers)


def _yaml_owned(agent: McpAgent, found: _YamlServers) -> bool:
    if found.mezmo is None or not found.mezmo_block:
        return False
    entry = _goose_entry(found.lines[found.mezmo[0] + 1:found.mezmo[1]], agent.url_key)
    if entry is None:
        return False
    auth = entry.headers["Authorization"][1] if "Authorization" in entry.headers else None
    return _setup_auth(agent, auth, entry.uri)


def _yaml_held(block: List[str], entry: _GooseEntry) -> List[str]:
    """As _json_held, for Goose's entry: each header but Authorization, and each credential field with a value on
    its line other than an empty or off one, or with lines below it."""
    held = [f"header {json.dumps(name)}" for name in entry.headers if name != "Authorization"]
    for name, field in entry.fields.items():
        if name.lower() not in CREDENTIAL_FIELDS:
            continue
        value = _yaml_bare(field.value)
        below = any(block[i].strip() for i in field.below)
        if below if value in ("", "|", ">", "|-", ">-", "|+", ">+") else value not in (
                "false", "False", "null", "~", "{}", "[]", "''", '""'):
            held.append(f"field {json.dumps(name)}")
    return held


def _read_yaml(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""
    except (OSError, UnicodeError) as error:
        raise SettingsError(f"{path} can't be read ({error}); nothing was changed") from error


def _yaml_set_field(lines: List[str], block: Tuple[int, int], name: str, value: str) -> None:
    """Set the field name of the block entry at lines[block[0]:block[1]] to value, in place, or add it first."""
    start, stop = block
    fields = [i for i in range(start + 1, stop) if _yaml_content(lines[i]) and not _yaml_item(lines[i])]
    if not fields:
        raise SettingsError("the mezmo entry has no fields")
    indent = min(_yaml_indent(lines[i]) for i in fields)
    for i in fields:
        match = YAML_KEY.match(lines[i].rstrip("\n"))
        if _yaml_indent(lines[i]) == indent and match and _yaml_scalar(match.group(2)) == name:
            # A value folded onto the lines below (`uri: >-`, or on the next line) goes whole: its deeper lines
            # left under a one-line value would make the file one Goose can't read. Blank lines after it stay.
            # In a block scalar a `#` line is text; elsewhere a deeper comment after the value is the person's.
            block_scalar = (match.group(3) or "").strip().startswith(("|", ">"))
            last = i
            for j in range(i + 1, stop):
                if lines[j].strip() and _yaml_indent(lines[j]) <= indent:
                    break
                if lines[j].strip() and (block_scalar or _yaml_content(lines[j])):
                    last = j
            lines[i:last + 1] = [f"{' ' * indent}{name}: {json.dumps(value)}\n"]
            return
    lines.insert(start + 1, f"{' ' * indent}{name}: {json.dumps(value)}\n")


def _yaml_renamed(lines: List[str], variable: str, url_key: str) -> List[str]:
    """Setup's own entry lines with its token variable renamed to variable: only headers.Authorization's reference
    and the env_keys element that names the same variable, found structurally (_goose_entry). The person's other
    fields, such as a description that quotes either, stay as they are."""
    entry = _goose_entry(lines, url_key)
    if entry is None or "Authorization" not in entry.headers:
        return lines
    at, auth = entry.headers["Authorization"]
    found = TOKEN_NAME.search(auth)
    if found is None:
        return lines
    old = found.group(0)
    whole = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(old) + r"(?![A-Za-z0-9_])")
    renamed = list(lines)
    renamed[at] = whole.sub(variable, lines[at])
    keys = entry.fields.get("env_keys")
    if keys is None:
        return renamed
    items = _yaml_bare(keys.value)
    if items.startswith("["):
        if "]" not in items:
            raise SettingsError("setup can't read the env_keys of Goose's mezmo entry: its closing ] is not on the same"
                                " line; nothing was changed")
        kept = items[1:].split("]", 1)[0].split(",")
        if any(_yaml_scalar(part) == old for part in kept):
            line = lines[keys.key]
            renamed[keys.key] = line.replace(items, "[" + ",".join(
                whole.sub(variable, part) if _yaml_scalar(part) == old else part for part in kept)
                + "]" + items.split("]", 1)[1], 1)
        return renamed
    rows = [i for i in keys.below if _yaml_content(lines[i])]
    for i in rows:
        if _yaml_item(lines[i]) and _yaml_indent(lines[i]) == _yaml_indent(lines[rows[0]]) and \
                _yaml_scalar(lines[i].strip()[1:]) == old:
            renamed[i] = whole.sub(variable, lines[i])
    return renamed


def yaml_set(path: Path, agent: McpAgent, entry: dict) -> str:
    """path's text with the agent's servers key holding setup's mezmo entry. Raises SettingsError."""
    found = _yaml_servers(path, _read_yaml(path), agent.servers[0])
    lines = list(found.lines)
    if found.mezmo is not None and found.mezmo_block and \
            _goose_entry(found.lines[found.mezmo[0] + 1:found.mezmo[1]], agent.url_key) is None:
        raise SettingsError(f"{path}: setup can't read its mezmo entry with confidence (a field given twice, or a"
                            f" {agent.url_key} or headers that is not a plain value or mapping); nothing was changed")
    if found.mezmo is not None and not _yaml_owned(agent, found):
        raise SettingsError(f"{path} already has an MCP server named mezmo that setup did not write; nothing was"
                            " changed")
    if found.header is None:
        lines += [f"{agent.servers[0]}:\n", *_yaml_lines({"mezmo": entry}, 2)]
    elif found.flow_empty:
        lines[found.header:found.header + 1] = [f"{agent.servers[0]}:\n", *_yaml_lines({"mezmo": entry}, 2)]
    elif found.mezmo is not None:
        # Setup's own entry: only its URL and token variable change; the person's other fields, such as
        # enabled: false, stay. The variable is named for the environment, in the header and env_keys alike.
        block = found.lines[found.mezmo[0] + 1:found.mezmo[1]]
        own = _goose_entry(block, agent.url_key)
        if own is None:  # refused above; never guessed
            raise SettingsError(f"{path} could not be edited safely; nothing was changed")
        refuse_move(agent, own.uri[0] if len(own.uri) == 1 else None, entry[agent.url_key], _yaml_held(block, own))
        _yaml_set_field(lines, found.mezmo, agent.url_key, entry[agent.url_key])
        start, stop = _yaml_servers(path, "".join(lines), agent.servers[0]).mezmo  # type: ignore[misc]
        lines[start + 1:stop] = _yaml_renamed(lines[start + 1:stop], token_env(entry[agent.url_key]), agent.url_key)
    else:
        lines[found.end:found.end] = _yaml_lines({"mezmo": entry}, found.child or 2)
    text = "".join(lines)
    check = _yaml_servers(path, text, agent.servers[0])
    written = _goose_entry(check.lines[check.mezmo[0] + 1:check.mezmo[1]], agent.url_key) \
        if check.mezmo is not None else None
    if not _yaml_owned(agent, check) or written is None or written.uri != (entry[agent.url_key],) or \
            written.headers.get("Authorization", (0, None))[1] != entry["headers"]["Authorization"]:
        raise SettingsError(f"{path} could not be edited safely; nothing was changed")
    return text
