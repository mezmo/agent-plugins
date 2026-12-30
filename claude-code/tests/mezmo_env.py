"""A private HOME for tests: config.json and keys saved the way /mezmo:setup saves them.

Nothing here touches the real ~/.mezmo, Keychain, keyring, ~/.claude or a real host: keys go in the
file store under a temporary HOME, and the MCP URL names a host under .test.
"""

import json
import os
import pathlib
import sys
import tempfile
from typing import Dict, Optional

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))

import mezmo_settings  # noqa: E402

MCP_URL = "https://mcp.example.test/mcp"
API_HOST = "api.example.test"
API_URL = "https://" + API_HOST
AUTHORIZE_URL = API_URL + mezmo_settings.GOVERNANCE_PATH
LEDGER_URL = API_URL + mezmo_settings.LEDGER_PATH

# Every variable a machine running the tests might set that changes where the plugin sends or what
# it sends: dropped from the tests' environment.
MACHINE_VARS = (
    "MEZMO_MCP_URL",
    "MEZMO_ACCOUNT",
    "MEZMO_GOVERNANCE_URL",
    "MEZMO_GOVERNANCE_ACCESS_KEY",
    "MEZMO_GOVERNANCE_TOKEN",
    "MEZMO_GOVERNANCE_REQUIRED",
    "MEZMO_GOVERNANCE_TIMEOUT_SECONDS",
    "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS",
    "MEZMO_GOVERNANCE_AUDIT_LOG",
    "MEZMO_GOVERNANCE_STATE_DIR",
    "MEZMO_LEDGER_INVESTIGATION_ID",
    "MEZMO_LEDGER_LAUNCHED",
    "MEZMO_LEDGER_KEY",
    "MEZMO_LEDGER_SPOOL",
    "MEZMO_LEDGER_URL",
    "MEZMO_MCP_KEY",
    # A demo bridge's flag and admin key file: each test that needs them sets them.
    "MEZMO_EXPERIMENTAL",
    "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE",
    # Set in every process a set-up Codex starts, the tests' own included when run from one.
    "MEZMO_CODEX_HELPER",
    "CLAUDE_PLUGIN_OPTION_API_URL",
    "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY",
    "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ENABLED",
    "CLAUDE_PLUGIN_OPTION_LEDGER_ENABLED",
    "CLAUDE_PLUGIN_OPTION_MCP_URL",
    "CLAUDE_PLUGIN_DATA",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
)


def make_home(
    *,
    governance: Optional[bool] = True,
    ledger: Optional[bool] = False,
    pat: Optional[str] = "sta_test",
    governance_key: Optional[str] = "sts_test",
    host: str = API_HOST,
) -> str:
    """A new temporary HOME. governance/ledger None leaves config.json out: never set up."""
    home = tempfile.mkdtemp(prefix="mezmo-home-")
    write_settings(home, governance=governance, ledger=ledger, pat=pat, governance_key=governance_key, host=host)
    return home


def write_settings(
    home: str,
    *,
    governance: Optional[bool] = True,
    ledger: Optional[bool] = False,
    pat: Optional[str] = "sta_test",
    governance_key: Optional[str] = "sts_test",
    host: str = API_HOST,
    keep_output_for: Optional[list] = None,
) -> None:
    """keep_output_for None leaves it out of config.json, so the default applies."""
    folder = pathlib.Path(home) / ".mezmo"
    folder.mkdir(mode=0o700, exist_ok=True)
    config = folder / "config.json"
    if governance is None and ledger is None:
        config.unlink(missing_ok=True)
    else:
        data = {"governance": bool(governance), "ledger": bool(ledger), "key_store": "file"}
        if keep_output_for is not None:
            data["keep_output_for"] = keep_output_for
        config.write_text(json.dumps(data))
    for kind, key in ((mezmo_settings.PAT, pat), (mezmo_settings.GOVERNANCE, governance_key)):
        save_key(home, kind, key, host)
    mezmo_settings._cached_key.cache_clear()


def save_key(home: str, kind: str, key: Optional[str], host: str = API_HOST) -> None:
    keys = pathlib.Path(home) / ".mezmo" / "keys"
    keys.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = keys / f"{host.replace(':', '_')}.{kind}"
    path.unlink(missing_ok=True)
    if key is not None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(key + "\n")
    mezmo_settings._cached_key.cache_clear()


def clean_environment(home: str, mcp_url: Optional[str] = MCP_URL, **values: str) -> Dict[str, str]:
    """os.environ without the machine's Mezmo settings, with HOME at home and MEZMO_MCP_URL at mcp_url."""
    env = {k: v for k, v in os.environ.items() if k not in MACHINE_VARS}
    env["HOME"] = home
    # These default to paths bound from the real HOME when the hooks are imported, so pin them here.
    env["MEZMO_GOVERNANCE_STATE_DIR"] = os.path.join(home, ".mezmo", "governance", "sessions")
    env["MEZMO_GOVERNANCE_AUDIT_LOG"] = os.path.join(home, ".mezmo", "governance-audit.jsonl")
    env["MEZMO_LEDGER_SPOOL"] = os.path.join(home, ".mezmo", "ledger-spool.jsonl")
    # Setup starts a sync in a process of its own, which would outlive the test and its HOME.
    env["MEZMO_INVENTORY_SYNC"] = "off"
    if mcp_url is not None:
        env["MEZMO_MCP_URL"] = mcp_url
    env.update(values)
    return env
