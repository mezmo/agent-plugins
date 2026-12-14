#!/usr/bin/env python3
"""Print the Mezmo MCP server's Authorization header, for Claude Code's headersHelper and Codex's
http_headers_helper:

    python3 mezmo_mcp_headers.py claude-code     # or codex (the default)

Both run the command when they connect to the server and send the JSON object it prints as HTTP
headers: {"Authorization": "Token <personal access token>"}. The token is the one setup saved for
the API host of the server being connected to (CLAUDE_CODE_MCP_SERVER_URL in Claude Code, else the
plugin's MCP URL), so a token saved for one environment is never sent to another. Neither settings
nor the environment hold it.

Codex runs it with only the variables setup granted, and grants them only while the URL in effect is the one setup
saved. Without MEZMO_CODEX_HELPER, a profile, a project or -c changed the URL, so it sends no token. A config that
sets its own helper command runs as the user and is not stopped by this.

This file is the same, byte for byte, in both plugins. Codex's setup copies it and mezmo_settings.py
to ~/.mezmo/codex-mcp/, so a plugin update does not move the path Codex runs.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# mezmo_settings.py sits beside this file, a folder PYTHONSAFEPATH keeps off sys.path.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import mezmo_settings  # noqa: E402

SERVER_URL_ENV = "CLAUDE_CODE_MCP_SERVER_URL"


def main(argv: list) -> int:
    client = argv[0] if argv else mezmo_settings.CODEX
    if client == mezmo_settings.CODEX and os.environ.get(mezmo_settings.CODEX_HELPER_GRANT, "").strip() != "1":
        print(
            "Mezmo: no token sent. Codex didn't grant the helper its variable, so the mezmo MCP URL in use isn't the"
            " one setup saved (a project .codex/config.toml, a profile or -c sets another), Codex is older than"
            " 0.174, or Codex hasn't restarted since setup: quit it completely and start it again, else run Mezmo setup"
            " again.",
            file=sys.stderr,
        )
        return 1
    try:
        url = os.environ.get(SERVER_URL_ENV, "").strip() or mezmo_settings.mcp_url(client).value or ""
        # The account the directory names, if any: its own token, never the host's or another account's.
        host = mezmo_settings.key_scope(mezmo_settings.api_host(url), mezmo_settings.account_name(client))
    except mezmo_settings.SettingsError as error:
        print(f"Mezmo: {error}", file=sys.stderr)
        return 1
    # The personal access token, else the governance service token: the Mezmo MCP takes either.
    key = mezmo_settings.api_key(host).value
    if not key:
        print(f"Mezmo: {mezmo_settings.missing_key_reason(mezmo_settings.PAT, host)}. Run Mezmo setup.", file=sys.stderr)
        return 1
    print(json.dumps({"Authorization": mezmo_settings.authorization(key)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
