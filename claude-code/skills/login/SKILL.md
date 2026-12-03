---
name: login
description: Sign the Mezmo plugin in to Mezmo through the browser, so governance, the ledger and Mezmo MCP act as the signed-in person with no service key. Use when the user asks to log in, sign in or sign out of Mezmo, or to check whether they are signed in.
argument-hint: "[logout | status] [--mcp-url <Mezmo MCP URL>]"
allowed-tools:
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_oauth.py" login*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_oauth.py" logout*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_oauth.py" status*)
---

# Sign in to Mezmo

The login is for the Mezmo environment of this session's MCP URL: `MEZMO_MCP_URL`, else the
plugin's `mcp_url` option, else production. Each environment keeps its own login. With one, the
governance and ledger hooks and the plugin's Mezmo MCP server send its token instead of a service
key, so decisions and ledger entries name the person who signed in.

Arguments: $ARGUMENTS

## Sign in

With no arguments, or `login`, run this as its own Bash call with a timeout of 330000
milliseconds, since it waits up to five minutes for the browser:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_oauth.py" login
```

Add `--mcp-url <url>` when the user names another environment's MCP URL. The script opens the
browser and prints the sign-in address too: show that address to the user in case the browser
didn't open. When it says the user is signed in, tell them to run `/mcp reconnect all`, so the
Mezmo MCP server picks the login up.

## Sign out, or check

For `logout` or `status`, run the matching command the same way, with `--mcp-url` if the user
gave one, and report what it printed:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_oauth.py" logout
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_oauth.py" status
```

Never print or repeat a token. The script never shows one.
