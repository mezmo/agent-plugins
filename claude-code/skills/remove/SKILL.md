---
name: remove
description: Undo the Mezmo setup for Claude Code - turn off the Mezmo ledger, Mezmo MCP and Mezmo Governance and delete their saved tokens, point one directory back at the default Mezmo environment, or stop sending telemetry to Mezmo.
argument-hint: "[mezmo|here|telemetry|all]"
disable-model-invocation: true
allowed-tools:
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" remove*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" remove*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" status)
---

# Remove the Mezmo setup

Arguments: $ARGUMENTS

Unless the arguments already say, ask what to remove: the ledger, MCP and governance; only this
directory's Mezmo environment; telemetry; or all of them.

## The ledger, MCP and governance

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" remove
```

This deletes `~/.mezmo/config.json`, so the ledger, Mezmo MCP and governance are all off, here and in
the Codex plugin, which shares that file. It deletes the tokens saved for the current environment, and
removes `MEZMO_MCP_URL` from the user's settings.
Tokens saved for other environments and accounts stay: running `/mezmo:remove` in a directory
pointed at one (or naming the account) deletes those tokens too.

If it exits 1 because other agents, such as Cursor, are set up from that file, nothing was removed.
Show the user the uninstall command it prints, and don't delete the file by hand: those agents
would then block every tool call.

## Only this directory's environment

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" remove --here
```

This removes `MEZMO_MCP_URL` from this directory's `.claude/settings.local.json`, so it uses the
user's environment again. Nothing else changes.

## Telemetry

1. Run:

   ```bash
   python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" remove
   ```

2. Read the exit code:

   - **0**: tell the user which keys were removed and where the backup is. Settings for other exporters, such as `console`, and `OTEL_RESOURCE_ATTRIBUTES` stay in place.
   - **4**: the settings don't point at Mezmo, so nothing was removed. Show the user what `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" status` reports. Run again with `--force` only if they ask for every OTLP setting to be removed.
   - **1**: show the error.

## Tell the user

- Start a new Claude Code session, or run `/reload-plugins`, for the change to apply; telemetry
  changes apply in a new session.
- Uninstalling the plugin doesn't remove `~/.mezmo`, the saved tokens or the telemetry settings.
  That's why this command exists.
- A `MEZMO_MCP_URL` in managed settings, or set in the shell, has to be removed where it was set.
