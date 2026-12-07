---
name: governance-off
description: Turn Mezmo Governance off for Claude Code when it blocks every Bash and MCP call (a rejected, revoked or missing service token), so /mezmo:setup governance can run again. Only the user can run it.
disable-model-invocation: true
allowed-tools:
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --governance off)
---

# Turn Mezmo Governance off

Claude Code ran this before you saw it, as part of the command, not as a tool call, so the
governance hook that blocks every Bash and MCP call didn't stop it:

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --governance off`

Tell the user what it printed. If it starts with `ok`, governance is off, so Bash and MCP calls run
without a check: the setting is in `~/.mezmo/config.json`, shared with the Codex plugin. To turn it
back on with a working service token, run `/mezmo:setup governance`. If it printed an error, show it.
Don't run any tool here.
