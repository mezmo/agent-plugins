---
name: off
description: Turn Mezmo Governance off for this Mezmo environment, or the Mezmo ledger off for every environment. Works while governance blocks every Bash and MCP call (a rejected, revoked or missing token), so /mezmo:setup governance can run again. Only the user can run it.
argument-hint: "[governance|ledger]"
disable-model-invocation: true
allowed-tools:
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" off)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" off *)
---

# Turn Mezmo Governance or the ledger off

Claude Code ran this before you saw it, as part of the command, not as a tool call, so a
governance hook that blocks every Bash and MCP call didn't stop it:

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" off $ARGUMENTS`

Tell the user what it printed; if it printed an error, show it. With no argument it turns governance
off; `/mezmo:off ledger` turns the ledger off.

- `governance off for ...`: Bash and MCP calls in the Mezmo environment (and account) it names, the one
  this directory uses, run without a check. Every other environment and account keeps its own setting.
  `/mezmo:setup governance` turns it back on with a working token.
- `ledger off`: no tool call is recorded, in any environment. `/mezmo:setup ledger` turns it back on.

Both switches are in `~/.mezmo/config.json`, shared with the Codex plugin. Don't run any tool here.
