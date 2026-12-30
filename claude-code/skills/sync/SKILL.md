---
name: sync
description: Send Mezmo this agent's MCP servers and the tools each one lists, now. It starts each stdio server once to read its tools. Only the user can run it.
disable-model-invocation: true
allowed-tools:
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_inventory.py" claude_code --now)
  - Bash(true)
---

# Send Mezmo this agent's MCP servers and tools

Claude Code ran this before you saw it, as part of the command, not as a tool call:

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_inventory.py" claude_code --now || true`

Tell the user what it printed: the first line says whether Mezmo has the inventory, and each line
after it names one MCP server, its transport, whether it answered, and how many tools it lists.

- `needs_auth`: the server wants a sign-in that Claude Code holds. This command never uses it, so
  the server's tools stay unknown to Mezmo.
- `stdio` servers: this command starts each one the user has approved, as configured and with the user's
  permissions, reads its tools and stops it. The sync at session start does this only for
  a server whose tools it doesn't have yet. `port N is taken` means another program has the port the server wants.
  Never start one yourself.
- `not contacted`: the server comes from a project the user hasn't approved, or its address or
  headers need a value this command doesn't have.
- `Mezmo Governance is off`: the inventory belongs to the agent governance registers. Offer
  `/mezmo:setup governance`.
- `HTTP 404`: Mezmo has no agent for this machine, or no inventory yet. If governance works, the
  user can try again later.

Nothing it sends holds a header, a key, or the value of an environment variable. Don't run any tool
here.
