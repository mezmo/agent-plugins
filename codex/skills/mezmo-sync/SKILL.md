---
name: mezmo-sync
description: Send Mezmo Governance this agent's MCP servers and the tools each one lists, now, without running setup. Use when the user asks Codex to sync, refresh, resend or update its MCP servers, tools or inventory in Mezmo, or added or changed an MCP server and wants Mezmo to see it.
---

# Send Mezmo this agent's MCP servers and tools

With Mezmo Governance on, this also happens in the background when a session starts, but that one
starts a `stdio` server only when it has no tools of it yet. The sync here asks every server again. It
changes no setting and needs no setup: never run or offer setup for it unless its output says to.

**The user runs it themselves, in their own terminal.** Codex's sandbox can't reach the saved token
or the network. Don't try to run it yourself, inside or outside the sandbox.

## 1. Say what it does

Tell the user it starts each `stdio` server Codex has on, as configured and with their permissions,
reads its tools and stops it. That can take 2 minutes, and can download a server's package first. It
sends no header, key, environment variable's value or command argument.

## 2. They run it

Ask the user to run this in a terminal, outside Codex, from the project's folder if the project has
MCP servers of its own:

```bash
~/.mezmo/bin/mezmo-setup --sync
```

`--sync` only syncs: it doesn't run setup. If the command doesn't exist, Mezmo was never set up here:
offer the `mezmo-setup` skill, which ends with this same sync.

## 3. Explain what it printed

Ask what it printed. The first line says whether Mezmo has the inventory, and each line after it names
one MCP server, its transport, whether it answered, and how many tools it lists.

- `needs_auth`: the server wants a sign-in that Codex holds. The sync never uses it, so the server's
  tools stay unknown to Mezmo.
- `couldn't be started`, or `took too long to answer`: check that server's command in `config.toml`.
- `not contacted`: the server comes from a project the user hasn't trusted, or its address or headers
  need a value the sync doesn't have.
- `Mezmo Governance is off`: the inventory belongs to the agent governance registers. Offer the
  `mezmo-setup` skill.
- `HTTP 404`: Mezmo has no agent for this machine, or no inventory yet. If governance works, the user
  can try again later.
