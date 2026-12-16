---
name: mezmo-off
description: Turn Mezmo Governance off for the Mezmo environment Codex uses (for every environment when its MCP URL leads to none), or the Mezmo ledger off for every environment. Only the person can do it, in their own terminal; Codex gives them the command. Use when the user asks to turn Mezmo Governance or the Mezmo ledger off, or when governance blocks every call.
---

# Turn Mezmo Governance or the ledger off

Only the person may take protection away. Never run these commands yourself, inside or outside the
sandbox, and never edit `~/.mezmo` or Codex's `config.toml` to the same effect. The sandbox can't
write `~/.mezmo/config.json` anyway, and without a terminal setup refuses the change and saves
nothing.

Unless the user already said, ask which one: governance (the default) or the ledger. Then ask them
to run the command in their own terminal, outside Codex:

- Governance off, for the Mezmo environment Codex uses now: the one the `[mcp_servers.mezmo]` URL
  in Codex's `config.toml` leads to (production's without one):

  ```bash
  ~/.mezmo/bin/mezmo-setup --governance off
  ```

- The ledger off, in every environment:

  ```bash
  ~/.mezmo/bin/mezmo-setup --ledger off
  ```

Once Codex setup has run, either one asks for no token, sends nothing to Mezmo and changes nothing
else, so it works while governance blocks every call (a rejected, revoked or missing token).

`~/.mezmo/bin/mezmo-setup` can be missing while Mezmo is on: after a file install, or when setup
could not write it (it warned). Then give the same flags to the setup script the person has:
`~/.codex/hooks/mezmo_setup.py` after a file install, else the plugin's copy at
`<plugin root>/mezmo_setup.py`, where `<plugin root>` is the folder two levels above this file's
folder: this file is `<plugin root>/skills/mezmo-off/SKILL.md`.

Give the command as is, with no check first: while governance blocks every call, a check is blocked
too.

Tell the user what the line it prints means:

- `Mezmo Governance is off for <host>`: Codex's tool calls in that Mezmo environment run without a
  check. Every other environment keeps its own setting. The switch is in `~/.mezmo/config.json`,
  shared with the Claude Code plugin, so Claude Code in the same environment runs unchecked too.
  `$mezmo-setup` turns it back on with a working token (`--governance on`).
- `Mezmo Governance is off for every environment`: Codex's MCP URL
  leads to no Mezmo environment, so setup can't tell which one to turn off. It turns governance
  off in all of them, for Codex and Claude Code, as Claude Code's `/mezmo:off` does: otherwise the
  hooks would block every call. Fix the URL, then turn governance back on in each environment that had it:
  `~/.mezmo/bin/mezmo-setup --governance on`, with `--mcp-url <url>` for an environment Codex doesn't
  use now.
- `the ledger is off`: no tool call is recorded, in any environment, by Codex or Claude Code.
  `~/.mezmo/bin/mezmo-setup --ledger on` turns it back on.

Don't run any tool here.
