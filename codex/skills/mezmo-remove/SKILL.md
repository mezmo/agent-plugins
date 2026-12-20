---
name: mezmo-remove
description: Undo the Mezmo setup for Codex - turn off the Mezmo ledger, Mezmo MCP and Mezmo Governance and delete their saved tokens and settings. Only the person can do it, in their own terminal; Codex gives them the command. Use when the user asks to remove, uninstall or undo the Mezmo setup.
---

# Remove the Mezmo setup

Only the person may take protection away. Never run these commands yourself, inside or outside the
sandbox, and never edit `~/.mezmo`, Codex's `config.toml` or its `.env` to the same effect. The
sandbox can't write them anyway.

Ask the user to run this in their own terminal, outside Codex:

```bash
~/.mezmo/bin/mezmo-setup --remove
```

It deletes `~/.mezmo/config.json`, so the ledger, the Mezmo MCP and governance are all off, for
Codex and for the Claude Code plugin, which shares that file. It deletes the tokens saved for the
Mezmo environment Codex uses now, the `[mcp_servers.mezmo]` table setup wrote, and the line setup
added to Codex's `.env`. It backs up `config.toml` first and prints where. Tokens saved for other
Mezmo environments stay. A table setup did not write stays too: it says so.

If `~/.mezmo/bin/mezmo-setup` is missing, give the same command with
`python3 "<plugin root>/mezmo_setup.py"` in its place: setup goes on when it can't write that
launcher. `<plugin root>` is the folder two levels above this file's folder (this file is
`<plugin root>/skills/mezmo-remove/SKILL.md`): write its absolute path, quoted.

## Tell the user

- Quit Codex completely and start it again for the change to apply: Codex reads `config.toml` and
  its `.env` only when it starts.
- Uninstalling the plugin doesn't remove `~/.mezmo`, the saved tokens or the table in
  `config.toml`. That's why this command exists.
- Show what the command printed. A `FAIL` line names what stayed and why.
