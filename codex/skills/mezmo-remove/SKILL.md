---
name: mezmo-remove
description: Undo the Mezmo setup for Codex - turn off the Mezmo ledger, Mezmo MCP, Mezmo Governance and telemetry and delete their saved tokens and settings. Only the person can do it, in their own terminal; Codex gives them the command. Use when the user asks to remove, uninstall or undo the Mezmo setup.
---

# Remove the Mezmo setup

Only the person may take protection away. Never run these commands yourself, inside or outside the
sandbox, and never edit `~/.mezmo`, Codex's `config.toml` or its `.env` to the same effect. The
sandbox can't write them anyway.

Unless the user already said, ask what to remove: everything, or only telemetry.

## Everything

Ask the user to run this in their own terminal, outside Codex:

```bash
~/.mezmo/bin/mezmo-setup --remove
```

It deletes `~/.mezmo/config.json`, so the ledger, the Mezmo MCP and governance are all off, for
Codex and for the Claude Code plugin, which shares that file. It deletes the tokens saved for the
Mezmo environment Codex uses now, the `[mcp_servers.mezmo]` and `[otel]` tables setup wrote, the
ingestion key, and the line setup added to Codex's `.env`. It backs up `config.toml` first and prints where. Tokens saved for other
Mezmo environments stay. A table setup did not write stays too: it says so.

`~/.mezmo/bin/mezmo-setup` can be missing while Mezmo is on: after a file install, or when setup
could not write it (it warned). Then give the same flags to the setup script the person has:
`~/.codex/hooks/mezmo_setup.py` after a file install, else the plugin's copy at
`<plugin root>/mezmo_setup.py`, where `<plugin root>` is the folder two levels above this file's
folder: this file is `<plugin root>/skills/mezmo-remove/SKILL.md`. The same script with `--status` says whether anything is on.

## Only telemetry

```bash
~/.mezmo/bin/mezmo-setup --telemetry off
```

It deletes the `[otel]` table setup wrote and the ingestion key it saved. The ledger, the Mezmo MCP
and governance stay as they are.

## Tell the user

- Quit Codex completely and start it again for the change to apply: Codex reads `config.toml` and
  its `.env` only when it starts.
- Uninstalling the plugin doesn't remove `~/.mezmo`, the saved tokens or the tables in
  `config.toml`. That's why this command exists.
- Show what the command printed. A `FAIL` line names what stayed and why.
