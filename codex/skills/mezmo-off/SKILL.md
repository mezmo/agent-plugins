---
name: mezmo-off
description: Turn Mezmo Governance off for the Mezmo environment Codex uses, or the Mezmo ledger off for every environment. Only the person can do it, in their own terminal; Codex gives them the command. Use when the user asks to turn Mezmo Governance or the Mezmo ledger off, or when governance blocks every call.
---

# Turn Mezmo Governance or the ledger off

Only the person may take protection away. Never run these commands yourself, inside or outside the
sandbox, and never edit `~/.mezmo` or Codex's `config.toml` to the same effect. The sandbox can't
write `~/.mezmo/config.json` anyway, and without a terminal setup refuses the change and saves
nothing.

Unless the user already said, ask which one: governance (the default) or the ledger. Then ask them
to run the command in their own terminal, outside Codex:

- Governance off, for the Mezmo environment Codex uses now. If its saved MCP URL leads to no
  environment, it turns governance off for every one:

  ```bash
  ~/.mezmo/bin/mezmo-setup --governance off
  ```

- The ledger off, in every environment:

  ```bash
  ~/.mezmo/bin/mezmo-setup --ledger off
  ```

Once Codex setup has run, either one asks for no token, sends nothing to Mezmo and changes nothing
else, so it works while governance blocks every call (a rejected, revoked or missing token). If
`~/.mezmo/bin/mezmo-setup` is missing, give the same command with
`python3 "<plugin root>/mezmo_setup.py"` in its place: setup goes on when it can't write that
launcher. `<plugin root>` is the folder two levels above this file's folder (this file is
`<plugin root>/skills/mezmo-off/SKILL.md`): write its absolute path, quoted.

Give the command as is, with no check first: while governance blocks every call, a check is blocked
too.

Tell the user what the line it prints means:

- `Mezmo Governance is off for <host>`: Codex's tool calls in that Mezmo environment run without a
  check. Every other environment keeps its own setting. The switch is in `~/.mezmo/config.json`,
  shared with the Claude Code plugin, so Claude Code in the same environment runs unchecked too.
  `$mezmo-setup` turns it back on with a working token (`--governance on`).
- `Mezmo Governance is off for every environment`: setup couldn't tell which environment Codex uses,
  so tool calls in every Mezmo environment, by Codex or Claude Code, run without a check.
  `$mezmo-setup` turns it back on, one environment at a time.
- `the ledger is off`: no tool call is sent to the Mezmo ledger, in any environment, by Codex or
  Claude Code. While governance is on, its local audit log, `~/.mezmo/governance-audit.jsonl`, still
  keeps each call with a preview of its output. `~/.mezmo/bin/mezmo-setup --ledger on` turns the
  ledger back on.

Don't run any tool here.
