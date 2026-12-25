---
name: mezmo-test
description: Check the Mezmo setup for Codex - the MCP URL in effect and the Mezmo environment it leads to, whether the ledger and Mezmo Governance are on, which tokens are saved and which one governance sends, the Codex MCP entry, and whether this session has the Mezmo MCP tools. Use when the user asks why Mezmo Governance blocked a call, whether the Mezmo ledger, governance or MCP works, or why Codex data is missing in Mezmo.
---

# Test the Mezmo setup

The plugin root is the folder two levels above this file's folder: this file is
`<plugin root>/skills/mezmo-test/SKILL.md`. Below, `<plugin root>` stands for that folder's
absolute path. Write it out in each command, quoted. Never show it to the user.

## 1. Show the settings in effect

Run this inside the sandbox. It reads only, never prints a token and sends nothing:

```bash
python3 "<plugin root>/mezmo_setup.py" --status
```

If the user named another Mezmo environment, add `--mcp-url <url>`.

Inside the sandbox Codex can't read the macOS Keychain or the Linux keyring, so a token line may say
`can't be checked from here`. To see the tokens, ask the user to run the same check in their own
terminal, outside Codex:

```bash
~/.mezmo/bin/mezmo-setup --status
```

Add the same `--mcp-url <url>` here if the user named another environment.

## 2. Explain the results

| What you see | What to tell the user |
| --- | --- |
| `MCP URL: ... (default, nothing saved)` | Production. Every call goes to `api.mezmo.com`. |
| `MCP URL: ... (from --mcp-url)` | The environment the user named. It shows only what is saved for it; Codex still uses the one in its `config.toml`, and step 3 checks that one. To move, run `$mezmo-setup` with the other environment. |
| `MCP URL: ... (from ...)`, any other source | Codex's `config.toml` points Codex at that Mezmo environment, with that environment's tokens. To move, run `$mezmo-setup` with the other environment. |
| `not set up` | Run `$mezmo-setup`. |
| `FAIL: ... config.json can't be read` | The ledger is off and governance blocks every call. Fix or delete `~/.mezmo/config.json`, then run `$mezmo-setup`. |
| `ledger: off` | No tool call is sent to the Mezmo ledger, by Codex or Claude Code. While governance is on, its local audit log, `~/.mezmo/governance-audit.jsonl`, still keeps each call with a preview of its output. `~/.mezmo/bin/mezmo-setup --ledger on` turns the ledger back on. |
| `Output kept for: ...` with a warning | Say it plainly: the user added tools, so whatever they print, secrets included, is stored in the ledger, on the user's responsibility. `--keep-output-for default` undoes it. |
| `governance for <host>: off` | Codex's tool calls in this Mezmo environment run without a check. `$mezmo-setup` turns it on. |
| `also on for: ...` | Governance is on in those other Mezmo environments. |
| `personal access token for <host>: saved in ...` | A token is saved for this environment. Only Mezmo's own answer proves it works: see step 3. |
| `... can't be checked from here, as inside Codex's sandbox` | Expected inside Codex. Read the line from the user's own terminal (step 1). |
| `... none saved` | Create a token in Mezmo under **User Preferences > Access Tokens**, then run `$mezmo-setup`. |
| `... can't be used: ...` | The store or the key file can't be read. Tell the user the fix the line names. |
| `governance for <host> sends: ...` | The token governance sends here. `, while it is saved` means no choice is recorded: the service key goes while it is saved, else the personal access token. |
| `FAIL: governance is on, but ...` | For the environment Codex uses (no `--mcp-url`): every tool call is blocked. Codex can't run setup either, so tell the user to turn governance off themselves (`$mezmo-off`), fix what the line names, then run `$mezmo-setup` again. For an environment the user named, this session isn't blocked: fix what the line names, then run `$mezmo-setup` for that environment. |
| `Codex MCP: not set up in ...` | The Mezmo MCP is off for Codex. Run `$mezmo-setup`. |
| `Codex MCP: ... (not written by setup)` | Someone added a `mezmo` MCP server by hand. Setup replaces it only with `--replace-mcp`. |
| `FAIL: the mezmo entry ... is from an older setup` | The entry sends the token to any URL a profile, a project's `.codex/config.toml` or `-c` sets for `mezmo`. Run `$mezmo-setup` again, then quit Codex completely and start it again. |
| `FAIL: ... doesn't set MEZMO_CODEX_HELPER` | The Mezmo MCP gets no token. Run `$mezmo-setup` again, then quit Codex completely and start it again. |

## 3. Check the session

1. Check whether this session has the Mezmo MCP tools: whether a tool of the `mezmo` MCP server named
   `get_investigation` is among your tools. Don't call it. If not, tell the user to quit Codex
   completely and start it again, then trust the Mezmo hooks in `/hooks`.
2. If the workspace is a clone of the plugin's repository (it has a `mezmo-governance` script at its
   root), run `./mezmo-governance doctor codex` there: it checks the hooks' trust, the tokens, the
   ledger and the MCP connection.
3. With governance on, the only proof that Mezmo Governance checks this session is Mezmo's own
   decision on a call: follow step 7 of `$mezmo-setup`, with its check word. A call that runs, a
   block, a hook's message or a status line is not proof.
