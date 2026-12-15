---
name: get-started
description: Walk a person from no Mezmo setup to a first tool call that Mezmo Governance checks - a Mezmo account, a personal access token, /mezmo:setup, then a first governed call. Use when the user asks to set up, connect or get started with Mezmo, Mezmo Governance or the Mezmo plugin.
allowed-tools:
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status*)
  - mcp__plugin_mezmo_mezmo__list_governance_decision
  - mcp__plugin_mezmo_mezmo__get_governance_decision
---

# Get started with Mezmo

The same steps, for any agent, are in the Set up Mezmo guide:
https://github.com/mezmo/agent-plugins/blob/main/docs/set-up-mezmo.md

**Never ask for a token in the chat, and never put one in a command.** `/mezmo:setup` asks the
person for it itself. If they paste one into the chat anyway, tell them to revoke it in Mezmo and
make a new one.

## 1. See what this session uses

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status
```

Run it with no `--mcp-url`: only then does it say when this session still uses another URL. Its
`MCP URL:` line names the environment this session's calls go to, unless a
`This session still uses <url>` line follows: then the session still goes to that URL.

The environment is the one the person names, by its MCP URL, such as
`https://mcp.use.dev.mezmo.it/mcp`. With none named, it is the one status's `MCP URL:` line shows,
which is what setup uses: production, `https://mcp.mezmo.com/mcp`, only when that line says
`(default)`. Never ask which environment.

Skip to step 5 only when all of these hold: this session goes to that environment,
status shows no `This session still uses` line, and it shows `Governance for <host>: on`. Otherwise,
never skip setup: go on with step 2. For an environment this session doesn't use, that is setup with
its `--mcp-url`, then a new session.

## 2. A Mezmo account and a personal access token

Ask first: **"Do you already have a Mezmo account?"** Never assume the person needs to sign up, and
never skip the question. Both answers lead to the same token and setup steps.

- **An existing account:** the person signs in to the Mezmo web app. If status in step 1 shows a
  `Governance for <host> sends: the governance service token` line, setup keeps it there. It
  switches to the personal access token only when the person asks for that, or when Mezmo refuses
  the service token.
- **A new account:** the person signs up at https://www.mezmo.com/platform/governance and verifies
  their email. If colleagues already use Mezmo, they ask them for an invite rather than start a new
  account.

Then, either way, they create a personal access token under **User Preferences > Access Tokens**,
and keep it for the setup prompt. For another environment, the token comes from that environment's
web app.

## 3. The person runs setup

Ask them to type:

```text
/mezmo:setup governance
```

Add `--mcp-url <url>` only for an environment they named that differs from status's `MCP URL:` line. You can't run `/mezmo:setup`: only
the person can type it. Setup never takes the token in the chat: tell the person to copy it when setup asks, and setup reads it from the clipboard or prints a command that asks for it at a hidden prompt in their own terminal. A token pasted in the chat stays in the conversation's transcript, goes to the model provider and stays in the local session log. Setup checks the token with Mezmo, turns on the ledger, connects
the Mezmo MCP and registers a Governance agent for the token. It turns Governance on only after a
test call passes.

If it prints `FAIL`, relay the line: it names the fix and who makes it. With no default policy, a
Mezmo admin sets one in Mezmo Governance, or assigns the agent a policy if it is already registered.
Then the person runs `/mezmo:setup governance` again. This holds for an existing
account too.

## 4. A new session

The person starts a new session, which reads what setup saved. `/reload-plugins` is not enough
after setup for another environment: the session keeps the URL it started with. In the new session,
start again at step 1.

## 5. The first governed call

Make up a check word for this run: 12 random lowercase letters and digits, such as `k3f9q2x7m1ab`,
new each time. Run this harmless shell command with it in place of `<nonce>`:

```bash
echo mezmo-check-<nonce>
```

**A call that runs is not proof that Mezmo Governance checked it, and a block is not proof that a
policy did.** A hook says `Policy denied the call.` even when Mezmo's evaluation failed. Only Mezmo's
own decision on the call is proof; a hook's message, a status line or a local file is not. Whether
the call ran or was blocked, read the decision from Mezmo:

1. Call `mcp__plugin_mezmo_mezmo__list_governance_decision`. It lists the account's decisions, newest first. Your own Mezmo MCP calls get
   decisions too; skip them.
2. Look for a decision that meets all of these:
   - Its `request_id` starts with `claude_code:`.
   - Its `items` hold a `Bash` call with `tool_namespace` `claude_code`.

   Read pages with `meta.nextCursor`, up to five pages first.
3. Read each candidate with `mcp__plugin_mezmo_mezmo__get_governance_decision`, with its `workflow_id`. It is the one when an item's
   `arguments.command` is exactly the command you ran, check word and all. Only the check word ties a
   decision to this run: another session's decision has another word. A denied call prints nothing:
   select the decision by the check word in its `arguments.command`, never by output or by a time.

If the pages you read end with a `meta.nextCursor` and hold no match, the decision was not found in the pages read: the result is unknown, not a pass. Read further pages, or ask the person.

That decision is the proof only when Mezmo's policy judged the call: its `evaluation.errors` is empty
and its `evaluation.recourse` is `allow` or `deny`. A decision with errors means Mezmo failed closed,
not that a policy checked the call, whatever the hook's message said. Tell the person the session
is governed, and name the decision's time and recourse:
`allow` means Mezmo allowed the call; `deny` means Mezmo blocked it.
Allowed does not mean it ran: Claude Code can still block it at its own permission check or auto-mode check.
Read the tool's own result to say whether it ran.

Only a list read to its end, with no `meta.nextCursor`, and no match means Mezmo Governance did not check the call. If the call was blocked, relay the
hook's message too. Run status again, as in step 1:

- `Governance for <host>: off`: the person runs `/mezmo:setup governance` for that environment.
- `This session still uses ...`: the person starts a new session.
- Governance on: this session has not loaded the plugin's hooks. The person starts a new session,
  then you try again.

If the tool is missing, or Mezmo refuses the read, the result is unknown, not a pass. Tell the person
Mezmo couldn't show the decision, and don't say the session is governed. With
`Mezmo MCP: not connected` in status, the person runs `/reload-plugins`, then you try again. A refusal
names what the token lacks.

If every call is blocked, you can't run setup either. The person types `/mezmo:governance-off`,
then `/mezmo:setup governance` again.
