# The first governed call

Follow this in a session started after setup, where status shows `Governance for <host>: on` and no
`This session still uses` line. The same steps, for any agent, are in the Set up Mezmo guide:
https://github.com/mezmo/agent-plugins/blob/main/docs/set-up-mezmo.md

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
hook's message too. Run status again, with no `--mcp-url`:

- `Governance for <host>: off`: ask the person whether to turn it on for that environment, then do it with
  the setup skill's step 5.
- `This session still uses ...`: the person starts a new session.
- Governance on: this session has not loaded the plugin's hooks. The person starts a new session,
  then you try again.

If the tool is missing, or Mezmo refuses the read, the result is unknown, not a pass. Tell the person
Mezmo couldn't show the decision, and don't say the session is governed. With
`Mezmo MCP: not connected` in status, the person runs `/reload-plugins`, then you try again. A refusal
names what the token lacks.

If every call is blocked, you can't run setup either: its steps are Bash calls. The person types
`/mezmo:off`, then asks for setup with governance again.
