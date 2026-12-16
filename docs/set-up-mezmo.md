# Set up Mezmo

This page is for an agent asked to "set up Mezmo". Follow it in order. It
gets the person from no Mezmo plugin to a first tool call that Mezmo
Governance checks.

Three rules hold throughout:

- **Never ask for a token in the chat, and never put one in a command.**
  Setup asks the person for the token itself. Codex asks at a prompt that shows nothing. Claude Code reads it from the clipboard, or from a hidden prompt the person runs in their own terminal (see the Claude Code steps). If the
  person pastes a token into the chat anyway, tell them to revoke it in
  Mezmo and make a new one.
- **A call that runs is not proof that Mezmo Governance checked it.** Only
  Mezmo's own decision on the call is proof: read it through the Mezmo MCP,
  as [section 3](#3-the-first-governed-call) says. A local file or a status
  line is not proof.
- **Connect and protect; never weaken.** In Claude Code you run setup
  yourself, through the plugin's `setup` skill, which asks the person
  before it writes. In Codex, setup runs in the person's own terminal:
  hand them the command. Turning Governance or the ledger off, removing
  the setup, and moving to an environment or account that Governance
  doesn't check are for the person alone. Give them the command, and
  never run it for them.

[All plugins](https://github.com/mezmo/agent-plugins#readme) lists every
agent and framework Mezmo supports.

## 1. Which agent is this?

- Claude Code: go to [Claude Code](#claude-code).
- Codex: go to [Codex](#codex).
- Any other agent or framework: go to [Other agent](#other-agent).

## 2. A Mezmo account and a personal access token

The Claude Code and Codex plugins can run on one personal access token.
A Mezmo service key (`sts_...`) works too: the plugin's README says how
to set one up. One flow serves both kinds of person; it forks only here.

1. **Ask first: "Do you already have a Mezmo account?"** Never assume
   the person needs to sign up, and never skip the question.
2. **An existing account:** the person signs in to the Mezmo web app.
   - If status shows a
     `Governance for <host> sends: the governance service token` line,
     setup keeps it there. It switches to the personal access token only
     when the person asks for that, or when Mezmo refuses the service
     token.
3. **A new account:** the person signs up at
   [mezmo.com/platform/governance](https://www.mezmo.com/platform/governance)
   and verifies their email. If colleagues already use Mezmo, they ask
   them for an invite rather than start a new account.
4. **Both paths:** the person creates a personal access token under
   **User Preferences > Access Tokens**, and keeps it for setup. Setup
   checks the token with Mezmo and registers an agent for it, named for
   the person and their machine. Then the first governed call follows.

For another Mezmo environment, such as dev, the token comes from that
environment's web app, and setup needs its MCP URL, such as
`https://mcp.use.dev.mezmo.it/mcp`. Use another environment only when the
person names it.

## 3. The first governed call

Make it once setup is done, in a session started after setup, as each
agent's section says.

1. Make up a check word for this run: 12 random lowercase letters and
   digits, such as `k3f9q2x7m1ab`, new each time. Run this harmless shell
   command with it in place of `<nonce>`:

   ```bash
   echo mezmo-check-<nonce>
   ```

   Whether it runs or is blocked, the outcome proves nothing. A hook's
   message is never proof either way: it says `Policy denied the call.`
   even when Mezmo's evaluation failed.
2. Read Mezmo's decision on it, whether it ran or was blocked. Call the
   Mezmo MCP tool `list_governance_decision`: it lists the account's decisions, newest
   first. Your own Mezmo MCP calls get decisions too; skip them. Look for a
   decision that meets all of these:
   - Its `items` hold a `Bash` call with your agent's `tool_namespace`:
     `claude_code` for Claude Code, `codex` for Codex.
   - Its `request_id` starts with `claude_code:` in Claude Code, or
     `codex:` in Codex.

   Read pages with `meta.nextCursor`, up to five pages first. Read each
   candidate with `get_governance_decision`, with its `workflow_id`. It is the one when an item's `arguments.command` is
   exactly the command you ran, check word and all. Only the check word
   ties a decision to this run: another session's decision has another
   word. A denied call prints nothing: select the decision by the check
   word in its `arguments.command`, never by output or by a time.
   If the pages you read end with a `meta.nextCursor` and hold no match,
   the decision was not found in the pages read: the result is unknown,
   not a pass. Read further pages, or ask the person.
3. That decision is the proof only when Mezmo's policy judged the call:
   its `evaluation.errors` is empty and its `evaluation.recourse` is
   `allow` or `deny`.
   `allow` means Mezmo allowed the call; `deny` means Mezmo blocked it.
   Allowed does not mean it ran: the agent can still block it. Read the
   tool's own result to say whether it ran. A decision with errors means
   Mezmo failed closed, not that a policy checked the call, whatever the
   hook's message said.
4. Only a list read to its end, with no `meta.nextCursor`, and no match
   means Mezmo Governance did not check the call. The agent's section
   says why, and the fix. If the call was blocked, relay the hook's
   message too.
5. If the tool is missing or Mezmo refuses the read, the result is
   unknown, not a pass. Tell the person Mezmo couldn't show the decision,
   and don't say the session is governed. The agent's section says the fix.

## Claude Code

Needs Python 3.9 or later and Claude Code 2.1.295 or later.

1. **Install the plugin**, unless `/mezmo:setup` already exists in this
   session. From a shell:

   ```bash
   claude plugin marketplace add mezmo/agent-plugins
   claude plugin install mezmo@mezmo
   ```

   Or, inside Claude Code, the person types:

   ```text
   /plugin marketplace add mezmo/agent-plugins
   /plugin install mezmo@mezmo
   ```

   Then the person runs `/reload-plugins`, or starts a new session.
2. **See what this session uses.** Run the plugin's status, with no
   `--mcp-url`: the `setup` skill gives the command. Its `MCP URL:`
   line names the environment this session's calls go to, unless a
   `This session still uses <url>` line follows: then the session still
   goes to that URL. The environment is the one the person named; with
   none named, the one on the `MCP URL:` line, which is what setup uses
   (production only when that line says `(default)`). When this session
   goes to that environment, with no `This session still uses` line, and
   status shows `Governance for <host>: on`, go straight to step 7.
   Otherwise, never skip setup: go on with step 3.
3. **The account and the token**, as in section 2: ask the account
   question first.
4. **Run setup.** Use the plugin's `setup` skill with the argument
   `governance`. The person can also type it:

   ```text
   /mezmo:setup governance
   ```

   For another environment, add `--mcp-url <url>`, with a URL the person
   gave you; for this directory only, add `--here`. The skill shows what
   it will write and asks the person before it goes on. Setup never takes the token in the chat: tell the person to copy it when setup asks, and setup reads it from the clipboard or prints a command that asks for it at a hidden prompt in their own terminal. A token pasted in the chat stays in the conversation's transcript, goes to the model provider and stays in the local session log. Setup checks the token with Mezmo, turns on the ledger, connects the Mezmo MCP and registers a
   Governance agent for the token, with no policy of its own. It turns
   Governance on only after a test call passes.
5. **If setup prints `FAIL`**, relay the line: it names the fix and who
   makes it. With no default policy, a Mezmo admin sets one in Mezmo
   Governance, or assigns the agent a policy if it is already
   registered. Then run setup again.
   This holds for an existing account too.
6. **A new session.** The person starts a new session, which reads what
   setup saved. `/reload-plugins` is not enough after setup for another
   environment: the session keeps the URL it started with. In the new
   session, start again at step 2.
7. **Make the first governed call and read Mezmo's decision**, as in
   [section 3](#3-the-first-governed-call). The tools are
   `mcp__plugin_mezmo_mezmo__list_governance_decision` and
   `mcp__plugin_mezmo_mezmo__get_governance_decision`. If Mezmo has no
   decision for the call, run status again, with no `--mcp-url`:
   - `Governance for <host>: off`: ask the person whether to turn it on
     for that environment, then run setup again with `governance`.
   - `This session still uses ...`: the person starts a new session.
   - Governance on: this session has not loaded the plugin's hooks. The
     person starts a new session, then you try again.
   - `Mezmo MCP: not connected`, so the decision can't be read: the
     person runs `/reload-plugins`, then you try again.

If every call is blocked, Claude can't run setup either. The person types
`/mezmo:off`, then asks for setup again, or types
`/mezmo:setup governance`.

Details: [Claude Code plugin](https://github.com/mezmo/agent-plugins/tree/main/claude-code).

## Codex

Needs Codex 0.174.0 or later.

1. **Install the plugin**, unless Codex has the `mezmo-setup` skill. From a
   shell:

   ```bash
   codex plugin marketplace add mezmo/agent-plugins
   codex plugin add mezmo@mezmo
   ```

   If `codex plugin list` shows `mezmo-governance@mezmo`, the plugin's old
   name, move to the new one first, even though Codex has the skill:
   [Upgrading](https://github.com/mezmo/agent-plugins/tree/main/codex#upgrading).

   Then the person starts Codex again.
2. **The account and the token**, as in section 2: ask the account
   question first.
3. **The person runs setup in their own terminal, outside Codex.** Codex's
   sandbox can't save the token. Ask them to run:

   ```bash
   ~/.mezmo/bin/mezmo-setup --governance on
   ```

   For another environment, add `--mcp-url <url>`. If that file doesn't
   exist yet, or the old plugin wrote it, the `mezmo-setup` skill gives the
   first-run command. Setup asks for the token at a prompt that shows
   nothing.
4. **If setup prints `FAIL`**, relay the line: it names the fix and who
   makes it. With no default policy, a Mezmo admin sets one in Mezmo
   Governance, or assigns the agent a policy if it is already
   registered. Then the person runs setup again. This holds for an
   existing account too.
5. The person quits Codex completely and starts it again, runs `/hooks`,
   and trusts the five Mezmo hooks. Until then, Codex skips them.
6. **Make the first governed call and read Mezmo's decision**, as in
   [section 3](#3-the-first-governed-call). The tools are the `mezmo` MCP
   server's `list_governance_decision` and `get_governance_decision`.
   - No decision for the call: the person trusts the five Mezmo hooks in
     `/hooks`, or turns Governance on for this environment with setup.
     The `mezmo-setup` skill's `--status` shows whether it is on.
   - The tools are missing: an earlier setup turned on only the ledger
     tools. The person runs setup again, as in step 3, then quits Codex
     completely and starts it again.

Details: [Codex plugin](https://github.com/mezmo/agent-plugins/tree/main/codex).

## Other agent

What each agent gets, and why a feature is missing, is in the
[feature table](https://github.com/mezmo/agent-plugins#what-each-agent-gets).

Cursor, Antigravity CLI, Copilot, Goose, Droid, Windsurf, Pi and OpenCode
get the ledger, Mezmo Governance and, except Antigravity CLI and Pi, the
Mezmo MCP. Hand the person `./mezmo-governance setup <agent>` to run in
their own terminal, from a checkout of the repository: it asks for the
personal access token at a prompt that shows nothing. Gemini CLI and the
SDKs get Mezmo Governance only, with a Governance service account token.
Follow the README for the agent:

- Coding agents:
  [Cursor](https://github.com/mezmo/agent-plugins/tree/main/cursor),
  [Gemini CLI](https://github.com/mezmo/agent-plugins/tree/main/gemini-cli),
  [Antigravity CLI](https://github.com/mezmo/agent-plugins/tree/main/antigravity),
  [Copilot](https://github.com/mezmo/agent-plugins/tree/main/copilot),
  [Goose](https://github.com/mezmo/agent-plugins/tree/main/goose),
  [Droid](https://github.com/mezmo/agent-plugins/tree/main/droid),
  [Windsurf](https://github.com/mezmo/agent-plugins/tree/main/windsurf),
  [Pi](https://github.com/mezmo/agent-plugins/tree/main/pi),
  [OpenCode](https://github.com/mezmo/agent-plugins/tree/main/opencode).
- Agent SDKs:
  [Claude Agent SDK](https://github.com/mezmo/agent-plugins/tree/main/claude-agent-sdk),
  [LangChain](https://github.com/mezmo/agent-plugins/tree/main/langchain),
  [OpenAI Agents SDK](https://github.com/mezmo/agent-plugins/tree/main/openai-agents),
  [Mastra](https://github.com/mezmo/agent-plugins/tree/main/mastra).
- [Strands (Python)](https://github.com/mezmo/agent-plugins/tree/main/strands)
  can also record the ledger. Its README says which token each feature
  takes.

For Gemini CLI and the SDKs, the person sets the token in their own
shell, read from their key store, as the README says. Don't ask for it.

## Rules after setup

Setup registers the agent with no policy, so the account's default
policy decides its calls. To draft starter rules, the person runs
`./mezmo-governance policy apply` from a clone of this repository, with
their own personal access token in `MEZMO_GOVERNANCE_ADMIN_KEY`. By
itself it prints a plan and changes nothing. With `--yes` it opens a
draft in Mezmo, writes the rules into it and stops. It never publishes,
creates or assigns a policy. Only the person who opened a draft can
accept it, so the person runs `--yes` with their own key and accepts the
draft in Mezmo, signed in as themselves. Never run `policy apply`
yourself, and never hold their admin key. See
[Set up rules](https://github.com/mezmo/agent-plugins#set-up-rules).

## Skills without the plugin

The Mezmo MCP serves skills, such as `investigate-error-spike`, to agents
that don't have the plugin. Claude Code 2.1.331 or later reads them.
