# Security Policy

## Safety boundary

These plugins decide whether an agent may run a tool, so a bug that lets a
denied call run is a vulnerability. So is a crash, a timeout or an unreadable
reply that lets a call run in an agent the README lists as failing closed.

The plugins do not sandbox tools or undo what a tool changed. Mezmo decides
from the tool name and its arguments; what the tool then does is up to the
agent and the machine it runs on.

Known limits, not vulnerabilities:

- Codex, Gemini CLI, Droid and GitHub Copilot run the tool when the hook
  times out (see their READMEs). In Codex, Gemini CLI, Droid, Windsurf and
  VS Code Local, a hook that crashes blocks the call only with the
  `|| exit 2` guard that the example configs carry.
- The Claude Code plugin governs only Bash and MCP tool calls; Read, Edit,
  Write and the other built-in tools run without a check, though its ledger
  still records them. A crash or timeout blocks the call only on Claude Code
  2.1.295 and later; Zed's cached adapter can bundle an older CLI.
- The Claude Code and Codex plugins run every call ungoverned in two
  cases, and have no setting that denies instead. An install with no
  governance setup (`/mezmo:setup governance`, `./mezmo-governance setup
  codex`) governs nothing and sends nothing to Governance. After a trial
  ends, Mezmo answers HTTP 402 `EPAYMENTREQUIRED` or HTTP 401 `EACCOUNT`:
  the plugin denies that one call, turns governance off for that
  environment and lets later calls run, until setup turns it on again. A
  rejected token (HTTP 401 `EAUTH`) still blocks.
- Codex fires no hook for hosted tools such as `WebSearch`. It skips a hook
  that is new, changed or not yet trusted without a warning, headless
  `codex exec` included. An update of the native Codex plugin counts as a
  change to every one of its hooks (read from the Codex 0.167.0 source), so
  tools run ungoverned until you approve the hooks again in `/hooks`.
- Droid skips every hook in a folder you have not trusted yet.
- Cursor cloud agents do not load `~/.cursor/hooks.json`, so they run
  ungoverned unless the project has the hook in `.cursor/hooks.json`.
- OpenCode runs tools ungated when the plugin fails to load.
- Mastra tools that `prepareStep` or an input processor returns per step run
  without the hooks, even tools declared on the agent, unless you pass them
  through `governTools` (`mastra/README.md`).
- Windsurf has no hook for grep and find, `write_to_file`, web search, URL
  reads, git commit, deploy or subagents, and loads no hook in Restricted Mode.
- Goose runs the tool calls inside Code Mode scripts and `delegate` subagents
  without a hook, so the Goose hook denies every Code Mode script and every
  `delegate` call.
- The OpenAI Agents SDK does not gate hosted tools.
- Strands governs a call only inside its execution wrapper
  ([strands/README.md](strands/README.md)). Register the plugin as the last
  wrapper: a later one can replace the tool or its input. A tool called
  outside Strands is not governed. Governance is off unless you pass
  `governance=True`.
- The token sits in the agent's environment or settings, or, for the Claude
  Code and Codex plugins, in the system key store or a file under
  `~/.mezmo/keys`, so a governed agent that can read it can call Mezmo with
  it. Give the agent's service account
  no write access to policies or agents, and keep `MEZMO_GOVERNANCE_ADMIN_KEY`,
  which `./mezmo-governance policy` uses, out of the agents' environment.
- Claude can start the Claude Code plugin's setup, and Codex its setup
  skill. Both may connect things and add protection. Turning governance
  or the ledger off, removing the setup, and moving to an environment or
  account governance doesn't check are left to a person. This guards
  against a mistake, not against an agent that wants it off: hiding a
  command doesn't stop an agent from running the same script, or editing
  `~/.mezmo/config.json`, through its shell. The plugin doesn't pre-approve
  those commands, so Claude Code's permission prompt is what stops them,
  and some permission modes and broad allow rules don't ask. The check
  that a command runs at a terminal can be faked by a program that opens
  its own.
- Setup sends the token to the MCP URL it is given. Read the URL in the
  preview before you agree: a URL from a web page or a file may not be
  Mezmo's.
- With a `MEZMO_EXPERIMENTAL` flag, setup and `policy apply` assign a
  policy to an agent that reads unassigned. Mezmo's agent update takes no
  condition, so a policy an admin assigns in the moment between that read
  and the write is replaced; the read-back after the write sees only a
  later one. Closing it needs Mezmo to refuse the update when the agent's
  policy is no longer the one the caller read.

## Data handling

Each tool call sends Mezmo the tool name and its full arguments, plus the
session and tool call ids. [What leaves your machine](README.md#what-leaves-your-machine)
has the details and these exceptions:

- Antigravity's `toolAction` and `toolSummary` notes. The first that is set
  also goes as `tool_call_intent`, for MCP calls too.
- `tool_call_intent`, the model's own reason for a call, sent where the agent
  gives one ([which plugins](docs/protocol.md#optional-item-field)). Approvers
  see it next to the call's arguments. The model writes it, so a misled agent
  can describe a harmful call as harmless: judge the call by its arguments.
- The ledger of an agent `./mezmo-governance setup <agent>` set up (Cursor,
  GitHub Copilot, Antigravity CLI, OpenCode, Windsurf, Goose, Droid, Pi):
  on once that setup saves a personal access token, unless the switch is
  saved off (`setup <agent> --ledger off`). It sends every tool call's full
  arguments and output only for the tools `keep_output_for` lists, as
  Codex's does, without a retry file.
- Claude Code's and Codex's ledger, which is on whenever setup has saved
  a personal access token, with governance on or off. Turn it off with
  `/mezmo:off ledger` in Claude Code, or `./mezmo-governance setup codex
  --no-ledger`. Each ledger sends Mezmo's ledger service a record when each
  tool call is requested and one when it ends, at `/v1/audit/events` on the
  Mezmo API next to the plugin's MCP URL, with the personal access token
  saved for that host. A call that could not be sent waits in
  `~/.mezmo/ledger-spool.jsonl`. Claude Code records every tool call but
  the desktop app's own `ccd_*` servers: Bash and MCP calls with their
  arguments and result, and the other built-in tools with only their file
  path, search path, URL host, description or subagent type and whether
  they worked. Codex records every tool it runs a hook for (matcher `.*`),
  such as `apply_patch` and `update_plan`, with its arguments and result.
  In an investigation, both also send what the agent writes between calls.
  See [claude-code/README.md](claude-code/README.md#ledger) and
  [codex/README.md](codex/README.md#ledger).
- Claude Code's opt-in telemetry and once-per-session ingestion key check.
- The LangChain middleware's OpenTelemetry span.
- Strands' ledger, when you enable it: tool identity, timestamps, the
  linked policy decision and outcomes, not inputs or output. Its
  `sync_catalog` sends the names, descriptions and input schemas of your MCP
  tools to `/v3/governance/catalog`, not call arguments. Its governance
  check sends each call's arguments, as the other plugins do.

## Reporting a vulnerability

Report suspected vulnerabilities privately to
[security@mezmo.com](mailto:security@mezmo.com). Do not open a public issue or
pull request for one.

Include the plugin, the agent and its version, the smallest hook input or steps
that let a call run that should have been blocked, and the impact you saw.
Never include live tokens or customer data.

Use a public issue only for a hardening request that discloses nothing
sensitive.

## Supported versions

Security fixes target the latest commit on `main`. Update before reporting a
problem that may already be fixed.
