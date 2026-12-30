# Mezmo Governance plugin protocol

Every plugin in this repo asks Mezmo the same question before a tool runs: may
this exact call execute? Mezmo answers allow, deny, or waits for a person.

## Endpoints

Set `MEZMO_GOVERNANCE_URL` to the full authorize URL:

```text
https://api.mezmo.com/governance/workflow/authorize
```

| Method | URL | When |
| --- | --- | --- |
| `POST` | `$MEZMO_GOVERNANCE_URL`, its query's `response_type` set to `poll` | Before the tool runs |
| `GET` | `$MEZMO_GOVERNANCE_URL?decision_id=<id>` | After HTTP 207, HTTP 409, or a client timeout |

Post-tool hooks only append a local JSONL file. They do not call the
Governance service. The Claude Code and Codex plugins can also send each
call's start and result to the Mezmo ledger service, at `/v1/audit/events` on
the Mezmo API next to their MCP URL, once their setup saves a token. Neither plugin reads the variables below: setup saves a personal
access token (`sta_...`), a Mezmo service key (`sts_...`, the governance
service token) or both for one Mezmo environment,
and records which one governance sends there; the ledger and MCP send the
personal access token, else the service token. The ledger is a separate hook
that never blocks a call; for a call governance refuses, the governance hook sends the one ledger
record itself (see [claude-code/README.md](../claude-code/README.md#ledger)
and [codex/README.md](../codex/README.md#ledger)).

The plugins also send Mezmo the MCP servers and tools the agent has ([MCP inventory](#mcp-inventory)).

The Strands plugin also publishes the MCP tools it can call. Its
`sync_catalog` sends `POST /v3/governance/catalog` on the same API host, with
the same `Authorization` header, a JSON envelope (`event: "mcp_catalog"`,
`version: "1"`, `event_id`, `emitted_at`, and `agent.mcp_servers` with each
server's tool names, descriptions and input schemas) and no call arguments.
The service answers HTTP 202 when it accepts the snapshot. The service
identifies the agent from the credential, so the body carries no agent id.

## Authentication

Register an agent in Mezmo with a service account that has Governance
permissions, and copy that service account's token, a standard Mezmo
service key ([Generate Service and Ingestion Keys](https://docs.mezmo.com/docs/ingestion-key)). Use a service account
made for Governance alone, with no other permissions. Plugins send:

```http
Authorization: Token <access_key>
```

That header identifies the agent and the policy attached to it. Do not send a
user session token in its place.

If the token already starts with `Token ` or `Bearer `, plugins send it
unchanged.

The Claude Code and Codex plugins differ: they send the personal access token
their setup saved, for which setup registers an agent with no policy, so Mezmo
applies the account's default policy. `./mezmo-governance register <agent>`
does the same for the other plugins, with the token in
`MEZMO_GOVERNANCE_TOKEN`: `POST /v3/governance/agent` with `name`,
`runtime_name`, `instance_id` and `user_id`.

## Authorize request

```json
{
  "version": 1,
  "decision_id": "uuid-v5-of-request-id",
  "request_id": "codex:session-1:toolu_01ABC#65e76bbd6d1b83cc",
  "scope": {
    "kind": "single",
    "session_id": "session-1"
  },
  "origin": {
    "kind": "codex_hook",
    "reason": "PreToolUse"
  },
  "items": [
    {
      "id": 0,
      "tool_namespace": "kubernetes",
      "tool_name": "pods_delete",
      "arguments": { "namespace": "staging", "name": "demo-pod" },
      "server": {
        "id": "kubernetes",
        "endpoint": "https://mcp.example.com/mcp",
        "version": "1.2.0",
        "evidence": "handshake",
        "digest": { "algorithm": "sha-256", "value": "9c1f04be77d2..." }
      },
      "tool_digest": { "algorithm": "sha-256", "value": "525a0236b583..." }
    }
  ]
}
```

Rules:

- Top-level fields are `version`, `decision_id`, `request_id`, `scope`,
  `origin`, `items`. Send no other fields: Mezmo accepts unknown fields today
  but does not document them.
- `scope.kind` is `single` for these plugins. Optional `session_id` is the
  runtime's session, conversation, or thread id. Optional `investigation_id`
  is the Mezmo investigation the session holds; the Claude Code and Codex
  plugins send it while the session holds one and leave it out otherwise.
  The Strands plugin does the same, or sends the `investigation_id` it was set
  up with.
  Mezmo answers HTTP 400 to any other `scope` field, and to an
  `investigation_id` that is not a 24-character hex id.
- `origin.kind` names the plugin. `origin.reason` is the event name. Optional
  `matched_pattern` is included when the runtime supplies a matcher. Mezmo drops
  any other `origin` field without an error.
- An MCP call's item also has `server` and `tool_digest` when the [MCP inventory](#mcp-inventory) found them. They
  are the values it sent for the server and the tool: `server` has `id` (the server's label), `endpoint` or, for a
  `stdio` server, `launch`, `evidence`, `version` when known, and `digest`, the hash of its whole tool list, when its
  tools were read. Both digests are from the last sync, not from the server at the time of the call. Either field is
  left out when it isn't known, and a call never waits for them. Mezmo drops both today, without an error.
- Each item needs `tool_name`. Plugins always send `tool_namespace`. If you omit
  it, Mezmo treats it as `"default"`. `arguments` is the JSON object the tool will
  receive. `id` is `0` for the single-item requests these plugins send.
- An adapter whose agent has a shell tool sends each call to it as one item per
  part of the command, with ids from `0`, up to 50 parts (Mezmo takes 100
  items). Each item's `arguments` hold the part's `command` and, when the
  adapter could read it, `program`, `arg_1` to `arg_10`, and a `flag_<name>`
  field per flag. The first item also holds `full_command` and the call's other
  input. Only the adapter writes `program`, `full_command`, `arg_<n>` and
  `flag_` fields: a call to a shell tool in the table below drops any the
  agent's input carries, whether it splits or goes whole. An item that runs
  after the one before it lists that id in `dependencies`. A part that starts
  with `sudo`, `doas`, `env` with an assignment, or `eval` keeps that wrapper as
  its `program`, and the command it runs follows as items of its own, so a rule
  that allows the wrapper doesn't pass that command. `tool_namespace` and `tool_name` stay the agent's own, and
  `request_id` and `decision_id` still hash the call's whole input. A command
  the adapter can't split goes as one item. Mezmo decides each item and answers
  with the strictest decision. See
  [claude-code/README.md](../claude-code/README.md#bash-commands). Only a call
  in the adapter's own namespace splits, so an MCP tool that happens to be
  called `shell` goes whole. GitHub Copilot puts every tool in the `copilot`
  namespace, and how it names MCP tools isn't verified, so an MCP tool it passes
  as a bare `bash`, `run_in_terminal` or `Bash` would be split too.

  | Adapter | Shell tool | Command field | On Windows |
  | --- | --- | --- | --- |
  | Claude Code | `Bash` | `command` | Splits |
  | Claude Agent SDK (Python and TypeScript) | `Bash` | `command` | Splits |
  | Codex | `Bash` | `command` | Whole |
  | GitHub Copilot | `bash` (CLI), `run_in_terminal` (VS Code), `Bash` (VS Code, Claude-format `PreToolUse` entry) | `command` | Whole. `powershell` is always whole |
  | Cursor | `Shell` | `command` | Whole |
  | Droid | `Execute` | `command` | Whole |
  | Gemini CLI | `run_shell_command` | `command` | Whole |
  | Goose | `shell` | `command` | Whole |
  | Windsurf | `run_command` | `command_line` | Whole |
  | Antigravity CLI | `run_command` | `CommandLine` | Whole |
  | OpenCode | `shell` (2.x), `bash` (1.x) | `command` | Whole |
  | Pi | `bash` | `command` | Whole. `powershell` is always whole |

  Claude Code and the Claude Agent SDK run bash on every OS (Git Bash on
  Windows), so they split everywhere. On Windows the other agents may run a
  command in a shell the bash parser would misread, such as PowerShell or cmd,
  so the command goes whole there.

  Existing rules on the shell tool's input may need rewriting, and this is a
  breaking change for deny rules. When a command has more than one part,
  `command` holds one part, the whole command is in `full_command` (a one-part
  command has no `full_command`, and its `command` is the whole command), and
  the call's other input, such as `cwd` or `description`, is on the first part
  only. So a rule that matches a compound command's exact `command` string,
  looks in `command` for text that spans a separator (`| sh` in
  `curl URL | sh`), or looks for another input field on a later part, silently
  stops matching. A deny rule like that now lets the command through, so add the
  same rule on `full_command`: the strictest answer wins, and a deny on the
  first part denies the whole call.
- Length limits: `decision_id`, `request_id` and `scope.session_id` 128
  characters, `tool_name` and `tool_namespace` 128, `tool_call_intent` 2048.
  Top-level argument names must match `^[a-zA-Z_][a-zA-Z0-9_]*$`, 64 characters
  at most. A request over a limit gets HTTP 400, so the call is denied. Plugins
  cut a longer `request_id` to 128, keeping its `#<digest>` end, and a longer
  intent to 2048.

### MCP tool names

`tool_name` of an MCP tool is a normalized form of the name its server gives it, the same in every plugin and in
the inventory:

1. Each character that is not a letter, a digit, `_` or `-` becomes `_`. Letters and digits of every script count.
2. `_` is removed from both ends.
3. A name that is then empty, or starts with `0` to `9`, gets `tool_` in front.
4. The name is cut to 64 bytes of UTF-8, never inside a character.

So `pods.list` is sent as `pods_list`, and `2fa` as `tool_2fa`. Only what Mezmo gets changes: the agent, the tool
that runs, the local audit log and the ledger keep the original name, and so do `request_id` and `decision_id`.
Built-in tools and `tool_namespace` are never normalized.

> **Changed in this release: check your rules.** Earlier plugins sent the name unchanged. A rule that names a tool
> as a plugin sent it before (`pods.list`) must be changed to the normalized name (`pods_list`), or it stops
> matching. Rules for names with only ASCII letters, digits, `_` and `-` need no change, unless the name starts
> with a digit, starts or ends with `_`, or is longer than 64 bytes. Change the rules before you update: a deny
> rule that no longer matches lets the policy's fallthrough decide.

Some agents change a tool's name before a hook sees it. Then the name on the call can differ from the one in the
inventory, and a rule must use the name on the call:

- Codex and Pi turn every character that is not an ASCII letter, a digit or `_` into `_`, `-` too: `get-item`
  arrives as `get_item`. Both also shorten long names and end them with a hash.
- Claude Code and the Claude Agent SDK turn letters that are not ASCII into `_`.
- GitHub Copilot, OpenCode, Mastra and LangChain send MCP tools under the agent's own namespace, with the name the
  agent gives them. The plugin can't tell them from built-in tools, so it doesn't normalize them.

Python knows fewer letters than the rule: it takes combining vowel signs (as in Hindi or Thai) and circled letters
for other characters, and turns them into `_`. The TypeScript plugins keep them.

## Authorize response

HTTP 200 `POST` body, the decision:

```json
{ "approved": true }
```

```json
{ "approved": false, "reason": "Deleting a pod in staging requires a human decision." }
```

If policy needs a person, the `POST` answers HTTP 207. Its body still says
`"approved": false`, but nothing has been decided yet. Poll the status URL until
someone approves or denies. A second `POST` with the same `decision_id` returns
HTTP 409.

The status poll answers with the same body as the `POST`, and the HTTP status
says whether it's final:

| `GET` status | Body | Meaning |
| --- | --- | --- |
| 207 | `{ "approved": false, "reason": null }` | Still waiting for a person. Poll again |
| 200 | `{ "approved": true, "reason": "looked it over, safe to run" }` | Approved |
| 200 | `{ "approved": false, "reason": "shell is not allowed" }` | Denied |
| 404 | `{ "code": "ENOENT" }` | The decision isn't visible yet. Poll again |

Plugins also accept an older poll body, `{ "status": "pending" | "approved" | "denied", "reason": ... }`.

The `POST` takes an optional `?response_type=poll|sync` query parameter.
`poll` answers 207 at once as above. `sync`, the default since service 9.4.2,
holds the `POST` open until a person decides or a server timeout passes, then
answers 200, or 207 if still pending. A client that disconnects while `sync`
waits orphans the workflow: it can no longer be approved. Every plugin sends
`response_type=poll`, so it learns at once that a person must decide (Claude
Code then shows its waiting band), and a hook that reaches its own deadline
leaves no orphaned workflow. A query string already in `$MEZMO_GOVERNANCE_URL`
stays byte for byte; its own `response_type` is dropped and
`response_type=poll` goes last.

## Client wait strategy

1. `POST` the authorize URL with remaining time until the overall deadline.
2. HTTP 200 with `approved: true` or `approved: false` is the decision.
3. HTTP 207: a person must decide. Ignore the body's `approved` and poll
   `GET ?decision_id=` until it answers HTTP 200 or the deadline passes.
4. HTTP 409: same poll loop.
5. Client or transport timeout on the `POST`: same poll loop. Mezmo may still
   be waiting for a person.
6. `GET` HTTP 207, or `pending`: sleep `MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS`
   (default 5) and retry. HTTP 200 is the decision, read from `approved`.
7. `GET` HTTP 404: Mezmo has no record of the decision yet, for example while
   the `POST` is still in flight. Treat it as `pending`. Every adapter does
   this, and the deadline in rule 8 still ends the wait.
8. Deadline reached while still pending: deny with reason
   `Mezmo Governance: approval still pending`.
   Every plugin treats an answer that arrives after the deadline as a deny,
   and bounds the whole answer, not each read: the TypeScript clients abort
   the fetch, the LangChain, OpenAI Agents SDK and Claude Agent SDK Python
   clients wrap the request in `asyncio.wait_for`, and a watchdog thread in
   the Python hooks prints the deny and exits 2. The Claude Code plugin has no
   watchdog: its `onFailure: "block"` blocks the tool at the 600 s hook timeout.
9. Any other HTTP status, missing `approved` boolean, invalid JSON, missing
   env, or transport error: deny. The tool does not run. On a 4xx, the deny
   reason adds Mezmo's `code` and `message`, each on one line and cut at 200
   characters, such as `Mezmo Governance returned HTTP 403 ENOAGENT: no agent
   is registered for these credentials`. Nothing else from the reply is shown.
10. No client follows a redirect, on the `POST` or the poll `GET`. A 3xx is
    a deny, so the token never follows a redirect to a second URL.

## Identity

`request_id` is `<agent>:<session_id>:<tool_call_id>#<digest>`. `<digest>` is
the first 16 hex characters of SHA-256 over the JSON array
`[tool_namespace, tool_name, arguments]`, with sorted keys and no spaces.
`decision_id` is `uuid5(NAMESPACE_URL, <full id>)`, where `<full id>` is that
string before any cut. Over 128 characters, the sent `request_id` is the first
part, then `~` and the first 16 hex of SHA-256 over everything before `#`, then
the `#<digest>` end, so two long ids still differ.

A retry of the same call, with the same id and the same arguments, reuses the
id and polls instead of opening a second decision. A call that keeps its id
but changes the tool or an argument gets a new id, so HTTP 409 never hands an
earlier approval to different arguments. Each client computes the digest its
own way; Mezmo never needs to recompute it, and `decision_id` stays a UUID.

The table lists the pieces before `#<digest>`.

| Runtime | `request_id` pieces | `origin.kind` | Default `tool_namespace` |
| --- | --- | --- | --- |
| Codex | `codex`, `session_id`, `tool_use_id` (plus `turn_id` when present) | `codex_hook` | `codex`, or MCP server from `mcp__<server>__<tool>` |
| Claude Code | `claude_code`, `session_id`, `tool_use_id` (plus `turn_id` when present) | `claude_code_hook` | `claude_code` for Bash, or MCP server from `mcp__<server>__<tool>`. Other built-in tools and the Claude app's own `ccd_*` servers aren't sent |
| Cursor | `cursor`, `conversation_id`, `tool_use_id`, or a fresh `run-<uuid>` when the event has none | `cursor_hook` | `cursor`, `mcp_server_name`, or `<server>` from `mcp__<server>__<tool>` |
| Gemini CLI | `gemini_cli`, `session_id`, a fresh `run-<uuid>` (no call id) | `gemini_cli_hook` | `gemini_cli`, or `mcp_context.server_name` |
| GitHub Copilot | `copilot`, `sessionId`, a fresh `run-<uuid>` (no call id); from VS Code Local, `session_id` and `tool_use_id` | `copilot_hook` | `copilot` |
| Goose | `goose`, `session_id`, `tool_call_id` | `goose_hook` | `goose`, or `<extension>` from `<extension>__<tool>` |
| Droid | `droid`, `session_id`, a fresh `run-<uuid>` (no call id) | `droid_hook` | `droid`, or MCP server from `mcp__<server>__<tool>` |
| Windsurf | `windsurf`, `trajectory_id`, a fresh `run-<uuid>` (no call id) | `windsurf_hook` | `windsurf`, or `mcp_server_name` |
| Antigravity CLI | `antigravity`, `conversationId`, a fresh `run-<uuid>` (no call id) | `antigravity_hook` | `antigravity`, or `ServerName` of `call_mcp_tool` |
| Pi | `pi`, session id, `toolCallId` | `pi_extension` | `pi` |
| OpenCode | `opencode`, `sessionID`, `callID`; on 2.x `<callID>#<random UUID>`, because Code Mode reuses one call id for many inner calls | `opencode_plugin` | `opencode` |
| LangChain | `langchain`, `thread_id`, turn id, or one random id per middleware instance; tool call id, or a random id when it is missing | `langchain_middleware` | `langchain` |
| OpenAI Agents SDK | `openai_agents`, `RunConfig.group_id`, the run's trace id, or one random id per `MezmoGovernance` instance; `call_id`, or a random id when it is missing | `openai_agents_guardrail` | `openai_agents`, the MCP server's `name`, or the SDK tool namespace |
| Mastra | `mastra`, `threadId` or workflow `runId`, `toolCallId` or a random id when it is missing | `mastra_hooks` | `mastra` |
| Claude Agent SDK | `claude_agent_sdk`, `session_id`, `tool_use_id` or a random id when it is missing | `claude_agent_sdk_hooks` | `claude_agent_sdk`, or MCP server from `mcp__<server>__<tool>` |
| Strands | `strands`, a `strands-<random>` session id, `<toolUseId>:<random>`: each execution attempt gets a new id, so a retry opens a new decision | `strands_middleware` | `strands`, `mezmo` for the tools of the client passed as `mezmo_mcp`, or the namespace you map the tool to in `tool_namespaces` |

MCP tool names of the form `mcp__<server>__<tool>` split into namespace
`<server>` and name `<tool>`, which is then [normalized](#mcp-tool-names). Arguments are never rewritten.

## Environment

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `MEZMO_GOVERNANCE_URL` | yes (Claude Code, Codex and Strands: not read) | — | Full authorize URL. The Claude Code, Codex and Strands plugins derive it from their MCP URL (Strands: `MEZMO_MCP_URL`) |
| `MEZMO_GOVERNANCE_TOKEN` | yes (Claude Code and Codex: not read) | — | Service account token (plugins prefix `Token `). The Claude Code and Codex plugins use the personal access token their setup saved |
| `MEZMO_GOVERNANCE_TIMEOUT_SECONDS` | no | `590` | Overall deadline, under the 600s hook timeout. Capped at 590; `nan`, `inf` and values ≤ 0 are refused |
| `MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS` | no | `5` | Status poll spacing, at least 1 second |
| `MEZMO_GOVERNANCE_AUDIT_LOG` | no | `~/.mezmo/governance-audit.jsonl` | Local post-tool log |
| `MEZMO_INVENTORY_SYNC` | no | on | `off` stops the [MCP inventory](#mcp-inventory) |
| `MEZMO_GOVERNANCE_APP_NAME` | no | — | SDK adapters: the name the app is registered with, for the inventory |
| `MEZMO_GOVERNANCE_INSTANCE_ID` | no | made from this machine, user and agent | The instance id, or agent id, the inventory goes to |

OpenCode also takes these names as plugin options in `opencode.json`; an
option wins over the variable. On 2.x options are the only way to reach the
background service that runs the tools.

Both seconds values must be finite numbers greater than zero. Any other value
makes the hook deny every call with an error that names the variable.

## MCP inventory

Besides the authorize call, a plugin tells Mezmo which MCP servers its agent has and which tools each one
lists, so Mezmo can show them, and notice when a tool's definition changes. The body is an AgBOM: one
component per server and one per tool.

| Method | URL | Sends | Answer |
| --- | --- | --- | --- |
| `POST` | `/v3/governance/agent/<instance id>/inventory` on the API host of `MEZMO_GOVERNANCE_URL` | One server that is new or changed, with each of its tools: the name, the definition and the definition's digest | HTTP 201 |

Mezmo takes a description of up to 8192 characters and a request of up to 1 MiB. A tool whose definition doesn't fit
goes with its name and digest alone. An agent without MCP servers sends nothing.

The credential is the one the plugin authorizes with. The instance id is the one `./mezmo-governance register`
and the setup commands register the agent with; `MEZMO_GOVERNANCE_INSTANCE_ID` replaces it.

When it runs:

- The hook plugins run `mezmo_inventory.py <agent>` when a session starts. That hook starts a process of its
  own and returns, so the session doesn't wait. Windsurf has no session event, so it runs on a prompt, at most
  once an hour.
- A person can run it at any time and see the result: `/mezmo:sync` in Claude Code, `~/.mezmo/bin/mezmo-setup --sync`
  for Codex (its `mezmo-sync` skill says so), and `./mezmo-governance sync <agent>` for the other hook plugins. Each
  runs `mezmo_inventory.py <agent> --now`. Claude Code's and Codex's setup ends with the same sync when governance is
  on, and so does `./mezmo-governance register <agent>`. These start every `stdio` server.
- Pi and OpenCode do it inside their own process, in the background.
- The SDK adapters do it in the background when the app adds governance, once they know the name the app is
  registered with: `app_name` (Python), `appName` (TypeScript) or `MEZMO_GOVERNANCE_APP_NAME`. App code can call
  `sync_inventory` or `syncInventory` at any time.

A server Mezmo already has is sent again only after a day, so the session after a setup or a sync sends nothing
unless the configuration, or a remote server's tools, changed. A sync that fails says nothing, changes no
decision and never delays a tool call. `MEZMO_INVENTORY_SYNC=off` turns it off everywhere.

How the tools are found:

- A plugin reads the agent's own MCP configuration and asks each Streamable HTTP server for `tools/list`, with
  the headers that configuration gives it. A Python plugin asks one again when its configuration changed or its tools
  were read over an hour ago. An SDK adapter asks through the connections the app has open.
- For Claude Code and Codex, a server whose headers a command makes (`headersHelper`, `http_headers_helper`) is
  asked too: the plugin runs the command as the agent does, with 10 seconds to print the headers, which go to that
  server only and are never stored or shown. A command in a project's or a local configuration runs only once you
  have trusted the folder. In other agents and SDK apps it isn't run. A sign-in the agent holds is never used.
  A server left unasked is reported with its tools unknown.
- A hook plugin starts a `stdio` server the agent has on and approved, sends it `initialize` and `tools/list`, and
  stops it and anything it started. Starting one runs its code with your permissions, and can download it first. It
  gets the variables its configuration names and basic ones such as `PATH` and `HOME`, not the rest of the
  environment. Each has 30 seconds, and all of them 90. The sync a person runs starts them all.
- A session starts only the ones it needs to, 60 seconds in, so that the agent's own copies are up first: a server it
  has no tools of yet, or whose command or installed version changed. One that failed, or whose command doesn't
  say which version runs (`docker run image`, `node server.js`), is started again after a day.
- When a `stdio` server says its port is taken, it is most likely running already: the plugin asks
  `http://127.0.0.1:<port>/mcp` for its tools, without a header. If that lists none, the server is reported from
  the configuration alone.
- Pi, OpenCode and the SDK adapters never start a server.
- A server a project's own files configure is contacted only where the agent records that you trust the project
  (Claude Code, Codex, Gemini CLI, Copilot CLI, Pi). Elsewhere it is reported from the configuration alone.
- A server's name is the label its tool calls carry as `tool_namespace`, where the agent tells the plugin which
  server a tool is from. GitHub Copilot, OpenCode, Mastra and LangChain don't, so there the name is the one in the
  configuration, and `tool_namespace` is the agent's own.

What is sent: each server's name, version, transport, address without its query, user or secret-looking parts,
whether it asks for a sign-in, and, for a `stdio` server, the launcher and package (`npx`, `@scope/server`)
instead of its command line. One started through `cmd /c`, `env` or a shell's `-c` is read too, when that command names
its package plainly; else only the wrapper's name is sent. For a server run with `npx`, the version sent is the one in npx's own cache, so
`@scope/server@latest` is reported as the version it last ran. For other launchers it is the one the command names,
if any, or the one the server gives when it is asked. For each tool: its name, title, description, schemas and annotations. No header, key,
environment variable's value or call argument is sent. A tool's description is sent as its server wrote it.

What is kept: the Python plugins on a machine share a SQLite database, `~/.mezmo/inventory/inventory.db` (0600). It
has two tables. `server` holds each server of an agent in a project's folder: what is sent of it, a hash of its URL or
command, when its tools were last read, and what Mezmo was last sent and when. `tool` holds each tool's name, digest
and definition. No key, header, environment variable's value or command line is in it. A sync uses it to find the
servers that changed and those to read again, and a hook to fill in `server` and `tool_digest` of a call, which never
waits for it.

- Deleting it is safe, and resets the inventory: the next session reads and sends everything again. Mezmo merges that
  into what it has, so nothing is there twice and no approval is lost. Until then calls go without the two fields.
- A damaged database is replaced. Without one, as in a home folder that can't be written, a sync sends everything each
  time, and a session starts no `stdio` server.
- The `migrations` table holds the version it is at. A sync brings an older one up to date by itself.
  `python3 mezmo_inventory.py --migrate <version>` moves it to another version, down to 0.

The TypeScript plugins keep only a hash of each server they sent, in a JSON file in the same folder. SDK adapters, Pi
and OpenCode have what a call says in memory. The agents that don't say which server a tool is
from get them by name: `<server>_<tool>`, or in LangChain also the tool's own name, when exactly one server fits.
GitHub Copilot's hook doesn't tell an MCP call from a built-in one, so its calls have neither.

## Post-tool log

After an approved tool runs, observe hooks append one JSON object per line:

```json
{
  "ts": "2026-09-10T17:00:00+00:00",
  "agent": "codex",
  "decision_id": "...",
  "request_id": "...",
  "tool_namespace": "kubernetes",
  "tool_name": "pods_delete",
  "status": "observed",
  "result_preview": "{...}"
}
```

`decision_id` and `request_id` are `null` when the event carries no tool call
id, as with Cursor's shell and MCP events and every Gemini CLI, Antigravity
CLI, Copilot, Droid and Windsurf event. VS Code Local's events carry one, so
its Copilot records are joined. In Claude Code and Codex they are the ids the
call was approved under, also when a hook changed its input before it ran.

Claude Code also appends a line with `"status": "blocked_by_auto_mode"` and the
classifier's `reason` (never the arguments) when auto mode's classifier blocks
a call that Governance allowed.

`status` is `failed` when the result looks like an error (`isError`, `is_error`,
or non-zero `exit_code` or `exitCode`), otherwise `observed`. A result sent as
JSON text, such as Cursor's `tool_output`, is parsed first. Gemini CLI also marks a
`tool_response` with an `error` field as failed, and Goose a `PostToolUseFailure`
event. Antigravity CLI sends no result, only an `error` text that is not empty
when the tool failed; the record is `failed` with that text as its preview. Failures writing the file go to
stderr and do not block the agent.

Pi and OpenCode add `"arguments_changed": true` when the arguments the tool ran
with differ from the approved ones (another extension changed them after
approval; on OpenCode 2.x this includes a tool rename). OpenCode also reads a
failure from `metadata.exit`.

LangChain writes no JSONL file; it can emit an OpenTelemetry span instead.
The OpenAI Agents SDK guardrail and the Strands plugin write none either.

## Optional item field

`items[].tool_call_intent` is why the model made the call. Mezmo shows it to
approvers next to the call's arguments. Policy rules can't match on it. The
model writes it and nothing checks it against the call, so it is a claim,
never proof of what the call does. Every part of a split shell command gets
the same intent. Mezmo accepts up to 2048 characters and plugins cut a longer
one. A missing or blank source sends no intent. The source field also stays
in `arguments`.

| Plugin | Sent from |
| --- | --- |
| Claude Code, Claude Agent SDK | the Bash tool's `description` |
| Gemini CLI | `run_shell_command`'s `description`, which is optional |
| Copilot (VS Code Local) | `run_in_terminal`'s `goal`, else its `explanation`. The Copilot CLI's tools document neither, so it sends none |
| Antigravity CLI | every call's `toolAction`, else its `toolSummary`, MCP calls included |
| LangChain, OpenAI Agents SDK | an `intent_provider` you pass, off by default |
| Mastra | an `intentProvider` you pass, off by default |

Codex, Cursor, Droid, Goose, Windsurf, Pi, OpenCode and Strands send none: their hooks
get no reason for a call.

## How policy shows up

| Policy | Plugin sees | Tool runs? |
| --- | --- | --- |
| allow | `{ "approved": true }` | yes |
| deny | `{ "approved": false, "reason": "..." }` | no |
| needs a person | HTTP 207, then `GET` answers 207 until someone decides, then 200 with `approved` | only after approve |
