# Mezmo agent plugins

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)](#requirements)
[![Node 22.18+](https://img.shields.io/badge/node-22.18%2B-5FA04E?logo=nodedotjs&logoColor=white)](#requirements)
[![Last commit](https://img.shields.io/github/last-commit/mezmo/agent-plugins)](https://github.com/mezmo/agent-plugins/commits/main)

Plugins that connect coding agents and agent frameworks to Mezmo. Each one asks
Mezmo Governance before the agent runs a tool: if Mezmo denies the call, or
never answers, the tool does not run. Select plugins also record each tool call
in the Mezmo ledger, for incident investigations, and connect the agent to
Mezmo's MCP server. (The Claude Code plugin needs a key first: see
[Claude Code](#claude-code).)

To get access to Mezmo Governance, see [mezmo.com/platform/governance](https://www.mezmo.com/platform/governance).
To have an agent set it up, give it [Set up Mezmo](docs/set-up-mezmo.md).

```text
Coding agents: Claude Code, Codex, Cursor, Gemini CLI, Antigravity CLI,
               Copilot, Goose, Droid, Windsurf, Pi, OpenCode
Agent SDKs:    Claude Agent SDK, LangChain, OpenAI Agents SDK, Mastra, Strands (Python)
        │  before the tool runs
        ▼
  plugin  ──POST /governance/workflow/authorize──►  Mezmo Governance
        │
        │  { "approved": true|false, "reason"? }
        ▼
  run the tool, or stop it and show the reason to the agent
```

## Requirements

- Python 3.9+ for the `mezmo-governance` command and the hook adapters.
- Python 3.10+ for the LangChain, OpenAI Agents SDK, Strands and Claude Agent SDK
  libraries.
- Node 22.18+ for Pi, OpenCode, Mastra and the TypeScript Claude Agent SDK,
  and for their tests: they run `.ts` files by type stripping.
- macOS or Linux. Windows is not tested.

## Try it in two minutes, without a Mezmo account

A local mock server stands in for Mezmo, so you can watch a plugin block a
call before you connect it to anything. You need Python 3.9+ and Claude Code
2.1.295+.

1. Start the mock and deny `Bash`:

   ```bash
   git clone https://github.com/mezmo/agent-plugins
   cd agent-plugins
   ./mezmo-governance mock --deny Bash
   ```

2. In a second terminal, start Claude Code with the plugin loaded and
   pointed at the mock. The Claude Code plugin reads neither
   `MEZMO_GOVERNANCE_URL` nor `MEZMO_GOVERNANCE_TOKEN`; its setup takes
   the mock's address from `MEZMO_MCP_URL`:

   ```bash
   cd agent-plugins
   export MEZMO_MCP_URL=http://127.0.0.1:8787/mcp
   claude --plugin-dir ./claude-code
   ```

3. In Claude Code, run `/mezmo:setup governance`. Give `local-test` as the
   personal access token: the mock accepts any token. Setup registers an
   agent with the mock, and the mock prints an `approved` line for setup's
   test call. Governance is now on for the mock's address only.
4. Ask Claude to run `ls`. The mock prints a `denied` line for `claude_code:Bash`, and
   Claude reports `Mezmo Governance denied this exact tool call: mock policy:
   claude_code:Bash is denied`. Ask it to read a file: it runs without reaching the mock,
   because the Claude Code plugin only sends Bash and MCP tool calls.
5. To stop, run `/mezmo:off` in that session: it turns off only
   the mock's environment. Do not run `/mezmo:remove`, which deletes
   `~/.mezmo/config.json`, your real setup included.

`--deny PATTERN` and `--hold PATTERN` repeat. A pattern matches the tool name
(`Bash`) or `<namespace>:<tool>` (`claude_code:Bash`), with shell wildcards,
and is case-sensitive: `--deny 'mcp__*'`, `--deny 'kubernetes:pods_*'`.
`--hold` leaves a call pending, so you can watch the plugin wait and then
deny. `--port` sets the port (default 8787).

## Connect to Mezmo

1. In Mezmo Governance, register one agent per coding tool, so each has its
   own policy and log. The add-agent form asks for:

   | Field | Example for Claude Code |
   | --- | --- |
   | Agent Name | `Claude Code on my-laptop` |
   | Description | `Claude Code with the Mezmo plugin` |
   | Runtime Name | `claude-code`, the adapter folder name |
   | Version | `2.1.300`, from `claude --version` |
   | Instance ID | `claude-code-my-laptop`, unique per machine |

   The plugins send none of these fields; Mezmo knows the agent by its
   service account's token.
   `./mezmo-governance doctor` prints these values for each agent on your
   `PATH`.
2. Give the agent a service account: the form asks for one next. Create one
   only for Governance and give it Governance permissions and nothing else,
   so a leaked token cannot reach the rest of your Mezmo account. Leave out write
   access to policies and agents: the authorize call needs neither, and a
   governed agent can read its own token, so a token that can edit policies
   lets the agent change its own rules. Use a separate key for
   [`policy apply`](#set-up-rules). An account
   without Governance permissions gets `401 EAUTH` on every call.
   An agent reads its own decisions through Mezmo MCP with the tool
   `list_governance_decision`, and the key its MCP connection uses needs
   `workflow:read`; without it, the tool returns
   `Insufficient Permissions: workflow:read`. Where an agent's Mezmo MCP
   uses this service account's token, give the account `workflow:read`
   too. The permission is read-only, but every session with the token can
   then read the decision history, including how each rule judged each
   call. Claude Code and Codex connect Mezmo MCP with your personal access
   token instead, so there the permission comes with your Mezmo user.

   `MEZMO_GOVERNANCE_TOKEN` is the service account's token, a standard Mezmo
   service key, not a key of the agent. Create it under Settings >
   Organization > API Keys, as in [Generate Service and Ingestion Keys](https://docs.mezmo.com/docs/ingestion-key), and copy it when
   Mezmo shows it: the full key appears only once. This README calls it the
   service account token.
3. Add policies, as in [Create a policy](#create-a-policy), and assign one to
   the agent: an agent without one gets `403 EPOLICYUNASSIGNED`. The last
   page of the form shows a `config.toml` for Mezmo's own agent runtime,
   Aura. The plugins need only two values from it: the `url`, which is your
   `MEZMO_GOVERNANCE_URL`, and the token.
4. Give each agent the URL and the service account token. Most agents read
   environment variables, so export them in the shell that starts the agent:

   ```bash
   export MEZMO_GOVERNANCE_URL="https://api.mezmo.com/governance/workflow/authorize"
   # Read the token from your key store: never type it on a command line.
   export MEZMO_GOVERNANCE_TOKEN="$(security find-generic-password -s mezmo-governance -w)"
   ```

   Save the token in the macOS Keychain once with `security add-generic-password
   -s mezmo-governance -a mezmo -w`, which asks for it without showing it. On
   Linux use `secret-tool store` and `secret-tool lookup`, or your password
   manager's command line.

   Claude Code needs Python 3.9+ and Claude Code 2.1.295+. Marketplace installation alone
   does not check that the runtime can safely govern calls. The Claude Code and Codex plugins
   don't read these variables: after step 5, run their setup (`/mezmo:setup governance` in
   Claude Code), which saves the token in the system credential store. Their ledger and Mezmo
   MCP need only a personal access token or service key, with no agent or policy. OpenCode 2.x takes them as
   plugin options in `opencode.json` (see [opencode/](opencode/)), because its tools run in a background
   service that does not see your shell.

   For Cursor, Copilot, Antigravity, OpenCode, Windsurf, Goose, Droid and Pi,
   `./mezmo-governance setup <agent>` does steps 4 and 5 with a personal
   access token: it asks for the token at a hidden prompt, checks it, saves it
   in the system credential store, turns the Ledger on, installs the hook and
   adds the Mezmo MCP server, whose entry names `MEZMO_MCP_TOKEN` (for another
   environment, a variable named for its MCP host), never the token.
   OpenCode's entry names the 0600 key file instead, and is left out when the
   token is in another store. It registers the agent with governance only if
   you turn governance on. `--preview` lists each write and changes nothing. See the agent's
   README, section Set up.
5. Install the plugin for your agent, from this repository. The install
   governs every session of that agent on this machine, so try a new policy
   in one Claude Code session first, as in
   [A policy for an end-to-end check](#a-policy-for-an-end-to-end-check).
   See the change first with `--dry-run`:

   ```bash
   ./mezmo-governance install claude-code --dry-run
   ./mezmo-governance install claude-code
   ```

   Name one or more agents, or pass `--all` for every agent on your `PATH`.
   The names are `claude-code`, `codex`, `cursor`, `gemini-cli`, `copilot`,
   `goose`, `opencode`, `pi`, `droid`, `windsurf` and `antigravity`.
   `./mezmo-governance agents` lists them and marks the one this shell runs
   in, from the variable that agent sets (`CLAUDECODE`, `GEMINI_CLI`,
   `CURSOR_AGENT`, `AGENT=goose` or `GOOSE_TERMINAL`, `COPILOT_AGENT_PROMPT`);
   with no signal, or two, it prints `running in: unknown`, so ask.
   [The table below](#the-mezmo-governance-command)
   says what `install` does for each.
6. Check your setup. The hooks of every agent except Claude Code and Codex
   read the two environment variables, and `doctor` reads them for its
   Mezmo checks, even where the agent keeps its own copy, so export them in
   this shell first. Claude Code and Codex read only the token their setup
   saved: `/mezmo:test` checks it in Claude Code, and Codex setup checks it
   before it saves it.

   ```bash
   ./mezmo-governance doctor
   ./mezmo-governance smoke
   ```

   Each `doctor` check prints one `ok`, `warn`, `FAIL` or `skip` line with a
   fix, and the exit code is 1 when a check fails. `smoke` sends each
   installed hook one shell call (it must be denied) and one read (it must be
   approved) through its own mock. See [doctor](#doctor) and [smoke](#smoke)
   for what each checks.
7. Run one tool call your policy denies, and check that the agent shows the
   reason. Then check `~/.mezmo/governance-audit.jsonl` for the approved calls.

To remove a plugin, run `./mezmo-governance uninstall <agent> --dry-run`, then
run it again without `--dry-run`.

### Register an agent

A service account token that Mezmo accepts still needs an agent that uses
its service account, and that agent needs a policy. Without them, every
authorize call gets `403 ENOAGENT` or `403 EPOLICYUNASSIGNED`, and the
plugin blocks every governed tool call. The token check in `doctor` asks
Mezmo only whether it accepts the token, so a token can pass it and still
belong to no agent. `./mezmo-governance doctor --probe` sends Mezmo the
test call `doctor:probe` and tells you. Claude Code and Codex differ: their
governance setup registers an agent for your personal access token and
turns governance on only once its test call passes.

In the console, open Governance in [Mezmo](https://app.mezmo.com) and add
the agent there, as in step 1 above. Through the API, an administrator
makes the policy first, then the agent, with an admin key, not the agent's
token (see [Set up rules](#set-up-rules)):

```bash
API=https://api.mezmo.com/v3/governance
# curl reads the key's header from stdin (-H @-), so the key is never in
# its command line, where ps would show it.
# 1. A policy. The answer's data.policy_id names it. The rule allows the
#    test call doctor:probe; without it the fallthrough holds that call.
curl -sS -X POST "$API/policy" -H @- -H 'Content-Type: application/json' \
  -d '{"name": "Claude Code", "default_action": {"recourse": "approval_required"},
       "rules": [{"recourse": "allow", "namespace": {"op": "eq", "value": "doctor"},
                  "tool": {"op": "eq", "value": "probe"}}]}' \
  <<<"Authorization: Token $MEZMO_GOVERNANCE_ADMIN_KEY"
# 2. The agent, on the service account whose token the plugin uses.
curl -sS -X POST "$API/agent" -H @- -H 'Content-Type: application/json' \
  -d '{"name": "Claude Code on my-laptop", "instance_id": "claude-code-my-laptop",
       "service_account_id": "<service account id>", "policy_id": "<policy id>"}' \
  <<<"Authorization: Token $MEZMO_GOVERNANCE_ADMIN_KEY"
```

Both answer HTTP 201. Then run `./mezmo-governance doctor --probe`, with
`MEZMO_GOVERNANCE_TOKEN` exported: its `Mezmo agent` line is `ok`. A
policy that holds `doctor:probe` for approval gives `warn` instead, with
the call pending in Mezmo until someone decides. For another environment,
take the API from [its URLs](#urls-for-each-mezmo-environment).

### Create a policy

A policy has its own dialog in Mezmo Governance, in five pages:

1. **Basics:** a policy name and a description.
2. **Rules:** allow or deny rules. Each rule matches a tool space, a tool
   name and, optionally, the tool call's arguments. For a denied call, pick
   an error code and write the message the agent shows. The tool space is
   the plugin's namespace, such as `claude_code`, `codex`, `cursor`,
   `gemini_cli`, `antigravity`, `copilot`, `goose`, `droid`, `windsurf`, `opencode` or `pi`, or the MCP server
   name for an MCP tool. Each adapter README lists its tool names.
3. **Fallthrough:** what happens to a call that no rule permits:
   **Deny Outright**, **Send for Approval** or **Allow**.
4. **Approvers:** the people who decide calls that need approval, from a
   rule or from the fallthrough, and an optional Slack channel for those
   requests. A plugin waits for the decision up to
   `MEZMO_GOVERNANCE_TIMEOUT_SECONDS` (590 by default), then denies.
5. **Review:** check the rules, then save.

### A policy for an end-to-end check

This policy tests a denied call and a call held for approval with Claude Code:

| Rule | Tool space | Tool name | Effect |
| --- | --- | --- | --- |
| 1 | `claude_code` | `Bash` | deny, with a message such as `Bash is blocked by policy` |
| Fallthrough | | | **Send for Approval**, with yourself as approver |

Run the check in one Claude Code session that loads the plugin, not with a
user-level install. An installed plugin governs every Claude Code session on
the machine: under this policy each one loses `Bash`, and every MCP tool call
waits for your approval. Install at user level once the policy fits your
daily work.

1. Start `claude --plugin-dir ./claude-code` from this repository and run
   `/mezmo:setup governance` with a personal access token for the Mezmo
   environment that holds the policy. The plugin reads neither
   `MEZMO_GOVERNANCE_URL` nor `MEZMO_GOVERNANCE_TOKEN`. Setup registers an
   agent for your token with no policy, so Mezmo applies the account's
   default policy.
2. Run `/mezmo:test`, then `/mezmo:setup ledger` to connect Mezmo's MCP
   server. Do this before the next step: both commands run `Bash`, and the
   policy below denies it.
3. In Mezmo Governance, assign the policy above to that agent. Setup saves
   its governance switch in `~/.mezmo/config.json`, so run
   `/mezmo:off` when the check is done. It works under this
   policy; `/mezmo:setup` and `/mezmo:test` do not.
4. Ask it to read a file: it runs, and nothing reaches Mezmo Governance,
   which only checks Bash and MCP tool calls. (With the ledger on, the read
   is still recorded there, with only its file path.)
5. Ask it to run `ls`: Claude Code shows your deny message.
6. Ask it to call an MCP tool, such as listing your Mezmo pipelines:
   Claude Code waits; approve the call in Mezmo and it runs. Try once more
   and reject it: the call is blocked.

### Set up rules

`./mezmo-governance policy` reads and adds rules through the Mezmo policy
API, so you can start without the policy dialog:

```bash
export MEZMO_GOVERNANCE_ADMIN_KEY="<your own personal access token, with Governance policy rights>"
./mezmo-governance policy show
./mezmo-governance policy apply
./mezmo-governance policy apply --yes
```

`policy apply --yes` writes the rules to a draft and stops: you accept it in
Mezmo. Use your own personal access token: Mezmo lets only the person who
opened a draft accept it, so a draft opened with a service account's key can't
be accepted, and its rules never land.

To try it first, start the mock and export its two lines, as in
[Try it in two minutes](#try-it-in-two-minutes-without-a-mezmo-account), and set
`MEZMO_GOVERNANCE_ADMIN_KEY=local-test`: `policy` then uses the mock's one agent
and policy.

`policy show` changes nothing. It prints each Mezmo agent with its runtime
and policy, each policy's rules (recourse, tool space or `*`, tool, message,
`rule_id`) and fallthrough, then for each agent installed here whether a rule
covers its shell tool and its read tool. Mezmo picks the policy from the
token's service account, and every agent here may send the same token. So
when Mezmo has one agent, every installed agent gets its policy. With several,
an installed agent maps to the Mezmo agents whose Runtime Name is its adapter
folder name, such as `claude-code`; pass `--agent <name or agent_id>` to use one
Mezmo agent's policy for all of them. A rule covers a tool when its tool and
tool space conditions (`eq`, `neq`, `in`, `nin`, or none) match the tool in
the agent's space and it checks no arguments. Mezmo decides from every
matching rule, not the first, so `show` prints the most restrictive one: deny,
then approval_required, then allow.

`policy apply [agent...]` plans rules for the named agents, or for every
installed agent: deny their shell tools with `FORBIDDEN_TOOL` and the message
`Shell blocked by Mezmo policy`, and allow their read tools. Each rule names
one tool and the tool spaces of the agents that have it, so it leaves MCP
tools, other agents and other agents' tools alone. Codex has no read-only tool (`apply_patch` writes files), so it
gets the deny rule only, and `smoke --live` sends it the shell call only. It leaves out
each tool a rule already covers and prints every rule it keeps, with its
`rule_id`. Without `--yes` it stops there. With `--yes` it opens a draft,
writes your rules back unchanged plus the new ones, checks the draft holds
them, and stops. It never publishes: accept the draft in Mezmo to put the
rules in force. If the write fails, it deletes the draft and reads the policy
back to report it. If the policy already has an open draft, it changes
nothing: finish or delete that draft in Mezmo first.

#### Apply a rules file

The shell deny above blocks a coding agent's own work. To draft rules you
wrote or edited instead, put them in a file and apply it with your admin key:

```json
{
  "agent": "Claude Code on example.test",
  "default_action": {"recourse": "approval_required"},
  "rules": [
    {"recourse": "allow", "tool": {"op": "eq", "value": "Bash"},
     "namespace": {"op": "eq", "value": "claude_code"},
     "args": [{"field": "program", "op": "eq", "value": "ls"}]}
  ]
}
```

```bash
./mezmo-governance policy apply --rules starter.json
```

`agent` is one Mezmo agent, by name or `agent_id`; each rule takes the policy
API's rule fields, and `hitl_approval_channels` may list approval channels.
`default_action` needs `recourse`; its `code` and `error_message` keep the
policy's when the file leaves them out, and `null` or `""` clears one. A
`description` the file leaves out is kept, and `""` clears it. Without `--yes` the command prints the plan and writes nothing: the target
agent and its policy's revision, other agents that share that policy, each
rule it keeps, adds or keeps by `rule_id`, the default, the rule count
(Mezmo allows 250) and the approval channels. A value you typed in a rule
shows as its length only. The plan refuses when:

- a rule the policy has and the file does not gives some call another
  outcome than the file would: add it to the file, or pass `--drop <rule_id>`;
- a rule has no definition (an old rule): `--drop <rule_id>`;
- `--drop <rule_id>` names a rule whose definition the file also holds:
  take it out of the file or out of `--drop`;
- any text in the file but `agent` looks like a Mezmo key: Mezmo stores and
  audits every policy, so never put a secret in one. A run of 32 or more hex
  characters counts, except that a condition's `value` may hold a longer one,
  such as a git SHA or a sha256 digest, which the plan shows as `****`;
- calls can be held for approval and no existing approval channel is selected:
  `--channel <hook_id or channel_id>` picks one from the account's channels, and
  `--no-channel` clears every selected channel and holds calls with no notice.
  Approval notices show each held call's arguments in the channel.
- the agent has no policy, as on a fresh trial: apply never creates or
  assigns one, so an admin assigns one in Mezmo first;
- the apply command's URL, file path, revision or a flag value holds text
  shaped like a Mezmo key, or a control character: no line shows it, so
  the command cannot be printed; rename the file or change that value.

The plan ends with the command to apply it, with `--url` set to the API it
read and `--yes --expect-revision <revision>@<plan digest>`. The digest
covers the whole plan: the revision, the file, the target agent, the rules,
default action, description, approval channels and drops. Apply refuses
before any write, and before it reports a policy already in place, when the
policy has moved to another revision, or the plan differs from the one
previewed, as with another `--channel`, `--no-channel` or `--drop`. To
check a policy holds the file, preview it again.

Apply writes the file into a draft opened on the planned revision, checks
the draft holds it, and stops: accept the draft in Mezmo to publish it. A
rule the policy already has keeps its `rule_id`, so applying the same file
twice changes nothing. A write reply that does not show the reviewed
rules, default, name, description and channels is read back, and a draft
that holds other content is deleted. Apply never publishes, creates or
assigns a policy: an agent can hold the key, and it must not change the
policy that governs it.

`policy` reads the key from `MEZMO_GOVERNANCE_ADMIN_KEY`, or asks for it in a
terminal, and never prints it. It never uses `MEZMO_GOVERNANCE_TOKEN`: every
governed agent can read that token, and an agent holding policy rights could
remove its own rules. Keep the admin key out of the shell that starts your
agents. The API is `https://api.mezmo.com/v3/governance`, or the host of
`MEZMO_GOVERNANCE_URL`, or `--url <base>`. A URL with a user, password,
query or fragment is refused before any request: a printed retry would
copy it.

### Experimental demo flags

`MEZMO_EXPERIMENTAL` turns on bridges for a demo of features the Mezmo
backend does not have yet, and setup features still on trial. It takes
flag names, comma-separated; unset, no flag is on and nothing above
changes. A name it does not know, `1` too, is refused before any request. Each step a flag unlocks prints
`[experimental: <flag>]`.

Set it where the program starts: an agent already running does not see a
later change. Nothing saves it, so leave it out to turn the flags off.

```bash
MEZMO_EXPERIMENTAL=scan,signup-link claude       # Claude Code, then /mezmo:setup
MEZMO_EXPERIMENTAL=signup-link ~/.mezmo/bin/mezmo-setup --status   # Codex setup, in a terminal
```

| Flag | What it does | Retires on |
| --- | --- | --- |
| `admin-default-policy` | Claude Code and Codex setup: when the account has no default policy for agents, put the new agent on `Mezmo Default Allow All (experimental)`, created if missing, then run the test call again | LOG-25677 |
| `admin-policy-apply` | `policy apply` publishes the draft it writes, and for an agent with no policy creates one and assigns it | MEZMOPM-24 |
| `scan` | Claude Code `mezmo_setup.py scan` and Codex `mezmo_setup.py --scan`: list what this machine could send to Mezmo and propose pipeline sources. Reads only. Off, it probes nothing, says how to turn it on and exits 1 | sd:13361 |
| `first-pipeline` | Claude Code `mezmo_setup.py first-pipeline`: preview a first pipeline (an `http`, `fluent` or `mezmo-agent` source, a `compact-fields` transform, Log Analysis); `--apply` creates it with the personal access token, saves the source's access key in setup's key store, sends an `http` source one test event and checks pipeline health. A failure before the key is saved deletes the pipeline. `remove` does not delete that key yet | sd:13362 |
| `signup-link` | Claude Code and Codex setup with no token saved: give the signup link, tagged `utm_source=claude-code-plugin` or `utm_source=codex-plugin`, before the token page. Off, setup gives the token page alone. The link leads to no signup form yet | LOG-25777 |

The two `admin-` flags use an admin key that may write policies and
agents. They read it from the file `MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE`
names, which only you may read
(`chmod 600`); a file group or others may read is refused before any
request. With no file, both ask for the key in a terminal; a flag never
reads `MEZMO_GOVERNANCE_ADMIN_KEY`, which a governed agent's shell may
inherit. The key is never saved or printed. Without its flag, the file is
never read. A governed agent that runs as you can read that file too: keep
`MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE` out of an agent's environment, and
delete the file once the demo is over.

`admin-default-policy` changes only the agent of the personal access
token's own user on this machine. It matches the admin key's agent list on
both the instance id and that user's id, before the key writes anything,
and changes nothing when Mezmo does not show which user the token is for.

The allow-all policy allows every call, so the agent runs ungoverned until
an admin changes it. `admin-policy-apply` lets the key's holder publish
policy, which LOG-25744 rules out for an agent: use it only for a demo.

Mezmo's agent update takes no condition, so both flags assign a policy
only to an agent that reads unassigned, and read it back after: another
policy there stops the run. A policy an admin assigns between that read
and the write is still replaced, unseen (see [SECURITY.md](SECURITY.md)).

## Install options

### The mezmo-governance command

`./mezmo-governance help` lists the commands: `agents`, `install`,
`uninstall`, `setup`, `doctor`, `mock`, `smoke` and `policy`. It needs Python 3.9 or later, and
Node 22.18+ for the OpenCode and Pi smoke tests.

Every stop prints what failed, what is needed, who can give it and the
next step (`FAIL`, `need`, `who`, `next`). `install` and `setup` first
print a short notice of what leaves the machine and why
([below](#what-leaves-your-machine)).

#### JSON output

For other programs, such as an agent running setup or `mzm plugin list`,
`--json` on any command makes stdout one JSON object and sends the rest to
stderr. Read it rather than parsing the text, which can change. The exit
codes are the same as without `--json`. Every string in it is masked like
the text: a key never shows.

- Every object has `ok` and `command`. A stop has `ok` false plus `failed`,
  `needs`, `who`, `nextStep` and `userMessage`, so an agent can tell its
  person what to do.
- `agents --json` (or `status --json`) adds `"schema": 1`, `running_in`
  (the agent this shell runs in, or `null` when unknown) and `agents`, one
  entry per agent in the same order as the lines. Each entry has:
  - `agent`, the adapter name such as `codex`;
  - `name`, the display name;
  - `binary`, and `path` and `version`, which are `null` when the binary is not
    on `PATH`;
  - `installed`, which is `null` when a config file could not be read; the
    reason is then in `error`;
  - `installed_at`;
  - `fails_closed`: `true`, `false`, or `null` when it does not apply or the
    plugin is not installed;
  - `problems`, the number of `FAIL` checks; `doctor <agent>` shows them.
- `doctor --json` adds `"schema": 1` and `checks`, one check for each line
  the text shows, in order. `tools/doctor.py --json` prints
  `{"schema": 1, "ok": ..., "checks": [...]}` alone. Each check has:
  - `id`, its stable `<group>.<subject>` id, and `group` (see `--check`
    [below](#doctor));
  - `status`: `ok`, `warn`, `fail`, `skip` or `info`;
  - `subject`;
  - `agent`, the adapter name, or `null` for the settings, Mezmo, `mws`,
    `python3` and libraries checks;
  - `detail`;
  - `fix`, or `null`.

`schema` goes up only when a field is removed or changes meaning; a new
field does not change it.

`install` writes into each agent's user config folder and honors the agent's
own override: `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`,
`COPILOT_HOME`, `GOOSE_PATH_ROOT`, `XDG_CONFIG_HOME` (OpenCode),
`PI_CODING_AGENT_DIR` and `FACTORY_HOME_OVERRIDE` (Droid); Windsurf and Antigravity CLI have none. Before it edits a JSON file, it saves a copy next to it
as `<name>.mezmo-backup-<time>` and prints the path. It writes through a
symlink and keeps the file's mode, such as `0600`. It never writes the
token. Running it twice changes nothing. Over an older install, it replaces
each copied file that differs from this checkout and prints `update <file>`,
and copies back one that is missing.
Claude Code and Gemini CLI keep their own copy, so for them run `uninstall`,
then `install`. `uninstall` removes the entries and
files `install` added, then each key or file that leaves empty, such as an
empty `hooks` object or Claude Code's empty `enabledPlugins`, even one that
was empty before the install. It keeps a Cursor `hooks.json` with only
`version`: Cursor may have written that file itself. Codex keys hook trust by position, so where
other groups follow the Mezmo group in `hooks.json`, `uninstall` leaves an empty
group in its place and those hooks stay trusted. Where a Mezmo handler sits
ahead of your own handler in one group, `uninstall` changes no Codex file,
names the handlers that would move and how to remove the entry by hand, and
exits 1.

| Agent | `install` name | `install` runs | Why this way |
| --- | --- | --- | --- |
| Claude Code | `claude-code` | `claude plugin install mezmo --marketplace <this repo> -s user`, after it uninstalls an older `mezmo-governance` plugin | `claude plugin install --help`: the marketplace may be "a path" |
| Codex CLI | `codex` | copies the governance and ledger hooks, merges `codex/hooks.example.json` into `hooks.json` | `doctor` and `smoke` check this file install; the native plugin is [below](#codex-cli-copilot-cli-and-droid) |
| Cursor | `cursor` | copies the hook, merges `cursor/hooks.example.json` into `~/.cursor/hooks.json` | `cursor-agent plugin` only adds marketplaces from a git URL |
| Gemini CLI | `gemini-cli` | `gemini extensions install ./gemini-cli --consent --skip-settings` | `gemini extensions install --help`: "from a git repository URL or a local path" |
| Copilot CLI | `copilot` | copies the hook and `hooks.example.json` to `~/.copilot/hooks/` | `doctor` and `smoke` check this file install; the native plugin is [below](#codex-cli-copilot-cli-and-droid) |
| Goose | `goose` | copies the plugin to `~/.agents/plugins/mezmo-governance/` | `goose plugin install` takes a git URL whose root is the plugin |
| OpenCode 2.x | `opencode` | copies `opencode/` and names it in `opencode.json` with options; the key stays in a file you write | `opencode plugin add` takes an npm or git package only |
| Pi | `pi` | `pi install ./pi` | `pi install --help`: `pi install ./local/path` |
| Droid | `droid` | copies the hook, merges `droid/hooks.example.json` into `~/.factory/hooks.json`; refuses, changing nothing, when that would hide hooks Droid reads from `settings.json` or the older `hooks/hooks.json` | `doctor` and `smoke` check this file install; the native plugin is [below](#codex-cli-copilot-cli-and-droid) |
| Windsurf | `windsurf` | copies the hook, merges `windsurf/hooks.example.json` into `~/.codeium/windsurf/hooks.json`; refuses, changing nothing, when Windsurf would drop that file whole | Windsurf reads hooks only from `hooks.json` files |
| Antigravity CLI | `antigravity` | copies the hook, adds the `mezmo-governance` hook from `antigravity/hooks.example.json` to `~/.gemini/config/hooks.json`; refuses, changing nothing, when Antigravity would drop that file whole or it already has a `mezmo-governance` hook | `doctor` and `smoke` check this file install; an `agy plugin install` route was not built |

The Gemini CLI install runs with `GEMINI_CLI_TRUST_WORKSPACE=true` for that
one command, so Gemini asks nothing and adds no folder to `trustedFolders.json`.
Codex skips its five hook entries until you trust them in `/hooks`. Pi loads the extension
from this checkout, and Claude Code keeps it as the marketplace, so keep the
checkout where it is. The
libraries (LangChain, OpenAI Agents SDK, Claude Agent SDK, Strands and Mastra) are set
up in app code; `install` points to their READMEs.

#### doctor

`doctor [agent...]` (`python3 tools/doctor.py` runs the same check for all agents) checks the settings, that Mezmo
answers and takes the key, and, for each coding agent on your `PATH`, its
version, the user-level install and its fail-closed setting. An install the
agent has turned off or does not trust fails: a disabled Claude Code plugin,
Gemini CLI extension or hook, or Goose plugin, and a Codex hook whose
trust Codex does not list as current, Droid's `hooksDisabled`, a Windsurf or
Antigravity CLI `hooks.json` that the agent would drop, and an Antigravity
CLI hook with `"enabled": false`. A Codex or Gemini CLI hook installed
before the guard learned to keep a deliberate block quiet gets a warning
with the reinstall step. It also runs
each installed Python hook against a closed port and checks that the hook
denies. A Codex, Cursor, Copilot, Goose, Droid, Windsurf or Antigravity CLI hook copy that differs from this
checkout gets a warning to run `install` again. A hook script whose `AGENT` names another
agent fails, as when `MEZMO_GOVERNANCE_HOOK` points at it: Mezmo then gets that agent's
`tool_namespace`, and this agent's rules never match. It reads the agent configs
and changes nothing. `info` lines give the add-agent form values from
step 1 of [Connect to Mezmo](#connect-to-mezmo). A key can pass the key check
and still belong to no agent. Add `--probe` to send Mezmo one test call for
the tool `doctor:probe`, which shows up in Mezmo like any other call.
The World Simulator (mws) is an extra the setup agent may offer: without
`--mws` the doctor prints `skip  mws: not chosen`, which is not a failure;
with it, the doctor runs `fabric doctor`.

Each line belongs to a check group: `settings`, `mezmo`, one per agent
(`codex`, `claude-code`, ...), `mws`, `smoke`, `forms` and `libraries`;
`--list-checks` prints them. A line's id is its group, a dot and its
subject in lower case with dashes, such as `codex.codex-hooks`. `--check`
takes a group or an id, repeats, and shows only those lines; it keeps the
agents you name. A `--check` that matched no line prints a `skip` line,
or a `FAIL` naming the check that stopped it: an earlier one in its group,
the settings for `mezmo`, or the agent's install for `smoke`, whether or
not `--check` shows that check. A failure after which the doctor still
runs every later check, such as a bad timeout, `disableAllHooks` or a hook
without its fail-closed setting, is never named as that cause.
`--check smoke` also fails when an agent
with a failed install has no smoke line, and warns when a warning, such
as a config it could not read, kept an agent's smoke from running. A
warning that stopped a check gives a `warn` naming it. A `skip` a check gives as its own answer, such
as `claude-code.claude-code-ledger` when Mezmo is not set up, stays a `skip`; a later
failure never counts as its cause. An agent's smoke, such as
`smoke.droid-smoke`, fails even when it denied, if its hook script is for
another agent or `python3` failed: those lines judge what the smoke ran.
It also fails, as `--check smoke` does, when any line of its agent
failed, such as `disableAllHooks`, a disabled plugin or a managed switch,
or the shell settings line names that agent: the smoke runs the script
by hand, so it passes while the agent never runs the hook.
When the doctor could not read the script or tell its agent, the smoke
gives a `warn`.
`--json` prints the lines shown as checks, as [JSON output](#json-output)
lists them; a check that `--check` found stopped keeps only the line
naming the cause. The
doctor exits 1 when a line shown is `FAIL`; `warn`, `skip` and `info` pass.
An unknown group, or an id whose subject is not lower case with dashes,
exits 2 from both `doctor` and `tools/doctor.py`; a well-formed id that
matched no line is the `skip` above, which passes.

#### smoke

`smoke` starts its own mock, sends each installed hook or plugin one shell
call (it must be denied) and one read (it must be approved), and prints a
line for each. The OpenCode plugin gets the options from `opencode.json`,
as OpenCode passes them, with the mock's URL and key in place of yours;
`smoke --live` keeps yours and reads each `{file:...}`. It calls no model and never sends your key.

`smoke --live [agent...]` sends the same two calls, the agent's shell tool
and its read tool, to Mezmo at `MEZMO_GOVERNANCE_URL` with
`MEZMO_GOVERNANCE_TOKEN`. Your policy decides each call, so each line says
allowed, denied with Mezmo's reason, or pending approval. A call held for
approval waits 15 s unless you set `MEZMO_GOVERNANCE_TIMEOUT_SECONDS`. It
exits 1 only when a call reached no decision, such as a `401`, an unknown
agent or no connection. The calls show up in Mezmo like any other, but not
in your local audit log.

### Claude Code

```text
/plugin marketplace add mezmo/agent-plugins
/plugin install mezmo@mezmo
```

This installs at user scope, for every project, which is right: the install
scope doesn't pick a Mezmo environment or account, setup does. Then run
`/mezmo:setup`, or ask Claude to set up Mezmo: it asks you to copy a Mezmo personal access token (User
Preferences > Access Tokens) and reads it from the clipboard. It keeps the token
in the system credential store, turns on the ledger and connects Mezmo MCP
with it, so you can ask Claude to investigate and it reads the ledger first.
Governance is optional: `/mezmo:setup governance` turns it on with the same
token. `/mezmo:test` shows the ledger's last send.

For a project in another Mezmo environment or account, run
`/mezmo:setup --here` in that project, or ask Claude to "set up Mezmo for this
directory with this MCP URL": its environment and account then apply
there only, so one directory per environment or account works. The plugin
reads none of the variables below: setup is its only configuration, and
`MEZMO_MCP_URL` picks another Mezmo environment. Only you can turn governance
or the ledger off (`/mezmo:off`, `/mezmo:off ledger`) or undo setup
(`/mezmo:remove`); see
[what Claude can change](claude-code/README.md#what-claude-can-change), limits
included. Details:
[claude-code/](claude-code/).

### Codex CLI, Copilot CLI and Droid

The same repository is a marketplace for each, and each reads its own manifest
and gets its own adapter. Use this or `./mezmo-governance install`, not both:
both run the hook twice. `smoke` checks only the file install; `doctor` also checks the native Codex plugin.

- Codex CLI: `codex plugin marketplace add mezmo/agent-plugins`, then `codex plugin add mezmo@mezmo`, then trust all five hooks in `/hooks` (governance and ledger, for `PreToolUse` and `PostToolUse`, and the ledger for `Stop`).
  **Until you trust them, Codex skips the hooks without a warning and every tool runs ungoverned** (seen live on 0.163.0).
  `doctor` asks `codex app-server` for the trust state and fails when the PreToolUse hook is not trusted or changed since you trusted it.
  For a headless setup, `codex app-server` method `hooks/list` gives each hook's key and current hash; add a
  `[hooks.state."<key>"]` table with `trusted_hash = "<hash>"` to `$CODEX_HOME/config.toml` for each.
  After each plugin update, approve every hook again; until then Codex runs tools ungoverned (see [Upgrading](codex/README.md#upgrading)).
- Copilot CLI: `copilot plugin marketplace add mezmo/agent-plugins`, then `copilot plugin install mezmo-governance@mezmo`.
  A local-path marketplace loads the hook from that checkout, so editing it or switching its branch changes the hook.
- Droid: `droid plugin marketplace add mezmo/agent-plugins`, then `droid plugin install mezmo-governance@agent-plugins --scope user`.
  Droid names the marketplace after its source repository, `agent-plugins`; `droid plugin marketplace list` shows it. Run live on 2026-10-17. See [droid/](droid/).

### Install by hand

Each adapter's README has the manual steps, the fallback when the command
does not fit your setup.

| Agent | Hook | Fails closed? | Install |
| --- | --- | --- | --- |
| [Claude Code](claude-code/) | `PreToolUse` command hook (plugin), Bash and MCP calls only: Read, Edit, Write and other built-in tools run ungoverned | on a crash or timeout yes, with `onFailure: "block"`, on Claude Code 2.1.295 and later, once governance is on; until `/mezmo:setup governance` turns it on, it lets every call run (see [Fail behavior](claude-code/README.md#fail-behavior)) | `/plugin marketplace add mezmo/agent-plugins`, then `/plugin install mezmo@mezmo` and `/mezmo:setup` |
| [Codex CLI](codex/) | `PreToolUse` command hook | on a crash yes (with the `\|\| exit 2` guard); on a timeout no; an untrusted hook is skipped, also in headless `codex exec`; until setup turns governance on, it lets every call run (see [Fail behavior](codex/README.md#fail-behavior)) | copy the seven scripts, merge `hooks.example.json`, trust the five entries in `/hooks` |
| [Cursor](cursor/) | `preToolUse` hook | yes, with `failClosed: true`; cloud agents do not load `~/.cursor/hooks.json` and run ungoverned (see [Fail behavior](cursor/README.md#fail-behavior)) | copy the script, merge `hooks.example.json` |
| [Gemini CLI](gemini-cli/) | `BeforeTool` command hook | on a crash yes (with the `\|\| exit 2` guard); on a timeout no | `gemini extensions install ./gemini-cli`, or copy the script and merge `settings.example.json` |
| [GitHub Copilot](copilot/) | `preToolUse` hook (CLI, cloud agent, VS Code on the Copilot and Local harnesses) | on a crash yes (VS Code Local needs the `\|\| exit 2` guard); on a timeout no | copy the script, add `hooks.example.json` to `~/.copilot/hooks/` |
| [Goose](goose/) | `PreToolUse` plugin hook | yes, with `on_failure: block` | copy the plugin to `~/.agents/plugins/mezmo-governance/` |
| [Droid](droid/) | `PreToolUse` command hook | on a crash yes (with the `\|\| exit 2` guard); on a timeout no; an interactive session skips every hook in a folder you have not trusted | copy the script, merge `hooks.example.json` into `~/.factory/hooks.json` |
| [Windsurf](windsurf/) | `pre_run_command`, `pre_read_code`, `pre_write_code` and `pre_mcp_tool_use` hooks. Partial coverage: grep/find, `write_to_file`, web search, URL reads, git commit, deploy and subagents run ungoverned, and Restricted Mode loads no hooks | on a crash yes (with the `\|\| exit 2` guard); Windsurf sets no hook timeout | copy the script, merge `hooks.example.json` into `~/.codeium/windsurf/hooks.json` |
| [Antigravity CLI](antigravity/) | `PreToolUse` command hook | yes: a crash, a non-zero exit, output that is not JSON and a timeout all block | copy the script, add the `mezmo-governance` hook from `hooks.example.json` to `~/.gemini/config/hooks.json` |
| [Pi](pi/) | `tool_call` extension | yes | `pi install ./pi`, or copy the folder to `~/.pi/agent/extensions/` |
| [OpenCode](opencode/) 1.x and 2.x | `tool.execute.before` plugin | on a crash yes; a plugin that fails to load lets every tool run (on 2.x `opencode plugin list` shows `-` for it) | 2.x: copy the folder, name it in `opencode.json` `plugins` with options; 1.x: copy to `~/.config/opencode/plugins/` |
| [Strands](strands/) 1.69 (Python) | Native plugin wrapping tool execution; optional Governance and Ledger | yes, for covered calls when Governance is enabled and the plugin is registered as the last execution wrapper | `pip install ./strands` |
| [LangChain](langchain/) v1 | `AgentMiddleware` (`wrap_tool_call` and `awrap_tool_call`) | yes | `pip install ./langchain` |
| [OpenAI Agents SDK](openai-agents/) (Python) | tool input guardrail on function and MCP tools; refuses hosted MCP; other hosted tools are not gated | yes | `pip install ./openai-agents` |
| [Mastra](mastra/) | agent `hooks.beforeToolCall` | yes | copy the files, pass `hooks` |
| [Claude Agent SDK](claude-agent-sdk/) (Python and TypeScript) | `PreToolUse` callback in the agent options | yes | Python: `pip install ./claude-agent-sdk/python`; TypeScript: copy the files; pass the hooks in `hooks` |

"Fails closed" means the tool does not run when the plugin itself crashes,
times out, or cannot start. Every plugin denies the call when Mezmo denies it,
cannot be reached, or returns something it does not understand.

Editors that run agents over ACP, such as Zed, run the agent's own hook:
Claude Code, Codex and Goose are governed there. Gemini CLI is not. Claude
Code in Zed is governed only when its CLI is 2.1.295 or later: Zed's cached
adapter can bundle an older CLI, which ignores `onFailure: "block"`. Point the
adapter at your installed `claude` with `CLAUDE_CODE_EXECUTABLE`. See
[docs/live-testing.md](docs/live-testing.md#zed).

## What each agent gets

Each cell is yes, partial, no or n/a. A number points to the note below the
tables: why, and whether the agent lacks the hook or event (a platform
limit) or the feature is not built yet.

Coding agents:

| Feature | [Claude Code](claude-code/) | [Codex](codex/) | [Cursor](cursor/) | [Gemini CLI](gemini-cli/) | [Copilot](copilot/) | [Windsurf](windsurf/) | [Goose](goose/) | [Droid](droid/) | [Pi](pi/) | [Antigravity](antigravity/) | [OpenCode](opencode/) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Governance check before a tool call | partial: shell, MCP (1) | partial: all but hosted tools (2) | partial: all, not cloud agents (3) | yes: all | yes: all | partial: shell, file, MCP (4) | yes: all | yes: all | yes: all | yes: all | yes: all |
| Fails closed on a plugin crash or timeout | yes | partial (5) | yes | partial (5) | partial (5) | yes | yes | partial (5) | yes | yes | partial (6) |
| Approval holds (Send for Approval) honored | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| Ledger record of calls | yes | yes | yes | no (7) | yes | yes | yes | yes | yes | yes | yes |
| Ledger records a failure with its error text | yes | partial (8) | yes | no (7) | partial (9) | partial (10) | partial (11) | yes | yes | yes | yes |
| `keep_output_for` (tool output kept) | yes | yes | yes | no (7) | yes | partial (10) | no (11) | yes | yes | no (12) | yes |
| Mezmo MCP connected by setup | yes | yes | yes | no (7) | yes | yes | yes | yes | no (13) | no (14) | partial (15) |
| `mezmo-governance setup <agent>` | no (16) | yes | yes | no (7) | yes | yes | yes | yes | yes | yes | yes |
| Personal access token entered at a hidden prompt | yes | yes | yes | no (7) | yes | yes | yes | yes | yes | yes | yes |
| A token for each environment; several environments | yes | partial (17) | partial (18) | no (7) | partial (18) | partial (18) | partial (18) | partial (18) | partial (18) | partial (18) | partial (18) |
| `doctor` checks it | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| Governance and Ledger off are person-only | yes | partial (19) | no (20) | no (7) | no (20) | no (20) | no (20) | no (20) | no (20) | no (20) | no (20) |
| Sends runtime and version at registration | no (32) | no (32) | no (32) | no (32) | no (32) | no (32) | no (32) | no (32) | no (32) | no (32) | no (32) |
| Sends its tool inventory (configured servers and tools) | no (33) | no (33) | no (33) | no (33) | no (33) | no (33) | no (33) | no (33) | no (33) | no (33) | no (33) |
| Sends a category per built-in tool (shell, file read, file write) | no (35) | no (35) | no (35) | no (35) | no (35) | no (35) | no (35) | no (35) | no (35) | no (35) | no (35) |
| Install method | plugin | plugin or hooks file | hooks file | extension or hooks file | plugin or hooks file | hooks file | plugin | plugin or hooks file | extension | hooks file | plugin |

Agent SDKs:

| Feature | [Agent SDK](claude-agent-sdk/) | [LangChain](langchain/) | [Mastra](mastra/) | [OpenAI Agents](openai-agents/) | [Strands](strands/) |
| --- | --- | --- | --- | --- | --- |
| Governance check before a tool call | yes: all | partial (21) | partial (22) | partial (23) | yes: all |
| Fails closed on a plugin crash or timeout | yes | yes | yes | yes | yes |
| Approval holds (Send for Approval) honored | yes | yes | yes | yes | yes |
| Ledger record of calls | no (24) | no (24) | no (24) | no (24) | yes |
| Ledger records a failure with its error text | no (24) | no (24) | no (24) | no (24) | partial (25) |
| `keep_output_for` (tool output kept) | no (24) | no (24) | no (24) | no (24) | no (25) |
| Mezmo MCP connected by setup | no (26) | no (26) | no (26) | no (26) | no (26) |
| `mezmo-governance setup <agent>` | no (26) | no (26) | no (26) | no (26) | no (26) |
| Personal access token entered at a hidden prompt | no (27) | no (27) | no (27) | no (27) | no (27) |
| A token for each environment; several environments | partial (28) | yes | partial (28) | yes | partial (28) |
| `doctor` checks it | no (29) | no (29) | no (29) | no (29) | no (30) |
| Governance and Ledger off are person-only | n/a (31) | n/a (31) | n/a (31) | n/a (31) | n/a (31) |
| Sends runtime and version at registration | no (32) | no (32) | no (32) | no (32) | no (32) |
| Sends its tool inventory (configured servers and tools) | no (34) | no (34) | no (34) | no (34) | yes |
| Sends a category per built-in tool (shell, file read, file write) | no (35) | no (35) | no (35) | no (35) | no (35) |
| Install method | package (Python) or copied files (TypeScript) | package | copied files | package | package |

"Person-only" guards against a mistake, not against an agent with a shell:
it can still edit `~/.mezmo/config.json`. See
[what Claude can change](claude-code/README.md#what-claude-can-change).

1. Planned: the MCP governance design widens the Claude Code hook in step
   5 of 7. Today its matcher is Bash and MCP calls only
   (`claude-code/hooks/hooks.json:9`), so Read, Edit, Write and the other
   built-in tools run with no check.
2. Platform limit: every tool call Codex runs a hook for goes to
   Governance, as the hook's matcher is `.*`
   (`codex/hooks/hooks.json:6`): shell, `apply_patch`, MCP and
   `update_plan`. Codex runs no hook for a hosted tool such as
   `WebSearch` (`codex/README.md:868`, Codex 0.167.0).
3. Platform limit: Cursor cloud agents do not load `~/.cursor/hooks.json`;
   they run ungoverned unless the project's `.cursor/hooks.json` has the
   hook.
4. Platform limit: Windsurf has no hook for grep and find, `write_to_file`,
   web search, URL reads, git commit, deploy or subagents, and Restricted
   Mode loads no hooks (language server 1.126.0).
5. Platform limit: the agent has no fail-closed setting. The `|| exit 2`
   guard blocks a crash, but a hook the agent kills at its timeout lets
   the tool run. Codex and Droid also skip a hook you have not trusted.
6. Platform limit: OpenCode runs every tool when the plugin fails to load;
   `opencode plugin list` shows `-` for it on 2.x.
7. Not built: Gemini CLI has no setup, Ledger or Mezmo MCP. Its consumer
   plans ended on 2026-06-18 and Antigravity CLI replaces it, so its setup
   was cancelled (sd:13273). It is governed with `MEZMO_GOVERNANCE_URL` and
   `MEZMO_GOVERNANCE_TOKEN` from the shell, and follows a saved governance
   off.
8. Platform limit: Codex runs `PostToolUse` only for a call it counts as
   successful, so a failed call records `started` only, or `ran` with no
   exit status (Codex 0.167.0).
9. Platform limit: VS Code's Local harness sends no `postToolUseFailure`
   event, so a failed call there is not recorded as failed. Copilot CLI
   records it.
10. Platform limit: of Windsurf's post hooks only `post_mcp_tool_use`
    carries a result, so only MCP output and MCP failures are recorded.
11. Platform limit: Goose 1.54.0 sends no tool result. The
    `PostToolUseFailure` event records the failure, with no error text.
12. Platform limit: Antigravity CLI's `PostToolUse` sends no tool result,
    only a failed tool's error text.
13. Platform limit: Pi has no MCP client.
14. Platform limit: Antigravity CLI can read an MCP header from neither a
    file nor the environment.
15. Platform limit: OpenCode's service sees no shell variables, so the
    entry reads the token from a 0600 key file. With the token in the
    Keychain or secret-tool, setup writes no entry.
16. Not needed: `/mezmo:setup` sets up Claude Code from inside it. It
    reads the token from the clipboard, or prints a command for your
    terminal that asks for it at a hidden prompt.
17. Not built: Codex saves a token for each environment but uses one
    environment per Codex home; an account for each directory is
    sd:14404.
18. Partly built: setup saves a token for each environment, but each agent
    uses the one environment setup last recorded for it. Run setup again
    with `--mcp-url` to move it. One environment per directory: not filed.
19. Not built: the `mezmo-setup` skill leaves `--governance off`,
    `--ledger off` and `--remove` to you, but the script takes them without
    a terminal. Not filed.
20. Not built: `setup <agent> --governance off --mcp-url <url>` and
    `--ledger off` run without a terminal, so an agent can run them. Not
    filed.
21. Platform limit: tools the model provider runs itself, such as web
    search or code execution, never reach the middleware. A remote MCP
    tool of that kind is refused.
22. Platform limit: provider-executed tools, a direct `execute` call and
    the tools `prepareStep` returns fire no Mastra hook (`@mastra/core`
    1.77.0). `governTools` gates the last two.
23. Platform limit: the SDK runs input guardrails only for function
    tools, so OpenAI's hosted tools run ungated. Hosted MCP and the local
    shell, computer and patch tools are refused.
24. Not built: these libraries send nothing to the Ledger. Not filed.
25. Not built: Strands' Ledger records each call's outcome, but neither
    its error text nor its output. Not filed.
26. Not built: the app's own code connects MCP servers and sets the
    library up; there is no setup for it. Not filed.
27. Not built: the libraries read a Governance service token from the
    app's environment, and Strands also a personal access token for the
    Ledger. The READMEs save it with the key store's own hidden prompt
    (`security add-generic-password -w`). Moving them to the personal
    access token is in sd:13342's title and not built.
28. Not built: Mastra, the TypeScript Agent SDK hooks and Strands read one
    environment from the process environment. The Python Agent SDK hooks,
    LangChain and OpenAI Agents take an endpoint and key per instance. Not
    filed.
29. Not built: these libraries are set up in app code, so `doctor` skips
    them; `examples/check.sh` runs each example. Not filed.
30. Not built: sd:13521 onboards Strands into `doctor`.
31. The app's code and environment turn these on and off; there is no
    switch for an agent to use.
32. Not built (sd:14497): setup registers an agent with its name,
    `instance_id` and `user_id` only (`codex/mezmo_settings.py:1319`, which
    Claude Code, Codex and `setup <agent>` share), with no `runtime_name`
    or version. Gemini CLI and the SDKs are registered in Mezmo by hand.
33. Planned: design step 5 of the MCP governance design, a plugin
    command.
34. Not built: Strands' `sync_catalog` sends one
    (`strands/mezmo_strands/catalog.py:85`); the other libraries have none.
    Not filed.
35. Not built: proposed by the MCP governance design.

## Settings

| Variable | Required | Default |
| --- | --- | --- |
| `MEZMO_GOVERNANCE_URL` | yes | none |
| `MEZMO_GOVERNANCE_TOKEN` | yes | none |
| `MEZMO_GOVERNANCE_TIMEOUT_SECONDS` | no | `590`, the longest the plugin waits for a person to decide |
| `MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS` | no | `5` |
| `MEZMO_GOVERNANCE_AUDIT_LOG` | no | `~/.mezmo/governance-audit.jsonl` |

The Claude Code and Codex plugins differ: they read neither variable. Their
setup saves a personal access token for one Mezmo environment, and governance
registers an agent for it, and the URLs come from that environment's MCP URL
(see [claude-code/](claude-code/#mezmo-mcp) and [codex/](codex/README.md#setup)).

### URLs for each Mezmo environment

Each Mezmo environment has one API URL, and every other URL follows from it.
Production's API URL is `https://api.mezmo.com`.

| What | URL | Production |
| --- | --- | --- |
| Governance (hooks) | `<API URL>/governance/workflow/authorize` | `https://api.mezmo.com/governance/workflow/authorize` |
| Policy API (`policy`) | `<API URL>/v3/governance` | `https://api.mezmo.com/v3/governance` |
| Ledger | `<API URL>/v1/audit/events` | `https://api.mezmo.com/v1/audit/events` |
| Mezmo MCP | `https://mcp.<domain>/mcp`, where the API URL is `https://api.<domain>` | `https://mcp.mezmo.com/mcp` |

The Claude Code and Codex plugins go the other way: you give them the MCP
URL, and they take the API URL from it by changing `mcp.` to `api.`. An
environment's API can answer on more than one domain. Take the API URL on
the domain whose `mcp.` host answers, so one domain serves all four. Ask
your Mezmo contact for another environment's API URL.

The hook examples set a 600 second hook timeout, so the plugin's own deadline
ends first and returns a clear deny. Windsurf has no hook timeout. Antigravity CLI
honored a 600 second timeout live: the hook's own 590 second deadline ended
first and blocked the call with `approval still pending`.

## What leaves your machine

Before each tool call it governs (for Claude Code, each Bash and MCP tool
call), the plugin sends Mezmo the tool name and its full arguments: the shell command, the file path, and for write tools the file
content. It also sends the session id and the tool call id (Gemini CLI, Antigravity CLI, Copilot, Droid and Windsurf send a fresh random id per call, because they expose none; VS Code Local exposes one). Tool results are
not sent to Mezmo: post-tool hooks only append a line to a local file. The
ledger sending of Claude Code, Codex and the agents `setup <agent>` set up,
below, is the one exception.

Not every plugin sends only that, and not only to the Governance service:

- The LangChain middleware records each approved call as an OpenTelemetry
  span. With `trace_payloads=True` the span also carries the full arguments
  and up to 8,000 characters of the result. The span goes wherever the app's
  OpenTelemetry exporter sends it; see [langchain/README.md](langchain/README.md).
- Where the agent gives a reason for a call, it goes to Mezmo as
  `tool_call_intent`, which approvers see: Bash's `description` in Claude
  Code and the Claude Agent SDK, `run_shell_command`'s `description` in
  Gemini CLI, `run_in_terminal`'s `goal` or `explanation` in VS Code Local,
  and Antigravity's `toolAction` or `toolSummary`. The LangChain and OpenAI
  Agents SDK `intent_provider` and Mastra's `intentProvider` send yours. See
  [docs/protocol.md](docs/protocol.md#optional-item-field).
- Claude Code's telemetry is opt-in (`/mezmo:setup telemetry`). It sends
  metrics, events and traces to Mezmo's OpenTelemetry endpoint, which is not
  the Governance service. While your settings point it at Mezmo, the plugin's
  status display also posts an empty body to that endpoint once per session
  to check the ingestion key. See [claude-code/README.md](claude-code/README.md#telemetry).
- Claude Code's ledger sending is on once `/mezmo:setup` saves a personal
  access token, until `/mezmo:off ledger` turns it off. It sends the ledger service, at the
  Mezmo API next to the MCP URL plus `/v1/audit/events`, a record when each
  tool call is requested and one when it ends. Bash and MCP calls
  carry their arguments and the result or error, each cut at 4,096
  characters. Other built-in tools carry only their file path, search path,
  URL host, description or subagent type and whether they worked. In an
  investigation it also sends what Claude writes between calls, cut at
  2,000 characters, read from the session's transcript. Records that
  can't be sent wait in a local retry file. This happens with governance on or
  off. The token only ever goes to the host it was saved for. See
  [claude-code/README.md](claude-code/README.md#ledger).
- Codex's ledger sending is on once its setup saves a personal access token.
  It sends to the Mezmo API next to the MCP URL in Codex's `config.toml`, plus
  `/v1/audit/events`. It uses the same limits and retry file, and records
  every tool Codex runs a hook for, such as `apply_patch`, `Bash`, MCP tools
  and `update_plan`, not only Bash and MCP calls. Turn it off with
  `./mezmo-governance setup codex --no-ledger`. See
  [codex/README.md](codex/README.md#ledger).
- The ledger sending of Cursor, GitHub Copilot, Antigravity CLI, OpenCode,
  Windsurf, Goose, Droid and Pi is on once `./mezmo-governance setup
  <agent>` saves a personal access token, unless the Ledger switch is saved
  off; `./mezmo-governance setup <agent> --ledger off` turns it off, for
  every agent, Claude Code and Codex included. It sends the same records
  as Codex, as application `mezmo-<agent>-plugin`: every tool call's full
  arguments when it starts, not only Bash and MCP, and output only for the
  tools `keep_output_for` lists (the Mezmo MCP by default), each cut at
  4,096 characters, with the tool name, the start of its command and the
  session and call ids. A record that can't be sent is dropped, not kept
  for retry. Only an agent whose own setup ran sends.
- Antigravity CLI sends its built-in tools' arguments as it gets them,
  including the model's `toolAction` and `toolSummary` notes. For every call,
  MCP calls too, the first of those that is set also goes as
  `tool_call_intent`.

Write policy on the assumption that Mezmo sees every argument, and keep secrets
out of tool arguments.

## Troubleshooting

Start with `./mezmo-governance doctor --probe` (or `python3 tools/doctor.py --probe`): it names most of the causes
below. It does not check the LangChain, OpenAI Agents SDK, Claude Agent SDK
or Mastra setup, which lives in app code; for those, run
[examples/check.sh](examples/).

| You see | Cause | Fix |
| --- | --- | --- |
| Every call runs and the mock prints nothing | the hook never ran | check the path in the hook config; Codex: trust the hook in `/hooks`; Claude Code: governance is off until `/mezmo:setup governance` turns it on, and the hook returns silently until then; Copilot: install in `~/.copilot/hooks/`, not `.github/hooks/`; Gemini CLI: use `~/.gemini/settings.json` or trust the folder; Goose: put the plugin in `~/.agents/plugins/` and use no `"*"` matcher; Droid: check the **Effective** tab of `/hooks` and trust the folder; Windsurf: trust the workspace, since no hook loads in Restricted Mode, and run `doctor`; Antigravity CLI: run `agy -p /hooks` and `doctor` |
| Every call is denied: `MEZMO_GOVERNANCE_URL must be a non-empty string` (Python) or `MEZMO_GOVERNANCE_URL is required` (TypeScript) | the agent did not inherit the variables | export them in the shell that starts the agent, or use the agent's own settings `env` block |
| `Mezmo Governance returned HTTP 401 EAUTH` | wrong or revoked service account token, or a service account without Governance permissions | give the agent's service account Governance permissions, then copy a fresh token from the service account in Mezmo |
| `Mezmo Governance returned HTTP 403 ENOAGENT: no agent is registered for these credentials` | Mezmo accepts the token, but no agent uses its service account | register an agent in Mezmo Governance and use the token of the service account that agent uses |
| `Mezmo Governance returned HTTP 403 EPOLICYUNASSIGNED: this agent has no policy assigned` | the agent exists but has no policy | assign a policy to the agent in Mezmo Governance |
| `Mezmo Governance returned HTTP 400 EINVAL: Bad Request` for one tool only | Mezmo accepts argument names made of letters, digits and `_` only, and the tool has one with `-` or `.` | none on the plugin side yet: the plugins send arguments exactly as the tool gets them; ask Mezmo to accept the name |
| `approval still pending` | policy needs a person and nobody decided in time | decide in Mezmo before the deadline. The default and the maximum of `MEZMO_GOVERNANCE_TIMEOUT_SECONDS` is 590, so raising it does not help; a lower value only ends the wait sooner. If the runtime stops the hook first, raise the runtime's own hook timeout, and keep it above the plugin's |
| `SyntaxError` or `TypeError` on start | `python3` is older than 3.9 | install a newer Python, or point the hook command at it |

The protocol, including polling and request identity, is in
[docs/protocol.md](docs/protocol.md).

## Tests

Python 3.9+ and Node 22.18+ (it runs `.ts` tests by type stripping). Tests
mock HTTP and never call Mezmo.

```bash
make test
```

Run one adapter with `make test-<folder>`, such as `make test-codex`, or the
`mezmo-governance` command's tests with `make test-tools`.
`make test-claude-code-mod` runs the Claude Code status display tests; it
needs the `claude` CLI and is not part of `make test`.

`make test` runs the LangChain middleware tests only when LangChain is
installed in `langchain/.venv` (see [langchain/](langchain/)), the
OpenAI Agents SDK guardrail tests only when the SDK is installed in
`openai-agents/.venv` (see [openai-agents/](openai-agents/)), and the Claude
Agent SDK transport tests only with `claude-agent-sdk/python/.venv` (see
[claude-agent-sdk/](claude-agent-sdk/)). The Strands tests use an installed
Strands SDK (see [strands/](strands/)). Make each venv once, with
Python 3.10+:

```bash
(cd langchain && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)
(cd openai-agents && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)
(cd claude-agent-sdk/python && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)
(cd strands && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)
```

What the tests confirm, what they do not, and the live-run table for each
agent are in [docs/live-testing.md](docs/live-testing.md#what-the-tests-confirm).

## Security

Report a vulnerability as described in [SECURITY.md](SECURITY.md), not in a
public issue.

Apache License 2.0. See [LICENSE](LICENSE).
