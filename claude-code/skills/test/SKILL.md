---
name: test
description: Check the Mezmo setup for Claude Code. Shows the MCP URL in effect and which settings file set it, the Mezmo environment it leads to, whether a personal access token or a Mezmo service key is saved for it and which one governance sends, the ledger hook's last send, the governance hook's last result, a check of the saved tokens against Mezmo, the telemetry settings with a test of the ingestion key, and whether Mezmo MCP connects. Use when the user asks why a tool call was blocked by Mezmo Governance, whether the Mezmo ledger, governance, telemetry or MCP works, or why Claude data is missing in Mezmo.
argument-hint: "[--check-only] [--signals traces logs metrics|--all-signals]"
allowed-tools:
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" check*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" status*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_check.py" *)
---

# Test the Mezmo setup

Arguments: $ARGUMENTS

## Ledger, governance and MCP

1. Show the settings in effect:

   ```bash
   python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status
   ```

2. Check the saved tokens against Mezmo. It sends the ledger an empty batch, which records
   nothing. With governance on the personal access token, it sends the test call setup sends,
   which Mezmo Governance records as one decision. With governance on the service token, it gets a
   lookup of a random decision, which records nothing; with governance off, a failure there is a
   warning. A service token is a normal choice, not a leftover:

   ```bash
   python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" check
   ```

3. Explain the results using this table:

   | What you see | What to tell the user |
   | --- | --- |
   | `MCP URL: ... (default)` | Production. Every call goes to `api.mezmo.com`. |
   | `MCP URL: ... (<settings file>)` | That file's `MEZMO_MCP_URL` points this directory (`.claude/settings.local.json`), or every directory (`~/.claude/settings.json`), at another Mezmo environment. All calls go there, with that environment's keys. If it's the wrong one, fix or remove it there, or run `/mezmo:setup --mcp-url <url> --here`. |
   | `MCP URL: ... (the environment)` | `MEZMO_MCP_URL` comes from the shell or managed settings, not a settings file setup writes. |
   | `This session still uses ...` | The settings changed after this session started. Start a new session for them to apply. |
   | `... config.json can't be read` | The ledger is off and every Bash and MCP call is blocked. Fix or delete `~/.mezmo/config.json`, then run `/mezmo:setup`. |
   | `Warning: MEZMO_LEDGER_INCIDENT_KEY=... is set ...` | Say this loudly. It isn't from `ledger_investigation.py launch`, so the hooks ignore it rather than file every call under that incident. Remove it where it's set, then restart Claude Code. To work on an incident, use `/mezmo:investigate`. |
   | `can't tell the Mezmo API from the MCP URL` | The URL's host must start with `mcp.`. Nothing is sent until it does. |
   | `Not set up` | Run `/mezmo:setup`. |
   | `Personal access token for <host>: none` | The ledger and Mezmo MCP are off in this environment. Tell the user to create a token in Mezmo under **User Preferences > Access Tokens**, then run `/mezmo:setup`. |
   | `Governance service token for <host>: sts_...` | A Mezmo service key (from **Settings > Organization > API Keys**) is saved. It is a normal choice, as good as a personal access token, not a leftover. With no personal access token saved, the ledger and Mezmo MCP send it. |
   | `Governance for <host> sends: the personal access token` (or `the governance service token`) | The token governance sends here, as setup recorded it. `, while it is saved` means no choice is recorded: the service key goes while it is saved, else the personal access token. To switch, the user runs `/mezmo:setup governance` and names the other token; setup keeps both saved. |
   | `rejected the personal access token` | A wrong or expired token, or one for another environment. Create a current one under **User Preferences > Access Tokens** and run `/mezmo:setup`. |
   | `Ledger: last send ..., HTTP 202` | The ledger hook's last send worked: each tool call is recorded. |
   | `FAIL: Ledger: last send ..., HTTP 401` (or `403`) | The ledger rejected the token. Records wait in the retry file and are resent once a working token is saved. |
   | `FAIL: Ledger: last send ... failed` | The hook couldn't reach Mezmo. Check the proxy, VPN or firewall. |
   | `This session: <id>. Read back its calls ...` | The id the ledger records this session's calls under. To read back this session's calls, call the Mezmo MCP tool `list_ledger_entries` with that `session_id`; never ask the user for it. |
   | `This session: unknown ...` | Claude Code did not pass its session id (`CLAUDE_CODE_SESSION_ID`). Ask the user for the session id, or pass a `target` instead. |
   | `Ledger: no send recorded yet` | In a new session, ask Claude to run `printf 'mezmo-onboarding-test\n'`, then run `/mezmo:test` again. |
   | `Output kept for: mezmo (the default)` | Every call is recorded; only the Mezmo MCP server's tools keep their output. Bash and other tools are recorded without it. `/mezmo:setup ledger` can add tools. |
   | `Output kept for: ...` with a warning | Say it plainly: the user added tools, so whatever they print, secrets included, is stored in the ledger, on the user's responsibility. `set --keep-output-for default` undoes it. |
   | `Account: <id>` | This directory works in that Mezmo account (`MEZMO_ACCOUNT`), with its own tokens. The personal access token line names the token's account and company. A missing token: save one with `/mezmo:setup --here`. |
   | `Governance for <host>: off` | Bash and MCP tool calls in this Mezmo environment (or account) run without a check. `/mezmo:setup governance` turns it on here; other environments and accounts keep their own setting. |
   | `Also on for: ...` | Governance is on in those other Mezmo environments or accounts. Directories that use them need that environment's or account's personal access token. |
   | `FAIL: governance is on, but ...` | Every Bash and MCP call is blocked. Claude can't run `/mezmo:setup` either, so tell the user to type `/mezmo:governance-off`, fix what the line names (a missing personal access token comes from **User Preferences > Access Tokens**), then run `/mezmo:setup governance`. |
   | `rejected the token governance sends` | The token is wrong or revoked, so every Bash and MCP call is blocked, `/mezmo:setup` included. Tell the user to type `/mezmo:governance-off`, then run `/mezmo:setup governance` and save a current token of the kind the `sends:` line names, or choose the other saved token. |
   | `ENOAGENT`, `EAGENTINACTIVE` or `EPOLICYUNASSIGNED` in the last result | The token is valid, but Governance found no active agent with a policy for it. `ENOAGENT`: run `/mezmo:setup governance` again. `EAGENTINACTIVE`: the agent was deactivated, so a new personal access token is needed. `EPOLICYUNASSIGNED`: an admin sets a default policy in Mezmo Governance. |
   | `approval still pending` | The policy sent the call to a person, and nobody decided in time. Approving it in Mezmo Governance lets the same call through when Claude retries it. |
   | `Mezmo MCP: not connected` | Run `/reload-plugins`, or start a new session, after setup. If it still fails, the personal access token is missing or rejected (above). |

4. Check whether this session has the MCP tools: whether a tool named
   `mcp__plugin_mezmo_mezmo__get_ledger_investigation` is among your tools, loaded or deferred.
   Don't call it. If not, tell the user: "Run /reload-plugins (or start a new Claude Code session)
   to use the Mezmo MCP."

## Telemetry

1. Show the settings:

   ```bash
   python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" status
   ```

2. If telemetry is configured, test the endpoint and key. With `--check-only` in the arguments, nothing is published. Without it, one small test record per selected signal tagged `mezmo.test=true` is sent. By default, use the configured signals; `--signals` selects them explicitly and `--all-signals` deliberately tests all three. If configuration is ambiguous or disabled, resolve it or ask which signals to test; never silently broaden the selection.

   ```bash
   python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_check.py" $ARGUMENTS
   ```

3. Explain the results using this table:

   | What you see | What to tell the user |
   | --- | --- |
   | Not configured | Run `/mezmo:setup telemetry`. |
   | Warnings or conflicting settings | Explain each one. Per-signal `OTEL_EXPORTER_OTLP_*_ENDPOINT`, `_PROTOCOL` or `_HEADERS` keys override the Mezmo settings. An `otelHeadersHelper` adds headers. `/mezmo:setup telemetry` can replace them. |
   | A note that a managed-settings file sets telemetry | Managed settings win over the user's file. Their administrator's settings decide where data goes. |
   | 401 or 403 | Mezmo rejected the ingestion key. Check it under **Settings > API Keys** in Mezmo, then rerun `/mezmo:setup telemetry`. |
   | 413 | A record is bigger than Mezmo's maximum message size. |
   | Network error | The machine can't reach `logs.mezmo.com` on port 443. Check the proxy, VPN or firewall. |
   | All checks pass, but no Claude Code data in Mezmo | See the list after this table. |

   If all checks pass but no Claude Code data shows up in Mezmo, these are the usual causes:

   - The session started before setup. Start a new session.
   - No Mezmo pipeline has an **OpenTelemetry** source yet. Add one.
   - Metrics are exported every 60 seconds, so wait a minute.
   - To see Claude Code's own export errors, the user can run this in a terminal and look for `[3P telemetry]` lines:

     ```bash
     claude -p "hello" --debug-file /tmp/claude-otel-debug.log && grep "3P telemetry" /tmp/claude-otel-debug.log
     ```

## Verify arrival and an actual governed call

Report endpoint acceptance as one step, not proof of destination arrival. Have the user
find the printed `test.run_id` with `service.name=mezmo-claude-plugin` and `mezmo.test=true`
in their pipeline destination. Then, in a new Claude session, ask for the harmless Bash
command `printf 'mezmo-onboarding-test\n'` and confirm its decision under the intended
Governance agent. Read/Edit/Write are intentionally not governed. Governance sends tool
arguments even with telemetry content capture off. Actual Claude spans use
`service.name=claude-code`; verify those separately. Mark each step not yet observed as
unverified. Do not create tokens, change policies or pipelines, or select accounts without
authorization.
