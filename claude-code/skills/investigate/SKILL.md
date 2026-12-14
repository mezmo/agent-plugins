---
name: investigate
description: Open or join a Mezmo investigation and record findings on it, so other agents and people working on the incident see what was established and the tool calls that show it. Use when the user asks Claude to investigate, triage or fix an incident, alert or outage from PagerDuty, Jira or Slack, or to pick up an investigation someone else started. For an incident whose errors spiked, open it here first, then find the cause with the Mezmo MCP's investigate-error-spike skill.
argument-hint: "<PagerDuty incident, Jira key or Slack channel>"
allowed-tools:
  - mcp__plugin_mezmo_mezmo__open_investigation
  - mcp__plugin_mezmo_mezmo__get_investigation
  - mcp__plugin_mezmo_mezmo__list_investigations
  - mcp__plugin_mezmo_mezmo__add_investigation_finding
  - mcp__plugin_mezmo_mezmo__close_investigation
  - mcp__plugin_mezmo_mezmo__reopen_investigation
  - mcp__mezmo__open_investigation
  - mcp__mezmo__get_investigation
  - mcp__mezmo__list_investigations
  - mcp__mezmo__add_investigation_finding
  - mcp__mezmo__close_investigation
  - mcp__mezmo__reopen_investigation
---

# Investigate an incident

A Mezmo investigation is the shared record of an incident: what was found, the tool calls that show
it, and how it ended. Once this session opens or joins one, the ledger files each of Claude's tool
calls under it, and every agent working on the incident reads the same record.

Arguments: $ARGUMENTS

## 1. Open

Call the `open_investigation` MCP tool with the link or id the user gave as `reference`:

| The user gave | `reference` |
| --- | --- |
| A PagerDuty incident | `{"source": "pagerduty", "id": "<incident id or link>"}` |
| A Jira issue | `{"source": "jira", "id": "<issue key or link>"}` |
| A Slack channel | `{"source": "slack", "id": "<channel id or link>"}` |
| Another link | `{"source": "url", "id": "<link>"}` |

Leave `title` out. If an open investigation is about it, the reply's `result` is `joined`. If none
is, the tool answers that a title is required to create one: ask the user whether to create it,
and only on a yes call again with the same `reference` and a `title`, one line on what is wrong,
such as `Checkout pods OOM-killed in prod`.

With nothing to go on, call it with neither `reference` nor `investigation_id`. On `result`
`choose`, show the user the open investigations it lists, and ask which one. Call again with the
`investigation_id` they pick, or, if they want a new one, with `create: true` and a `title`. When
none is open, the call creates one, so ask the user before making it, and give a `title`.

When the reply has a `url`, give it to the user: it is the investigation's page.

On `result` `closed`, the investigation is closed, and nothing this session does is filed under
it. Before any other work, ask the user whether to reopen it. On a yes, call
`reopen_investigation` with its `investigation_id`, then start the work. On a no, tell the user
the work will not be recorded on the investigation. If a later reply has `state` `closed`,
someone closed it meanwhile: stop and ask the same way.

## 2. Read before changing anything

The open reply holds the investigation and `findings_total`, how many findings it has, but not the
findings. Unless this session just created the investigation, call `get_investigation` with its
`investigation_id` before any other work. Its activity is the tool calls every agent made while in
the investigation, newest first. When `findings_total` is more than 0, read the findings too: they
come in pages, newest first, so pass the reply's `findings_next_cursor` as `findings_cursor` until
you have read the findings your work builds on. Build on that work: don't repeat a change someone
already made, or undo one they are waiting on.

## 3. Work the incident

- **Find the cause with the Mezmo MCP's skill.** This skill keeps the record; it analyses
  nothing. For an error spike, use the Mezmo MCP's `investigate-error-spike` skill when your agent
  lists it. Open the investigation first, so its tool calls are filed under it too.
- **One command per Bash call.** No `;`, `&&` or `||` chains. The ledger records one entry per
  tool call, with the exit status of its last command. In the first real run, `ls -la; ls /nope`
  was recorded as one call that ran, and the failure was visible only in the output. Separate
  calls give each action its own entry, outcome and approval, and its own number to cite.
- **Stay on the incident's service and namespace.** Act only on the service and environment the
  incident names. If a command fails because its target isn't found, report that and stop. Don't
  search the cluster for another deployment with the same name and act on that one: it belongs to
  someone else. In the first real run, after a `NotFound` the agent twice went looking, and found
  a real deployment of the same name in another namespace, one approval away from rolling it back.

## 4. Record

While the session is in the investigation, the ledger numbers each Bash and MCP call after it
ends, and tells you: `Ledger call 14.` The investigation tools get no number.

When something is established, call `add_investigation_finding` with the `investigation_id`:

- `content`: what you established, in plain sentences.
- `cites`: the numbers of the calls whose results show it, as the ledger gave them, such as
  `[14, 17]`. Cite only those. Don't run a call again to cite it: the ledger keeps a copy of each
  numbered call, and a number it didn't give refuses the finding.
- `links`: web pages that show it, such as a dashboard or a runbook.
- `headline`: one line on where things stand, when that changes.

Take any time you write from the investigation's activity or a command's output, in UTC, never
from memory, or leave times out.

## 5. Close

When the user says it is done, call `close_investigation` with the `investigation_id`:

- `result`: `resolved` when the problem is fixed and you checked that it stays fixed, `no_action`
  when nothing needed doing, such as a false alarm.
- `summary`: what happened and how it ended, for whoever reads the investigation next.
- `cause` and `fix`, where known.
- `rests_on`: the ids of the findings the cause and fix rest on.

Don't close it when only your part is done: the user decides when the incident is over.

## 6. No investigation tools

If no `open_investigation` tool is available, tell the two cases apart:

- The Mezmo MCP server is connected (its other tools, such as `list_ledger_entries`, are
  available) but has none of the investigation tools: they are not enabled for this account's
  region yet. Say so, and don't ask for a token.
- The Mezmo MCP server is not connected: Mezmo MCP has no personal access token for this
  environment. Tell the user to create one in Mezmo under User Preferences > Access Tokens, run
  `/mezmo:setup`, then `/reload-plugins`, and go on without the record only if they say to.
