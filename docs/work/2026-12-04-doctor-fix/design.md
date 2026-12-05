---
title: mezmo-governance doctor gets stable check ids, --json and --fix with a confirm
created: 2026-12-04
item: sd:12352
---

# Design — doctor-fix

The item's row holds status and decisions; this page holds the shape.
Context: the Set up Mezmo agent design, agent-onboarding-research `40-docs/DESIGN-setup-agent.md` (sd:12329), section 7.

## Problem

`tools/doctor.py` reads the setup and prints one line per check (`ok`, `warn`, `FAIL`, `skip`), with a `Fix:` hint, and exits 1 on a failure. It never changes anything.
An agent that sets Mezmo up, and a person whose setup broke, both need three more things:

- a fix the tool applies, not only a hint to copy;
- output a program can read, so the setup agent and `/mezmo:test` share one set of checks;
- one check at a time, by name, so a fix can be proved by running its check again.

`/mezmo:test` (claude-code/skills/test) runs its own `governance_config.py status` and `check` today, so the two disagree in places (walk F08, F15).

## Approach

1. **Stable ids.** Each check gets an id such as `credentials.source` or `governance.policy-assigned`. `doctor --list-checks` prints them; `doctor <id>...` runs only those (copied from `brew doctor`).
2. **Groups**, in this order, because each needs the one before: `runtime` (Python, agent versions, hook registered, fail-closed), `credentials` (key present, its source, valid, least privilege), `environment` (API, MCP and ledger URLs name one environment), `governance` (agent active, policy assigned, one call per path with `--probe`), `ledger` (last send 202, retry queue empty). A group stops at its first failure and marks the rest `skip`, naming the failure.
3. **`--json`**: one object, `{"checks": [{"id", "status", "detail", "fix": {"kind", "command"|"text"}}], "failed": bool}`. Exit 0 with every check `ok` or `warn`, 1 with a `FAIL`, 2 on a usage error, in text and JSON alike (`gh auth status` leaves JSON at 0; we do not, so one exit rule serves both).
4. **`--fix`**: for each failed check whose fix is local and reversible, show the change and ask `[y/N]` on the terminal; with no terminal, apply nothing and print the plan. A fix never runs for a check that passed. After each fix, run that check again and report the new status.
5. **Never print a secret.** `Report` already redacts the token; JSON goes through the same redaction.
6. **Run without the agent.** `./mezmo-governance doctor` runs from a plain shell. A broken Governance setup blocks the agent's own Bash (walk F09), so the skill tells the person this line when its own calls are blocked.

Fixes in scope, all local:

| Check | Fix |
|---|---|
| `credentials.env-override` | Blank the overriding `MEZMO_*` variable in the folder's `.claude/settings.local.json` `env` block (walk F07, F14) |
| `environment.mcp-url` | Set the plugin's `mcp_url` to the API's environment |
| `runtime.hook-registered` | Run `install <agent>` for that agent |
| `ledger.retry-queue` | Resend the waiting records once |

Rejected: fixing account state (registering an agent, assigning a policy) from the doctor. It needs an Admin key the agent must not hold, and S02 keeps publishing and assigning with the person. The doctor prints the console link instead.

## Non-goals

- Pipelines, data arrival and mws checks: opt-in groups for later, owned by the setup skill.
- Windows.
- Changing a key. A new key goes through `/mezmo:setup` and its key-file route.

## Failure table

| Step | State moved | Failure | Recovery | Test |
|---|---|---|---|---|
| Blank an env override | Writes `.claude/settings.local.json` | Crash mid-write; file is not JSON; the file holds other keys | Write a temp file and rename; refuse and name the file when it is not JSON; change only `env.<NAME>`; keep a `.bak` | Kill after the temp write: the original is intact. A non-JSON file: refused, unchanged |
| Set `mcp_url` | Plugin option through `claude plugin configure --values-stdin` | `claude` missing or refuses; plugin not installed from a marketplace | Report the refusal and print the `/plugin configure` line; no partial write, since the CLI writes the option | Stub `claude` exiting 1: FAIL with the manual line, no change |
| Install a hook | The agent's user config, through `install` (its own backup and dry run exist) | Config changed by the user between plan and apply | Re-read before writing; refuse when it differs from the plan shown | Change the file after the prompt: refused |
| Resend the ledger queue | Removes sent lines from the retry file | Crash after a send, before removal: a record sent twice | The ledger takes a duplicate `call_id` as one record (to verify, below); else keep the line and accept a duplicate | Kill between send and removal: the next run sends it again, and the count is reported |
| Re-check after a fix | Nothing | The fix applied but the check still fails | Report both, exit 1; never loop | A fix that leaves the condition: one retry check, FAIL |

## Slices

1. Ids, groups, `--list-checks`, `doctor <id>`, `--json` and the exit rule. Read-only; no behaviour change for a bare `doctor`.
2. `--fix` with the four fixes and their tests.
3. `/mezmo:test` calls `doctor --json` for its governance and ledger part.

## Acceptance criteria

- [ ] `python3 -m pytest tools/test_doctor.py` passes, with a fail-first test for each failure-table row.
- [ ] `doctor --json` on a setup with `MEZMO_GOVERNANCE_TOKEN` in the environment shows `credentials.env-override` as `FAIL`, exits 1, and shows no token text.
- [ ] `doctor --fix` with no terminal changes no file.
- [ ] `doctor credentials.env-override --fix`, answered `y`, blanks the variable; the same check then shows `ok`.

## Risks

- Whether the ledger service merges a resent record with the same `call_id` is not verified; until it is, a resend may duplicate a record.
- Check ids become an interface the setup skill depends on; renaming one later breaks it. Accepted: ids are listed and tested.
- A JSON exit code of 1 differs from `gh`; a caller that reads only stdout must read `failed`.
