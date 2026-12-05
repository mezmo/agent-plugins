---
title: policy draft writes an open draft from the agent's own calls, for a person to publish
created: 2026-12-04
item: sd:12354
---

# Design — policy-draft

The item's row holds status and decisions; this page holds the shape.
Context: the Set up Mezmo agent design, agent-onboarding-research `40-docs/DESIGN-setup-agent.md` (sd:12329), sections 4 and 8. Henry's brief S02 leaves open what the draft starts from.

## Problem

`mezmo-governance policy apply --yes` adds a deny rule for each shell tool and an allow rule for each read tool, then opens a draft, writes it and accepts it (`tools/mezmo_governance_cli.py`, `write_rules`).
That does not fit agent-first onboarding:

- The agent's key may create a policy and a draft but may not accept one or assign a policy (403 `EACCESS`, setup-mezmo skill step 4). Accepting is the person's step.
- A shell deny blocks a coding agent's own work. S02 measures whether the person publishes the draft as is, edits it or restarts it; a draft that stops the agent's next task gets restarted.
- Mezmo's Candidate Rules page builds rules from observed calls, but only for calls made through AURA, and only when a flag is on (docs.mezmo.com, Agent Governance Candidate Rules). Coding-agent calls reach the Ledger, not Candidate Rules.

## Approach

A new verb, `policy draft`, for the agent's own key. It never accepts or assigns.

1. **Read** the agent's recent calls from the Ledger: this session's records, or `--since <duration>`, through the API URL plus `/v1/audit/events` with the agent's key (the read route is to confirm; below).
2. **Group** them as Candidate Rules does: namespace, tool, then argument names.
3. **Write rules**, three kinds:
   - allow each read tool, and each tool and namespace the agent called;
   - for the shell tool, allow the commands' first words seen (`git`, `ls`, `pytest`) through an argument rule, not the whole tool;
   - deny a short named list of risky patterns: `rm -rf /`, `curl … | sh`, writes under `~/.ssh`, cloud credential files. The list lives in one constant with a test per entry.
4. **Fallthrough: Require Approval.** A call no rule covers reaches the person instead of failing; deny stays only on named patterns. This answers S02's open question in one line: the draft starts from what the agent did, and the unknown waits for a person.
5. **Open the draft and leave it open.** Create a policy with no agents when the account has none; open a draft on it; write the rules; print the policy id, the draft id, the console link, and one line per rule with the call count behind it. Exit 0.
6. **`--from-template shell-deny`** keeps today's starter rules as an option.
7. **Test cases.** Add one Governance test case per observed call with its expected outcome, so the person sees, before publishing, how the draft decides calls the agent really made (docs: Evaluate and Test Agent Governance Policies).

Rejected: having the agent accept its own draft. S02 forbids it, and the enforce flag on the service is what stops it (S07); the plugin must not try.
Rejected: allowing the whole shell tool. One allow on `Bash` with no argument check passes every command, so the policy would decide nothing.

## Non-goals

- Assigning the policy to the agent, or publishing it.
- Learning from calls after setup; a later `policy draft --since 7d` covers a refresh by hand.
- Matching argument values beyond a command's first word.

## Failure table

| Step | State moved | Failure | Recovery | Test |
|---|---|---|---|---|
| Create the policy | A new policy in the account | Created, then the run stops | The next run finds the policy by its name `agent-setup-<run>` and reuses it; never makes a second | Kill after create: rerun reuses it, one policy |
| Open a draft | A draft on the policy | A draft is already open | Reuse it only when this tool opened it (its description names the run); else stop and name it | Foreign open draft: refused, unchanged |
| Write the draft | The draft's rules | Rejected (400) for a rule shape | Leave the draft open with its previous content; print the rejected rule; exit 1 | Mock answers 400: draft unchanged, exit 1 |
| Write the draft | The draft's rules | The run stops after the write | The draft is whole (one PUT), and the PUT records a digest of its rules in the draft description. The rerun never rewrites a written draft: digest matches, it prints the draft and exits 0; digest differs (the person edited it), it stops, names the draft and writes nothing | Kill after PUT: rerun leaves the draft as written; edit then rerun: refused, edits kept |
| Add test cases | Saved test cases | Some saved, then a failure | Cases are named by `call_id`; the rerun skips existing ones | Fail on the third case: rerun adds the rest, no duplicates |
| Any step | — | 403 `EACCESS` on draft create | Print that the key lacks `policy` Write, and the role it needs; nothing written | Mock 403: exit 1, no write |

## Slices

1. `policy draft` with rules from Ledger calls, approval fallthrough, the open draft, and the failure-table tests against `mock_governance.py`.
2. Test cases from calls.
3. The setup skill's phase 5 calls it and polls the policy until it is published and assigned.

## Acceptance criteria

- [ ] `python3 -m pytest tools/test_mezmo_governance_cli.py` passes, with a fail-first test per failure-table row.
- [ ] Against the mock, a session that ran `ls`, `git status` and an MCP read gets a draft that allows those, holds `curl example.com` for approval, and denies `rm -rf /`.
- [ ] The verb never sends `PATCH` on a policy (accept) or any agent write: a mock that fails on either stays unreached.
- [ ] Against dev, with the readonly key plus `workflow:read`, the draft opens and the console shows it unpublished.

## Risks

- The Ledger read route and its permission for the agent's own key are not verified. If the key cannot read its records, the draft falls back to the session's local retry and hook logs.
- Require Approval as fallthrough sends every new call to a person. On a busy first task that may be many approvals; the setup run record counts them (sd:12329), and the deny list or allow rules widen after.
- The risky-pattern list is a judgement. It is short on purpose and lives in one tested constant.
- Command first words are weak evidence of safety (`git push --force`). Accepted for a starter draft the person reviews.
