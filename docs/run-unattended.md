# Run with no person or terminal

For Claude Code or Codex in CI or as a service. A Mezmo service key (`sts_...`)
is the only Mezmo credential: it records the ledger and reads the Mezmo MCP. No
one signs in. An entry from a service key names no person, so give each job its
own service account.

To set up Mezmo for a person instead, see [Set up Mezmo](set-up-mezmo.md).

## 1. Put the key in a file

Have your secret store write the key to a file only the job's user can read
(mode 0600, in a folder no other user can write). Never put it in a command.

## 2. Install, set up and run

From a clone of this repository at the version you want:

```bash
# Claude Code
claude plugin marketplace add "$PWD"
claude plugin install mezmo@mezmo
python3 claude-code/scripts/mezmo_setup.py save-key --kind governance --key-file <path> --delete-key-file
python3 claude-code/scripts/mezmo_setup.py set --ledger on
claude -p "..."

# Codex
codex plugin marketplace add "$PWD"
codex plugin add mezmo@mezmo
python3 codex/mezmo_setup.py --governance-key-file <path> --delete-key-file --ledger on --governance off
codex exec --dangerously-bypass-hook-trust "..."
```

`--delete-key-file` deletes the key file even when setup fails. Setup saves the key in the
Keychain or with `secret-tool` where there is one, else in a 0600 file under
`~/.mezmo/keys/`. Keep that home folder until the agent has run.

For another Mezmo environment, run
`python3 claude-code/scripts/mezmo_setup.py url --mcp-url <url>` before
`save-key`, and add `--mcp-url <url>` to the Codex setup.

## 3. Trust the Codex hooks

**Codex skips untrusted hooks without a warning, so a run can succeed and
record nothing.** `--dangerously-bypass-hook-trust` trusts every enabled hook,
so use it only where you control them all.

To trust only Mezmo's hooks, ask `codex app-server` for them with `hooks/list`,
then send each one's `currentHash` back as `trusted_hash` under `hooks.state`
with `config/batchWrite`. Don't write `config.toml` yourself: Codex 0.177.4 also
keeps a `trusted_content_hash` there, and without it the hooks fail and record
nothing.

## 4. Check the first run

Have the run make one call that is always recorded, such as a shell command.
Then ask the Mezmo MCP tool `list_ledger_entries` for the run's `session_id`.

No entry doesn't say why. Either the hooks did not run (for Codex, check their
trust as in step 3), or they ran and the send failed. Records that can't be sent
wait in a retry file under `~/.mezmo`, and a later run sends them, so keep that
folder if you need them.

## Add Mezmo Governance

To have Mezmo Governance check the calls too, the service account needs an
agent and a policy in Mezmo. Then use `--governance on` in the Codex setup, and
run `python3 claude-code/scripts/mezmo_setup.py set --governance on`. Outside
Mezmo production, add `--mcp-url <url>` to both.

**Don't let an unattended run depend on an approval.** When a call needs one,
the agent waits up to 10 minutes. If nobody answers, the call is blocked, but
the run can still exit 0. Write the policy so that it allows or denies every
call the run makes, and check for blocked calls instead of the exit code.
