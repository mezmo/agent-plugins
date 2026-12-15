# agent-plugins

Plugins that ask Mezmo Governance before an agent runs a tool. One folder
per agent or SDK; `README.md` lists them, `docs/protocol.md` the wire format.

## Rules

- Fail closed: a denied, unanswered or unreadable call must not run
  where the agent allows it (`SECURITY.md` lists the known limits).
- Keep the hook adapters on Python 3.9 and the standard library: they install
  without pip.
- Keep shared code identical across its copies; drift tests fail otherwise
  (`codex/test_hook.py`, `pi/test/drift.test.ts`,
  `claude-agent-sdk/python/tests/test_drift.py`).
- Change a shared definition in every copy in the same commit.
- Update the adapter's `README.md` and `docs/live-testing.md` when a
  behaviour or a tested version changes.
- Bump the plugin version in every PR that changes what `claude-code/` or
  `codex/` ships: people get an update only when it changes. `feat` bumps
  the minor version, `fix` the patch. Both plugins share one version, in
  each `plugin.json` and in `LEDGER_VERSION` (`claude-code/scripts/ledger.py`,
  `codex/mezmo_ledger_hook.py`).

## Test

- `make test` runs the standard suites; Jenkins runs the same on each PR.
  Run `make test-claude-code-mod` separately for the status display; it
  needs the Claude CLI.
- `make test-<folder>` runs one, such as `make test-codex`.
- `make check` runs `make lint` (ruff, `ruff.toml`), then `make test`; the
  local gate runs it. Shrink `ruff.toml`'s per-file list; never add to it.
- `.ts` tests need Node 22.18+. The SDK suites skip unless the folder has a
  `.venv` with its `requirements.txt` installed.
- `./mezmo-governance mock --deny Bash` starts a local stand-in for Mezmo.

## Commits

- Use Conventional Commits with a scope for one adapter, such as
  `fix(codex): ...`.
