"""For the tests: Mezmo set up the way mezmo_setup.py leaves it, under a temporary folder.

Codex's MCP entry goes in <codex home>/config.toml, and config.json and the keys (in the file store)
in <settings dir>, so no test touches the real ~/.mezmo, ~/.codex, Keychain or keyring.
"""

from __future__ import annotations

import atexit
import json
import os
import pwd
import shutil
import sys
import tempfile
import pathlib
from pathlib import Path
from typing import Optional

import mezmo_settings

# No test may touch the developer's own settings, keys or key stores: an open under these folders, or a
# run of a key store's command, is refused, and the test run exits 1 at the end even if the code under
# test caught the refusal.
# From the user database, not HOME, which a test may already have moved.
_REAL_HOME = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
_GUARDED = tuple(os.path.join(_REAL_HOME, name) + os.sep for name in (".mezmo", ".codex", ".claude"))
# The key stores, and the developer's own Codex: setup's version check is faked in the tests.
_STORES = {"security", "secret-tool", "codex"}
_REAL_STORES = {"security", "secret-tool"}
# Temporary folders are the tests' own, even under a guarded folder, as a Claude Code background job's are.
_TEMP = os.path.realpath(tempfile.gettempdir()) + os.sep
_WRITES = {"os.remove", "os.rename", "os.mkdir", "os.chmod", "os.rmdir", "os.symlink", "os.truncate"}
VIOLATIONS: list = []


def _guard(event: str, args: tuple) -> None:
    if (event == "open" or event in _WRITES) and args and isinstance(args[0], (str, bytes, os.PathLike)):
        path = os.fsdecode(args[0])
        real = os.path.realpath(path) if os.path.isabs(path) else ""
        if real.startswith(_GUARDED) and not real.startswith(_TEMP):
            VIOLATIONS.append(path)
            raise OSError(f"test guard: the developer's own files ({path})")
    elif event == "subprocess.Popen":
        command = args[1] if len(args) > 1 else None
        first = command[0] if isinstance(command, (list, tuple)) and command else command
        if isinstance(first, (str, bytes)) and os.path.basename(os.fsdecode(first)) in _STORES:
            VIOLATIONS.append(os.fsdecode(first))
            raise OSError(f"test guard: the real {os.path.basename(os.fsdecode(first))}")


def _stand_in_stores() -> "pathlib.Path":
    """A child process escapes the audit hook, and a key store command it runs reaches the developer's own Keychain or
    keyring (a tools test once wrote a test token there). So a stand-in for each store command on PATH goes first on
    PATH: it logs the call and exits 1. Only those on PATH: one more would change which store best_store picks."""
    folder = pathlib.Path(tempfile.mkdtemp(prefix="mezmo-test-stores-"))
    calls = folder / "calls.log"
    for name in sorted(_REAL_STORES):
        if shutil.which(name):
            stub = folder / name
            stub.write_text(f'#!/bin/sh\necho "{name} $1" >> "{calls}"\nexit 1\n')
            stub.chmod(0o755)
    os.environ["PATH"] = f"{folder}{os.pathsep}{os.environ.get('PATH', '')}"
    return calls


def store_calls() -> list:
    """The key store commands a child process ran: each one a test that reached a real store but for the stand-in."""
    try:
        return STORE_CALLS.read_text().splitlines()
    except FileNotFoundError:
        return []


def _report() -> None:
    if VIOLATIONS:
        print(f"test guard: tests touched the developer's own files or key stores: {VIOLATIONS}", file=sys.stderr)
        os._exit(1)
    if store_calls():
        print(f"test guard: a child process ran a key store command: {store_calls()}", file=sys.stderr)
        os._exit(1)


if not getattr(sys, "_mezmo_test_guard", False):
    sys._mezmo_test_guard = True  # type: ignore[attr-defined]
    sys.addaudithook(_guard)
    sys._mezmo_store_calls = _stand_in_stores()  # type: ignore[attr-defined]
    atexit.register(_report)
STORE_CALLS = sys._mezmo_store_calls  # type: ignore[attr-defined]

MCP_URL = "https://mcp.example.test/mcp"


def write_codex_mcp(codex_home: Path, url: Optional[str]) -> None:
    """Codex's config.toml with an [mcp_servers.mezmo] at url, or none with url None."""
    codex_home.mkdir(parents=True, exist_ok=True)
    text = "" if url is None else f"[mcp_servers.mezmo]\nurl = {json.dumps(url)}\n"
    (codex_home / "config.toml").write_text(text, encoding="utf-8")


def save_key(settings_dir: Path, kind: str, key: Optional[str], host: str) -> None:
    keys = settings_dir / "keys"
    keys.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = keys / f"{host.replace(':', '_')}.{kind}"
    path.unlink(missing_ok=True)
    if key is not None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(key + "\n")
    mezmo_settings._cached_key.cache_clear()


def set_up(
    settings_dir: Path,
    codex_home: Path,
    *,
    mcp_url: Optional[str] = MCP_URL,
    governance: Optional[bool] = True,
    ledger: Optional[bool] = False,
    pat: Optional[str] = "sta_test",
    governance_key: Optional[str] = "sts_test",
    keep_output_for: Optional[list] = None,
) -> None:
    """Save it all. governance and ledger both None leave config.json out: never set up. keep_output_for None
    leaves it out of config.json, so the default applies."""
    settings_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_codex_mcp(codex_home, mcp_url)
    config = settings_dir / "config.json"
    if governance is None and ledger is None:
        config.unlink(missing_ok=True)
    else:
        data = {"governance": bool(governance), "ledger": bool(ledger), "key_store": "file"}
        if keep_output_for is not None:
            data["keep_output_for"] = keep_output_for
        config.write_text(json.dumps(data))
    host = mezmo_settings.api_host(mcp_url or mezmo_settings.PRODUCTION_MCP_URL)
    save_key(settings_dir, mezmo_settings.PAT, pat, host)
    save_key(settings_dir, mezmo_settings.GOVERNANCE, governance_key, host)


def environment(home: Path, **values: str) -> dict:
    """HOME and CODEX_HOME for a hook run as a separate process, set up under home by set_up_home."""
    return {"HOME": str(home), "CODEX_HOME": str(home / ".codex"), **values}


def set_up_home(home: Path, **options: object) -> dict:
    """set_up under home's ~/.mezmo and ~/.codex; returns the environment variables that find them."""
    set_up(home / ".mezmo", home / ".codex", **options)  # type: ignore[arg-type]
    return environment(home)
