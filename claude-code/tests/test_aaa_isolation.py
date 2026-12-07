"""No test reaches a real host: the first module discovery imports refuses every non-loopback lookup.

Discovery imports every test module before it runs any test, so this covers the whole suite. A test
that would have reached Mezmo fails with "test guard" instead of quietly calling production.
"""

import os
import pwd
import socket
import sys
import tempfile
import unittest

LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "", None}
_real_getaddrinfo = socket.getaddrinfo


def _guarded_getaddrinfo(host, *args, **kwargs):  # type: ignore[no-untyped-def]
    name = host.decode() if isinstance(host, bytes) else host
    if name not in LOOPBACK:
        raise OSError(f"test guard: no real network ({name})")
    return _real_getaddrinfo(host, *args, **kwargs)


socket.getaddrinfo = _guarded_getaddrinfo  # type: ignore[assignment]

# Nor the developer's own settings, keys or Keychain: an open under these folders, or a run of a key
# store's command, fails the test that does it.
# From the user database, not HOME, which a test may already have moved.
_REAL_HOME = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
_GUARDED = tuple(os.path.join(_REAL_HOME, name) + os.sep for name in (".mezmo", ".claude", ".codex"))
_STORES = {"security", "secret-tool"}
# Temporary folders are the tests' own, even under a guarded folder, as a Claude Code background job's are.
_TEMP = os.path.realpath(tempfile.gettempdir()) + os.sep
_WRITES = {"os.remove", "os.rename", "os.mkdir", "os.chmod", "os.rmdir", "os.symlink", "os.truncate"}
# Every refusal, even one the code under test catches and ignores: test_zzz_isolation.py fails on any.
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


sys.addaudithook(_guard)


class IsolationTests(unittest.TestCase):
    def test_a_real_host_is_refused(self) -> None:
        with self.assertRaisesRegex(OSError, "test guard"):
            socket.getaddrinfo("api.mezmo.com", 443)

    def test_the_developers_own_settings_are_refused(self) -> None:
        with self.assertRaisesRegex(OSError, "test guard"):
            open(os.path.join(_REAL_HOME, ".mezmo", "config.json"))
        VIOLATIONS.pop()

    def test_this_machine_is_allowed(self) -> None:
        self.assertTrue(socket.getaddrinfo("127.0.0.1", 80))
