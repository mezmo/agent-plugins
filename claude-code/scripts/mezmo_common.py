"""Shared helpers for the Mezmo Claude telemetry scripts (standard library only)."""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import pathlib
import re
import shutil
import stat
import string
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, Mapping, Optional, Sequence, Tuple

MEZMO_OTEL_ENDPOINT = "https://logs.mezmo.com/otel"
MEZMO_AUTH_HEADER = "apikey"
KEY_ENV_VAR = "MEZMO_INGESTION_KEY"
SIGNALS = ("traces", "logs", "metrics")

_KEY_CHARS = frozenset(string.ascii_letters + string.digits + "-_.~+/")


def mask(secret: Optional[str]) -> str:
    """Show only the first and last four characters of a secret."""
    if not secret:
        return "(not set)"
    if len(secret) < 12:
        return "****"
    return f"{secret[:4]}…{secret[-4:]}"


def validate_ingestion_key(key: str) -> str:
    """Return the trimmed key, or raise ValueError if it can't go in an OTLP header list."""
    key = (key or "").strip()
    if not key:
        raise ValueError("The Mezmo ingestion key is empty.")
    bad = sorted({c for c in key if c not in _KEY_CHARS})
    if bad:
        raise ValueError(
            "The Mezmo ingestion key has characters that don't belong in a key: "
            + " ".join(repr(c) for c in bad)
        )
    return key


def parse_otlp_headers(value: Optional[str]) -> Dict[str, str]:
    """Parse OTEL_EXPORTER_OTLP_HEADERS ("k1=v1,k2=v2", values percent-encoded)."""
    headers: Dict[str, str] = {}
    for item in (value or "").split(","):
        name, sep, val = item.partition("=")
        name = name.strip()
        if not sep or not name:
            continue
        headers[name] = urllib.parse.unquote(val.strip())
    return headers


def format_otlp_headers(headers: Mapping[str, str]) -> str:
    return ",".join(f"{name}={urllib.parse.quote(val, safe='+/')}" for name, val in headers.items())


def signal_url(signal: str, base: str = MEZMO_OTEL_ENDPOINT) -> str:
    return f"{base.rstrip('/')}/v1/{signal}"


def is_mezmo_endpoint(value: Optional[str]) -> bool:
    return bool(value) and value.strip().rstrip("/").lower() == MEZMO_OTEL_ENDPOINT.lower()


def default_settings_path(environ: Mapping[str, str] = os.environ) -> pathlib.Path:
    """The user settings file Claude Code reads: $CLAUDE_CONFIG_DIR or ~/.claude."""
    config_dir = environ.get("CLAUDE_CONFIG_DIR")
    if config_dir:
        return pathlib.Path(config_dir).expanduser() / "settings.json"
    home = environ.get("HOME") or str(pathlib.Path.home())
    return pathlib.Path(home) / ".claude" / "settings.json"


def key_from_settings(path: pathlib.Path) -> Optional[str]:
    """The apikey in a settings file's OTEL_EXPORTER_OTLP_HEADERS, if any."""
    try:
        settings = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    env = settings.get("env") if isinstance(settings, dict) else None
    if not isinstance(env, dict):
        return None
    return parse_otlp_headers(env.get("OTEL_EXPORTER_OTLP_HEADERS")).get(MEZMO_AUTH_HEADER) or None


# This machine's clipboard tools, tried in turn: macOS (by its full path, so nothing earlier on PATH stands in for
# it), Wayland, X11, then Windows and WSL.
CLIPBOARD_READERS = (
    ("/usr/bin/pbpaste",),
    ("wl-paste", "--no-newline"),
    ("xclip", "-selection", "clipboard", "-out"),
    ("xsel", "--clipboard", "--output"),
    ("powershell.exe", "-NoProfile", "-Command", "Get-Clipboard"),
    ("pwsh", "-NoProfile", "-Command", "Get-Clipboard"),
)


def read_clipboard(run=subprocess.run, which=shutil.which) -> str:  # type: ignore[no-untyped-def]
    """The token on the clipboard, read by this machine's clipboard tool so it is never in a command, the chat or a
    file. Raises ValueError, never quoting the clipboard, when there is no tool or it holds no token."""
    found = False
    for command in CLIPBOARD_READERS:
        if not which(command[0]):
            continue
        found = True
        try:
            result = run(list(command), capture_output=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode != 0:
            continue  # wl-paste outside Wayland, xclip with no display: try the next one
        if len(result.stdout) > 16384:
            raise ValueError("The clipboard holds too much to be a token: copy only the token, then try again.")
        try:
            key = result.stdout.decode("utf-8").strip()
        except UnicodeError:
            raise ValueError("The clipboard doesn't hold a token: copy only the token, then try again.") from None
        if not key:
            raise ValueError("The clipboard is empty: copy the token in Mezmo, then try again.")
        if any(character.isspace() for character in key) or "\x00" in key:
            raise ValueError("The clipboard doesn't hold a token: copy only the token, then try again.")
        return key
    if found:
        raise ValueError("No clipboard tool answered (over SSH, or with no display, there is no clipboard). Put the "
                         "token in a private file instead and pass it with --key-file.")
    raise ValueError("No clipboard tool was found (pbpaste, wl-paste, xclip, xsel or PowerShell). Put the token "
                     "in a private file instead and pass it with --key-file.")


# A Mezmo ingestion key from the clipboard: 32 hex digits. Not a personal access or service token (sta_, sts_),
# the likeliest thing still on the clipboard after setup's earlier steps; another format can use --key-file.
INGESTION_KEY_SHAPE = re.compile(r"[0-9a-f]{32}")


def key_file_path(value: str) -> pathlib.Path:
    """--key-file's path, with a leading ~ expanded: quoted, the shell leaves it alone."""
    try:
        return pathlib.Path(value).expanduser()
    except RuntimeError:  # ~name for a user this machine doesn't know
        raise argparse.ArgumentTypeError(f"can't find the home folder in {value!r}; give the full path") from None


def add_key_arguments(parser: argparse.ArgumentParser, help_text: str) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--key", help=help_text + " (prefer --key-file in governed sessions)")
    group.add_argument("--key-file", type=key_file_path, help="Read a private UTF-8 key file; never put its contents in a shell command")
    group.add_argument("--from-clipboard", action="store_true", help="Read the key from the clipboard")
    parser.add_argument("--delete-key-file", action="store_true", help="Delete the private key file after this action, including on failure")


def _require_posix() -> None:
    # O_NOFOLLOW, O_DIRECTORY, dir_fd and getuid are POSIX-only; Windows is not supported.
    if os.name != "posix":
        raise ValueError("Private key files need macOS or Linux; this platform is not supported.")


def _private_key_fd(path: pathlib.Path) -> Tuple[int, int]:
    """Open without following the file or parent symlink; reject shared files before reading."""
    _require_posix()
    directory = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = None
    try:
        parent = os.fstat(directory)
        # Owned by this user and writable by nobody else, such as a home folder: no one else can swap the file.
        if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
            raise ValueError("Key file must be in a directory owned by this user that no one else can write to.")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ValueError("Key file must be a regular, unshared file owned by this user (mode 0600).")
        return directory, fd
    except Exception:
        if fd is not None:
            os.close(fd)
        os.close(directory)
        raise


def read_key_file(path: pathlib.Path) -> str:
    try:
        directory, fd = _private_key_fd(path)
        try:
            with os.fdopen(fd, "rb") as stream:
                raw = stream.read(16385)
            if len(raw) > 16384:
                raise ValueError("Key file is too large.")
            key = raw.decode("utf-8").strip()
            if not key or any(c in key for c in "\r\n\x00"):
                raise ValueError("Key file must contain one nonempty token line.")
            return key
        finally:
            os.close(directory)
    except (OSError, UnicodeError):
        raise ValueError("Could not read a private UTF-8 key file; check its ownership, permissions and path.") from None


def key_argument(args: argparse.Namespace) -> Optional[str]:
    if args.delete_key_file and not args.key_file:
        raise ValueError("--delete-key-file requires --key-file.")
    if getattr(args, "from_clipboard", False):
        key = read_clipboard()
        # Whatever else the clipboard holds, such as a password copied after the key, is never written or sent.
        if not INGESTION_KEY_SHAPE.fullmatch(key):
            raise ValueError("The clipboard doesn't hold a Mezmo ingestion key: copy it again, then try again. "
                             "Nothing was sent or saved. A key of another format can go through --key-file.")
        return key
    return read_key_file(args.key_file) if args.key_file else args.key


def delete_key_file(path: pathlib.Path) -> None:
    # Only what create-key-file made: an agent may run this unasked, and the settings and saved keys are private too.
    if not path.parent.name.startswith("mezmo-key-") or path.name != "key":
        raise ValueError("Only a file create-key-file made is deleted; remove another one yourself.")
    directory, fd = _private_key_fd(path)
    try:
        # Check that the path still names the opened file before unlinking.
        current = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        opened = os.fstat(fd)
        if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
            raise ValueError("Key file changed before cleanup; remove it manually.")
        os.unlink(path.name, dir_fd=directory)
    finally:
        os.close(fd)
        os.close(directory)
    try:
        path.parent.rmdir()  # Only an empty helper-created directory.
    except OSError:
        pass


def cleanup_key_file(args: argparse.Namespace) -> None:
    if getattr(args, "delete_key_file", False) and getattr(args, "key_file", None):
        try:
            delete_key_file(args.key_file)
        except (OSError, ValueError):
            print("Warning: the key file couldn't be deleted. Delete it yourself; it holds the key.", file=sys.stderr)


def key_file_main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare or remove a private temporary key file; accepts no secret arguments.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("create-key-file")
    remove = sub.add_parser("delete-key-file")
    remove.add_argument("path", type=pathlib.Path)
    args = parser.parse_args(argv)
    try:
        _require_posix()
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    try:
        if args.command == "create-key-file":
            folder = pathlib.Path(tempfile.mkdtemp(prefix="mezmo-key-"))
            os.chmod(folder, 0o700)
            path = folder / "key"
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            print(path)
        else:
            delete_key_file(args.path)
        return 0
    except (OSError, ValueError):
        print("Could not prepare or remove the private key file. Check permissions; never print its contents.", file=sys.stderr)
        return 1


def planned_key_file() -> str:
    """Where create-key-file makes its file, for the setup preview: a new private folder in the temp folder.
    key_file_main stays byte-identical to codex's copy, so the name is written out here; a preview test checks
    it against the file create-key-file makes."""
    return str(pathlib.Path(tempfile.gettempdir()) / "mezmo-key-<random>" / "key")


def resolve_key(explicit: Optional[str], environ: Mapping[str, str] = os.environ) -> Optional[str]:
    """An explicit --key, else MEZMO_INGESTION_KEY."""
    return explicit or environ.get(KEY_ENV_VAR) or None


class RefuseRedirect(urllib.request.HTTPRedirectHandler):
    """Hand a 3xx back as the answer, so a key never goes to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def is_loopback(host: Optional[str]) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def refuse_exposed_key(url: str, headers: Mapping[str, str]) -> None:
    """Refuse a request that would expose a key. The errors quote neither the URL nor the key."""
    parsed = urllib.parse.urlparse(url)
    if parsed.username is not None or parsed.password is not None:
        raise OSError("the URL must not hold a user name or password")
    if not (parsed.scheme == "https" or (parsed.scheme == "http" and is_loopback(parsed.hostname))):
        raise OSError("the URL must use https://; http:// is allowed only to this machine")
    # http.client quotes a header value it refuses, which would show the key.
    if not all(value.isascii() and value.isprintable() for value in headers.values()):
        raise OSError("a key holds a character an HTTP header cannot carry")


def http_request(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: Optional[bytes] = None,
    timeout: float = 15.0,
) -> Tuple[int, str]:
    """Send a request and return (status, body). Raises OSError on network failures."""
    refuse_exposed_key(url, headers)
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        with urllib.request.build_opener(RefuseRedirect).open(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        try:
            return err.code, err.read().decode("utf-8", "replace")
        except http.client.HTTPException as error:
            raise OSError(f"the reply was cut short ({type(error).__name__})") from error
    except http.client.HTTPException as error:
        # A reply cut short (IncompleteRead) or malformed is a network failure like any other.
        raise OSError(f"the reply was cut short ({type(error).__name__})") from error


def claude_executable() -> str:
    selected = os.environ.get("CLAUDE_CODE_EXECPATH") or "claude"
    found = shutil.which(selected)
    return str(pathlib.Path(found).resolve()) if found else selected


def run_claude(args: Sequence[str], stdin: Optional[str] = None) -> Tuple[int, str]:
    """Run the claude CLI and return (exit code, stdout and stderr).

    Inside a Claude Code session, use the binary running that session, which matches its
    version even when the `claude` on PATH is another install.
    """
    binary = claude_executable()
    try:
        done = subprocess.run([binary, *args], input=stdin, capture_output=True, text=True, timeout=90)
    except FileNotFoundError:
        return 127, "The claude command isn't on PATH."
    except subprocess.TimeoutExpired:
        return 124, f"claude {' '.join(args[:2])} timed out."
    return done.returncode, (done.stdout or "") + (done.stderr or "")


if __name__ == "__main__":
    sys.exit(key_file_main())
