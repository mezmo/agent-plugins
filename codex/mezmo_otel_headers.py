#!/usr/bin/env python3
"""Print the header Mezmo's OpenTelemetry endpoint takes, for Codex's otel.headers_helper:
{"apikey": "<ingestion key>"}.

Codex runs it from CODEX_HOME at startup and every 29 minutes, with the person's environment, and sends the
JSON object it prints with each OTLP/HTTP export (logs, traces and metrics). The key is the one setup saved
in the key store config.json names, so config.toml never holds it. Without one it prints nothing and exits 1:
Codex then pauses the export and warns, rather than send without a key.

Codex's setup copies this file and mezmo_settings.py to ~/.mezmo/codex-otel/, so a plugin update does not move
the path Codex runs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# mezmo_settings.py sits beside this file, a folder PYTHONSAFEPATH keeps off sys.path.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import mezmo_settings  # noqa: E402

# The key store entry setup saves the ingestion key under, and the header it goes in (mezmo_setup.py names both).
OTEL_HOST = "logs.mezmo.com"
OTEL_KIND = "otel-ingestion"
OTEL_HEADER = "apikey"


def main() -> int:
    key = mezmo_settings.saved_key(OTEL_KIND, OTEL_HOST).value
    if not key:
        print("Mezmo: no ingestion key is saved for telemetry, so Codex sends none. Run"
              " ~/.mezmo/bin/mezmo-setup --telemetry on, or --telemetry off.", file=sys.stderr)
        return 1
    print(json.dumps({OTEL_HEADER: key}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
