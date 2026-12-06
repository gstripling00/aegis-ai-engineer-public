"""Where Aegis reads evidence and configuration from (Chapters 2 and 3).

Both live in the companion repository and are fetched over HTTPS, the way an agent calls
any outside system: with a deadline and a size limit. Set AEGIS_EVIDENCE_URL or
AEGIS_CONFIG_URL to use a mirror or a local copy (file:// URLs work).
"""
from __future__ import annotations

import csv
import io
import os
import urllib.error
import urllib.request

REPO = "gstripling00/aegis-ai-engineer-public"
REF = os.environ.get("AEGIS_REF", "main")
TIMEOUT_SECONDS = 10
MAX_BYTES = 2_000_000
MAX_CONFIG_BYTES = 64_000


def evidence_url() -> str:
    return os.environ.get("AEGIS_EVIDENCE_URL", f"https://raw.githubusercontent.com/{REPO}/{REF}/data")


def config_url() -> str:
    return os.environ.get("AEGIS_CONFIG_URL", f"https://raw.githubusercontent.com/{REPO}/{REF}/config")


class EvidenceSourceError(RuntimeError):
    pass


class ConfigError(RuntimeError):
    pass


def _read(url: str, limit: int) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url), timeout=TIMEOUT_SECONDS) as response:
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"larger than {limit} bytes")
    return body


def fetch_csv(name: str, required_columns: set[str]) -> list[dict[str, str]]:
    """One external call: time-limited, size-limited, and checked before use."""
    try:
        body = _read(f"{evidence_url()}/{name}", MAX_BYTES)
    except (urllib.error.URLError, TimeoutError, ValueError) as error:
        raise EvidenceSourceError(f"{name}: unavailable ({error})") from error
    rows = list(csv.DictReader(io.StringIO(body.decode("utf-8"))))
    if rows and not required_columns <= set(rows[0]):
        raise EvidenceSourceError(f"{name}: missing columns {sorted(required_columns - set(rows[0]))}")
    return rows


def fetch_text(path: str) -> str:
    """Fetch one config file: same deadline, a smaller size limit."""
    try:
        return _read(f"{config_url()}/{path}", MAX_CONFIG_BYTES).decode("utf-8")
    except (urllib.error.URLError, TimeoutError, ValueError) as error:
        raise ConfigError(f"{path}: unavailable ({error})") from error
