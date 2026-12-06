"""Tests read this checkout's data and config, not GitHub, and never call a live model."""
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("AEGIS_EVIDENCE_URL", (ROOT / "data").as_uri())
os.environ.setdefault("AEGIS_CONFIG_URL", (ROOT / "config").as_uri())
os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"            # nothing listens here: scripted model, hashing embedder


@pytest.fixture
def aegis(tmp_path):
    from aegis import Aegis
    return Aegis(tmp_path / "aegis.db")
