"""Check the Chapter 6 knowledge library and its labeled questions for consistency.

Run:  python tools/check_knowledge.py      (exit code 1 on any problem)
"""
from __future__ import annotations

import collections
import html.parser
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KNOW = ROOT / "data" / "knowledge" / "docs"
QUESTIONS = ROOT / "data" / "golden" / "retrieval_v1.jsonl"
STATUSES = {"APPROVED", "RETIRED", "DRAFT", "IN_REVIEW"}
REQUIRED = ["doc_id", "title", "doc_type", "version", "status", "scope", "owner", "effective",
            "classification", "readers"]


sys.path.insert(0, str(ROOT / "src"))
from aegis.ingest import parse_html, parse_markdown as parse_md  # noqa: E402  (one parser for checks and ingest)


def load_library():
    lib = {}
    for path in sorted(KNOW.iterdir()):
        meta, sections = (parse_md if path.suffix == ".md" else parse_html)(path.read_text(encoding="utf-8"))
        lib[(meta["doc_id"], meta["version"])] = (meta, sections, path.name)
    return lib


INCIDENTS = ROOT / "data" / "knowledge" / "incidents" / "closed_incidents.jsonl"


def load_incidents():
    """Incident chunk IDs with the status retrieval should treat them as."""
    out = {}
    for line in INCIDENTS.read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        ok = r["state"] == "CLOSED" and r["days_ago"] < 90
        out[f"INC-{r['alert_id']}@v1#1"] = {"status": "APPROVED" if ok else "NOT_INDEXED", "scope": r["scope"],
                                            "readers": ["investigation", "analyst"], "collection": "incidents"}
    return out


def check() -> list[str]:
    errors, lib = [], load_library()
    chunks = {cid: (meta, "") for cid, meta in load_incidents().items()}
    for (doc_id, version), (meta, sections, name) in lib.items():
        missing = [k for k in REQUIRED if not meta.get(k)]
        if missing:
            errors.append(f"{name}: missing {missing}")
        if meta.get("status") not in STATUSES:
            errors.append(f"{name}: bad status {meta.get('status')}")
        if name != f"{doc_id}@{version}{Path(name).suffix}":
            errors.append(f"{name}: file name doesn't match doc_id@version")
        if not sections:
            errors.append(f"{name}: no sections parsed")
        for num, text in sections.items():
            chunks[f"{doc_id}@{version}#{num}"] = (meta, text)
    approved = collections.Counter((m["scope"], m["doc_id"]) for m, _, _ in lib.values() if m["status"] == "APPROVED")
    errors += [f"{k}: {n} APPROVED versions" for k, n in approved.items() if n > 1]

    ids = set()
    for line in QUESTIONS.read_text(encoding="utf-8").splitlines():
        q = json.loads(line)
        if q["id"] in ids:
            errors.append(f"{q['id']}: duplicate id")
        ids.add(q["id"])
        for cid in q["expected"]:
            if cid not in chunks:
                errors.append(f"{q['id']}: expected {cid} doesn't exist"); continue
            m = chunks[cid][0]
            if (m["status"] != "APPROVED" or m["scope"] != "training-org" or q["reader"] not in m["readers"]
                    or m.get("collection", "policies") != q["collection"]):
                errors.append(f"{q['id']}: expected {cid} isn't searchable by {q['reader']} in {q['collection']}")
        for cid in q["must_not"] + q.get("should_not", []):
            if cid not in chunks:
                errors.append(f"{q['id']}: {cid} in must_not/should_not doesn't exist")
        if set(q["expected"]) & set(q["must_not"]):
            errors.append(f"{q['id']}: same id in expected and must_not")
    return errors


if __name__ == "__main__":
    problems = check()
    lib = load_library()
    print(f"{len(lib)} document versions; problems: {len(problems)}")
    for p in problems:
        print(" -", p)
    sys.exit(1 if problems else 0)
