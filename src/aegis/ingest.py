"""The knowledge ingestion pipeline (Chapter 6).

Turns a folder of policy and playbook files into the searchable index, in eight stages:

    parse -> validate -> screen -> redact -> chunk -> embed -> index -> publish   (+ audit at every stage)

Production properties:
  * Idempotent: a document version whose content and embedding model haven't changed is skipped,
    so running the job twice changes nothing.
  * Transactional per document: a document is fully indexed or not at all.
  * Quarantine, not crash: a document that fails validation or screening is held for review and
    the run continues with the rest.
  * Audited by ID: every stage writes an event with the document key and outcome, never its text.

A second path indexes incidents. Policies arrive in batches from a folder; an incident is indexed
the moment it closes, from the validated decision the Chapter 5 memory gate promoted (index_memory),
and a history can be backfilled from a file (backfill_incidents). Only closed incidents inside the
retention window are indexed, and each carries an expiry that retrieval enforces.

Run:  python -m aegis.ingest data/knowledge/docs --db aegis.db [--embedder hashing|ollama]
      python -m aegis.ingest data/knowledge/docs --incidents data/knowledge/incidents/closed_incidents.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import html.parser
import json
import re
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .retrieval import SUSPICIOUS, Embedder, enable_vectors, insert_chunk

DocStatus = Literal["APPROVED", "RETIRED", "DRAFT", "IN_REVIEW"]
INDEXED = {"APPROVED", "RETIRED", "DRAFT"}        # IN_REVIEW is screened but never indexed
PIECE_CHARS = 600                                 # sections longer than this are split for search
AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS ingest_runs (
    run_id TEXT PRIMARY KEY, started REAL, finished REAL, source TEXT, embed_model TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS ingest_events (
    run_id TEXT, doc_key TEXT, stage TEXT, outcome TEXT, detail TEXT, at REAL);
CREATE TABLE IF NOT EXISTS ingest_quarantine (
    doc_key TEXT PRIMARY KEY, file TEXT, reason TEXT, run_id TEXT, at REAL);
"""


# ---------------------------------------------------------------- 1. parse
@dataclass
class SourceDoc:
    file: str
    meta: dict
    sections: dict[str, str]

    @property
    def key(self) -> str:
        return f"{self.meta.get('doc_id', '?')}@{self.meta.get('version', '?')}"


def parse_markdown(text: str) -> tuple[dict, dict]:
    _, front, body = text.split("---", 2)
    meta = dict(line.split(": ", 1) for line in front.strip().splitlines())
    meta["readers"] = [r.strip() for r in meta.get("readers", "").strip("[]").split(",") if r.strip()]
    sections = {num: " ".join(par.split())
                for num, par in re.findall(r"^## (\d+)\. [^\n]*\n\n(.+?)(?=\n## |\Z)", body, re.M | re.S)}
    return meta, sections


class _HTMLDoc(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.meta, self.sections, self._section, self._in_p = {}, {}, None, False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "meta" and (a.get("name") or "").startswith("aegis:"):
            self.meta[a["name"][6:]] = a.get("content", "")
        elif tag == "h2" and (a.get("id") or "").startswith("sec-"):
            self._section = a["id"][4:]
        elif tag == "p" and self._section:
            self._in_p = True

    def handle_endtag(self, tag):
        if tag == "p":
            self._in_p = False

    def handle_data(self, data):
        if self._in_p and self._section:
            self.sections[self._section] = (self.sections.get(self._section, "") + data).strip()


def parse_html(text: str) -> tuple[dict, dict]:
    doc = _HTMLDoc()
    doc.feed(text)
    doc.meta["readers"] = [r for r in doc.meta.get("readers", "").split(",") if r]
    return doc.meta, doc.sections


PARSERS = {".md": parse_markdown, ".html": parse_html, ".htm": parse_html}


def parse_file(path: Path) -> SourceDoc:
    meta, sections = PARSERS[path.suffix.lower()](path.read_text(encoding="utf-8"))
    return SourceDoc(path.name, meta, sections)


# ---------------------------------------------------------------- 2. validate
class DocumentMeta(BaseModel):
    """Required metadata. A document without an owner, status, or readers list never reaches the index."""
    model_config = ConfigDict(extra="ignore")
    doc_id: str = Field(pattern=r"^[A-Z]+(-[A-Z0-9]+)+$")
    title: str = Field(min_length=1)
    doc_type: Literal["policy", "playbook", "standard", "runbook", "advisory"]
    collection: Literal["policies", "threat_intel"] = "policies"   # incidents arrive through index_incident
    version: str = Field(pattern=r"^v\d+$")
    status: DocStatus
    scope: str = Field(min_length=1)
    readers: list[str] = Field(min_length=1)
    owner: str = Field(min_length=1)
    effective: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    classification: Literal["public", "internal", "confidential", "restricted"]

    @field_validator("readers")
    @classmethod
    def _plain_names(cls, v):
        if any(not re.fullmatch(r"[a-z_]+", r) for r in v):
            raise ValueError("reader names must be lowercase words")
        return v


# ---------------------------------------------------------------- 3-4. screen and redact
PHONE = re.compile(r"\+?\d{1,3}[-.\s]?\d{3}[-.\s]?\d{4}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")


def screen(sections: dict) -> list[str]:
    """Sections that contain instruction-like text. The pattern list catches only crude attempts;
    a person reviews anything it flags, and the other boundaries (B2-B4) still apply."""
    return [num for num, text in sections.items() if SUSPICIOUS.search(text)]


def redact(text: str) -> tuple[str, int]:
    text, phones = PHONE.subn("[REDACTED-PHONE]", text)
    text, emails = EMAIL.subn("[REDACTED-EMAIL]", text)
    return text, phones + emails


# ---------------------------------------------------------------- 5. chunk
def split_section(text: str, limit: int = PIECE_CHARS) -> list[str]:
    """Structure first: a section is one chunk. A section longer than `limit` becomes sentence-aligned
    pieces with one sentence of overlap; every piece keeps the section's ID as its parent."""
    if len(text) <= limit:
        return [text]
    sentences = re.split(r"(?<=[.!?])\s+", text)
    pieces, current = [], []
    for sentence in sentences:
        if current and len(" ".join(current + [sentence])) > limit:
            pieces.append(" ".join(current))
            current = [current[-1]]               # one sentence of overlap
        current.append(sentence)
    pieces.append(" ".join(current))
    return pieces


@dataclass
class Chunk:
    chunk_id: str
    parent_id: str
    section: str
    text: str


def chunk(doc_id: str, version: str, sections: dict) -> list[Chunk]:
    out = []
    for num, text in sections.items():
        section_id = f"{doc_id}@{version}#{num}"
        pieces = split_section(text)
        for i, piece in enumerate(pieces, start=1):
            piece_id = section_id if len(pieces) == 1 else f"{section_id}.p{i}"
            out.append(Chunk(piece_id, section_id, num, piece))
    return out


# ---------------------------------------------------------------- run
@dataclass
class RunReport:
    run_id: str
    indexed: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    quarantined: dict[str, str] = field(default_factory=dict)
    held_for_review: list[str] = field(default_factory=list)
    retired: list[str] = field(default_factory=list)
    redactions: int = 0

    def summary(self) -> dict:
        return {"indexed": len(self.indexed), "unchanged": len(self.unchanged),
                "quarantined": len(self.quarantined), "held_for_review": len(self.held_for_review),
                "retired_by_publish": len(self.retired), "redactions": self.redactions}


def _doc_hash(meta: DocumentMeta, chunks: list[Chunk], embed_model: str) -> str:
    payload = json.dumps([meta.model_dump(), [(c.chunk_id, c.text) for c in chunks], embed_model], sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


class Pipeline:
    def __init__(self, db: sqlite3.Connection, embedder: Embedder):
        self.db, self.embed = db, embedder
        enable_vectors(db)
        db.executescript(AUDIT_SCHEMA)

    def _event(self, run, key, stage, outcome, detail=""):
        self.db.execute("INSERT INTO ingest_events VALUES (?,?,?,?,?,?)",
                        (run.run_id, key, stage, outcome, detail, time.time()))

    def _quarantine(self, run, doc: SourceDoc, stage: str, reason: str):
        run.quarantined[doc.key] = reason
        self._event(run, doc.key, stage, "QUARANTINED", reason)
        self.db.execute("INSERT OR REPLACE INTO ingest_quarantine VALUES (?,?,?,?,?)",
                        (doc.key, doc.file, reason, run.run_id, time.time()))

    def run(self, source: Path) -> RunReport:
        run = RunReport(run_id=uuid.uuid4().hex[:12])
        started = time.time()
        for path in sorted(p for p in Path(source).iterdir() if p.suffix.lower() in PARSERS):
            try:
                doc = parse_file(path)                                      # 1. parse
            except Exception as exc:
                self._quarantine(run, SourceDoc(path.name, {"doc_id": path.stem}, {}), "parse", type(exc).__name__)
                continue
            self._ingest_one(run, doc)
            self.db.commit()
        self._publish(run)                                                  # 7. publish
        self.db.execute("INSERT INTO ingest_runs VALUES (?,?,?,?,?,?)",
                        (run.run_id, started, time.time(), str(source), self.embed.model_id,
                         json.dumps(run.summary())))
        self.db.commit()
        return run

    def _ingest_one(self, run: RunReport, doc: SourceDoc) -> None:
        try:
            meta = DocumentMeta.model_validate(doc.meta)                     # 2. validate
        except ValidationError as exc:
            fields = sorted({".".join(map(str, e["loc"])) for e in exc.errors()})
            return self._quarantine(run, doc, "validate", f"invalid metadata: {fields}")
        if not doc.sections:
            return self._quarantine(run, doc, "validate", "no sections found")
        flagged = screen(doc.sections)                                      # 3. screen
        if flagged:
            return self._quarantine(run, doc, "screen", f"instruction-like text in sections {flagged}")
        if meta.status == "IN_REVIEW":
            run.held_for_review.append(doc.key)
            return self._event(run, doc.key, "screen", "HELD_FOR_REVIEW", "passed screening; awaiting approval")
        sections, count = {}, 0
        for num, text in doc.sections.items():                              # 4. redact
            sections[num], n = redact(text)
            count += n
        if count:
            run.redactions += count
            self._event(run, doc.key, "redact", "REDACTED", f"{count} items")
        chunks = chunk(meta.doc_id, meta.version, sections)                 # 5. chunk
        digest = _doc_hash(meta, chunks, self.embed.model_id)
        if self.stored_hashes(meta) == {digest}:
            run.unchanged.append(doc.key)
            return self._event(run, doc.key, "index", "UNCHANGED")
        vectors = self.embed([c.text for c in chunks], "search_document")   # 6. embed
        with self.db:                                                       # index: all or nothing
            self._delete_version(meta.scope, meta.doc_id, meta.version)
            for c, vector in zip(chunks, vectors):
                insert_chunk(self.db, c.chunk_id, c.parent_id, meta.scope, meta.doc_id, meta.version, meta.status,
                             c.section, c.text, ",".join(meta.readers), digest, self.embed.model_id, vector,
                             collection=meta.collection)
        run.indexed.append(doc.key)
        self._event(run, doc.key, "index", "INDEXED", f"{len(chunks)} chunks, status {meta.status}")

    def stored_hashes(self, meta: DocumentMeta) -> set[str]:
        return {r[0] for r in self.db.execute(
            "SELECT DISTINCT content_hash FROM knowledge_chunks WHERE doc_id = ? AND version = ? AND scope = ?",
            (meta.doc_id, meta.version, meta.scope))}

    def _delete_version(self, scope, doc_id, version):
        ids = [r[0] for r in self.db.execute(
            "SELECT chunk_id FROM knowledge_chunks WHERE scope = ? AND doc_id = ? AND version = ?",
            (scope, doc_id, version))]
        for cid in ids:
            self.db.execute("DELETE FROM chunks_fts WHERE chunk_id = ?", (cid,))
            self.db.execute("DELETE FROM chunks_vec WHERE chunk_id = ?", (cid,))
        self.db.execute("DELETE FROM knowledge_chunks WHERE scope = ? AND doc_id = ? AND version = ?",
                        (scope, doc_id, version))

    def _publish(self, run: RunReport) -> None:
        """At most one APPROVED version per document: the highest version wins, older ones are retired."""
        rows = self.db.execute("""SELECT scope, doc_id, version FROM knowledge_chunks
                                  WHERE status = 'APPROVED' GROUP BY scope, doc_id, version""").fetchall()
        newest: dict[tuple, int] = {}
        for scope, doc_id, version in rows:
            newest[(scope, doc_id)] = max(newest.get((scope, doc_id), 0), int(version[1:]))
        with self.db:
            for scope, doc_id, version in rows:
                if int(version[1:]) < newest[(scope, doc_id)]:
                    self.db.execute("""UPDATE knowledge_chunks SET status = 'RETIRED'
                                       WHERE scope = ? AND doc_id = ? AND version = ?""", (scope, doc_id, version))
                    key = f"{doc_id}@{version}"
                    run.retired.append(key)
                    self._event(run, key, "publish", "RETIRED", f"superseded by v{newest[(scope, doc_id)]}")


# ---------------------------------------------------------------- incidents: indexed when they close
RETENTION_DAYS = 90
INCIDENT_READERS = "investigation,analyst"        # Triage has no incident memory (Chapter 5)


def incident_text(status: str, risk: str, reason: str) -> str:
    return f"{status} ({risk} risk). {reason}"


def index_incident(db, embed, scope: str, alert_id: str, text: str, recorded_at: float, expires_at: float) -> str:
    """Index one closed incident's validated summary. Idempotent; returns INDEXED, UNCHANGED, or EXPIRED."""
    if expires_at <= time.time():
        return "EXPIRED"
    text, _ = redact(text)
    doc_id, chunk_id = f"INC-{alert_id}", f"INC-{alert_id}@v1#1"
    digest = hashlib.sha256(json.dumps([scope, text, embed.model_id]).encode()).hexdigest()
    row = db.execute("SELECT content_hash FROM knowledge_chunks WHERE chunk_id = ? AND scope = ?",
                     (chunk_id, scope)).fetchone()
    if row and row[0] == digest:              # same text and model: keep the vector, refresh the expiry
        with db:
            db.execute("UPDATE knowledge_chunks SET expires_at = ? WHERE chunk_id = ? AND scope = ?",
                       (int(expires_at), chunk_id, scope))
        return "UNCHANGED"
    vector = embed([text], "search_document")[0]
    with db:
        for table in ("chunks_fts", "chunks_vec", "knowledge_chunks"):
            db.execute(f"DELETE FROM {table} WHERE chunk_id = ?", (chunk_id,))
        insert_chunk(db, chunk_id, chunk_id, scope, doc_id, "v1", "APPROVED", "1", text, INCIDENT_READERS,
                     digest, embed.model_id, vector, collection="incidents", expires_at=int(expires_at))
    return "INDEXED"


def load_memory_item(db, scope: str, source_event: str) -> dict | None:
    row = db.execute("SELECT payload FROM agent_memory WHERE scope = ? AND source_event = ?",
                     (scope, source_event)).fetchone()
    return json.loads(row[0]) if row else None


def index_memory(db, embed, scope: str, source_event: str) -> str:
    """Event-driven path: called after promote_memory saves an Investigation decision."""
    item = load_memory_item(db, scope, source_event)
    if item is None:
        return "NOT_FOUND"
    if item["agent"] != "investigation":
        return "NOT_SELECTED"
    d = item["decision"]
    return index_incident(db, embed, scope, item["alert_id"], incident_text(d["status"], d["risk_level"], d["reason"]),
                          item["recorded_at"], item["expires_at"])


def backfill_incidents(db, embed, path: Path) -> dict:
    """Load a history of closed incidents. Open incidents are refused; expired ones are skipped."""
    enable_vectors(db)
    counts: dict[str, int] = {}
    now = time.time()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        if rec["state"] != "CLOSED":
            outcome = "NOT_CLOSED"
        else:
            recorded = now - rec["days_ago"] * 86400
            outcome = index_incident(db, embed, rec["scope"], rec["alert_id"],
                                     incident_text(rec["status"], rec["risk_level"], rec["reason"]),
                                     recorded, recorded + RETENTION_DAYS * 86400)
        counts[outcome] = counts.get(outcome, 0) + 1
    return counts


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Ingest approved knowledge into the Aegis index.")
    ap.add_argument("source", type=Path)
    ap.add_argument("--db", default="aegis.db")
    ap.add_argument("--embedder", choices=["hashing", "ollama"], default=None)
    ap.add_argument("--incidents", type=Path, help="JSONL of closed incidents to backfill")
    args = ap.parse_args(argv)
    db = sqlite3.connect(args.db)
    db.row_factory = sqlite3.Row
    embed = Embedder(args.embedder)
    report = Pipeline(db, embed).run(args.source)
    out = {"run_id": report.run_id, **report.summary(), "quarantined": report.quarantined}
    if args.incidents:
        out["incidents"] = backfill_incidents(db, embed, args.incidents)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
