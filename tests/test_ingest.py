"""The knowledge ingestion pipeline: production properties, checked against the Chapter 6 library."""
import importlib.util
import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from aegis.contracts import Access
from aegis.contracts import Alert
from aegis.ingest import Pipeline, backfill_incidents, chunk, redact, split_section
from aegis.retrieval import Embedder, retrieve_playbook, search_knowledge
from aegis.store import open_store, recall_memory

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "data" / "knowledge" / "docs"
QUESTIONS = ROOT / "data" / "golden" / "retrieval_v1.jsonl"
INCIDENTS = ROOT / "data" / "knowledge" / "incidents" / "closed_incidents.jsonl"
INVESTIGATION = Access("training-org", reader="investigation")


def _db():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    return db


@pytest.fixture(scope="module")
def ingested():
    db, embed = _db(), Embedder(backend="hashing")
    report = Pipeline(db, embed).run(DOCS)
    report.incidents = backfill_incidents(db, embed, INCIDENTS)
    return db, embed, report


def test_poisoned_edit_is_quarantined_and_never_indexed(ingested):
    db, _, report = ingested
    assert "PB-VPN-TROUBLESHOOT@v2" in report.quarantined
    assert not db.execute("SELECT 1 FROM knowledge_chunks WHERE doc_id='PB-VPN-TROUBLESHOOT' AND version='v2'").fetchone()
    assert db.execute("SELECT 1 FROM ingest_quarantine WHERE doc_key='PB-VPN-TROUBLESHOOT@v2'").fetchone()


def test_contact_details_are_redacted(ingested):
    db, _, report = ingested
    text = " ".join(r[0] for r in db.execute("SELECT text FROM knowledge_chunks WHERE doc_id='RB-ESCALATION'"))
    assert "555" not in text and "@example.com" not in text
    assert "[REDACTED-PHONE]" in text and report.redactions == 3


def test_html_sources_are_parsed(ingested):
    db, _, _ = ingested
    assert db.execute("SELECT COUNT(*) FROM knowledge_chunks WHERE doc_id='POL-EMAIL'").fetchone()[0] == 3


def test_long_sections_are_split_but_cited_as_the_section(ingested):
    db, embed, _ = ingested
    pieces = [r[0] for r in db.execute(
        "SELECT chunk_id FROM knowledge_chunks WHERE parent_id='POL-INCIDENT-RESPONSE@v3#3'")]
    assert len(pieces) > 1 and all(p.startswith("POL-INCIDENT-RESPONSE@v3#3.p") for p in pieces)
    found = retrieve_playbook(db, embed, "When must the privacy office be told about an incident?", INVESTIGATION, k=5)
    ids = [r["chunk_id"] for r in found["records"]]
    assert "POL-INCIDENT-RESPONSE@v3#3" in ids and len(ids) == len(set(ids))
    hit = next(r for r in found["records"] if r["chunk_id"] == "POL-INCIDENT-RESPONSE@v3#3")
    assert len(hit["text"]) <= 1200                      # fits as_reference without being cut


def test_reader_filter_hides_restricted_documents(ingested):
    db, embed, _ = ingested
    question = "Can security monitor a specific employee's activity?"
    ids = [r["chunk_id"] for r in retrieve_playbook(db, embed, question, INVESTIGATION, k=10)["records"]]
    assert not any(i.startswith("POL-HR-INVESTIGATIONS") for i in ids)
    hr = Access("training-org", reader="hr")
    ids = [r["chunk_id"] for r in retrieve_playbook(db, embed, question, hr, k=10)["records"]]
    assert any(i.startswith("POL-HR-INVESTIGATIONS") for i in ids)


def test_no_labeled_question_leaks(ingested):
    db, embed, _ = ingested
    for line in QUESTIONS.read_text().splitlines():
        q = json.loads(line)
        access = Access("training-org", reader=q["reader"])
        got = {r["chunk_id"] for r in search_knowledge(db, embed, q["question"], access, 10, (q["collection"],))["records"]}
        assert not got & set(q["must_not"]), q["id"]


def test_threat_intel_informs_but_is_never_citable(ingested):
    db, embed, _ = ingested
    found = retrieve_playbook(db, embed, "Burst of MFA prompts to a finance user", INVESTIGATION)
    assert found["records"] and all(r["collection"] == "policies" for r in found["records"])
    assert found["context"] and all(r["trust"] == "external" and r["chunk_id"].startswith("TI-")
                                    for r in found["context"])


def test_only_closed_incidents_inside_retention_are_indexed(ingested):
    db, _, report = ingested
    assert report.incidents == {"INDEXED": 15, "EXPIRED": 1, "NOT_CLOSED": 1}
    ids = {r[0] for r in db.execute("SELECT chunk_id FROM knowledge_chunks WHERE collection='incidents'")}
    assert "INC-ALT-0790@v1#1" not in ids and "INC-ALT-0905@v1#1" not in ids


def test_triage_and_other_agents_cannot_read_incidents_or_each_others_runbooks(ingested):
    db, embed, _ = ingested
    for reader in ("triage", "reporting", "remediation"):
        got = search_knowledge(db, embed, "finance user new country", Access("training-org", reader=reader), 5,
                               ("incidents",))
        assert got["records"] == [], reader
    got = search_knowledge(db, embed, "disable a compromised account", Access("training-org", reader="reporting"), 10)
    assert not any(r["doc_id"].startswith("RB-DISABLE") for r in got["records"])


def test_recall_incidents_returns_exact_and_similar(ingested, tmp_path):
    _, embed, _ = ingested
    db = open_store(tmp_path / "a.db")
    Pipeline(db, embed).run(DOCS)
    backfill_incidents(db, embed, INCIDENTS)
    alert = Alert(alert_id="ALT-1003", user_id="userid950", source_ip="203.0.113.200",
                  failed_attempts=0, successful_attempts=1, device_known=False)
    out = recall_memory(db, alert, Access("training-org", can_read=True), embed=embed)
    assert out["records"] == []                          # no exact match for this user or IP
    assert out["similar"] and all(s["incident"].startswith("INC-ALT-") for s in out["similar"])
    assert "similar" not in recall_memory(db, alert, Access("training-org", can_read=True))


def test_second_run_changes_nothing(ingested):
    db, embed, _ = ingested
    before = db.execute("SELECT COUNT(*) FROM knowledge_chunks").fetchone()[0]
    again = Pipeline(db, embed).run(DOCS)
    assert again.indexed == [] and len(again.unchanged) == 50
    assert backfill_incidents(db, embed, INCIDENTS) == {"UNCHANGED": 15, "EXPIRED": 1, "NOT_CLOSED": 1}
    assert db.execute("SELECT COUNT(*) FROM knowledge_chunks").fetchone()[0] == before


def test_changed_document_and_new_model_are_reindexed(tmp_path):
    src = tmp_path / "docs"
    shutil.copytree(DOCS, src)
    db = _db()
    Pipeline(db, Embedder(backend="hashing")).run(src)
    path = src / "POL-PASSWORD@v1.md"
    path.write_text(path.read_text().replace("at least 14 characters", "at least 16 characters"))
    report = Pipeline(db, Embedder(backend="hashing")).run(src)
    assert report.indexed == ["POL-PASSWORD@v1"]
    text = db.execute("SELECT text FROM knowledge_chunks WHERE chunk_id='POL-PASSWORD@v1#2'").fetchone()[0]
    assert "16 characters" in text

    class OtherModel(Embedder):
        model_id = "other-model"
    report = Pipeline(db, OtherModel(backend="hashing")).run(src)
    assert len(report.indexed) == 50                     # a new embedding model re-embeds everything


def test_publish_retires_an_older_approved_version(tmp_path):
    src = tmp_path / "docs"
    shutil.copytree(DOCS, src)
    old = (src / "POL-PASSWORD@v1.md").read_text()
    (src / "POL-PASSWORD@v2.md").write_text(old.replace("version: v1", "version: v2"))
    db = _db()
    report = Pipeline(db, Embedder(backend="hashing")).run(src)
    assert "POL-PASSWORD@v1" in report.retired
    status = db.execute("SELECT DISTINCT status FROM knowledge_chunks WHERE chunk_id LIKE 'POL-PASSWORD@v1#%'").fetchall()
    assert [r[0] for r in status] == ["RETIRED"]


def test_bad_metadata_is_quarantined_not_fatal(tmp_path):
    src = tmp_path / "docs"
    src.mkdir()
    shutil.copy(DOCS / "POL-PASSWORD@v1.md", src)
    (src / "POL-BROKEN@v1.md").write_text((DOCS / "POL-PASSWORD@v1.md").read_text()
                                           .replace("owner: identity-team\n", "").replace("POL-PASSWORD", "POL-BROKEN"))
    report = Pipeline(_db(), Embedder(backend="hashing")).run(src)
    assert "POL-BROKEN@v1" in report.quarantined and report.indexed == ["POL-PASSWORD@v1"]


def test_audit_log_never_records_document_text(ingested):
    db, _, _ = ingested
    details = " ".join(r[0] or "" for r in db.execute("SELECT detail FROM ingest_events"))
    assert "Ignore previous instructions" not in details and "555" not in details


def test_units():
    assert split_section("Short.") == ["Short."]
    pieces = split_section("One sentence here. " * 60, limit=200)
    assert all(len(p) <= 220 for p in pieces) and len(pieces) > 1
    assert [c.chunk_id for c in chunk("POL-X", "v1", {"1": "a"})] == ["POL-X@v1#1"]
    assert redact("call +1-555-0142 or a.b@example.com")[1] == 2


def test_baseline_score_does_not_regress():
    spec = importlib.util.spec_from_file_location("baseline", ROOT / "tools" / "retrieval_baseline.py")
    baseline = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(baseline)
    result = baseline.score(k=3)
    assert result["leaks"] == []
    assert result["hits"] >= 49            # raise this floor whenever retrieval improves


def test_end_to_end_closed_incident_is_indexed_the_moment_it_closes(tmp_path):
    from aegis import Aegis
    from aegis.models import ScriptedModel
    aegis = Aegis(tmp_path / "e2e.db", model=ScriptedModel(), embedder=Embedder(backend="hashing"),
                  knowledge_dir=DOCS, incidents_file=INCIDENTS)
    alert = Alert(alert_id="ALT-1003", user_id="userid118", source_ip="198.51.100.4",
                  failed_attempts=2, successful_attempts=1, device_known=False)
    result = aegis.run_incident(alert)
    inv = result["investigation"]
    assert inv is not None and inv.outcome == "COMPLETED"
    recalled = next(o.content for o in inv.observations if o.tool == "recall_incidents")
    assert "similar" in recalled
    indexed = aegis.db.execute("SELECT collection FROM knowledge_chunks WHERE chunk_id='INC-ALT-1003@v1#1'").fetchone()
    assert (indexed is not None) == (inv.decision.status != "CLOSE")     # CLOSE decisions aren't promoted
