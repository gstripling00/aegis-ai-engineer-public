# Knowledge Ingestion Pipeline (Chapter 6)

`aegis.ingest` turns a folder of policy and playbook files into Aegis's searchable index. It runs as a job, not a notebook cell:

```
aegis-ingest data/knowledge/docs --db aegis.db            # or: python -m aegis.ingest ...
```

## Stages

| Stage | What it does | On failure |
|---|---|---|
| 1. Parse | Reads Markdown (front matter) and HTML (`aegis:` meta tags) into numbered sections | Quarantine the file |
| 2. Validate | Checks required metadata with a Pydantic model: ID format, version, status, scope, readers, owner, effective date, classification | Quarantine, listing the bad fields |
| 3. Screen | Flags instruction-like text in any section | Quarantine for human review |
| 4. Redact | Replaces phone numbers and email addresses before anything is stored | Counted in the audit log |
| 5. Chunk | One chunk per section; sections over 600 characters become sentence-aligned pieces with one sentence of overlap, each keeping the section as its parent | n/a |
| 6. Embed | Embeds every chunk and records the model ID with each vector | The document isn't indexed |
| 7. Index | Replaces the document version's chunks in one transaction; skips it if the content hash (text + metadata + model) is unchanged | Rolled back; nothing partial |
| 8. Publish | Keeps one APPROVED version per document; older approved versions are retired | n/a |

Every stage writes an event to `ingest_events` with the document key and outcome, never its text. Each run gets a row in `ingest_runs`, and held documents go to `ingest_quarantine`.

IN_REVIEW documents are screened but never indexed. DRAFT and RETIRED versions are indexed but filtered out at query time, which lets the chapter show the filter working. Many teams index only APPROVED text; both are defensible.

## Two ingestion paths

- **Batch, for documents.** Policies, playbooks, runbooks, and threat intelligence run through the eight stages above on a schedule.
- **Event-driven, for incidents.** When Investigation's decision is promoted to memory (Chapter 5's gate), `index_memory` indexes its validated summary at once. `backfill_incidents` loads a history. Only closed incidents inside the 90-day retention window are indexed, and each chunk carries `expires_at`, which retrieval enforces. Exact recall by user and IP still reads Chapter 5's `agent_memory` table; similar-incident search reads the index, so a backfilled history is searchable by meaning only.

## How the agents use it

- `retrieve_playbook` returns approved policies as citable `records`, and threat intelligence separately as `context`, marked `trust: external`. The citation check only accepts `records`.
- `recall_incidents` returns exact matches (same user or IP) as before, plus up to three `similar` incidents found by meaning. The harness writes the query from the alert, and both lists are context only.
- Remediation and Reporting read the same index with their own reader names, so each agent sees only its share.

## Production properties and their tests (`tests/test_ingest.py`)

- **Idempotent:** a second run indexes nothing.
- **Change detection:** an edited document is re-indexed alone, and a new embedding model re-embeds everything.
- **Quarantine, not crash:** bad metadata or a planted instruction holds that document, and the run continues.
- **Reader filter:** Investigation never retrieves the HR-only document; an `hr` reader does.
- **Long sections:** they're split for search and cited as the whole section, and each returned piece fits `as_reference`.
- **No leaks:** none of the 70 labeled questions returns a `must_not` section, even at k = 10.
- **Audit hygiene:** the audit log never contains document text.
- **Regression floor:** section recall@3 must stay at 28 of 59 or better, with zero leaks.

## Retrieval changes

- `knowledge_chunks` gains `readers`, `parent_id`, `content_hash`, and `embed_model`. `enable_vectors` migrates older indexes in place.
- `Access` gains `reader`, which defaults to `investigation`. Retrieval filters on scope, status, and reader in the same filter-first query.
- Results collapse pieces to their section, so a citation is always a section ID such as `POL-INCIDENT-RESPONSE@v3#3`.

## From the lab to production

| Lab | Production |
|---|---|
| `aegis-ingest` run by hand | Scheduled job (cron, then Airflow or Dagster), triggered by changes to the policy repository |
| Pattern-based screening and redaction | Add Presidio for personal data (already in the Part III extras), plus human review of everything flagged |
| SQLite FTS5 + sqlite-vec | PostgreSQL full-text search + pgvector, or OpenSearch / Qdrant |
| Folder of files | Document management system or Git repository with approval workflow |
