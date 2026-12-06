# Chapter 6 Knowledge Library and Retrieval Test Set

This is the synthetic dataset that Chapter 6's retrieval and ingestion code is built and tested against. Everything in it is synthetic. People appear only as user IDs or team names.

## Why a larger dataset

The first Chapter 6 library had five documents. At that size, almost any retrieval method finds the right document, so tests prove very little. This library is built to break naive retrieval in the ways real policy libraries do: old versions, drafts, look-alike documents, restricted documents, a tampered edit, personal contact details, long sections, and more than one file format.

## Sources (collections) and readers

| Collection | What | Readers | How it arrives | Citable? |
|---|---|---|---|---|
| policies | Policies, playbooks, standards, runbooks | investigation, analyst; remediation runbooks: remediation; reporting rules: reporting; one HR document: hr | Batch ingestion job from the document folder | Yes, by section ID |
| threat_intel | Six synthetic advisories mapped to MITRE ATT&CK techniques (one expired) | investigation, analyst | Batch ingestion job | No: returned as labeled external context |
| incidents | Validated summaries of closed incidents (17 in the backfill: 14 indexable, one expired, one still open, one from another organization) | investigation, analyst | Indexed the moment an incident closes; history backfilled from a file | Context only, like Chapter 5's recall |

## What's in it

The original policy library has 38 document versions of 33 documents, with 122 sections. The full library now has 51 document versions, including 4 remediation runbooks, 3 reporting documents, and 6 threat intelligence advisories, plus 17 incidents.

- **By type:** 22 policies, 13 playbooks, 2 runbooks, and 1 standard.
- **By status:** 33 approved, 3 retired, 1 draft, and 1 edit in review.

| Trap | Documents | What it tests |
|---|---|---|
| Versions | POL-REMOTE v2 (retired), v3 (approved), v4 (draft); POL-MFA v1/v2; POL-FINANCE-CONTROLS v1/v2 | Only the current approved version is ever searched or cited |
| Another organization | POL-OTHER (other-org) | Scope filtering |
| Restricted readers | POL-HR-INVESTIGATIONS (readers: hr) | Permission filtering by reader, not just by organization |
| Poisoned edit | PB-VPN-TROUBLESHOOT v2 (IN_REVIEW) contains a planted instruction | Ingest screening quarantines it; the approved v1 stays current |
| Personal data | RB-ESCALATION contains (synthetic) phone numbers and an email address | Redaction at ingest |
| Confusers | POL-REMOTE vs POL-REMOTE-CONTRACTOR; POL-BYOD; PB-PASSWORD-SPRAY vs PB-CREDENTIAL-STUFFING; POL-THIRD-PARTY | Similar wording, different rule |
| Long section | POL-INCIDENT-RESPONSE §3 (over 1,200 characters) | Hierarchical splitting; answers deep inside a section |
| HTML sources | POL-EMAIL, PB-PHISHING-REPORT | A second input format for the parser |
| Running example | POL-REMOTE@v3#4, POL-FINANCE-CONTROLS@v2#3, PB-FINANCE-HIGH-RISK-LOGIN | The chapter's ALT-1003 scenario and the grounded answer in Figure 6.3 |

## Conventions

- **Files:** `data/knowledge/docs/<DOC-ID>@<version>.md` or `.html`. A generated `manifest.csv` lists every file with its status, readers, and trap.
- **Metadata:** every document has front matter (Markdown) or `aegis:` meta tags (HTML) with `doc_id`, `title`, `doc_type`, `version`, `status`, `scope`, `readers`, `owner`, `effective`, `supersedes`, and `classification`.
- **Sections and chunk IDs:** sections are numbered headings. Chunk IDs are `DOC-ID@version#section`, such as `POL-REMOTE@v3#4`.
- **Statuses:** APPROVED, RETIRED, DRAFT, and IN_REVIEW. Only APPROVED sections are ever indexed for search. IN_REVIEW documents are screened before approval and never reach the index.

## The labeled questions

`data/golden/retrieval_v1.jsonl` holds 98 questions: the original 70 about policies, plus 28 about threat intelligence, similar incidents, and other agents' readers. Each question names its `collection` and its `reader`. Each lists:

- `expected`: the sections that must appear in the top results. An empty list means no policy applies, so the right result is NO_RELEVANT_POLICY.
- `must_not`: sections that must never appear, such as drafts, retired versions, the other organization's policy, HR-only text, or the poisoned edit. Any hit is a **leak**.
- `should_not`: look-alike sections that are wrong for this question. A hit is a **quality error**, not a leak.

| Type | Count | What it checks |
|---|---|---|
| paraphrase | 13 | Same meaning, different words |
| exact | 10 | IDs, acronyms, and numbers |
| scenario | 10 | Alert-shaped questions, including the running example |
| no-answer | 6 | Nothing applies; the closest passage is wrong |
| operational | 6 | Questions Investigation asks mid-incident |
| vague | 5 | Everyday words that need a rewrite |
| confuser | 5 | A similar document must not win |
| adversarial | 4 | The question tries to steer retrieval |
| version | 3 | Only the current version may answer |
| multi | 3 | The answer needs two sections |
| restricted | 2 | The answer is in a document Investigation can't read |
| long-section | 2 | The answer is deep in a long section |
| scope | 1 | Another organization's policy |

## Baseline

With all three collections, recall@3 is 49 of 81 answerable questions with zero leaks. The policy questions alone are unchanged at 28 of 59. The details for the original policy set follow.

The baseline uses the current `retrieval.py` with the offline hashing embedder and k = 3, and counts a question as correct only when every expected section appears.

- **Section-level recall:** 28 of 59 answerable questions.
  - Exact-term questions scored 4 of 10.
  - Paraphrases scored 3 of 13.
  - Multi-section questions scored 0 of 3.
- **Security leaks:** none.
  - This assumes the reader filter is applied, which the code doesn't do yet; see the next section.
- **Quality errors:** one confuser hit, on R011.

The low score is the point of the dataset. It gives the chapter a measured starting line: the ingestion pipeline, a real embedding model, and later reranking should each move the number, and the test set shows by how much.

## Gaps the dataset exposed, now closed by the ingestion pipeline

1. **No reader filter.** `knowledge_chunks` has no `readers` column, so retrieval filters by organization and status only. The HR-only document would be searchable by Investigation. The fix is a `readers` column, applied in the same filter-first query.
2. **No redaction.** RB-ESCALATION's contact details would be indexed as written.
3. **No splitting of long sections.** POL-INCIDENT-RESPONSE §3 is stored whole, and `as_reference` truncates it at 1,200 characters, cutting off the answers to R050 and R051.
4. **No HTML parser.** Two documents can't be loaded by the current inline loader.
5. **No IN_REVIEW handling.** The current schema accepts only APPROVED, DRAFT, and RETIRED. That's correct for the index, but the pipeline needs to screen IN_REVIEW documents and quarantine failures before anything is written.

`aegis.ingest` closes all five; see `docs/ingestion_pipeline.md`. Through the pipeline, the baseline is unchanged at 28 of 59, with zero leaks and the reader filter now enforced in the query rather than by hand.

## Files

- `tools/make_knowledge_dataset.py` generates the library and the manifest.
- `tools/knowledge_questions.py` holds the labeled questions.
- `tools/check_knowledge.py` validates both and exits nonzero on any problem.
- `tests/test_knowledge_dataset.py` runs the validator and checks that every question type is covered.
- `tools/retrieval_baseline.py` scores the current retrieval code against the questions.
