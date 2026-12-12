#!/usr/bin/env python3
"""Write data/knowledge/teams/ch08_index.jsonl: the teams' documents as the Chapter 8 lab leaves them.

Later chapters load this file in place of Step 8.15b-d, so they get the same index rows without installing
LlamaIndex or LangChain. Maintainer tool: run it after tools/make_chapter_labs.py, whenever Step 8.15 or the
team documents change, then run the generator again.

    python3 tools/make_team_snapshot.py <generated lab folder> <URL serving that folder's data/ (its config/ beside it)>
"""
import copy, json, os, sys
from pathlib import Path
import nbformat
from nbclient import NotebookClient

LAB_DIR, EVIDENCE = Path(sys.argv[1]).resolve(), sys.argv[2]
OUT = Path(__file__).resolve().parent.parent / "data" / "knowledge" / "teams" / "ch08_index.jsonl"

nb = nbformat.read(LAB_DIR / "ch08_multi_agent_systems.ipynb", as_version=4)
run = copy.deepcopy(nb)
keep, cells = True, []
for c in nb.cells:
    if c.cell_type == "code" and c.source.startswith("# --- Step 0"):
        continue                                     # Colab setup
    if c.cell_type == "code" and c.source.startswith("# --- Check your work"):
        break                                        # everything through Step 8.15d
    cells.append(c)
dump = '''
import sqlite3 as _sq
TEAM_DOCS = {r["doc_id"] for t in ("it_ops", "compliance") for r in csv.DictReader(io.StringIO(
    fetch_bytes(f"knowledge/teams/{t}/manifest.csv").decode("utf-8")))}
saved_factory, db.row_factory = db.row_factory, _sq.Row
q = ",".join("?" * len(TEAM_DOCS))
rows = [{"kind": "chunk", **dict(r)} for r in db.execute(
    "SELECT chunk_id, parent_id, scope, doc_id, version, status, section, text, readers, content_hash, collection "
    f"FROM knowledge_chunks WHERE doc_id IN ({q}) ORDER BY doc_id, version, chunk_id", sorted(TEAM_DOCS))]
rows += [{"kind": "quarantine", "key": r[0], "reason": r[1]} for r in db.execute("SELECT * FROM ingest_quarantine")
         if r[0].split("@")[0] in TEAM_DOCS]
db.row_factory = saved_factory
print("SNAPSHOT" + json.dumps(rows))
'''
run.cells = cells + [nbformat.v4.new_code_cell(dump)]
os.environ["AEGIS_EVIDENCE_URL"] = EVIDENCE
os.environ["AEGIS_CONFIG_URL"] = EVIDENCE.rsplit("/data", 1)[0] + "/config"
NotebookClient(run, timeout=900, kernel_name="python3",
               resources={"metadata": {"path": str(LAB_DIR)}}).execute()
text = "".join(o.get("text", "") for o in run.cells[-1].outputs if o.output_type == "stream")
rows = json.loads(text.split("SNAPSHOT", 1)[1])
OUT.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")
print(f"{OUT}: {sum(r['kind'] == 'chunk' for r in rows)} chunks, "
      f"{sorted({r['key'] for r in rows if r['kind'] == 'quarantine'})} held")
