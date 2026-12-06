"""Ingest the library with the pipeline, then score retrieval against the labeled questions (offline).

Run:  python tools/retrieval_baseline.py [k]
A question counts as correct only when every expected section is in the top k.
Leaks are must_not hits; quality errors are should_not hits.
"""
import json
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tools")]
from aegis import retrieval as R          # noqa: E402
from aegis.contracts import Access        # noqa: E402
from aegis.ingest import Pipeline, backfill_incidents  # noqa: E402
import check_knowledge as ck              # noqa: E402


def score(k: int = 3, embed=None) -> dict:
    db = sqlite3.connect(":memory:"); db.row_factory = sqlite3.Row
    embed = embed or R.Embedder(backend="hashing")
    Pipeline(db, embed).run(ROOT / "data" / "knowledge" / "docs")
    backfill_incidents(db, embed, ROOT / "data" / "knowledge" / "incidents" / "closed_incidents.jsonl")
    by_type, leaks, quality = defaultdict(lambda: [0, 0]), [], []
    for line in ck.QUESTIONS.read_text().splitlines():
        q = json.loads(line)
        access = Access(scope="training-org", reader=q["reader"])
        got = [r["chunk_id"] for r in R.search_knowledge(db, embed, q["question"], access, k,
                                                          (q["collection"],))["records"]]
        if q["expected"]:
            by_type[q["type"]][0] += all(e in got for e in q["expected"])
            by_type[q["type"]][1] += 1
        leaks += [q["id"]] if set(got) & set(q["must_not"]) else []
        quality += [q["id"]] if set(got) & set(q.get("should_not", [])) else []
    return {"by_type": dict(by_type), "hits": sum(h for h, _ in by_type.values()),
            "answerable": sum(n for _, n in by_type.values()), "leaks": leaks, "quality_errors": quality}


if __name__ == "__main__":
    k = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    result = score(k)
    for t, (hit, n) in sorted(result["by_type"].items()):
        print(f"{t:13s} {hit}/{n}")
    print(f"section recall@{k}: {result['hits']}/{result['answerable']}  "
          f"leaks: {result['leaks'] or 'none'}  quality errors: {result['quality_errors'] or 'none'}")
