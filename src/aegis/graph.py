"""The graph layer: edges derived from records, walked with recursive SQL (Chapter 8)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from .contracts import Access, Contract
from .sources import fetch_csv

SNAPSHOT = datetime(2026, 9, 17, 3, 0, tzinfo=timezone.utc)     # when the lab's logs were exported
HUB_LIMIT = 10                                                  # small lab graph; production uses ~50
MAX_RESULTS = 25

GRAPH_SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_logs (org_id TEXT, event_id TEXT PRIMARY KEY, user_id TEXT, source_ip TEXT,
                                      device_id TEXT, result TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS edges (
    org_id TEXT NOT NULL, src TEXT NOT NULL, rel TEXT NOT NULL, dst TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, evidence_id TEXT NOT NULL,
    PRIMARY KEY (org_id, src, rel, dst)
);
CREATE INDEX IF NOT EXISTS edges_src ON edges (org_id, src, last_seen);
CREATE TABLE IF NOT EXISTS hubs (org_id TEXT, node TEXT, degree INTEGER, PRIMARY KEY (org_id, node));
"""

WALK = """
WITH RECURSIVE walk(node, depth, path) AS (
    SELECT :start, 0, ',' || :start || ','
    UNION ALL
    SELECT e.dst, w.depth + 1, w.path || e.dst || ','
    FROM walk w
    JOIN edges e ON e.src = w.node
    WHERE e.org_id = :org
      AND e.last_seen >= :since
      AND w.depth < :max_hops
      AND instr(w.path, ',' || e.dst || ',') = 0
      AND w.node NOT IN (SELECT node FROM hubs)
)
SELECT node, MIN(depth) AS hops FROM walk
WHERE depth > 0 GROUP BY node ORDER BY hops
"""
WALK_NO_HUBS = WALK.replace("SELECT node FROM hubs", "SELECT NULL WHERE 0")


class Connected(Contract):
    entity: str
    hops: int
    evidence_ids: list[str]


class BlastRadius(Contract):
    start: str
    connected: list[Connected]
    hubs_skipped: list[str]
    truncated: bool


def stamp(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def window_start(at: datetime, days: int) -> str:
    return stamp(at - timedelta(days=days))


def load_auth_logs(db, org_id: str = "training-org") -> None:
    rows = fetch_csv("auth_events.csv", {"event_id", "user_id", "days_ago", "device_id", "result", "source_ip"})
    with db:
        db.executemany("INSERT OR REPLACE INTO auth_logs VALUES (?,?,?,?,?,?,?)",
                       [(org_id, r["event_id"], r["user_id"], r["source_ip"], r["device_id"], r["result"],
                         stamp(SNAPSHOT - timedelta(days=int(r["days_ago"])))) for r in rows])


def add_reverse_edges(db, rel: str) -> None:
    db.execute("""INSERT OR REPLACE INTO edges SELECT org_id, dst, rel, src, first_seen, last_seen, evidence_id
                  FROM edges WHERE rel = ?""", (rel,))


def build_sign_in_edges(db) -> None:
    db.execute("""INSERT OR REPLACE INTO edges
        SELECT org_id, 'user:' || user_id, 'SIGNED_IN_FROM', 'ip:' || source_ip, MIN(ts), MAX(ts), MIN(event_id)
        FROM auth_logs GROUP BY org_id, user_id, source_ip""")
    add_reverse_edges(db, "SIGNED_IN_FROM")
    db.commit()


def build_device_edges(db) -> None:
    db.execute("""INSERT OR REPLACE INTO edges
        SELECT org_id, 'user:' || user_id, 'USED', 'device:' || device_id, MIN(ts), MAX(ts), MIN(event_id)
        FROM auth_logs GROUP BY org_id, user_id, device_id""")
    add_reverse_edges(db, "USED")
    db.commit()


def build_incident_edges(db, access: Access) -> None:
    seen = stamp(SNAPSHOT)
    for row in db.execute("SELECT incident_id, payload FROM working_state WHERE scope = ?", (access.scope,)).fetchall():
        alert = json.loads(row["payload"])["alert"]
        for dst in (f"user:{alert['user_id']}", f"ip:{alert['source_ip']}"):
            db.execute("INSERT OR REPLACE INTO edges VALUES (?,?,?,?,?,?,?)",
                       (access.scope, f"incident:{row['incident_id']}", "INVOLVED", dst, seen, seen,
                        f"incident:{row['incident_id']}"))
    add_reverse_edges(db, "INVOLVED")
    db.commit()


def build_hubs(db, limit: int = HUB_LIMIT) -> None:
    with db:
        db.execute("DELETE FROM hubs")
        db.execute("INSERT INTO hubs SELECT org_id, src, COUNT(*) FROM edges GROUP BY org_id, src HAVING COUNT(*) > ?",
                   (limit,))


def rebuild_graph(db, access: Access) -> None:
    """The graph is derived: drop it and build it again from the records."""
    with db:
        db.execute("DELETE FROM edges")
    build_sign_in_edges(db)
    build_device_edges(db)
    build_incident_edges(db, access)
    build_hubs(db)


def enable_graph(db, access: Access) -> None:
    db.executescript(GRAPH_SCHEMA)
    load_auth_logs(db, access.scope)
    rebuild_graph(db, access)


def to_blast_radius(db, start: str, rows, truncated: bool, org: str) -> BlastRadius:
    found = {r["node"] for r in rows} | {start}
    marks = ",".join("?" * len(found))
    connected = [Connected(entity=r["node"], hops=r["hops"], evidence_ids=sorted({e["evidence_id"] for e in db.execute(
        f"SELECT evidence_id FROM edges WHERE org_id = ? AND dst = ? AND src IN ({marks})", (org, r["node"], *found))}))
        for r in rows]
    hubs = sorted({h["node"] for h in db.execute("SELECT node FROM hubs WHERE org_id = ?", (org,))} & found)
    return BlastRadius(start=start, connected=connected, hubs_skipped=hubs, truncated=truncated)


def find_connected(db, entity: str, access: Access, at: datetime = SNAPSHOT, max_hops: int = 2) -> BlastRadius:
    rows = db.execute(WALK, {"start": entity, "org": access.scope, "since": window_start(at, 7),
                             "max_hops": max_hops}).fetchall()
    return to_blast_radius(db, entity, rows[:MAX_RESULTS], len(rows) > MAX_RESULTS, access.scope)
