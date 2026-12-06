"""The relational layer: working state, incident history, agent memory, knowledge (Chapter 5)."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from uuid import uuid4

from .checks import validate_final
from .contracts import Access, Decision, Incident, MemoryItem, Policy, Stage, State

SCHEMA = """
CREATE TABLE IF NOT EXISTS working_state (
    scope TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version >= 1),
    updated_at INTEGER NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY(scope, incident_id)
);
CREATE TABLE IF NOT EXISTS incident_history (
    scope TEXT NOT NULL,
    event_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version >= 1),
    recorded_at INTEGER NOT NULL,
    agent TEXT NOT NULL CHECK(agent IN ('triage','investigation')),
    outcome TEXT NOT NULL CHECK(outcome IN ('RUNNING','COMPLETED','BUDGET_HALT','REJECTED_OR_FAILED')),
    payload TEXT NOT NULL,
    PRIMARY KEY(scope, event_id),
    UNIQUE(scope, incident_id, version)
);
CREATE TABLE IF NOT EXISTS agent_memory (
    scope TEXT NOT NULL,
    source_event TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY(scope, source_event),
    CHECK(expires_at > recorded_at),
    FOREIGN KEY(scope, source_event) REFERENCES incident_history(scope, event_id)
);
CREATE INDEX IF NOT EXISTS memory_scope_time ON agent_memory(scope, recorded_at);
CREATE TABLE IF NOT EXISTS knowledge (
    scope TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    version TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY(scope, policy_id, version)
);
"""


def epoch_now() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def open_store(path="aegis.db") -> sqlite3.Connection:
    db = sqlite3.connect(path, timeout=5, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(SCHEMA)
    return db


def load_incident(db, incident_id: str, access: Access):
    if not access.can_read:
        raise PermissionError("Read denied")
    row = db.execute("SELECT version, payload FROM working_state WHERE scope = ? AND incident_id = ?",
                     (access.scope, incident_id)).fetchone()
    if row is None:
        return None, 0
    return Incident.model_validate_json(row["payload"]), row["version"]


def checkpoint_state(db, state: State, access: Access, config_id: str, expected_version: int, now=None):
    """Write the current version and append it to history, in one transaction."""
    if not access.can_write:
        raise PermissionError("State write denied")
    if state.outcome == "COMPLETED":
        validate_final(state, state.decision)
    record, version = load_incident(db, state.alert.alert_id, access)
    if version != expected_version:
        raise ValueError("State version conflict")
    record = record or Incident(alert=state.alert, observations=[], stages={})
    evidence = {o.observation_id: o for o in record.observations}
    for item in state.observations:
        if evidence.get(item.observation_id, item) != item:
            raise ValueError("Evidence identifier collision")
        evidence[item.observation_id] = item
    record.observations = list(evidence.values())
    record.stages[state.agent] = Stage(outcome=state.outcome, decision=state.decision,
                                       config_id=config_id, events=state.events)
    payload = Incident.model_validate(record.model_dump()).model_dump_json()
    stamp = epoch_now() if now is None else now
    new_version, event_id = version + 1, uuid4().hex
    with db:
        if version == 0:
            db.execute("INSERT INTO working_state VALUES (?,?,?,?,?)",
                       (access.scope, state.alert.alert_id, 1, stamp, payload))
        elif db.execute("""UPDATE working_state SET version = ?, updated_at = ?, payload = ?
                WHERE scope = ? AND incident_id = ? AND version = ?""",
                (new_version, stamp, payload, access.scope, state.alert.alert_id, version)).rowcount != 1:
            raise ValueError("Concurrent state update")
        db.execute("INSERT INTO incident_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   (access.scope, event_id, state.alert.alert_id, new_version, stamp,
                    state.agent, state.outcome, payload))
    return new_version, event_id


def promote_memory(db, event_id: str, access: Access, now=None) -> str:
    """Selected, accepted outcomes become memory, with a source, an expiry, and a review status."""
    if not access.can_write:
        raise PermissionError("Memory write denied")
    row = db.execute("SELECT * FROM incident_history WHERE scope = ? AND event_id = ?",
                     (access.scope, event_id)).fetchone()
    if row is None or row["outcome"] != "COMPLETED":
        raise ValueError("No accepted source event")
    record = Incident.model_validate_json(row["payload"])
    stage = record.stages[row["agent"]]
    validate_final(State(record.alert, row["agent"], record.observations, stage.decision, stage.outcome),
                   stage.decision)
    if stage.decision.status == "CLOSE":
        return "NOT_SELECTED"
    stamp = epoch_now() if now is None else now
    expires = row["recorded_at"] + 90 * 86400
    if expires <= stamp:
        return "EXPIRED"
    item = MemoryItem(source_event=event_id, alert_id=record.alert.alert_id, user_id=record.alert.user_id,
                      source_ip=record.alert.source_ip, agent=row["agent"], recorded_at=row["recorded_at"],
                      expires_at=expires, decision=stage.decision, config_id=stage.config_id)
    with db:
        cursor = db.execute("""INSERT INTO agent_memory VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scope, source_event) DO NOTHING""",
            (access.scope, event_id, item.alert_id, item.user_id, item.source_ip,
             item.recorded_at, item.expires_at, item.model_dump_json()))
    return "SAVED" if cursor.rowcount else "ALREADY_EXISTS"


def recall_memory(db, alert, access: Access, now=None, embed=None, similar_k: int = 3) -> dict:
    if not access.can_read:
        raise PermissionError("Memory read denied")
    stamp = epoch_now() if now is None else now
    rows = db.execute("""SELECT payload FROM agent_memory
        WHERE scope = ? AND incident_id != ? AND (user_id = ? OR source_ip = ?)
          AND recorded_at BETWEEN ? AND ? AND expires_at > ?
        ORDER BY recorded_at DESC, source_event LIMIT 5""",
        (access.scope, alert.alert_id, alert.user_id, alert.source_ip,
         stamp - 30 * 86400, stamp, stamp)).fetchall()
    exact = [MemoryItem.model_validate_json(r["payload"]).model_dump() for r in rows]
    result = {"records": exact, "match": "same account or IP", "lookback_days": 30, "limit": 5}
    if embed is not None:                        # Chapter 6: incidents that are similar in meaning
        from .retrieval import search_knowledge
        skip = {f"INC-{r['alert_id']}@v1#1" for r in exact} | {f"INC-{alert.alert_id}@v1#1"}
        found = search_knowledge(db, embed, similar_query(alert), access, k=similar_k + len(skip),
                                 collections=("incidents",), now=stamp)
        result["similar"] = [{"incident": r["chunk_id"], "summary": r["text"]}
                             for r in found["records"] if r["chunk_id"] not in skip][:similar_k]
    return result


def similar_query(alert) -> str:
    """The harness writes the similar-incident query from the alert; the model supplies nothing."""
    device = "a known" if alert.device_known else "an unknown"
    return (f"sign-in from a new country on {device} device, {alert.failed_attempts} failed and "
            f"{alert.successful_attempts} successful attempts")


def add_policy(db, policy: Policy, access: Access) -> None:
    if not access.can_write:
        raise PermissionError("Knowledge write denied")
    with db:
        db.execute("INSERT INTO knowledge VALUES (?, ?, ?, ?)",
                   (access.scope, policy.policy_id, policy.version, policy.model_dump_json()))


def read_policy(db, policy_id: str, version: str, access: Access) -> Policy:
    if not access.can_read:
        raise PermissionError("Knowledge read denied")
    row = db.execute("SELECT payload FROM knowledge WHERE scope = ? AND policy_id = ? AND version = ?",
                     (access.scope, policy_id, version)).fetchone()
    if row is None:
        raise ValueError("Required policy unavailable")
    return Policy.model_validate_json(row["payload"])


def decision_of(db, incident_id: str, agent: str, access: Access) -> Decision | None:
    record, _ = load_incident(db, incident_id, access)
    stage = record.stages.get(agent) if record else None
    return stage.decision if stage else None
