"""Aegis as a service: the FastAPI backend for the Chapter 8 analyst console.

Run it from a terminal, in the folder that holds this file:

    uvicorn aegis8_api:app --host 127.0.0.1 --port 8010

It loads Aegis as it stands at the end of Chapter 8 (aegis8_runtime.py, pinned by its hash) and runs
the team graph for incident ALT-1801. It exposes the incident, the approval, the group-chat review,
the swarm, the audit trail, and the documents Remediation's and Reporting's teams sent in (Step 8.15).
Every rule lives here, in the team graph, and in the index's reader filter, not in the UI.

The models are scripted, so every run gives the results the chapter describes.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

HERE = Path(__file__).resolve().parent
RUNTIME = HERE / "aegis8_runtime.py"
SESSIONS_FILE = HERE / "ui8_sessions.json"
INCIDENT = "ALT-1801"

# ---------------------------------------------------------------- sessions
# The lab's stand-in for single sign-on. In production these come from your identity provider.
PEOPLE = {
    "analyst-a17": {"role": "analyst", "id": "a17", "label": "SOC analyst a17"},
    "bot-autoapprover": {"role": "bot", "id": "auto-approver", "label": "Automation bot (auto-approver)"},
}
TOKENS = {secrets.token_urlsafe(24): who for who in PEOPLE}
SESSIONS_FILE.write_text(json.dumps({who: {**PEOPLE[who], "token": tok} for tok, who in TOKENS.items()}, indent=2))
os.chmod(SESSIONS_FILE, 0o600)


def caller(authorization: str = Header(default="")) -> dict:
    who = TOKENS.get(authorization.removeprefix("Bearer ").strip())
    if who is None:
        raise HTTPException(401, "Sign in first")
    return PEOPLE[who]


def analyst_only(me: dict = Depends(caller)) -> dict:
    if me["role"] != "analyst":
        raise HTTPException(403, "Only an analyst may do that")
    return me


# ---------------------------------------------------------------- the Aegis worker
# SQLite connections belong to the thread that opened them, so one worker thread runs every Aegis call.
WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aegis8")
A: dict = {}
STATUS = {"ready": False, "error": None}
CASE: dict = {"thread": None, "trace": None, "plans": [], "log": [], "review": None}


def load_runtime() -> None:
    expected = (HERE / "aegis8_runtime.sha256").read_text().split()[0]
    code = RUNTIME.read_text(encoding="utf-8")
    if hashlib.sha256(code.encode("utf-8")).hexdigest() != expected:
        raise RuntimeError("aegis8_runtime.py does not match its pinned hash. Use files from one commit.")
    os.environ["AEGIS_LAB_DB"] = str(HERE / "aegis8_ui.db")
    for path in HERE.glob("aegis8_ui*.db*"):
        path.unlink()
    os.environ["OLLAMA_HOST"] = os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"   # scripted models only
    A.update({"display": lambda *a, **k: None, "__name__": "aegis8_runtime"})
    exec(compile(code, str(RUNTIME), "exec", dont_inherit=True), A)


def on_worker(fn, *args):
    return WORKER.submit(fn, *args).result()


def log(kind: str, **data) -> None:
    CASE["log"].append({"seq": len(CASE["log"]) + 1, "at": time.time(), "type": kind, "data": data})


# ---------------------------------------------------------------- the incident
def fresh_systems() -> None:
    """A clean identity provider, firewall, blackboard, and incident store, so each start matches the book."""
    gs = A["graph_store"]
    for table in ("claims", "executions", "firewall_blocks"):
        gs.execute(f"DELETE FROM {table}")
    gs.commit()
    A["SimulatedIdentityProvider"](gs)                 # every session active again
    for table in ("agent_memory", "incident_history", "working_state"):
        A["DB"].execute(f"DELETE FROM {table} WHERE incident_id = ?", (INCIDENT,))
    A["DB"].commit()


def config() -> dict:
    return {"configurable": {"thread_id": CASE["thread"]}}


def record_plan(values: dict) -> None:
    plan = values.get("plan")
    if plan and (not CASE["plans"] or CASE["plans"][-1]["plan"] != plan):
        CASE["plans"].append({"version": len(CASE["plans"]) + 1, "plan": plan,
                              "after_rejecting": list(values.get("rejected_actions", []))})
        log("PLAN_PROPOSED", version=len(CASE["plans"]), actions=len(plan["actions"]))


def start_incident() -> None:
    fresh_systems()
    CASE.update(thread="console-" + uuid4().hex[:8], trace="trace-" + uuid4().hex[:12], plans=[], log=[], review=None)
    run = A["new_team_run"](A["alt_1801"])
    run["trace_id"] = CASE["trace"]
    log("INCIDENT_OPENED", incident=INCIDENT, user="userid123", ip="198.51.100.4")
    A["team_graph"].invoke(run, config())
    values = A["team_graph"].get_state(config()).values
    for e in values["events"]:
        log("AGENT_EVENT", **e)
    record_plan(values)


def answer_incident(reply: dict) -> None:
    before = len(A["team_graph"].get_state(config()).values["events"])
    A["team_graph"].invoke(A["Command"](resume=reply), config())
    values = A["team_graph"].get_state(config()).values
    for e in values["events"][before:]:
        log("AGENT_EVENT", **e)
    record_plan(values)


STAGES = ["triage", "investigation", "scope", "remediation", "approval", "execute", "reporting"]


def snapshot() -> dict:
    if CASE["thread"] is None:
        return {"started": False}
    snap = A["team_graph"].get_state(config())
    v = snap.values
    waiting = list(snap.next)
    ran = {e["agent"] for e in v["events"]}
    done = {"triage": v.get("triage") is not None, "investigation": v.get("investigation") is not None,
            "scope": bool(v.get("findings")), "remediation": bool(CASE["plans"]),
            "approval": v.get("approval") is not None and not waiting, "execute": bool(v.get("executions")),
            "reporting": bool(v.get("reports"))}
    stages = {s: ("waiting" if s in waiting else "done" if done[s] else "pending") for s in STAGES}
    radius = v.get("radius") or {}
    nodes = set(radius) | A["SHARED_INFRASTRUCTURE"]
    rows = A["graph_store"].execute(
        f"SELECT DISTINCT src, dst FROM edges WHERE src IN ({','.join('?' * len(nodes))}) "
        f"AND dst IN ({','.join('?' * len(nodes))}) AND src < dst", [*nodes, *nodes]).fetchall() if radius else []
    question = None
    if "approval" in waiting:
        question = snap.tasks[0].interrupts[0].value if snap.tasks and snap.tasks[0].interrupts else None
    return {"started": True, "incident": INCIDENT, "trace_id": CASE["trace"], "stages": stages,
            "finished": not waiting, "triage": v.get("triage"), "investigation": v.get("investigation"),
            "radius": radius, "shared": sorted(A["SHARED_INFRASTRUCTURE"]), "edges": rows,
            "findings": v.get("findings", []), "plans": CASE["plans"], "question": question,
            "approval": v.get("approval"), "rejected_actions": v.get("rejected_actions", []),
            "executions": v.get("executions", []), "reports": v.get("reports", []), "log": CASE["log"]}


def systems() -> dict:
    gs = A["graph_store"]
    return {"sessions": [dict(zip(("session_id", "user_id", "source_ip", "active"), r))
                         for r in gs.execute("SELECT * FROM idp_sessions ORDER BY session_id")],
            "blocks": [r[0] for r in gs.execute("SELECT ip FROM firewall_blocks")],
            "executions": [dict(zip(("key", "trace_id", "action", "target", "approved_by", "ran_at", "result"), r))
                           for r in gs.execute("SELECT * FROM executions ORDER BY ran_at, action")]}


def review() -> dict:
    plan = A["ContainmentPlan"].model_validate(CASE["plans"][-1]["plan"])
    findings = A["team_graph"].get_state(config()).values["findings"]
    reviewed, transcript = A["group_review"](plan, findings)
    return {"transcript": transcript, "recommendation": reviewed.model_dump()}


def swarm(limit: int) -> dict:
    A["MAX_HOPS"] = limit
    out = A["swarm_graph"].invoke({"queue": ["user:userid123"], "visited": [], "hops": 0, "notes": [], "stopped": ""})
    radius = set(snapshot().get("radius") or A["blast_radius"](A["graph_store"], "user:userid123"))
    return {"hops": out["hops"], "stopped": out["stopped"], "notes": out["notes"],
            "outside_radius": sorted(n for n in out["visited"] if n not in radius)}


# ---------------------------------------------------------------- the teams' documents (Step 8.15)
READERS = ("remediation", "reporting", "investigation")


def team_documents() -> dict:
    """Each team's framework runs, what is in the index now, and what the gate held back."""
    db = A["db"]
    docs = sorted({r["doc_id"] for m in (A["it_manifest"], A["rules"]) for r in m.values()})
    marks = ",".join("?" * len(docs))
    index = [dict(zip(("doc_id", "version", "status", "chunks", "readers"), r)) for r in db.execute(
        f"""SELECT doc_id, version, status, COUNT(*), MAX(readers) FROM knowledge_chunks WHERE doc_id IN ({marks})
            GROUP BY doc_id, version, status ORDER BY doc_id, version""", docs)]
    held = [dict(zip(("document", "reason"), r)) for r in db.execute(
        "SELECT doc_key, reason FROM ingest_quarantine WHERE doc_key LIKE 'RB-%' OR doc_key LIKE 'RPT-%' ORDER BY doc_key")]
    runs = [{k: v for k, v in r.items() if k != "run_id"} for r in A["TEAM_INGEST"]["runs"]]
    return {"teams": A["TEAMS"], "runs": runs, "index": index, "quarantined": held}


def sync(team: str) -> dict:
    if team == "it_ops":
        return A["sync_it_ops"](A["it_manifest"])
    return A["sync_compliance"](A["receive"]("compliance", manifest="manifest_retire.csv"))


def search(reader_name: str, question: str) -> list[dict]:
    found = A["search_knowledge"](A["db"], question, A["as_reader"](reader_name), 3)
    return [{"section": r["chunk_id"], "text": r["text"][:160]} for r in found["records"]]


# ---------------------------------------------------------------- the API
@asynccontextmanager
async def lifespan(_app):
    def done(future):
        error = future.exception()
        STATUS.update(ready=error is None, error=str(error) if error else None)
    WORKER.submit(load_runtime).add_done_callback(done)
    yield


app = FastAPI(title="Aegis Chapter 8 console API", lifespan=lifespan)


def ready():
    if not STATUS["ready"]:
        raise HTTPException(503, STATUS["error"] or "Aegis is loading")


@app.get("/health")
def health():
    return {**STATUS, "mode": "scripted"}


@app.get("/incident")
def get_incident(me: dict = Depends(caller)):
    ready()
    return on_worker(snapshot)


@app.post("/incident/start")
def post_start(me: dict = Depends(analyst_only)):
    ready()
    on_worker(start_incident)
    return on_worker(snapshot)


class Answer(BaseModel):
    reject: list[list[str]] = Field(default_factory=list, max_length=10)
    reason: str = Field(default="", max_length=300)


@app.post("/incident/answer")
def post_answer(body: Answer, me: dict = Depends(caller)):
    """Anyone signed in may send an answer; the team graph decides whose answer counts (Listing 8.9).

    The API sets who answered from the caller's credentials. The request body can't claim to be someone else."""
    ready()
    snap = on_worker(snapshot)
    if not snap.get("question"):
        raise HTTPException(409, "Nothing is waiting for approval")
    reply = {"from": f"{me['role']}:{me['id']}", "reject": body.reject, "reason": body.reason}
    log("ANSWER_SENT", by=reply["from"], rejected=len(body.reject))
    on_worker(answer_incident, reply)
    return on_worker(snapshot)


@app.post("/incident/review")
def post_review(me: dict = Depends(caller)):
    ready()
    if not CASE["plans"]:
        raise HTTPException(409, "Start the incident first")
    CASE["review"] = on_worker(review)
    return CASE["review"]


@app.get("/incident/swarm")
def get_swarm(limit: int = 20, me: dict = Depends(caller)):
    ready()
    return on_worker(swarm, max(1, min(limit, 40)))


@app.get("/systems")
def get_systems(me: dict = Depends(caller)):
    ready()
    return on_worker(systems)


@app.get("/knowledge/teams")
def get_team_documents(me: dict = Depends(caller)):
    ready()
    return on_worker(team_documents)


@app.post("/knowledge/sync/{team}")
def post_sync(team: str, me: dict = Depends(analyst_only)):
    """Run a team's ingestion again. The framework decides what changed; the gate still checks everything."""
    ready()
    if team not in ("it_ops", "compliance"):
        raise HTTPException(404, "No such team")
    report = on_worker(sync, team)
    return {k: v for k, v in report.items() if k != "run_id"}


class Search(BaseModel):
    reader: str = Field(pattern="^(remediation|reporting|investigation)$")
    question: str = Field(min_length=3, max_length=300)


@app.post("/knowledge/search")
def post_search(body: Search, me: dict = Depends(analyst_only)):
    """Search the shared index as one agent would. The reader filter, not the console, decides what comes back."""
    ready()
    return {"reader": body.reader, "records": on_worker(search, body.reader, body.question)}
