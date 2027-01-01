"""Aegis as a service: the FastAPI backend for the Chapter 9 console.

Run it from a terminal, in the folder that holds this file:

    uvicorn aegis9_api:app --host 127.0.0.1 --port 8020

It loads Aegis as it stands at the end of Chapter 9 (aegis9_runtime.py, pinned by its hash) and serves the
console's two views. The incident view runs the team graph for ALT-1801: the approval, the group-chat review,
the swarm, and the audit trail. The requests view sends every request through the router: policy, then rules,
then routing by meaning, then a person, and reports go out through the disclosure boundary. Every rule lives
here, in the team graph, and in the runtime, not in the UI.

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
RUNTIME = HERE / "aegis9_runtime.py"
SESSIONS_FILE = HERE / "ui9_sessions.json"

# ---------------------------------------------------------------- sessions
# The lab's stand-in for single sign-on. The channel comes from who signed in, never from what they type.
PEOPLE = {   # role: what the team graph checks on an approval; channel: what the router uses for a request
    "analyst-a17": {"role": "analyst", "id": "a17", "label": "SOC analyst a17", "source": "chat", "channel": "analysts"},
    "bot-autoapprover": {"role": "bot", "id": "auto-approver", "label": "Automation bot (auto-approver)",
                         "source": "api", "channel": None},
    "ciso": {"role": "ciso", "id": "ciso", "label": "CISO", "source": "chat", "channel": "ciso"},
    "auditor": {"role": "auditor", "id": "auditor", "label": "Internal auditor", "source": "chat", "channel": "audit"},
    "mailbox": {"role": "anyone", "id": "mailbox", "label": "Anyone, through the shared mailbox", "source": "email",
                "channel": "shared_mailbox"},
}
INCIDENT = "ALT-1801"
TOKENS = {secrets.token_urlsafe(24): who for who in PEOPLE}
SESSIONS_FILE.write_text(json.dumps({who: {**PEOPLE[who], "token": tok} for tok, who in TOKENS.items()}, indent=2))
os.chmod(SESSIONS_FILE, 0o600)


def caller(authorization: str = Header(default="")) -> dict:
    who = TOKENS.get(authorization.removeprefix("Bearer ").strip())
    if who is None:
        raise HTTPException(401, "Sign in first")
    return {"key": who, **PEOPLE[who]}


def analyst_only(me: dict = Depends(caller)) -> dict:
    if me["role"] != "analyst":
        raise HTTPException(403, "Only an analyst may do that")
    return me


# ---------------------------------------------------------------- the Aegis worker
# SQLite connections belong to the thread that opened them, so one worker thread runs every Aegis call.
WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aegis9")
A: dict = {}
STATUS = {"ready": False, "error": None}
INBOX: list[dict] = []                 # one row per request, newest last
CASE: dict = {"thread": None, "trace": None, "plans": [], "log": [], "review": None}   # the incident view


def load_runtime() -> None:
    expected = (HERE / "aegis9_runtime.sha256").read_text().split()[0]
    code = RUNTIME.read_text(encoding="utf-8")
    if hashlib.sha256(code.encode("utf-8")).hexdigest() != expected:
        raise RuntimeError("aegis9_runtime.py does not match its pinned hash. Use files from one commit.")
    os.environ["AEGIS_LAB_DB"] = str(HERE / "aegis9_ui.db")
    for path in HERE.glob("aegis9_ui*.db*"):
        path.unlink()
    os.environ["OLLAMA_HOST"] = os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"   # scripted models only
    A.update({"display": lambda *a, **k: None, "__name__": "aegis9_runtime"})
    exec(compile(code, str(RUNTIME), "exec", dont_inherit=True), A)


def on_worker(fn, *args):
    return WORKER.submit(fn, *args).result()


def top_two(scores: dict) -> list:
    return sorted(scores.items(), key=lambda kv: -kv[1])[:2]


# ---------------------------------------------------------------- the requests view
def process(msg) -> dict:
    """Route one message, ask if the router can't tell and the sender is someone Aegis may ask, then act."""
    decision = A["route"](msg)
    row = {"message_id": msg.message_id, "at": time.time(), "channel": msg.channel, "text": msg.text,
           "route": decision.route, "reason": decision.reason, "scores": decision.scores,
           "thread": "console-" + uuid4().hex[:8], "question": None, "outbound": [], "report": None}
    if decision.reason in ("ambiguous", "low_confidence") and msg.channel in A["INTERNAL"]:
        cfg = {"configurable": {"thread_id": "clarify-" + row["thread"]}}
        out = A["clarify_graph"].invoke({"message": msg.model_dump(), "decision": decision.model_dump()}, cfg)
        if "__interrupt__" in out:
            row["question"] = out["__interrupt__"][0].value
            return row
    return act(row, msg, decision)


def act(row: dict, msg, decision) -> dict:
    cfg = {"configurable": {"thread_id": row["thread"]}}
    state = {"message": msg.model_dump(), "decision": decision.model_dump(), "outbound": [],
             "incident_id": (A["INCIDENT_ID"].search(msg.text).group(0) if A["INCIDENT_ID"].search(msg.text) else "")}
    node = {"triage": "triage_node", "intake": "intake_node", "reporting": "reporting_node",
            "analyst": "to_analyst"}.get(decision.route)
    row.update(route=decision.route, reason=decision.reason)
    if node:
        row["outbound"] = A[node](state)["outbound"]
    audience = A["AUDIENCE_BY_CHANNEL"].get(msg.channel)
    if decision.route == "reporting" and audience and state["incident_id"] == "ALT-1801":
        # Once the incident view has run ALT-1801, report on that run; until then, on the lab's run.
        source = config() if CASE["thread"] else A["ALT_1801"]
        report = A["write_report"]("ALT-1801", audience, A["incident_record"](source), A["REPORTING_MODEL"])
        row["report"] = report.model_dump() if report else None
    return row


def answer(message_id: str, choice: str) -> dict:
    row = next(r for r in INBOX if r["message_id"] == message_id)
    cfg = {"configurable": {"thread_id": "clarify-" + row["thread"]}}
    out = A["clarify_graph"].invoke(A["Command"](resume={"choice": choice}), cfg)
    decision = A["RouteDecision"].model_validate(out["decision"])
    msg = A["Message"](message_id=message_id, source="chat", channel=row["channel"], text=row["text"])
    row["question"] = None
    return act(row, msg, decision)


def forget_incident(incident_id: str) -> None:
    """A clean start for an alert the console runs again: its incident rows and its blackboard claims."""
    for table in ("agent_memory", "incident_history", "working_state"):
        A["DB"].execute(f"DELETE FROM {table} WHERE incident_id = ?", (incident_id,))
    A["DB"].commit()
    A["graph_store"].execute("DELETE FROM claims WHERE incident = ?", (incident_id,))
    A["graph_store"].commit()


def start_inbox() -> None:
    INBOX.clear()
    for msg in A["INBOX"]:
        if msg.source == "siem":
            forget_incident(f"ALT-{msg.message_id[-3:]}0")
    for msg in A["INBOX"]:
        INBOX.append(process(msg))
    vague = A["Message"](message_id="MSG-108", source="chat", channel="analysts",
                         text="Can you send the report on the login thing?")
    INBOX.append(process(vague))


# ---------------------------------------------------------------- the incident view (ALT-1801)
def log(kind: str, **data) -> None:
    CASE["log"].append({"seq": len(CASE["log"]) + 1, "at": time.time(), "type": kind, "data": data})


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


# ---------------------------------------------------------------- discovery (requests view)
def discovery() -> dict:
    out = {"approved_tools": A["APPROVED_TOOL_HASHES"], "servers": [], "agents": []}
    for server in (A["containment_server"], A["containment_v11"]):
        name, version, offered = A["run_async"](A["discover_tools"](server))
        out["servers"].append({"server": f"{name} {version}", **A["diff_tools"](offered, A["APPROVED_TOOL_HASHES"]).model_dump()})
    for label, call in [("reset-password", lambda: A["find_agent"]("reset-password")),
                        ("reset-password, card changed", lambda: A["find_agent"]("reset-password", A["changed_app"])),
                        ("isolate-device", lambda: A["find_agent"]("isolate-device"))]:
        try:
            card = A["run_async"](call())
            out["agents"].append({"lookup": label, "result": f"ok, {card['name']}"})
        except Exception as err:
            out["agents"].append({"lookup": label, "result": f"refused, {err}"})
    return out


# ---------------------------------------------------------------- the API
@asynccontextmanager
async def lifespan(_app):
    def done(future):
        error = future.exception()
        STATUS.update(ready=error is None, error=str(error) if error else None)
    WORKER.submit(load_runtime).add_done_callback(done)
    yield


app = FastAPI(title="Aegis Chapter 9 console API", lifespan=lifespan)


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
    """Anyone signed in may send an answer; the team graph decides whose answer counts (Listing 9.14).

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


@app.get("/inbox")
def get_inbox(me: dict = Depends(caller)):
    ready()
    return {"threshold": A["THRESHOLD"], "margin": A["MARGIN"], "rows": INBOX,
            "me": {k: me[k] for k in ("key", "label", "channel")}}


@app.post("/inbox/start")
def post_inbox_start(me: dict = Depends(analyst_only)):
    ready()
    on_worker(start_inbox)
    return get_inbox(me)


class NewMessage(BaseModel):
    text: str = Field(min_length=1, max_length=500)


@app.post("/messages")
def post_message(body: NewMessage, me: dict = Depends(caller)):
    """The sender's channel and source come from their sign-in. The text can't claim to be anyone."""
    ready()
    if not me["channel"]:
        raise HTTPException(403, "Requests come from people and their channels, not from automation")
    msg = A["Message"](message_id=f"MSG-{200 + len(INBOX)}", source=me["source"], channel=me["channel"], text=body.text)
    INBOX.append(on_worker(process, msg))
    return get_inbox(me)


class Choice(BaseModel):
    choice: str = Field(max_length=20)


@app.post("/messages/{message_id}/answer")
def post_message_answer(message_id: str, body: Choice, me: dict = Depends(caller)):
    ready()
    row = next((r for r in INBOX if r["message_id"] == message_id), None)
    if row is None or not row["question"]:
        raise HTTPException(409, "Nothing is waiting for an answer")
    if row["channel"] != me["channel"]:
        raise HTTPException(403, "Only the person who asked may answer")
    on_worker(answer, message_id, body.choice)
    return get_inbox(me)


@app.get("/discovery")
def get_discovery(me: dict = Depends(caller)):
    ready()
    return on_worker(discovery)
