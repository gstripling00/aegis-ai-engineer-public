"""Aegis as a service: the FastAPI backend for the Chapter 9 requests console.

Run it from a terminal, in the folder that holds this file:

    uvicorn aegis9_api:app --host 127.0.0.1 --port 8020

It loads Aegis as it stands at the end of Chapter 9 (aegis9_runtime.py, pinned by its hash). Every request
goes through the router: policy, then rules, then routing by meaning, then a person. Reports go out
through the disclosure boundary. Every rule lives here and in the runtime, not in the UI.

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
PEOPLE = {
    "analyst-a17": {"label": "SOC analyst a17", "source": "chat", "channel": "analysts"},
    "ciso": {"label": "CISO", "source": "chat", "channel": "ciso"},
    "auditor": {"label": "Internal auditor", "source": "chat", "channel": "audit"},
    "mailbox": {"label": "Anyone, through the shared mailbox", "source": "email", "channel": "shared_mailbox"},
}
TOKENS = {secrets.token_urlsafe(24): who for who in PEOPLE}
SESSIONS_FILE.write_text(json.dumps({who: {**PEOPLE[who], "token": tok} for tok, who in TOKENS.items()}, indent=2))
os.chmod(SESSIONS_FILE, 0o600)


def caller(authorization: str = Header(default="")) -> dict:
    who = TOKENS.get(authorization.removeprefix("Bearer ").strip())
    if who is None:
        raise HTTPException(401, "Sign in first")
    return {"id": who, **PEOPLE[who]}


# ---------------------------------------------------------------- the Aegis worker
WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aegis9")
A: dict = {}
STATUS = {"ready": False, "error": None}
INBOX: list[dict] = []                 # one row per request, newest last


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
        report = A["write_report"]("ALT-1801", audience, A["incident_record"](A["ALT_1801"]), A["REPORTING_MODEL"])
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


@app.get("/inbox")
def get_inbox(me: dict = Depends(caller)):
    ready()
    return {"threshold": A["THRESHOLD"], "margin": A["MARGIN"], "rows": INBOX,
            "me": {k: me[k] for k in ("id", "label", "channel")}}


@app.post("/inbox/start")
def post_start(me: dict = Depends(caller)):
    ready()
    if me["channel"] != "analysts":
        raise HTTPException(403, "Only an analyst may reset the inbox")
    on_worker(start_inbox)
    return get_inbox(me)


class NewMessage(BaseModel):
    text: str = Field(min_length=1, max_length=500)


@app.post("/messages")
def post_message(body: NewMessage, me: dict = Depends(caller)):
    """The sender's channel and source come from their sign-in. The text can't claim to be anyone."""
    ready()
    msg = A["Message"](message_id=f"MSG-{200 + len(INBOX)}", source=me["source"], channel=me["channel"], text=body.text)
    INBOX.append(on_worker(process, msg))
    return get_inbox(me)


class Choice(BaseModel):
    choice: str = Field(max_length=20)


@app.post("/messages/{message_id}/answer")
def post_answer(message_id: str, body: Choice, me: dict = Depends(caller)):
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
