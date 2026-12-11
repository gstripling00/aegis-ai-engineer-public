"""Aegis as a service: the FastAPI backend for the Chapter 7 UI.

Run it from a terminal, in the folder that holds this file:

    uvicorn aegis_api:app --host 127.0.0.1 --port 8000

It loads Aegis as it stands at the end of Chapter 7 (aegis_runtime.py, pinned by its hash), then
exposes four things: submit a report, stream a run's events, answer a question, and list cases.
Every rule lives here, not in the UI. The browser never reaches this service; only the Streamlit
app does, from inside the same machine.

AEGIS_UI_MODEL=scripted (default) runs the scripted model, so every run gives the same result.
AEGIS_UI_MODEL=gemma uses the live model when Ollama has it.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import os
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

HERE = Path(__file__).resolve().parent
RUNTIME = HERE / "aegis_runtime.py"
SESSIONS_FILE = HERE / "ui_sessions.json"
MODE = os.environ.get("AEGIS_UI_MODEL", "scripted")

# ---------------------------------------------------------------- sessions
# The lab's stand-in for single sign-on: one token per person, written where the Streamlit app
# (on the same machine) can read it. In production, these come from your identity provider.
PEOPLE = {
    "employee-userid122": {"role": "employee", "id": "userid122", "label": "Employee userid122"},
    "employee-userid999": {"role": "employee", "id": "userid999", "label": "Employee userid999 (no sign-in record)"},
    "analyst-a17": {"role": "analyst", "id": "a17", "label": "SOC analyst a17"},
}
TOKENS = {secrets.token_urlsafe(24): who for who in PEOPLE}
SESSIONS_FILE.write_text(json.dumps({who: {**PEOPLE[who], "token": tok} for tok, who in TOKENS.items()}, indent=2))
os.chmod(SESSIONS_FILE, 0o600)
(HERE / "lab_progress.json").unlink(missing_ok=True)   # a fresh start resets the lab checklist


def caller(authorization: str = Header(default="")) -> dict:
    """Checked on every request, including every event subscription and every answer."""
    token = authorization.removeprefix("Bearer ").strip()
    who = TOKENS.get(token)
    if who is None:
        raise HTTPException(401, "Sign in first")
    return PEOPLE[who]


# ---------------------------------------------------------------- the Aegis worker
# Aegis's stores are SQLite connections, which belong to the thread that opened them. One worker
# thread loads Aegis and runs every Aegis call, which also means one resume at a time.
WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aegis")
A: dict = {}                       # the runtime's globals
STATUS = {"ready": False, "error": None, "model": None}


def load_runtime() -> None:
    expected = (HERE / "aegis_runtime.sha256").read_text().split()[0]
    code = RUNTIME.read_text(encoding="utf-8")
    if hashlib.sha256(code.encode("utf-8")).hexdigest() != expected:
        raise RuntimeError("aegis_runtime.py does not match its pinned hash. Use files from one commit.")
    os.environ["AEGIS_LAB_DB"] = str(HERE / "aegis_ui.db")
    for suffix in ("", "-wal", "-shm"):
        Path(str(HERE / "aegis_ui.db") + suffix).unlink(missing_ok=True)
    if MODE != "gemma":            # scripted: the runtime finds no model server and uses the scripted model
        os.environ["OLLAMA_HOST"] = os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"
    A["display"] = lambda *args, **kwargs: None
    A["__name__"] = "aegis_runtime"
    exec(compile(code, str(RUNTIME), "exec", dont_inherit=True), A)   # not this file's __future__ flags
    STATUS["model"] = type(A["local_model"]).__name__


def start_loading() -> None:
    def done(future):
        error = future.exception()
        STATUS["ready"], STATUS["error"] = error is None, (str(error) if error else None)
    WORKER.submit(load_runtime).add_done_callback(done)


def on_worker(fn, *args):
    """Run fn on the Aegis worker and wait for it."""
    return WORKER.submit(fn, *args).result()


# ---------------------------------------------------------------- runs and events
class Run:
    def __init__(self, report_id: str, user_id: str):
        self.report_id, self.user_id = report_id, user_id
        self.events: list[dict] = []
        self.lock = threading.Lock()

    def emit(self, kind: str, data: dict, employee: dict | None = None) -> None:
        """Record a validated workflow event. `employee` is what the reporting employee may see, or None."""
        with self.lock:
            event = {"seq": len(self.events) + 1, "type": kind, "at": time.time(), "data": data, "employee": employee}
            self.events.append(event)
        with FEED_LOCK:                                   # the analyst's live feed of every run
            FEED.append({"feed_seq": len(FEED) + 1, "report_id": self.report_id,
                         **{k: event[k] for k in ("seq", "type", "at", "data")}})


FEED: list[dict] = []
FEED_LOCK = threading.Lock()
RUNS: dict[str, Run] = {}
NEXT_ID = {"n": 3000}


def visible(run: Run, viewer: dict, event: dict) -> dict | None:
    """The event contract: what each viewer may see of each event (Listing 7.11, with answer() below)."""
    if viewer["role"] == "analyst":
        return {k: event[k] for k in ("seq", "type", "at", "data")}
    if event["employee"] is None:
        return None
    return {"seq": event["seq"], "type": event["type"], "at": event["at"], "data": event["employee"]}


def may_view(run: Run, viewer: dict) -> bool:
    return viewer["role"] == "analyst" or (viewer["role"] == "employee" and viewer["id"] == run.user_id)


def emit_question(run: Run) -> bool:
    """If the intake paused on a question, publish it. Returns True when a question is open."""
    question = A["open_question"](A["intake_graph"], {"configurable": {"thread_id": run.report_id}})
    if question is None:
        return False
    already = any(e["type"] == "QUESTION_REQUESTED" and e["data"]["question_id"] == question["question_id"]
                  for e in run.events)
    if not already:
        mine = question["to"] == f"user:{run.user_id}"
        run.emit("QUESTION_REQUESTED", dict(question),
                 {k: question[k] for k in ("question_id", "question", "choices")} if mine else None)
    return True


def continue_pipeline(run: Run) -> None:
    """After intake: route by the input contract, then Triage, then Investigation's plan."""
    if emit_question(run):
        return
    values = A["intake_graph"].get_state({"configurable": {"thread_id": run.report_id}}).values
    if values.get("route") == "analyst":
        run.emit("ROUTED_TO_ANALYST", {"missing": values["trail"][-1].get("missing", []), "status": values["status"]},
                 {"status": "A security analyst will follow up on your report."})
        run.emit("RUN_FINISHED", {"outcome": "WAITING_FOR_HUMAN"}, {"status": "Your report is with the security team."})
        return
    unresolved = values["trail"][-1].get("unresolved", [])
    run.emit("INTAKE_READY", {"route": "triage", "unresolved": unresolved, "status": values["status"],
                              "alert_id": values["alert"]["alert_id"]},
             {"status": "Thanks. Your report is complete and with the security team."})
    alert = A["Alert"].model_validate(values["alert"])
    triage = A["run_triage_with_intake"](alert, values["values"])
    if triage.decision is None:
        run.emit("DECISION_REJECTED", {"agent": "triage", "outcome": triage.outcome})
        run.emit("RUN_FINISHED", {"outcome": triage.outcome}, {"status": "Your report is with the security team."})
        return
    decision = triage.decision
    run.emit("DECISION_ACCEPTED", {"agent": "triage", "status": decision.status, "risk_level": decision.risk_level,
                                   "reason": decision.reason, "evidence_ids": list(decision.evidence_ids)})
    if decision.status != "NEEDS_INVESTIGATION":
        run.emit("RUN_FINISHED", {"outcome": decision.status}, {"status": "The security team has your report."})
        return
    investigate(run, alert.alert_id)


def count(content) -> int | None:
    """How many items a tool returned: the length of the first list in its result."""
    if isinstance(content, dict):
        for value in content.values():
            if isinstance(value, list):
                return len(value)
    return None


def investigate(run: Run, alert_id: str) -> None:
    """Investigation runs its plan; each step is published as it finishes."""
    record, _ = A["load_incident"](A["DB"], alert_id, A["reader"])
    observations = [o.model_copy(deep=True) for o in record.observations if o.tool in {"ip_lookup", "login_history"}]
    handoff = record.stages["triage"].decision
    observations.append(A["Observation"](observation_id="handoff-" + uuid4().hex, tool="triage_handoff",
                                         content=handoff.model_dump() if handoff else {}))
    state = A["State"](record.alert.model_copy(deep=True), "investigation", observations)
    plan = A["validate_plan"](A["PLAN"], A["PLAN"])
    run.emit("PLAN_ACCEPTED", {"source": plan.source,
                               "steps": [{"step_id": s.step_id, "kind": s.kind, "target": s.target,
                                          "depends_on": s.depends_on} for s in plan.steps]})
    steps = {s.target: s.step_id for s in plan.steps}
    original = A["execute_tool"]

    def traced(name, *args, **kwargs):                # publish each step as it finishes
        observation = original(name, *args, **kwargs)
        run.emit("TOOL_COMPLETED", {"step_id": steps.get(name), "tool": name,
                                    "items": count(observation.content),
                                    "observation_id": observation.observation_id})
        return observation

    A["execute_tool"] = traced                        # the plan runner looks the function up at call time
    try:
        result = A["run_plan"](state, plan, A["local_model"], A["INVESTIGATION_INSTRUCTIONS"],
                               A["INVESTIGATION_TOOLS"])
    finally:
        A["execute_tool"] = original
    for event in result.events:
        if event.get("type") == "PLAN_REVISED":
            run.emit("PLAN_REVISED", dict(event))
    if result.decision is not None:
        d = result.decision
        run.emit("DECISION_ACCEPTED", {"agent": "investigation", "status": d.status, "risk_level": d.risk_level,
                                       "reason": d.reason, "evidence_ids": list(d.evidence_ids)})
    run.emit("RUN_FINISHED", {"outcome": result.outcome}, {"status": "The security team has your report."})


# ---------------------------------------------------------------- the API
@asynccontextmanager
async def lifespan(_app):
    start_loading()               # load Aegis in the background; /health reports when it's ready
    yield


app = FastAPI(title="Aegis", version="7.0", lifespan=lifespan)


def ready():
    if not STATUS["ready"]:
        raise HTTPException(503, STATUS["error"] or "Aegis is still loading")


class ReportIn(BaseModel):
    text: str = Field(min_length=1, max_length=500)


class AnswerIn(BaseModel):
    question_id: str
    value: str


class DispositionIn(BaseModel):
    decision: str = Field(pattern="^(CLOSE|ESCALATE)$")
    note: str = Field(min_length=10, max_length=500)    # why: the record has to say


NEEDS_A_PERSON = {"WAITING_FOR_HUMAN", "REJECTED_OR_FAILED", "EXPIRED"}


def awaiting_analyst(run: Run) -> bool:
    """A finished run that no agent decided, and that no analyst has decided yet."""
    finished = next((e for e in reversed(run.events) if e["type"] == "RUN_FINISHED"), None)
    return (finished is not None and finished["data"]["outcome"] in NEEDS_A_PERSON
            and not any(e["type"] == "ANALYST_DECIDED" for e in run.events))


@app.get("/health")
def health():
    return {**STATUS, "mode": MODE}


@app.post("/reports")
def submit_report(body: ReportIn, who: dict = Depends(caller)):
    ready()
    if who["role"] != "employee":
        raise HTTPException(403, "Only an employee submits a report")
    NEXT_ID["n"] += 1
    report_id = f"HD-{NEXT_ID['n']}"
    run = RUNS[report_id] = Run(report_id, who["id"])
    run.emit("INTAKE_RECEIVED", {"report_id": report_id, "user_id": who["id"], "text": body.text},
             {"report_id": report_id, "text": body.text})

    def start():
        report = A["HelpDeskReport"](report_id=report_id, user_id=who["id"], received_at=int(time.time()),
                                     text=body.text)
        A["intake_graph"].invoke(A["new_intake"](report), {"configurable": {"thread_id": report_id}})
        continue_pipeline(run)

    WORKER.submit(start)
    return {"report_id": report_id}


@app.post("/runs/{report_id}/answers")
def answer(report_id: str, body: AnswerIn, who: dict = Depends(caller)):
    ready()
    run = RUNS.get(report_id)
    if run is None or not may_view(run, who):
        raise HTTPException(404, "No such case")
    sender = f"user:{who['id']}" if who["role"] == "employee" else f"analyst:{who['id']}"

    def resume():
        question = A["open_question"](A["intake_graph"], {"configurable": {"thread_id": report_id}})
        if question and question["question_id"] == body.question_id:
            expected = question["to"]
            if not (sender == expected or (expected == "analyst" and sender.startswith("analyst:"))):
                raise PermissionError("This question was not asked of you")
            if body.value not in question["choices"]:
                raise ValueError("Answer must be one of the offered choices")
        A["submit_answer"](A["intake_graph"], report_id, body.question_id, {"from": sender, "value": body.value})
        run.emit("ANSWER_ACCEPTED", {"question_id": body.question_id, "from": sender, "value": body.value},
                 {"question_id": body.question_id, "value": body.value} if who["role"] == "employee" else None)
        WORKER.submit(continue_pipeline, run)

    try:
        on_worker(resume)
    except PermissionError as err:
        raise HTTPException(409, str(err))
    except ValueError as err:
        raise HTTPException(422, str(err))
    return {"accepted": True}


@app.post("/runs/{report_id}/expire")
def expire(report_id: str, who: dict = Depends(caller)):
    """What a scheduler does when an intake's deadline passes. Analysts may run it by hand in the lab."""
    ready()
    if who["role"] != "analyst":
        raise HTTPException(403, "Only the scheduler or an analyst expires an intake")
    run = RUNS.get(report_id)
    if run is None:
        raise HTTPException(404, "No such case")

    def do():
        config = {"configurable": {"thread_id": report_id}}
        if A["open_question"](A["intake_graph"], config) is None:
            raise ValueError("Nothing is waiting for an answer")
        A["intake_graph"].update_state(config, {"status": "EXPIRED"}, as_node="ask")
        A["intake_graph"].invoke(None, config)
        run.emit("INTAKE_EXPIRED", {"report_id": report_id}, {"status": "Your question expired."})
        continue_pipeline(run)

    try:
        on_worker(do)
    except ValueError as err:
        raise HTTPException(409, str(err))
    return {"expired": True}


@app.post("/runs/{report_id}/disposition")
def disposition(report_id: str, body: DispositionIn, who: dict = Depends(caller)):
    """An analyst decides a case Aegis handed to a person. The decision, the analyst, and the reason are recorded."""
    ready()
    if who["role"] != "analyst":
        raise HTTPException(403, "Only an analyst decides a case")
    run = RUNS.get(report_id)
    if run is None:
        raise HTTPException(404, "No such case")
    if not awaiting_analyst(run):
        raise HTTPException(409, "This case isn't waiting for an analyst")
    run.emit("ANALYST_DECIDED", {"by": f"analyst:{who['id']}", "decision": body.decision, "note": body.note},
             {"status": "The security team reviewed your report and closed it." if body.decision == "CLOSE"
                        else "The security team opened an incident from your report and will contact you."})
    return {"decided": body.decision}


@app.get("/cases")
def cases(who: dict = Depends(caller)):
    ready()
    mine = [r for r in RUNS.values() if may_view(r, who)]
    return [{"report_id": r.report_id, "user_id": r.user_id, "last": r.events[-1]["type"] if r.events else None}
            for r in sorted(mine, key=lambda r: r.report_id, reverse=True)]


@app.get("/runs/{report_id}/log")
def log(report_id: str, who: dict = Depends(caller)):
    run = RUNS.get(report_id)
    if run is None or not may_view(run, who):
        raise HTTPException(404, "No such case")
    with run.lock:
        events = list(run.events)
    return [v for e in events if (v := visible(run, who, e))]


@app.get("/runs/{report_id}/events")
async def events(report_id: str, after: int = 0, who: dict = Depends(caller)):
    """Server-sent events: the run's validated events, filtered for this viewer, as they happen."""
    run = RUNS.get(report_id)
    if run is None or not may_view(run, who):
        raise HTTPException(404, "No such case")

    async def stream():
        sent, idle = after, 0.0
        while idle < 60:
            with run.lock:
                new = run.events[sent:]
            for e in new:
                sent = e["seq"]
                v = visible(run, who, e)
                if v:
                    yield f"id: {v['seq']}\nevent: {v['type']}\ndata: {json.dumps(v)}\n\n"
            idle = 0.0 if new else idle + 0.25
            if new and new[-1]["type"] == "RUN_FINISHED":
                return
            if not new and int(idle * 4) % 40 == 0:
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.25)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/feed")
async def feed(after: int = 0, who: dict = Depends(caller)):
    """Server-sent events: every run's events as they happen. Analysts only."""
    if who["role"] != "analyst":
        raise HTTPException(403, "Only an analyst watches every case")

    async def stream():
        sent = after
        while True:
            with FEED_LOCK:
                new = FEED[sent:]
            for e in new:
                sent = e["feed_seq"]
                yield f"id: {sent}\nevent: {e['type']}\ndata: {json.dumps(e)}\n\n"
            if not new:
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/runs/{report_id}/graph")
def graph(report_id: str, who: dict = Depends(caller)):
    """What LangGraph itself says about this case's intake: its nodes, where it is, its checkpoints."""
    ready()
    run = RUNS.get(report_id)
    if run is None or who["role"] != "analyst":
        raise HTTPException(404, "No such case")

    def read():
        config = {"configurable": {"thread_id": report_id}}
        g = A["intake_graph"]
        shape = g.get_graph()
        snapshot = g.get_state(config)
        paused = [i.value for task in snapshot.tasks for i in task.interrupts]
        return {"nodes": [n for n in shape.nodes if not n.startswith("__")],
                "edges": [[e.source, e.target, bool(e.conditional)] for e in shape.edges],
                "next": list(snapshot.next),
                "paused_on": paused[0]["slot"] if paused else None,
                "waiting_for": paused[0]["to"] if paused else None,
                "status": snapshot.values.get("status"),
                "checkpoints": sum(1 for _ in g.get_state_history(config))}

    try:
        return WORKER.submit(read).result(timeout=3)
    except TimeoutError:                                  # Aegis is busy with a run; try again shortly
        return {"busy": True}
