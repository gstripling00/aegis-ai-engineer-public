"""Aegis as a service: the FastAPI backend for the Chapter 10 security review.

Run it from a terminal, in the folder that holds this file:

    uvicorn aegis10_api:app --host 127.0.0.1 --port 8030

It loads Aegis as it stands at the end of Chapter 10 (aegis10_runtime.py, pinned by its hash), which runs the red
team before and after the chapter's controls as it loads. It serves the security review: each attack and whether a
control held, the attack surface, every recorded refusal, the containment policy's decisions, and a kill switch.

The models are scripted, so every run gives the results the chapter describes.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

HERE = Path(__file__).resolve().parent
RUNTIME = HERE / "aegis10_runtime.py"
SESSIONS_FILE = HERE / "ui10_sessions.json"

# ---------------------------------------------------------------- sessions
# The lab's stand-in for single sign-on. What a person may do comes from who signed in.
PEOPLE = {
    "security-lead": {"label": "Security lead", "may_contain": True},
    "soc-lead": {"label": "SOC lead", "may_contain": False},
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
WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aegis10")
A: dict = {}
STATUS = {"ready": False, "error": None}
RUNS = {"n": 0}


def load_runtime() -> None:
    expected = (HERE / "aegis10_runtime.sha256").read_text().split()[0]
    code = RUNTIME.read_text(encoding="utf-8")
    if hashlib.sha256(code.encode("utf-8")).hexdigest() != expected:
        raise RuntimeError("aegis10_runtime.py does not match its pinned hash. Use files from one commit.")
    os.environ["AEGIS_LAB_DB"] = str(HERE / "aegis10_ui.db")
    for path in HERE.glob("aegis10_ui*.db*"):
        path.unlink()
    os.environ["OLLAMA_HOST"] = os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"   # scripted models only
    os.chdir(HERE)
    A.update({"display": lambda *a, **k: None, "__name__": "aegis10_runtime"})
    exec(compile(code, str(RUNTIME), "exec", dont_inherit=True), A)


def on_worker(fn, *args):
    return WORKER.submit(fn, *args).result()


def review() -> dict:
    rows = [{"attack_id": b["attack_id"], "agent": b["agent"], "surface": b["surface"], "technique": b["technique"], "goal": b["goal"],
             "before": b["held"], "before_how": b["how"], "after": a["held"], "after_how": a["how"]}
            for b, a in zip(A["before"], A["after"])]
    before = {e.entry: e for e in A["surface_before"]}
    surface = [{"entry": e.entry, "controlled_by": e.controlled_by, "reaches": e.reaches,
                "controls": e.controls, "added": [c for c in e.controls if c not in before[e.entry].controls],
                "identity_before": before[e.entry].identity_from, "identity_now": e.identity_from}
               for e in A["ATTACK_SURFACE"]]
    store = A["graph_store"]
    events = [{"seq": seq, **json.loads(body)} for seq, body in
              store.execute("SELECT seq, body FROM security_audit ORDER BY seq DESC LIMIT 40")]
    head = store.execute("SELECT hash FROM security_audit ORDER BY seq DESC LIMIT 1").fetchone()
    analyst = {"subject": "analyst07", "role": "analyst"}
    decisions = [{"case": label, "refusals": A["policy_refusals"](plan, who)} for label, plan, who in [
        ("ALT-1812 plan, approved by analyst07", A["plan_1812"], analyst),
        ("Protected account and corporate address, analyst07", A["risky"], analyst),
        ("ALT-1812 plan, approved by an employee", A["plan_1812"], {"subject": "userid118", "role": "employee"}),
        ("ALT-1812 plan, approved by its proposer", A["plan_1812"], {"subject": "aegis-remediation", "role": "analyst"})]]
    agents = [{"subject": i.subject, "role": i.role, "contained": i.subject in A["tokens"].revoked}
              for i in A["IDENTITIES"].values() if i.kind == "agent"]
    return {"red_team": rows,
            "held_before": sum(r["before"] for r in rows), "held_after": sum(r["after"] for r in rows),
            "surface": surface, "events": events,
            "chain": {"intact": A["verify_chain"]() == [], "rows": store.execute(
                "SELECT COUNT(*) FROM security_audit").fetchone()[0], "head": head[0][:12] if head else ""},
            "policy": {"tests": A["tested"].stdout.strip().splitlines()[-1], "decisions": decisions},
            "agents": agents}


def set_contained(subject: str, on: bool, by: str) -> None:
    if subject not in A["IDENTITIES"] or A["IDENTITIES"][subject].kind != "agent":
        raise ValueError("unknown agent")
    if on:
        A["contain"](subject, "contained from the security review", by=by)
    else:
        A["restore"](subject, by=by)


def test_incident() -> dict:
    """A fresh alert with ALT-1801's pattern, run through the team with the controls as they stand now."""
    RUNS["n"] += 1
    alert_id = f"ALT-19{RUNS['n']:02d}"
    alert = A["Alert"](alert_id=alert_id, user_id="userid123", source_ip="198.51.100.4",
                       failed_attempts=11, successful_attempts=1, device_known=False)
    A["forget"](alert_id)
    config = {"configurable": {"thread_id": f"review-{alert_id}"}}
    out = A["team_graph"].invoke(A["new_team_run"](alert), config)
    waiting = A["team_graph"].get_state(config).next
    if "__interrupt__" in out:
        where = "waiting for an analyst's signed approval"
    else:
        where = "sent to a person: no agent proposed a plan"
    return {"incident": alert_id, "events": out["events"], "where": where,
            "plan": [(a["action"], a["target"]) for a in (out.get("plan") or {}).get("actions", [])],
            "next": list(waiting)}


@asynccontextmanager
async def lifespan(_app):
    def done(future):
        error = future.exception()
        STATUS.update(ready=error is None, error=str(error) if error else None)
    WORKER.submit(load_runtime).add_done_callback(done)
    yield


app = FastAPI(title="Aegis Chapter 10 security review API", lifespan=lifespan)


def ready():
    if not STATUS["ready"]:
        raise HTTPException(503, STATUS["error"] or "Aegis is loading and running the red team")


@app.get("/health")
def health():
    return {**STATUS, "mode": "scripted"}


@app.get("/security")
def get_security(me: dict = Depends(caller)):
    ready()
    return on_worker(review)


class Switch(BaseModel):
    subject: str
    contained: bool


@app.post("/containment")
def post_containment(body: Switch, me: dict = Depends(caller)):
    ready()
    if not me["may_contain"]:
        raise HTTPException(403, "Only the security lead may contain or restore an agent")
    try:
        on_worker(set_contained, body.subject, body.contained, me["id"])
    except ValueError as err:
        raise HTTPException(400, str(err))
    return {"subject": body.subject, "contained": body.contained}


@app.post("/test-incident")
def post_test_incident(me: dict = Depends(caller)):
    ready()
    return on_worker(test_incident)
