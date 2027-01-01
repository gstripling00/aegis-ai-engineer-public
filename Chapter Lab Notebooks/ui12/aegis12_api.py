"""Aegis as a service: the FastAPI backend for the Chapter 12 release pipeline.

Run it from a terminal, in the folder that holds this file:

    uvicorn aegis12_api:app --host 127.0.0.1 --port 8050

It loads Aegis as it stands at the end of Chapter 12 (aegis12_runtime.py, pinned by its hash), which runs three
candidate releases through the pipeline, a shadow run, and two canaries as it loads, then carries paused runs
across a deploy. It serves what a release manager reads: each release's path, the runs in flight, the error
budgets, the cost of each routing policy, and the deploy checks.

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
RUNTIME = HERE / "aegis12_runtime.py"
SESSIONS_FILE = HERE / "ui12_sessions.json"

# ---------------------------------------------------------------- sessions
# The lab's stand-in for single sign-on. The channel comes from who signed in, never from what they type.
PEOPLE = {
    "release-manager": {"label": "Release manager", "source": "chat", "channel": "release"},
    "platform-engineer": {"label": "Platform engineer", "source": "chat", "channel": "platform"},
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
WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aegis12")
A: dict = {}
STATUS = {"ready": False, "error": None}


def load_runtime() -> None:
    expected = (HERE / "aegis12_runtime.sha256").read_text().split()[0]
    code = RUNTIME.read_text(encoding="utf-8")
    if hashlib.sha256(code.encode("utf-8")).hexdigest() != expected:
        raise RuntimeError("aegis12_runtime.py does not match its pinned hash. Use files from one commit.")
    os.environ["AEGIS_LAB_DB"] = str(HERE / "aegis12_ui.db")
    for path in list(HERE.glob("aegis12_ui*.db*")) + list(HERE.glob("aegis_ch12_runs.db*")):
        path.unlink()
    os.chdir(HERE)                                  # the run store and deploy/ live next to this file
    os.environ["OLLAMA_HOST"] = os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"   # scripted models only
    A.update({"display": lambda *a, **k: None, "__name__": "aegis12_runtime"})
    exec(compile(code, str(RUNTIME), "exec", dont_inherit=True), A)


def on_worker(fn, *args):
    return WORKER.submit(fn, *args).result()


STAGES = ["approvals", "pins", "ci", "gate", "shadow", "5%", "25%", "50%", "100%"]


def path_of(rid: str, pipeline, shadow=None, canary=None) -> dict:
    """One release's path through the pipeline, stage by stage: pass, fail, wait, or not reached."""
    cells = {stage: ("pass" if ok else "fail", note) for stage, ok, note in pipeline}
    if shadow:
        cells["shadow"] = ("pass" if not shadow["disagree"] else "fail", f"{shadow['agree']}/{shadow['alerts']} agree")
    for s in (canary or {}).get("steps", []):
        cells[f"{s['weight']}%"] = (s["verdict"], s["why"])
    verdict = ("BLOCKED" if any(v == "fail" for v, _ in [cells[k] for k in cells if k in STAGES[:4]])
               else canary["result"] if canary else "WAITING")
    rel = A["DEPLOYMENTS"][rid].release
    change = A["changed"](A["STABLE"], rel)
    words = [f"{k.split('@')[0].capitalize()}'s instructions to {k.split('@')[1]}"
             for k in change.get("instructions", []) if k not in A["STABLE"].instructions]
    words += [f"{a.capitalize()} to {rel.models[a].split('/')[-1]}" for a in change.get("models", [])]
    return {"release": rid, "digest": rel.digest()[:12], "change": change, "change_text": ", ".join(words) or "code only",
            "cells": {k: {"state": v, "note": n} for k, (v, n) in cells.items()}, "verdict": verdict}


def overview() -> dict:
    releases = [path_of("r12.2", A["pipeline_runs"]["r12.2"], A["shadow_result"], A["first"]),
                path_of("r12.3", A["pipeline_runs"]["r12.3"]),
                path_of("r12.4", A["pipeline_runs"]["r12.4"], A["shadow_r12_4"], A["second"])]
    runs = [dict(zip(("thread", "incident", "release", "schema", "status", "started", "closed"), r))
            for r in A["run_store"].execute("SELECT * FROM runs ORDER BY started_at")]
    month = A["month"]
    slos = [{**s.model_dump(), **A["budget"](month, s)} for s in A["SLOS"]]
    alerts = [line for s in A["SLOS"][:2] for line in A["burn_alerts"](month, s)]
    return {"stable": A["ROUTER"]["stable"], "draining": sorted(A["ROUTER"]["draining"]), "releases": releases,
            "canary_rows": {k: [{kk: r[kk] for kk in ("alert_id", "arm", "weight", "decided", "status")}
                                for r in A[k]["rows"]] for k in ("first", "second")},
            "plan": {rid: A["plan_release"](A["STABLE"], A["DEPLOYMENTS"][rid].release).model_dump()
                     for rid in ("r12.2", "r12.3", "r12.4")},
            "runs": runs, "slos": slos, "alerts": alerts,
            "cost": {"per_agent": A["per_agent"], "prices": {m: A["usd_per_million"](m) for m in A["SERVING"]}},
            "routing": A["results"], "chosen": A["chosen"],
            "deploy": [{"check": n, "ok": ok} for n, ok in A["check_deploy"](A["DEPLOY"])],
            "services": list(A["COMPOSE"]["services"])}


@asynccontextmanager
async def lifespan(_app):
    def done(future):
        error = future.exception()
        STATUS.update(ready=error is None, error=str(error) if error else None)
    WORKER.submit(load_runtime).add_done_callback(done)
    yield


app = FastAPI(title="Aegis Chapter 12 release pipeline API", lifespan=lifespan)


@app.get("/health")
def health():
    return {**STATUS, "mode": "scripted"}


@app.get("/overview")
def get_overview(me: dict = Depends(caller)):
    if not STATUS["ready"]:
        raise HTTPException(503, STATUS["error"] or "Aegis is loading and running the releases")
    return on_worker(overview)
