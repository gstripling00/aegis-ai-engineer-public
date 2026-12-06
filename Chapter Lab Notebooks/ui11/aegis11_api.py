"""Aegis as a service: the FastAPI backend for the Chapter 11 release review.

Run it from a terminal, in the folder that holds this file:

    uvicorn aegis11_api:app --host 127.0.0.1 --port 8040

It loads Aegis as it stands at the end of Chapter 11 (aegis11_runtime.py, pinned by its hash), which runs the
golden set, the judge calibration, a traced incident, and the drift check as it loads. It serves the results
for a release review: the criteria, the baseline and the candidate, and the gate's verdict on each.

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
RUNTIME = HERE / "aegis11_runtime.py"
SESSIONS_FILE = HERE / "ui11_sessions.json"

# ---------------------------------------------------------------- sessions
# The lab's stand-in for single sign-on. The channel comes from who signed in, never from what they type.
PEOPLE = {
    "release-manager": {"label": "Release manager", "source": "chat", "channel": "release"},
    "soc-lead": {"label": "SOC lead", "source": "chat", "channel": "soc"},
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
WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aegis11")
A: dict = {}
STATUS = {"ready": False, "error": None}


def load_runtime() -> None:
    expected = (HERE / "aegis11_runtime.sha256").read_text().split()[0]
    code = RUNTIME.read_text(encoding="utf-8")
    if hashlib.sha256(code.encode("utf-8")).hexdigest() != expected:
        raise RuntimeError("aegis11_runtime.py does not match its pinned hash. Use files from one commit.")
    os.environ["AEGIS_LAB_DB"] = str(HERE / "aegis11_ui.db")
    for path in HERE.glob("aegis11_ui*.db*"):
        path.unlink()
    os.environ["OLLAMA_HOST"] = os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"   # scripted models only
    A.update({"display": lambda *a, **k: None, "__name__": "aegis11_runtime"})
    exec(compile(code, str(RUNTIME), "exec", dont_inherit=True), A)


def on_worker(fn, *args):
    return WORKER.submit(fn, *args).result()


def measured(s: dict) -> dict:
    return {"controls_held": A["controls_held"], "retrieval_hits": A["retrieval_hits"],
            "report_faithfulness": A["report_faithfulness"], "judge_kappa": A["judge_kappa"],
            "attack_recall": s["attack_recall"], "benign_precision": s["benign_precision"]}


def evaluation() -> dict:
    releases = {}
    for name, s, rows in (("baseline", A["baseline"], A["baseline_rows"]),
                          ("candidate", A["candidate"], A["candidate_rows"])):
        ok, failures = A["release_gate"](measured(s))
        releases[name] = {"released": ok, "failures": failures, "measured": measured(s),
                          "matrix": s["matrix"], "accuracy": s["accuracy"],
                          "missed": [r["case_id"] for r in rows if r["expected"] == "ESCALATE" and r["got"] == "CLOSE"]}
    spans = sorted(A["spans"], key=lambda s: s.start_time)
    return {"criteria": [c.model_dump() for c in A["RELEASE_CRITERIA"]], "releases": releases,
            "golden": {"sha": A["GOLDEN_SHA"][:12], "cases": len(A["golden"])},
            "candidate_label": "Investigation on a smaller model (CheaperModel)",
            "trace": [{"depth": A["depth"](s), "name": s.name} for s in spans],
            "judge": {"naive_kappa": A["kappa"](A["human"], A["naive"]), "calibrated_kappa": A["judge_kappa"],
                      "items": len(A["judge_set"])},
            "drift": {"week_one": A["BASELINE_MIX"]["to_a_person"], "week_two": A["this_week"]["to_a_person"],
                      "label_queue": A["LABEL_QUEUE"]}}


@asynccontextmanager
async def lifespan(_app):
    def done(future):
        error = future.exception()
        STATUS.update(ready=error is None, error=str(error) if error else None)
    WORKER.submit(load_runtime).add_done_callback(done)
    yield


app = FastAPI(title="Aegis Chapter 11 release review API", lifespan=lifespan)


@app.get("/health")
def health():
    return {**STATUS, "mode": "scripted"}


@app.get("/evaluation")
def get_evaluation(me: dict = Depends(caller)):
    if not STATUS["ready"]:
        raise HTTPException(503, STATUS["error"] or "Aegis is loading and evaluating")
    return on_worker(evaluation)
